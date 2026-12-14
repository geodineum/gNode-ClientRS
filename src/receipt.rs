//! Response receipt types and multi-algorithm cryptographic verification.
//!
//! [`Receipt`] and [`Receipt::canonical_bytes`] match
//! `gNode/daemon/src/integration/receipt.rs` byte-for-byte.
//!
//! [`verify_receipt`] supports four algorithms (and fails closed on any unknown
//! or empty algorithm, malformed hex, or truncated key/signature):
//! - `ed25519` (32-byte public key, 64-byte signature)
//! - `ml-dsa-65` (FIPS 204 ML-DSA-65: 1952-byte public key, 3309-byte signature)
//! - `hybrid-ed25519-mldsa65` (`Ed25519 32B || ML-DSA-65 1952B` public key;
//!   `Ed25519 64B || ML-DSA-65 3309B` signature — BOTH must verify)
//! - `hmac-sha3-256` (symmetric keyed RFC 2104 HMAC over SHA3-256, 32-byte MAC)

use std::collections::HashMap;

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, Verifier as _};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    MlDsa65, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;

use crate::error::{GNodeError, Result};

/// Current receipt schema version (matches `gNode/daemon/src/integration/receipt.rs`).
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Algorithm ID for Ed25519 signatures.
pub const ALG_ED25519: &str = "ed25519";
/// Algorithm ID for FIPS 204 ML-DSA-65 signatures.
pub const ALG_ML_DSA_65: &str = "ml-dsa-65";
/// Algorithm ID for composite Ed25519 + ML-DSA-65 signatures.
pub const ALG_HYBRID_ED25519_MLDSA65: &str = "hybrid-ed25519-mldsa65";
/// Algorithm ID for symmetric keyed HMAC-SHA3-256 receipts.
pub const ALG_HMAC_SHA3_256: &str = "hmac-sha3-256";

/// Byte lengths for supported signature schemes.
pub const ED25519_PUBKEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const HYBRID_PUBKEY_LEN: usize = ED25519_PUBKEY_LEN + ML_DSA_65_PUBKEY_LEN;
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + ML_DSA_65_SIG_LEN;
pub const HMAC_SHA3_256_LEN: usize = 32;

/// SHA3-256 sponge rate / HMAC block size in bytes (`1088 bits / 8 = 136`).
const SHA3_256_BLOCK_SIZE: usize = 136;

/// Durable signed response receipt matching `gNode/daemon/src/integration/receipt.rs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    /// Request correlation identifier (`cid`).
    pub correlation_id: String,
    /// Command / action name (`cmd`).
    pub command: String,
    /// Outcome status: `ok` | `failed` | `refused` (`st`).
    pub status: String,
    /// Optional failure reason (`e`).
    pub error: Option<String>,
    /// Producing site (`ss`).
    pub site: String,
    /// Producing node (`sn`).
    pub node: String,
    /// Completion timestamp in Unix epoch milliseconds (`ts`).
    pub ts_ms: u64,
    /// Reference to where the full response body lives (`bref`).
    pub body_ref: String,
    /// Lowercase hex SHA-256 digest of the response body (`bh`).
    pub body_hash: String,

    // ── optional lineage ──
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,

    // ── optional operational extras ──
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,

    // ── signature envelope ──
    /// Schema version (`v`).
    pub v: u32,
    /// Signature algorithm identifier (`alg`), covered by `canonical_bytes()`.
    pub alg: String,
    /// Lowercase hex signature or MAC over `canonical_bytes()` (`sig`).
    pub sig: String,
    /// Signer fingerprint — first 8 bytes of SHA-256(pubkey), hex (`signer`).
    pub signer: String,
}

impl Receipt {
    /// Construct a minimal unsigned receipt for a command response.
    #[allow(clippy::too_many_arguments)]
    pub fn for_response(
        correlation_id: impl Into<String>,
        command: impl Into<String>,
        status: impl Into<String>,
        error: Option<String>,
        site: impl Into<String>,
        node: impl Into<String>,
        ts_ms: u64,
        body_ref: impl Into<String>,
        body: &str,
    ) -> Self {
        Self {
            correlation_id: correlation_id.into(),
            command: command.into(),
            status: status.into(),
            error,
            site: site.into(),
            node: node.into(),
            ts_ms,
            body_ref: body_ref.into(),
            body_hash: body_hash(body),
            parent_id: None,
            flow_id: None,
            wait_ms: None,
            work_ms: None,
            model: None,
            v: RECEIPT_SCHEMA_VERSION,
            alg: String::new(),
            sig: String::new(),
            signer: String::new(),
        }
    }

    /// Exact canonical byte representation covered by the receipt signature.
    ///
    /// Matches `gNode/daemon/src/integration/receipt.rs::Receipt::canonical_bytes`
    /// byte-for-byte. Absent optionals (`error`, `parent_id`, `flow_id`) render
    /// as empty values (`e=\n`, `pid=\n`, `fid=\n`), never omitted lines.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut s = String::new();
        s.push_str(&format!("v={}\n", self.v));
        s.push_str(&format!("alg={}\n", self.alg));
        s.push_str(&format!("cid={}\n", self.correlation_id));
        s.push_str(&format!("cmd={}\n", self.command));
        s.push_str(&format!("st={}\n", self.status));
        s.push_str(&format!("e={}\n", self.error.as_deref().unwrap_or("")));
        s.push_str(&format!("ss={}\n", self.site));
        s.push_str(&format!("sn={}\n", self.node));
        s.push_str(&format!("ts={}\n", self.ts_ms));
        s.push_str(&format!("bref={}\n", self.body_ref));
        s.push_str(&format!("bh={}\n", self.body_hash));
        s.push_str(&format!("pid={}\n", self.parent_id.as_deref().unwrap_or("")));
        s.push_str(&format!("fid={}\n", self.flow_id.as_deref().unwrap_or("")));
        s.into_bytes()
    }

    /// Verify this receipt using [`verify_receipt`].
    pub fn verify(&self, pubkey_or_mac_key: &[u8]) -> bool {
        verify_receipt(self, pubkey_or_mac_key)
    }

    /// Encode this receipt into wire fields for `XADD` (identical to gNode daemon).
    pub fn to_fields(&self) -> Vec<(String, String)> {
        let mut f = vec![
            ("v".to_string(), self.v.to_string()),
            ("cid".to_string(), self.correlation_id.clone()),
            ("cmd".to_string(), self.command.clone()),
            ("st".to_string(), self.status.clone()),
            ("ss".to_string(), self.site.clone()),
            ("sn".to_string(), self.node.clone()),
            ("ts".to_string(), self.ts_ms.to_string()),
            ("bref".to_string(), self.body_ref.clone()),
            ("bh".to_string(), self.body_hash.clone()),
        ];
        if let Some(ref e) = self.error {
            f.push(("e".to_string(), e.clone()));
        }
        if let Some(ref p) = self.parent_id {
            f.push(("pid".to_string(), p.clone()));
        }
        if let Some(ref fl) = self.flow_id {
            f.push(("fid".to_string(), fl.clone()));
        }
        if let Some(w) = self.wait_ms {
            f.push(("wait_ms".to_string(), w.to_string()));
        }
        if let Some(w) = self.work_ms {
            f.push(("work_ms".to_string(), w.to_string()));
        }
        if let Some(ref m) = self.model {
            f.push(("model".to_string(), m.clone()));
        }
        if !self.alg.is_empty() {
            f.push(("alg".to_string(), self.alg.clone()));
        }
        if !self.sig.is_empty() {
            f.push(("sig".to_string(), self.sig.clone()));
        }
        if !self.signer.is_empty() {
            f.push(("signer".to_string(), self.signer.clone()));
        }
        f
    }

    /// Parse a receipt from ValKey stream entry fields (as produced by `XADD`).
    pub fn from_fields(fields: &HashMap<String, String>) -> Result<Self> {
        let req = |k: &str| -> Result<String> {
            fields
                .get(k)
                .cloned()
                .ok_or_else(|| GNodeError::InvalidResponse(format!("missing receipt field '{k}'")))
        };
        let v = req("v")?
            .parse::<u32>()
            .map_err(|e| GNodeError::InvalidResponse(format!("invalid receipt v: {e}")))?;
        let ts_ms = req("ts")?
            .parse::<u64>()
            .map_err(|e| GNodeError::InvalidResponse(format!("invalid receipt ts: {e}")))?;
        let opt_u64 = |k: &str| -> Result<Option<u64>> {
            match fields.get(k) {
                Some(s) if !s.is_empty() => s
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|e| GNodeError::InvalidResponse(format!("invalid receipt {k}: {e}"))),
                _ => Ok(None),
            }
        };
        let opt_str = |k: &str| -> Option<String> {
            fields.get(k).filter(|s| !s.is_empty()).cloned()
        };

        Ok(Self {
            correlation_id: req("cid")?,
            command: req("cmd")?,
            status: req("st")?,
            error: opt_str("e"),
            site: req("ss")?,
            node: req("sn")?,
            ts_ms,
            body_ref: req("bref")?,
            body_hash: req("bh")?,
            parent_id: opt_str("pid"),
            flow_id: opt_str("fid"),
            wait_ms: opt_u64("wait_ms")?,
            work_ms: opt_u64("work_ms")?,
            model: opt_str("model"),
            v,
            alg: fields.get("alg").cloned().unwrap_or_default(),
            sig: fields.get("sig").cloned().unwrap_or_default(),
            signer: fields.get("signer").cloned().unwrap_or_default(),
        })
    }

    /// Sign this receipt in place using an Ed25519 32-byte seed.
    pub fn sign_ed25519(&mut self, seed: &[u8; 32]) -> Result<Vec<u8>> {
        let sk = ed25519_dalek::SigningKey::from_bytes(seed);
        let pk = sk.verifying_key().to_bytes();
        self.alg = ALG_ED25519.to_string();
        let sig = sk.sign(&self.canonical_bytes()).to_bytes();
        self.sig = hex::encode(sig);
        self.signer = signer_id(&pk);
        Ok(pk.to_vec())
    }

    /// Sign this receipt in place using a FIPS 204 ML-DSA-65 signing key.
    pub fn sign_ml_dsa_65(&mut self, sk: &MlDsaSigningKey<MlDsa65>) -> Result<Vec<u8>> {
        use ml_dsa::{Keypair, Signer};
        let pk = sk.verifying_key().encode();
        self.alg = ALG_ML_DSA_65.to_string();
        let sig = sk.sign(&self.canonical_bytes()).encode();
        self.sig = hex::encode(sig.as_slice());
        self.signer = signer_id(pk.as_slice());
        Ok(pk.as_slice().to_vec())
    }

    /// Sign this receipt in place using a hybrid Ed25519 + ML-DSA-65 pair.
    ///
    /// Returns the combined 1984-byte public key (`Ed25519 32B || ML-DSA-65 1952B`).
    pub fn sign_hybrid_ed25519_mldsa65(
        &mut self,
        ed_seed: &[u8; 32],
        mldsa_sk: &MlDsaSigningKey<MlDsa65>,
    ) -> Result<Vec<u8>> {
        use ml_dsa::{Keypair, Signer};
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(ed_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let mldsa_pk = mldsa_sk.verifying_key().encode();

        let mut combined_pk = Vec::with_capacity(HYBRID_PUBKEY_LEN);
        combined_pk.extend_from_slice(&ed_pk);
        combined_pk.extend_from_slice(mldsa_pk.as_slice());

        self.alg = ALG_HYBRID_ED25519_MLDSA65.to_string();
        let msg = self.canonical_bytes();

        let ed_sig = ed_sk.sign(&msg).to_bytes();
        let mldsa_sig = mldsa_sk.sign(&msg).encode();

        let mut combined_sig = Vec::with_capacity(HYBRID_SIG_LEN);
        combined_sig.extend_from_slice(&ed_sig);
        combined_sig.extend_from_slice(mldsa_sig.as_slice());

        self.sig = hex::encode(&combined_sig);
        self.signer = signer_id(&combined_pk);
        Ok(combined_pk)
    }

    /// Authenticate this receipt in place using symmetric `hmac-sha3-256`.
    pub fn sign_hmac_sha3_256(&mut self, key: &[u8], signer_label: impl Into<String>) -> Result<()> {
        if key.is_empty() {
            return Err(GNodeError::Crypto(
                "HMAC-SHA3-256 key must not be empty".to_string(),
            ));
        }
        self.alg = ALG_HMAC_SHA3_256.to_string();
        let mac = hmac_sha3_256(key, &self.canonical_bytes());
        self.sig = hex::encode(mac);
        self.signer = signer_label.into();
        Ok(())
    }
}

/// Verify a [`Receipt`] against the producer's public key (or symmetric MAC key
/// for `hmac-sha3-256`).
///
/// Fails closed (`false`) on empty/unknown `alg`, invalid hex, wrong key or
/// signature length, or any cryptographic verification failure.
pub fn verify_receipt(receipt: &Receipt, pubkey_bytes: &[u8]) -> bool {
    if receipt.alg.is_empty() || receipt.sig.is_empty() {
        return false;
    }
    let sig_bytes = match hex::decode(&receipt.sig) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let msg = receipt.canonical_bytes();

    match receipt.alg.as_str() {
        ALG_ED25519 => verify_ed25519(pubkey_bytes, &msg, &sig_bytes),
        ALG_ML_DSA_65 => verify_ml_dsa_65(pubkey_bytes, &msg, &sig_bytes),
        ALG_HYBRID_ED25519_MLDSA65 => verify_hybrid_ed25519_mldsa65(pubkey_bytes, &msg, &sig_bytes),
        ALG_HMAC_SHA3_256 => verify_hmac_sha3_256(pubkey_bytes, &msg, &sig_bytes),
        _ => false,
    }
}

/// Lowercase hex SHA-256 digest of a response body string.
pub fn body_hash(body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute the canonical 16-char hex signer fingerprint: `hex(sha256(pubkey)[..8])`.
pub fn signer_id(pubkey_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(pubkey_bytes);
    hex::encode(&hasher.finalize()[..8])
}

/// Parse an entry from `{constellation}:gnode:receipt_pubkeys` (`<alg>:<pubkey_hex>`).
pub fn parse_pubkey_entry(entry: &str) -> Option<(String, Vec<u8>)> {
    let (alg, hex_pk) = entry.trim().split_once(':')?;
    if alg.is_empty() || hex_pk.is_empty() {
        return None;
    }
    let pk = hex::decode(hex_pk).ok()?;
    Some((alg.to_string(), pk))
}

/// RFC 2104 HMAC-SHA3-256 (SHA3-256 block size = 136 bytes).
pub fn hmac_sha3_256(key: &[u8], msg: &[u8]) -> [u8; HMAC_SHA3_256_LEN] {
    let mut k_block = [0u8; SHA3_256_BLOCK_SIZE];
    if key.len() > SHA3_256_BLOCK_SIZE {
        let hashed = Sha3_256::digest(key);
        k_block[..HMAC_SHA3_256_LEN].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA3_256_BLOCK_SIZE];
    let mut opad = [0x5cu8; SHA3_256_BLOCK_SIZE];
    for i in 0..SHA3_256_BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha3_256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha3_256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();

    let mut mac = [0u8; HMAC_SHA3_256_LEN];
    mac.copy_from_slice(&out);
    mac
}

fn verify_ed25519(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(pk_arr): std::result::Result<[u8; ED25519_PUBKEY_LEN], _> = pubkey.try_into() else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): std::result::Result<[u8; ED25519_SIG_LEN], _> = sig.try_into() else {
        return false;
    };
    vk.verify(msg, &Ed25519Signature::from_bytes(&sig_arr))
        .is_ok()
}

fn verify_ml_dsa_65(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::Verifier;

    if pubkey.len() != ML_DSA_65_PUBKEY_LEN || sig.len() != ML_DSA_65_SIG_LEN {
        return false;
    }
    let Ok(enc_vk) = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(pubkey) else {
        return false;
    };
    let Ok(enc_sig) = MlDsaEncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(decoded_sig) = MlDsaSignature::<MlDsa65>::decode(&enc_sig) else {
        return false;
    };
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
    vk.verify(msg, &decoded_sig).is_ok()
}

fn verify_hybrid_ed25519_mldsa65(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pubkey.len() != HYBRID_PUBKEY_LEN || sig.len() != HYBRID_SIG_LEN {
        return false;
    }
    let (ed_pk, mldsa_pk) = pubkey.split_at(ED25519_PUBKEY_LEN);
    let (ed_sig, mldsa_sig) = sig.split_at(ED25519_SIG_LEN);
    verify_ed25519(ed_pk, msg, ed_sig) && verify_ml_dsa_65(mldsa_pk, msg, mldsa_sig)
}

fn verify_hmac_sha3_256(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if key.is_empty() || sig.len() != HMAC_SHA3_256_LEN {
        return false;
    }
    let expected = hmac_sha3_256(key, msg);
    ct_eq(&expected, sig)
}

#[inline]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::Generate;

    #[test]
    fn golden_ed25519_vector_matches_gnode_daemon() {
        // Exact vector from gNode/daemon/tests/receipt-vectors.json
        let seed_bytes = hex::decode(
            "0707070707070707070707070707070707070707070707070707070707070707",
        )
        .unwrap();
        let seed: [u8; 32] = seed_bytes.try_into().unwrap();

        let mut r = Receipt::for_response(
            "req-1", "cmd", "ok", None, "site", "node", 42, "ref", "body",
        );
        let pk = r.sign_ed25519(&seed).unwrap();

        assert_eq!(
            hex::encode(&pk),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(r.signer, "fe812c12f3ab4ce6");
        assert_eq!(
            String::from_utf8(r.canonical_bytes()).unwrap(),
            "v=1\nalg=ed25519\ncid=req-1\ncmd=cmd\nst=ok\ne=\nss=site\nsn=node\nts=42\nbref=ref\nbh=230d8358dc8e8890b4c58deeb62912ee2f20357ae92a5cc861b98e68fe31acb5\npid=\nfid=\n"
        );
        assert_eq!(
            r.sig,
            "c2d062f2cf0cb4525dbf5da86629cf207767bba3164097c8454efbc8d728571507c3d2aeb328c142ccd3da1b9c631f2e246ac3cc5559a9a59499cf877c61f40c"
        );
        assert!(verify_receipt(&r, &pk));

        // Tamper rejection
        let mut tampered = r.clone();
        tampered.status = "failed".to_string();
        assert!(!verify_receipt(&tampered, &pk));

        // Wrong key rejection
        let wrong_pk = [0u8; 32];
        assert!(!verify_receipt(&r, &wrong_pk));
    }

    #[test]
    fn ml_dsa_65_sign_and_verify_roundtrip() {
        let sk = MlDsaSigningKey::<MlDsa65>::generate();
        let mut r = Receipt::for_response(
            "req-pq-1",
            "stratified_discover",
            "ok",
            None,
            "acme",
            "node-eu-1",
            1_700_000_000_000,
            "{acme}:res:req-pq-1",
            r#"{"results":[]}"#,
        );
        let pk = r.sign_ml_dsa_65(&sk).unwrap();
        assert_eq!(pk.len(), ML_DSA_65_PUBKEY_LEN);
        assert_eq!(r.alg, ALG_ML_DSA_65);
        assert_eq!(hex::decode(&r.sig).unwrap().len(), ML_DSA_65_SIG_LEN);
        assert!(verify_receipt(&r, &pk));

        // Tamper
        let mut bad = r.clone();
        bad.body_hash = body_hash("tampered");
        assert!(!verify_receipt(&bad, &pk));

        // Wrong ML-DSA key
        let other_sk = MlDsaSigningKey::<MlDsa65>::generate();
        let mut other_r = r.clone();
        let other_pk = other_r.sign_ml_dsa_65(&other_sk).unwrap();
        assert!(!verify_receipt(&r, &other_pk));
    }

    #[test]
    fn hybrid_ed25519_mldsa65_requires_both_signatures() {
        let ed_seed = [0x42u8; 32];
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::generate();

        let mut r = Receipt::for_response(
            "req-hyb-1",
            "pareto_discover",
            "ok",
            None,
            "acme",
            "node-eu-1",
            1_700_000_000_123,
            "{acme}:res:req-hyb-1",
            r#"{"frontier":[]}"#,
        );
        let pk = r.sign_hybrid_ed25519_mldsa65(&ed_seed, &mldsa_sk).unwrap();
        assert_eq!(pk.len(), HYBRID_PUBKEY_LEN);
        assert_eq!(r.alg, ALG_HYBRID_ED25519_MLDSA65);
        assert_eq!(hex::decode(&r.sig).unwrap().len(), HYBRID_SIG_LEN);
        assert!(verify_receipt(&r, &pk));

        // Corrupt only the Ed25519 half -> must fail
        let mut bad_ed = r.clone();
        let mut sig_bytes = hex::decode(&bad_ed.sig).unwrap();
        sig_bytes[0] ^= 0xff;
        bad_ed.sig = hex::encode(&sig_bytes);
        assert!(!verify_receipt(&bad_ed, &pk));

        // Corrupt only the ML-DSA-65 half -> must fail
        let mut bad_pq = r.clone();
        let mut sig_bytes = hex::decode(&bad_pq.sig).unwrap();
        sig_bytes[ED25519_SIG_LEN + 10] ^= 0xff;
        bad_pq.sig = hex::encode(&sig_bytes);
        assert!(!verify_receipt(&bad_pq, &pk));
    }

    #[test]
    fn hmac_sha3_256_sign_verify_and_fail_closed() {
        // Cross-language vector pinned against Python hashlib.sha3_256 / OpenSSL
        assert_eq!(
            hex::encode(hmac_sha3_256(b"gnode-hmac-key", b"hello-geodineum")),
            "f84f64f40a33b58bf72fe1609a09a3c0ff0c5e71632256ca620b724570e98213"
        );

        let mac_key = b"super-secret-cluster-mac-key-2026";
        let mut r = Receipt::for_response(
            "req-mac-1",
            "ping",
            "ok",
            None,
            "acme",
            "node-1",
            12345,
            "{acme}:res:req-mac-1",
            r#"{"pong":true}"#,
        );
        r.sign_hmac_sha3_256(mac_key, "mac-v1").unwrap();
        assert_eq!(r.alg, ALG_HMAC_SHA3_256);
        assert_eq!(hex::decode(&r.sig).unwrap().len(), HMAC_SHA3_256_LEN);
        assert!(verify_receipt(&r, mac_key));

        // Wrong key or empty key fails closed
        assert!(!verify_receipt(&r, b"wrong-key"));
        assert!(!verify_receipt(&r, b""));

        // Long key (> 136 bytes block size) also round-trips cleanly
        let long_key = vec![0xabu8; 200];
        let mut r2 = r.clone();
        r2.sign_hmac_sha3_256(&long_key, "mac-long").unwrap();
        assert!(verify_receipt(&r2, &long_key));

        // Unknown algorithm fails closed
        let mut unknown = r.clone();
        unknown.alg = "rsa-sha1".to_string();
        assert!(!verify_receipt(&unknown, mac_key));
    }

    #[test]
    fn receipt_fields_roundtrip() {
        let mut r = Receipt::for_response(
            "req-rt",
            "ping",
            "ok",
            None,
            "acme",
            "node-1",
            999,
            "{acme}:res:req-rt",
            "{}",
        );
        r.parent_id = Some("parent-1".to_string());
        r.flow_id = Some("flow-9".to_string());
        r.wait_ms = Some(3);
        r.work_ms = Some(12);
        r.model = Some("qwen3".to_string());
        let seed = [7u8; 32];
        let pk = r.sign_ed25519(&seed).unwrap();

        let map: HashMap<String, String> = r.to_fields().into_iter().collect();
        let decoded = Receipt::from_fields(&map).unwrap();
        assert_eq!(decoded, r);
        assert!(verify_receipt(&decoded, &pk));
    }
}
