//! Post-quantum ML-KEM-768 (FIPS 203) key encapsulation, authenticated sealed
//! envelopes, and direct-channel payload encryption matching
//! `gNode/daemon/src/pq_crypto.rs` byte-for-byte.

use std::fmt;

use ml_kem::{
    array::Array, Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem,
    Key, KeyExport, MlKem768, Seed,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::error::{GNodeError, Result};
use crate::receipt::{ct_eq, hmac_sha3_256};

/// Algorithm identifier for ML-KEM-768 (FIPS 203).
pub const ALG_MLKEM768: &str = "ml-kem-768";
/// Algorithm identifier for ML-KEM-768 + SHA3-256 CTR + HMAC-SHA3-256 sealed envelopes.
pub const ALG_PQ_ENVELOPE: &str = "ml-kem-768+sha3-256-etm";
/// Algorithm identifier for direct-channel SHA3-256 CTR + HMAC-SHA3-256 frames.
pub const ALG_PQ_CHANNEL_FRAME: &str = "sha3-256-etm";

/// ML-KEM-768 encapsulation (public) key length in bytes (FIPS 203).
pub const ML_KEM_768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length in bytes (FIPS 203).
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// ML-KEM-768 shared secret length in bytes (FIPS 203).
pub const ML_KEM_768_SS_LEN: usize = 32;
/// ML-KEM-768 seed length in bytes (`d || z`, 64 bytes).
pub const ML_KEM_768_SEED_LEN: usize = 64;
/// Nonce length in bytes for PQ sealed envelopes and direct-channel frames (192-bit).
pub const PQ_NONCE_LEN: usize = 24;
/// HMAC-SHA3-256 authentication tag length in bytes.
pub const PQ_MAC_LEN: usize = 32;

const KDF_DOMAIN_PREFIX: &[u8] = b"gnode-pq-v1\0";
const STREAM_DOMAIN_PREFIX: &[u8] = b"gnode-pq-stream-v1|";
const KDF_ENC_DOMAIN_PREFIX: &[u8] = b"gnode-pq-kdf-enc-v1|";
const KDF_MAC_DOMAIN_PREFIX: &[u8] = b"gnode-pq-kdf-mac-v1|";
const ENV_MAC_DOMAIN_PREFIX: &[u8] = b"gnode-pq-env-v1|";

/// An ML-KEM-768 decapsulation/encapsulation keypair.
///
/// Secret key material is redacted in [`fmt::Debug`].
pub struct MlKem768Keypair {
    dk: DecapsulationKey<MlKem768>,
}

impl fmt::Debug for MlKem768Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKem768Keypair")
            .field("ek_len", &ML_KEM_768_EK_LEN)
            .field("dk", &"***")
            .finish()
    }
}

impl MlKem768Keypair {
    /// Generate a fresh ML-KEM-768 keypair using OS cryptographic randomness.
    pub fn generate() -> Self {
        let (dk, _ek) = MlKem768::generate_keypair();
        Self { dk }
    }

    /// Deterministically reconstruct an ML-KEM-768 keypair from a 64-byte FIPS 203 seed.
    pub fn from_seed(seed: [u8; ML_KEM_768_SEED_LEN]) -> Self {
        let seed_arr: Seed = Array::from(seed);
        Self {
            dk: DecapsulationKey::<MlKem768>::from_seed(seed_arr),
        }
    }

    /// Export the 1184-byte encapsulation (public) key.
    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        self.dk.encapsulation_key().to_bytes().as_slice().to_vec()
    }

    /// Export the 64-byte seed if the keypair was created via `generate` or `from_seed`.
    pub fn seed_bytes(&self) -> Option<[u8; ML_KEM_768_SEED_LEN]> {
        self.dk.to_seed().map(|s| {
            let mut out = [0u8; ML_KEM_768_SEED_LEN];
            out.copy_from_slice(s.as_slice());
            out
        })
    }

    /// Decapsulate a 1088-byte ML-KEM-768 ciphertext into the 32-byte shared secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; ML_KEM_768_SS_LEN]> {
        if ciphertext.len() != ML_KEM_768_CT_LEN {
            return Err(GNodeError::Crypto(format!(
                "invalid ML-KEM-768 ciphertext length: expected {ML_KEM_768_CT_LEN}, got {}",
                ciphertext.len()
            )));
        }
        let ct = Ciphertext::<MlKem768>::try_from(ciphertext)
            .map_err(|_| GNodeError::Crypto("failed to parse ML-KEM-768 ciphertext".to_string()))?;
        let ss = self.dk.decapsulate(&ct);
        let mut out = [0u8; ML_KEM_768_SS_LEN];
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }

    /// Export the encapsulation (public) key as lowercase hex (2,368 hex chars).
    pub fn encapsulation_key_hex(&self) -> String {
        hex::encode(self.encapsulation_key_bytes())
    }

    /// Open and authenticate a [`PqSealedEnvelope`] directly with this keypair.
    pub fn open_envelope(&self, aad: &[u8], env: &PqSealedEnvelope) -> Result<Vec<u8>> {
        open_envelope_with_decap(aad, env, |kem_ct| self.decapsulate(kem_ct))
    }
}

/// Output of [`encapsulate`]: the wire ciphertext and the derived 32-byte shared secret.
pub struct EncapsulationOutput {
    /// 1088-byte ML-KEM-768 ciphertext to send to the peer.
    pub ciphertext: Vec<u8>,
    /// 32-byte shared secret (redacted in `Debug`).
    pub shared_secret: [u8; ML_KEM_768_SS_LEN],
}

impl fmt::Debug for EncapsulationOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncapsulationOutput")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("shared_secret", &"***")
            .finish()
    }
}

/// Encapsulate a fresh 32-byte shared secret against a peer's 1184-byte ML-KEM-768
/// encapsulation key.
pub fn encapsulate(encapsulation_key_bytes: &[u8]) -> Result<EncapsulationOutput> {
    if encapsulation_key_bytes.len() != ML_KEM_768_EK_LEN {
        return Err(GNodeError::Crypto(format!(
            "invalid ML-KEM-768 encapsulation key length: expected {ML_KEM_768_EK_LEN}, got {}",
            encapsulation_key_bytes.len()
        )));
    }
    let ek_arr = Key::<EncapsulationKey<MlKem768>>::try_from(encapsulation_key_bytes).map_err(
        |_| GNodeError::Crypto("invalid ML-KEM-768 encapsulation key encoding".to_string()),
    )?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| GNodeError::Crypto("ML-KEM-768 encapsulation key validation failed".to_string()))?;

    let (ct, ss) = ek.encapsulate();
    let mut shared_secret = [0u8; ML_KEM_768_SS_LEN];
    shared_secret.copy_from_slice(ss.as_slice());

    Ok(EncapsulationOutput {
        ciphertext: ct.as_slice().to_vec(),
        shared_secret,
    })
}

/// Derive a domain-separated 32-byte session key from an ML-KEM shared secret
/// using SHA3-256.
///
/// Format:
/// `SHA3-256("gnode-pq-v1\0" || salt_len_be || salt || ctx_len_be || context || shared_secret)`
pub fn derive_session_key(
    shared_secret: &[u8; ML_KEM_768_SS_LEN],
    context: &[u8],
    salt: Option<&[u8]>,
) -> [u8; 32] {
    let salt = salt.unwrap_or(&[]);
    let mut hasher = Sha3_256::new();
    hasher.update(KDF_DOMAIN_PREFIX);
    hasher.update((salt.len() as u32).to_be_bytes());
    hasher.update(salt);
    hasher.update((context.len() as u32).to_be_bytes());
    hasher.update(context);
    hasher.update(shared_secret);

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Directional PQ session keys derived from a single ML-KEM-768 handshake.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// Key for client → server messages.
    pub client_to_server: [u8; 32],
    /// Key for server → client messages.
    pub server_to_client: [u8; 32],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("client_to_server", &"***")
            .field("server_to_client", &"***")
            .finish()
    }
}

/// Derive distinct directional keys (`client_to_server` and `server_to_client`)
/// from an ML-KEM-768 shared secret and session context.
pub fn derive_session_keys(
    shared_secret: &[u8; ML_KEM_768_SS_LEN],
    context: &[u8],
    salt: Option<&[u8]>,
) -> SessionKeys {
    let mut c2s_ctx = Vec::with_capacity(context.len() + 4);
    c2s_ctx.extend_from_slice(b"c2s:");
    c2s_ctx.extend_from_slice(context);

    let mut s2c_ctx = Vec::with_capacity(context.len() + 4);
    s2c_ctx.extend_from_slice(b"s2c:");
    s2c_ctx.extend_from_slice(context);

    SessionKeys {
        client_to_server: derive_session_key(shared_secret, &c2s_ctx, salt),
        server_to_client: derive_session_key(shared_secret, &s2c_ctx, salt),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Authenticated ML-KEM-768 envelopes & direct-channel payload encryption
// ─────────────────────────────────────────────────────────────────────────────

/// Post-quantum authenticated sealed envelope (ML-KEM-768 + SHA3-256 CTR stream
/// + encrypt-then-MAC HMAC-SHA3-256 over AAD + KEM ciphertext + nonce + ciphertext).
///
/// Matches `gNode/daemon/src/pq_crypto.rs::PqSealedEnvelope` byte-for-byte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqSealedEnvelope {
    /// Wire algorithm identifier (`"ml-kem-768+sha3-256-etm"`).
    pub alg: String,
    /// Lowercase hex 1,088-byte ML-KEM-768 ciphertext.
    pub kem_ciphertext_hex: String,
    /// Lowercase hex 24-byte random nonce.
    pub nonce_hex: String,
    /// Lowercase hex SHA3-256 CTR ciphertext.
    pub ciphertext_hex: String,
    /// Lowercase hex 32-byte HMAC-SHA3-256 tag.
    pub mac_hex: String,
}

/// Authenticated encrypted direct-channel payload frame using an established
/// 32-byte ML-KEM-768 session key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqChannelFrame {
    /// Wire algorithm identifier (`"sha3-256-etm"`).
    pub alg: String,
    /// Monotonic per-channel frame sequence number bound into AAD.
    pub seq: u64,
    /// Lowercase hex 24-byte random nonce.
    pub nonce_hex: String,
    /// Lowercase hex SHA3-256 CTR ciphertext.
    pub ciphertext_hex: String,
    /// Lowercase hex 32-byte HMAC-SHA3-256 tag.
    pub mac_hex: String,
}

/// Canonical AAD for direct-channel payload frames:
/// `gnode-direct-channel-v1|{channel_id}|{seq}`.
#[inline]
pub fn direct_channel_aad(channel_id: &str, seq: u64) -> Vec<u8> {
    format!("gnode-direct-channel-v1|{channel_id}|{seq}").into_bytes()
}

fn random_nonce_24() -> [u8; PQ_NONCE_LEN] {
    let mut nonce = [0u8; PQ_NONCE_LEN];
    getrandom::getrandom(&mut nonce).expect("OS CSPRNG unavailable");
    nonce
}

fn sha3_keystream_xor(enc_key: &[u8; 32], nonce: &[u8; PQ_NONCE_LEN], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter: u64 = 0;
    for chunk in input.chunks(32) {
        let mut h = Sha3_256::new();
        h.update(STREAM_DOMAIN_PREFIX);
        h.update(enc_key);
        h.update(nonce);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

fn derive_envelope_keys(
    shared_secret: &[u8; 32],
    nonce: &[u8; PQ_NONCE_LEN],
    aad: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut h_enc = Sha3_256::new();
    h_enc.update(KDF_ENC_DOMAIN_PREFIX);
    h_enc.update(shared_secret);
    h_enc.update(nonce);
    h_enc.update(aad);
    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&h_enc.finalize());

    let mut h_mac = Sha3_256::new();
    h_mac.update(KDF_MAC_DOMAIN_PREFIX);
    h_mac.update(shared_secret);
    h_mac.update(nonce);
    h_mac.update(aad);
    let mut mac_key = [0u8; 32];
    mac_key.copy_from_slice(&h_mac.finalize());

    (enc_key, mac_key)
}

fn compute_envelope_mac(
    mac_key: &[u8; 32],
    aad: &[u8],
    kem_ct: &[u8],
    nonce: &[u8; PQ_NONCE_LEN],
    ciphertext: &[u8],
) -> [u8; PQ_MAC_LEN] {
    let mut mac_input = Vec::with_capacity(
        ENV_MAC_DOMAIN_PREFIX.len() + 8 + aad.len() + kem_ct.len() + nonce.len() + ciphertext.len(),
    );
    mac_input.extend_from_slice(ENV_MAC_DOMAIN_PREFIX);
    mac_input.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    mac_input.extend_from_slice(aad);
    mac_input.extend_from_slice(kem_ct);
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(ciphertext);
    hmac_sha3_256(mac_key, &mac_input)
}

/// Seal `plaintext` to a recipient's 1,184-byte ML-KEM-768 encapsulation key
/// with authenticated associated data (`aad`) using encrypt-then-MAC
/// (`ml-kem-768+sha3-256-etm`), matching `gNode/daemon/src/pq_crypto.rs` byte-for-byte.
pub fn seal_envelope(
    recipient_ek: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<PqSealedEnvelope> {
    let enc = encapsulate(recipient_ek)?;
    let nonce = random_nonce_24();
    let (enc_key, mac_key) = derive_envelope_keys(&enc.shared_secret, &nonce, aad);
    let ciphertext = sha3_keystream_xor(&enc_key, &nonce, plaintext);
    let mac = compute_envelope_mac(&mac_key, aad, &enc.ciphertext, &nonce, &ciphertext);

    Ok(PqSealedEnvelope {
        alg: ALG_PQ_ENVELOPE.to_string(),
        kem_ciphertext_hex: hex::encode(&enc.ciphertext),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(&ciphertext),
        mac_hex: hex::encode(mac),
    })
}

/// Open and authenticate a [`PqSealedEnvelope`] with the recipient's 64-byte
/// ML-KEM-768 seed, matching `gNode/daemon/src/pq_crypto.rs` byte-for-byte.
pub fn open_envelope(
    recipient_seed: &[u8; ML_KEM_768_SEED_LEN],
    aad: &[u8],
    env: &PqSealedEnvelope,
) -> Result<Vec<u8>> {
    let kp = MlKem768Keypair::from_seed(*recipient_seed);
    open_envelope_with_decap(aad, env, |kem_ct| kp.decapsulate(kem_ct))
}

fn open_envelope_with_decap<F>(
    aad: &[u8],
    env: &PqSealedEnvelope,
    decapsulate: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Result<[u8; ML_KEM_768_SS_LEN]>,
{
    if env.alg != ALG_PQ_ENVELOPE {
        return Err(GNodeError::Crypto(format!(
            "unsupported PQ envelope algorithm: expected '{ALG_PQ_ENVELOPE}', got '{}'",
            env.alg
        )));
    }
    let kem_ct = hex::decode(&env.kem_ciphertext_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid kem_ciphertext_hex: {e}")))?;
    let nonce_vec = hex::decode(&env.nonce_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid nonce_hex: {e}")))?;
    let nonce: [u8; PQ_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| GNodeError::Crypto(format!("nonce must be {PQ_NONCE_LEN} bytes")))?;
    let ciphertext = hex::decode(&env.ciphertext_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid ciphertext_hex: {e}")))?;
    let mac = hex::decode(&env.mac_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid mac_hex: {e}")))?;
    if mac.len() != PQ_MAC_LEN {
        return Err(GNodeError::Crypto(format!(
            "invalid MAC length: expected {PQ_MAC_LEN}, got {}",
            mac.len()
        )));
    }

    let ss = decapsulate(&kem_ct)?;
    let (enc_key, mac_key) = derive_envelope_keys(&ss, &nonce, aad);
    let expected_mac = compute_envelope_mac(&mac_key, aad, &kem_ct, &nonce, &ciphertext);

    if !ct_eq(&expected_mac, &mac) {
        return Err(GNodeError::Crypto(
            "PQ envelope authentication failed (MAC mismatch or tampered AAD/ciphertext)"
                .to_string(),
        ));
    }

    Ok(sha3_keystream_xor(&enc_key, &nonce, &ciphertext))
}

/// Seal a direct-channel payload frame using an established 32-byte session key.
///
/// Binds `AAD = "gnode-direct-channel-v1|{channel_id}|{seq}"` into both key
/// derivation and encrypt-then-MAC authentication.
pub fn seal_channel_payload(
    session_key: &[u8; 32],
    channel_id: &str,
    seq: u64,
    plaintext: &[u8],
) -> PqChannelFrame {
    let aad = direct_channel_aad(channel_id, seq);
    let nonce = random_nonce_24();
    let (enc_key, mac_key) = derive_envelope_keys(session_key, &nonce, &aad);
    let ciphertext = sha3_keystream_xor(&enc_key, &nonce, plaintext);
    let mac = compute_envelope_mac(&mac_key, &aad, &[], &nonce, &ciphertext);

    PqChannelFrame {
        alg: ALG_PQ_CHANNEL_FRAME.to_string(),
        seq,
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(&ciphertext),
        mac_hex: hex::encode(mac),
    }
}

/// Open and authenticate a [`PqChannelFrame`] against the expected `channel_id`
/// and `expected_seq` using the 32-byte session key.
pub fn open_channel_payload(
    session_key: &[u8; 32],
    channel_id: &str,
    expected_seq: u64,
    frame: &PqChannelFrame,
) -> Result<Vec<u8>> {
    if frame.alg != ALG_PQ_CHANNEL_FRAME {
        return Err(GNodeError::Crypto(format!(
            "unsupported PQ channel frame algorithm: expected '{ALG_PQ_CHANNEL_FRAME}', got '{}'",
            frame.alg
        )));
    }
    if frame.seq != expected_seq {
        return Err(GNodeError::Crypto(format!(
            "PQ channel sequence mismatch: expected {expected_seq}, got {}",
            frame.seq
        )));
    }

    let nonce_vec = hex::decode(&frame.nonce_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid nonce_hex: {e}")))?;
    let nonce: [u8; PQ_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| GNodeError::Crypto(format!("nonce must be {PQ_NONCE_LEN} bytes")))?;
    let ciphertext = hex::decode(&frame.ciphertext_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid ciphertext_hex: {e}")))?;
    let mac = hex::decode(&frame.mac_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid mac_hex: {e}")))?;
    if mac.len() != PQ_MAC_LEN {
        return Err(GNodeError::Crypto(format!(
            "invalid MAC length: expected {PQ_MAC_LEN}, got {}",
            mac.len()
        )));
    }

    let aad = direct_channel_aad(channel_id, expected_seq);
    let (enc_key, mac_key) = derive_envelope_keys(session_key, &nonce, &aad);
    let expected_mac = compute_envelope_mac(&mac_key, &aad, &[], &nonce, &ciphertext);

    if !ct_eq(&expected_mac, &mac) {
        return Err(GNodeError::Crypto(
            "PQ channel frame authentication failed (MAC mismatch or tampered channel/seq/ciphertext)"
                .to_string(),
        ));
    }

    Ok(sha3_keystream_xor(&enc_key, &nonce, &ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_encap_decap_and_kdf_roundtrip() {
        let kp = MlKem768Keypair::generate();
        let ek_bytes = kp.encapsulation_key_bytes();
        assert_eq!(ek_bytes.len(), ML_KEM_768_EK_LEN);

        let enc = encapsulate(&ek_bytes).unwrap();
        assert_eq!(enc.ciphertext.len(), ML_KEM_768_CT_LEN);

        let dec_ss = kp.decapsulate(&enc.ciphertext).unwrap();
        assert_eq!(enc.shared_secret, dec_ss);

        // Directional session keys match across client & server and differ by direction
        let ctx = b"site=acme;env=production;session=s1";
        let salt = Some(b"nonce-123".as_slice());
        let client_keys = derive_session_keys(&enc.shared_secret, ctx, salt);
        let server_keys = derive_session_keys(&dec_ss, ctx, salt);
        assert_eq!(client_keys, server_keys);
        assert_ne!(client_keys.client_to_server, client_keys.server_to_client);

        // Different context yields different key
        let other_key = derive_session_key(&dec_ss, b"other-context", salt);
        assert_ne!(other_key, derive_session_key(&dec_ss, ctx, salt));
    }

    #[test]
    fn ml_kem_768_seed_reproducibility_and_validation() {
        let seed = [0x55u8; ML_KEM_768_SEED_LEN];
        let kp1 = MlKem768Keypair::from_seed(seed);
        let kp2 = MlKem768Keypair::from_seed(seed);
        assert_eq!(kp1.encapsulation_key_bytes(), kp2.encapsulation_key_bytes());
        assert_eq!(kp1.seed_bytes(), Some(seed));

        assert!(encapsulate(&[0u8; 10]).is_err());
        assert!(kp1.decapsulate(&[0u8; 10]).is_err());

        // Debug redaction check
        assert!(!format!("{kp1:?}").contains("85, 85"));
    }

    #[test]
    fn seal_and_open_envelope_roundtrip_and_tamper_rejection() {
        let seed = [0x33u8; ML_KEM_768_SEED_LEN];
        let kp = MlKem768Keypair::from_seed(seed);
        let ek = kp.encapsulation_key_bytes();

        let aad = b"channel:aesir->squad:v1";
        // Multi-block plaintext (> 64 bytes) to exercise SHA3-256 CTR counter increments
        let plaintext = b"ephemeral-session-key-material-0123456789abcdefghijklmnopqrstuvwxyz-extra-block-bytes!";

        let env = seal_envelope(&ek, aad, plaintext).unwrap();
        assert_eq!(env.alg, ALG_PQ_ENVELOPE);
        assert_eq!(hex::decode(&env.kem_ciphertext_hex).unwrap().len(), ML_KEM_768_CT_LEN);
        assert_eq!(hex::decode(&env.nonce_hex).unwrap().len(), PQ_NONCE_LEN);
        assert_eq!(hex::decode(&env.mac_hex).unwrap().len(), PQ_MAC_LEN);

        let opened = open_envelope(&seed, aad, &env).unwrap();
        assert_eq!(opened, plaintext);
        assert_eq!(kp.open_envelope(aad, &env).unwrap(), plaintext);

        // Wrong AAD fails authentication
        assert!(open_envelope(&seed, b"wrong-aad", &env).is_err());

        // Wrong recipient seed fails authentication
        let wrong_seed = [0x44u8; ML_KEM_768_SEED_LEN];
        assert!(open_envelope(&wrong_seed, aad, &env).is_err());

        // Tampered ciphertext fails authentication
        let mut bad_ct = env.clone();
        let mut ct_bytes = hex::decode(&bad_ct.ciphertext_hex).unwrap();
        ct_bytes[0] ^= 0x01;
        bad_ct.ciphertext_hex = hex::encode(&ct_bytes);
        assert!(open_envelope(&seed, aad, &bad_ct).is_err());

        // Tampered KEM ciphertext fails authentication
        let mut bad_kem = env.clone();
        let mut kem_bytes = hex::decode(&bad_kem.kem_ciphertext_hex).unwrap();
        kem_bytes[0] ^= 0x80;
        bad_kem.kem_ciphertext_hex = hex::encode(&kem_bytes);
        assert!(open_envelope(&seed, aad, &bad_kem).is_err());

        // Tampered MAC fails authentication
        let mut bad_mac = env.clone();
        let mut mac_bytes = hex::decode(&bad_mac.mac_hex).unwrap();
        mac_bytes[31] ^= 0xff;
        bad_mac.mac_hex = hex::encode(&mac_bytes);
        assert!(open_envelope(&seed, aad, &bad_mac).is_err());

        // Tampered alg fails closed
        let mut bad_alg = env.clone();
        bad_alg.alg = "rsa-oaep".to_string();
        assert!(open_envelope(&seed, aad, &bad_alg).is_err());
    }

    #[test]
    fn seal_and_open_channel_payload_roundtrip_and_tamper_rejection() {
        let session_key = [0x7au8; 32];
        let channel_id = "ch_a1b2c3d4";
        let plaintext = b"{\"op\":\"sync_state\",\"items\":[1,2,3,4,5,6,7,8,9,10],\"pad\":\"multi-block-ctr-check\"}";

        assert_eq!(
            direct_channel_aad(channel_id, 42),
            b"gnode-direct-channel-v1|ch_a1b2c3d4|42"
        );

        let frame = seal_channel_payload(&session_key, channel_id, 42, plaintext);
        assert_eq!(frame.alg, ALG_PQ_CHANNEL_FRAME);
        assert_eq!(frame.seq, 42);
        assert_eq!(hex::decode(&frame.nonce_hex).unwrap().len(), PQ_NONCE_LEN);
        assert_eq!(hex::decode(&frame.mac_hex).unwrap().len(), PQ_MAC_LEN);

        // Exact match opens cleanly
        let opened = open_channel_payload(&session_key, channel_id, 42, &frame).unwrap();
        assert_eq!(opened, plaintext);

        // Two seals of the same plaintext produce distinct nonces and ciphertexts
        let frame2 = seal_channel_payload(&session_key, channel_id, 42, plaintext);
        assert_ne!(frame.nonce_hex, frame2.nonce_hex);
        assert_ne!(frame.ciphertext_hex, frame2.ciphertext_hex);

        // Wrong expected_seq rejected
        assert!(open_channel_payload(&session_key, channel_id, 43, &frame).is_err());

        // Forged frame.seq matching expected_seq still fails MAC (AAD mismatch)
        let mut forged_seq = frame.clone();
        forged_seq.seq = 43;
        assert!(open_channel_payload(&session_key, channel_id, 43, &forged_seq).is_err());

        // Wrong channel_id rejected
        assert!(open_channel_payload(&session_key, "ch_other", 42, &frame).is_err());

        // Wrong session_key rejected
        let wrong_key = [0x7bu8; 32];
        assert!(open_channel_payload(&wrong_key, channel_id, 42, &frame).is_err());

        // Tampered ciphertext rejected
        let mut bad_ct = frame.clone();
        let mut ct_bytes = hex::decode(&bad_ct.ciphertext_hex).unwrap();
        ct_bytes[5] ^= 0x40;
        bad_ct.ciphertext_hex = hex::encode(&ct_bytes);
        assert!(open_channel_payload(&session_key, channel_id, 42, &bad_ct).is_err());

        // Tampered nonce rejected
        let mut bad_nonce = frame.clone();
        let mut nonce_bytes = hex::decode(&bad_nonce.nonce_hex).unwrap();
        nonce_bytes[0] ^= 0x01;
        bad_nonce.nonce_hex = hex::encode(&nonce_bytes);
        assert!(open_channel_payload(&session_key, channel_id, 42, &bad_nonce).is_err());

        // Tampered MAC rejected
        let mut bad_mac = frame.clone();
        let mut mac_bytes = hex::decode(&bad_mac.mac_hex).unwrap();
        mac_bytes[0] ^= 0x01;
        bad_mac.mac_hex = hex::encode(&mac_bytes);
        assert!(open_channel_payload(&session_key, channel_id, 42, &bad_mac).is_err());

        // Empty plaintext round-trips cleanly
        let empty_frame = seal_channel_payload(&session_key, channel_id, 0, b"");
        assert_eq!(
            open_channel_payload(&session_key, channel_id, 0, &empty_frame).unwrap(),
            b""
        );
    }
}
