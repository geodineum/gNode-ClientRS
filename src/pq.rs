//! Post-quantum ML-KEM-768 (FIPS 203) key encapsulation and SHA3-256 session
//! key derivation helpers.

use std::fmt;

use ml_kem::{
    array::Array, Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem,
    Key, KeyExport, MlKem768, Seed,
};
use sha3::{Digest, Sha3_256};

use crate::error::{GNodeError, Result};

/// ML-KEM-768 encapsulation (public) key length in bytes (FIPS 203).
pub const ML_KEM_768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length in bytes (FIPS 203).
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// ML-KEM-768 shared secret length in bytes (FIPS 203).
pub const ML_KEM_768_SS_LEN: usize = 32;
/// ML-KEM-768 seed length in bytes (`d || z`, 64 bytes).
pub const ML_KEM_768_SEED_LEN: usize = 64;

const KDF_DOMAIN_PREFIX: &[u8] = b"gnode-pq-v1\0";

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
}
