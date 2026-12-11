use crate::mldsa::MlDsa44Ed25519Keypair;
use crate::openssh_v1;
use crate::{Error, Result};
use rssh_types::KeyType;
use ssh_encoding::{Decode, Encode};
use ssh_key::rand_core::OsRng;
use ssh_key::{
    Algorithm, EcdsaCurve, LineEnding,
    private::{EcdsaKeypair, Ed25519Keypair, KeypairData, PrivateKey, RsaKeypair},
};
use zeroize::Zeroizing;

const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;
const DEFAULT_BCRYPT_ROUNDS: u32 = 16;
const MIN_BCRYPT_ROUNDS: u32 = 14;
const MAX_BCRYPT_ROUNDS: u32 = 22;

/// Wrapper for SSH private key
pub struct SshPrivateKey {
    inner: Inner,
}

// Keys are short-lived and few, so the size difference between variants does not matter.
#[allow(clippy::large_enum_variant)]
enum Inner {
    /// Key types supported by the `ssh-key` crate (Ed25519, RSA, ECDSA).
    Standard(PrivateKey),
    /// Hybrid post-quantum `ssh-mldsa44-ed25519` key.
    MlDsa44Ed25519 {
        key: MlDsa44Ed25519Keypair,
        comment: String,
    },
}

impl SshPrivateKey {
    /// Parse an OpenSSH private key from openssh-key-v1 format
    pub fn from_openssh(data: &[u8], passphrase: Option<&str>) -> Result<Self> {
        // Key types ssh-key does not know are handled by our own container parser.
        if let Ok(container) = openssh_v1::Container::parse(data)
            && container.algorithm().as_deref() == Some(crate::mldsa::ALGORITHM)
        {
            return Self::mldsa_from_container(&container, passphrase);
        }

        let s = std::str::from_utf8(data)
            .map_err(|e| Error::Config(format!("Invalid UTF-8 in key: {}", e)))?;

        let inner = if let Some(pass) = passphrase {
            PrivateKey::from_openssh(s)
                .map_err(|_| Error::BadKeyPassword)?
                .decrypt(pass.as_bytes())
                .map_err(|_| Error::BadKeyPassword)?
        } else {
            PrivateKey::from_openssh(s)
                .map_err(|e| Error::Config(format!("Failed to parse key: {}", e)))?
        };

        Self::from_ssh_key(inner)
    }

    /// Wrap an `ssh-key` private key, validating its type and parameters.
    fn from_ssh_key(inner: PrivateKey) -> Result<Self> {
        match inner.key_data() {
            KeypairData::Ed25519(_) => {
                // Ed25519 is always valid
            }
            KeypairData::Ecdsa(_) => {
                // NIST P-256/384/521 are all accepted
            }
            KeypairData::Rsa(rsa) => {
                // RSA validation - check approximate size
                let byte_len = rsa.public.n.as_bytes().len();
                let approx_bits = byte_len * 8;
                // Allow some tolerance for the actual modulus size
                if approx_bits < (MIN_RSA_BITS - 8) {
                    return Err(Error::RsaTooSmall);
                }
                if approx_bits > (MAX_RSA_BITS + 8) {
                    return Err(Error::RsaTooLarge);
                }
            }
            _ => {
                return Err(Error::Unsupported);
            }
        }

        Ok(SshPrivateKey {
            inner: Inner::Standard(inner),
        })
    }

    fn mldsa_from_container(
        container: &openssh_v1::Container,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        if !container.is_encrypted() && passphrase.is_some() {
            // Mirror ssh-key: a passphrase for an unencrypted key is not an error.
        }
        let section = container.decrypt(passphrase)?;
        let mut off = 0;
        let read = |off: &mut usize| crate::wire::read_string(&section, off);
        let alg = read(&mut off).ok_or_else(|| Error::Config("Truncated private key".into()))?;
        if alg != crate::mldsa::ALGORITHM.as_bytes() {
            return Err(Error::Config("Private key type does not match public key".into()));
        }
        let public = read(&mut off).ok_or_else(|| Error::Config("Truncated private key".into()))?;
        let private = Zeroizing::new(
            read(&mut off).ok_or_else(|| Error::Config("Truncated private key".into()))?,
        );
        let comment = read(&mut off).unwrap_or_default();
        let key = MlDsa44Ed25519Keypair::from_parts(&public, &private)?;
        if key.public_key_blob() != container.public_key_blob {
            return Err(Error::Config("Private key does not match public key".into()));
        }
        Ok(SshPrivateKey {
            inner: Inner::MlDsa44Ed25519 {
                key,
                comment: String::from_utf8_lossy(&comment).into_owned(),
            },
        })
    }

    /// Serialize to OpenSSH format with optional passphrase
    pub fn to_openssh(&self, passphrase: Option<&str>, _rounds: Option<u32>) -> Result<Vec<u8>> {
        let rounds = _rounds.unwrap_or(DEFAULT_BCRYPT_ROUNDS);
        if !(MIN_BCRYPT_ROUNDS..=MAX_BCRYPT_ROUNDS).contains(&rounds) {
            return Err(Error::Config(format!(
                "bcrypt rounds must be between {} and {}",
                MIN_BCRYPT_ROUNDS, MAX_BCRYPT_ROUNDS
            )));
        }
        if passphrase.is_some_and(str::is_empty) {
            return Err(Error::Config("Empty passphrase not allowed".into()));
        }

        let inner = match &self.inner {
            Inner::Standard(inner) => inner,
            Inner::MlDsa44Ed25519 { key, comment } => {
                let body = key.to_wire();
                return openssh_v1::encode(&key.public_key_blob(), &body, comment, passphrase, rounds)
                    .map(|pem| pem.to_vec());
            }
        };

        if let Some(pass) = passphrase {
            // Clone and encrypt the key
            let key = inner.clone();
            let encrypted = key
                .encrypt(&mut OsRng, pass.as_bytes())
                .map_err(|e| Error::Crypto(e.to_string()))?;

            encrypted
                .to_openssh(LineEnding::LF)
                .map_err(|e| Error::Crypto(e.to_string()))
                .map(|s| s.as_bytes().to_vec())
        } else {
            inner
                .to_openssh(LineEnding::LF)
                .map_err(|e| Error::Crypto(e.to_string()))
                .map(|s| s.as_bytes().to_vec())
        }
    }

    /// Get the public key bytes
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match &self.inner {
            Inner::Standard(inner) => inner.public_key().to_bytes().unwrap_or_default(),
            Inner::MlDsa44Ed25519 { key, .. } => key.public_key_blob(),
        }
    }

    /// Public key in `authorized_keys` format (`<alg> <base64>`), without comment.
    pub fn public_key_openssh(&self) -> Result<String> {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        let key_type = self.key_type()?;
        Ok(format!(
            "{} {}",
            key_type.ssh_name(),
            BASE64.encode(self.public_key_bytes())
        ))
    }

    /// Convert to wire format for signing operations
    pub fn to_wire_format(&self) -> Result<Vec<u8>> {
        match &self.inner {
            Inner::Standard(key) => standard_to_wire_format(key),
            Inner::MlDsa44Ed25519 { key, .. } => Ok(key.to_wire().to_vec()),
        }
    }

    /// Parse the agent protocol key encoding produced by [`Self::to_wire_format`]
    /// (the body of SSH_AGENTC_ADD_IDENTITY) for ECDSA and ML-DSA keys.
    pub fn from_wire_format(wire_data: &[u8]) -> Result<Self> {
        let mut off = 0;
        let alg = crate::wire::read_string(wire_data, &mut off)
            .ok_or_else(|| Error::Config("Failed to read key type from wire data".into()))?;
        match KeyType::from_ssh_name(&String::from_utf8_lossy(&alg)) {
            Some(KeyType::MlDsa44Ed25519) => Ok(SshPrivateKey {
                inner: Inner::MlDsa44Ed25519 {
                    key: MlDsa44Ed25519Keypair::from_wire(wire_data)?,
                    comment: String::new(),
                },
            }),
            Some(KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::EcdsaP521) => {
                let key_data = KeypairData::decode(&mut &wire_data[..])
                    .map_err(|e| Error::Config(format!("Invalid ECDSA key: {}", e)))?;
                let key = PrivateKey::new(key_data, "")
                    .map_err(|e| Error::Config(format!("Invalid ECDSA key: {}", e)))?;
                // Reject keys whose public point does not match the private scalar.
                let probe = b"rssh-agent ecdsa keypair check";
                let sig: ssh_key::Signature = signature::Signer::try_sign(&key, probe)
                    .map_err(|e| Error::Config(format!("Invalid ECDSA key: {}", e)))?;
                signature::Verifier::verify(key.public_key(), probe, &sig).map_err(|_| {
                    Error::Config("ECDSA public key does not match private key".into())
                })?;
                Self::from_ssh_key(key)
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// Sign `data` and return an SSH signature blob (`string alg, string sig`).
    /// Used for key types the daemon does not sign natively (ECDSA, ML-DSA).
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            Inner::MlDsa44Ed25519 { key, .. } => key.sign(data),
            Inner::Standard(key) => {
                let sig: ssh_key::Signature = signature::Signer::try_sign(key, data)
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                encode_to_vec(&sig)
                    .map_err(|e| Error::Crypto(format!("Failed to encode signature: {}", e)))
            }
        }
    }

    /// Get the key type
    pub fn key_type(&self) -> Result<KeyType> {
        match &self.inner {
            Inner::MlDsa44Ed25519 { .. } => Ok(KeyType::MlDsa44Ed25519),
            Inner::Standard(key) => match key.algorithm() {
                Algorithm::Ed25519 => Ok(KeyType::Ed25519),
                Algorithm::Rsa { .. } => Ok(KeyType::Rsa),
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                } => Ok(KeyType::EcdsaP256),
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                } => Ok(KeyType::EcdsaP384),
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP521,
                } => Ok(KeyType::EcdsaP521),
                _ => Err(Error::Unsupported),
            },
        }
    }

    /// Check if this is an Ed25519 key
    pub fn is_ed25519(&self) -> bool {
        matches!(&self.inner, Inner::Standard(k) if matches!(k.key_data(), KeypairData::Ed25519(_)))
    }

    /// Check if this is an RSA key
    pub fn is_rsa(&self) -> bool {
        matches!(&self.inner, Inner::Standard(k) if matches!(k.key_data(), KeypairData::Rsa(_)))
    }

    /// Get RSA key size in bits (returns None for non-RSA keys)
    pub fn rsa_bits(&self) -> Option<usize> {
        if let Inner::Standard(key) = &self.inner
            && let KeypairData::Rsa(rsa) = key.key_data()
        {
            // RSA key size is the bit length of the modulus
            // We need to use the actual bit length, not byte length * 8
            let bytes = rsa.public.n.as_bytes();
            if bytes.is_empty() {
                return Some(0);
            }

            // Calculate actual bit length
            let bits = bytes.len() * 8;
            // Subtract leading zero bits from the first byte
            let leading_zeros = bytes[0].leading_zeros() as usize;
            Some(bits - leading_zeros)
        } else {
            None
        }
    }

    /// Generate a new key of the given type. `rsa_bits` is only used for RSA.
    pub fn generate(key_type: KeyType, rsa_bits: Option<usize>) -> Result<Self> {
        match key_type {
            KeyType::Ed25519 => Self::generate_ed25519(),
            KeyType::Rsa => Self::generate_rsa(rsa_bits.unwrap_or(MIN_RSA_BITS)),
            KeyType::EcdsaP256 => Self::generate_ecdsa(EcdsaCurve::NistP256),
            KeyType::EcdsaP384 => Self::generate_ecdsa(EcdsaCurve::NistP384),
            KeyType::EcdsaP521 => Self::generate_ecdsa(EcdsaCurve::NistP521),
            KeyType::MlDsa44Ed25519 => Self::generate_mldsa44_ed25519(),
        }
    }

    /// Generate a new Ed25519 key
    pub fn generate_ed25519() -> Result<Self> {
        let keypair = Ed25519Keypair::random(&mut OsRng);
        Self::from_keypair_data(KeypairData::Ed25519(keypair))
    }

    /// Generate a new ECDSA key on the given NIST curve
    pub fn generate_ecdsa(curve: EcdsaCurve) -> Result<Self> {
        let keypair =
            EcdsaKeypair::random(&mut OsRng, curve).map_err(|e| Error::Crypto(e.to_string()))?;
        Self::from_keypair_data(KeypairData::Ecdsa(keypair))
    }

    /// Generate a new hybrid post-quantum `ssh-mldsa44-ed25519` key
    pub fn generate_mldsa44_ed25519() -> Result<Self> {
        Ok(SshPrivateKey {
            inner: Inner::MlDsa44Ed25519 {
                key: MlDsa44Ed25519Keypair::generate()?,
                comment: String::new(),
            },
        })
    }

    /// Generate a new RSA key
    pub fn generate_rsa(bits: usize) -> Result<Self> {
        if bits < MIN_RSA_BITS {
            return Err(Error::RsaTooSmall);
        }
        if bits > MAX_RSA_BITS {
            return Err(Error::RsaTooLarge);
        }

        let keypair =
            RsaKeypair::random(&mut OsRng, bits).map_err(|e| Error::Crypto(e.to_string()))?;
        Self::from_keypair_data(KeypairData::Rsa(keypair))
    }

    fn from_keypair_data(key_data: KeypairData) -> Result<Self> {
        // Create PrivateKey with the keypair data
        // The API requires specifying a comment
        let inner =
            PrivateKey::new(key_data, "".to_string()).map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(SshPrivateKey {
            inner: Inner::Standard(inner),
        })
    }
}

fn encode_to_vec(value: &impl Encode) -> std::result::Result<Vec<u8>, ssh_encoding::Error> {
    let mut out = Vec::with_capacity(value.encoded_len()?);
    value.encode(&mut out)?;
    Ok(out)
}

/// Agent protocol encoding of an `ssh-key` private key.
fn standard_to_wire_format(key: &PrivateKey) -> Result<Vec<u8>> {
    let mut wire_data = Vec::new();

    // Helper function to write length-prefixed strings (wire format)
    let write_string = |buf: &mut Vec<u8>, data: &[u8]| {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(data);
    };

    match key.algorithm() {
        ssh_key::Algorithm::Ed25519 => {
            // Write key type
            write_string(&mut wire_data, b"ssh-ed25519");

            // Get the Ed25519 keypair directly to access raw key material
            let ed25519_keypair = match key.key_data().ed25519() {
                Some(keypair) => keypair,
                None => {
                    return Err(Error::Internal(
                        "Failed to get Ed25519 key data".to_string(),
                    ));
                }
            };

            // Get raw public key bytes (32 bytes) by extracting from the SSH public key
            let public_key_wire = key.public_key().to_bytes().map_err(|e| {
                Error::Internal(format!("Failed to get public key bytes: {}", e))
            })?;

            // SSH Ed25519 public key format: 4-byte length + "ssh-ed25519" + 4-byte length + 32-byte key
            // Extract the raw 32 bytes from the end
            if public_key_wire.len() < 32 {
                return Err(Error::Internal(
                    "Invalid Ed25519 public key format".to_string(),
                ));
            }
            let raw_public = &public_key_wire[public_key_wire.len() - 32..];
            write_string(&mut wire_data, raw_public);

            // Get the private key (32 bytes) and combine with public (32 bytes) = 64 bytes total
            let private_bytes = ed25519_keypair.private.to_bytes();

            // Ed25519 wire format expects 64 bytes: private (32) + public (32)
            let mut combined_private = Vec::with_capacity(64);
            combined_private.extend_from_slice(&private_bytes);
            combined_private.extend_from_slice(raw_public);

            write_string(&mut wire_data, &combined_private);
        }
        ssh_key::Algorithm::Rsa { .. } => {
            // Write key type
            write_string(&mut wire_data, b"ssh-rsa");

            // Get RSA key components
            let rsa_keypair = match key.key_data().rsa() {
                Some(keypair) => keypair,
                None => return Err(Error::Internal("Failed to get RSA key data".to_string())),
            };

            // Write RSA components in the order expected by signing code
            // n (modulus)
            write_string(&mut wire_data, rsa_keypair.public.n.as_bytes());
            // e (public exponent)
            write_string(&mut wire_data, rsa_keypair.public.e.as_bytes());
            // d (private exponent)
            write_string(&mut wire_data, rsa_keypair.private.d.as_bytes());
            // iqmp (inverse of q mod p)
            write_string(&mut wire_data, rsa_keypair.private.iqmp.as_bytes());
            // p (first prime)
            write_string(&mut wire_data, rsa_keypair.private.p.as_bytes());
            // q (second prime)
            write_string(&mut wire_data, rsa_keypair.private.q.as_bytes());
        }
        ssh_key::Algorithm::Ecdsa { .. } => {
            // The agent protocol encoding of an ECDSA key (string alg, string curve,
            // string Q, mpint d) is exactly ssh-key's keypair encoding.
            return encode_to_vec(key.key_data())
                .map_err(|e| Error::Internal(format!("Failed to encode ECDSA key: {}", e)));
        }
        _ => {
            return Err(Error::Internal(format!(
                "Unsupported algorithm: {:?}",
                key.algorithm()
            )));
        }
    }


    Ok(wire_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_ed25519() {
        let key = SshPrivateKey::generate_ed25519().unwrap();
        assert!(key.is_ed25519());
        assert!(!key.is_rsa());
        assert_eq!(key.key_type().unwrap(), KeyType::Ed25519);
    }

    #[test]
    fn test_generate_rsa() {
        let key = SshPrivateKey::generate_rsa(2048).unwrap();
        assert!(!key.is_ed25519());
        assert!(key.is_rsa());
        // RSA key size might be slightly different than requested
        let bits = key.rsa_bits().unwrap();
        assert!(bits >= 2048 && bits <= 2056);
    }

    #[test]
    fn test_rsa_size_validation() {
        // Too small
        let result = SshPrivateKey::generate_rsa(1024);
        assert!(matches!(result, Err(Error::RsaTooSmall)));

        // Too large
        let result = SshPrivateKey::generate_rsa(16384);
        assert!(matches!(result, Err(Error::RsaTooLarge)));

        // Valid sizes - only test 2048 bit for speed
        assert!(SshPrivateKey::generate_rsa(2048).is_ok());
        // Skip larger sizes in tests to avoid hanging
        // assert!(SshPrivateKey::generate_rsa(3072).is_ok());
        // assert!(SshPrivateKey::generate_rsa(4096).is_ok());
    }

    #[test]
    fn test_openssh_roundtrip_no_passphrase() {
        let key1 = SshPrivateKey::generate_ed25519().unwrap();
        let openssh_data = key1.to_openssh(None, None).unwrap();

        let key2 = SshPrivateKey::from_openssh(&openssh_data, None).unwrap();
        assert!(key2.is_ed25519());

        // Public keys should match
        assert_eq!(key1.public_key_bytes(), key2.public_key_bytes());
    }

    #[test]
    fn test_openssh_roundtrip_with_passphrase() {
        let key1 = SshPrivateKey::generate_rsa(2048).unwrap();
        let passphrase = "test_passphrase_123";
        let openssh_data = key1.to_openssh(Some(passphrase), Some(16)).unwrap();

        // Should fail with wrong passphrase
        let result = SshPrivateKey::from_openssh(&openssh_data, Some("wrong"));
        assert!(matches!(result, Err(Error::BadKeyPassword)));

        // Should succeed with correct passphrase
        let key2 = SshPrivateKey::from_openssh(&openssh_data, Some(passphrase)).unwrap();
        assert!(key2.is_rsa());
        assert_eq!(key1.public_key_bytes(), key2.public_key_bytes());
    }

    #[test]
    fn test_empty_passphrase_rejected() {
        let key = SshPrivateKey::generate_ed25519().unwrap();
        let result = key.to_openssh(Some(""), None);
        assert!(matches!(result, Err(Error::Config(_))));
    }
}
