//! Hybrid post-quantum `ssh-mldsa44-ed25519` keys.
//!
//! This is the composite ML-DSA-44 + Ed25519 signature algorithm enabled by default
//! in OpenSSH 10.6 and specified in draft-ietf-sshm-composite-sigs. The wire formats
//! follow OpenSSH's `ssh-mldsa-eddsa.c`:
//!
//! * public key blob: `string "ssh-mldsa44-ed25519"`, `string pk` where
//!   `pk = mldsa44_pk (1312 bytes) || ed25519_pk (32 bytes)`
//! * agent / private key body: `string "ssh-mldsa44-ed25519"`, `string pk`, `string sk`
//!   where `sk = mldsa44_seed (32 bytes) || ed25519_seed (32 bytes)`
//! * signature blob: `string "ssh-mldsa44-ed25519"`, `string sig` where
//!   `sig = mldsa44_sig (2420 bytes) || ed25519_sig (64 bytes)`
//!
//! Both components sign `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)` with an
//! empty `ctx`; ML-DSA additionally uses `Label` as its FIPS 204 context string.

use crate::wire::read_string;
use crate::{Error, Result};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, TryRngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// SSH algorithm name.
pub const ALGORITHM: &str = "ssh-mldsa44-ed25519";

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

const MLDSA44_PK_LEN: usize = 1312;
const MLDSA44_SIG_LEN: usize = 2420;
const ED25519_PK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
const SEED_LEN: usize = 32;

/// Length of the composite public key (ML-DSA-44 public key followed by Ed25519 public key).
pub const PUBLIC_KEY_LEN: usize = MLDSA44_PK_LEN + ED25519_PK_LEN;
/// Length of the composite private key (two 32-byte seeds).
pub const PRIVATE_KEY_LEN: usize = 2 * SEED_LEN;
/// Length of the composite signature.
pub const SIGNATURE_LEN: usize = MLDSA44_SIG_LEN + ED25519_SIG_LEN;

/// An `ssh-mldsa44-ed25519` keypair, stored as its two seeds.
#[derive(Clone)]
pub struct MlDsa44Ed25519Keypair {
    seeds: Zeroizing<[u8; PRIVATE_KEY_LEN]>,
    public: Vec<u8>,
}

impl std::fmt::Debug for MlDsa44Ed25519Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa44Ed25519Keypair")
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

impl MlDsa44Ed25519Keypair {
    /// Generate a fresh keypair from the OS random number generator.
    pub fn generate() -> Result<Self> {
        let mut seeds = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        OsRng
            .try_fill_bytes(seeds.as_mut())
            .map_err(|e| Error::Crypto(format!("Failed to get randomness: {}", e)))?;
        Ok(Self::from_seeds(&seeds))
    }

    /// Derive the keypair from `mldsa_seed || ed25519_seed`
    /// (ML-DSA.KeyGen_internal, FIPS 204 §6.1, and RFC 8032 §5.1.5).
    pub fn from_seeds(seeds: &[u8; PRIVATE_KEY_LEN]) -> Self {
        let mldsa = mldsa_signing_key(seeds);
        let ed = ed25519_signing_key(seeds);

        let mut public = Vec::with_capacity(PUBLIC_KEY_LEN);
        public.extend_from_slice(&mldsa.expanded_key().verifying_key().encode());
        public.extend_from_slice(ed.verifying_key().as_bytes());

        Self {
            seeds: Zeroizing::new(*seeds),
            public,
        }
    }

    /// Build a keypair from the raw public and private key strings, checking that
    /// the public key matches the one derived from the seeds.
    pub fn from_parts(public: &[u8], private: &[u8]) -> Result<Self> {
        if public.len() != PUBLIC_KEY_LEN {
            return Err(Error::Config(format!(
                "Invalid {} public key length: {} (expected {})",
                ALGORITHM,
                public.len(),
                PUBLIC_KEY_LEN
            )));
        }
        let seeds: &[u8; PRIVATE_KEY_LEN] = private.try_into().map_err(|_| {
            Error::Config(format!(
                "Invalid {} private key length: {} (expected {})",
                ALGORITHM,
                private.len(),
                PRIVATE_KEY_LEN
            ))
        })?;
        let key = Self::from_seeds(seeds);
        if key.public != public {
            return Err(Error::Config(format!(
                "{} public key does not match private key",
                ALGORITHM
            )));
        }
        Ok(key)
    }

    /// Parse the agent / private key body (`string alg, string pk, string sk`).
    pub fn from_wire(data: &[u8]) -> Result<Self> {
        let mut offset = 0;
        let alg = read_string(data, &mut offset)
            .ok_or_else(|| Error::Config("Failed to read key type".into()))?;
        if alg != ALGORITHM.as_bytes() {
            return Err(Error::Config(format!(
                "Key type mismatch: expected {}, found {}",
                ALGORITHM,
                String::from_utf8_lossy(&alg)
            )));
        }
        let public = read_string(data, &mut offset)
            .ok_or_else(|| Error::Config(format!("Failed to read {} public key", ALGORITHM)))?;
        let private =
            Zeroizing::new(read_string(data, &mut offset).ok_or_else(|| {
                Error::Config(format!("Failed to read {} private key", ALGORITHM))
            })?);
        Self::from_parts(&public, &private)
    }

    /// Raw composite public key (1344 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Raw composite private key (two seeds, 64 bytes).
    pub fn private_key(&self) -> &[u8] {
        self.seeds.as_ref()
    }

    /// SSH public key blob (`string alg, string pk`).
    pub fn public_key_blob(&self) -> Vec<u8> {
        public_key_blob(&self.public)
    }

    /// Agent / private key body (`string alg, string pk, string sk`).
    pub fn to_wire(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            12 + ALGORITHM.len() + PUBLIC_KEY_LEN + PRIVATE_KEY_LEN,
        ));
        write_string(&mut out, ALGORITHM.as_bytes());
        write_string(&mut out, &self.public);
        write_string(&mut out, self.seeds.as_ref());
        out
    }

    /// Sign `message`, returning an SSH signature blob (`string alg, string sig`).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let m_prime = composite_m_prime(message);

        // Hedged ML-DSA signing (FIPS 204 Algorithm 2) with ctx = Label, the same
        // as OpenSSH. The external-mu framing `0 || len(ctx) || ctx || M'` is the
        // FIPS 204 encoding of a pure ML-DSA message with a context string.
        let mut rnd = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(rnd.as_mut())
            .map_err(|e| Error::Crypto(format!("Failed to get randomness: {}", e)))?;
        let mldsa = mldsa_signing_key(&self.seeds);
        let header = [0u8, COMPOSITE_LABEL.len() as u8];
        let mldsa_sig = mldsa
            .expanded_key()
            .sign_internal(&[&header, COMPOSITE_LABEL, &m_prime], &(*rnd).into());

        let ed = ed25519_signing_key(&self.seeds);
        let ed_sig = ed25519_dalek::Signer::sign(&ed, &m_prime);

        let mut sig = Vec::with_capacity(SIGNATURE_LEN);
        sig.extend_from_slice(&mldsa_sig.encode());
        sig.extend_from_slice(&ed_sig.to_bytes());
        debug_assert_eq!(sig.len(), SIGNATURE_LEN);

        let mut blob = Vec::with_capacity(8 + ALGORITHM.len() + SIGNATURE_LEN);
        write_string(&mut blob, ALGORITHM.as_bytes());
        write_string(&mut blob, &sig);
        Ok(blob)
    }
}

/// Build an SSH public key blob from a raw composite public key.
pub fn public_key_blob(public: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(8 + ALGORITHM.len() + public.len());
    write_string(&mut blob, ALGORITHM.as_bytes());
    write_string(&mut blob, public);
    blob
}

/// Verify an SSH signature blob against a raw composite public key.
/// Both the ML-DSA-44 and the Ed25519 component must be valid.
pub fn verify(public: &[u8], message: &[u8], signature_blob: &[u8]) -> bool {
    let mut offset = 0;
    let Some(alg) = read_string(signature_blob, &mut offset) else {
        return false;
    };
    let Some(sig) = read_string(signature_blob, &mut offset) else {
        return false;
    };
    if alg != ALGORITHM.as_bytes()
        || offset != signature_blob.len()
        || sig.len() != SIGNATURE_LEN
        || public.len() != PUBLIC_KEY_LEN
    {
        return false;
    }

    let m_prime = composite_m_prime(message);

    let Ok(vk_enc) = EncodedVerifyingKey::<MlDsa44>::try_from(&public[..MLDSA44_PK_LEN]) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&vk_enc);
    let Ok(sig_enc) = EncodedSignature::<MlDsa44>::try_from(&sig[..MLDSA44_SIG_LEN]) else {
        return false;
    };
    let Some(mldsa_sig) = Signature::<MlDsa44>::decode(&sig_enc) else {
        return false;
    };
    if !vk.verify_with_context(&m_prime, COMPOSITE_LABEL, &mldsa_sig) {
        return false;
    }

    let Ok(ed_pk) = <[u8; ED25519_PK_LEN]>::try_from(&public[MLDSA44_PK_LEN..]) else {
        return false;
    };
    let Ok(ed_vk) = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk) else {
        return false;
    };
    let Ok(ed_sig) = ed25519_dalek::Signature::from_slice(&sig[MLDSA44_SIG_LEN..]) else {
        return false;
    };
    ed_vk.verify_strict(&m_prime, &ed_sig).is_ok()
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)` with an empty ctx.
fn composite_m_prime(message: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + 64);
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(0);
    m.extend_from_slice(&Sha512::digest(message));
    m
}

fn mldsa_signing_key(seeds: &[u8; PRIVATE_KEY_LEN]) -> SigningKey<MlDsa44> {
    let mut seed = ml_dsa::Seed::default();
    seed.copy_from_slice(&seeds[..SEED_LEN]);
    let key = SigningKey::<MlDsa44>::from_seed(&seed);
    zeroize::Zeroize::zeroize(seed.as_mut_slice());
    key
}

fn ed25519_signing_key(seeds: &[u8; PRIVATE_KEY_LEN]) -> ed25519_dalek::SigningKey {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(&seeds[SEED_LEN..]);
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

fn write_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}
