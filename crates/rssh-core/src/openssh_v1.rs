//! Minimal `openssh-key-v1` private key container.
//!
//! `ssh-key` 0.6 cannot represent algorithms whose names have no `@domain` suffix
//! unless it knows them, so key types it does not support (currently
//! `ssh-mldsa44-ed25519`) are read and written here. The container layout is the one
//! described in OpenSSH's `PROTOCOL.key`; encryption uses the same bcrypt-pbkdf KDF and
//! ciphers as OpenSSH (`aes256-ctr` when writing).

use crate::wire::read_string;
use crate::{Error, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ssh_key::rand_core::{OsRng, RngCore};
use ssh_key::{Cipher, Kdf};
use zeroize::Zeroizing;

const AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
const PEM_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const PEM_LINE_WIDTH: usize = 70;
const DEFAULT_CIPHER: &str = "aes256-ctr";
const SALT_LEN: usize = 16;

/// Outer, unencrypted part of an `openssh-key-v1` file.
pub struct Container {
    pub cipher: Cipher,
    pub kdf: Kdf,
    pub public_key_blob: Vec<u8>,
    encrypted_section: Vec<u8>,
}

impl Container {
    /// Parse a PEM-armoured `openssh-key-v1` file without decrypting it.
    pub fn parse(pem: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(pem)
            .map_err(|e| Error::Config(format!("Invalid UTF-8 in key: {}", e)))?;
        let body = text
            .trim()
            .strip_prefix(PEM_BEGIN)
            .and_then(|s| s.strip_suffix(PEM_END))
            .ok_or_else(|| Error::Config("Not an OpenSSH private key".into()))?;
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let raw = BASE64
            .decode(b64)
            .map_err(|e| Error::Config(format!("Invalid base64 in key: {}", e)))?;

        let rest = raw
            .strip_prefix(AUTH_MAGIC)
            .ok_or_else(|| Error::Config("Missing openssh-key-v1 magic".into()))?;
        let mut off = 0;
        let mut next = |what: &str| {
            read_string(rest, &mut off)
                .ok_or_else(|| Error::Config(format!("Truncated key: {}", what)))
        };

        let cipher_name = next("cipher")?;
        let kdf_name = next("kdf")?;
        let kdf_options = next("kdf options")?;
        let cipher =
            Cipher::new(&String::from_utf8_lossy(&cipher_name)).map_err(|_| Error::Unsupported)?;
        let kdf = match kdf_name.as_slice() {
            b"none" => Kdf::None,
            b"bcrypt" => {
                let mut o = 0;
                let salt = read_string(&kdf_options, &mut o)
                    .ok_or_else(|| Error::Config("Truncated bcrypt options".into()))?;
                let rounds = read_u32(&kdf_options, &mut o)
                    .ok_or_else(|| Error::Config("Truncated bcrypt options".into()))?;
                Kdf::Bcrypt { salt, rounds }
            }
            _ => return Err(Error::Unsupported),
        };

        let mut off2 = off;
        let nkeys = read_u32(rest, &mut off2)
            .ok_or_else(|| Error::Config("Truncated key: key count".into()))?;
        if nkeys != 1 {
            return Err(Error::Config(format!("Unsupported key count: {}", nkeys)));
        }
        let public_key_blob = read_string(rest, &mut off2)
            .ok_or_else(|| Error::Config("Truncated key: public key".into()))?;
        let encrypted_section = read_string(rest, &mut off2)
            .ok_or_else(|| Error::Config("Truncated key: private section".into()))?;

        Ok(Self {
            cipher,
            kdf,
            public_key_blob,
            encrypted_section,
        })
    }

    /// Algorithm name of the contained public key.
    pub fn algorithm(&self) -> Option<String> {
        let mut off = 0;
        read_string(&self.public_key_blob, &mut off)
            .map(|a| String::from_utf8_lossy(&a).into_owned())
    }

    /// Whether the private section is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// Decrypt the private section and return its key body
    /// (`string alg, <key fields>`) followed by the comment and padding.
    pub fn decrypt(&self, passphrase: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
        let mut section = Zeroizing::new(self.encrypted_section.clone());

        if self.is_encrypted() {
            let pass = passphrase.ok_or(Error::NeedKeyPassword)?;
            let (key, iv) = self
                .kdf
                .derive_key_and_iv(self.cipher, pass.as_bytes())
                .map_err(|_| Error::BadKeyPassword)?;
            if self.cipher.has_tag() {
                // AEAD ciphers append a tag after the section; not produced by us and
                // rarely used for keys, so keep the implementation small.
                return Err(Error::Unsupported);
            }
            self.cipher
                .decrypt(&key, &iv, &mut section, None)
                .map_err(|_| Error::BadKeyPassword)?;
        }

        let mut off = 0;
        let c1 = read_u32(&section, &mut off);
        let c2 = read_u32(&section, &mut off);
        match (c1, c2) {
            (Some(a), Some(b)) if a == b => {}
            _ => {
                return Err(if self.is_encrypted() {
                    Error::BadKeyPassword
                } else {
                    Error::Config("Corrupt private key (check bytes differ)".into())
                });
            }
        }
        Ok(Zeroizing::new(section[off..].to_vec()))
    }
}

/// Serialize a key into a PEM-armoured `openssh-key-v1` file.
///
/// `private_body` is the algorithm-specific private key encoding including its leading
/// algorithm name string. With a passphrase the section is encrypted with
/// `aes256-ctr` and bcrypt-pbkdf using `rounds` rounds.
pub fn encode(
    public_key_blob: &[u8],
    private_body: &[u8],
    comment: &str,
    passphrase: Option<&str>,
    rounds: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let (cipher, kdf) = match passphrase {
        Some(_) => {
            let mut salt = vec![0u8; SALT_LEN];
            OsRng.fill_bytes(&mut salt);
            (
                Cipher::new(DEFAULT_CIPHER).map_err(|e| Error::Crypto(e.to_string()))?,
                Kdf::Bcrypt { salt, rounds },
            )
        }
        None => (Cipher::None, Kdf::None),
    };

    let mut check = [0u8; 4];
    OsRng.fill_bytes(&mut check);

    let mut section = Zeroizing::new(Vec::with_capacity(private_body.len() + comment.len() + 32));
    section.extend_from_slice(&check);
    section.extend_from_slice(&check);
    section.extend_from_slice(private_body);
    write_string(&mut section, comment.as_bytes());
    let block = cipher.block_size();
    let mut pad = 1u8;
    while section.len() % block != 0 {
        section.push(pad);
        pad = pad.wrapping_add(1);
    }

    if let Some(pass) = passphrase {
        let (key, iv) = kdf
            .derive_key_and_iv(cipher, pass.as_bytes())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        cipher
            .encrypt(&key, &iv, &mut section)
            .map_err(|e| Error::Crypto(e.to_string()))?;
    }

    let mut raw = Zeroizing::new(Vec::new());
    raw.extend_from_slice(AUTH_MAGIC);
    write_string(&mut raw, cipher.as_str().as_bytes());
    match &kdf {
        Kdf::Bcrypt { salt, rounds } => {
            write_string(&mut raw, b"bcrypt");
            let mut opts = Vec::new();
            write_string(&mut opts, salt);
            opts.extend_from_slice(&rounds.to_be_bytes());
            write_string(&mut raw, &opts);
        }
        _ => {
            write_string(&mut raw, b"none");
            write_string(&mut raw, b"");
        }
    }
    raw.extend_from_slice(&1u32.to_be_bytes());
    write_string(&mut raw, public_key_blob);
    write_string(&mut raw, &section);

    let b64 = Zeroizing::new(BASE64.encode(&*raw));
    let mut pem = Zeroizing::new(Vec::with_capacity(b64.len() + 100));
    pem.extend_from_slice(PEM_BEGIN.as_bytes());
    pem.push(b'\n');
    for line in b64.as_bytes().chunks(PEM_LINE_WIDTH) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    pem.extend_from_slice(PEM_END.as_bytes());
    pem.push(b'\n');
    Ok(pem)
}

pub(crate) fn read_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    let bytes = buf.get(*off..*off + 4)?;
    *off += 4;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

pub(crate) fn write_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}
