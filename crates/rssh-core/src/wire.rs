use crate::{Error, Result};
use sha2::{Digest, Sha256};

/// Parsed components of an SSH public key
#[derive(Debug, Clone)]
pub struct ParsedKey {
    pub fingerprint: String,
    pub key_type: String,
    pub public_key_blob: Vec<u8>,
}

/// Parse wire format key data to extract public key components
pub fn parse_wire_key(key_data: &[u8]) -> Result<ParsedKey> {
    let mut offset = 0;

    // Read key type
    let key_type_bytes = read_string(key_data, &mut offset)
        .ok_or_else(|| Error::Config("Failed to read key type".to_string()))?;
    let key_type_str = std::str::from_utf8(&key_type_bytes)
        .map_err(|e| Error::Config(format!("Invalid key type: {}", e)))?;

    match key_type_str {
        "ssh-ed25519" => {
            // Read public key
            let pub_key = read_string(key_data, &mut offset)
                .ok_or_else(|| Error::Config("Failed to read public key".to_string()))?;

            // Build public key blob
            let mut pub_key_blob = Vec::new();
            pub_key_blob.extend_from_slice(&(11u32).to_be_bytes()); // "ssh-ed25519" length
            pub_key_blob.extend_from_slice(b"ssh-ed25519");
            pub_key_blob.extend_from_slice(&(pub_key.len() as u32).to_be_bytes());
            pub_key_blob.extend_from_slice(&pub_key);

            let mut hasher = Sha256::new();
            hasher.update(&pub_key_blob);
            let fingerprint = hex::encode(hasher.finalize());

            Ok(ParsedKey {
                fingerprint,
                key_type: "ed25519".to_string(),
                public_key_blob: pub_key_blob,
            })
        }
        "ssh-rsa" => {
            // Read n (modulus)
            let n = read_string(key_data, &mut offset)
                .ok_or_else(|| Error::Config("Failed to read RSA n".to_string()))?;
            // Read e (public exponent)
            let e = read_string(key_data, &mut offset)
                .ok_or_else(|| Error::Config("Failed to read RSA e".to_string()))?;

            // Build public key blob: type, e, n
            let mut pub_key_blob = Vec::new();
            pub_key_blob.extend_from_slice(&(7u32).to_be_bytes()); // "ssh-rsa" length
            pub_key_blob.extend_from_slice(b"ssh-rsa");
            pub_key_blob.extend_from_slice(&(e.len() as u32).to_be_bytes());
            pub_key_blob.extend_from_slice(&e);
            pub_key_blob.extend_from_slice(&(n.len() as u32).to_be_bytes());
            pub_key_blob.extend_from_slice(&n);

            let mut hasher = Sha256::new();
            hasher.update(&pub_key_blob);
            let fingerprint = hex::encode(hasher.finalize());

            Ok(ParsedKey {
                fingerprint,
                key_type: "rsa".to_string(),
                public_key_blob: pub_key_blob,
            })
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            // ECDSA: curve name, public point Q, private scalar d
            let curve = read_string(key_data, &mut offset)
                .ok_or_else(|| Error::Config("Failed to read ECDSA curve".to_string()))?;
            let q = read_string(key_data, &mut offset)
                .ok_or_else(|| Error::Config("Failed to read ECDSA public key".to_string()))?;
            let expected_curve = &key_type_str["ecdsa-sha2-".len()..];
            if curve != expected_curve.as_bytes() {
                return Err(Error::Config(format!(
                    "ECDSA curve mismatch: {} key with curve {}",
                    key_type_str,
                    String::from_utf8_lossy(&curve)
                )));
            }

            let mut pub_key_blob = Vec::new();
            write_string(&mut pub_key_blob, key_type_bytes.as_slice());
            write_string(&mut pub_key_blob, &curve);
            write_string(&mut pub_key_blob, &q);
            Ok(parsed_key(pub_key_blob, key_type_str))
        }
        crate::mldsa::ALGORITHM => {
            // ML-DSA-44 + Ed25519 composite: public key (1344 bytes), seeds (64 bytes)
            let pub_key = read_string(key_data, &mut offset)
                .ok_or_else(|| Error::Config("Failed to read public key".to_string()))?;
            if pub_key.len() != crate::mldsa::PUBLIC_KEY_LEN {
                return Err(Error::Config(format!(
                    "Invalid {} public key length: {}",
                    key_type_str,
                    pub_key.len()
                )));
            }
            Ok(parsed_key(crate::mldsa::public_key_blob(&pub_key), key_type_str))
        }
        _ => Err(Error::Config(format!("Unsupported key type: {}", key_type_str))),
    }
}

fn parsed_key(public_key_blob: Vec<u8>, ssh_name: &str) -> ParsedKey {
    let fingerprint = hex::encode(Sha256::digest(&public_key_blob));
    let key_type = rssh_types::KeyType::from_ssh_name(ssh_name)
        .map(|t| t.as_str().to_string())
        .unwrap_or_else(|| ssh_name.to_string());
    ParsedKey {
        fingerprint,
        key_type,
        public_key_blob,
    }
}

fn write_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Extract just the public key blob from wire format key data
pub fn extract_public_key(key_data: &[u8]) -> Option<Vec<u8>> {
    parse_wire_key(key_data).ok().map(|k| k.public_key_blob)
}

/// Read a length-prefixed byte string from `buf` at `offset` (SSH wire format).
/// The length is a 4-byte big-endian u32 followed by that many bytes.
/// Advances `offset` past the consumed bytes and returns the data, or `None`
/// if the buffer is too short.
pub fn read_string(buf: &[u8], offset: &mut usize) -> Option<Vec<u8>> {
    if *offset + 4 > buf.len() {
        return None;
    }
    let len = u32::from_be_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]) as usize;
    *offset += 4;
    if *offset + len > buf.len() {
        return None;
    }
    let data = buf[*offset..*offset + len].to_vec();
    *offset += len;
    Some(data)
}
