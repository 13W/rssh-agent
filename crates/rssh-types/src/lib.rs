use serde::{Deserialize, Serialize};

/// SSH key type identifier
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum KeyType {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "rsa")]
    Rsa,
    /// ECDSA over NIST P-256 (`ecdsa-sha2-nistp256`)
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
    /// ECDSA over NIST P-384 (`ecdsa-sha2-nistp384`)
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,
    /// ECDSA over NIST P-521 (`ecdsa-sha2-nistp521`)
    #[serde(rename = "ecdsa-p521")]
    EcdsaP521,
    /// Hybrid post-quantum ML-DSA-44 + Ed25519 composite (`ssh-mldsa44-ed25519`,
    /// OpenSSH 10.6+, draft-ietf-sshm-composite-sigs)
    #[serde(rename = "mldsa44-ed25519")]
    MlDsa44Ed25519,
}

impl KeyType {
    /// All key types the agent can generate, in the order they are offered to users.
    pub const ALL: [KeyType; 6] = [
        KeyType::Ed25519,
        KeyType::MlDsa44Ed25519,
        KeyType::EcdsaP256,
        KeyType::EcdsaP384,
        KeyType::EcdsaP521,
        KeyType::Rsa,
    ];

    /// Short identifier used in the management protocol and RAM store
    /// (e.g. `"ed25519"`, `"ecdsa-p256"`, `"mldsa44-ed25519"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ed25519",
            KeyType::Rsa => "rsa",
            KeyType::EcdsaP256 => "ecdsa-p256",
            KeyType::EcdsaP384 => "ecdsa-p384",
            KeyType::EcdsaP521 => "ecdsa-p521",
            KeyType::MlDsa44Ed25519 => "mldsa44-ed25519",
        }
    }

    /// Parse a short identifier as produced by [`KeyType::as_str`].
    /// `"ecdsa"` is accepted as an alias for `"ecdsa-p256"`, matching `ssh-keygen -t ecdsa`.
    pub fn from_short_name(name: &str) -> Option<KeyType> {
        match name {
            "ed25519" => Some(KeyType::Ed25519),
            "rsa" => Some(KeyType::Rsa),
            "ecdsa" | "ecdsa-p256" => Some(KeyType::EcdsaP256),
            "ecdsa-p384" => Some(KeyType::EcdsaP384),
            "ecdsa-p521" => Some(KeyType::EcdsaP521),
            "mldsa44-ed25519" => Some(KeyType::MlDsa44Ed25519),
            _ => None,
        }
    }

    /// SSH public key algorithm name as it appears in key blobs and `authorized_keys`.
    pub fn ssh_name(&self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ssh-ed25519",
            KeyType::Rsa => "ssh-rsa",
            KeyType::EcdsaP256 => "ecdsa-sha2-nistp256",
            KeyType::EcdsaP384 => "ecdsa-sha2-nistp384",
            KeyType::EcdsaP521 => "ecdsa-sha2-nistp521",
            KeyType::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
        }
    }

    /// Map an SSH public key algorithm name back to a key type.
    pub fn from_ssh_name(name: &str) -> Option<KeyType> {
        KeyType::ALL.into_iter().find(|t| t.ssh_name() == name)
    }

    /// Signature algorithm the agent produces by default for this key type.
    pub fn signature_algorithm(&self) -> &'static str {
        match self {
            KeyType::Rsa => "rsa-sha2-512",
            other => other.ssh_name(),
        }
    }

    /// Human-readable label, e.g. for UI and default key descriptions.
    pub fn display_name(&self) -> &'static str {
        match self {
            KeyType::Ed25519 => "Ed25519",
            KeyType::Rsa => "RSA",
            KeyType::EcdsaP256 => "ECDSA P-256",
            KeyType::EcdsaP384 => "ECDSA P-384",
            KeyType::EcdsaP521 => "ECDSA P-521",
            KeyType::MlDsa44Ed25519 => "ML-DSA-44+Ed25519",
        }
    }
}

impl std::fmt::Display for KeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionRequest {
    pub extension: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionResponse {
    pub success: bool,
    pub data: Vec<u8>,
}

/// Common key data structure used by both daemon and TUI
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedKey {
    pub fp_sha256_hex: String,
    #[serde(rename = "type")]
    pub key_type: String,
    pub format: String,
    pub description: String,
    pub source: String, // "internal" | "external"
    pub loaded: bool,
    pub has_disk: bool,
    pub has_cert: bool,
    pub password_protected: bool,
    pub constraints: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_constraints: Option<serde_json::Value>,
    pub created: Option<String>,
    pub updated: Option<String>,
}

/// Response for manage.list operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageListResponse {
    pub ok: bool,
    pub keys: Vec<ManagedKey>,
}

/// Response for manage operations that just return success/failure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageOperationResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request for manage.create operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageCreateRequest {
    pub key_type: String, // short key type name, see KeyType::as_str (e.g. "ed25519", "ecdsa-p256")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_load_to_ram")]
    pub load_to_ram: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifetime_seconds: Option<u32>,
}

fn default_load_to_ram() -> bool {
    true
}

/// Response for manage.create operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageCreateResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Request for manage.delete operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageDeleteRequest {
    pub fp_sha256_hex: String,
}

/// Response for manage.delete operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageDeleteResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Request for manage.set_password operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageSetPasswordRequest {
    pub fp_sha256_hex: String,
    pub set_password_protection: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_key_pass_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_key_pass_b64: Option<String>,
}

/// Response for manage.set_password operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageSetPasswordResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Request for manage.set_default_constraints operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageSetDefaultConstraintsRequest {
    pub fp_sha256_hex: String,
    pub default_confirm: bool,
    #[serde(default)]
    pub default_notification: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_lifetime_seconds: Option<u64>,
}

/// Response for manage.set_default_constraints operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManageSetDefaultConstraintsResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_confirm: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_lifetime_seconds: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_type_names_roundtrip() {
        for t in KeyType::ALL {
            assert_eq!(KeyType::from_short_name(t.as_str()), Some(t));
            assert_eq!(KeyType::from_ssh_name(t.ssh_name()), Some(t));
            let json = serde_json::to_string(&t).unwrap();
            assert_eq!(json, format!("\"{}\"", t.as_str()));
            assert_eq!(serde_json::from_str::<KeyType>(&json).unwrap(), t);
        }
        assert_eq!(KeyType::from_short_name("ecdsa"), Some(KeyType::EcdsaP256));
        assert_eq!(KeyType::from_short_name("dsa"), None);
    }

    #[test]
    fn legacy_serialization_is_stable() {
        // Existing key files store "ed25519" / "rsa"; they must keep loading.
        assert_eq!(serde_json::from_str::<KeyType>("\"ed25519\"").unwrap(), KeyType::Ed25519);
        assert_eq!(serde_json::from_str::<KeyType>("\"rsa\"").unwrap(), KeyType::Rsa);
    }
}
