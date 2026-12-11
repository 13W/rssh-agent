//! Interoperability tests for the key types added for OpenSSH 10.x:
//! hybrid post-quantum `ssh-mldsa44-ed25519` and ECDSA (NIST P-256/384/521).
//!
//! Files under `tests/data/openssh/` are copied from the OpenSSH regression suite
//! (regress/unittests/sshkey/testdata and regress/unittests/sshsig/testdata), so the
//! ML-DSA tests check our implementation against keys and signatures produced by
//! OpenSSH itself.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rssh_core::Error;
use rssh_core::mldsa;
use rssh_core::openssh::SshPrivateKey;
use rssh_core::wire::{parse_wire_key, read_string};
use rssh_types::KeyType;
use sha2::{Digest, Sha256, Sha512};

fn data(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/openssh/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {}", path, e))
}

/// `"<alg> <base64>"` of an OpenSSH `.pub` file (comment stripped).
fn pub_line(name: &str) -> String {
    let text = String::from_utf8(data(name)).unwrap();
    text.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn password() -> String {
    String::from_utf8(data("pw")).unwrap().trim().to_string()
}

#[test]
fn mldsa_parses_openssh_generated_keys() {
    for name in ["mldsa44_ed25519_1", "mldsa44_ed25519_2"] {
        let key = SshPrivateKey::from_openssh(&data(name), None).unwrap();
        assert_eq!(key.key_type().unwrap(), KeyType::MlDsa44Ed25519);
        // The public key is re-derived from the two seeds, so this checks
        // ML-DSA.KeyGen_internal and Ed25519 key derivation against OpenSSH.
        assert_eq!(
            key.public_key_openssh().unwrap(),
            pub_line(&format!("{}.pub", name))
        );
    }
}

#[test]
fn mldsa_fingerprint_matches_ssh_keygen() {
    let key = SshPrivateKey::from_openssh(&data("mldsa44_ed25519_1"), None).unwrap();
    let digest = Sha256::digest(key.public_key_bytes());
    let fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    );
    let expected = String::from_utf8(data("mldsa44_ed25519_1.fp")).unwrap();
    assert_eq!(fp, expected.trim());
}

#[test]
fn mldsa_parses_openssh_encrypted_key() {
    let pem = data("mldsa44_ed25519_1_pw");
    assert!(matches!(
        SshPrivateKey::from_openssh(&pem, None),
        Err(Error::NeedKeyPassword)
    ));
    assert!(matches!(
        SshPrivateKey::from_openssh(&pem, Some("wrong password")),
        Err(Error::BadKeyPassword)
    ));
    let key = SshPrivateKey::from_openssh(&pem, Some(&password())).unwrap();
    assert_eq!(
        key.public_key_openssh().unwrap(),
        pub_line("mldsa44_ed25519_1.pub")
    );
}

/// Verify an SSHSIG signature made by `ssh-keygen -Y sign` with an mldsa44-ed25519 key.
#[test]
fn mldsa_verifies_openssh_signature() {
    let armored = String::from_utf8(data("sshsig_mldsa44-ed25519.sig")).unwrap();
    let b64: String = armored
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let raw = BASE64.decode(b64).unwrap();
    assert_eq!(&raw[..6], b"SSHSIG");
    let mut off = 10; // magic + version
    let public_blob = read_string(&raw, &mut off).unwrap();
    let namespace = read_string(&raw, &mut off).unwrap();
    let reserved = read_string(&raw, &mut off).unwrap();
    let hash_alg = read_string(&raw, &mut off).unwrap();
    let signature = read_string(&raw, &mut off).unwrap();
    assert_eq!(namespace, data("sshsig_namespace"));
    assert_eq!(hash_alg, b"sha512");

    let expected_pub = pub_line("sshsig_mldsa44-ed25519.pub");
    assert_eq!(
        format!("{} {}", mldsa::ALGORITHM, BASE64.encode(&public_blob)),
        expected_pub
    );

    // Data actually signed by SSHSIG (PROTOCOL.sshsig).
    let mut signed = b"SSHSIG".to_vec();
    for field in [
        namespace.as_slice(),
        reserved.as_slice(),
        hash_alg.as_slice(),
        Sha512::digest(data("sshsig_signed-data")).as_slice(),
    ] {
        signed.extend_from_slice(&(field.len() as u32).to_be_bytes());
        signed.extend_from_slice(field);
    }

    let mut o = 0;
    read_string(&public_blob, &mut o).unwrap();
    let raw_public = read_string(&public_blob, &mut o).unwrap();
    assert!(mldsa::verify(&raw_public, &signed, &signature));

    // Any change to the message must invalidate the signature.
    let mut tampered = signed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(!mldsa::verify(&raw_public, &tampered, &signature));
}

#[test]
fn mldsa_generate_sign_verify() {
    let key = SshPrivateKey::generate(KeyType::MlDsa44Ed25519, None).unwrap();
    assert_eq!(key.key_type().unwrap(), KeyType::MlDsa44Ed25519);
    assert!(
        key.public_key_openssh()
            .unwrap()
            .starts_with("ssh-mldsa44-ed25519 ")
    );

    let msg = b"session identifier and userauth request";
    let sig = key.sign(msg).unwrap();
    let mut off = 0;
    assert_eq!(read_string(&sig, &mut off).unwrap(), b"ssh-mldsa44-ed25519");
    assert_eq!(
        read_string(&sig, &mut off).unwrap().len(),
        mldsa::SIGNATURE_LEN
    );

    let blob = key.public_key_bytes();
    let mut o = 0;
    read_string(&blob, &mut o).unwrap();
    let raw_public = read_string(&blob, &mut o).unwrap();
    assert_eq!(raw_public.len(), mldsa::PUBLIC_KEY_LEN);
    assert!(mldsa::verify(&raw_public, msg, &sig));
    assert!(!mldsa::verify(&raw_public, b"other message", &sig));

    // A signature from a different key must not verify.
    let other = SshPrivateKey::generate_mldsa44_ed25519().unwrap();
    assert!(!mldsa::verify(&raw_public, msg, &other.sign(msg).unwrap()));
}

#[test]
fn mldsa_signs_openssh_key_verifiably() {
    // Signing with a key generated by OpenSSH proves our seed expansion and M'
    // construction produce signatures OpenSSH-format public keys accept.
    let key = SshPrivateKey::from_openssh(&data("mldsa44_ed25519_2"), None).unwrap();
    let blob = key.public_key_bytes();
    let mut o = 0;
    read_string(&blob, &mut o).unwrap();
    let raw_public = read_string(&blob, &mut o).unwrap();
    let sig = key.sign(b"hello").unwrap();
    assert!(mldsa::verify(&raw_public, b"hello", &sig));
}

#[test]
fn mldsa_openssh_and_wire_roundtrips() {
    let key = SshPrivateKey::generate_mldsa44_ed25519().unwrap();

    let pem = key.to_openssh(None, None).unwrap();
    assert!(pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    let back = SshPrivateKey::from_openssh(&pem, None).unwrap();
    assert_eq!(back.public_key_bytes(), key.public_key_bytes());

    let pem = key.to_openssh(Some("hunter2"), Some(14)).unwrap();
    assert!(matches!(
        SshPrivateKey::from_openssh(&pem, Some("nope")),
        Err(Error::BadKeyPassword)
    ));
    let back = SshPrivateKey::from_openssh(&pem, Some("hunter2")).unwrap();
    assert_eq!(back.public_key_bytes(), key.public_key_bytes());

    let wire = key.to_wire_format().unwrap();
    let parsed = parse_wire_key(&wire).unwrap();
    assert_eq!(parsed.key_type, "mldsa44-ed25519");
    assert_eq!(parsed.public_key_blob, key.public_key_bytes());
    assert_eq!(
        parsed.fingerprint,
        hex::encode(Sha256::digest(key.public_key_bytes()))
    );
    let back = SshPrivateKey::from_wire_format(&wire).unwrap();
    assert_eq!(back.public_key_bytes(), key.public_key_bytes());
}

#[test]
fn mldsa_rejects_mismatched_public_key() {
    let a = SshPrivateKey::generate_mldsa44_ed25519().unwrap();
    let b = SshPrivateKey::generate_mldsa44_ed25519().unwrap();
    let wa = a.to_wire_format().unwrap();
    let wb = b.to_wire_format().unwrap();
    // Splice b's public key with a's seeds.
    let mut off = 0;
    let alg = read_string(&wa, &mut off).unwrap();
    let _pub_a = read_string(&wa, &mut off).unwrap();
    let seeds_a = read_string(&wa, &mut off).unwrap();
    let mut o = 0;
    read_string(&wb, &mut o).unwrap();
    let pub_b = read_string(&wb, &mut o).unwrap();
    let mut spliced = Vec::new();
    for f in [&alg, &pub_b, &seeds_a] {
        spliced.extend_from_slice(&(f.len() as u32).to_be_bytes());
        spliced.extend_from_slice(f);
    }
    assert!(SshPrivateKey::from_wire_format(&spliced).is_err());
}

#[test]
fn ecdsa_generate_all_curves() {
    for (key_type, name, curve) in [
        (KeyType::EcdsaP256, "ecdsa-sha2-nistp256", "nistp256"),
        (KeyType::EcdsaP384, "ecdsa-sha2-nistp384", "nistp384"),
        (KeyType::EcdsaP521, "ecdsa-sha2-nistp521", "nistp521"),
    ] {
        let key = SshPrivateKey::generate(key_type, None).unwrap();
        assert_eq!(key.key_type().unwrap(), key_type);
        assert!(!key.is_ed25519() && !key.is_rsa());
        assert!(
            key.public_key_openssh()
                .unwrap()
                .starts_with(&format!("{} ", name))
        );

        // Public key blob: string alg, string curve, string Q
        let blob = key.public_key_bytes();
        let mut off = 0;
        assert_eq!(read_string(&blob, &mut off).unwrap(), name.as_bytes());
        assert_eq!(read_string(&blob, &mut off).unwrap(), curve.as_bytes());

        // Agent wire format round trip and fingerprint
        let wire = key.to_wire_format().unwrap();
        let parsed = parse_wire_key(&wire).unwrap();
        assert_eq!(parsed.key_type, key_type.as_str());
        assert_eq!(parsed.public_key_blob, blob);
        let back = SshPrivateKey::from_wire_format(&wire).unwrap();
        assert_eq!(back.public_key_bytes(), blob);

        // OpenSSH file round trip, plain and encrypted
        let pem = key.to_openssh(None, None).unwrap();
        let back = SshPrivateKey::from_openssh(&pem, None).unwrap();
        assert_eq!(back.public_key_bytes(), blob);
        let pem = key.to_openssh(Some("secret"), Some(14)).unwrap();
        let back = SshPrivateKey::from_openssh(&pem, Some("secret")).unwrap();
        assert_eq!(back.key_type().unwrap(), key_type);
    }
}

#[test]
fn ecdsa_signatures_verify() {
    use signature::Verifier;
    use ssh_encoding::Decode;

    for key_type in [KeyType::EcdsaP256, KeyType::EcdsaP384, KeyType::EcdsaP521] {
        let key = SshPrivateKey::generate(key_type, None).unwrap();
        let msg = b"data to sign";
        let sig_blob = key.sign(msg).unwrap();

        let mut off = 0;
        assert_eq!(
            read_string(&sig_blob, &mut off).unwrap(),
            key_type.signature_algorithm().as_bytes()
        );

        let sig = ssh_key::Signature::decode(&mut sig_blob.as_slice()).unwrap();
        let public = ssh_key::PublicKey::from_bytes(&key.public_key_bytes()).unwrap();
        public.key_data().verify(msg, &sig).unwrap();
        assert!(public.key_data().verify(b"tampered", &sig).is_err());
    }
}

#[test]
fn ecdsa_rejects_mismatched_public_key() {
    let a = SshPrivateKey::generate_ecdsa(ssh_key::EcdsaCurve::NistP256).unwrap();
    let b = SshPrivateKey::generate_ecdsa(ssh_key::EcdsaCurve::NistP256).unwrap();
    let wa = a.to_wire_format().unwrap();
    let wb = b.to_wire_format().unwrap();
    let mut off = 0;
    let fields_a: Vec<Vec<u8>> = (0..4)
        .map(|_| read_string(&wa, &mut off).unwrap())
        .collect();
    let mut off = 0;
    let fields_b: Vec<Vec<u8>> = (0..4)
        .map(|_| read_string(&wb, &mut off).unwrap())
        .collect();
    // alg, curve, Q from b, d from a
    let mut spliced = Vec::new();
    for f in [&fields_b[0], &fields_b[1], &fields_b[2], &fields_a[3]] {
        spliced.extend_from_slice(&(f.len() as u32).to_be_bytes());
        spliced.extend_from_slice(f);
    }
    assert!(SshPrivateKey::from_wire_format(&spliced).is_err());
}

#[test]
fn new_key_types_store_and_reload_from_keyfile() {
    use rssh_core::keyfile::{KeyFile, calculate_fingerprint_hex};

    let dir = tempfile::TempDir::new().unwrap();
    let master = "master-password-123";
    // Password-protected keys are stored as OpenSSH files, others in agent wire format.
    for (key_type, key_password) in [
        (KeyType::MlDsa44Ed25519, Some("key-password")),
        (KeyType::MlDsa44Ed25519, None),
        (KeyType::EcdsaP384, Some("key-password")),
    ] {
        {
            let key = SshPrivateKey::generate(key_type, None).unwrap();
            let fp = calculate_fingerprint_hex(&key.public_key_bytes());
            KeyFile::write_with_key_password(
                dir.path(),
                &fp,
                &key,
                format!("{} test", key_type),
                None,
                master,
                key_password,
            )
            .unwrap();

            let meta = KeyFile::read_metadata(dir.path(), &fp, master).unwrap();
            assert_eq!(meta.key_type, key_type);
            assert_eq!(meta.password_protected, key_password.is_some());

            let loaded = KeyFile::read_ssh_key(dir.path(), &fp, master, key_password).unwrap();
            assert_eq!(loaded.key_type().unwrap(), key_type);
            assert_eq!(loaded.public_key_bytes(), key.public_key_bytes());
        }
    }
}
