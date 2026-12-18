use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};
use signature::{Signer, Verifier};
use x509_parser::prelude::*;

use crate::guard::{self, KeyLocked};

#[derive(Clone)]
pub struct CryptoIdentity {
    pub device_id: String,
    pub key_path: PathBuf,
    pub cert_path: PathBuf,
    pub certificate_pem: Vec<u8>,
    pub certificate_der: Vec<u8>,
    pub fingerprint: String,
    pub key_pem: Vec<u8>,
    pub successor_certificate_pem: Vec<u8>,
    pub successor_proof: String,
}

pub fn fingerprint_der(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn load_or_create(directory: &Path, device_id: &str) -> Result<CryptoIdentity, KeyLocked> {
    let _ = uuid::Uuid::parse_str(device_id).map_err(|_| KeyLocked)?;
    std::fs::create_dir_all(directory).map_err(|_| KeyLocked)?;
    let key_path = directory.join("device.key");
    let cert_path = directory.join("device.crt");
    if key_path.exists() || cert_path.exists() {
        return load(device_id, &key_path, &cert_path);
    }
    let (certificate_pem, certificate_der, key_pem) = issue(device_id).map_err(|_| KeyLocked)?;
    let sealed = guard::seal(&key_pem).map_err(|_| KeyLocked)?;
    write_private(&key_path, &sealed).map_err(|_| KeyLocked)?;
    std::fs::write(&cert_path, &certificate_pem).map_err(|_| KeyLocked)?;
    Ok(identity(
        device_id,
        key_path,
        cert_path,
        certificate_pem,
        certificate_der,
        key_pem,
    ))
}

fn load(device_id: &str, key_path: &Path, cert_path: &Path) -> Result<CryptoIdentity, KeyLocked> {
    let certificate_pem = std::fs::read(cert_path).map_err(|_| KeyLocked)?;
    let der = pem_to_der(&certificate_pem).map_err(|_| KeyLocked)?;
    if device_id_from_der(&der).map_err(|_| KeyLocked)? != device_id {
        return Err(KeyLocked);
    }
    let blob = std::fs::read(key_path).map_err(|_| KeyLocked)?;
    let key_pem = guard::open_secret(&blob)?;
    if blob.starts_with(b"-----BEGIN") {
        if let Ok(sealed) = guard::seal(&key_pem) {
            let _ = write_private(key_path, &sealed);
        }
    }
    let mut identity = identity(
        device_id,
        key_path.to_path_buf(),
        cert_path.to_path_buf(),
        certificate_pem,
        der,
        key_pem,
    );
    prepare_successor(&mut identity);
    Ok(identity)
}

fn identity(
    device_id: &str,
    key_path: PathBuf,
    cert_path: PathBuf,
    certificate_pem: Vec<u8>,
    certificate_der: Vec<u8>,
    key_pem: Vec<u8>,
) -> CryptoIdentity {
    let fingerprint = fingerprint_der(&certificate_der);
    CryptoIdentity {
        device_id: device_id.into(),
        key_path,
        cert_path,
        certificate_pem,
        certificate_der,
        fingerprint,
        key_pem,
        successor_certificate_pem: Vec::new(),
        successor_proof: String::new(),
    }
}

fn prepare_successor(identity: &mut CryptoIdentity) {
    let remaining = expiry_seconds(&identity.certificate_der).unwrap_or(0);
    let directory = identity
        .cert_path
        .parent()
        .map(|path| path.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if remaining <= 0 {
        if let Some(promoted) = promote(identity) {
            *identity = promoted;
            return;
        }
    }
    if remaining < 30 * 24 * 60 * 60 {
        let _ = ensure_successor(identity);
    }
    attach_successor(identity, &directory);
}

fn ensure_successor(identity: &CryptoIdentity) -> Result<(), ()> {
    let directory = identity.cert_path.parent().ok_or(())?;
    let cert_path = directory.join("device.next.crt");
    let key_path = directory.join("device.next.key");
    let proof_path = directory.join("device.next.proof");
    if cert_path.is_file() && key_path.is_file() && proof_path.is_file() {
        return Ok(());
    }
    let (certificate_pem, der, key_pem) = issue(&identity.device_id).map_err(|_| ())?;
    let proof = sign_successor(&identity.key_pem, &identity.device_id, &fingerprint_der(&der)).map_err(|_| ())?;
    let sealed = guard::seal(&key_pem).map_err(|_| ())?;
    write_private(&key_path, &sealed).map_err(|_| ())?;
    std::fs::write(&cert_path, certificate_pem).map_err(|_| ())?;
    std::fs::write(&proof_path, proof).map_err(|_| ())?;
    Ok(())
}

fn attach_successor(identity: &mut CryptoIdentity, directory: &Path) {
    let cert_path = directory.join("device.next.crt");
    let proof_path = directory.join("device.next.proof");
    let Ok(certificate_pem) = std::fs::read(&cert_path) else {
        return;
    };
    let Ok(proof) = std::fs::read_to_string(&proof_path) else {
        return;
    };
    let proof = proof.trim().to_string();
    let Ok(der) = pem_to_der(&certificate_pem) else {
        return;
    };
    if device_id_from_der(&der).ok().as_deref() != Some(identity.device_id.as_str()) {
        return;
    }
    let fingerprint = fingerprint_der(&der);
    if !verify_successor(&identity.certificate_pem, &identity.device_id, &fingerprint, &proof) {
        return;
    }
    identity.successor_certificate_pem = certificate_pem;
    identity.successor_proof = proof;
}

fn promote(identity: &CryptoIdentity) -> Option<CryptoIdentity> {
    let directory = identity.cert_path.parent()?;
    let mut attached = identity.clone();
    attach_successor(&mut attached, directory);
    if attached.successor_certificate_pem.is_empty() || attached.successor_proof.is_empty() {
        return None;
    }
    let key_path = directory.join("device.next.key");
    let pem = guard::open_secret(&std::fs::read(&key_path).ok()?).ok()?;
    let sealed = guard::seal(&pem).ok()?;
    write_private(&identity.key_path, &sealed).ok()?;
    std::fs::write(&identity.cert_path, &attached.successor_certificate_pem).ok()?;
    for name in ["device.next.crt", "device.next.key", "device.next.proof"] {
        let _ = std::fs::remove_file(directory.join(name));
    }
    let der = pem_to_der(&attached.successor_certificate_pem).ok()?;
    Some(identity_owned(
        &identity.device_id,
        identity.key_path.clone(),
        identity.cert_path.clone(),
        attached.successor_certificate_pem,
        der,
        pem,
    ))
}

fn identity_owned(
    device_id: &str,
    key_path: PathBuf,
    cert_path: PathBuf,
    certificate_pem: Vec<u8>,
    certificate_der: Vec<u8>,
    key_pem: Vec<u8>,
) -> CryptoIdentity {
    identity(device_id, key_path, cert_path, certificate_pem, certificate_der, key_pem)
}

pub fn sign_successor(key_pem: &[u8], device_id: &str, fingerprint: &str) -> Result<String, String> {
    let text = String::from_utf8(key_pem.to_vec()).map_err(|err| err.to_string())?;
    let key = SigningKey::from_pkcs8_pem(&text).map_err(|err| err.to_string())?;
    let message = format!("{device_id}|{fingerprint}");
    let signature: Signature = key.sign(message.as_bytes());
    Ok(base64::engine::general_purpose::STANDARD.encode(signature.to_der()))
}

pub fn verify_successor(certificate_pem: &[u8], device_id: &str, fingerprint: &str, proof: &str) -> bool {
    let Ok(der) = pem_to_der(certificate_pem) else {
        return false;
    };
    let Ok((_, cert)) = X509Certificate::from_der(&der) else {
        return false;
    };
    let point = cert.public_key().subject_public_key.data.as_ref();
    let Ok(key) = VerifyingKey::from_sec1_bytes(point) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(proof) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(&raw) else {
        return false;
    };
    let message = format!("{device_id}|{fingerprint}");
    key.verify(message.as_bytes(), &signature).is_ok()
}

pub fn device_id_from_der(der: &[u8]) -> Result<String, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|err| err.to_string())?;
    for attr in cert.subject().iter_common_name() {
        let text = attr.as_str().map_err(|err| err.to_string())?;
        let id = uuid::Uuid::parse_str(text).map_err(|err| err.to_string())?;
        return Ok(id.to_string());
    }
    Err("Certificate has no device id".into())
}

fn issue(device_id: &str) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, device_id);
    let now = ::time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + ::time::Duration::days(365);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| err.to_string())?;
    let cert = params.self_signed(&key).map_err(|err| err.to_string())?;
    let certificate_pem = cert.pem().into_bytes();
    let certificate_der = cert.der().as_ref().to_vec();
    let key_pem = key.serialize_pem().into_bytes();
    Ok((certificate_pem, certificate_der, key_pem))
}

pub fn pem_to_der(pem: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem).map_err(|err| err.to_string())?;
    let der = pem_to_der_inner(text)?;
    Ok(der)
}

fn pem_to_der_inner(text: &str) -> Result<Vec<u8>, String> {
    let mut body = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("-----BEGIN") {
            inside = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if inside {
            body.push_str(line.trim());
        }
    }
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|err| err.to_string())
}

fn expiry_seconds(der: &[u8]) -> Result<i64, ()> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| ())?;
    let end = cert.validity().not_after.timestamp();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| ())?.as_secs() as i64;
    Ok(end - now)
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    std::fs::write(path, data).map_err(|err| err.to_string())
}

pub fn verification_code(local_der: &[u8], remote_der: &[u8]) -> String {
    let (first, second) = if local_der <= remote_der {
        (local_der, remote_der)
    } else {
        (remote_der, local_der)
    };
    let mut hasher = Sha256::new();
    hasher.update(first);
    hasher.update(b"|");
    hasher.update(second);
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let number = u64::from_be_bytes(bytes) % 1_000_000;
    format!("{number:06}")
}

pub fn format_verification_code(code: &str) -> String {
    if code.len() == 6 && code.chars().all(|ch| ch.is_ascii_digit()) {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}
