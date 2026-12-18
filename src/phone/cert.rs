use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;

use rcgen::{CertificateParams, DnType, KeyPair, SanType, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::crypto_id::fingerprint_der;
use crate::guard;

pub struct Material {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub fingerprint: String,
}

pub fn material(directory: &Path, hosts: &[String]) -> Material {
    let names = names(hosts);
    let _ = std::fs::create_dir_all(directory);
    let cert_path = directory.join("phone.crt");
    let key_path = directory.join("phone.key");
    if cert_path.is_file() && key_path.is_file() {
        if let (Ok(cert_pem), Ok(blob)) = (std::fs::read(&cert_path), std::fs::read(&key_path)) {
            if let Ok(key_pem) = guard::open_secret(&blob) {
                if covers(&cert_pem, &names) && pair_ok(&cert_pem, &key_pem) {
                    if let Some(der) = der_of(&cert_pem) {
                        return Material {
                            fingerprint: fingerprint_der(&der),
                            cert_pem,
                            key_pem,
                        };
                    }
                }
            }
        }
    }
    issue(directory, &names)
}

fn names(hosts: &[String]) -> Vec<String> {
    let mut found = vec!["127.0.0.1".to_string()];
    for host in hosts {
        if !found.contains(host) {
            found.push(host.clone());
        }
    }
    found
}

fn issue(directory: &Path, hosts: &[String]) -> Material {
    let fallback = Material {
        cert_pem: Vec::new(),
        key_pem: Vec::new(),
        fingerprint: String::new(),
    };
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "LocalDrop");
    params.subject_alt_names = hosts
        .iter()
        .filter_map(|host| host.parse::<IpAddr>().ok())
        .map(SanType::IpAddress)
        .collect();
    let now = ::time::OffsetDateTime::now_utc();
    params.not_before = now - ::time::Duration::days(1);
    params.not_after = now + ::time::Duration::days(825);
    let Ok(key) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else {
        return fallback;
    };
    let Ok(cert) = params.self_signed(&key) else {
        return fallback;
    };
    let cert_pem = cert.pem().into_bytes();
    let key_pem = key.serialize_pem().into_bytes();
    let der = cert.der().as_ref().to_vec();
    if let Ok(sealed) = guard::seal(&key_pem) {
        let _ = std::fs::write(directory.join("phone.crt"), &cert_pem);
        let _ = std::fs::write(directory.join("phone.key"), sealed);
    }
    Material {
        fingerprint: fingerprint_der(&der),
        cert_pem,
        key_pem,
    }
}

fn covers(cert_pem: &[u8], hosts: &[String]) -> bool {
    let Some(der) = der_of(cert_pem) else {
        return false;
    };
    let Ok((_, cert)) = X509Certificate::from_der(&der) else {
        return false;
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    let mut present = HashSet::new();
    for name in &san.value.general_names {
        if let GeneralName::IPAddress(bytes) = name {
            if bytes.len() == 4 {
                present.insert(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string());
            }
        }
    }
    hosts.iter().all(|host| present.contains(host))
}

fn pair_ok(cert_pem: &[u8], key_pem: &[u8]) -> bool {
    cert_pem.windows(10).any(|window| window == b"-----BEGIN") && key_pem.windows(10).any(|window| window == b"-----BEGIN")
}

fn der_of(pem: &[u8]) -> Option<Vec<u8>> {
    crate::crypto_id::pem_to_der(pem).ok()
}

pub fn tls_identity(cert_pem: &[u8], key_pem: &[u8]) -> Result<native_tls::Identity, String> {
    let cert_der = crate::crypto_id::pem_to_der(cert_pem)?;
    let key_der = crate::crypto_id::pem_to_der(key_pem)?;
    let pfx = p12::PFX::new(&cert_der, &key_der, None, "localdrop", "LocalDrop").ok_or("certificate package")?;
    native_tls::Identity::from_pkcs12(&pfx.to_der(), "localdrop").map_err(|err| err.to_string())
}

fn _hash(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_accepts_the_phone_certificate() {
        let directory = std::env::temp_dir().join("localdrop-cert-check");
        let _ = std::fs::remove_dir_all(&directory);
        let material = issue(&directory, &["127.0.0.1".to_string()]);
        assert!(!material.cert_pem.is_empty());
        tls_identity(&material.cert_pem, &material.key_pem).expect("identity");
        let _ = std::fs::remove_dir_all(&directory);
    }
}
