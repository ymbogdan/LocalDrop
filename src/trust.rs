use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};
use signature::{Signer, Verifier};
use x509_parser::prelude::*;

use crate::crypto_id::{self, CryptoIdentity};
use crate::util::canonical_json;

#[derive(Clone, Debug)]
pub struct TrustedDevice {
    pub device_id: String,
    pub device_name: String,
    pub fingerprint: String,
    pub certificate_pem: String,
    pub paired_at: String,
    pub successor_fingerprint: String,
    pub successor_certificate_pem: String,
}

pub struct TrustStore {
    path: PathBuf,
    identity: CryptoIdentity,
    devices: BTreeMap<String, TrustedDevice>,
}

impl TrustStore {
    pub fn load(path: &Path, identity: CryptoIdentity) -> Self {
        let mut store = Self {
            path: path.to_path_buf(),
            identity,
            devices: BTreeMap::new(),
        };
        if path.exists() {
            store.read();
        } else {
            store.write(false);
        }
        store
    }

    pub fn is_paired(&self, device_id: &str) -> bool {
        self.devices.contains_key(device_id)
    }

    pub fn list(&self) -> Vec<(String, String)> {
        self.devices
            .values()
            .map(|item| (item.device_id.clone(), item.device_name.clone()))
            .collect()
    }

    pub fn evaluate(&self, device_id: &str, fingerprint: &str) -> &'static str {
        let Some(current) = self.devices.get(device_id) else {
            return "UNKNOWN";
        };
        if current.fingerprint == fingerprint {
            return "MATCH";
        }
        if !current.successor_fingerprint.is_empty() && current.successor_fingerprint == fingerprint {
            return "MATCH";
        }
        "MISMATCH"
    }

    pub fn forget(&mut self, device_id: &str) {
        if self.devices.remove(device_id).is_some() {
            self.write(true);
        }
    }

    pub fn trust(&mut self, device_name: &str, certificate_pem: &[u8]) -> Option<TrustedDevice> {
        let der = crypto_id::pem_to_der(certificate_pem).ok()?;
        let device_id = crypto_id::device_id_from_der(&der).ok()?;
        let record = TrustedDevice {
            device_id: device_id.clone(),
            device_name: device_name.into(),
            fingerprint: crypto_id::fingerprint_der(&der),
            certificate_pem: String::from_utf8_lossy(certificate_pem).to_string(),
            paired_at: chrono::Utc::now().to_rfc3339(),
            successor_fingerprint: String::new(),
            successor_certificate_pem: String::new(),
        };
        self.devices.insert(device_id, record.clone());
        self.write(true);
        Some(record)
    }

    pub fn accept_successor(&mut self, device_id: &str, certificate_pem: &str, proof: &str) -> bool {
        let Some(current) = self.devices.get(device_id).cloned() else {
            return false;
        };
        if proof.is_empty() {
            return false;
        }
        let Ok(der) = crypto_id::pem_to_der(certificate_pem.as_bytes()) else {
            return false;
        };
        let Ok(presented) = crypto_id::device_id_from_der(&der) else {
            return false;
        };
        let fingerprint = crypto_id::fingerprint_der(&der);
        if presented != device_id || fingerprint == current.fingerprint {
            return false;
        }
        if !crypto_id::verify_successor(current.certificate_pem.as_bytes(), device_id, &fingerprint, proof) {
            return false;
        }
        self.devices.insert(
            device_id.into(),
            TrustedDevice {
                successor_fingerprint: fingerprint,
                successor_certificate_pem: certificate_pem.into(),
                ..current
            },
        );
        self.write(true);
        true
    }

    fn read(&mut self) {
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            self.reset();
            return;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            self.reset();
            return;
        };
        if value.get("version").and_then(|item| item.as_i64()).unwrap_or(1) != 1 {
            self.reset();
            return;
        }
        let Some(devices) = value.get("devices") else {
            self.reset();
            return;
        };
        if !devices.is_array() {
            self.reset();
            return;
        }
        match value.get("signature").and_then(|item| item.as_str()) {
            Some(signature) => {
                if !verify(&self.identity, devices, signature) {
                    self.reset();
                    return;
                }
                if !self.fill(devices) {
                    self.reset();
                }
            }
            None => {
                if !self.fill(devices) {
                    self.reset();
                    return;
                }
                self.write(true);
            }
        }
    }

    fn fill(&mut self, devices: &Value) -> bool {
        let Some(list) = devices.as_array() else {
            return false;
        };
        let mut loaded = BTreeMap::new();
        for item in list {
            let Some(map) = item.as_object() else {
                return false;
            };
            let record = TrustedDevice {
                device_id: map.get("device_id").and_then(|v| v.as_str()).unwrap_or("").into(),
                device_name: map.get("device_name").and_then(|v| v.as_str()).unwrap_or("").into(),
                fingerprint: map.get("fingerprint").and_then(|v| v.as_str()).unwrap_or("").into(),
                certificate_pem: map.get("certificate_pem").and_then(|v| v.as_str()).unwrap_or("").into(),
                paired_at: map.get("paired_at").and_then(|v| v.as_str()).unwrap_or("").into(),
                successor_fingerprint: map
                    .get("successor_fingerprint")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                successor_certificate_pem: map
                    .get("successor_certificate_pem")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
            };
            if record.device_id.is_empty() {
                return false;
            }
            loaded.insert(record.device_id.clone(), record);
        }
        self.devices = loaded;
        true
    }

    fn reset(&mut self) {
        self.devices.clear();
        self.write(false);
    }

    fn write(&self, backup: bool) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let devices: Vec<Value> = self
            .devices
            .values()
            .map(|item| {
                json!({
                    "device_id": item.device_id,
                    "device_name": item.device_name,
                    "fingerprint": item.fingerprint,
                    "certificate_fingerprint": item.fingerprint,
                    "certificate_pem": item.certificate_pem,
                    "paired_at": item.paired_at,
                    "successor_fingerprint": item.successor_fingerprint,
                    "successor_certificate_pem": item.successor_certificate_pem,
                })
            })
            .collect();
        let signature = sign(&self.identity, &Value::Array(devices.clone())).unwrap_or_default();
        let payload = json!({
            "version": 1,
            "devices": devices,
            "signature": signature,
        });
        let temporary = self.path.with_extension("tmp");
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            if std::fs::write(&temporary, format!("{text}\n")).is_ok() {
                let _ = std::fs::rename(&temporary, &self.path);
            }
        }
        if backup {
            let copy = self.path.with_extension("json.bak");
            let _ = std::fs::copy(&self.path, copy);
        }
    }
}

fn sign(identity: &CryptoIdentity, devices: &Value) -> Result<String, String> {
    let text = String::from_utf8(identity.key_pem.clone()).map_err(|err| err.to_string())?;
    let key = SigningKey::from_pkcs8_pem(&text).map_err(|err| err.to_string())?;
    let body = canonical_json(devices);
    let signature: Signature = key.sign(&body);
    Ok(base64::engine::general_purpose::STANDARD.encode(signature.to_der()))
}

fn verify(identity: &CryptoIdentity, devices: &Value, signature: &str) -> bool {
    let Ok(der) = crypto_id::pem_to_der(&identity.certificate_pem) else {
        return false;
    };
    let Ok((_, cert)) = X509Certificate::from_der(&der) else {
        return false;
    };
    let point = cert.public_key().subject_public_key.data.as_ref();
    let Ok(key) = VerifyingKey::from_sec1_bytes(point) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(signature) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(&raw) else {
        return false;
    };
    key.verify(&canonical_json(devices), &signature).is_ok()
}
