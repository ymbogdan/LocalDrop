use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::util::data_dir;

pub const MAX_NAME_LENGTH: usize = 64;

#[derive(Clone, Debug)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub device_name: String,
    pub path: PathBuf,
}

impl DeviceIdentity {
    pub fn rename(&mut self, name: &str) -> Result<(), String> {
        self.device_name = normalize_device_name(name)?;
        self.save()
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let payload = serde_json::json!({
            "device_id": self.device_id,
            "device_name": self.device_name,
        });
        let text = serde_json::to_string_pretty(&payload).map_err(|err| err.to_string())?;
        let temporary = self.path.with_extension("tmp");
        std::fs::write(&temporary, format!("{text}\n")).map_err(|err| err.to_string())?;
        std::fs::rename(&temporary, &self.path).map_err(|err| err.to_string())?;
        Ok(())
    }
}

pub fn load_or_create() -> Result<DeviceIdentity, String> {
    let target = data_dir().join("identity.json");
    if target.exists() {
        return load(&target);
    }
    let identity = DeviceIdentity {
        device_id: Uuid::new_v4().to_string(),
        device_name: default_device_name(),
        path: target,
    };
    identity.save()?;
    Ok(identity)
}

fn load(path: &Path) -> Result<DeviceIdentity, String> {
    let raw = std::fs::read_to_string(path).map_err(|_| format!("Identità non valida in {}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|_| format!("Identità non valida in {}", path.display()))?;
    let device_id = value
        .get("device_id")
        .and_then(|item| item.as_str())
        .filter(|text| !text.is_empty())
        .ok_or("device_id mancante")?;
    let parsed = Uuid::parse_str(device_id).map_err(|_| "device_id non è un UUID valido")?;
    let device_name = value
        .get("device_name")
        .and_then(|item| item.as_str())
        .ok_or("device_name mancante")?;
    Ok(DeviceIdentity {
        device_id: parsed.to_string(),
        device_name: normalize_device_name(device_name)?,
        path: path.to_path_buf(),
    })
}

pub fn default_device_name() -> String {
    let name = hostname::get().unwrap_or_default();
    let name = name.to_string_lossy().trim().to_string();
    if name.is_empty() {
        "LocalDrop".into()
    } else {
        name.chars().take(MAX_NAME_LENGTH).collect()
    }
}

pub fn normalize_device_name(name: &str) -> Result<String, String> {
    let cleaned = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        return Err("Il nome del dispositivo non può essere vuoto".into());
    }
    if cleaned.chars().count() > MAX_NAME_LENGTH {
        return Err(format!(
            "Il nome del dispositivo supera {MAX_NAME_LENGTH} caratteri"
        ));
    }
    Ok(cleaned)
}

mod hostname {
    use std::ffi::OsString;
    pub fn get() -> Option<OsString> {
        std::env::var_os("COMPUTERNAME").or_else(|| std::env::var_os("HOSTNAME"))
    }
}
