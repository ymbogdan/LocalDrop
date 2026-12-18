use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::text::normalize_language;
use crate::util::data_dir;

pub const DEFAULT_MAX_FILE: u64 = 8 * 1024 * 1024 * 1024;
pub const DEFAULT_SLOTS: u32 = 2;

const LOOKS: &[&str] = &[
    "nebula",
    "crimson",
    "sapphire",
    "jungle",
    "purple-rain",
    "moon",
    "tiffany",
];

pub fn appearance(value: &str) -> String {
    let mut text = value.trim().to_ascii_lowercase().replace(' ', "-");
    text = match text.as_str() {
        "glass" => "nebula".into(),
        "violet" => "purple-rain".into(),
        "green" => "jungle".into(),
        "electric" => "sapphire".into(),
        other => other.to_string(),
    };
    if LOOKS.contains(&text.as_str()) {
        text
    } else {
        "nebula".into()
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub download_dir: PathBuf,
    pub max_file_bytes: u64,
    pub max_concurrent_transfers: u32,
    pub share_clipboard: bool,
    pub expire_minutes: u32,
    pub language: String,
    pub appearance: String,
}

impl Settings {
    pub fn path() -> PathBuf {
        data_dir().join("settings.json")
    }

    pub fn load(path: &Path) -> Self {
        let default_dir = crate::platform::default_download_dir();
        if !path.exists() {
            let settings = Self {
                download_dir: default_dir,
                max_file_bytes: DEFAULT_MAX_FILE,
                max_concurrent_transfers: DEFAULT_SLOTS,
                share_clipboard: true,
                expire_minutes: 5,
                language: "en".into(),
                appearance: "nebula".into(),
            };
            settings.save(path);
            return settings;
        }
        let raw = std::fs::read_to_string(path).ok();
        let value: Value = raw
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(Value::Null);
        let minutes = value
            .get("expire_minutes")
            .and_then(|item| item.as_i64())
            .unwrap_or(5);
        let share = match value.get("share_clipboard") {
            None => true,
            Some(item) => item.as_bool().unwrap_or(true),
        };
        Self {
            download_dir: value
                .get("download_dir")
                .and_then(|item| item.as_str())
                .filter(|text| !text.is_empty())
                .map(PathBuf::from)
                .unwrap_or(default_dir),
            max_file_bytes: value
                .get("max_file_bytes")
                .and_then(|item| item.as_u64())
                .unwrap_or(DEFAULT_MAX_FILE),
            max_concurrent_transfers: value
                .get("max_concurrent_transfers")
                .and_then(|item| item.as_u64())
                .unwrap_or(DEFAULT_SLOTS as u64) as u32,
            share_clipboard: share,
            expire_minutes: minutes.clamp(1, 240) as u32,
            language: normalize_language(
                value.get("language").and_then(|item| item.as_str()).unwrap_or("en"),
            )
            .into(),
            appearance: appearance(
                value
                    .get("appearance")
                    .and_then(|item| item.as_str())
                    .unwrap_or("nebula"),
            ),
        }
    }

    pub fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let payload = serde_json::json!({
            "download_dir": self.download_dir.to_string_lossy(),
            "max_file_bytes": self.max_file_bytes,
            "max_concurrent_transfers": self.max_concurrent_transfers,
            "share_clipboard": self.share_clipboard,
            "expire_minutes": self.expire_minutes,
            "language": normalize_language(&self.language),
            "appearance": appearance(&self.appearance),
        });
        let _ = std::fs::write(path, format!("{payload:#}\n").replace("\n  ", "\n  "));
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let _ = std::fs::write(path, format!("{text}\n"));
        }
    }
}
