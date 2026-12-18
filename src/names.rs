use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use crate::util::unquote;

pub struct SecurityError {
    pub code: String,
    pub message: String,
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub fn decoded_filename(filename: &str) -> String {
    let mut cleaned = filename.to_string();
    for _ in 0..8 {
        let decoded = unquote(&cleaned);
        if decoded == cleaned {
            break;
        }
        cleaned = decoded;
    }
    if cleaned != filename && unquote(&cleaned) != cleaned && count_changes(filename) >= 8 {
        return "file".into();
    }
    cleaned.nfc().collect()
}

fn count_changes(filename: &str) -> usize {
    let mut cleaned = filename.to_string();
    let mut changes = 0;
    for _ in 0..8 {
        let decoded = unquote(&cleaned);
        if decoded == cleaned {
            break;
        }
        cleaned = decoded;
        changes += 1;
    }
    changes
}

pub fn validate_filename(filename: &str) -> Result<String, SecurityError> {
    if filename.is_empty() || filename != filename.trim() {
        return rejected();
    }
    let filename = decoded_filename(filename);
    let filename = filename.trim().to_string();
    if filename.is_empty() || filename != filename.trim() {
        return rejected();
    }
    if filename.contains('\0') || filename.contains('/') || filename.contains('\\') || filename.contains(':')
    {
        return rejected();
    }
    if filename.chars().any(|ch| (ch as u32) < 32 || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return rejected();
    }
    if filename == "." || filename == ".." || filename.contains("..") {
        return rejected();
    }
    if Path::new(&filename).file_name().and_then(|name| name.to_str()) != Some(filename.as_str()) {
        return rejected();
    }
    let stem = Path::new(&filename)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        return rejected();
    }
    Ok(filename)
}

pub fn safe_name(raw: &str) -> String {
    let mut decoded = decoded_filename(raw);
    if decoded == "file" && raw != "file" {
        let mut changed = raw.to_string();
        let mut exhausted = true;
        for _ in 0..8 {
            let next = unquote(&changed);
            if next == changed {
                exhausted = false;
                break;
            }
            changed = next;
        }
        if exhausted {
            return "file".into();
        }
        decoded = changed;
    }
    decoded = decoded.replace('\\', "/");
    let cleaned = decoded.split('/').next_back().unwrap_or("").trim();
    let cleaned: String = cleaned
        .chars()
        .filter(|ch| (*ch as u32) >= 32 && !matches!(*ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        .collect();
    let cleaned: String = cleaned.nfc().collect::<String>().trim().trim_matches('.').to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "file".into();
    }
    let stem = Path::new(&cleaned)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        return "file".into();
    }
    validate_filename(&cleaned).unwrap_or_else(|_| "file".into())
}

pub fn unique_destination(directory: &Path, filename: &str) -> Result<PathBuf, SecurityError> {
    let root = directory;
    let _ = std::fs::create_dir_all(root);
    let base = destination_path(root, filename)?;
    if !base.exists() {
        return Ok(base);
    }
    let stem = base.file_stem().and_then(|name| name.to_str()).unwrap_or("file");
    let suffix = base.extension().and_then(|name| name.to_str()).unwrap_or("");
    let mut index = 1u32;
    loop {
        let name = if suffix.is_empty() {
            format!("{stem} ({index})")
        } else {
            format!("{stem} ({index}).{suffix}")
        };
        let candidate = base.parent().unwrap_or(root).join(name);
        if candidate.parent() != base.parent() {
            return Err(invalid());
        }
        if !candidate.exists() {
            return Ok(candidate);
        }
        index += 1;
    }
}

fn destination_path(directory: &Path, filename: &str) -> Result<PathBuf, SecurityError> {
    let _ = std::fs::create_dir_all(directory);
    let root = directory.canonicalize().unwrap_or_else(|_| directory.to_path_buf());
    let name = validate_filename(filename)?;
    let final_path = root.join(&name);
    if final_path.parent() != Some(root.as_path()) {
        return Err(invalid());
    }
    Ok(final_path)
}

fn rejected() -> Result<String, SecurityError> {
    Err(invalid())
}

fn invalid() -> SecurityError {
    SecurityError {
        code: "REJECTED".into(),
        message: "Invalid filename".into(),
    }
}

pub fn is_id(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
}
