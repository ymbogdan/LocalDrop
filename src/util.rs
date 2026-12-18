use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::Value;
use subtle::ConstantTimeEq;

pub fn lock<'a, T>(mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

pub fn data_dir() -> PathBuf {
    if let Ok(over) = std::env::var("LOCALDROP_HOME") {
        let over = over.trim();
        if !over.is_empty() {
            return PathBuf::from(over);
        }
    }
    if let Ok(base) = std::env::var("APPDATA") {
        if !base.trim().is_empty() {
            return PathBuf::from(base).join("LocalDrop");
        }
    }
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("AppData").join("Roaming").join("LocalDrop")
}

pub fn env_port(name: &str, default: u16) -> u16 {
    let Ok(raw) = std::env::var(name) else {
        return default;
    };
    let raw = raw.trim();
    if raw.chars().all(|ch| ch.is_ascii_digit()) {
        if let Ok(port) = raw.parse::<u32>() {
            if port > 0 && port < 65536 {
                return port as u16;
            }
        }
    }
    default
}

pub fn token_urlsafe(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).ok();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

pub fn token_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).ok();
    hex::encode(buf)
}

pub fn fresh_pin() -> String {
    let mut buf = [0u8; 8];
    getrandom::getrandom(&mut buf).ok();
    let value = u64::from_le_bytes(buf) % 90_000_000 + 10_000_000;
    format!("{value}")
}

pub fn ct_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.as_bytes().ct_eq(right.as_bytes()).into()
}

pub fn quote(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(decoded) = u8::from_str_radix(
                std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""),
                16,
            ) {
                out.push(decoded);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn form_decode(value: &str) -> String {
    unquote(&value.replace('+', " "))
}

pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn same_file(left: &Path, right: &Path) -> bool {
    if let (Ok(left), Ok(right)) = (left.canonicalize(), right.canonicalize()) {
        return left == right;
    }
    norm_key(left) == norm_key(right)
}

pub fn norm_key(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
}

pub fn file_uri(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    let text = text.trim_start_matches("//?/").to_string();
    let mut out = String::from("file:///");
    for ch in text.chars() {
        match ch {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '/' | ':' | '-' | '_' | '.' | '~' => out.push(ch),
            other => {
                let mut buf = [0u8; 4];
                for byte in other.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
        }
    }
    out
}

pub fn canonical_json(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canon(&mut out, value);
    out.into_bytes()
}

fn write_canon(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canon(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_canon(out, &map[*key]);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            value if (value as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", value as u32));
            }
            value if (value as u32) > 0x7f => push_unicode(out, value),
            value => out.push(value),
        }
    }
    out.push('"');
}

fn push_unicode(out: &mut String, value: char) {
    let mut buf = [0u16; 2];
    for unit in value.encode_utf16(&mut buf) {
        out.push_str(&format!("\\u{unit:04x}"));
    }
}

pub fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn redact_log(text: &str) -> String {
    let mut text = if let Some(index) = text.find("pin=") {
        format!("{}pin=***", &text[..index])
    } else {
        text.to_string()
    };
    while let Some(start) = text.find("?t=").or_else(|| text.find("&t=")) {
        let mark = start + 3;
        let end = text[mark..]
            .find(|ch: char| ch == '&' || ch.is_whitespace())
            .map(|rel| mark + rel)
            .unwrap_or(text.len());
        text.replace_range(mark..end, "***");
        break;
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_matches_python_shape() {
        let value = json!([{
            "device_name": "PC",
            "device_id": "a",
            "fingerprint": "AA"
        }]);
        let text = String::from_utf8(canonical_json(&value)).unwrap();
        assert_eq!(
            text,
            r#"[{"device_id":"a","device_name":"PC","fingerprint":"AA"}]"#
        );
    }

    #[test]
    fn pin_is_eight_digits() {
        let pin = fresh_pin();
        assert_eq!(pin.len(), 8);
        assert!(pin.chars().all(|ch| ch.is_ascii_digit()));
        assert!(pin.parse::<u32>().unwrap() >= 10_000_000);
    }
}
