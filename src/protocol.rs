use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::identity::{normalize_device_name, MAX_NAME_LENGTH};

pub const PROTOCOL_VERSION: i64 = 1;
pub const MAX_CONTROL: usize = 64 * 1024;
pub const DISCOVERY_PORT: u16 = 47821;
pub const TCP_PORT: u16 = 47822;
pub const PHONE_PORT: u16 = 47823;
const MAX_FILE: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Message {
    pub kind: String,
    pub version: i64,
    pub request_id: Option<String>,
    pub transfer_id: Option<String>,
    pub payload: Map<String, Value>,
    pub data: Vec<u8>,
}

pub struct ProtocolError(pub String);

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

pub fn encode(message: &Message) -> Result<Vec<u8>, ProtocolError> {
    let value = message_value(message);
    let body = serde_json::to_vec(&value).map_err(|_| ProtocolError("MALFORMED_MESSAGE".into()))?;
    if body.len() > MAX_CONTROL {
        return Err(ProtocolError("INVALID_MESSAGE_SIZE".into()));
    }
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    Ok(out)
}

pub fn decode(frame: &[u8]) -> Result<Message, ProtocolError> {
    if frame.len() < 4 {
        return Err(ProtocolError("MALFORMED_MESSAGE".into()));
    }
    let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    if size == 0 || size > MAX_CONTROL || frame.len() < 4 + size {
        return Err(ProtocolError("INVALID_MESSAGE_SIZE".into()));
    }
    let value: Value = serde_json::from_slice(&frame[4..4 + size])
        .map_err(|_| ProtocolError("MALFORMED_MESSAGE".into()))?;
    let Value::Object(map) = value else {
        return Err(ProtocolError("MALFORMED_MESSAGE".into()));
    };
    parse_map(&map)
}

fn message_value(message: &Message) -> Value {
    if message.kind == "HELLO" {
        let mut body = json!({
            "type": "HELLO",
            "protocol_version": PROTOCOL_VERSION,
            "device_id": message.payload.get("device_id").and_then(|v| v.as_str()).unwrap_or(""),
            "device_name": message.payload.get("device_name").and_then(|v| v.as_str()).unwrap_or(""),
        });
        if let (Some(cert), Some(proof)) = (
            message.payload.get("successor_certificate").and_then(|v| v.as_str()),
            message.payload.get("successor_proof").and_then(|v| v.as_str()),
        ) {
            if !cert.is_empty() && !proof.is_empty() {
                body["successor_certificate"] = Value::String(cert.into());
                body["successor_proof"] = Value::String(proof.into());
            }
        }
        return body;
    }
    let mut payload = Map::new();
    for (key, value) in &message.payload {
        if key != "data" {
            payload.insert(key.clone(), value.clone());
        }
    }
    let mut body = Map::new();
    body.insert("type".into(), Value::String(message.kind.clone()));
    body.insert("protocol_version".into(), json!(message.version));
    body.insert("payload".into(), Value::Object(payload));
    if let Some(id) = &message.request_id {
        body.insert("request_id".into(), Value::String(id.clone()));
    }
    if let Some(id) = &message.transfer_id {
        if matches!(message.kind.as_str(), "TRANSFER_COMPLETE" | "TRANSFER_CANCEL" | "TRANSFER_DATA") {
            body.insert("transfer_id".into(), Value::String(id.clone()));
        }
    }
    Value::Object(body)
}

fn parse_map(map: &Map<String, Value>) -> Result<Message, ProtocolError> {
    let kind = map
        .get("type")
        .and_then(|value| value.as_str())
        .ok_or(ProtocolError("INVALID_MESSAGE".into()))?
        .to_string();
    let version = map
        .get("protocol_version")
        .and_then(|value| value.as_i64())
        .ok_or(ProtocolError("UNSUPPORTED_PROTOCOL_VERSION".into()))?;
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError("UNSUPPORTED_PROTOCOL_VERSION".into()));
    }
    let request_id = optional_uuid(map.get("request_id"))?;
    let transfer_id = optional_uuid(map.get("transfer_id"))?;
    if kind == "HELLO" {
        let device_id = required_uuid(map.get("device_id"), "device")?;
        let device_name = required_name(map.get("device_name"))?;
        let mut payload = Map::new();
        payload.insert("device_id".into(), Value::String(device_id));
        payload.insert("device_name".into(), Value::String(device_name));
        if let (Some(cert), Some(proof)) = (
            map.get("successor_certificate").and_then(|v| v.as_str()),
            map.get("successor_proof").and_then(|v| v.as_str()),
        ) {
            if !cert.is_empty() && !proof.is_empty() && cert.len() <= 20_000 && proof.len() <= 2_000 {
                payload.insert("successor_certificate".into(), Value::String(cert.into()));
                payload.insert("successor_proof".into(), Value::String(proof.into()));
            }
        }
        return Ok(Message {
            kind,
            version,
            request_id,
            transfer_id: None,
            payload,
            data: Vec::new(),
        });
    }
    let raw = map
        .get("payload")
        .and_then(|value| value.as_object())
        .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
    let (payload, data, nested_transfer) = parse_payload(&kind, raw)?;
    Ok(Message {
        kind,
        version,
        request_id,
        transfer_id: transfer_id.or(nested_transfer),
        payload,
        data,
    })
}

fn parse_payload(
    kind: &str,
    raw: &Map<String, Value>,
) -> Result<(Map<String, Value>, Vec<u8>, Option<String>), ProtocolError> {
    let mut payload = Map::new();
    let mut data = Vec::new();
    let mut transfer = None;
    match kind {
        "PAIR_REQUEST" => {
            payload.insert(
                "device_id".into(),
                Value::String(required_uuid(raw.get("device_id"), "device")?),
            );
            payload.insert(
                "device_name".into(),
                Value::String(required_name(raw.get("device_name"))?),
            );
        }
        "PAIR_RESPONSE" => {
            let accepted = raw
                .get("accepted")
                .and_then(|value| value.as_bool())
                .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
            payload.insert("accepted".into(), Value::Bool(accepted));
        }
        "TRANSFER_REQUEST" => {
            let id = required_uuid(raw.get("transfer_id"), "transfer_id")?;
            payload.insert("transfer_id".into(), Value::String(id.clone()));
            payload.insert(
                "file_name".into(),
                Value::String(validate_file_name(raw.get("file_name"))?),
            );
            payload.insert("file_size".into(), Value::from(file_size(raw.get("file_size"))?));
            payload.insert("file_hash".into(), Value::String(sha256(raw.get("file_hash"))?));
            payload.insert("mime_type".into(), Value::String(mime(raw.get("mime_type"))?));
            transfer = Some(id);
        }
        "TRANSFER_ACCEPT" | "TRANSFER_START" => {
            let id = required_uuid(raw.get("transfer_id"), "transfer_id")?;
            payload.insert("transfer_id".into(), Value::String(id.clone()));
            transfer = Some(id);
        }
        "TRANSFER_REJECT" => {
            let id = required_uuid(raw.get("transfer_id"), "transfer_id")?;
            payload.insert("transfer_id".into(), Value::String(id.clone()));
            payload.insert(
                "reason".into(),
                Value::String(text_field(raw.get("reason"), 64)?),
            );
            transfer = Some(id);
        }
        "TRANSFER_COMPLETE" => {
            payload.insert("sha256".into(), Value::String(sha256(raw.get("sha256"))?));
        }
        "TRANSFER_DATA" => {
            let offset = raw
                .get("offset")
                .and_then(|value| value.as_u64())
                .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
            let encoded = raw
                .get("data_b64")
                .and_then(|value| value.as_str())
                .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
            data = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded)
                .map_err(|_| ProtocolError("INVALID_PAYLOAD".into()))?;
            if data.len() > 32 * 1024 {
                return Err(ProtocolError("INVALID_PAYLOAD".into()));
            }
            payload.insert("offset".into(), Value::from(offset));
            payload.insert("data_b64".into(), Value::String(encoded.into()));
        }
        "TRANSFER_CANCEL" => {
            payload.insert(
                "reason".into(),
                Value::String(text_field(raw.get("reason"), 64)?),
            );
        }
        "ERROR" => {
            payload.insert("code".into(), Value::String(text_field(raw.get("code"), 64)?));
            payload.insert(
                "message".into(),
                Value::String(text_field(raw.get("message").or(Some(&Value::String(String::new()))), 256)?),
            );
        }
        _ => return Err(ProtocolError("INVALID_MESSAGE".into())),
    }
    Ok((payload, data, transfer))
}

fn optional_uuid(value: Option<&Value>) -> Result<Option<String>, ProtocolError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(_) => Ok(Some(required_uuid(value, "id")?)),
    }
}

fn required_uuid(value: Option<&Value>, _field: &str) -> Result<String, ProtocolError> {
    let text = value
        .and_then(|item| item.as_str())
        .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
    Uuid::parse_str(text)
        .map(|id| id.to_string())
        .map_err(|_| ProtocolError("INVALID_PAYLOAD".into()))
}

fn required_name(value: Option<&Value>) -> Result<String, ProtocolError> {
    let text = value
        .and_then(|item| item.as_str())
        .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
    normalize_device_name(text).map_err(|_| ProtocolError("INVALID_PAYLOAD".into()))
}

fn validate_file_name(value: Option<&Value>) -> Result<String, ProtocolError> {
    let name = value
        .and_then(|item| item.as_str())
        .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
    if name.is_empty() || name != name.trim() || name.chars().count() > 255 {
        return Err(ProtocolError("INVALID_PAYLOAD".into()));
    }
    if name.chars().any(|ch| matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\' | '\0'))
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.ends_with(' ')
        || name.ends_with('.')
    {
        return Err(ProtocolError("INVALID_PAYLOAD".into()));
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err(ProtocolError("INVALID_PAYLOAD".into()));
    }
    let _ = MAX_NAME_LENGTH;
    Ok(name.to_string())
}

fn file_size(value: Option<&Value>) -> Result<u64, ProtocolError> {
    let size = value
        .and_then(|item| item.as_u64())
        .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
    if size > MAX_FILE {
        return Err(ProtocolError("INVALID_PAYLOAD".into()));
    }
    Ok(size)
}

fn sha256(value: Option<&Value>) -> Result<String, ProtocolError> {
    let text = value
        .and_then(|item| item.as_str())
        .ok_or(ProtocolError("INVALID_PAYLOAD".into()))?;
    if text.len() != 64 || !text.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(ProtocolError("INVALID_PAYLOAD".into()));
    }
    Ok(text.to_ascii_lowercase())
}

fn mime(value: Option<&Value>) -> Result<String, ProtocolError> {
    match value {
        None => Ok(String::new()),
        Some(Value::String(text)) if text.len() <= 127 && !text.chars().any(|ch| (ch as u32) < 32) => {
            Ok(text.clone())
        }
        _ => Err(ProtocolError("INVALID_PAYLOAD".into())),
    }
}

fn text_field(value: Option<&Value>, limit: usize) -> Result<String, ProtocolError> {
    let text = value.and_then(|item| item.as_str()).unwrap_or("");
    if text.len() > limit {
        return Err(ProtocolError("INVALID_PAYLOAD".into()));
    }
    Ok(text.to_string())
}

pub fn hello(device_id: &str, device_name: &str) -> Message {
    let mut payload = Map::new();
    payload.insert("device_id".into(), Value::String(device_id.into()));
    payload.insert("device_name".into(), Value::String(device_name.into()));
    Message {
        kind: "HELLO".into(),
        version: PROTOCOL_VERSION,
        request_id: None,
        transfer_id: None,
        payload,
        data: Vec::new(),
    }
}

pub fn pair_request(device_id: &str, device_name: &str) -> Message {
    let mut payload = Map::new();
    payload.insert("device_id".into(), Value::String(device_id.into()));
    payload.insert("device_name".into(), Value::String(device_name.into()));
    Message {
        kind: "PAIR_REQUEST".into(),
        version: PROTOCOL_VERSION,
        request_id: Some(new_id()),
        transfer_id: None,
        payload,
        data: Vec::new(),
    }
}

pub fn pair_response(request_id: &str, accepted: bool) -> Message {
    let mut payload = Map::new();
    payload.insert("accepted".into(), Value::Bool(accepted));
    Message {
        kind: "PAIR_RESPONSE".into(),
        version: PROTOCOL_VERSION,
        request_id: Some(request_id.into()),
        transfer_id: None,
        payload,
        data: Vec::new(),
    }
}

pub fn error_message(code: &str, message: &str, request_id: Option<&str>) -> Message {
    let mut payload = Map::new();
    payload.insert("code".into(), Value::String(code.into()));
    payload.insert("message".into(), Value::String(message.chars().take(256).collect()));
    Message {
        kind: "ERROR".into(),
        version: PROTOCOL_VERSION,
        request_id: request_id.map(|item| item.to_string()),
        transfer_id: None,
        payload,
        data: Vec::new(),
    }
}

pub fn str_field(message: &Message, key: &str) -> String {
    message
        .payload
        .get(key)
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn u64_field(message: &Message, key: &str) -> u64 {
    message.payload.get(key).and_then(|value| value.as_u64()).unwrap_or(0)
}

pub fn bool_field(message: &Message, key: &str) -> bool {
    message.payload.get(key).and_then(|value| value.as_bool()).unwrap_or(false)
}
