use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_native_tls::TlsConnector;

use crate::names::{self, unique_destination};
use crate::util::{self, quote};

const AGENT: &str = "LocalDrop-Peer";

#[derive(Clone)]
pub struct PeerSession {
    inner: Arc<Mutex<PeerState>>,
}

struct PeerState {
    host: String,
    port: u16,
    cookie: String,
    csrf: String,
    name: String,
    device_name: String,
    look: String,
    shares: Vec<(String, String)>,
}

impl PeerSession {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(PeerState {
                host: String::new(),
                port: 0,
                cookie: String::new(),
                csrf: String::new(),
                name: String::new(),
                device_name: String::new(),
                look: "nebula".into(),
                shares: Vec::new(),
            })),
        }
    }

    pub fn set_device_name(&self, name: &str) {
        util::lock(&self.inner).device_name = name.to_string();
    }

    pub fn connected(&self) -> bool {
        !util::lock(&self.inner).host.is_empty()
    }

    pub async fn close(&self) {
        let (host, port, cookie, csrf, device_name) = {
            let state = util::lock(&self.inner);
            (
                state.host.clone(),
                state.port,
                state.cookie.clone(),
                state.csrf.clone(),
                state.device_name.clone(),
            )
        };
        if !host.is_empty() {
            let _ = exchange(&host, port, "POST", "/bye", &cookie, &csrf, b"", "text/plain", &device_name).await;
        }
        let mut state = util::lock(&self.inner);
        state.host.clear();
        state.port = 0;
        state.cookie.clear();
        state.csrf.clear();
        state.name.clear();
        state.look = "nebula".into();
        state.shares.clear();
    }

    pub async fn open(&self, targets: Vec<(String, u16)>, pin: &str, own_pin: &str) -> String {
        let digits: String = pin.chars().filter(|ch| ch.is_ascii_digit()).collect();
        if digits.len() != 8 {
            return "short".into();
        }
        if !own_pin.is_empty() && digits.len() == own_pin.len() && util::ct_eq(&digits, own_pin) {
            return "self".into();
        }
        let mut refused = false;
        for (host, port) in targets {
            match self.login(&host, port, &digits).await {
                "ok" => return String::new(),
                "refused" => refused = true,
                _ => {}
            }
        }
        if refused { "refused".into() } else { "missing".into() }
    }

    pub async fn snapshot(&self) -> Option<Value> {
        let (host, port, cookie) = {
            let state = util::lock(&self.inner);
            (state.host.clone(), state.port, state.cookie.clone())
        };
        if host.is_empty() {
            return None;
        }
        let response = exchange(&host, port, "GET", "/desk", &cookie, "", b"", "", &util::lock(&self.inner).device_name).await.ok()?;
        if response.status != 200 {
            return None;
        }
        let payload: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if payload.get("ok").and_then(|item| item.as_bool()) != Some(true) {
            return None;
        }
        let mut shares = Vec::new();
        if let Some(items) = payload.get("shares").and_then(|item| item.as_array()) {
            for item in items {
                let id = item.get("id").and_then(|value| value.as_str()).unwrap_or("");
                if names::is_id(id) {
                    shares.push((id.to_string(), item.get("name").and_then(|value| value.as_str()).unwrap_or("file").to_string()));
                }
            }
        }
        let mut state = util::lock(&self.inner);
        if state.host != host {
            return None;
        }
        if let Some(csrf) = payload.get("csrf").and_then(|value| value.as_str()) {
            if !csrf.is_empty() {
                state.csrf = csrf.to_string();
            }
        }
        state.name = payload.get("name").and_then(|value| value.as_str()).unwrap_or(&host).to_string();
        state.look = payload.get("look").and_then(|value| value.as_str()).unwrap_or("nebula").to_string();
        state.shares = shares;
        Some(serde_json::json!({
            "name": state.name,
            "look": state.look,
            "shares": state.shares.iter().map(|(id, name)| serde_json::json!({"id": id, "name": name})).collect::<Vec<_>>(),
        }))
    }

    pub async fn upload(&self, paths: &[PathBuf]) -> bool {
        let (host, port, cookie, csrf, name) = {
            let state = util::lock(&self.inner);
            (state.host.clone(), state.port, state.cookie.clone(), state.csrf.clone(), state.device_name.clone())
        };
        let files: Vec<&Path> = paths.iter().map(PathBuf::as_path).filter(|path| path.is_file()).collect();
        if host.is_empty() || files.is_empty() {
            return false;
        }
        let boundary = "localdrop-peer";
        let mut body = Vec::new();
        for path in files {
            let filename = path.file_name().and_then(|item| item.to_str()).unwrap_or("file").replace('"', "");
            body.extend(format!("--{boundary}\r\n").into_bytes());
            body.extend(format!("Content-Disposition: form-data; name=\"files\"; filename=\"{filename}\"\r\n").into_bytes());
            body.extend(b"Content-Type: application/octet-stream\r\n\r\n");
            if let Ok(bytes) = std::fs::read(path) {
                body.extend(bytes);
            }
            body.extend(b"\r\n");
        }
        body.extend(format!("--{boundary}--\r\n").into_bytes());
        exchange(&host, port, "POST", "/upload", &cookie, &csrf, &body, &format!("multipart/form-data; boundary={boundary}"), &name)
            .await
            .map(|response| response.status == 200 || response.status == 303)
            .unwrap_or(false)
    }

    pub async fn dismiss(&self, ids: &[String]) -> bool {
        let clean: Vec<String> = ids.iter().filter(|id| names::is_id(id)).cloned().collect();
        let (host, port, cookie, csrf, name) = {
            let mut state = util::lock(&self.inner);
            if !clean.is_empty() {
                let drop = clean.iter().cloned().collect::<std::collections::HashSet<_>>();
                state.shares.retain(|(id, _)| !drop.contains(id));
            }
            (state.host.clone(), state.port, state.cookie.clone(), state.csrf.clone(), state.device_name.clone())
        };
        if host.is_empty() || clean.is_empty() {
            return false;
        }
        let body = clean.iter().map(|id| format!("id={}", quote(id))).collect::<Vec<_>>().join("&");
        exchange(&host, port, "POST", "/dismiss", &cookie, &csrf, body.as_bytes(), "application/x-www-form-urlencoded", &name)
            .await
            .map(|response| response.status == 200)
            .unwrap_or(false)
    }

    pub async fn clips(&self) -> Option<Value> {
        let (host, port, cookie, name) = {
            let state = util::lock(&self.inner);
            (state.host.clone(), state.port, state.cookie.clone(), state.device_name.clone())
        };
        if host.is_empty() {
            return None;
        }
        let response = exchange(&host, port, "GET", "/clips", &cookie, "", b"", "", &name).await.ok()?;
        if response.status != 200 {
            return None;
        }
        serde_json::from_slice(&response.body).ok()
    }

    pub async fn send_clip(&self, text: &str) -> bool {
        let (host, port, cookie, csrf, name) = {
            let state = util::lock(&self.inner);
            (state.host.clone(), state.port, state.cookie.clone(), state.csrf.clone(), state.device_name.clone())
        };
        if host.is_empty() || text.trim().is_empty() {
            return false;
        }
        let body = format!("text={}", quote(text));
        exchange(&host, port, "POST", "/clip", &cookie, &csrf, body.as_bytes(), "application/x-www-form-urlencoded", &name)
            .await
            .map(|response| response.status == 200)
            .unwrap_or(false)
    }

    pub async fn download(&self, file_id: &str, folder: &Path) -> Option<PathBuf> {
        if !names::is_id(file_id) {
            return None;
        }
        let (host, port, cookie, name, label) = {
            let state = util::lock(&self.inner);
            let label = state.shares.iter().find(|(id, _)| id == file_id).map(|(_, name)| name.clone()).unwrap_or_else(|| "file".into());
            (state.host.clone(), state.port, state.cookie.clone(), state.device_name.clone(), label)
        };
        if host.is_empty() {
            return None;
        }
        let response = exchange(&host, port, "GET", &format!("/file/{file_id}"), &cookie, "", b"", "", &name).await.ok()?;
        if response.status != 200 {
            return None;
        }
        std::fs::create_dir_all(folder).ok()?;
        let target = unique_destination(folder, &label).ok()?;
        let partial = target.with_file_name(format!("{}{}", target.file_name()?.to_str()?, ".localdrop-partial"));
        std::fs::write(&partial, response.body).ok()?;
        std::fs::rename(&partial, &target).ok()?;
        Some(target)
    }

    async fn login(&self, host: &str, port: u16, pin: &str) -> &'static str {
        let page = match exchange(host, port, "GET", "/", "", "", b"", "", &util::lock(&self.inner).device_name).await {
            Ok(page) => page,
            Err(_) => return "missing",
        };
        let html = String::from_utf8_lossy(&page.body);
        let Some(token) = csrf_from_html(&html) else {
            return "missing";
        };
        if page.status != 200 {
            return "missing";
        }
        let body = format!("pin={}&csrf={}", quote(pin), quote(&token));
        let opened = match exchange(host, port, "POST", "/unlock", "", "", body.as_bytes(), "application/x-www-form-urlencoded", &util::lock(&self.inner).device_name).await {
            Ok(opened) => opened,
            Err(_) => return "missing",
        };
        if opened.status != 303 {
            return if opened.status == 401 || opened.status == 403 { "refused" } else { "missing" };
        }
        let Some(cookie) = cookie_from(&opened.headers) else {
            return "missing";
        };
        let desk = match exchange(host, port, "GET", "/desk", &cookie, "", b"", "", &util::lock(&self.inner).device_name).await {
            Ok(desk) => desk,
            Err(_) => return "missing",
        };
        if desk.status != 200 {
            return "missing";
        }
        let payload: Value = serde_json::from_slice(&desk.body).unwrap_or(Value::Null);
        if payload.get("ok").and_then(|item| item.as_bool()) != Some(true) {
            return "missing";
        }
        let mut shares = Vec::new();
        if let Some(items) = payload.get("shares").and_then(|item| item.as_array()) {
            for item in items {
                let id = item.get("id").and_then(|value| value.as_str()).unwrap_or("");
                if names::is_id(id) {
                    shares.push((id.to_string(), item.get("name").and_then(|v| v.as_str()).unwrap_or("file").to_string()));
                }
            }
        }
        let mut state = util::lock(&self.inner);
        state.host = host.to_string();
        state.port = port;
        state.cookie = cookie;
        state.csrf = payload.get("csrf").and_then(|v| v.as_str()).unwrap_or(&token).to_string();
        state.name = payload.get("name").and_then(|v| v.as_str()).unwrap_or(host).to_string();
        state.look = payload.get("look").and_then(|v| v.as_str()).unwrap_or("nebula").to_string();
        state.shares = shares;
        "ok"
    }
}

impl PeerState {
    fn empty() -> Self {
        Self {
            host: String::new(),
            port: 0,
            cookie: String::new(),
            csrf: String::new(),
            name: String::new(),
            device_name: String::new(),
            look: "nebula".into(),
            shares: Vec::new(),
        }
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn exchange(host: &str, port: u16, method: &str, path: &str, cookie: &str, csrf: &str, body: &[u8], content_type: &str, name: &str) -> Result<HttpResponse, ()> {
    let stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect((host, port))).await.map_err(|_| ())?.map_err(|_| ())?;
    let connector = TlsConnector::from(client_config());
    let mut tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(host, stream)).await.map_err(|_| ())?.map_err(|_| ())?;
    let mut header = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nConnection: close\r\n");
    if !name.is_empty() {
        header.push_str(&format!("X-LocalDrop-Name: {}\r\n", quote(name)));
    }
    if !cookie.is_empty() {
        header.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if !csrf.is_empty() {
        header.push_str(&format!("X-LocalDrop-CSRF: {csrf}\r\n"));
    }
    if !content_type.is_empty() {
        header.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        header.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    header.push_str("\r\n");
    tls.write_all(header.as_bytes()).await.map_err(|_| ())?;
    if !body.is_empty() {
        tls.write_all(body).await.map_err(|_| ())?;
    }
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(120), tls.read_to_end(&mut raw)).await;
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse, ()> {
    let split = raw.windows(4).position(|window| window == b"\r\n\r\n").ok_or(())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("").split(' ').nth(1).unwrap_or("0").parse::<u16>().unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok(HttpResponse { status, headers, body })
}

fn csrf_from_html(html: &str) -> Option<String> {
    let key = "name=\"csrf\" value=\"";
    let start = html.find(key)? + key.len();
    let end = html[start..].find('"')? + start;
    Some(html[start..end].to_string())
}

fn cookie_from(headers: &HashMap<String, String>) -> Option<String> {
    let header = headers.get("set-cookie")?;
    for part in header.split(';') {
        let item = part.trim();
        if item.starts_with("ld=") {
            return Some(item.to_string());
        }
    }
    None
}

fn client_config() -> native_tls::TlsConnector {
    let mut builder = native_tls::TlsConnector::builder();
    builder.danger_accept_invalid_certs(true);
    builder.danger_accept_invalid_hostnames(true);
    builder.build().unwrap_or_else(|_| native_tls::TlsConnector::builder().build().expect("tls"))
}
