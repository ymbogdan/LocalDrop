use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::task::JoinHandle;

use crate::bundle::{self, is_bundle_file};
use crate::diary;
use crate::lan;
use crate::names::{self, safe_name};
use crate::text::{self, tr};
use crate::util::{self, ct_eq, fresh_pin, token_hex, token_urlsafe};

use super::cert::Material;
use super::media::{self, apply_capture_time, file_card, photo_metadata};

const PARTIAL: &str = ".localdrop-partial";
const PIN_TTL: Duration = Duration::from_secs(24 * 60 * 60);

pub type Emit = Arc<dyn Fn(&str, Value) + Send + Sync>;

#[derive(Clone)]
pub struct Phone {
    inner: Arc<Inner>,
}

struct Inner {
    state: std::sync::Mutex<State>,
    emit: Emit,
    server: std::sync::Mutex<Option<JoinHandle<()>>>,
    stop: AtomicBool,
}

struct State {
    download_dir: PathBuf,
    max_file_bytes: u64,
    cert_dir: PathBuf,
    pin: String,
    pin_born: Instant,
    token: String,
    form_token: String,
    gate: String,
    fingerprint: String,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    cert_names: Vec<String>,
    port: u16,
    ticket: String,
    ticket_until: Instant,
    ticket_hits: u32,
    ticket_adopted: bool,
    tickets: HashMap<String, Instant>,
    names: HashMap<String, String>,
    shares: Vec<Stored>,
    inbox: Vec<Stored>,
    phone_sent: Vec<Stored>,
    pc_sent: Vec<Stored>,
    received: Vec<String>,
    targets: HashMap<String, HashSet<String>>,
    born: HashMap<String, Instant>,
    phones: HashMap<String, Presence>,
    computers: HashMap<String, Presence>,
    kicked: HashSet<String>,
    paused: HashSet<String>,
    stopped: HashSet<String>,
    clips: Vec<Clip>,
    share_clipboard: bool,
    expire: Duration,
    language: String,
    appearance: String,
    device_name: String,
    phone_seen: Option<Instant>,
    phone_refresh: bool,
    last_progress: Instant,
    ip_fail: HashMap<String, u32>,
    ip_lock: HashMap<String, Instant>,
    scope_fail: HashMap<String, Vec<Instant>>,
    scope_lock: HashMap<String, Instant>,
    global_fail: Vec<Instant>,
    staging: PathBuf,
    sent_dir: PathBuf,
}

struct Stored {
    id: String,
    path: PathBuf,
}

struct Presence {
    seen: Instant,
    name: String,
    sending: String,
}

struct Clip {
    id: String,
    text: String,
    way: String,
}

impl Phone {
    pub fn new(download_dir: PathBuf, max_file_bytes: u64, cert_dir: PathBuf, emit: Emit) -> Self {
        let staging = std::env::temp_dir().join(format!("localdrop-inbox-{}", std::process::id()));
        let sent_dir = std::env::temp_dir().join(format!("localdrop-sent-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&staging);
        let _ = std::fs::create_dir_all(&sent_dir);
        let now = Instant::now();
        Self {
            inner: Arc::new(Inner {
                emit,
                server: std::sync::Mutex::new(None),
                stop: AtomicBool::new(false),
                state: std::sync::Mutex::new(State {
                    download_dir,
                    max_file_bytes,
                    cert_dir,
                    pin: fresh_pin(),
                    pin_born: now,
                    token: token_urlsafe(32),
                    form_token: token_urlsafe(32),
                    gate: token_urlsafe(18),
                    fingerprint: String::new(),
                    cert_pem: Vec::new(),
                    key_pem: Vec::new(),
                    cert_names: Vec::new(),
                    port: crate::protocol::PHONE_PORT,
                    ticket: String::new(),
                    ticket_until: now,
                    ticket_hits: 0,
                    ticket_adopted: false,
                    tickets: HashMap::new(),
                    names: HashMap::new(),
                    shares: Vec::new(),
                    inbox: Vec::new(),
                    phone_sent: Vec::new(),
                    pc_sent: Vec::new(),
                    received: Vec::new(),
                    targets: HashMap::new(),
                    born: HashMap::new(),
                    phones: HashMap::new(),
                    computers: HashMap::new(),
                    kicked: HashSet::new(),
                    paused: HashSet::new(),
                    stopped: HashSet::new(),
                    clips: Vec::new(),
                    share_clipboard: true,
                    expire: Duration::from_secs(300),
                    language: "en".into(),
                    appearance: "nebula".into(),
                    device_name: String::new(),
                    phone_seen: None,
                    phone_refresh: false,
                    last_progress: now,
                    ip_fail: HashMap::new(),
                    ip_lock: HashMap::new(),
                    scope_fail: HashMap::new(),
                    scope_lock: HashMap::new(),
                    global_fail: Vec::new(),
                    staging,
                    sent_dir,
                }),
            }),
        }
    }

    pub async fn start(&self, port: u16) {
        self.inner.stop.store(false, Ordering::SeqCst);
        self.listen(port).await;
        let phone = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if phone.inner.stop.load(Ordering::SeqCst) {
                    break;
                }
                phone.expire_tick();
            }
        });
    }

    pub async fn stop(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        self.abort_server().await;
        let (staging, sent) = {
            let state = util::lock(&self.inner.state);
            (state.staging.clone(), state.sent_dir.clone())
        };
        let _ = std::fs::remove_dir_all(staging);
        let _ = std::fs::remove_dir_all(sent);
    }

    async fn listen(&self, port: u16) {
        let hosts = lan::ipv4_hosts();
        let cert_dir = util::lock(&self.inner.state).cert_dir.clone();
        let material = super::cert::material(&cert_dir, &hosts);
        {
            let mut state = util::lock(&self.inner.state);
            state.cert_pem = material.cert_pem.clone();
            state.key_pem = material.key_pem.clone();
            state.fingerprint = material.fingerprint;
            state.cert_names = hosts;
            state.port = port;
        }
        if material.cert_pem.is_empty() {
            diary::warn("Phone certificate missing");
            return;
        }
        self.abort_server().await;
        let phone = self.clone();
        let task = tokio::spawn(async move {
            if let Err(err) = super::http::serve(phone, port).await {
                diary::warn(&format!("Phone server stopped: {err}"));
            }
        });
        *util::lock(&self.inner.server) = Some(task);
        diary::info(&format!("Phone page on port {port}"));
    }

    async fn abort_server(&self) {
        if let Some(task) = util::lock(&self.inner.server).take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub async fn urls(&self) -> Vec<String> {
        let hosts = lan::ipv4_hosts();
        let (changed, running, port) = {
            let state = util::lock(&self.inner.state);
            (
                state.cert_names != hosts,
                util::lock(&self.inner.server).is_some(),
                state.port,
            )
        };
        if changed && running {
            self.listen(port).await;
        }
        let port = util::lock(&self.inner.state).port;
        if hosts.is_empty() {
            return Vec::new();
        }
        hosts.into_iter().map(|host| format!("https://{host}:{port}")).collect()
    }

    pub fn port(&self) -> u16 {
        util::lock(&self.inner.state).port
    }

    pub fn set_port(&self, port: u16) {
        util::lock(&self.inner.state).port = port;
    }

    pub fn pin(&self) -> String {
        util::lock(&self.inner.state).pin.clone()
    }

    pub fn pin_text(&self) -> String {
        let pin = self.pin();
        if pin.len() >= 8 {
            format!("{} {}", &pin[..4], &pin[4..])
        } else {
            pin
        }
    }

    pub fn fingerprint(&self) -> String {
        util::lock(&self.inner.state).fingerprint.clone()
    }

    pub fn download_text(&self) -> String {
        util::lock(&self.inner.state).download_dir.to_string_lossy().to_string()
    }

    pub fn language(&self) -> String {
        util::lock(&self.inner.state).language.clone()
    }

    pub fn set_device_name(&self, name: &str) {
        util::lock(&self.inner.state).device_name = name.to_string();
    }

    pub fn device_name(&self) -> String {
        util::lock(&self.inner.state).device_name.clone()
    }

    pub fn set_language(&self, language: &str) {
        let chosen = text::normalize_language(language).to_string();
        let mut state = util::lock(&self.inner.state);
        if chosen == state.language {
            return;
        }
        state.language = chosen.clone();
        state.phone_refresh = true;
        drop(state);
        self.emit("language", json!(chosen));
    }

    pub fn set_appearance(&self, look: &str) {
        util::lock(&self.inner.state).appearance = crate::settings::appearance(look);
    }

    pub fn set_download_dir(&self, path: PathBuf) {
        util::lock(&self.inner.state).download_dir = path;
    }

    pub fn set_limits(&self, bytes: u64, minutes: u32) {
        let mut state = util::lock(&self.inner.state);
        state.max_file_bytes = bytes;
        state.expire = Duration::from_secs(u64::from(minutes) * 60);
        state.share_clipboard = true;
    }

    pub fn sent_dir(&self) -> PathBuf {
        util::lock(&self.inner.state).sent_dir.clone()
    }

    pub fn material(&self) -> Material {
        let state = util::lock(&self.inner.state);
        Material {
            cert_pem: state.cert_pem.clone(),
            key_pem: state.key_pem.clone(),
            fingerprint: state.fingerprint.clone(),
        }
    }

    pub fn fresh_ticket(&self) -> String {
        let mut state = util::lock(&self.inner.state);
        state.expire_pin(Instant::now());
        let now = Instant::now();
        if !state.ticket.is_empty() && now < state.ticket_until {
            return state.ticket.clone();
        }
        let current = state.ticket.clone();
        state.tickets.remove(&current);
        let token = token_urlsafe(32);
        let until = now + Duration::from_secs(60);
        state.ticket = token.clone();
        state.ticket_until = until;
        state.ticket_hits = 0;
        state.tickets.insert(token.clone(), until);
        token
    }

    pub fn online(&self) -> bool {
        let state = util::lock(&self.inner.state);
        let now = Instant::now();
        if state.phone_seen.map(|seen| now.duration_since(seen) <= Duration::from_secs(5)).unwrap_or(false) {
            return true;
        }
        state.phones.values().chain(state.computers.values()).any(|row| now.duration_since(row.seen) <= Duration::from_secs(5))
    }

    pub fn rows(&self) -> Value {
        let state = util::lock(&self.inner.state);
        let now = Instant::now();
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        for (ip, row) in &state.computers {
            if now.duration_since(row.seen) > Duration::from_secs(12) {
                continue;
            }
            seen.insert(ip.clone());
            rows.push(json!({
                "id": ip,
                "name": row.name,
                "sending": row.sending,
                "online": now.duration_since(row.seen) <= Duration::from_secs(5),
                "kind": "pc",
            }));
        }
        for (ip, row) in &state.phones {
            if seen.contains(ip) || now.duration_since(row.seen) > Duration::from_secs(12) {
                continue;
            }
            rows.push(json!({
                "id": ip,
                "name": row.name,
                "sending": row.sending,
                "online": now.duration_since(row.seen) <= Duration::from_secs(5),
                "kind": "phone",
            }));
        }
        rows.sort_by(|left, right| {
            left["name"].as_str().unwrap_or("").cmp(right["name"].as_str().unwrap_or(""))
        });
        Value::Array(rows)
    }

    pub fn share(&self, paths: &[PathBuf], targets: &[String]) {
        let chosen: HashSet<String> = targets.iter().filter(|item| !item.trim().is_empty()).cloned().collect();
        {
            let mut state = util::lock(&self.inner.state);
            for path in paths {
                if !path.is_file() {
                    continue;
                }
                state.remember_pc(path);
                if state.shares.iter().any(|item| same_path(&item.path, path)) {
                    continue;
                }
                let id = token_hex(16);
                let name = state.names.get(&path.to_string_lossy().to_string()).cloned().unwrap_or_else(|| {
                    path.file_name().and_then(|item| item.to_str()).unwrap_or("file").to_string()
                });
                state.names.insert(id.clone(), name);
                state.born.insert(format!("share:{id}"), Instant::now());
                if !chosen.is_empty() {
                    state.targets.insert(id.clone(), chosen.clone());
                }
                state.shares.push(Stored { id, path: path.clone() });
                // The phone page polls /clips; this flag makes a new PC share
                // refresh its gallery automatically without a manual reload.
                state.phone_refresh = true;
            }
        }
        self.emit_shares();
        self.emit_sent();
    }

    pub fn drop_phone(&self, ip: &str) {
        let mut state = util::lock(&self.inner.state);
        state.phones.remove(ip);
        state.computers.remove(ip);
        if !ip.is_empty() {
            state.kicked.insert(ip.to_string());
        }
        let now = Instant::now();
        if !state.phones.values().any(|row| now.duration_since(row.seen) <= Duration::from_secs(5)) {
            state.phone_seen = None;
        }
    }

    pub fn allow(&self, ip: &str) {
        util::lock(&self.inner.state).kicked.remove(ip);
    }

    pub fn kicked(&self, ip: &str) -> bool {
        util::lock(&self.inner.state).kicked.contains(ip)
    }

    pub fn pause_name(&self, name: &str, paused: bool) {
        let mut state = util::lock(&self.inner.state);
        if paused {
            state.paused.insert(name.to_string());
        } else {
            state.paused.remove(name);
        }
    }

    pub fn stop_name(&self, name: &str) {
        {
            let mut state = util::lock(&self.inner.state);
            state.stopped.insert(name.to_string());
            state.paused.remove(name);
            let ids: Vec<String> = state
                .shares
                .iter()
                .filter(|item| state.names.get(&item.id).map(|label| label == name).unwrap_or(false))
                .map(|item| item.id.clone())
                .collect();
            for id in ids {
                state.shares.retain(|item| item.id != id);
                state.targets.remove(&id);
                state.born.remove(&format!("share:{id}"));
            }
        }
        self.emit_shares();
    }

    pub fn transfer_hold(&self, name: &str) -> &'static str {
        let mut state = util::lock(&self.inner.state);
        if state.stopped.contains(name) {
            state.stopped.remove(name);
            state.paused.remove(name);
            return "stop";
        }
        if state.paused.contains(name) {
            "pause"
        } else {
            "go"
        }
    }

    pub fn clear_shares(&self) {
        {
            let mut state = util::lock(&self.inner.state);
            let ids: Vec<String> = state.shares.iter().map(|item| item.id.clone()).collect();
            for id in ids {
                state.born.remove(&format!("share:{id}"));
                state.targets.remove(&id);
            }
            state.shares.clear();
        }
        self.emit("phone-shares", json!([]));
        self.emit_sent();
    }

    pub fn clear_history(&self) {
        let mut dropped = Vec::new();
        {
            let mut state = util::lock(&self.inner.state);
            for item in std::mem::take(&mut state.inbox) {
                state.born.remove(&format!("in:{}", item.id));
                erase(&state, &item.path);
            }
            state.received.clear();
            for item in std::mem::take(&mut state.shares) {
                state.born.remove(&format!("share:{}", item.id));
                drop_owned(&mut state, &item.path);
            }
            for item in std::mem::take(&mut state.phone_sent) {
                state.born.remove(&format!("up:{}", item.id));
                erase(&state, &item.path);
            }
            for item in std::mem::take(&mut state.pc_sent) {
                drop_owned(&mut state, &item.path);
            }
            for item in std::mem::take(&mut state.clips) {
                state.born.remove(&format!("clip:{}", item.id));
                dropped.push(item.text);
            }
            state.phone_refresh = true;
        }
        self.emit_inbox();
        self.emit_shares();
        self.emit_sent();
        self.publish_clips(dropped);
        self.emit("phone-history", json!(""));
    }

    pub fn resend_share(&self, file_id: &str) {
        if !names::is_id(file_id) {
            return;
        }
        let path = {
            let state = util::lock(&self.inner.state);
            state.pc_sent.iter().find(|item| item.id == file_id).map(|item| item.path.clone())
        };
        let Some(path) = path else {
            return;
        };
        if !path.is_file() {
            let language = self.language();
            self.emit("phone-log", json!(tr(&language, "file_missing", &[("name", &path.to_string_lossy())])));
            return;
        }
        let name = path.file_name().and_then(|item| item.to_str()).unwrap_or("file").to_string();
        self.share(&[path], &[]);
        let language = self.language();
        self.emit("phone-log", json!(tr(&language, "again_phone", &[("name", &name)])));
    }

    pub fn offer_incoming(&self, ids: &[String]) {
        let mut copies = Vec::new();
        {
            let mut state = util::lock(&self.inner.state);
            for id in ids {
                let Some(source) = state.inbox.iter().find(|item| item.id == *id).map(|item| item.path.clone()) else {
                    continue;
                };
                if !source.is_file() {
                    continue;
                }
                let label = state.names.get(id).cloned().unwrap_or_else(|| safe_name(&source.to_string_lossy()));
                let (_, target) = opaque(&state.sent_dir);
                let _ = std::fs::copy(&source, &target);
                state.names.insert(target.to_string_lossy().to_string(), label);
                copies.push(target);
            }
        }
        if copies.is_empty() {
            return;
        }
        self.share(&copies, &[]);
        let language = self.language();
        for path in copies {
            let name = path.file_name().and_then(|item| item.to_str()).unwrap_or("file");
            self.emit("phone-log", json!(tr(&language, "again_phone", &[("name", name)])));
        }
    }

    pub fn save_incoming(&self, ids: &[String], directory: &str) {
        let fallback = util::lock(&self.inner.state).download_dir.clone();
        let folder = if directory.trim().is_empty() {
            fallback
        } else {
            PathBuf::from(directory)
        };
        if std::fs::create_dir_all(&folder).is_err() {
            let language = self.language();
            self.emit("phone-log", json!(tr(&language, "folder_unavailable", &[])));
            return;
        }
        let mut saved = Vec::new();
        {
            let mut state = util::lock(&self.inner.state);
            for id in ids {
                let Some(index) = state.inbox.iter().position(|item| item.id == *id) else {
                    continue;
                };
                let source = state.inbox[index].path.clone();
                if !source.is_file() {
                    continue;
                }
                let label = state.names.get(id).cloned().unwrap_or_else(|| "file".into());
                if is_bundle_file(&source) {
                    match bundle::unpack_bundle(&source, &folder) {
                        Ok(target) => {
                            let _ = std::fs::remove_file(&source);
                            state.inbox.remove(index);
                            state.born.remove(&format!("in:{id}"));
                            saved.push(target);
                        }
                        Err(_) => continue,
                    }
                    continue;
                }
                let Ok(target) = names::unique_destination(&folder, &label) else {
                    continue;
                };
                let partial = target.with_file_name(format!("{}{PARTIAL}", target.file_name().and_then(|n| n.to_str()).unwrap_or("file")));
                if std::fs::copy(&source, &partial).is_err() {
                    let _ = std::fs::remove_file(&partial);
                    continue;
                }
                if std::fs::rename(&partial, &target).is_err() {
                    let _ = std::fs::remove_file(&partial);
                    continue;
                }
                apply_capture_time(&target);
                let source_size = std::fs::metadata(&source).map(|meta| meta.len()).unwrap_or(0);
                let target_size = std::fs::metadata(&target).map(|meta| meta.len()).unwrap_or(1);
                if !target.is_file() || target_size != source_size {
                    let _ = std::fs::remove_file(&target);
                    continue;
                }
                let _ = std::fs::remove_file(&source);
                state.inbox.remove(index);
                state.born.remove(&format!("in:{id}"));
                saved.push(target);
            }
        }
        self.emit_inbox();
        let language = self.language();
        for path in &saved {
            self.emit("phone-log", json!(tr(&language, "saved", &[("path", &path.to_string_lossy())])));
        }
        if !ids.is_empty() && saved.is_empty() {
            self.emit("phone-log", json!(tr(&language, "save_failed", &[])));
        }
    }

    pub fn discard_incoming(&self, ids: &[String]) {
        {
            let mut state = util::lock(&self.inner.state);
            for id in ids {
                if let Some(index) = state.inbox.iter().position(|item| item.id == *id) {
                    let item = state.inbox.remove(index);
                    state.born.remove(&format!("in:{id}"));
                    let _ = std::fs::remove_file(item.path);
                }
            }
        }
        self.emit_inbox();
    }

    pub fn push_clip(&self, text: &str, way: &str) -> bool {
        let cleaned = text.replace('\0', "");
        let cleaned = cleaned.trim();
        let open = util::lock(&self.inner.state).share_clipboard;
        if !open || cleaned.is_empty() || cleaned.len() > 20_000 || !matches!(way, "phone" | "pc") {
            return false;
        }
        let id = token_hex(16);
        {
            let mut state = util::lock(&self.inner.state);
            state.clips.push(Clip {
                id: id.clone(),
                text: cleaned.to_string(),
                way: way.to_string(),
            });
            state.born.insert(format!("clip:{id}"), Instant::now());
            while state.clips.len() > 20 {
                let old = state.clips.remove(0);
                state.born.remove(&format!("clip:{}", old.id));
            }
        }
        self.publish_clips(Vec::new());
        true
    }

    pub fn publish_clips(&self, dropped: Vec<String>) {
        let payload = self.clip_snapshot(dropped, false);
        self.emit("phone-clips", payload);
    }

    pub fn token(&self) -> String {
        util::lock(&self.inner.state).token.clone()
    }

    pub fn form_token(&self) -> String {
        util::lock(&self.inner.state).form_token.clone()
    }

    pub fn appearance(&self) -> String {
        util::lock(&self.inner.state).appearance.clone()
    }

    pub fn check_pin(&self, given: &str, ip: &str) -> bool {
        let host = ip.split('%').next().unwrap_or(ip).to_string();
        let scope = scope_key(&host);
        let now = Instant::now();
        let pin = {
            let mut state = util::lock(&self.inner.state);
            state.expire_pin(now);
            if state.ip_lock.get(&host).map(|until| now < *until).unwrap_or(false)
                || state.scope_lock.get(&scope).map(|until| now < *until).unwrap_or(false)
            {
                return false;
            }
            state.pin.clone()
        };
        let cleaned: String = given.chars().filter(|ch| ch.is_ascii_digit()).collect();
        if cleaned.len() != pin.len() || !ct_eq(&cleaned, &pin) {
            self.note_failure(&host, now);
            return false;
        }
        util::lock(&self.inner.state).ip_fail.insert(host, 0);
        true
    }

    pub fn redeem_ticket(&self, token: &str) -> bool {
        let now = Instant::now();
        let ok = {
            let mut state = util::lock(&self.inner.state);
            let deadline = state.tickets.get(token).copied();
            if deadline.map(|time| now > time).unwrap_or(true) || token != state.ticket || state.ticket_hits >= 4 {
                drop_ticket(&mut state, token);
                false
            } else {
                state.ticket_hits += 1;
                true
            }
        };
        if ok {
            self.open_session();
        }
        ok
    }

    pub fn open_session(&self) {
        util::lock(&self.inner.state).token = token_urlsafe(32);
    }

    pub fn adopt(&self) {
        let mut state = util::lock(&self.inner.state);
        if state.ticket_adopted {
            return;
        }
        state.ticket_adopted = true;
        let ticket = state.ticket.clone();
        drop_ticket(&mut state, &ticket);
    }

    pub fn note_phone(&self, ip: &str, agent: &str, sending: &str) {
        if agent.to_ascii_lowercase().contains("localdrop-peer") {
            return;
        }
        let now = Instant::now();
        if ip.is_empty() {
            util::lock(&self.inner.state).phone_seen = Some(now);
            return;
        }
        let fresh = {
            let mut state = util::lock(&self.inner.state);
            if state.kicked.contains(ip) {
                return;
            }
            state.phone_seen = Some(now);
            let fresh = !state.phones.contains_key(ip);
            let name = if fresh {
                fresh_name(&state.phones, device_kind(agent))
            } else {
                String::new()
            };
            let row = state.phones.entry(ip.to_string()).or_insert_with(|| Presence {
                seen: now,
                name,
                sending: String::new(),
            });
            row.seen = now;
            if !sending.is_empty() {
                row.sending = sending.to_string();
            }
            fresh
        };
        if fresh && handset(agent) {
            self.rotate_link();
        }
    }

    pub fn note_computer(&self, ip: &str, name: &str) {
        if ip.is_empty() {
            return;
        }
        let label = {
            let decoded = util::form_decode(name).replace('\0', " ");
            let cleaned = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
            let cleaned: String = cleaned.chars().take(64).collect();
            if cleaned.is_empty() { "PC".into() } else { cleaned }
        };
        let now = Instant::now();
        let fresh = {
            let mut state = util::lock(&self.inner.state);
            if state.kicked.contains(ip) {
                return;
            }
            let fresh = !state.computers.contains_key(ip);
            let row = state.computers.entry(ip.to_string()).or_insert_with(|| Presence {
                seen: now,
                name: label.clone(),
                sending: String::new(),
            });
            row.seen = now;
            row.name = label;
            state.phone_seen = Some(now);
            fresh
        };
        if fresh {
            self.rotate_link();
        }
    }

    pub fn rotate_link(&self) {
        {
            let mut state = util::lock(&self.inner.state);
            state.pin = fresh_pin();
            state.pin_born = Instant::now();
            state.ticket_adopted = false;
            let ticket = state.ticket.clone();
            drop_ticket(&mut state, &ticket);
        }
        let language = self.language();
        self.emit("phone-log", json!(tr(&language, "pin_regenerated", &[])));
    }

    pub fn authorized_token(&self, cookie: &str) -> bool {
        let token = util::lock(&self.inner.state).token.clone();
        let given = cookie_value(cookie);
        !given.is_empty() && given.len() == token.len() && ct_eq(&given, &token)
    }

    pub fn csrf_matches(&self, given: &str) -> bool {
        let expected = util::lock(&self.inner.state).form_token.clone();
        !given.is_empty() && given.len() == expected.len() && ct_eq(given, &expected)
    }

    pub fn shared_file(&self, file_id: &str) -> Option<PathBuf> {
        if !names::is_id(file_id) {
            return None;
        }
        let state = util::lock(&self.inner.state);
        let path = state.shares.iter().find(|item| item.id == file_id)?.path.clone();
        path.is_file().then_some(path)
    }

    pub fn name_of(&self, file_id: &str, fallback: &str) -> String {
        util::lock(&self.inner.state)
            .names
            .get(file_id)
            .cloned()
            .unwrap_or_else(|| fallback.to_string())
    }

    pub fn snapshot(&self, ip: &str) -> (Vec<(String, String)>, Vec<String>) {
        let state = util::lock(&self.inner.state);
        let shares = state
            .shares
            .iter()
            .filter(|item| visible(&state, &item.id, ip))
            .map(|item| {
                (
                    item.id.clone(),
                    state.names.get(&item.id).cloned().unwrap_or_else(|| file_label(&item.path)),
                )
            })
            .collect();
        (shares, state.received.clone())
    }

    pub fn sent_uploads(&self) -> Vec<(String, String)> {
        let state = util::lock(&self.inner.state);
        state
            .phone_sent
            .iter()
            .map(|item| {
                (
                    item.id.clone(),
                    state.names.get(&item.id).cloned().unwrap_or_else(|| file_label(&item.path)),
                )
            })
            .collect()
    }

    pub fn drop_shares(&self, ids: &[String]) {
        {
            let mut state = util::lock(&self.inner.state);
            for id in ids {
                if !names::is_id(id) {
                    continue;
                }
                state.shares.retain(|item| item.id != *id);
                state.targets.remove(id);
                state.born.remove(&format!("share:{id}"));
            }
        }
        self.emit_shares();
    }

    pub fn resend_upload(&self, file_id: &str) -> bool {
        if !names::is_id(file_id) {
            return false;
        }
        let (source, label) = {
            let state = util::lock(&self.inner.state);
            let Some(item) = state.phone_sent.iter().find(|item| item.id == file_id) else {
                return false;
            };
            (
                item.path.clone(),
                state.names.get(file_id).cloned().unwrap_or_else(|| "file".into()),
            )
        };
        if !source.is_file() {
            return false;
        }
        let Some(destination) = self.reserve(&label) else {
            return false;
        };
        let partial = partial_path(&destination);
        if std::fs::copy(&source, &partial).is_err() {
            let _ = std::fs::remove_file(&partial);
            return false;
        }
        if std::fs::rename(&partial, &destination).is_err() {
            let _ = std::fs::remove_file(&partial);
            return false;
        }
        self.hold(&destination, false, None);
        true
    }

    pub fn reserve(&self, filename: &str) -> Option<PathBuf> {
        let label = safe_name(filename);
        let mut state = util::lock(&self.inner.state);
        let (_, destination) = opaque(&state.staging);
        let root = state.staging.canonicalize().ok()?;
        let parent = destination.parent()?.canonicalize().ok()?;
        if !parent.starts_with(&root) {
            return None;
        }
        let destination = parent.join(destination.file_name()?);
        state.names.insert(destination.to_string_lossy().to_string(), label);
        let partial = partial_path(&destination);
        std::fs::File::create(&partial).ok()?;
        Some(destination)
    }

    pub fn hold(&self, path: &Path, remember: bool, seconds: Option<f64>) {
        if remember {
            self.keep_upload(path);
        }
        let id = token_hex(16);
        let label = {
            let state = util::lock(&self.inner.state);
            state
                .names
                .get(&path.to_string_lossy().to_string())
                .cloned()
                .unwrap_or_else(|| safe_name(&file_label(path)))
        };
        {
            let mut state = util::lock(&self.inner.state);
            state.names.insert(id.clone(), label);
            state.inbox.push(Stored { id: id.clone(), path: path.to_path_buf() });
            state.born.insert(format!("in:{id}"), Instant::now());
            let shown = file_label(path);
            state.received.insert(0, shown);
            state.received.truncate(12);
        }
        self.emit_inbox();
        let language = self.language();
        let name = file_label(path);
        if let Some(seconds) = seconds {
            let time = text::format_duration(seconds);
            self.emit(
                "phone-log",
                json!(tr(&language, "waiting_time", &[("name", &name), ("time", &time)])),
            );
        } else {
            self.emit("phone-log", json!(tr(&language, "waiting", &[("name", &name)])));
        }
        let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        let started = seconds.map(|value| Instant::now() - Duration::from_secs_f64(value.max(0.0)));
        self.report_progress(&name, size, size.max(1), started, "in", "", "");
    }

    pub fn report_progress(&self, name: &str, sent: u64, total: u64, started: Option<Instant>, way: &str, ip: &str, agent: &str) {
        if !ip.is_empty() || !agent.is_empty() {
            self.note_phone(ip, agent, "");
        }
        let finished = total > 0 && sent >= total;
        if !ip.is_empty() {
            let mut state = util::lock(&self.inner.state);
            if let Some(row) = state.phones.get_mut(ip) {
                row.seen = Instant::now();
                row.sending = if finished { String::new() } else { name.to_string() };
            }
        }
        let now = Instant::now();
        {
            let mut state = util::lock(&self.inner.state);
            if !finished && now.duration_since(state.last_progress) < Duration::from_millis(250) {
                return;
            }
            state.last_progress = now;
        }
        let mut payload = json!({"name": name, "sent": sent, "total": total.max(1), "way": way});
        if let Some(started) = started {
            let elapsed = now.duration_since(started).as_secs_f64().max(0.001);
            payload["seconds"] = json!((elapsed * 10.0).round() / 10.0);
            payload["speed"] = json!((sent as f64 / elapsed) as u64);
            payload["eta"] = json!(if sent == 0 { 0.0 } else { (total.saturating_sub(sent) as f64) / (sent as f64 / elapsed) });
        }
        self.emit("phone-progress", payload);
    }

    pub fn clip_snapshot(&self, dropped: Vec<String>, consume_refresh: bool) -> Value {
        let mut state = util::lock(&self.inner.state);
        let now = Instant::now();
        let items: Vec<Value> = state
            .clips
            .iter()
            .map(|item| {
                let born = state.born.get(&format!("clip:{}", item.id)).copied().unwrap_or(now);
                let left = state.expire.saturating_sub(now.duration_since(born)).as_secs();
                json!({"id": item.id, "text": item.text, "way": item.way, "left": left})
            })
            .collect();
        let refresh = state.phone_refresh;
        if consume_refresh {
            state.phone_refresh = false;
        }
        let minutes = (state.expire.as_secs() / 60).clamp(1, 240);
        json!({
            "open": state.share_clipboard,
            "minutes": minutes,
            "items": items,
            "dropped": dropped,
            "refresh": refresh,
        })
    }

    pub fn log_line(&self, text: &str) {
        self.emit("phone-log", json!(text));
    }

    pub fn max_bytes(&self) -> u64 {
        util::lock(&self.inner.state).max_file_bytes
    }

    pub fn staging(&self) -> PathBuf {
        util::lock(&self.inner.state).staging.clone()
    }

    fn keep_upload(&self, path: &Path) {
        let (id, target) = {
            let state = util::lock(&self.inner.state);
            opaque(&state.sent_dir)
        };
        if std::fs::hard_link(path, &target).or_else(|_| std::fs::copy(path, &target).map(|_| ())).is_err() {
            return;
        }
        let mut removed = Vec::new();
        {
            let mut state = util::lock(&self.inner.state);
            let label = state
                .names
                .get(&path.to_string_lossy().to_string())
                .cloned()
                .unwrap_or_else(|| safe_name(&file_label(path)));
            state.names.insert(id.clone(), label);
            state.phone_sent.push(Stored { id: id.clone(), path: target });
            state.born.insert(format!("up:{id}"), Instant::now());
            while state.phone_sent.len() > 20 {
                let old = state.phone_sent.remove(0);
                state.born.remove(&format!("up:{}", old.id));
                removed.push(old.path);
            }
        }
        for path in removed {
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
    }

    fn note_failure(&self, host: &str, now: Instant) {
        let reset = {
            let mut state = util::lock(&self.inner.state);
            let scope = scope_key(host);
            let ip_count = {
                let fails = state.ip_fail.entry(host.to_string()).or_insert(0);
                *fails += 1;
                *fails
            };
            if ip_count >= 5 {
                state.ip_fail.insert(host.to_string(), 0);
                state.ip_lock.insert(host.to_string(), Instant::now() + Duration::from_secs(15));
            }
            state.scope_fail.entry(scope.clone()).or_default().retain(|stamp| now.duration_since(*stamp) < Duration::from_secs(60));
            state.scope_fail.entry(scope.clone()).or_default().push(now);
            let scope_count = state.scope_fail.get(&scope).map(|items| items.len()).unwrap_or(0);
            if scope_count >= 5 {
                state.scope_fail.insert(scope.clone(), Vec::new());
                state.scope_lock.insert(scope, Instant::now() + Duration::from_secs(15));
            }
            state.global_fail.retain(|stamp| now.duration_since(*stamp) < Duration::from_secs(60));
            state.global_fail.push(now);
            if state.global_fail.len() >= 20 {
                state.global_fail.clear();
                true
            } else {
                false
            }
        };
        if reset {
            self.regenerate_pin();
        }
    }

    fn regenerate_pin(&self) {
        {
            let mut state = util::lock(&self.inner.state);
            state.pin = fresh_pin();
            state.pin_born = Instant::now();
            state.token = token_urlsafe(32);
            state.form_token = token_urlsafe(32);
            state.gate = token_urlsafe(18);
            state.ip_fail.clear();
            state.ip_lock.clear();
            state.scope_fail.clear();
            state.scope_lock.clear();
        }
        let language = self.language();
        self.emit("phone-log", json!(tr(&language, "pin_regenerated", &[])));
    }

    fn expire_tick(&self) {
        let aged = {
            let mut state = util::lock(&self.inner.state);
            let aged = state.pin_born.elapsed() >= PIN_TTL;
            if aged {
                state.pin = fresh_pin();
                state.pin_born = Instant::now();
                state.token = token_urlsafe(32);
                state.form_token = token_urlsafe(32);
                state.gate = token_urlsafe(18);
            }
            aged
        };
        if aged {
            let language = self.language();
            self.emit("phone-log", json!(tr(&language, "pin_regenerated", &[])));
        }
        self.expire_due();
    }

    fn expire_due(&self) {
        let mut dropped = Vec::new();
        let mut inbox_changed = false;
        let mut shares_changed = false;
        let mut sent_changed = false;
        {
            let mut state = util::lock(&self.inner.state);
            let limit = state.expire;
            let now = Instant::now();
            let inbox_ids: Vec<String> = state
                .inbox
                .iter()
                .filter(|item| aged(&state.born, &format!("in:{}", item.id), now, limit))
                .map(|item| item.id.clone())
                .collect();
            for id in inbox_ids {
                if let Some(index) = state.inbox.iter().position(|item| item.id == id) {
                    let item = state.inbox.remove(index);
                    state.born.remove(&format!("in:{id}"));
                    let label = file_label(&item.path);
                    state.received.retain(|name| name != &label);
                    erase(&state, &item.path);
                    inbox_changed = true;
                }
            }
            let share_ids: Vec<String> = state
                .shares
                .iter()
                .filter(|item| aged(&state.born, &format!("share:{}", item.id), now, limit))
                .map(|item| item.id.clone())
                .collect();
            for id in share_ids {
                if let Some(index) = state.shares.iter().position(|item| item.id == id) {
                    let item = state.shares.remove(index);
                    state.born.remove(&format!("share:{id}"));
                    drop_owned(&mut state, &item.path);
                    shares_changed = true;
                    state.phone_refresh = true;
                }
            }
            let sent_ids: Vec<String> = state
                .phone_sent
                .iter()
                .filter(|item| aged(&state.born, &format!("up:{}", item.id), now, limit))
                .map(|item| item.id.clone())
                .collect();
            for id in sent_ids {
                if let Some(index) = state.phone_sent.iter().position(|item| item.id == id) {
                    let item = state.phone_sent.remove(index);
                    state.born.remove(&format!("up:{id}"));
                    erase(&state, &item.path);
                    state.phone_refresh = true;
                    sent_changed = true;
                }
            }
            let clip_ids: Vec<String> = state
                .clips
                .iter()
                .filter(|item| aged(&state.born, &format!("clip:{}", item.id), now, limit))
                .map(|item| item.id.clone())
                .collect();
            for id in clip_ids {
                if let Some(index) = state.clips.iter().position(|item| item.id == id) {
                    let item = state.clips.remove(index);
                    state.born.remove(&format!("clip:{id}"));
                    dropped.push(item.text);
                }
            }
        }
        let language = self.language();
        if inbox_changed {
            self.emit_inbox();
            self.emit("phone-log", json!(tr(&language, "expired_deleted", &[])));
        }
        if shares_changed {
            self.emit_shares();
            self.emit_sent();
            self.emit("phone-log", json!(tr(&language, "expired_phone", &[])));
        }
        if !dropped.is_empty() || inbox_changed || shares_changed || sent_changed {
            self.publish_clips(dropped);
        }
    }

    fn emit_shares(&self) {
        let cards = {
            let state = util::lock(&self.inner.state);
            state
                .shares
                .iter()
                .map(|item| {
                    let name = state.names.get(&item.id).cloned().unwrap_or_else(|| file_label(&item.path));
                    (item.id.clone(), item.path.clone(), name)
                })
                .collect::<Vec<_>>()
        };
        let value = Value::Array(cards.iter().map(|(id, path, name)| file_card(id, path, name)).collect());
        self.emit("phone-shares", value);
    }

    fn emit_sent(&self) {
        let state = util::lock(&self.inner.state);
        let items: Vec<Value> = state
            .pc_sent
            .iter()
            .map(|item| {
                json!({
                    "id": item.id,
                    "name": state.names.get(&item.id).cloned().unwrap_or_else(|| file_label(&item.path)),
                })
            })
            .collect();
        drop(state);
        self.emit("phone-sent", Value::Array(items));
    }

    fn emit_inbox(&self) {
        let rows = {
            let state = util::lock(&self.inner.state);
            state
                .inbox
                .iter()
                .map(|item| {
                    (
                        item.id.clone(),
                        item.path.clone(),
                        state.names.get(&item.id).cloned().unwrap_or_else(|| file_label(&item.path)),
                    )
                })
                .collect::<Vec<_>>()
        };
        let mut items = Vec::new();
        for (id, path, name) in rows {
            let mut card = file_card(&id, &path, &name);
            let size = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
            card["size"] = json!(size);
            card["meta"] = json!(photo_metadata(&path));
            items.push(card);
        }
        self.emit("phone-inbox", Value::Array(items));
    }

    fn emit(&self, kind: &str, payload: Value) {
        (self.inner.emit)(kind, payload);
    }
}

impl State {
    fn expire_pin(&mut self, now: Instant) {
        if now.duration_since(self.pin_born) < PIN_TTL {
            return;
        }
        self.pin = fresh_pin();
        self.pin_born = now;
        self.token = token_urlsafe(32);
        self.form_token = token_urlsafe(32);
        self.gate = token_urlsafe(18);
    }

    fn remember_pc(&mut self, path: &Path) {
        let Ok(resolved) = path.canonicalize() else {
            return;
        };
        if self.pc_sent.iter().any(|item| same_path(&item.path, &resolved)) {
            return;
        }
        while self.pc_sent.len() >= 30 {
            self.pc_sent.remove(0);
        }
        let id = token_hex(16);
        let name = self
            .names
            .get(&path.to_string_lossy().to_string())
            .cloned()
            .unwrap_or_else(|| file_label(path));
        self.names.insert(id.clone(), name);
        self.pc_sent.push(Stored { id, path: path.to_path_buf() });
    }
}

fn drop_ticket(state: &mut State, token: &str) {
    if token.is_empty() {
        return;
    }
    state.tickets.remove(token);
    if token == state.ticket {
        state.ticket.clear();
        state.ticket_until = Instant::now();
    }
}

fn visible(state: &State, file_id: &str, ip: &str) -> bool {
    match state.targets.get(file_id) {
        Some(targets) if !ip.is_empty() => targets.contains(ip),
        Some(_) => true,
        None => true,
    }
}

fn aged(born: &HashMap<String, Instant>, key: &str, now: Instant, limit: Duration) -> bool {
    born.get(key).map(|stamp| now.duration_since(*stamp) >= limit).unwrap_or(false)
}

fn opaque(root: &Path) -> (String, PathBuf) {
    let id = token_hex(16);
    let folder = root.join(&id[..2]);
    let _ = std::fs::create_dir_all(&folder);
    let path = folder.join(&id);
    (id, path)
}

fn partial_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}{PARTIAL}", path.to_string_lossy()))
}

fn file_label(path: &Path) -> String {
    path.file_name().and_then(|name| name.to_str()).unwrap_or("file").to_string()
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn owned(state: &State, path: &Path) -> bool {
    let Ok(resolved) = path.canonicalize() else {
        return false;
    };
    for root in [&state.staging, &state.sent_dir] {
        if let Ok(base) = root.canonicalize() {
            if resolved == base || resolved.starts_with(&base) {
                return true;
            }
        }
    }
    false
}

fn erase(state: &State, path: &Path) {
    if !owned(state, path) {
        return;
    }
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(partial_path(path));
    if let Some(parent) = path.parent() {
        let staging = state.staging.canonicalize().ok();
        let sent = state.sent_dir.canonicalize().ok();
        if let Ok(resolved) = parent.canonicalize() {
            if Some(&resolved) == staging.as_ref() || Some(&resolved) == sent.as_ref() {
                return;
            }
            if std::fs::read_dir(&parent).map(|mut dir| dir.next().is_none()).unwrap_or(false) {
                let _ = std::fs::remove_dir(parent);
            }
        }
    }
}

fn drop_owned(state: &mut State, path: &Path) {
    if !owned(state, path) {
        return;
    }
    state.pc_sent.retain(|item| !same_path(&item.path, path));
    erase(state, path);
}

fn cookie_value(cookie: &str) -> String {
    for part in cookie.split(';') {
        let item = part.trim();
        if let Some(value) = item.strip_prefix("ld=") {
            return value.to_string();
        }
    }
    String::new()
}

fn scope_key(ip: &str) -> String {
    let host = ip.split('%').next().unwrap_or(ip);
    let Ok(addr) = host.parse::<std::net::IpAddr>() else {
        return host.to_string();
    };
    match addr {
        std::net::IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
        }
        std::net::IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => {
            let bytes = ip.octets();
            format!("{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/64", bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7])
        }
        _ => host.to_string(),
    }
}

fn device_kind(agent: &str) -> String {
    let text = agent.to_ascii_lowercase();
    if text.contains("iphone") {
        "iPhone".into()
    } else if text.contains("ipad") {
        "iPad".into()
    } else if text.contains("android") {
        "Android".into()
    } else if text.contains("windows") {
        "Windows".into()
    } else if text.contains("mac os") || text.contains("macintosh") {
        "Mac".into()
    } else {
        "Phone".into()
    }
}

fn handset(agent: &str) -> bool {
    let text = agent.to_ascii_lowercase();
    ["iphone", "ipad", "android", "mobile"].iter().any(|token| text.contains(token))
}

fn fresh_name(rows: &HashMap<String, Presence>, kind: String) -> String {
    let used: HashSet<&str> = rows.values().map(|row| row.name.as_str()).collect();
    if !used.contains(kind.as_str()) {
        return kind;
    }
    let mut number = 2;
    loop {
        let candidate = format!("{kind} {number}");
        if !used.contains(candidate.as_str()) {
            return candidate;
        }
        number += 1;
    }
}
