use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::bundle::{is_bundle_file, pack_folder, unpack_bundle};
use crate::bus::{AnswerSlot, Command, UiBridge, UiEvent};
use crate::crypto_id::{self, CryptoIdentity};
use crate::diary;
use crate::discovery::{self, Discovery};
use crate::guard::KeyLocked;
use crate::identity::{self, DeviceIdentity};
use crate::peer::PeerSession;
use crate::phone::Phone;
use crate::platform;
use crate::protocol::{self, PHONE_PORT};
use crate::secure::SecureNode;
use crate::settings::Settings;
use crate::text::tr;
use crate::util::{self, env_port};

pub struct Boot {
    identity: DeviceIdentity,
    settings: Settings,
    crypto: CryptoIdentity,
    settings_path: PathBuf,
}

pub enum BootError {
    Locked,
    Message(String),
}

pub fn boot() -> Result<Boot, BootError> {
    let mut identity = identity::load_or_create().map_err(BootError::Message)?;
    if let Ok(label) = std::env::var("LOCALDROP_DEVICE_NAME") {
        let label = label.trim();
        if !label.is_empty() {
            let _ = identity.rename(label);
        }
    }
    let settings_path = identity.path.parent().unwrap_or(std::path::Path::new(".")).join("settings.json");
    let settings = Settings::load(&settings_path);
    let crypto = crypto_id::load_or_create(identity.path.parent().unwrap_or(std::path::Path::new(".")), &identity.device_id)
        .map_err(|_| BootError::Locked)?;
    Ok(Boot {
        identity,
        settings,
        crypto,
        settings_path,
    })
}

pub async fn run(boot: Boot, ui: UiBridge, answers: Arc<AnswerSlot>, mut commands: UnboundedReceiver<Command>) {
    let mut settings = boot.settings;
    if !settings.share_clipboard {
        settings.share_clipboard = true;
        settings.save(&boot.settings_path);
    }
    let identity = boot.identity;
    let crypto = boot.crypto;
    let settings_path = boot.settings_path;
    let ui_phone = ui.clone();
    let language = Arc::new(std::sync::Mutex::new(settings.language.clone()));
    let language_cb = language.clone();
    let path_cb = settings_path.clone();
    let phone = Phone::new(
        settings.download_dir.clone(),
        settings.max_file_bytes,
        identity.path.parent().unwrap_or(std::path::Path::new(".")).to_path_buf(),
        Arc::new(move |kind, payload| {
            if kind == "language" {
                if let Some(code) = payload.as_str() {
                    let code = crate::text::normalize_language(code).to_string();
                    *util::lock(&language_cb) = code.clone();
                    let mut stored = Settings::load(&path_cb);
                    stored.language = code;
                    stored.save(&path_cb);
                }
            }
            emit_phone(&ui_phone, kind, payload);
        }),
    );
    phone.set_device_name(&identity.device_name);
    phone.set_language(&settings.language);
    phone.set_appearance(&settings.appearance);
    phone.set_limits(settings.max_file_bytes, settings.expire_minutes);
    let port = env_port("LOCALDROP_PHONE_PORT", PHONE_PORT);
    phone.start(port).await;
    ui.emit(UiEvent::Language(settings.language.clone()));
    ui.emit(UiEvent::Appearance(settings.appearance.clone()));

    let node = Arc::new(SecureNode::new(
        crypto,
        identity.device_name.clone(),
        identity.path.parent().unwrap_or(std::path::Path::new(".")).join("trusted.json"),
    ));
    let node_task = node.clone();
    tokio::spawn(async move {
        node_task.start().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let discovery = Arc::new(Discovery::new(
        identity.device_id.clone(),
        identity.device_name.clone(),
        node.port(),
        phone.port(),
        env_port("LOCALDROP_DISCOVERY_PORT", protocol::DISCOVERY_PORT),
    ));
    let discovery_task = discovery.clone();
    tokio::spawn(async move { discovery_task.run().await });
    let peer = PeerSession::new();
    peer.set_device_name(&identity.device_name);

    let mut last_link = String::new();
    let mut last_phones = String::new();
    let mut misses = 0u32;
    let mut tick = 0u32;
    let mut device_name = identity.device_name.clone();
    loop {
        let urls = phone.urls().await;
        let link = format!(
            "{:?}|{}|{}|{}|{}|{}|{}",
            urls,
            phone.pin_text(),
            phone.download_text(),
            phone.fresh_ticket(),
            phone.fingerprint(),
            phone.online(),
            device_name
        );
        if link != last_link {
            last_link = link;
            ui.emit(UiEvent::Link {
                urls: urls.clone(),
                pin: phone.pin_text(),
                folder: phone.download_text(),
                ticket: phone.fresh_ticket(),
                fingerprint: phone.fingerprint(),
                online: phone.online(),
                name: device_name.clone(),
            });
            phone.publish_clips(Vec::new());
        }
        let rows = phone.rows();
        let frozen = rows.to_string();
        if frozen != last_phones {
            last_phones = frozen;
            ui.emit(UiEvent::Phones(rows));
        }
        tick += 1;
        if peer.connected() && tick % 6 == 0 {
            refresh_peer(&peer, &phone, &ui, &util::lock(&language), &mut misses).await;
        }
        discovery.set_ports(node.port(), phone.port());
        let Some(command) = tokio::time::timeout(Duration::from_millis(200), commands.recv()).await.ok().flatten() else {
            continue;
        };
        match command {
            Command::Quit => {
                phone.stop().await;
                discovery.stop();
                node.stop();
                break;
            }
            Command::Share { paths, phones } => {
                let include_peer = phones.is_empty() || phones.iter().any(|item| item == "peer");
                let phone_targets: Vec<String> = phones.into_iter().filter(|item| item != "peer").collect();
                let ready = ready_paths(&paths, &phone, &ui, &util::lock(&language));
                if !ready.is_empty() {
                    phone.share(&ready, &phone_targets);
                    if peer.connected() && include_peer {
                        peer.upload(&ready).await;
                    }
                }
            }
            Command::DropPhone(ip) => phone.drop_phone(&ip),
            Command::ConnectPc(code) => {
                let mut own = std::collections::HashSet::new();
                for url in phone.urls().await {
                    if let Some(host) = url.split("://").nth(1).and_then(|rest| rest.rsplit_once(':').map(|(host, _)| host.to_string())) {
                        own.insert(host);
                    }
                }
                let found = discovery.peers().into_iter().map(|peer| (peer.address, peer.phone_port)).collect::<Vec<_>>();
                let mut targets = discovery::local_peer_targets(&found, &own, phone.port());
                if targets.is_empty() {
                    targets = probe_targets(&own).await;
                }
                let error = peer.open(targets, &code, &phone.pin()).await;
                if error.is_empty() {
                    misses = 0;
                    if let Some(view) = peer.snapshot().await {
                        emit_peer(&ui, &view);
                        pull_peer_clips(&peer, &ui).await;
                    }
                } else {
                    peer.close().await;
                    misses = 0;
                    ui.emit(UiEvent::Pc(json!({"connected": false, "error": error, "name": "", "look": "", "shares": []})));
                }
            }
            Command::DisconnectPc => {
                peer.close().await;
                misses = 0;
                ui.emit(UiEvent::Pc(json!({"connected": false, "error": "", "name": "", "look": "", "shares": []})));
                phone.publish_clips(Vec::new());
            }
            Command::DismissPeer(ids) => {
                peer.dismiss(&ids).await;
                if let Some(view) = peer.snapshot().await {
                    emit_peer(&ui, &view);
                }
            }
            Command::PullPeer { ids, folder } => pull_files(&peer, &ids, &folder, &settings, &util::lock(&language), &ui).await,
            Command::ClearShares => phone.clear_shares(),
            Command::ClearHistory => phone.clear_history(),
            Command::ResendShare(id) => phone.resend_share(&id),
            Command::OfferIncoming(ids) => phone.offer_incoming(&ids),
            Command::SaveIncoming { ids, folder } => phone.save_incoming(&ids, &folder),
            Command::DiscardIncoming(ids) => phone.discard_incoming(&ids),
            Command::OpenSettings => {
                ui.emit(UiEvent::Settings(json!({
                    "device_name": device_name,
                    "download_dir": settings.download_dir.to_string_lossy(),
                    "max_file_bytes": settings.max_file_bytes,
                    "max_concurrent_transfers": settings.max_concurrent_transfers,
                    "share_clipboard": true,
                    "expire_minutes": settings.expire_minutes,
                    "appearance": settings.appearance,
                    "trusted": node.trusted(),
                })));
            }
            Command::SaveSettings { name, folder, limit, slots, minutes, share: _ } => {
                if let Err(err) = save_settings(&mut settings, &settings_path, &mut device_name, &phone, &peer, &discovery, &node, &name, &folder, &limit, &slots, &minutes) {
                    ui.emit(UiEvent::Error(err));
                }
            }
            Command::SetLanguage(language) => phone.set_language(&language),
            Command::SetAppearance(look) => {
                settings.appearance = crate::settings::appearance(&look);
                phone.set_appearance(&settings.appearance);
                settings.save(&settings_path);
            }
            Command::TransferHold { name, paused } => phone.pause_name(&name, paused),
            Command::TransferStop(name) => phone.stop_name(&name),
            Command::ClipToPhone(text) => {
                if peer.connected() {
                    if peer.send_clip(&text).await {
                        pull_peer_clips(&peer, &ui).await;
                        ui.emit(UiEvent::Log(tr(&util::lock(&language), "text_sent", &[])));
                    } else {
                        ui.emit(UiEvent::Error(tr(&util::lock(&language), "notes_off", &[])));
                    }
                } else if phone.push_clip(&text, "pc") {
                    ui.emit(UiEvent::Log(tr(&util::lock(&language), "text_sent", &[])));
                } else {
                    ui.emit(UiEvent::Error(tr(&util::lock(&language), "notes_off", &[])));
                }
            }
            Command::Forget(id) => node.forget(&id),
        }
    }
}

fn emit_phone(ui: &UiBridge, kind: &str, payload: Value) {
    let event = match kind {
        "language" => UiEvent::Language(payload.as_str().unwrap_or("en").to_string()),
        "phone-shares" => UiEvent::Shares(payload),
        "phone-sent" => UiEvent::Sent(payload),
        "phone-inbox" => UiEvent::Inbox(payload),
        "phone-progress" => UiEvent::Progress(payload),
        "phone-log" => UiEvent::Log(payload.as_str().unwrap_or("").to_string()),
        "phone-history" => UiEvent::History,
        "phone-clips" => UiEvent::Clips(payload),
        _ => return,
    };
    ui.emit(event);
}

fn ready_paths(paths: &[String], phone: &Phone, ui: &UiBridge, language: &str) -> Vec<PathBuf> {
    let mut ready = Vec::new();
    for path in paths {
        let path = PathBuf::from(path);
        if path.is_dir() {
            match pack_folder(&path, &phone.sent_dir()) {
                Ok(packed) => ready.push(packed),
                Err(_) => ui.emit(UiEvent::Log(tr(language, "folder_unavailable", &[]))),
            }
        } else if path.is_file() {
            ready.push(path);
        }
    }
    ready
}

async fn refresh_peer(peer: &PeerSession, phone: &Phone, ui: &UiBridge, language: &str, misses: &mut u32) {
    let _ = language;
    match peer.snapshot().await {
        None => {
            *misses += 1;
            if *misses < 3 {
                return;
            }
            peer.close().await;
            *misses = 0;
            ui.emit(UiEvent::Pc(json!({"connected": false, "error": "missing", "name": "", "look": "", "shares": []})));
            phone.publish_clips(Vec::new());
        }
        Some(view) => {
            *misses = 0;
            emit_peer(ui, &view);
            pull_peer_clips(peer, ui).await;
        }
    }
}

async fn pull_peer_clips(peer: &PeerSession, ui: &UiBridge) {
    let Some(mut payload) = peer.clips().await else {
        return;
    };
    if let Some(items) = payload.get_mut("items").and_then(|item| item.as_array_mut()) {
        for item in items.iter_mut() {
            if let Some(way) = item.get("way").and_then(|value| value.as_str()) {
                let flipped = if way == "phone" { "pc" } else { "phone" };
                item["way"] = json!(flipped);
            }
        }
    }
    ui.emit(UiEvent::Clips(payload));
}

fn emit_peer(ui: &UiBridge, view: &Value) {
    ui.emit(UiEvent::Pc(json!({
        "connected": true,
        "error": "",
        "name": view.get("name").cloned().unwrap_or(Value::String(String::new())),
        "look": view.get("look").cloned().unwrap_or(Value::String(String::new())),
        "shares": view.get("shares").cloned().unwrap_or(json!([])),
    })));
}

async fn pull_files(peer: &PeerSession, ids: &[String], folder: &str, settings: &Settings, language: &str, ui: &UiBridge) {
    let directory = if folder.trim().is_empty() {
        settings.download_dir.clone()
    } else {
        PathBuf::from(folder)
    };
    for id in ids {
        let Some(mut saved) = peer.download(id, &directory).await else {
            ui.emit(UiEvent::Log(tr(language, "save_failed", &[])));
            continue;
        };
        if is_bundle_file(&saved) {
            match unpack_bundle(&saved, saved.parent().unwrap_or(&directory)) {
                Ok(opened) => {
                    let _ = std::fs::remove_file(&saved);
                    saved = opened;
                }
                Err(_) => {
                    ui.emit(UiEvent::Log(tr(language, "save_failed", &[])));
                    continue;
                }
            }
        }
        ui.emit(UiEvent::Log(tr(language, "saved", &[("path", &saved.to_string_lossy())])));
    }
}

fn save_settings(
    settings: &mut Settings,
    settings_path: &std::path::Path,
    device_name: &mut String,
    phone: &Phone,
    peer: &PeerSession,
    discovery: &Discovery,
    node: &SecureNode,
    name: &str,
    folder: &str,
    limit: &str,
    slots: &str,
    minutes: &str,
) -> Result<(), String> {
    let mut identity = identity::load_or_create()?;
    identity.rename(name)?;
    *device_name = identity.device_name.clone();
    node.set_device_name(device_name);
    phone.set_device_name(device_name);
    peer.set_device_name(device_name);
    discovery.set_name(device_name);
    settings.download_dir = PathBuf::from(folder);
    settings.max_file_bytes = limit.parse().unwrap_or(settings.max_file_bytes);
    settings.max_concurrent_transfers = slots.parse().unwrap_or(settings.max_concurrent_transfers as u64) as u32;
    let chosen = minutes.parse::<u32>().unwrap_or(5).clamp(1, 240);
    settings.expire_minutes = chosen;
    settings.share_clipboard = true;
    settings.save(settings_path);
    phone.set_download_dir(settings.download_dir.clone());
    phone.set_limits(settings.max_file_bytes, settings.expire_minutes);
    phone.publish_clips(Vec::new());
    Ok(())
}

async fn probe_targets(own: &std::collections::HashSet<String>) -> Vec<(String, u16)> {
    let mut addresses = Vec::new();
    for net in crate::lan::snapshot().v4 {
        if net.addr.is_loopback() || (net.addr.octets()[0] == 169 && net.addr.octets()[1] == 254) {
            continue;
        }
        let net = net.capped();
        let base = u32::from(net.addr) & (u32::MAX << (32 - net.prefix));
        let count = 1u32 << (32 - net.prefix.min(32));
        for offset in 1..count.saturating_sub(1) {
            let ip = std::net::Ipv4Addr::from(base.wrapping_add(offset)).to_string();
            if ip == net.addr.to_string() || own.contains(&ip) {
                continue;
            }
            addresses.push(ip);
            if addresses.len() >= 512 {
                break;
            }
        }
    }
    let mut found = Vec::new();
    let mut tasks = Vec::new();
    for host in addresses {
        tasks.push(tokio::spawn(async move {
            let ok = tokio::time::timeout(Duration::from_millis(200), tokio::net::TcpStream::connect((host.as_str(), PHONE_PORT)))
                .await
                .ok()
                .and_then(|item| item.ok())
                .is_some();
            ok.then_some(host)
        }));
    }
    for task in tasks {
        if let Ok(Some(host)) = task.await {
            found.push((host, PHONE_PORT));
        }
    }
    found
}

pub fn ask(ui: &UiBridge, answers: &AnswerSlot, language: &str, kind: &str, title_key: &str, body: String) -> bool {
    let rx = answers.arm();
    ui.emit(UiEvent::Ask {
        kind: kind.into(),
        title: tr(language, title_key, &[]),
        body,
    });
    rx.recv_timeout(Duration::from_secs(120)).unwrap_or(false)
}
