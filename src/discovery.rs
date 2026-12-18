use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::net::UdpSocket;
use uuid::Uuid;

use crate::diary;
use crate::identity::normalize_device_name;
use crate::lan::{self, V4Net};
use crate::protocol::{DISCOVERY_PORT, PHONE_PORT, PROTOCOL_VERSION};

#[derive(Clone, Debug)]
pub struct Peer {
    pub device_id: String,
    pub device_name: String,
    pub address: String,
    pub port: u16,
    pub code: String,
    pub phone_port: u16,
}

struct Record {
    peer: Peer,
    seen: Instant,
}

pub struct Discovery {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    device_id: String,
    device_name: String,
    tcp_port: u16,
    phone_port: u16,
    port: u16,
    peers: HashMap<String, Record>,
    stop: bool,
}

impl Discovery {
    pub fn new(device_id: String, device_name: String, tcp_port: u16, phone_port: u16, port: u16) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                device_id,
                device_name,
                tcp_port,
                phone_port,
                port,
                peers: HashMap::new(),
                stop: false,
            })),
        }
    }

    pub fn set_name(&self, name: &str) {
        if let Ok(name) = normalize_device_name(name) {
            crate::util::lock(&self.inner).device_name = name;
        }
    }

    pub fn set_ports(&self, tcp_port: u16, phone_port: u16) {
        let mut inner = crate::util::lock(&self.inner);
        inner.tcp_port = tcp_port;
        inner.phone_port = phone_port;
    }

    pub fn peers(&self) -> Vec<Peer> {
        crate::util::lock(&self.inner)
            .peers
            .values()
            .map(|record| record.peer.clone())
            .collect()
    }

    pub async fn run(self: Arc<Self>) {
        let port = crate::util::lock(&self.inner).port;
        let socket = match bind(port).await {
            Ok(socket) => socket,
            Err(err) => {
                diary::warn(&format!("Discovery bind failed: {err}"));
                return;
            }
        };
        diary::info("Discovery started");
        let mut buf = [0u8; 2048];
        let mut announce = tokio::time::interval(Duration::from_secs(2));
        loop {
            if crate::util::lock(&self.inner).stop {
                break;
            }
            tokio::select! {
                _ = announce.tick() => {
                    self.expire();
                    self.send(&socket).await;
                }
                received = socket.recv_from(&mut buf) => {
                    if let Ok((count, addr)) = received {
                        self.handle(&buf[..count], &addr.ip().to_string());
                    }
                }
            }
        }
        diary::info("Discovery stopped");
    }

    pub fn stop(&self) {
        crate::util::lock(&self.inner).stop = true;
    }

    async fn send(&self, socket: &UdpSocket) {
        let (device_id, device_name, tcp_port, phone_port, port) = {
            let inner = crate::util::lock(&self.inner);
            (
                inner.device_id.clone(),
                inner.device_name.clone(),
                inner.tcp_port,
                inner.phone_port,
                inner.port,
            )
        };
        let packet = encode(&device_id, &device_name, tcp_port, phone_port);
        for (host, dest) in targets(port) {
            let _ = socket.send_to(&packet, (host.as_str(), dest)).await;
        }
    }

    fn handle(&self, data: &[u8], source: &str) {
        let Some(announcement) = decode(data) else {
            return;
        };
        if announcement.version != PROTOCOL_VERSION {
            return;
        }
        let mut inner = crate::util::lock(&self.inner);
        if announcement.device_id == inner.device_id {
            return;
        }
        let peer = Peer {
            device_id: announcement.device_id.clone(),
            device_name: announcement.device_name,
            address: source.to_string(),
            port: announcement.port,
            code: announcement.code,
            phone_port: announcement.phone,
        };
        let fresh = !inner.peers.contains_key(&announcement.device_id);
        inner.peers.insert(
            announcement.device_id,
            Record {
                peer,
                seen: Instant::now(),
            },
        );
        drop(inner);
        if fresh {
            diary::info("Device discovered");
        }
    }

    fn expire(&self) {
        let mut inner = crate::util::lock(&self.inner);
        inner.peers.retain(|_, record| record.seen.elapsed() <= Duration::from_secs(7));
    }
}

struct Announcement {
    device_id: String,
    device_name: String,
    port: u16,
    version: i64,
    code: String,
    phone: u16,
}

fn encode(device_id: &str, device_name: &str, tcp_port: u16, phone: u16) -> Vec<u8> {
    let phone = if (1..=65535).contains(&phone) { phone } else { PHONE_PORT };
    serde_json::to_vec(&json!({
        "type": "DISCOVERY",
        "device_id": device_id,
        "device_name": device_name,
        "port": tcp_port,
        "protocol_version": PROTOCOL_VERSION,
        "phone": phone,
    }))
    .unwrap_or_default()
}

fn decode(data: &[u8]) -> Option<Announcement> {
    if data.len() > 1024 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(data).ok()?;
    if value.get("type")?.as_str()? != "DISCOVERY" {
        return None;
    }
    let device_id = value.get("device_id")?.as_str()?;
    let device_id = Uuid::parse_str(device_id).ok()?.to_string();
    let device_name = normalize_device_name(value.get("device_name")?.as_str()?).ok()?;
    let port = value.get("port")?.as_u64()?;
    let version = value.get("protocol_version")?.as_i64()?;
    if !(1..=65535).contains(&port) || version <= 0 {
        return None;
    }
    let code = value
        .get("code")
        .and_then(|item| item.as_str())
        .filter(|text| text.len() == 8 && text.chars().all(|ch| ch.is_ascii_digit()))
        .unwrap_or("")
        .to_string();
    let phone = value
        .get("phone")
        .and_then(|item| item.as_u64())
        .filter(|port| (1..=65535).contains(port))
        .unwrap_or(PHONE_PORT as u64) as u16;
    Some(Announcement {
        device_id,
        device_name,
        port: port as u16,
        version,
        code,
        phone,
    })
}

fn targets(port: u16) -> Vec<(String, u16)> {
    let mut found = vec![("255.255.255.255".to_string(), port)];
    for net in lan::snapshot().v4 {
        if net.addr.is_loopback() || is_link_local(net.addr) || net.prefix >= 31 {
            continue;
        }
        if let Some(broadcast) = net.broadcast() {
            found.push((broadcast.to_string(), port));
        }
        if net.prefix >= 24 {
            push_hosts(&net, &mut found, port);
        }
    }
    found.sort();
    found.dedup();
    found
}

fn push_hosts(net: &V4Net, found: &mut Vec<(String, u16)>, port: u16) {
    if net.prefix < 24 || net.prefix > 30 {
        return;
    }
    let base = u32::from(net.addr) & (u32::MAX << (32 - net.prefix));
    let count = 1u32 << (32 - net.prefix);
    let mut hosts = Vec::new();
    for offset in 1..count.saturating_sub(1) {
        let ip = std::net::Ipv4Addr::from(base + offset);
        if ip != net.addr {
            hosts.push(ip);
        }
        if hosts.len() > 30 {
            return;
        }
    }
    for ip in hosts {
        found.push((ip.to_string(), port));
    }
}

fn is_link_local(addr: std::net::Ipv4Addr) -> bool {
    addr.octets()[0] == 169 && addr.octets()[1] == 254
}

async fn bind(port: u16) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_broadcast(true)?;
    socket.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

pub fn local_peer_targets(found: &[(String, u16)], own: &std::collections::HashSet<String>, own_port: u16) -> Vec<(String, u16)> {
    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (address, port) in found {
        let service = if *port == 0 { PHONE_PORT } else { *port };
        let local = own.contains(address) || address.starts_with("127.");
        if local && service == own_port {
            continue;
        }
        let host = if local { "127.0.0.1".to_string() } else { address.clone() };
        if seen.insert((host.clone(), service)) {
            targets.push((host, service));
        }
    }
    targets
}
