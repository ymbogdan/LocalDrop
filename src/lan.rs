use std::collections::HashSet;
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct V4Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub index: u32,
}

#[derive(Clone, Debug)]
pub struct LanInfo {
    pub v4: Vec<V4Net>,
    pub v6_link: Vec<std::net::Ipv6Addr>,
    pub allowed: Option<HashSet<u32>>,
}

pub fn snapshot() -> LanInfo {
    match windows_snapshot() {
        Some(info) => info,
        None => LanInfo {
            v4: fallback_v4(),
            v6_link: Vec::new(),
            allowed: None,
        },
    }
}

pub fn ipv4_hosts() -> Vec<String> {
    let info = snapshot();
    let mut hosts: Vec<String> = info
        .v4
        .iter()
        .filter(|net| !net.addr.is_loopback() && !is_link_local_v4(net.addr))
        .map(|net| net.addr.to_string())
        .collect();
    hosts.sort_by(|left, right| rank(left).cmp(&rank(right)).then(left.cmp(right)));
    hosts.dedup();
    hosts
}

pub fn client_on_lan(address: &str) -> bool {
    let (host, zone) = address.split_once('%').unwrap_or((address, ""));
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    let ip = match ip {
        std::net::IpAddr::V6(value) => value.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(std::net::IpAddr::V6(value)),
        other => other,
    };
    if ip.is_loopback() {
        return true;
    }
    let info = snapshot();
    match ip {
        std::net::IpAddr::V6(value) => {
            if !is_link_local_v6(value) {
                return false;
            }
            if let Ok(index) = zone.parse::<u32>() {
                if let Some(allowed) = &info.allowed {
                    if !allowed.contains(&index) {
                        return false;
                    }
                }
            }
            info.v6_link.iter().any(|item| same_v6_64(*item, value))
        }
        std::net::IpAddr::V4(value) => info.v4.iter().any(|net| {
            !net.addr.is_loopback() && !is_link_local_v4(net.addr) && net.contains(value)
        }),
    }
}

pub fn local_on_allowed(address: &str) -> bool {
    let host = address.split('%').next().unwrap_or(address);
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    if ip.is_loopback() {
        return true;
    }
    let info = snapshot();
    let Some(allowed) = info.allowed else {
        return true;
    };
    let std::net::IpAddr::V4(v4) = ip else {
        return false;
    };
    info.v4
        .iter()
        .find(|net| net.addr == v4)
        .map(|net| allowed.contains(&net.index))
        .unwrap_or(false)
}

impl V4Net {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix == 0 || self.prefix > 32 {
            return false;
        }
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        (u32::from(self.addr) & mask) == (u32::from(ip) & mask)
    }

    pub fn broadcast(&self) -> Option<Ipv4Addr> {
        if self.prefix >= 31 || self.prefix == 0 {
            return None;
        }
        let mask = u32::MAX << (32 - self.prefix);
        Some(Ipv4Addr::from(u32::from(self.addr) | !mask))
    }

    pub fn capped(&self) -> V4Net {
        if self.prefix < 24 {
            V4Net {
                addr: self.addr,
                prefix: 24,
                index: self.index,
            }
        } else {
            self.clone()
        }
    }
}

pub fn rank(host: &str) -> (u8, String) {
    let rank = if host.starts_with("172.20.10.") || host.starts_with("192.168.42.") {
        0
    } else if host.starts_with("192.168.") {
        1
    } else if host.starts_with("10.") {
        2
    } else {
        3
    };
    (rank, host.to_string())
}

fn is_link_local_v4(addr: Ipv4Addr) -> bool {
    addr.octets()[0] == 169 && addr.octets()[1] == 254
}

fn is_link_local_v6(addr: std::net::Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

fn same_v6_64(left: std::net::Ipv6Addr, right: std::net::Ipv6Addr) -> bool {
    left.octets()[..8] == right.octets()[..8]
}

fn fallback_v4() -> Vec<V4Net> {
    let mut found = Vec::new();
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if socket.connect("192.0.2.1:9").is_ok() {
            if let Ok(addr) = socket.local_addr() {
                if let std::net::IpAddr::V4(ip) = addr.ip() {
                    if !ip.is_loopback() {
                        found.push(V4Net {
                            addr: ip,
                            prefix: 24,
                            index: 0,
                        });
                    }
                }
            }
        }
    }
    found
}

fn windows_snapshot() -> Option<LanInfo> {
    use std::ptr;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16_000u32;
    let mut buffer = vec![0u8; size as usize];
    let mut result = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            Some(ptr::null()),
            Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        )
    };
    if result == 111 {
        buffer.resize(size as usize, 0);
        result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                Some(ptr::null()),
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
    }
    if result != 0 {
        return None;
    }
    let mut v4 = Vec::new();
    let mut v6_link = Vec::new();
    let mut allowed = HashSet::new();
    let mut found = false;
    unsafe {
        let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let item = &*current;
            found = true;
            let name = if item.FriendlyName.is_null() {
                String::new()
            } else {
                item.FriendlyName.to_string().unwrap_or_default()
            };
            let index = item.Anonymous1.Anonymous.IfIndex;
            let status = item.OperStatus.0 as u32;
            if adapter_allowed(item.IfType, &name, status) {
                allowed.insert(index);
                if item.Ipv6IfIndex != 0 {
                    allowed.insert(item.Ipv6IfIndex);
                }
                let mut unicast = item.FirstUnicastAddress;
                while !unicast.is_null() {
                    let row = &*unicast;
                    read_unicast(row, index, &mut v4, &mut v6_link);
                    unicast = row.Next;
                }
            }
            current = item.Next;
        }
    }
    if !found {
        return None;
    }
    Some(LanInfo {
        v4,
        v6_link,
        allowed: Some(allowed),
    })
}

unsafe fn read_unicast(
    row: &windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH,
    index: u32,
    v4: &mut Vec<V4Net>,
    v6: &mut Vec<std::net::Ipv6Addr>,
) {
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    let address = row.Address;
    if address.lpSockaddr.is_null() {
        return;
    }
    let family = (*address.lpSockaddr).sa_family;
    if family == AF_INET {
        let parsed = &*(address.lpSockaddr as *const SOCKADDR_IN);
        let bytes = parsed.sin_addr.S_un.S_un_b;
        let ip = Ipv4Addr::new(bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4);
        if !ip.is_loopback() && !ip.is_unspecified() && row.OnLinkPrefixLength > 0 {
            v4.push(V4Net {
                addr: ip,
                prefix: row.OnLinkPrefixLength,
                index,
            });
        }
    } else if family == AF_INET6 {
        let parsed = &*(address.lpSockaddr as *const SOCKADDR_IN6);
        let bytes = parsed.sin6_addr.u.Byte;
        let ip = std::net::Ipv6Addr::from(bytes);
        if is_link_local_v6(ip) {
            v6.push(ip);
        }
    }
}

fn adapter_allowed(if_type: u32, name: &str, status: u32) -> bool {
    if status != 1 || matches!(if_type, 23 | 24 | 131) {
        return false;
    }
    let text = name.to_ascii_lowercase();
    const BLOCKED: &[&str] = &[
        "virtual",
        "vpn",
        "hyper-v",
        "vethernet",
        "wsl",
        "tailscale",
        "tunnel",
        "bluetooth",
        "loopback",
        "docker",
        "vmware",
        "virtualbox",
        "teredo",
        "isatap",
        "pseudo",
    ];
    !BLOCKED.iter().any(|word| text.contains(word))
}

