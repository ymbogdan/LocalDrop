use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Mutex;

use tokio::net::TcpListener;

use crate::crypto_id::CryptoIdentity;
use crate::diary;
use crate::protocol::TCP_PORT;
use crate::trust::TrustStore;

pub struct SecureNode {
    trust: Mutex<TrustStore>,
    port: AtomicU16,
    stop: AtomicBool,
    device_name: Mutex<String>,
}

impl SecureNode {
    pub fn new(identity: CryptoIdentity, device_name: String, trust_path: std::path::PathBuf) -> Self {
        let trust = TrustStore::load(&trust_path, identity);
        Self {
            trust: Mutex::new(trust),
            port: AtomicU16::new(0),
            stop: AtomicBool::new(false),
            device_name: Mutex::new(device_name),
        }
    }

    pub fn set_device_name(&self, name: &str) {
        *crate::util::lock(&self.device_name) = name.to_string();
    }

    pub fn device_name(&self) -> String {
        crate::util::lock(&self.device_name).clone()
    }

    pub fn port(&self) -> u16 {
        self.port.load(Ordering::SeqCst)
    }

    pub fn trusted(&self) -> Vec<(String, String)> {
        crate::util::lock(&self.trust).list()
    }

    pub fn forget(&self, device_id: &str) {
        crate::util::lock(&self.trust).forget(device_id);
    }

    pub fn is_paired(&self, device_id: &str) -> bool {
        crate::util::lock(&self.trust).is_paired(device_id)
    }

    pub async fn start(&self) -> u16 {
        self.stop.store(false, Ordering::SeqCst);
        let listener = match TcpListener::bind(("0.0.0.0", TCP_PORT)).await {
            Ok(listener) => listener,
            Err(_) => match TcpListener::bind(("0.0.0.0", 0)).await {
                Ok(listener) => listener,
                Err(err) => {
                    diary::warn(&format!("TCP bind failed: {err}"));
                    return 0;
                }
            },
        };
        let port = listener.local_addr().map(|addr| addr.port()).unwrap_or(0);
        self.port.store(port, Ordering::SeqCst);
        diary::info(&format!("TCP server started on port {port}"));
        let stop = &self.stop;
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                accepted = listener.accept() => {
                    if let Ok((mut stream, _)) = accepted {
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(std::time::Duration::from_secs(8), async {
                                let mut buf = [0u8; 4];
                                let _ = stream.read_exact_compat(&mut buf).await;
                            }).await;
                        });
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
            }
        }
        port
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

trait ReadExactCompat {
    async fn read_exact_compat(&mut self, buf: &mut [u8]) -> std::io::Result<()>;
}

impl ReadExactCompat for tokio::net::TcpStream {
    async fn read_exact_compat(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        use tokio::io::AsyncReadExt;
        self.read_exact(buf).await.map(|_| ())
    }
}
