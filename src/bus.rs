use serde_json::Value;
use tao::event_loop::EventLoopProxy;

#[derive(Clone, Debug)]
pub enum UiEvent {
    Language(String),
    Appearance(String),
    Link {
        urls: Vec<String>,
        pin: String,
        folder: String,
        ticket: String,
        fingerprint: String,
        online: bool,
        name: String,
    },
    Phones(Value),
    Shares(Value),
    Sent(Value),
    Inbox(Value),
    Progress(Value),
    Log(String),
    History,
    Clips(Value),
    Settings(Value),
    Pc(Value),
    Error(String),
    Ask {
        kind: String,
        title: String,
        body: String,
    },
    Transfer {
        name: String,
        sent: u64,
        total: u64,
        speed: f64,
        eta: f64,
        state: String,
    },
}

#[derive(Clone, Debug)]
pub enum Command {
    Quit,
    Share {
        paths: Vec<String>,
        phones: Vec<String>,
    },
    DropPhone(String),
    TransferHold {
        name: String,
        paused: bool,
    },
    TransferStop(String),
    ClearShares,
    ClearHistory,
    OpenSettings,
    SaveSettings {
        name: String,
        folder: String,
        limit: String,
        slots: String,
        minutes: String,
        share: String,
    },
    SetAppearance(String),
    ClipToPhone(String),
    SaveIncoming {
        ids: Vec<String>,
        folder: String,
    },
    DiscardIncoming(Vec<String>),
    ResendShare(String),
    OfferIncoming(Vec<String>),
    SetLanguage(String),
    Forget(String),
    ConnectPc(String),
    DisconnectPc,
    PullPeer {
        ids: Vec<String>,
        folder: String,
    },
    DismissPeer(Vec<String>),
}

pub enum UserEvent {
    Ui(UiEvent),
    Ipc(String),
    Ready,
    Drop(Vec<std::path::PathBuf>),
}

#[derive(Clone)]
pub struct UiBridge {
    proxy: EventLoopProxy<UserEvent>,
}

impl UiBridge {
    pub fn new(proxy: EventLoopProxy<UserEvent>) -> Self {
        Self { proxy }
    }

    pub fn emit(&self, event: UiEvent) {
        let _ = self.proxy.send_event(UserEvent::Ui(event));
    }
}

pub struct AnswerSlot {
    inner: std::sync::Mutex<Option<std::sync::mpsc::Sender<bool>>>,
}

impl AnswerSlot {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(None),
        }
    }

    pub fn arm(&self) -> std::sync::mpsc::Receiver<bool> {
        let (tx, rx) = std::sync::mpsc::channel();
        *crate::util::lock(&self.inner) = Some(tx);
        rx
    }

    pub fn answer(&self, ok: bool) {
        if let Some(tx) = crate::util::lock(&self.inner).take() {
            let _ = tx.send(ok);
        }
    }
}
