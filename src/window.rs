use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::WindowBuilder;
use std::borrow::Cow;
use wry::http::Response;
use wry::WebViewBuilder;

use crate::assets;
use crate::bus::{AnswerSlot, Command, UiBridge, UiEvent, UserEvent};
use crate::controller::{self, BootError};
use crate::install;
use crate::phone::qr_data_url;
use crate::platform;
use crate::text::tr;

const INIT: &str = r#"
(function () {
  const pending = new Map();
  let seq = 1;
  window.__ldResolve = function (id, value) {
    const fn = pending.get(id);
    if (!fn) return;
    pending.delete(id);
    fn(value);
  };
  function call(method, args) {
    return new Promise(function (resolve) {
      const id = seq++;
      pending.set(id, resolve);
      if (window.ipc && window.ipc.postMessage) {
        window.ipc.postMessage(JSON.stringify({ id: id, method: method, args: args || [] }));
      } else {
        resolve(null);
      }
    });
  }
  const names = ["choose_files","send_paths","share_folder","drop_phone","transfer_pause","transfer_cancel","clear_shares","clear_history","copy_text","open_settings","save_settings","set_appearance","set_share_clipboard","read_clipboard","send_clip","pick_folder","save_incoming","discard_incoming","resend_share","offer_incoming","set_language","forget","connect_pc","disconnect_pc","pull_peer","dismiss_peer","window_minimize","window_zoom","window_close","answer","boot","install","window_drag","open_url"];
  const api = {};
  names.forEach(function (name) {
    api[name] = function () { return call(name, Array.prototype.slice.call(arguments)); };
  });
  window.pywebview = { api: api };
  function ready() {
    window.dispatchEvent(new Event("pywebviewready"));
    call("window_ready", []);
  }
  const hold = "button, a, input, textarea, select, label, summary, option, video, [contenteditable], [role=button], [role=switch], [role=radio], [role=checkbox], .list, .sheet, .modal, .peek, .toast, .drop-hint, .path-box, .winbox, .code-slots, dialog";
  document.addEventListener("pointerdown", function (event) {
    if (event.button !== 0) return;
    const node = event.target;
    if (!node || !node.closest) return;
    if (node.closest(hold)) return;
    if (document.querySelector("dialog[open], .modal.show")) return;
    call("window_drag", []);
  }, true);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready);
  else ready();
})();
"#;

struct Shell {
    commands: Option<tokio::sync::mpsc::UnboundedSender<Command>>,
    answers: Arc<AnswerSlot>,
    install: Option<InstallShell>,
    zoom: Option<(i32, i32, i32, i32)>,
    connect_busy: bool,
    seen: HashSet<String>,
    language: String,
    ready: bool,
    pending: Vec<UiEvent>,
}

struct InstallShell {
    recorded: Option<PathBuf>,
    outcome: Arc<Mutex<Option<PathBuf>>>,
    language: String,
}

pub fn run_app() -> Result<(), String> {
    let boot = match controller::boot() {
        Ok(boot) => boot,
        Err(BootError::Locked) => {
            diary_locked();
            return Ok(());
        }
        Err(BootError::Message(message)) => return Err(message),
    };
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let (commands, inbox) = tokio::sync::mpsc::unbounded_channel();
    let answers = Arc::new(AnswerSlot::new());
    let bridge = UiBridge::new(event_loop.create_proxy());
    let answers_bg = answers.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
        runtime.block_on(controller::run(boot, bridge, answers_bg, inbox));
    });
    let root = materialize();
    let url = "localdrop://localhost/app/gui/desktop.html".to_string();
    let title = std::env::var("LOCALDROP_TITLE").unwrap_or_else(|_| "LocalDrop".into());
    let shell = Shell {
        commands: Some(commands),
        answers,
        install: None,
        zoom: None,
        connect_busy: false,
        seen: HashSet::new(),
        language: "en".into(),
        ready: false,
        pending: Vec::new(),
    };
    drive(event_loop, &title, &url, root, 580.0, 860.0, 500.0, 720.0, shell);
    Ok(())
}

pub fn install_page() -> Option<PathBuf> {
    assets::bytes("app/gui/install.html").map(|_| PathBuf::from("install.html"))
}

pub fn run_install(outcome: Arc<Mutex<Option<PathBuf>>>, recorded: Option<PathBuf>) -> Option<PathBuf> {
    let root = materialize();
    let url = "localdrop://localhost/app/gui/install.html".to_string();
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let language = platform::interface_language();
    let shell = Shell {
        commands: None,
        answers: Arc::new(AnswerSlot::new()),
        install: Some(InstallShell {
            recorded,
            outcome: outcome.clone(),
            language,
        }),
        zoom: None,
        connect_busy: false,
        seen: HashSet::new(),
        language: "en".into(),
        ready: false,
        pending: Vec::new(),
    };
    drive(event_loop, "LocalDrop", &url, root, 500.0, 620.0, 440.0, 520.0, shell);
    outcome.lock().ok().and_then(|slot| slot.clone())
}

fn drive(
    event_loop: tao::event_loop::EventLoop<UserEvent>,
    title: &str,
    url: &str,
    root: PathBuf,
    width: f64,
    height: f64,
    min_w: f64,
    min_h: f64,
    mut shell: Shell,
) {
    let icon = app_icon();
    let window = WindowBuilder::new()
        .with_title(title)
        .with_decorations(false)
        .with_resizable(true)
        .with_inner_size(LogicalSize::new(width, height))
        .with_min_inner_size(LogicalSize::new(min_w, min_h))
        .with_window_icon(icon.clone())
        .with_taskbar_icon(icon.clone())
        .build(&event_loop)
        .expect("window");
    paint_icon(&window, icon.as_ref());
    let proxy = event_loop.create_proxy();
    let proxy_drop = proxy.clone();
    let asset_root = root.clone();
    let webview = WebViewBuilder::new()
        .with_custom_protocol("localdrop".into(), move |_id, request| serve_asset(&asset_root, request))
        .with_url(url)
        .with_initialization_script(INIT)
        .with_background_color((0x1A, 0x10, 0x30, 0xFF))
        .with_ipc_handler(move |request| {
            let _ = proxy.send_event(UserEvent::Ipc(request.into_body()));
        })
        .with_drag_drop_handler(move |event| {
            if let wry::DragDropEvent::Drop { paths, .. } = event {
                let _ = proxy_drop.send_event(UserEvent::Drop(paths));
            }
            true
        })
        .build(&window)
        .expect("webview");
    let mut placed = false;
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                if let Some(commands) = &shell.commands {
                    let _ = commands.send(Command::Quit);
                }
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent { event: WindowEvent::Focused(_), .. } if !placed => {
                placed = true;
                place_window(&window, width, height);
                platform::round_corners(hwnd_of(&window));
                paint_icon(&window, app_icon().as_ref());
            }
            Event::UserEvent(UserEvent::Ipc(body)) => {
                on_ipc(&webview, &window, &mut shell, &body, control_flow);
            }
            Event::UserEvent(UserEvent::Ready) => {
                shell.ready = true;
                let pending = std::mem::take(&mut shell.pending);
                for event in pending {
                    show_event(&webview, &mut shell, event);
                }
            }
            Event::UserEvent(UserEvent::Ui(event)) => {
                if shell.ready {
                    show_event(&webview, &mut shell, event);
                } else {
                    shell.pending.push(event);
                }
            }
            Event::UserEvent(UserEvent::Drop(paths)) => {
                let list = paths.iter().map(|path| path.to_string_lossy().to_string()).collect::<Vec<_>>();
                let script = format!("window.localdrop && window.localdrop.stage({})", serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()));
                let _ = webview.evaluate_script(&script);
            }
            _ => {}
        }
    });
}

fn on_ipc(
    webview: &wry::WebView,
    window: &tao::window::Window,
    shell: &mut Shell,
    body: &str,
    control_flow: &mut ControlFlow,
) {
    let Ok(call) = serde_json::from_str::<Call>(body) else {
        return;
    };
    if call.method == "window_ready" {
        let _ = webview.evaluate_script("void 0");
        shell.ready = true;
        let pending = std::mem::take(&mut shell.pending);
        for event in pending {
            show_event(webview, shell, event);
        }
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "window_drag" {
        let _ = window.drag_window();
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "window_minimize" {
        window.set_minimized(true);
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "window_zoom" {
        let hwnd = hwnd_of(window);
        let zoomed = platform::toggle_zoom(hwnd, &mut shell.zoom);
        reply(webview, call.id, json!(zoomed));
        return;
    }
    if call.method == "window_close" {
        if let Some(commands) = &shell.commands {
            let _ = commands.send(Command::Quit);
        }
        *control_flow = ControlFlow::Exit;
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "answer" {
        shell.answers.answer(arg_bool(call.args.first()));
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "open_url" {
        platform::open_https(&arg_str(&call.args, 0));
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "copy_text" {
        let value = serde_json::to_string(&arg_str(&call.args, 0)).unwrap_or_else(|_| "\"\"".into());
        let _ = webview.evaluate_script(&format!("navigator.clipboard && navigator.clipboard.writeText({value})"));
        reply(webview, call.id, Value::Null);
        return;
    }
    if call.method == "read_clipboard" {
        reply(webview, call.id, json!(platform::read_clipboard()));
        return;
    }
    if call.method == "choose_files" || call.method == "share_folder" {
        let picked = if call.method == "share_folder" {
            let folder = platform::choose_folder();
            if folder.is_empty() { Vec::new() } else { vec![folder] }
        } else {
            platform::choose_items()
        };
        if call.method == "share_folder" {
            if let Some(folder) = picked.first() {
                send(shell, Command::Share { paths: vec![folder.clone()], phones: Vec::new() });
            }
            reply(webview, call.id, Value::Null);
        } else {
            reply(webview, call.id, json!(picked));
        }
        return;
    }
    if call.method == "pick_folder" {
        reply(webview, call.id, json!(platform::choose_folder()));
        return;
    }
    if call.method == "boot" {
        let (folder, update, language) = if let Some(install) = &shell.install {
            let recorded = install.recorded.clone();
            (
                platform::default_install_dir(recorded.as_deref()).to_string_lossy().to_string(),
                recorded.as_ref().map(|path| path.is_file()).unwrap_or(false),
                install.language.clone(),
            )
        } else {
            (String::new(), false, "en".into())
        };
        reply(webview, call.id, json!({
            "folder": folder,
            "update": update,
            "version": install::VERSION,
            "language": language,
        }));
        return;
    }
    if call.method == "install" {
        let folder = arg_str(&call.args, 0);
        let desktop = arg_bool(call.args.get(1));
        let menu = arg_bool(call.args.get(2));
        let language = shell.install.as_ref().map(|item| item.language.clone()).unwrap_or_else(|| "en".into());
        match install::install_to(&folder, desktop, menu, &language) {
            Ok(dest) => {
                if let Some(install) = &shell.install {
                    if let Ok(mut slot) = install.outcome.lock() {
                        *slot = Some(dest);
                    }
                }
                reply(webview, call.id, json!(""));
                *control_flow = ControlFlow::Exit;
            }
            Err(message) => reply(webview, call.id, json!(message)),
        }
        return;
    }
    if call.method == "connect_pc" {
        let digits: String = arg_str(&call.args, 0).chars().filter(|ch| ch.is_ascii_digit()).collect();
        if digits.len() == 8 && !shell.connect_busy {
            shell.connect_busy = true;
            send(shell, Command::ConnectPc(digits));
        }
        reply(webview, call.id, Value::Null);
        return;
    }
    let command = match call.method.as_str() {
        "send_paths" => Some(Command::Share { paths: arg_list(&call.args, 0), phones: arg_list(&call.args, 1) }),
        "drop_phone" => Some(Command::DropPhone(arg_str(&call.args, 0))),
        "transfer_pause" => Some(Command::TransferHold { name: arg_str(&call.args, 0), paused: arg_bool(call.args.get(1)) }),
        "transfer_cancel" => Some(Command::TransferStop(arg_str(&call.args, 0))),
        "clear_shares" => Some(Command::ClearShares),
        "clear_history" => Some(Command::ClearHistory),
        "open_settings" => Some(Command::OpenSettings),
        "save_settings" => Some(Command::SaveSettings {
            name: arg_str(&call.args, 0),
            folder: arg_str(&call.args, 1),
            limit: arg_str(&call.args, 2),
            slots: arg_str(&call.args, 3),
            minutes: arg_str(&call.args, 4),
            share: if arg_bool(call.args.get(5)) { "true".into() } else { "false".into() },
        }),
        "set_appearance" => Some(Command::SetAppearance(arg_str(&call.args, 0))),
        "set_share_clipboard" => None,
        "send_clip" => Some(Command::ClipToPhone(arg_str(&call.args, 0))),
        "save_incoming" => Some(Command::SaveIncoming { ids: arg_list(&call.args, 0), folder: arg_str(&call.args, 1) }),
        "discard_incoming" => Some(Command::DiscardIncoming(arg_list(&call.args, 0))),
        "resend_share" => Some(Command::ResendShare(arg_str(&call.args, 0))),
        "offer_incoming" => Some(Command::OfferIncoming(arg_list(&call.args, 0))),
        "set_language" => Some(Command::SetLanguage(arg_str(&call.args, 0))),
        "forget" => Some(Command::Forget(arg_str(&call.args, 0))),
        "disconnect_pc" => Some(Command::DisconnectPc),
        "pull_peer" => Some(Command::PullPeer { ids: arg_list(&call.args, 0), folder: arg_str(&call.args, 1) }),
        "dismiss_peer" => Some(Command::DismissPeer(arg_list(&call.args, 0))),
        _ => None,
    };
    if let Some(command) = command {
        send(shell, command);
    }
    reply(webview, call.id, Value::Null);
}

fn show_event(webview: &wry::WebView, shell: &mut Shell, event: UiEvent) {
    let script = match event {
        UiEvent::Language(language) => {
            shell.language = language.clone();
            format!("window.localdrop && window.localdrop.language({})", json!(language))
        }
        UiEvent::Appearance(look) => format!("window.localdrop && window.localdrop.look({})", json!(look)),
        UiEvent::Link { urls, pin, folder, ticket, fingerprint, online, name } => {
            let opened = if !urls.is_empty() && !ticket.is_empty() {
                format!("{}/?t={}#fp={}", urls[0], ticket, fingerprint.replace(':', ""))
            } else {
                String::new()
            };
            let qr = if opened.is_empty() { String::new() } else { qr_data_url(&opened) };
            format!(
                "window.localdrop && window.localdrop.link({},{},{},{},{},{},{})",
                json!(urls),
                json!(pin),
                json!(folder),
                json!(qr),
                json!(fingerprint),
                json!(online),
                json!(name)
            )
        }
        UiEvent::Phones(value) => format!("window.localdrop && window.localdrop.phones({value})"),
        UiEvent::Shares(value) => format!("window.localdrop && window.localdrop.shares({value})"),
        UiEvent::Sent(value) => format!("window.localdrop && window.localdrop.sent({value})"),
        UiEvent::Inbox(value) => format!("window.localdrop && window.localdrop.inbox({value})"),
        UiEvent::Progress(value) => format!("window.localdrop && window.localdrop.progress({value})"),
        UiEvent::Log(text) => format!("window.localdrop && window.localdrop.log({})", json!(text)),
        UiEvent::History => "window.localdrop && window.localdrop.activity([])".into(),
        UiEvent::Clips(value) => clips_script(shell, value),
        UiEvent::Settings(value) => format!("window.localdrop && window.localdrop.settings({value})"),
        UiEvent::Pc(value) => {
            shell.connect_busy = false;
            format!("window.localdrop && window.localdrop.pc({value})")
        }
        UiEvent::Error(text) => format!("window.localdrop && window.localdrop.ask('error','LocalDrop',{})", json!(text)),
        UiEvent::Ask { kind, title, body } => {
            format!("window.localdrop && window.localdrop.ask({},{},{})", json!(kind), json!(title), json!(body))
        }
        UiEvent::Transfer { name, sent, total, speed, eta, state } => {
            let percent = if total == 0 { 0 } else { sent.saturating_mul(100) / total };
            let line = format!("{name}  {percent}%  {state}");
            format!(
                "window.localdrop && window.localdrop.log({}); window.localdrop && window.localdrop.progress({})",
                json!(line),
                json!({"name": name, "sent": sent, "total": total, "speed": speed, "eta": eta, "way": "out"})
            )
        }
    };
    let _ = webview.evaluate_script(&script);
}

fn clips_script(shell: &mut Shell, mut payload: Value) -> String {
    if let Some(dropped) = payload.get("dropped").and_then(|item| item.as_array()) {
        for item in dropped {
            if let Some(text) = item.as_str() {
                platform::clear_clipboard_if(text);
            }
        }
    }
    let mut fresh = false;
    if let Some(items) = payload.get("items").and_then(|item| item.as_array()) {
        for item in items {
            if item.get("way").and_then(|value| value.as_str()) == Some("phone") {
                let id = item.get("id").and_then(|value| value.as_str()).unwrap_or("").to_string();
                if !id.is_empty() && shell.seen.insert(id) {
                    platform::write_clipboard(item.get("text").and_then(|value| value.as_str()).unwrap_or(""));
                    fresh = true;
                }
            }
        }
    }
    let note = if fresh {
        format!("window.localdrop && window.localdrop.log({});", json!(tr(&shell.language, "clip_on_computer", &[])))
    } else {
        String::new()
    };
    let _ = &mut payload;
    format!("{note}window.localdrop && window.localdrop.clips({payload})")
}

fn send(shell: &Shell, command: Command) {
    if let Some(commands) = &shell.commands {
        let _ = commands.send(command);
    }
}

fn reply(webview: &wry::WebView, id: i64, value: Value) {
    let _ = webview.evaluate_script(&format!("window.__ldResolve({id}, {value})"));
}

fn arg_str(args: &[Value], index: usize) -> String {
    match args.get(index) {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.as_str().unwrap_or("").to_string(),
        None => String::new(),
    }
}

fn arg_bool(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(text)) => matches!(text.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
        Some(Value::Number(number)) => number.as_i64() == Some(1),
        _ => false,
    }
}

fn arg_list(args: &[Value], index: usize) -> Vec<String> {
    match args.get(index) {
        Some(Value::Array(items)) => items.iter().filter_map(|item| item.as_str().map(|text| text.to_string()).or_else(|| {
            if item.is_number() { Some(item.to_string()) } else { None }
        })).filter(|text| !text.is_empty()).collect(),
        Some(Value::String(text)) if !text.is_empty() => vec![text.clone()],
        _ => Vec::new(),
    }
}

fn place_window(window: &tao::window::Window, width: f64, height: f64) {
    let scale = window.scale_factor();
    if let Some((left, top, right, bottom)) = platform::cursor_work_area() {
        let work_w = (right - left) as f64 / scale;
        let work_h = (bottom - top) as f64 / scale;
        let x = left as f64 / scale + (work_w - width).max(0.0) / 2.0;
        let y = top as f64 / scale + (work_h - height).max(0.0) / 2.0;
        window.set_outer_position(LogicalPosition::new(x, y));
    }
    if let Ok(raw) = std::env::var("LOCALDROP_WINDOW_SHIFT") {
        if let Ok(shift) = raw.trim().parse::<f64>() {
            if let Ok(position) = window.outer_position() {
                window.set_outer_position(tao::dpi::PhysicalPosition::new(position.x as f64 + shift, position.y as f64));
            }
        }
    }
}

fn hwnd_of(window: &tao::window::Window) -> isize {
    window.hwnd() as isize
}

fn app_icon() -> Option<tao::window::Icon> {
    static PIXELS: std::sync::OnceLock<Option<(Vec<u8>, u32, u32)>> = std::sync::OnceLock::new();
    let pixels = PIXELS.get_or_init(|| {
        let bytes = include_bytes!("../logo-localdrops.png");
        let image = image::load_from_memory(bytes).ok()?;
        let image = image.thumbnail(256, 256);
        let rgba = image.to_rgba8();
        let (width, height) = rgba.dimensions();
        Some((rgba.into_raw(), width, height))
    });
    let (rgba, width, height) = pixels.as_ref()?;
    tao::window::Icon::from_rgba(rgba.clone(), *width, *height).ok()
}

fn paint_icon(window: &tao::window::Window, icon: Option<&tao::window::Icon>) {
    let Some(icon) = icon else {
        return;
    };
    window.set_window_icon(Some(icon.clone()));
    window.set_taskbar_icon(Some(icon.clone()));
}

fn serve_asset(root: &std::path::Path, request: wry::http::Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let rel = request.uri().path().trim_start_matches('/');
    let rel = percent_decode(rel);
    let blocked = rel.split(['/', '\\']).any(|part| part == "..");
    let file = root.join(rel.replace('/', "\\"));
    let bytes = if blocked { Vec::new() } else { std::fs::read(&file).unwrap_or_default() };
    let mime = match file.extension().and_then(|ext| ext.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "jpg" | "jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    };
    Response::builder()
        .header("Content-Type", mime)
        .body(Cow::Owned(bytes))
        .unwrap_or_else(|_| Response::new(Cow::Owned(Vec::new())))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or(""), 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn materialize() -> PathBuf {
    let root = std::env::temp_dir().join(format!("localdrop-ui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _ = assets::materialize(&root);
    root
}

fn diary_locked() {
    crate::diary::info("Key unlock cancelled");
}

#[derive(Deserialize)]
struct Call {
    id: i64,
    method: String,
    #[serde(default)]
    args: Vec<Value>,
}
