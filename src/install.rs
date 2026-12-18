use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::diary;
use crate::platform;
use crate::util::{self, data_dir, same_file};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn maybe_offer() -> bool {
    let current = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("LocalDrop.exe"));
    let recorded = recorded_exe();
    if !needs_setup(true, &current, recorded.as_deref()) {
        return false;
    }
    let outcome = std::sync::Arc::new(std::sync::Mutex::new(None));
    let page = crate::window::install_page();
    if page.is_none() {
        diary::warn("Installer page missing");
        return false;
    }
    let launch = crate::window::run_install(outcome.clone(), recorded.clone());
    if let Some(path) = launch {
        platform::launch_detached(&path);
    }
    let _ = outcome;
    true
}

pub fn needs_setup(packaged: bool, current: &Path, recorded: Option<&Path>) -> bool {
    if !packaged {
        return false;
    }
    let Some(recorded) = recorded else {
        return true;
    };
    if !same_file(current, recorded) {
        return true;
    }
    !recorded.is_file()
}

pub fn recorded_exe() -> Option<PathBuf> {
    let path = data_dir().join("install.json");
    let raw = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let text = value.get("exe")?.as_str()?.trim();
    if text.is_empty() {
        None
    } else {
        Some(PathBuf::from(text))
    }
}

pub fn install_to(folder: &str, desktop: bool, menu: bool, language: &str) -> Result<PathBuf, String> {
    let chosen = folder.trim();
    if chosen.is_empty() {
        return Err(text(language, "folder_invalid"));
    }
    let target_dir = PathBuf::from(chosen);
    std::fs::create_dir_all(&target_dir).map_err(|_| text(language, "copy_failed"))?;
    if !target_dir.is_dir() {
        return Err(text(language, "folder_invalid"));
    }
    let dest = target_dir.join("LocalDrop.exe");
    let current = std::env::current_exe().map_err(|_| text(language, "copy_failed"))?;
    let previous = recorded_exe();
    if !same_file(&dest, &current) {
        if dest.exists() && !stop_exe(&dest) {
            return Err(text(language, "still_open"));
        }
        std::fs::copy(&current, &dest).map_err(|_| text(language, "copy_failed"))?;
    }
    if let Some(dir) = current.parent() {
        let loader = dir.join("WebView2Loader.dll");
        if loader.is_file() {
            let _ = std::fs::copy(&loader, target_dir.join("WebView2Loader.dll"));
        }
    }
    if let Some(previous) = previous {
        if !same_file(&previous, &dest) && !same_file(&previous, &current) {
            let _ = stop_exe(&previous);
            let _ = std::fs::remove_file(previous);
        }
    }
    write_record(&dest);
    shortcuts(&dest, desktop, menu);
    diary::info(&format!("LocalDrop installed at {}", dest.display()));
    Ok(dest)
}

fn write_record(dest: &Path) {
    let path = data_dir().join("install.json");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let payload = serde_json::json!({"exe": dest.to_string_lossy(), "version": VERSION});
    if let Ok(text) = serde_json::to_string_pretty(&payload) {
        let _ = std::fs::write(path, format!("{text}\n"));
    }
}

fn shortcuts(dest: &Path, desktop: bool, menu: bool) {
    if let Some(dir) = platform::desktop_dir() {
        platform::shortcut(&dir.join("LocalDrop.lnk"), dest, desktop);
    }
    if let Some(dir) = platform::programs_dir() {
        platform::shortcut(&dir.join("LocalDrop.lnk"), dest, menu);
    }
}

fn stop_exe(path: &Path) -> bool {
    let target = util::norm_key(path);
    let me = std::process::id();
    for (pid, image) in platform::localdrop_processes() {
        if pid == me || util::norm_key(Path::new(&image)) != target {
            continue;
        }
        platform::terminate(pid);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !running(path) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !running(path)
}

fn running(path: &Path) -> bool {
    let target = util::norm_key(path);
    let me = std::process::id();
    platform::localdrop_processes()
        .into_iter()
        .any(|(pid, image)| pid != me && util::norm_key(Path::new(&image)) == target)
}

pub fn text(language: &str, key: &str) -> String {
    let italian = crate::text::normalize_language(language) == "it";
    match (italian, key) {
        (false, "folder_invalid") => "Choose a folder for LocalDrop.".into(),
        (false, "copy_failed") => "The new version could not be written. Close LocalDrop and try again.".into(),
        (false, "still_open") => "LocalDrop is still open. Close it and try again.".into(),
        (true, "folder_invalid") => "Scegli una cartella per LocalDrop.".into(),
        (true, "copy_failed") => "Non riesco a scrivere la nuova versione. Chiudi LocalDrop e riprova.".into(),
        _ => "LocalDrop è ancora aperto. Chiudilo e riprova.".into(),
    }
}

pub fn flag(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Bool(value) => *value,
        serde_json::Value::String(value) => matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"),
        serde_json::Value::Number(value) => value.as_i64() == Some(1),
        _ => false,
    }
}
