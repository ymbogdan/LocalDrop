use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::util::data_dir;

static FILE: Mutex<Option<File>> = Mutex::new(None);

pub fn init() {
    let folder = data_dir();
    let _ = std::fs::create_dir_all(&folder);
    if let Ok(file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(folder.join("localdrop.log"))
    {
        *FILE.lock().unwrap_or_else(|err| err.into_inner()) = Some(file);
    }
    let crash = folder.join("crash.log");
    std::panic::set_hook(Box::new(move |info| {
        let mut line = format!("panic: {info}\n");
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&crash) {
            let _ = file.write_all(line.as_bytes());
        }
        eprint!("{line}");
        line.clear();
    }));
}

pub fn info(message: &str) {
    write("INFO", message);
}

pub fn warn(message: &str) {
    write("WARN", message);
}

fn write(level: &str, message: &str) {
    let line = format!("[{level}] {message}\n");
    eprint!("{line}");
    if let Ok(mut slot) = FILE.lock() {
        if let Some(file) = slot.as_mut() {
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
    }
}

pub fn crash_path() -> PathBuf {
    data_dir().join("crash.log")
}
