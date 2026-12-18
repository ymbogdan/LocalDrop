use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x08000000;

pub fn default_download_dir() -> PathBuf {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_Downloads)
        .unwrap_or_else(|| PathBuf::from(std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into())).join("Downloads"))
}

pub fn default_install_dir(recorded: Option<&Path>) -> PathBuf {
    if let Some(path) = recorded {
        if let Some(parent) = path.parent() {
            return parent.to_path_buf();
        }
    }
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
        let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
        format!("{home}\\AppData\\Local")
    });
    PathBuf::from(base).join("LocalDrop")
}

pub fn desktop_dir() -> Option<PathBuf> {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_Desktop)
}

pub fn programs_dir() -> Option<PathBuf> {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_Programs)
}

fn known_folder(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    use windows::core::PWSTR;
    unsafe {
        let out = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        if out.is_null() {
            return None;
        }
        let text = out.to_string().ok()?;
        CoTaskMemFree(Some(out.as_ptr() as _));
        if text.is_empty() {
            None
        } else {
            Some(PathBuf::from(text))
        }
    }
}

pub fn choose_items() -> Vec<String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Multiselect = $true
$dialog.Title = 'LocalDrop'
$dialog.Filter = 'All files (*.*)|*.*'
$dialog.CheckFileExists = $false
$dialog.ValidateNames = $false
$dialog.CheckPathExists = $true
$dialog.FileName = 'Select'
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    foreach ($name in $dialog.FileNames) {
        [Console]::Out.WriteLine($name)
    }
}
"#;
    let Some(output) = powershell(script, true) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for line in output.lines() {
        let cleaned = clean_item(line);
        if !cleaned.is_empty() && !found.iter().any(|item: &String| item == &cleaned) {
            found.push(cleaned);
        }
    }
    found
}

pub fn choose_folder() -> String {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'LocalDrop'
$dialog.ShowNewFolderButton = $true
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.SelectedPath)
}
"#;
    powershell(script, true)
        .unwrap_or_default()
        .trim()
        .trim_matches('"')
        .to_string()
}

fn clean_item(raw: &str) -> String {
    let text = raw.trim().trim_matches('"');
    if text.is_empty() {
        return String::new();
    }
    let path = PathBuf::from(text);
    if path.is_file() || path.is_dir() {
        return path.to_string_lossy().to_string();
    }
    if path.file_name().and_then(|name| name.to_str()).unwrap_or("").eq_ignore_ascii_case("select") {
        if path.parent().map(|parent| parent.is_dir()).unwrap_or(false) {
            return path.parent().unwrap().to_string_lossy().to_string();
        }
    }
    String::new()
}

pub fn powershell(script: &str, sta: bool) -> Option<String> {
    let mut command = Command::new("powershell");
    command.arg("-NoProfile");
    if sta {
        command.arg("-STA");
    }
    command.arg("-Command").arg(script);
    command.creation_flags(CREATE_NO_WINDOW);
    let output = command.output().ok()?;
    if !output.status.success() && output.stdout.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).to_string())
}

pub fn shortcut(path: &Path, target: &Path, create: bool) {
    if !create {
        let _ = std::fs::remove_file(path);
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Replace any existing link so Explorer cannot keep using a stale target.
    let _ = std::fs::remove_file(path);
    let script = format!(
        "$shell = New-Object -ComObject WScript.Shell; $link = $shell.CreateShortcut('{}'); $link.TargetPath = '{}'; $link.WorkingDirectory = '{}'; $link.Save()",
        ps(path),
        ps(target),
        ps(&target.parent().unwrap_or(Path::new(".")))
    );
    let _ = powershell(&script, false);
}

fn ps(path: &Path) -> String {
    path.to_string_lossy().replace('\'', "''")
}

pub fn localdrop_processes() -> Vec<(u32, String)> {
    let script = "Get-CimInstance Win32_Process -Filter \"Name = 'LocalDrop.exe'\" | Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress";
    let Some(raw) = powershell(script, false) else {
        return Vec::new();
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let rows = if value.is_array() {
        value.as_array().cloned().unwrap_or_default()
    } else {
        vec![value]
    };
    let mut found = Vec::new();
    for item in rows {
        let pid = item.get("ProcessId").and_then(|value| value.as_u64()).unwrap_or(0) as u32;
        let image = item
            .get("ExecutablePath")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if pid != 0 && !image.is_empty() {
            found.push((pid, image));
        }
    }
    found
}

pub fn terminate(pid: u32) {
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_TERMINATE, false, pid) {
            let _ = TerminateProcess(handle, 0);
        }
    }
}

pub fn read_clipboard() -> String {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    unsafe {
        if OpenClipboard(None).is_err() {
            return String::new();
        }
        let handle = GetClipboardData(CF_UNICODETEXT.0 as u32).unwrap_or_default();
        if handle.is_invalid() {
            let _ = CloseClipboard();
            return String::new();
        }
        let locked = GlobalLock(HGLOBAL(handle.0));
        if locked.is_null() {
            let _ = CloseClipboard();
            return String::new();
        }
        let text = windows::core::PWSTR(locked as *mut u16).to_string().unwrap_or_default();
        let _ = GlobalUnlock(HGLOBAL(handle.0));
        let _ = CloseClipboard();
        text.trim_end_matches('\u{0}').to_string()
    }
}

pub fn write_clipboard(value: &str) -> bool {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    unsafe {
        if OpenClipboard(None).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        if value.is_empty() {
            let _ = CloseClipboard();
            return true;
        }
        let mut wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
        let bytes = wide.len() * 2;
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes).unwrap_or(HGLOBAL::default());
        if handle.0.is_null() {
            let _ = CloseClipboard();
            return false;
        }
        let locked = GlobalLock(handle);
        if locked.is_null() {
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_mut_ptr() as *const u8, locked as *mut u8, bytes);
        let _ = GlobalUnlock(handle);
        let ok = SetClipboardData(CF_UNICODETEXT.0 as u32, windows::Win32::Foundation::HANDLE(handle.0)).is_ok();
        let _ = CloseClipboard();
        ok
    }
}

pub fn clear_clipboard_if(value: &str) {
    if !value.is_empty() && read_clipboard() == value {
        let _ = write_clipboard("");
    }
}

pub fn free_bytes(path: &Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    unsafe {
        if GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free), None, None).is_err() {
            return 0;
        }
    }
    free
}

pub fn interface_language() -> String {
    use windows::Win32::Globalization::GetUserDefaultUILanguage;
    let settings = crate::util::data_dir().join("settings.json");
    if settings.is_file() {
        if let Ok(raw) = std::fs::read_to_string(&settings) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) {
                if value.get("language").is_some() {
                    return crate::text::normalize_language(
                        value.get("language").and_then(|item| item.as_str()).unwrap_or("en"),
                    )
                    .into();
                }
            }
        }
    }
    let lang = unsafe { GetUserDefaultUILanguage() };
    if lang & 0x3ff == 0x10 {
        "it".into()
    } else {
        "en".into()
    }
}

pub fn round_corners(hwnd: isize) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE};
    let preference: i32 = 2;
    unsafe {
        let _ = DwmSetWindowAttribute(
            HWND(hwnd as *mut _),
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &preference as *const i32 as *const _,
            4,
        );
    }
}

pub fn toggle_zoom(hwnd: isize, saved: &mut Option<(i32, i32, i32, i32)>) -> bool {
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST};
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowRect, SetWindowPos, SWP_NOZORDER};
    let hwnd = HWND(hwnd as *mut _);
    if let Some((x, y, w, h)) = saved.take() {
        unsafe {
            let _ = SetWindowPos(hwnd, None, x, y, w, h, SWP_NOZORDER);
        }
        return false;
    }
    let mut rect = RECT::default();
    unsafe {
        if GetWindowRect(hwnd, &mut rect).is_err() {
            return false;
        }
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if monitor.is_invalid() {
            return false;
        }
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..std::mem::zeroed()
        };
        if !GetMonitorInfoW(monitor, &mut info).as_bool() {
            return false;
        }
        *saved = Some((
            rect.left,
            rect.top,
            rect.right - rect.left,
            rect.bottom - rect.top,
        ));
        let work = info.rcWork;
        let _ = SetWindowPos(
            hwnd,
            None,
            work.left,
            work.top,
            work.right - work.left,
            work.bottom - work.top,
            SWP_NOZORDER,
        );
    }
    true
}

pub fn cursor_work_area() -> Option<(i32, i32, i32, i32)> {
    use windows::Win32::Foundation::{POINT, RECT};
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST};
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;
    unsafe {
        let mut point = POINT::default();
        if GetCursorPos(&mut point).is_err() {
            return None;
        }
        let monitor = MonitorFromPoint(point, MONITOR_DEFAULTTONEAREST);
        if monitor.is_invalid() {
            return None;
        }
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if !GetMonitorInfoW(monitor, &mut info).as_bool() {
            return None;
        }
        let work: RECT = info.rcWork;
        Some((work.left, work.top, work.right, work.bottom))
    }
}

pub fn set_app_id() {
    let name = wide("ymbogdan.LocalDrop");
    unsafe {
        let _ = windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(windows::core::PCWSTR(name.as_ptr()));
    }
}

pub fn notice(title: &str, body: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};
    let title = wide(title);
    let body = wide(body);
    unsafe {
        let _ = MessageBoxW(
            None,
            windows::core::PCWSTR(body.as_ptr()),
            windows::core::PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

pub fn open_https(url: &str) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let Some(rest) = url.strip_prefix("https://") else {
        return;
    };
    if rest.contains('@') || rest.contains('\\') {
        return;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host != "ymbogdan.space" {
        return;
    }
    let verb = wide("open");
    let target = wide(url);
    unsafe {
        let _ = ShellExecuteW(
            None,
            windows::core::PCWSTR(verb.as_ptr()),
            windows::core::PCWSTR(target.as_ptr()),
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

pub fn launch_detached(path: &Path) {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new(path);
    if let Some(parent) = path.parent() {
        command.current_dir(parent);
    }
    command.creation_flags(0x00000008 | 0x00000200);
    let _ = command.spawn();
}

#[allow(dead_code)]
fn _duration_hint(duration: Duration) -> Duration {
    duration
}
