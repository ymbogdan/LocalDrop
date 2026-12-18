use std::path::{Path, PathBuf};
use std::process::Command;

use crate::platform;
use crate::util::data_dir;

const LOADER: &[u8] = include_bytes!("../embed/WebView2Loader.dll");
const CLIENT: &str = r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
const CLIENT_64: &str = r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
const SETUP: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

pub fn prepare() -> Result<(), String> {
    let language = platform::interface_language();
    stage_loader(&language)?;
    if webview_ready() {
        return Ok(());
    }
    platform::notice("LocalDrop", phrase(&language, "need"));
    let setup = download_setup(&language)?;
    let status = Command::new(&setup).args(["/silent", "/install"]).status();
    let _ = std::fs::remove_file(&setup);
    let code = status.map(|item| item.code().unwrap_or(1)).unwrap_or(1);
    if webview_ready() || code == 0 || code == 3010 {
        return Ok(());
    }
    Err(format!("{} ({code})", phrase(&language, "fail")))
}

fn stage_loader(language: &str) -> Result<(), String> {
    let mut folders = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            folders.push(parent.to_path_buf());
        }
    }
    folders.push(data_dir());
    for folder in folders {
        let dest = folder.join("WebView2Loader.dll");
        if write_loader(&dest) {
            set_dll_directory(&folder);
            return Ok(());
        }
    }
    Err(phrase(language, "loader").to_string())
}

fn write_loader(dest: &Path) -> bool {
    if let Ok(existing) = std::fs::read(dest) {
        if existing == LOADER {
            return true;
        }
    }
    if let Some(parent) = dest.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    std::fs::write(dest, LOADER).is_ok()
}

fn set_dll_directory(folder: &Path) {
    use windows::Win32::System::LibraryLoader::SetDllDirectoryW;
    let path = platform::wide(&folder.to_string_lossy());
    unsafe {
        let _ = SetDllDirectoryW(windows::core::PCWSTR(path.as_ptr()));
    }
}

fn webview_ready() -> bool {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    registry_version(HKEY_LOCAL_MACHINE, CLIENT)
        || registry_version(HKEY_LOCAL_MACHINE, CLIENT_64)
        || registry_version(HKEY_CURRENT_USER, CLIENT_64)
}

fn registry_version(root: windows::Win32::System::Registry::HKEY, subkey: &str) -> bool {
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ};
    let subkey = platform::wide(subkey);
    let name = platform::wide("pv");
    let mut kind = windows::Win32::System::Registry::REG_SZ;
    let mut buffer = [0u16; 64];
    let mut size = (buffer.len() * 2) as u32;
    let result = unsafe {
        RegGetValueW(
            root,
            windows::core::PCWSTR(subkey.as_ptr()),
            windows::core::PCWSTR(name.as_ptr()),
            RRF_RT_REG_SZ,
            Some(&mut kind),
            Some(buffer.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
    };
    if result.is_err() {
        return false;
    }
    let chars = (size as usize / 2).saturating_sub(1);
    let text = String::from_utf16_lossy(&buffer[..chars]);
    let text = text.trim().trim_matches('\0');
    !text.is_empty() && text != "0.0.0.0"
}

fn download_setup(language: &str) -> Result<PathBuf, String> {
    let bytes = fetch(SETUP).map_err(|_| phrase(language, "download").to_string())?;
    if bytes.len() < 100_000 || &bytes[..2] != b"MZ" {
        return Err(phrase(language, "download").to_string());
    }
    let dest = std::env::temp_dir().join("LocalDrop-WebView2Setup.exe");
    std::fs::write(&dest, bytes).map_err(|_| phrase(language, "download").to_string())?;
    Ok(dest)
}

fn fetch(url: &str) -> Result<Vec<u8>, ()> {
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
        WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };
    let (host, path) = split_url(url)?;
    let host = platform::wide(&host);
    let path = platform::wide(&path);
    let verb = platform::wide("GET");
    let agent = platform::wide("LocalDrop");
    unsafe {
        let session = WinHttpOpen(
            windows::core::PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return Err(());
        }
        let connect = WinHttpConnect(
            session,
            windows::core::PCWSTR(host.as_ptr()),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        );
        if connect.is_null() {
            let _ = WinHttpCloseHandle(session);
            return Err(());
        }
        let request = WinHttpOpenRequest(
            connect,
            windows::core::PCWSTR(verb.as_ptr()),
            windows::core::PCWSTR(path.as_ptr()),
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if request.is_null() {
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err(());
        }
        let sent = WinHttpSendRequest(request, None, None, 0, 0, 0);
        if sent.is_err() || WinHttpReceiveResponse(request, std::ptr::null_mut()).is_err() {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err(());
        }
        let mut code = 0u32;
        let mut len = 4u32;
        let mut index = 0u32;
        let header = WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            windows::core::PCWSTR::null(),
            Some(&mut code as *mut u32 as *mut _),
            &mut len,
            &mut index,
        );
        if header.is_err() || code != 200 {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err(());
        }
        let mut body = Vec::new();
        loop {
            let mut available = 0u32;
            if WinHttpQueryDataAvailable(request, &mut available).is_err() {
                break;
            }
            if available == 0 {
                break;
            }
            let take = available.min(64 * 1024);
            let mut chunk = vec![0u8; take as usize];
            let mut read = 0u32;
            if WinHttpReadData(request, chunk.as_mut_ptr() as *mut _, take, &mut read).is_err() {
                break;
            }
            if read == 0 {
                break;
            }
            chunk.truncate(read as usize);
            body.extend_from_slice(&chunk);
        }
        let _ = WinHttpCloseHandle(request);
        let _ = WinHttpCloseHandle(connect);
        let _ = WinHttpCloseHandle(session);
        if body.is_empty() {
            Err(())
        } else {
            Ok(body)
        }
    }
}

fn split_url(url: &str) -> Result<(String, String), ()> {
    let rest = url.strip_prefix("https://").ok_or(())?;
    let (host, path) = rest.split_once('/').ok_or(())?;
    if host.is_empty() {
        return Err(());
    }
    Ok((host.to_string(), format!("/{path}")))
}

fn phrase(language: &str, key: &str) -> &'static str {
    match (language, key) {
        ("it", "need") => "Manca Microsoft Edge WebView2, il componente che disegna la finestra. Dopo OK LocalDrop lo scarica e lo installa. Resta in attesa finché la finestra dell'app si apre.",
        ("it", "fail") => "WebView2 non si è installato. Controlla la rete e apri di nuovo LocalDrop.",
        ("it", "download") => "Non riesco a scaricare WebView2. Controlla la rete e apri di nuovo LocalDrop.",
        ("it", "loader") => "Non riesco a preparare il componente della finestra accanto all'app.",
        (_, "need") => "Microsoft Edge WebView2 is missing. It draws the window. After OK, LocalDrop downloads and installs it. Wait until the app window opens.",
        (_, "fail") => "WebView2 did not install. Check the network and open LocalDrop again.",
        (_, "download") => "WebView2 could not be downloaded. Check the network and open LocalDrop again.",
        _ => "LocalDrop could not prepare the window component next to the app.",
    }
}
