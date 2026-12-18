use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let bin = tool_bin();
    embed_icon(&bin);
    delay_loader(&bin);
    copy_loader_to_release();
    println!("cargo:rerun-if-changed=embed/WebView2Loader.dll");
}

fn embed_icon(bin: &Path) {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest.join("logo-localdrops.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    if !ico.is_file() {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let _ = fs::copy(&ico, out.join("logo.ico"));
    fs::write(out.join("icon.rc"), "1 ICON \"logo.ico\"\n").expect("write icon resource");
    run_tool(bin, "windres", ["-O", "coff", "-i", "icon.rc", "-o", "icon.o"], &out);
    println!("cargo:rustc-link-arg-bins={}", out.join("icon.o").display());
}

fn delay_loader(bin: &Path) {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let def = out.join("WebView2Loader.def");
    fs::write(
        &def,
        "LIBRARY \"WebView2Loader.dll\"\nEXPORTS\nCompareBrowserVersions\nCreateCoreWebView2Environment\nCreateCoreWebView2EnvironmentWithOptions\nGetAvailableCoreWebView2BrowserVersionString\nGetAvailableCoreWebView2BrowserVersionStringWithOptions\n",
    )
    .expect("write WebView2 import definition");
    let library = out.join("libWebView2Loader.dll.a");
    run_tool(
        bin,
        "dlltool",
        [
            "-d",
            def.to_str().unwrap_or("WebView2Loader.def"),
            "-D",
            "WebView2Loader.dll",
            "-k",
            "-y",
            library.to_str().unwrap_or("libWebView2Loader.dll.a"),
        ],
        &out,
    );
    if !library.is_file() {
        panic!("dlltool did not create the WebView2 import library");
    }
    if let Ok(build_dir) = release_build_dir() {
        patch_webview_imports(&build_dir, &library);
    }
    println!("cargo:rustc-link-search=native={}", out.display());
    let delayimp = bin.parent().unwrap_or(bin).join("lib/libdelayimp.a");
    if !delayimp.is_file() {
        panic!("libdelayimp.a was not found beside the MinGW bin directory");
    }
    println!("cargo:rustc-link-arg={}", delayimp.display());
}

fn copy_loader_to_release() {
    let source = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("embed/WebView2Loader.dll");
    if !source.is_file() {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let Some(build_dir) = out.ancestors().find(|path| path.file_name().and_then(|name| name.to_str()) == Some("build")) else {
        return;
    };
    let Some(profile) = build_dir.parent() else {
        return;
    };
    let _ = fs::create_dir_all(profile);
    let _ = fs::copy(source, profile.join("WebView2Loader.dll"));
}

fn release_build_dir() -> Result<PathBuf, ()> {
    let out = PathBuf::from(env::var("OUT_DIR").map_err(|_| ())?);
    out.ancestors()
        .find(|path| path.file_name().and_then(|name| name.to_str()) == Some("build"))
        .map(Path::to_path_buf)
        .ok_or(())
}

fn patch_webview_imports(directory: &Path, library: &Path) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|name| name.to_str()) == Some("WebView2Loader.dll.lib") {
            let _ = fs::copy(library, path);
        } else if path.is_dir() {
            patch_webview_imports(&path, library);
        }
    }
}

fn tool_bin() -> PathBuf {
    if let Some(compiler) = env::var_os("CC").map(PathBuf::from) {
        if let Some(parent) = compiler.parent() {
            if parent.is_dir() {
                return parent.to_path_buf();
            }
        }
    }
    if let Some(paths) = env::var_os("PATH") {
        for path in env::split_paths(&paths) {
            if path.join("gcc.exe").is_file() || path.join("gcc").is_file() {
                return path;
            }
        }
    }
    PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
}

fn run_tool<const N: usize>(bin: &Path, name: &str, args: [&str; N], cwd: &Path) {
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let path = bin.join(exe);
    let status = Command::new(&path)
        .args(args)
        .current_dir(cwd)
        .status()
        .unwrap_or_else(|error| panic!("could not run {}: {error}", path.display()));
    if !status.success() {
        panic!("{} failed", path.display());
    }
}
