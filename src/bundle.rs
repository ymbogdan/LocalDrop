use std::fs::File;
use std::io::{copy, Read, Write};
use std::path::{Path, PathBuf};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::names::{unique_destination, SecurityError};

const MARKER: &[u8] = b"localdrop-folder";

pub fn pack_folder(folder: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    let root = folder.canonicalize().map_err(|err| err.to_string())?;
    if !root.is_dir() {
        return Err("not a folder".into());
    }
    let label = label_name(&root.file_name().and_then(|name| name.to_str()).unwrap_or("folder"));
    let target = unique_destination(dest_dir, &format!("{label}.ldzip")).map_err(|err| err.message)?;
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let file = File::create(&target).map_err(|err| err.to_string())?;
    let mut archive = ZipWriter::new(file);
    archive.set_comment("localdrop-folder");
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    write_tree(&root, &root, &mut archive, options)?;
    archive.finish().map_err(|err| err.to_string())?;
    Ok(target)
}

fn write_tree(
    root: &Path,
    dir: &Path,
    archive: &mut ZipWriter<File>,
    options: SimpleFileOptions,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|err| err.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|err| err.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            write_tree(root, &path, archive, options)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let resolved = path.canonicalize().unwrap_or(path.clone());
        if !resolved.starts_with(root) {
            continue;
        }
        let relative = resolved
            .strip_prefix(root)
            .map_err(|err| err.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        archive
            .start_file(relative, options)
            .map_err(|err| err.to_string())?;
        let mut handle = File::open(&resolved).map_err(|err| err.to_string())?;
        copy(&mut handle, archive).map_err(|err| err.to_string())?;
    }
    Ok(())
}

pub fn is_bundle_file(path: &Path) -> bool {
    if !path.is_file() || !path.to_string_lossy().to_ascii_lowercase().ends_with(".ldzip") {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(archive) = ZipArchive::new(file) else {
        return false;
    };
    archive.comment() == MARKER
}

pub fn unpack_bundle(path: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    let raw_name = path.file_name().and_then(|name| name.to_str()).unwrap_or("folder");
    let base_name = if raw_name.to_ascii_lowercase().ends_with(".ldzip") && raw_name.len() > 6 {
        &raw_name[..raw_name.len() - 6]
    } else {
        path.file_stem().and_then(|name| name.to_str()).unwrap_or("folder")
    };
    let label = label_name(base_name);
    let mut root = dest_dir.join(&label);
    let mut index = 1u32;
    while root.exists() {
        root = dest_dir.join(format!("{label} ({index})"));
        index += 1;
    }
    std::fs::create_dir_all(&root).map_err(|err| err.to_string())?;
    let base = root.canonicalize().unwrap_or(root.clone());
    let file = File::open(path).map_err(|err| err.to_string())?;
    let mut archive = ZipArchive::new(file).map_err(|err| err.to_string())?;
    for index in 0..archive.len() {
        let mut item = archive.by_index(index).map_err(|err| err.to_string())?;
        let Some(relative) = safe_member(item.name()) else {
            continue;
        };
        let target = base.join(relative.replace('/', std::path::MAIN_SEPARATOR_STR));
        let resolved_parent = target.parent().unwrap_or(&base);
        if !resolved_parent.starts_with(&base) && resolved_parent != base {
            continue;
        }
        if item.is_dir() {
            std::fs::create_dir_all(&target).ok();
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let mut handle = File::create(&target).map_err(|err| err.to_string())?;
        copy(&mut item, &mut handle).map_err(|err| err.to_string())?;
    }
    Ok(root)
}

pub fn bundle_members(path: &Path) -> Vec<String> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(mut archive) = ZipArchive::new(file) else {
        return Vec::new();
    };
    if archive.comment() != MARKER {
        return Vec::new();
    }
    let mut names = Vec::new();
    for index in 0..archive.len() {
        let Ok(item) = archive.by_index(index) else {
            continue;
        };
        if item.is_dir() || safe_member(item.name()).is_none() {
            continue;
        }
        names.push(item.name().replace('\\', "/"));
    }
    names
}

pub fn extract_member(path: &Path, index: usize, dest: &Path) -> Option<PathBuf> {
    let file = File::open(path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    if archive.comment() != MARKER {
        return None;
    }
    let mut infos = Vec::new();
    for item_index in 0..archive.len() {
        let Ok(item) = archive.by_index(item_index) else {
            continue;
        };
        if item.is_dir() || safe_member(item.name()).is_none() {
            continue;
        }
        infos.push(item_index);
    }
    let real = *infos.get(index)?;
    let mut item = archive.by_index(real).ok()?;
    let relative = safe_member(item.name())?;
    let name = Path::new(&relative)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("file");
    let label = label_name(name);
    let target = unique_destination(dest, &label).ok()?;
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).ok()?;
    }
    let mut handle = File::create(&target).ok()?;
    copy(&mut item, &mut handle).ok()?;
    Some(target)
}

fn safe_member(name: &str) -> Option<String> {
    let cleaned = name.replace('\\', "/");
    let cleaned = cleaned.trim();
    if cleaned.is_empty() || cleaned.starts_with('/') {
        return None;
    }
    let parts: Vec<&str> = cleaned
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if parts.is_empty() || parts.iter().any(|part| *part == "..") {
        return None;
    }
    Some(parts.join("/"))
}

fn label_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|ch| (*ch as u32) >= 32 && !matches!(*ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/'))
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() {
        "folder".into()
    } else {
        cleaned
    }
}

pub fn hash_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path).map_err(|err| err.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1024 * 1024];
    loop {
        let count = file.read(&mut buf).map_err(|err| err.to_string())?;
        if count == 0 {
            break;
        }
        hasher.update(&buf[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn hashes_match(expected: &str, actual: &str) -> bool {
    if expected.len() != actual.len() || expected.len() != 64 {
        return false;
    }
    expected.eq_ignore_ascii_case(actual)
}

#[allow(dead_code)]
fn _touch_security(err: SecurityError) -> String {
    err.message
}
