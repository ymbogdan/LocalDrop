use std::io::{BufReader, Cursor};
use std::path::Path;

use base64::Engine;
use image::{DynamicImage, ImageEncoder};
use serde_json::{json, Value};

pub fn qr_data_url(data: &str) -> String {
    let Ok(code) = qrcode::QrCode::with_error_correction_level(data, qrcode::EcLevel::H) else {
        return String::new();
    };
    let image = code
        .render::<image::Luma<u8>>()
        .quiet_zone(true)
        .module_dimensions(10, 10)
        .build();
    let mut bytes = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut bytes);
    if encoder
        .write_image(
            image.as_raw(),
            image.width(),
            image.height(),
            image::ExtendedColorType::L8,
        )
        .is_err()
    {
        return String::new();
    }
    format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

pub fn media_kind(name: &str) -> (&'static str, &'static str) {
    let suffix = name
        .rsplit('.')
        .next()
        .map(|text| format!(".{}", text.to_ascii_lowercase()))
        .unwrap_or_default();
    match suffix.as_str() {
        ".jpg" | ".jpeg" | ".jfif" => ("image", "image/jpeg"),
        ".png" => ("image", "image/png"),
        ".gif" => ("image", "image/gif"),
        ".webp" => ("image", "image/webp"),
        ".bmp" => ("image", "image/bmp"),
        ".heic" => ("image", "image/heic"),
        ".heif" => ("image", "image/heif"),
        ".avif" => ("image", "image/avif"),
        ".tif" | ".tiff" => ("image", "image/tiff"),
        ".mp4" | ".m4v" => ("video", "video/mp4"),
        ".mov" => ("video", "video/quicktime"),
        ".webm" => ("video", "video/webm"),
        ".3gp" => ("video", "video/3gpp"),
        ".3g2" => ("video", "video/3gpp2"),
        ".avi" => ("video", "video/x-msvideo"),
        ".mkv" => ("video", "video/x-matroska"),
        ".mpg" | ".mpeg" | ".mpe" => ("video", "video/mpeg"),
        ".mts" | ".m2ts" => ("video", "video/mp2t"),
        ".wmv" => ("video", "video/x-ms-wmv"),
        ".ogv" => ("video", "video/ogg"),
        ".flv" => ("video", "video/x-flv"),
        _ => ("file", "application/octet-stream"),
    }
}

pub fn file_card(id: &str, path: &Path, name: &str) -> Value {
    let (kind, _) = media_kind(name);
    json!({
        "id": id,
        "name": name,
        "preview": if kind == "image" { thumbnail_data_url(path) } else { String::new() },
        "kind": kind,
        "media": if kind == "video" && path.is_file() { crate::util::file_uri(path) } else { String::new() },
    })
}

pub fn thumbnail_bytes(path: &Path) -> Vec<u8> {
    let url = thumbnail_data_url(path);
    let Some((_, data)) = url.split_once(',') else {
        return Vec::new();
    };
    base64::engine::general_purpose::STANDARD.decode(data).unwrap_or_default()
}

fn thumbnail_data_url(path: &Path) -> String {
    let (kind, _) = media_kind(&path.file_name().and_then(|name| name.to_str()).unwrap_or(""));
    if kind != "image" || !path.is_file() {
        return String::new();
    }
    let Ok(image) = image::open(path) else {
        return String::new();
    };
    let thumb = image.thumbnail(280, 280).to_rgb8();
    let mut bytes = Vec::new();
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut bytes, 70);
    if encoder
        .write_image(
            thumb.as_raw(),
            thumb.width(),
            thumb.height(),
            image::ExtendedColorType::Rgb8,
        )
        .is_err()
    {
        return String::new();
    }
    format!(
        "data:image/jpeg;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

pub fn photo_metadata(path: &Path) -> Vec<String> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut reader = BufReader::new(file);
    let Ok(exif) = exif::Reader::new().read_from_container(&mut reader) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for field in exif.fields() {
        let label = format!("{}", field.tag);
        if matches!(
            label.as_str(),
            "MakerNote" | "UserComment" | "PrintImageMatching" | "XPComment" | "XPKeywords"
        ) {
            continue;
        }
        let text = field.display_value().with_unit(&exif).to_string();
        let text = text.replace('\0', "");
        let text = text.trim();
        if text.is_empty() || text.len() > 300 || text.as_bytes().iter().any(|byte| *byte < 32 && *byte != 9) {
            continue;
        }
        let line = format!("{label}: {text}");
        if seen.insert(line.clone()) {
            lines.push(line);
        }
    }
    lines
}

pub fn apply_capture_time(path: &Path) {
    let Some(stamp) = capture_timestamp(path) else {
        return;
    };
    let time = filetime::FileTime::from_unix_time(stamp, 0);
    let _ = filetime::set_file_times(path, time, time);
}

fn capture_timestamp(path: &Path) -> Option<i64> {
    let bytes = std::fs::read(path).ok()?;
    let mut cursor = Cursor::new(bytes);
    let exif = exif::Reader::new().read_from_container(&mut cursor).ok()?;
    let field = exif
        .get_field(exif::Tag::DateTimeOriginal, exif::In::PRIMARY)
        .or_else(|| exif.get_field(exif::Tag::DateTimeDigitized, exif::In::PRIMARY))
        .or_else(|| exif.get_field(exif::Tag::DateTime, exif::In::PRIMARY))?;
    let raw = field.display_value().to_string();
    let raw = raw.trim().trim_matches('"');
    let naive = chrono::NaiveDateTime::parse_from_str(raw, "%Y:%m:%d %H:%M:%S").ok()?;
    let local = naive.and_local_timezone(chrono::Local).single()?;
    Some(local.timestamp())
}

#[allow(dead_code)]
fn _dyn(image: DynamicImage) -> DynamicImage {
    image
}
