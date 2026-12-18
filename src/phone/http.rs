use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_native_tls::TlsAcceptor;

use crate::assets;
use crate::bundle::{extract_member, is_bundle_file};
use crate::diary;
use crate::lan;
use crate::names::{self, safe_name};
use crate::text::{self, tr};
use crate::util::{self, form_decode, quote, redact_log};

use super::pages;
use super::state::Phone;
use super::media::{media_kind, thumbnail_bytes};

const UPLOAD_READ_CHUNK: usize = 256 * 1024;

pub async fn serve(phone: Phone, port: u16) -> std::io::Result<()> {
    let material = phone.material();
    let identity = super::cert::tls_identity(&material.cert_pem, &material.key_pem).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, err)
    })?;
    let acceptor = TlsAcceptor::from(native_tls::TlsAcceptor::new(identity).map_err(|err| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
    })?);
    let listener = bind(port)?;
    if let Ok(addr) = listener.local_addr() {
        phone.set_port(addr.port());
    }
    loop {
        let (tcp, peer) = listener.accept().await?;
        let local = tcp.local_addr().ok().map(|addr| addr.ip().to_string()).unwrap_or_default();
        let remote = peer.ip().to_string();
        let acceptor = acceptor.clone();
        let phone = phone.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(tcp).await else {
                return;
            };
            let _ = session(stream, phone, remote, local).await;
        });
    }
}

fn bind(port: u16) -> std::io::Result<TcpListener> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

async fn session<S>(mut stream: S, phone: Phone, remote: String, local: String) -> std::io::Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut buf = Vec::new();
    loop {
        let Some(request) = read_request(&mut stream, &mut buf).await? else {
            break;
        };
        if !handle(&mut stream, &phone, &request, &remote, &local, &mut buf).await? {
            break;
        }
        if request.header("connection").eq_ignore_ascii_case("close") {
            break;
        }
    }
    Ok(())
}

struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn path(&self) -> String {
        self.target.split('?').next().unwrap_or("/").to_string()
    }
    fn query(&self) -> String {
        self.target.split_once('?').map(|(_, query)| query.to_string()).unwrap_or_default()
    }
    fn header(&self, name: &str) -> String {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    }
}

async fn read_request<S>(stream: &mut S, buf: &mut Vec<u8>) -> std::io::Result<Option<Request>>
where
    S: AsyncReadExt + Unpin,
{
    loop {
        if let Some(index) = find_slice(buf, b"\r\n\r\n") {
            let head = buf[..index].to_vec();
            buf.drain(..index + 4);
            let text = String::from_utf8_lossy(&head);
            let mut lines = text.split("\r\n");
            let Some(start) = lines.next() else {
                return Ok(None);
            };
            let mut parts = start.split(' ');
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            if method.is_empty() {
                return Ok(None);
            }
            let headers = lines
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    Some((name.trim().to_string(), value.trim().to_string()))
                })
                .collect();
            return Ok(Some(Request { method, target, headers }));
        }
        if buf.len() > 64 * 1024 {
            return Ok(None);
        }
        let mut chunk = [0u8; 4096];
        let count = tokio::time::timeout(std::time::Duration::from_secs(60), stream.read(&mut chunk))
            .await
            .ok()
            .transpose()?;
        let Some(count) = count else {
            return Ok(None);
        };
        if count == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..count]);
    }
}

async fn handle<S>(
    stream: &mut S,
    phone: &Phone,
    request: &Request,
    remote: &str,
    local: &str,
    buf: &mut Vec<u8>,
) -> std::io::Result<bool>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let path = request.path();
    if path != "/pulse" && path != "/desk" {
        diary::info(&format!("Phone {}", redact_log(&format!("{} {}", request.method, request.target))));
    }
    if refused(remote, local) {
        let body = pages::message_page(&tr(&phone.language(), "lan_only", &[]), &phone.language(), &phone.form_token(), &phone.appearance());
        html(stream, 403, "Forbidden", &body, None).await?;
        return Ok(false);
    }
    if request.method == "GET" {
        return get(stream, phone, request, remote, &path).await;
    }
    if request.method == "POST" {
        return post(stream, phone, request, remote, &path, buf).await;
    }
    html(stream, 404, "Not Found", &pages::message_page(&tr(&phone.language(), "page_missing", &[]), &phone.language(), &phone.form_token(), &phone.appearance()), None).await?;
    Ok(true)
}

fn refused(remote: &str, local: &str) -> bool {
    !(lan::client_on_lan(remote) && (local.is_empty() || lan::local_on_allowed(local)))
}

async fn get<S>(stream: &mut S, phone: &Phone, request: &Request, remote: &str, path: &str) -> std::io::Result<bool>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if path == "/look" {
        json_body(stream, 200, &json!({"look": phone.appearance()})).await?;
        return Ok(true);
    }
    if let Some(rest) = path.strip_prefix("/bundle/") {
        if !phone.authorized_token(&request.header("cookie")) || phone.kicked(remote) {
            let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        mark(phone, request, remote);
        bundle(stream, phone, remote, rest).await?;
        return Ok(true);
    }
    if let Some(rest) = path.strip_prefix("/file/") {
        if !guard(stream, phone, request, remote) {
            let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        let (id, _) = split_id(rest);
        let Some(target) = phone.shared_file(&id) else {
            missing(stream, phone).await?;
            return Ok(true);
        };
        let name = phone.name_of(&id, &file_name(&target));
        let started = Instant::now();
        send_file(stream, phone, &target, "application/octet-stream", Some(&name), remote).await?;
        let elapsed = text::format_duration(started.elapsed().as_secs_f64());
        phone_log(phone, &tr(&phone.language(), "toward_phone_time", &[("name", &name), ("time", &elapsed)]));
        return Ok(true);
    }
    if path.starts_with("/view/") || path.starts_with("/raw/") {
        let raw = path.starts_with("/raw/");
        let rest = if raw { &path[5..] } else { &path[6..] };
        if !guard(stream, phone, request, remote) {
            let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        let (id, _) = split_id(rest);
        let Some(target) = phone.shared_file(&id) else {
            missing(stream, phone).await?;
            return Ok(true);
        };
        let name = phone.name_of(&id, &file_name(&target));
        if raw {
            let (_, mime) = media_kind(&name);
            send_file(stream, phone, &target, mime, None, remote).await?;
        } else {
            let body = pages::gallery_page(&id, &name, &phone.language(), &phone.form_token(), &phone.appearance());
            html(stream, 200, "OK", &body, None).await?;
        }
        return Ok(true);
    }
    if let Some(rest) = path.strip_prefix("/preview/") {
        if !guard(stream, phone, request, remote) {
            let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        let (id, _) = split_id(rest);
        let Some(target) = phone.shared_file(&id) else {
            missing(stream, phone).await?;
            return Ok(true);
        };
        let data = thumbnail_bytes(&target);
        if data.is_empty() {
            let body = pages::message_page(&tr(&phone.language(), "no_preview", &[]), &phone.language(), &phone.form_token(), &phone.appearance());
            html(stream, 404, "Not Found", &body, None).await?;
            return Ok(true);
        }
        bytes(stream, 200, "OK", "image/jpeg", &data, &[]).await?;
        return Ok(true);
    }
    if let Some(name) = path.strip_prefix("/svg/") {
        return static_svg(stream, phone, name).await;
    }
    if let Some(name) = path.strip_prefix("/svg-animazioni/") {
        return static_svg(stream, phone, name).await;
    }
    if path == "/desk" {
        if !guard(stream, phone, request, remote) {
            json_body(stream, 401, &json!({"ok": false})).await?;
            return Ok(true);
        }
        let (shares, _) = phone.snapshot(remote);
        json_body(stream, 200, &json!({
            "ok": true,
            "name": phone.device_name(),
            "csrf": phone.form_token(),
            "look": phone.appearance(),
            "shares": shares.into_iter().map(|(id, name)| json!({"id": id, "name": name})).collect::<Vec<_>>(),
        })).await?;
        return Ok(true);
    }
    if path == "/pulse" {
        if !guard(stream, phone, request, remote) {
            json_body(stream, 401, &json!({"ok": false})).await?;
            return Ok(true);
        }
        empty(stream, 204, "No Content").await?;
        return Ok(true);
    }
    if path == "/clips" {
        if !guard(stream, phone, request, remote) {
            json_body(stream, 401, &json!({"ok": false})).await?;
            return Ok(true);
        }
        let peek = request.header("user-agent").to_ascii_lowercase().contains("localdrop-peer");
        json_body(stream, 200, &phone.clip_snapshot(Vec::new(), !peek)).await?;
        return Ok(true);
    }
    if path == "/jsqr.js" {
        return asset(stream, phone, "app/phone/jsqr.js", "application/javascript; charset=utf-8").await;
    }
    if path == "/code-slots.js" {
        return asset(stream, phone, "app/gui/code-slots.js", "application/javascript; charset=utf-8").await;
    }
    if path == "/glass-surface.js" {
        return asset(stream, phone, "app/gui/glass-surface.js", "application/javascript; charset=utf-8").await;
    }
    if path == "/glass.css" {
        return asset(stream, phone, "app/gui/glass.css", "text/css; charset=utf-8").await;
    }
    if let Some(name) = path.strip_prefix("/themes/") {
        let file = name.rsplit('/').next().unwrap_or(name);
        if !is_theme(file) {
            missing(stream, phone).await?;
            return Ok(true);
        }
        return asset(stream, phone, &format!("app/gui/themes/{file}"), "image/png").await;
    }
    if path != "/" {
        missing(stream, phone).await?;
        return Ok(true);
    }
    let query = request.query();
    if !phone.authorized_token(&request.header("cookie")) || phone.kicked(remote) {
        if let Some(ticket) = query_value(&query, "t") {
            if phone.redeem_ticket(&ticket) {
                redirect(stream, "/", Some(&cookie(phone))).await?;
                return Ok(true);
            }
            let body = pages::login_page(&tr(&phone.language(), "qr_expired", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        let key = String::new();
        let body = pages::login_page(&key, &phone.form_token(), &phone.language(), &phone.appearance());
        html(stream, 200, "OK", &body, None).await?;
        return Ok(true);
    }
    mark(phone, request, remote);
    let notice = if query.contains("ok=1") {
        if let Some(seconds) = query_seconds(&query) {
            tr(&phone.language(), "notice_ok_time", &[("time", &text::format_duration(seconds))])
        } else {
            tr(&phone.language(), "notice_ok", &[])
        }
    } else {
        String::new()
    };
    let error = if query.contains("err=size") {
        tr(&phone.language(), "too_big", &[])
    } else {
        String::new()
    };
    let (shares, received) = phone.snapshot(remote);
    let sent = phone.sent_uploads();
    let body = pages::home_page(&shares, &received, &sent, &notice, &error, &phone.form_token(), &phone.language(), &phone.appearance());
    html(stream, 200, "OK", &body, None).await?;
    Ok(true)
}

fn guard<S>(stream: &mut S, phone: &Phone, request: &Request, remote: &str) -> bool
where
    S: AsyncWriteExt + Unpin,
{
    let _ = stream;
    if phone.authorized_token(&request.header("cookie")) && !phone.kicked(remote) {
        mark(phone, request, remote);
        true
    } else {
        false
    }
}

fn mark(phone: &Phone, request: &Request, remote: &str) {
    let agent = request.header("user-agent");
    if agent.to_ascii_lowercase().contains("localdrop-peer") {
        phone.note_computer(remote, &request.header("x-localdrop-name"));
    } else {
        phone.note_phone(remote, &agent, "");
        phone.adopt();
    }
}

async fn post<S>(
    stream: &mut S,
    phone: &Phone,
    request: &Request,
    remote: &str,
    path: &str,
    buf: &mut Vec<u8>,
) -> std::io::Result<bool>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if path == "/language" {
        let raw = read_body(stream, request, buf, 4096).await?;
        let fields = form_fields(&raw);
        if !phone.csrf_matches(fields.get("csrf").map(String::as_str).unwrap_or("")) {
            let body = pages::login_page(&tr(&phone.language(), "bad_request", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 403, "Forbidden", &body, None).await?;
            return Ok(true);
        }
        phone.set_language(fields.get("lang").map(String::as_str).unwrap_or("en"));
        redirect(stream, "/", None).await?;
        return Ok(true);
    }
    if path == "/unlock" {
        let Some(raw) = read_body_opt(stream, request, buf, 4096).await? else {
            let body = pages::login_page(&tr(&phone.language(), "bad_request", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 400, "Bad Request", &body, None).await?;
            return Ok(true);
        };
        let fields = form_fields(&raw);
        let csrf = fields.get("csrf").cloned().unwrap_or_default();
        if !phone.csrf_matches(&csrf) && !phone.csrf_matches(&request.header("x-localdrop-csrf")) {
            let body = pages::login_page(&tr(&phone.language(), "bad_request", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 403, "Forbidden", &body, None).await?;
            return Ok(true);
        }
        if !phone.check_pin(fields.get("pin").map(String::as_str).unwrap_or(""), remote) {
            let body = pages::login_page(&tr(&phone.language(), "bad_pin", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        phone.allow(remote);
        phone.open_session();
        redirect(stream, "/", Some(&cookie(phone))).await?;
        return Ok(true);
    }
    if path == "/clip" {
        if !authed(phone, request, remote) || !phone.csrf_matches(&request.header("x-localdrop-csrf")) {
            json_body(stream, 401, &json!({"ok": false})).await?;
            return Ok(true);
        }
        let Some(raw) = read_body_opt(stream, request, buf, 80_000).await? else {
            json_body(stream, 400, &json!({"ok": false})).await?;
            return Ok(true);
        };
        let mut text = String::new();
        for part in raw.split('&') {
            let Some((name, value)) = part.split_once('=') else { continue };
            if name == "text" {
                text = form_decode(value);
            }
        }
        if phone.push_clip(&text, "phone") {
            json_body(stream, 200, &json!({"ok": true})).await?;
        } else {
            json_body(stream, 403, &json!({"ok": false})).await?;
        }
        return Ok(true);
    }
    if path == "/history" {
        if !authed(phone, request, remote) {
            let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        if !phone.csrf_matches(&request.header("x-localdrop-csrf")) {
            let body = pages::login_page(&tr(&phone.language(), "bad_request", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 403, "Forbidden", &body, None).await?;
            return Ok(true);
        }
        let _ = read_body(stream, request, buf, 4096).await?;
        phone.clear_history();
        json_body(stream, 200, &json!({"ok": true})).await?;
        return Ok(true);
    }
    if let Some(rest) = path.strip_prefix("/resend/") {
        if !authed(phone, request, remote) {
            let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 401, "Unauthorized", &body, None).await?;
            return Ok(true);
        }
        let raw = read_body(stream, request, buf, 4096).await?;
        let fields = form_fields(&raw);
        if !phone.csrf_matches(&request.header("x-localdrop-csrf"))
            && !phone.csrf_matches(fields.get("csrf").map(String::as_str).unwrap_or(""))
        {
            let body = pages::login_page(&tr(&phone.language(), "bad_request", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
            html(stream, 403, "Forbidden", &body, None).await?;
            return Ok(true);
        }
        let id = rest.split('/').next().unwrap_or("");
        if phone.resend_upload(id) {
            redirect(stream, "/?ok=1", None).await?;
        } else {
            missing(stream, phone).await?;
        }
        return Ok(true);
    }
    if path == "/bye" {
        if authed(phone, request, remote) {
            phone.drop_phone(remote);
        }
        let _ = read_body(stream, request, buf, 4096).await?;
        empty(stream, 204, "No Content").await?;
        return Ok(true);
    }
    if path == "/dismiss" {
        if !authed(phone, request, remote) || !phone.csrf_matches(&request.header("x-localdrop-csrf")) {
            json_body(stream, 401, &json!({"ok": false})).await?;
            return Ok(true);
        }
        let raw = read_body(stream, request, buf, 8192).await?;
        let mut ids = Vec::new();
        for part in raw.split('&') {
            let Some((name, value)) = part.split_once('=') else { continue };
            if name == "id" {
                ids.push(form_decode(value));
            }
        }
        phone.drop_shares(&ids);
        json_body(stream, 200, &json!({"ok": true})).await?;
        return Ok(true);
    }
    if path != "/upload" {
        missing(stream, phone).await?;
        return Ok(true);
    }
    if !authed(phone, request, remote) || !phone.csrf_matches(&request.header("x-localdrop-csrf")) {
        let body = pages::login_page(&tr(&phone.language(), "enter_code", &[]), &phone.form_token(), &phone.language(), &phone.appearance());
        html(stream, 401, "Unauthorized", &body, None).await?;
        return Ok(true);
    }
    let (saved, status, elapsed) = save_upload(stream, phone, request, remote, buf).await?;
    if status == "size" {
        redirect(stream, "/?err=size", None).await?;
        return Ok(true);
    }
    if saved > 0 {
        redirect(stream, &format!("/?ok=1&s={elapsed:.3}"), None).await?;
        return Ok(true);
    }
    diary::warn(&format!("Phone multipart upload rejected: parser status={status}"));
    let body = pages::message_page(&tr(&phone.language(), "none_received", &[]), &phone.language(), &phone.form_token(), &phone.appearance());
    html(stream, 400, "Bad Request", &body, None).await?;
    Ok(true)
}

fn authed(phone: &Phone, request: &Request, remote: &str) -> bool {
    if phone.authorized_token(&request.header("cookie")) && !phone.kicked(remote) {
        mark(phone, request, remote);
        true
    } else {
        false
    }
}

async fn bundle<S>(stream: &mut S, phone: &Phone, remote: &str, rest: &str) -> std::io::Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let request_cookie = String::new();
    let _ = request_cookie;
    if !phone.authorized_token("") && !phone.online() {
    }
    let parts: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() || !names::is_id(parts[0]) {
        missing(stream, phone).await?;
        return Ok(());
    }
    let Some(target) = phone.shared_file(parts[0]) else {
        missing(stream, phone).await?;
        return Ok(());
    };
    if !is_bundle_file(&target) {
        missing(stream, phone).await?;
        return Ok(());
    }
    if parts.len() == 1 {
        let body = pages::bundle_page(parts[0], &target, &phone.language(), &phone.form_token(), &phone.appearance());
        html(stream, 200, "OK", &body, None).await?;
        return Ok(());
    }
    if parts.len() == 2 {
        if let Ok(index) = parts[1].parse::<usize>() {
            if let Some(extracted) = extract_member(&target, index, &phone.staging()) {
                send_file(stream, phone, &extracted, "application/octet-stream", Some(&file_name(&extracted)), remote).await?;
                let _ = std::fs::remove_file(extracted);
                return Ok(());
            }
        }
    }
    missing(stream, phone).await?;
    Ok(())
}

async fn save_upload<S>(
    stream: &mut S,
    phone: &Phone,
    request: &Request,
    remote: &str,
    buf: &mut Vec<u8>,
) -> std::io::Result<(u32, &'static str, f64)>
where
    S: AsyncReadExt + Unpin,
{
    let begun = Instant::now();
    let header = request.header("content-type");
    let Some(raw_boundary) = header
        .split(';')
        .skip(1)
        .filter_map(|parameter| parameter.trim().split_once('='))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("boundary"))
        .map(|(_, value)| value.trim())
    else {
        return Ok((0, "bad-boundary", 0.0));
    };
    let raw_boundary = raw_boundary.trim().trim_matches('"');
    if raw_boundary.is_empty() || raw_boundary.len() > 200 {
        return Ok((0, "bad-boundary", 0.0));
    }
    let Ok(length) = request.header("content-length").parse::<usize>() else {
        return Ok((0, "missing-content-length", 0.0));
    };
    let ceiling = phone.max_bytes().saturating_mul(16).saturating_add(1_000_000) as usize;
    if length > ceiling {
        return Ok((0, "size", begun.elapsed().as_secs_f64()));
    }
    // Keep only this request's already-buffered body bytes. Any pipelined bytes
    // belong to the next HTTP request and must stay in the session buffer.
    let buffered = buf.len().min(length);
    let mut body = buf.drain(..buffered).collect::<Vec<_>>();
    let mut reader = BodyReader { stream, left: length - buffered, buf: &mut body };
    let boundary = raw_boundary.as_bytes().to_vec();
    if !reader.sync(&[b"--".as_slice(), boundary.as_slice()].concat()).await? {
        return Ok((0, "missing-initial-boundary", begun.elapsed().as_secs_f64()));
    }
    let mut saved = 0u32;
    loop {
        if reader.buf.starts_with(b"--") {
            break;
        }
        if reader.buf.starts_with(b"\r\n") {
            reader.buf.drain(..2);
        }
        let Some(headers) = reader.headers().await? else {
            return Ok((saved, "invalid-part-headers", begun.elapsed().as_secs_f64()));
        };
        let token = [b"\r\n--".as_slice(), boundary.as_slice()].concat();
        let Some(filename) = filename_from_headers(&headers) else {
            let state = reader.discard_until(&token, phone.max_bytes()).await?;
            if state != "ok" {
                return Ok((saved, if state == "big" { "size" } else { "invalid-form-part" }, begun.elapsed().as_secs_f64()));
            }
            continue;
        };
        let Some(destination) = phone.reserve(&filename) else {
            return Ok((saved, "destination-error", begun.elapsed().as_secs_f64()));
        };
        let partial = PathBuf::from(format!("{}{}", destination.to_string_lossy(), ".localdrop-partial"));
        let file_started = Instant::now();
        let file = match tokio::fs::File::create(&partial).await {
            Ok(file) => file,
            Err(_) => return Ok((saved, "partial-open-error", begun.elapsed().as_secs_f64())),
        };
        let mut file = tokio::io::BufWriter::with_capacity(1024 * 1024, file);
        let mut sent = 0u64;
        let state = reader
            .copy_until(&token, phone.max_bytes(), &mut file, |chunk| {
                sent += chunk as u64;
                phone.report_progress(&filename, sent, length as u64, Some(file_started), "in", remote, &request.header("user-agent"));
            }, phone, &filename)
            .await?;
        if state == "stop" {
            let _ = tokio::fs::remove_file(&partial).await;
            return Ok((saved, "cancelled", begun.elapsed().as_secs_f64()));
        }
        if state != "ok" {
            let _ = tokio::fs::remove_file(&partial).await;
            return Ok((saved, if state == "big" { "size" } else { "incomplete-body" }, begun.elapsed().as_secs_f64()));
        }
        file.flush().await?;
        drop(file);
        if tokio::fs::rename(&partial, &destination).await.is_err() {
            let _ = tokio::fs::remove_file(&partial).await;
            return Ok((saved, "rename-error", begun.elapsed().as_secs_f64()));
        }
        saved += 1;
        phone.report_progress(&filename, sent, sent.max(1), Some(file_started), "in", remote, &request.header("user-agent"));
        phone.hold(&destination, true, Some(file_started.elapsed().as_secs_f64()));
    }
    Ok((saved, "ok", begun.elapsed().as_secs_f64().max(0.0)))
}

struct BodyReader<'a, S> {
    stream: &'a mut S,
    left: usize,
    buf: &'a mut Vec<u8>,
}

impl<'a, S> BodyReader<'a, S>
where
    S: AsyncReadExt + Unpin,
{
    async fn pull(&mut self) -> std::io::Result<bool> {
        if self.left == 0 {
            return Ok(false);
        }
        let current_len = self.buf.len();
        self.buf.resize(current_len + self.left.min(UPLOAD_READ_CHUNK), 0);
        let count = match self.stream.read(&mut self.buf[current_len..]).await {
            Ok(count) => count,
            Err(error) => {
                self.buf.truncate(current_len);
                return Err(error);
            }
        };
        if count == 0 {
            self.buf.truncate(current_len);
            self.left = 0;
            return Ok(false);
        }
        self.left -= count;
        self.buf.truncate(current_len + count);
        Ok(true)
    }

    async fn sync(&mut self, token: &[u8]) -> std::io::Result<bool> {
        loop {
            if let Some(index) = find_slice(self.buf, token) {
                self.buf.drain(..index + token.len());
                return Ok(true);
            }
            let keep = token.len().saturating_sub(1);
            if self.buf.len() > keep {
                let drain = self.buf.len() - keep;
                self.buf.drain(..drain);
            }
            if !self.pull().await? {
                return Ok(false);
            }
        }
    }

    async fn headers(&mut self) -> std::io::Result<Option<String>> {
        let token = b"\r\n\r\n";
        loop {
            if let Some(index) = find_slice(self.buf, token) {
                let raw = self.buf[..index].to_vec();
                self.buf.drain(..index + 4);
                if raw.len() > 8192 {
                    return Ok(None);
                }
                return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
            }
            if self.buf.len() > 8192 {
                return Ok(None);
            }
            if !self.pull().await? {
                return Ok(None);
            }
        }
    }

    async fn discard_until(&mut self, token: &[u8], limit: u64) -> std::io::Result<&'static str> {
        let mut written = 0u64;
        loop {
            if let Some(index) = find_slice(self.buf, token) {
                if written + index as u64 > limit {
                    return Ok("big");
                }
                self.buf.drain(..index + token.len());
                return Ok("ok");
            }
            let keep = token.len().saturating_sub(1);
            if self.buf.len() > keep {
                let take = self.buf.len() - keep;
                if written + take as u64 > limit {
                    return Ok("big");
                }
                written += take as u64;
                self.buf.drain(..take);
            }
            if !self.pull().await? {
                return Ok("bad");
            }
        }
    }

    async fn copy_until<F>(
        &mut self,
        token: &[u8],
        limit: u64,
        file: &mut (impl AsyncWriteExt + Unpin),
        mut on_write: F,
        phone: &Phone,
        filename: &str,
    ) -> std::io::Result<&'static str>
    where
        F: FnMut(usize),
    {
        let mut written = 0u64;
        loop {
            if !filename.is_empty() {
                loop {
                    match phone.transfer_hold(filename) {
                        "stop" => return Ok("stop"),
                        "pause" => tokio::time::sleep(std::time::Duration::from_millis(150)).await,
                        _ => break,
                    }
                }
            }
            if let Some(index) = find_slice(self.buf, token) {
                if written + index as u64 > limit {
                    return Ok("big");
                }
                if index > 0 {
                    file.write_all(&self.buf[..index]).await?;
                    on_write(index);
                }
                self.buf.drain(..index + token.len());
                return Ok("ok");
            }
            let keep = token.len().saturating_sub(1);
            if self.buf.len() > keep {
                let take = self.buf.len() - keep;
                if written + take as u64 > limit {
                    return Ok("big");
                }
                let piece = self.buf[..take].to_vec();
                self.buf.drain(..take);
                file.write_all(&piece).await?;
                written += piece.len() as u64;
                on_write(piece.len());
            }
            if !self.pull().await? {
                return Ok("bad");
            }
        }
    }
}

fn filename_from_headers(headers: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if !line.to_ascii_lowercase().starts_with("content-disposition:") {
            continue;
        }
        if let Some(value) = capture(line, "filename*=UTF-8''") {
            return Some(safe_name(&util::unquote(value.trim().trim_matches('"'))));
        }
        if let Some(value) = between(line, "filename=\"", "\"") {
            return Some(safe_name(value));
        }
        if let Some(index) = line.to_ascii_lowercase().find("filename=") {
            let raw = line[index + "filename=".len()..].split(';').next().unwrap_or("").trim().trim_matches('"');
            return Some(safe_name(raw));
        }
    }
    None
}

fn capture<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let index = lower.find(&prefix.to_ascii_lowercase())?;
    let rest = &line[index + prefix.len()..];
    let end = rest.find([';', '\r']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

fn between<'a>(line: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let index = line.to_ascii_lowercase().find(&start.to_ascii_lowercase())?;
    let rest = &line[index + start.len()..];
    let stop = rest.find(end)?;
    Some(&rest[..stop])
}

async fn send_file<S>(stream: &mut S, phone: &Phone, path: &std::path::Path, content_type: &str, download_name: Option<&str>, remote: &str) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let size = tokio::fs::metadata(path).await.map(|meta| meta.len()).unwrap_or(0);
    let shown = download_name.unwrap_or_else(|| path.file_name().and_then(|name| name.to_str()).unwrap_or("file")).to_string();
    let disposition = if content_type.starts_with("image/") || content_type.starts_with("video/") {
        "inline"
    } else {
        "attachment"
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {size}\r\nContent-Disposition: {disposition}; filename*=UTF-8''{}\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n",
        quote(&shown)
    );
    stream.write_all(header.as_bytes()).await?;
    let mut file = tokio::fs::File::open(path).await?;
    let mut sent = 0u64;
    let started = Instant::now();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match phone.transfer_hold(&shown) {
            "stop" => break,
            "pause" => {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                continue;
            }
            _ => {}
        }
        let count = file.read(&mut chunk).await?;
        if count == 0 {
            break;
        }
        stream.write_all(&chunk[..count]).await?;
        sent += count as u64;
        phone.report_progress(&shown, sent, size, Some(started), "out", remote, "");
    }
    phone.report_progress(&shown, sent, size.max(1), Some(started), "out", remote, "");
    stream.flush().await
}

async fn read_body<S>(stream: &mut S, request: &Request, buf: &mut Vec<u8>, limit: usize) -> std::io::Result<String>
where
    S: AsyncReadExt + Unpin,
{
    Ok(read_body_opt(stream, request, buf, limit).await?.unwrap_or_default())
}

async fn read_body_opt<S>(stream: &mut S, request: &Request, buf: &mut Vec<u8>, limit: usize) -> std::io::Result<Option<String>>
where
    S: AsyncReadExt + Unpin,
{
    let Ok(length) = request.header("content-length").parse::<usize>() else {
        return Ok(None);
    };
    if length > limit {
        return Ok(None);
    }
    while buf.len() < length {
        let mut chunk = [0u8; 8192];
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..count]);
    }
    if buf.len() < length {
        return Ok(None);
    }
    let body = buf.drain(..length).collect::<Vec<_>>();
    Ok(Some(String::from_utf8_lossy(&body).into_owned()))
}

fn form_fields(raw: &str) -> std::collections::HashMap<String, String> {
    let mut fields = std::collections::HashMap::new();
    for part in raw.split('&') {
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        fields.insert(form_decode(name), form_decode(value));
    }
    fields
}

fn query_value(query: &str, key: &str) -> Option<String> {
    for part in query.split('&') {
        let (name, value) = part.split_once('=')?;
        if name == key {
            return Some(form_decode(value));
        }
    }
    None
}

fn query_seconds(query: &str) -> Option<f64> {
    let value = query_value(query, "s")?;
    let seconds = value.parse::<f64>().ok()?;
    if (0.0..=86400.0).contains(&seconds) {
        Some(seconds)
    } else {
        None
    }
}

fn split_id(path: &str) -> (String, String) {
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    let id = parts.next().unwrap_or("").to_string();
    let gate = parts.next().unwrap_or("").to_string();
    (id, gate)
}

fn cookie(phone: &Phone) -> String {
    format!(
        "ld={}; HttpOnly; Path=/; SameSite=Strict; Secure; Max-Age=86400",
        phone.token()
    )
}

fn file_name(path: &std::path::Path) -> String {
    path.file_name().and_then(|name| name.to_str()).unwrap_or("file").to_string()
}

fn is_theme(name: &str) -> bool {
    let mut chars = name.chars();
    let ok = chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '.');
    ok && name.ends_with(".png") && !name.contains("..")
}

fn is_svg(name: &str) -> bool {
    !name.contains('/') && !name.contains('\\') && name.ends_with(".svg") && name.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

async fn static_svg<S>(stream: &mut S, phone: &Phone, name: &str) -> std::io::Result<bool>
where
    S: AsyncWriteExt + Unpin,
{
    if !is_svg(name) {
        missing(stream, phone).await?;
        return Ok(true);
    }
    asset(stream, phone, &format!("svg-animazioni/{name}"), "image/svg+xml").await
}

async fn asset<S>(stream: &mut S, phone: &Phone, path: &str, content_type: &str) -> std::io::Result<bool>
where
    S: AsyncWriteExt + Unpin,
{
    let Some(data) = assets::bytes(path) else {
        missing(stream, phone).await?;
        return Ok(true);
    };
    bytes(stream, 200, "OK", content_type, data, &[]).await?;
    Ok(true)
}

async fn missing<S>(stream: &mut S, phone: &Phone) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let body = pages::message_page(&tr(&phone.language(), "not_found", &[]), &phone.language(), &phone.form_token(), &phone.appearance());
    html(stream, 404, "Not Found", &body, None).await
}

fn phone_log(phone: &Phone, text: &str) {
    phone.log_line(text);
}

async fn html<S>(stream: &mut S, status: u16, reason: &str, body: &str, cookie: Option<&str>) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let bytes = body.as_bytes();
    let mut extra = Vec::new();
    if let Some(cookie) = cookie {
        extra.push(("Set-Cookie".into(), cookie.into()));
    }
    bytes_owned(stream, status, reason, "text/html; charset=utf-8", bytes, &extra).await
}

async fn json_body<S>(stream: &mut S, status: u16, payload: &serde_json::Value) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let reason = if status == 200 { "OK" } else if status == 401 { "Unauthorized" } else if status == 403 { "Forbidden" } else { "Error" };
    bytes(stream, status, reason, "application/json; charset=utf-8", &body, &[]).await
}

async fn redirect<S>(stream: &mut S, location: &str, cookie: Option<&str>) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let mut header = format!("HTTP/1.1 303 See Other\r\nLocation: {location}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n");
    if let Some(cookie) = cookie {
        header.push_str(&format!("Set-Cookie: {cookie}\r\n"));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).await?;
    stream.flush().await
}

async fn empty<S>(stream: &mut S, status: u16, reason: &str) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let header = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n");
    stream.write_all(header.as_bytes()).await?;
    stream.flush().await
}

async fn bytes<S>(stream: &mut S, status: u16, reason: &str, content_type: &str, body: &[u8], extra: &[(String, String)]) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    bytes_owned(stream, status, reason, content_type, body, extra).await
}

async fn bytes_owned<S>(stream: &mut S, status: u16, reason: &str, content_type: &str, body: &[u8], extra: &[(String, String)]) -> std::io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n",
        body.len()
    );
    for (name, value) in extra {
        header.push_str(&format!("{name}: {value}\r\n"));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn find_slice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|window| window == needle)
}
