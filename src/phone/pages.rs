use std::path::Path;

use serde_json::{json, Value};

use crate::settings::appearance;
use crate::text::{normalize_language, tr};
use crate::util::html_escape;

use super::media::media_kind;

const HOME_SCRIPT: &str = include_str!("home_script.js");
const SCAN_SCRIPT: &str = include_str!("scan_script.js");

pub fn login_page(message: &str, csrf: &str, lang: &str, look: &str) -> String {
    let note = if message.is_empty() {
        String::new()
    } else {
        format!("<p class=\"note\">{}</p>", html_escape(message))
    };
    let copy = serde_json::to_string(&json!({
        "hint": tr(lang, "scan_hint", &[]),
        "bad": tr(lang, "scan_bad", &[]),
        "denied": tr(lang, "scan_denied", &[]),
        "missing": tr(lang, "scan_missing", &[]),
    }))
    .unwrap_or_else(|_| "{}".into());
    let camera = "<svg class=\"scan-ico\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M9 7.2 10.2 5h3.6L15 7.2h2.2A1.8 1.8 0 0 1 19 9v8.2a1.8 1.8 0 0 1-1.8 1.8H6.8A1.8 1.8 0 0 1 5 17.2V9a1.8 1.8 0 0 1 1.8-1.8H9Zm3 9.2a3.4 3.4 0 1 0 0-6.8 3.4 3.4 0 0 0 0 6.8Z\"/></svg>";
    let body = format!(
        "<p class=\"subtitle\">{}</p>{}<section class=\"glass\"><form method=\"post\" action=\"/unlock\" id=\"unlock\">{}<div id=\"pin-slots\"></div><input class=\"code-input\" type=\"hidden\" name=\"pin\" id=\"pin\"><button class=\"primary\" type=\"submit\">{}{}</button></form><button class=\"ghost scan-open\" id=\"scan\" type=\"button\">{}{}</button><p class=\"hint scan-status\" id=\"scan-status\"></p></section><div class=\"scan-layer\" id=\"scan-layer\" hidden><video id=\"scan-video\" playsinline muted autoplay></video><div class=\"scan-frame\"></div><p class=\"scan-note\" id=\"scan-note\"></p><button class=\"ghost scan-close\" id=\"scan-close\" type=\"button\">{}</button></div><script src=\"/code-slots.js\"></script><script src=\"/jsqr.js\"></script><script>{}{}</script>",
        html_escape(&tr(lang, "pin_prompt", &[])),
        note,
        csrf_field(csrf),
        icon("check.svg"),
        html_escape(&tr(lang, "enter", &[])),
        camera,
        html_escape(&tr(lang, "scan_qr", &[])),
        html_escape(&tr(lang, "scan_close", &[])),
        SCAN_SCRIPT.replacen("__COPY__", &copy, 1),
        pin_slots(!message.is_empty()),
    );
    page(&body, lang, csrf, look)
}

pub fn home_page(
    shares: &[(String, String)],
    received: &[String],
    sent: &[(String, String)],
    notice: &str,
    error: &str,
    csrf: &str,
    lang: &str,
    look: &str,
) -> String {
    let mut parts = Vec::new();
    if !notice.is_empty() {
        parts.push(format!("<p class=\"note\">{}</p>", html_escape(notice)));
    }
    if !error.is_empty() {
        parts.push(format!("<p class=\"note\">{}</p>", html_escape(error)));
    }
    parts.push(format!(
        "<section class=\"glass lead\"><h2 class=\"with-ico\"><img src=\"/svg/upload.svg\" alt=\"\">{}</h2>",
        html_escape(&tr(lang, "send_computer", &[]))
    ));
    parts.push("<div class=\"bar\"><div id=\"bar-fill\"></div></div><p class=\"hint\" id=\"bar-label\"></p>".into());
    parts.push("<div class=\"list\" id=\"local-preview\"></div>".into());
    parts.push("<form class=\"upload\" method=\"post\" action=\"/upload\" enctype=\"multipart/form-data\">".into());
    parts.push(csrf_field(csrf));
    parts.push("<input id=\"files\" class=\"file-native\" type=\"file\" name=\"files\" multiple>".into());
    parts.push("<input id=\"folder-files\" class=\"file-native\" type=\"file\" multiple webkitdirectory>".into());
    parts.push(format!(
        "<label class=\"ghost file-pick\" for=\"files\">{}{}</label>",
        icon("upload.svg"),
        html_escape(&tr(lang, "choose_files", &[]))
    ));
    parts.push(format!(
        "<label class=\"ghost file-pick\" for=\"folder-files\">{}{}</label>",
        icon("folder.svg"),
        html_escape(&tr(lang, "choose_folder", &[]))
    ));
    parts.push("</form><div class=\"list\" id=\"queue\"></div>".into());
    if !sent.is_empty() {
        parts.push(format!(
            "<p class=\"empty\" style=\"margin-top:12px\">{}</p><div class=\"list\">",
            html_escape(&tr(lang, "already_sent", &[]))
        ));
        for (file_id, name) in sent {
            parts.push(format!(
                "<form method=\"post\" action=\"/resend/{file_id}\">{csrf}<div class=\"item\">{icon}{name}<button class=\"ghost\" type=\"submit\" style=\"margin-top:8px;width:100%\">{again}{resend}</button></div></form>",
                csrf = csrf_field(csrf),
                icon = icon("document.svg"),
                name = html_escape(name),
                again = icon("cartoon-square-arrow-right-enter.svg"),
                resend = html_escape(&tr(lang, "resend", &[])),
            ));
        }
        parts.push("</div>".into());
    }
    if !received.is_empty() {
        parts.push(format!(
            "<p class=\"empty\" style=\"margin-top:12px\">{}</p><div class=\"list\">",
            html_escape(&tr(lang, "waiting_computer", &[]))
        ));
        for name in received {
            parts.push(format!(
                "<div class=\"item\">{}{}</div>",
                icon("document.svg"),
                html_escape(name)
            ));
        }
        parts.push("</div>".into());
    }
    parts.push(format!(
        "</section><section class=\"glass\"><h2 class=\"with-ico\"><img src=\"/svg/cartoon-copy.svg\" alt=\"\">{}</h2>",
        html_escape(&tr(lang, "notes", &[]))
    ));
    parts.push(format!(
        "<p class=\"hint\" id=\"clip-note\">{}</p>",
        html_escape(&tr(lang, "clip_closed", &[]))
    ));
    parts.push(format!(
        "<textarea id=\"clip-text\" class=\"field\" maxlength=\"20000\" placeholder=\"{}\"></textarea>",
        html_escape(&tr(lang, "clip_placeholder", &[]))
    ));
    parts.push(format!(
        "<button class=\"primary\" id=\"clip-send\" type=\"button\" style=\"margin-top:8px\">{}{}</button>",
        icon("cartoon-square-arrow-right-enter.svg"),
        html_escape(&tr(lang, "send_to_computer", &[]))
    ));
    parts.push("<div class=\"list\" id=\"clip-list\"></div></section>".into());
    parts.push(format!(
        "<section class=\"glass\"><h2 class=\"with-ico\"><img src=\"/svg/solid-download.svg\" alt=\"\">{}</h2>",
        html_escape(&tr(lang, "download_computer", &[]))
    ));
    if shares.is_empty() {
        parts.push(format!("<p class=\"empty\">{}</p>", html_escape(&tr(lang, "no_share", &[]))));
    } else {
        parts.push("<div class=\"list\">".into());
        for (file_id, name) in shares {
            let (kind, _) = media_kind(name);
            let bundled = name.to_ascii_lowercase().ends_with(".ldzip");
            let href = if bundled {
                format!("/bundle/{file_id}")
            } else {
                format!("/file/{file_id}")
            };
            let marker = if bundled { " data-bundle=\"1\"" } else { "" };
            parts.push(format!(
                "<a class=\"file-link secondary\" href=\"{href}\" data-name=\"{}\"{marker}>{}{}</a>",
                html_escape(name),
                icon("document.svg"),
                html_escape(name)
            ));
            if kind == "image" {
                parts.push(format!("<img class=\"preview\" src=\"/preview/{file_id}\" alt=\"\">"));
                parts.push(format!(
                    "<button class=\"primary save-share\" type=\"button\" data-href=\"/file/{file_id}\" data-name=\"{}\">{}{}</button>",
                    html_escape(name),
                    icon("save.svg"),
                    html_escape(&tr(lang, "save_photos", &[]))
                ));
            } else if kind == "video" {
                parts.push(format!(
                    "<button class=\"primary save-share\" type=\"button\" data-href=\"/file/{file_id}\" data-name=\"{}\">{}{}</button>",
                    html_escape(name),
                    icon("save.svg"),
                    html_escape(&tr(lang, "save_video", &[]))
                ));
            }
        }
        parts.push("</div>".into());
    }
    parts.push(format!(
        "<p class=\"hint\" style=\"margin-top:10px\">{}</p>",
        html_escape(&tr(lang, "share_hint", &[]))
    ));
    parts.push("</section>".into());
    parts.push(format!(
        "<button class=\"ghost history-clear\" id=\"history-clear\" type=\"button\">{}<span data-done=\"{}\">{}</span></button>",
        icon("cartoon-close-cross.svg"),
        html_escape(&tr(lang, "history_cleared", &[])),
        html_escape(&tr(lang, "clear_history", &[]))
    ));
    parts.push(format!(
        "<div class=\"drop-hint\" id=\"drop-hint\" aria-hidden=\"true\"><span>{}</span></div>",
        html_escape(&tr(lang, "drop_here", &[]))
    ));
    let copy = serde_json::to_string(&json!({
        "clip_open": tr(lang, "clip_open", &[]),
        "clip_closed": tr(lang, "clip_closed", &[]),
        "from_computer": tr(lang, "from_computer", &[]),
        "sent_computer": tr(lang, "sent_computer", &[]),
        "seconds_left": tr(lang, "seconds_left", &[]),
        "copy": tr(lang, "copy", &[]),
        "sending": tr(lang, "sending", &[]),
        "pause": tr(lang, "pause", &[]),
        "resume": tr(lang, "resume", &[]),
        "cancel": tr(lang, "cancel", &[]),
        "retry": if normalize_language(lang) == "it" { "Riprova" } else { "Retry" },
        "failed": if normalize_language(lang) == "it" { "Invio non riuscito" } else { "Upload failed" },
    }))
    .unwrap_or_else(|_| "{}".into());
    let script = HOME_SCRIPT
        .replacen("__LD_COPY__", &copy, 1)
        .replacen("__LD_CSRF__", csrf, 1);
    parts.push(format!("<script>{script}</script>"));
    page(&parts.join(""), lang, csrf, look)
}

pub fn gallery_page(file_id: &str, name: &str, lang: &str, csrf: &str, look: &str) -> String {
    let (kind, _) = media_kind(name);
    let (media, hint) = if kind == "image" {
        (
            format!(
                "<img class=\"preview\" src=\"/raw/{file_id}\" alt=\"{}\" style=\"max-height:none\">",
                html_escape(name)
            ),
            tr(lang, "hold_photo", &[]),
        )
    } else {
        (
            format!("<video class=\"preview\" src=\"/raw/{file_id}\" controls playsinline style=\"max-height:70vh\"></video>"),
            tr(lang, "hold_video", &[]),
        )
    };
    page(
        &format!(
            "<section class=\"glass\"><h2>{}</h2>{media}<p class=\"subtitle\">{}</p><a class=\"primary\" href=\"/\">{}{}</a></section><script>setInterval(()=>fetch('/pulse'),2000)</script>",
            html_escape(name),
            html_escape(&hint),
            icon("cartoon-close-cross.svg"),
            html_escape(&tr(lang, "back", &[]))
        ),
        lang,
        csrf,
        look,
    )
}

pub fn bundle_page(file_id: &str, path: &Path, lang: &str, csrf: &str, look: &str) -> String {
    let names = crate::bundle::bundle_members(path);
    let mut rows = String::new();
    for (index, name) in names.iter().enumerate() {
        let leaf = Path::new(name)
            .file_name()
            .and_then(|item| item.to_str())
            .unwrap_or(name);
        rows.push_str(&format!(
            "<a class=\"file-link secondary\" href=\"/bundle/{file_id}/{index}\" data-name=\"{}\">{}{}</a>",
            html_escape(leaf),
            icon("document.svg"),
            html_escape(name)
        ));
    }
    let body = if rows.is_empty() {
        format!("<p class=\"empty\">{}</p>", html_escape(&tr(lang, "no_share", &[])))
    } else {
        rows
    };
    let raw = path.file_name().and_then(|name| name.to_str()).unwrap_or("folder");
    let title = if raw.to_ascii_lowercase().ends_with(".ldzip") && raw.len() > 6 {
        &raw[..raw.len() - 6]
    } else {
        path.file_stem().and_then(|name| name.to_str()).unwrap_or(raw)
    };
    page(
        &format!(
            "<section class=\"glass\"><h2>{}</h2><div class=\"list\">{body}</div><a class=\"ghost\" href=\"/\">{}</a></section>",
            html_escape(title),
            html_escape(&tr(lang, "back", &[]))
        ),
        lang,
        csrf,
        look,
    )
}

pub fn message_page(message: &str, lang: &str, csrf: &str, look: &str) -> String {
    page(&format!("<p>{}</p>", html_escape(message)), lang, csrf, look)
}

fn page(body: &str, lang: &str, csrf: &str, look: &str) -> String {
    let chosen = normalize_language(lang);
    let theme = appearance(look);
    format!(
        "<!DOCTYPE html><html lang=\"{chosen}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>LocalDrop</title><link rel=\"stylesheet\" href=\"/glass.css\"></head><body class=\"phone theme-{theme}\"><div class=\"shell\"><header class=\"head\"><div class=\"logo-wrap\"><h1 class=\"depth\" id=\"logo\">LocalDrop</h1></div><div class=\"top\">{}</div></header>{body}</div><script src=\"/glass-surface.js\"></script><script>const looks=['nebula','crimson','sapphire','jungle','purple-rain','moon','tiffany'];const alias={{glass:'nebula',violet:'purple-rain',green:'jungle',electric:'sapphire'}};let shownLook='';async function paintLook(){{if(document.hidden)return;try{{const data=await (await fetch('/look')).json();const raw=alias[data.look]||data.look;const look=looks.includes(raw)?raw:'nebula';if(look===shownLook)return;shownLook=look;document.body.classList.add('phone');looks.forEach((name)=>document.body.classList.toggle('theme-'+name,name===look));}}catch(error){{}}}}paintLook();setInterval(paintLook,1500);</script></body></html>",
        lang_switch(chosen, csrf)
    )
}

fn lang_switch(lang: &str, csrf: &str) -> String {
    let en = if lang != "it" { " on" } else { "" };
    let it = if lang == "it" { " on" } else { "" };
    format!(
        "<form method=\"post\" action=\"/language\" class=\"lang\" aria-label=\"Language\">{csrf}<button class=\"lang-btn{en}\" name=\"lang\" value=\"en\" type=\"submit\">EN</button><button class=\"lang-btn{it}\" name=\"lang\" value=\"it\" type=\"submit\">IT</button></form>",
        csrf = csrf_field(csrf)
    )
}

fn csrf_field(token: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        html_escape(token)
    )
}

fn icon(name: &str) -> String {
    format!("<img class=\"btn-ico\" src=\"/svg/{name}\" alt=\"\">")
}

fn pin_slots(failed: bool) -> String {
    let flag = if failed { "true" } else { "false" };
    format!(
        "const pinSlots=mountCodeSlots(document.getElementById('pin-slots'),{{length:8,autoFocus:true,ariaLabel:'Code',onChange(code){{document.getElementById('pin').value=code;}},onComplete(code){{document.getElementById('pin').value=code;document.getElementById('unlock').requestSubmit();}}}});document.getElementById('unlock').addEventListener('submit',async(event)=>{{event.preventDefault();const body=new URLSearchParams(new FormData(event.target));try{{const response=await fetch('/unlock',{{method:'POST',body,credentials:'same-origin',redirect:'follow'}});if(response.ok){{pinSlots.paintTheme();pinSlots.setStatus('success');window.setTimeout(()=>{{location.href='/';}},700);return;}}}}catch(error){{}}pinSlots.setStatus('error');}});if({flag})pinSlots.setStatus('error');"
    )
}

#[allow(dead_code)]
fn _value(value: Value) -> Value {
    value
}
