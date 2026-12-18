include!("text_tables.rs");

pub fn normalize_language(value: &str) -> &'static str {
    if value.trim().eq_ignore_ascii_case("it") {
        "it"
    } else {
        "en"
    }
}

pub fn tr(language: &str, key: &str, parts: &[(&str, &str)]) -> String {
    let lang = normalize_language(language);
    let template = lookup(lang, key).or_else(|| lookup("en", key)).unwrap_or(key);
    let mut text = template.to_string();
    for (name, value) in parts {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

fn lookup(language: &str, key: &str) -> Option<&'static str> {
    let table = if language == "it" { IT } else { EN };
    table
        .iter()
        .find(|(item, _)| *item == key)
        .map(|(_, value)| *value)
}

pub fn format_duration(seconds: f64) -> String {
    let mut value = seconds.max(0.0);
    if value < 60.0 {
        if value > 0.0 && value < 0.1 {
            value = 0.1;
        }
        let shown = format!("{value:.1}");
        let shown = shown.trim_end_matches('0').trim_end_matches('.');
        return format!("{shown} s");
    }
    let whole = value.round() as i64;
    let minutes = whole / 60;
    let rest = whole % 60;
    if rest == 0 {
        format!("{minutes} min")
    } else {
        format!("{minutes} min {rest} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn italian_fallback_and_format() {
        assert_eq!(normalize_language("IT"), "it");
        assert_eq!(normalize_language("fr"), "en");
        assert!(tr("it", "saved", &[("path", "C:\\a")]).contains("C:\\a"));
        assert_eq!(format_duration(0.01), "0.1 s");
        assert_eq!(format_duration(90.0), "1 min 30 s");
        assert_eq!(format_duration(120.0), "2 min");
    }
}
