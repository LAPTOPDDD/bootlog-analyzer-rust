use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// Разобранное событие Windows Event Log из XML-представления (`EvtRenderEventXml`).
#[derive(Debug, Clone)]
pub struct ParsedEvent {
    pub event_id: u32,
    pub level: u8,
    pub provider: String,
    pub time_created: DateTime<Utc>,
    pub record_id: u64,
    pub named_data: HashMap<String, String>,
    pub positional_data: Vec<String>,
}

impl ParsedEvent {
    pub fn data(&self, name: &str) -> Option<&str> {
        self.named_data.get(name).map(String::as_str)
    }

    pub fn data_u64(&self, name: &str) -> Option<u64> {
        self.data(name)?.trim().parse::<u64>().ok()
    }

    pub fn data_u32(&self, name: &str) -> Option<u32> {
        self.data(name)?.trim().parse::<u32>().ok()
    }

    pub fn data_bool(&self, name: &str) -> Option<bool> {
        match self.data(name)?.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        }
    }

    pub fn data_datetime(&self, name: &str) -> Option<DateTime<Utc>> {
        parse_windows_timestamp(self.data(name)?)
    }
}

pub fn parse_event_xml(xml: &str) -> Option<ParsedEvent> {
    let event_id = extract_tag_inner(xml, "EventID")
        .and_then(|s| s.trim().parse::<u32>().ok())?;
    let level = extract_tag_inner(xml, "Level")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(4);
    let record_id = extract_tag_inner(xml, "EventRecordID")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let provider = extract_tag_attr(xml, "Provider", "Name")
        .map(unescape_xml)
        .unwrap_or_default();
    let time_str = extract_tag_attr(xml, "TimeCreated", "SystemTime")?;
    let time_created = parse_windows_timestamp(&time_str)?;

    let (named_data, positional_data) = extract_event_data(xml);

    Some(ParsedEvent {
        event_id,
        level,
        provider,
        time_created,
        record_id,
        named_data,
        positional_data,
    })
}

/// Парсит ISO-8601 временные метки Windows вроде `2026-12-22T07:49:22.5000000Z`
/// (иногда с невидимыми Unicode LRM/RLM маркерами `\u{200e}`).
pub fn parse_windows_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !matches!(c, '\u{200e}' | '\u{200f}' | '\u{feff}'))
        .collect();
    let s = cleaned.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    // Иногда Windows отдаёт без 'Z'
    if !s.ends_with('Z') && !s.contains('+') {
        let with_z = format!("{s}Z");
        if let Ok(dt) = DateTime::parse_from_rfc3339(&with_z) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

/// Извлекает текст между `<Tag ...>text</Tag>` (устойчиво к атрибутам вроде `<EventID Qualifiers='49152'>7026</EventID>`).
fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find(&needle) {
        let start = search_from + rel;
        let after_name = start + needle.len();
        let next_ch = xml[after_name..].chars().next()?;
        if next_ch == '>' || next_ch.is_ascii_whitespace() {
            let open_end = xml[after_name..].find('>')? + after_name;
            // Самозакрывающийся тег `<Tag .../>`
            if xml.as_bytes().get(open_end.saturating_sub(1)) == Some(&b'/') {
                return Some("");
            }
            let close_tag = format!("</{tag}>");
            let body_start = open_end + 1;
            let close_rel = xml[body_start..].find(&close_tag)?;
            return Some(&xml[body_start..body_start + close_rel]);
        }
        search_from = after_name;
    }
    None
}

/// Извлекает значение атрибута `attr` у тега `<Tag ... attr='val' ...>` (поддерживает и `'` и `"`).
fn extract_tag_attr<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find(&needle) {
        let start = search_from + rel;
        let after_name = start + needle.len();
        let next_ch = xml[after_name..].chars().next()?;
        if next_ch == '>' || next_ch.is_ascii_whitespace() || next_ch == '/' {
            let tag_end = xml[after_name..].find('>')? + after_name;
            let header = &xml[after_name..tag_end];
            return extract_attr_from_slice(header, attr);
        }
        search_from = after_name;
    }
    None
}

fn extract_attr_from_slice<'a>(header: &'a str, attr: &str) -> Option<&'a str> {
    for quote in ['\'', '"'] {
        let pat = format!("{attr}={quote}");
        if let Some(pos) = header.find(&pat) {
            let val_start = pos + pat.len();
            if let Some(end_rel) = header[val_start..].find(quote) {
                return Some(&header[val_start..val_start + end_rel]);
            }
        }
    }
    None
}

/// Извлекает все `<Data Name='...'>...</Data>` и безымянные `<Data>...</Data>` внутри `<EventData>` или `<UserData>`.
fn extract_event_data(xml: &str) -> (HashMap<String, String>, Vec<String>) {
    let mut named = HashMap::new();
    let mut positional = Vec::new();

    let scope = if let Some(ed_start) = xml.find("<EventData") {
        let rest = &xml[ed_start..];
        if let Some(ed_end) = rest.find("</EventData>") {
            &rest[..ed_end]
        } else {
            rest
        }
    } else {
        xml
    };

    let mut cursor = 0;
    while let Some(rel) = scope[cursor..].find("<Data") {
        let tag_start = cursor + rel;
        let after_data = tag_start + 5;
        let Some(next_ch) = scope[after_data..].chars().next() else {
            break;
        };
        if !(next_ch == '>' || next_ch == '/' || next_ch.is_ascii_whitespace()) {
            cursor = after_data;
            continue;
        }
        let Some(open_end_rel) = scope[after_data..].find('>') else {
            break;
        };
        let open_end = after_data + open_end_rel;
        let header = &scope[after_data..open_end];
        let name = extract_attr_from_slice(header, "Name").map(unescape_xml);

        let value = if scope.as_bytes().get(open_end.saturating_sub(1)) == Some(&b'/') {
            cursor = open_end + 1;
            String::new()
        } else {
            let body_start = open_end + 1;
            let Some(close_rel) = scope[body_start..].find("</Data>") else {
                break;
            };
            let raw_val = &scope[body_start..body_start + close_rel];
            cursor = body_start + close_rel + "</Data>".len();
            unescape_xml(raw_val)
        };

        if let Some(n) = name {
            named.insert(n, value.clone());
        }
        positional.push(value);
    }

    (named, positional)
}

pub fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&entity[2..], 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                _ if entity.starts_with('#') => {
                    if let Ok(code) = entity[1..].parse::<u32>()
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scm_event_with_qualifiers() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID Qualifiers='49152'>7000</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-22T07:49:31.4709052Z'/><EventRecordID>160570</EventRecordID></System><EventData><Data Name='param1'>ExampleMissingService</Data><Data Name='param2'>%%3</Data></EventData></Event>"#;
        let ev = parse_event_xml(xml).expect("must parse");
        assert_eq!(ev.event_id, 7000);
        assert_eq!(ev.level, 2);
        assert_eq!(ev.provider, "Service Control Manager");
        assert_eq!(ev.data("param1"), Some("ExampleMissingService"));
    }

    #[test]
    fn parses_shell_core_quotes() {
        let xml = r#"<Event><System><Provider Name='Microsoft-Windows-Shell-Core'/><EventID>9708</EventID><Level>4</Level><TimeCreated SystemTime='2026-12-22T07:50:19.9148363Z'/><EventRecordID>169042</EventRecordID></System><EventData><Data Name='PID'>14864</Data><Data Name='Command'>MyStartupApp.exe&quot;</Data></EventData></Event>"#;
        let ev = parse_event_xml(xml).expect("must parse");
        assert_eq!(ev.event_id, 9708);
        assert_eq!(ev.data_u32("PID"), Some(14864));
        assert_eq!(ev.data("Command"), Some("MyStartupApp.exe\""));
    }
}
