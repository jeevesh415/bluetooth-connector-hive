
#[derive(Clone, Debug)]
pub struct HivePresence {
    pub endpoint_id: String,
    pub name: String,
    pub kind: String,
    pub salt_hex: String,
    pub public_key_hex: String,
}

pub fn publish_presence(topic: &str, presence: &HivePresence) -> Result<(), String> {
    if topic.len() < 16 {
        return Err("bad hive topic".into());
    }
    let body = format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"salt\":\"{}\",\"pub\":\"{}\"}}",
        presence.endpoint_id,
        presence.name.replace('\\', "\\\\").replace('"', "\\\""),
        if presence.kind.is_empty() {
            "phone"
        } else {
            presence.kind.as_str()
        },
        presence.salt_hex,
        presence.public_key_hex
    );
    ureq::post(&format!("https://ntfy.sh/{topic}"))
        .timeout(std::time::Duration::from_secs(8))
        .send_string(&body)
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn poll_presence(topic: &str) -> Result<Vec<HivePresence>, String> {
    let url = format!("https://ntfy.sh/{topic}/json?poll=1&since=12h");
    let text = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(8))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(message) = extract_raw_message(line) else {
            continue;
        };
        let Some(id) = extract(&message, "id") else {
            continue;
        };
        if id.len() < 16 {
            continue;
        }
        let item = HivePresence {
            endpoint_id: id,
            name: extract(&message, "name").unwrap_or_else(|| "Hive device".into()),
            kind: extract(&message, "kind").unwrap_or_else(|| "phone".into()),
            salt_hex: extract(&message, "salt").unwrap_or_default(),
            public_key_hex: extract(&message, "pub").unwrap_or_default(),
        };
        if !out.iter().any(|p: &HivePresence| p.endpoint_id == item.endpoint_id) {
            out.push(item);
        }
    }
    Ok(out)
}

fn extract_raw_message(line: &str) -> Option<String> {
    let key = "\"message\":\"";
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn extract(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = json.find(&pat)? + pat.len();
    let end = json[start..].find('"')? + start;
    Some(json[start..end].to_string())
}

