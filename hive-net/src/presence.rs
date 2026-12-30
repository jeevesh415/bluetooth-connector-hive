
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
    let _ = write_local_presence(topic, &body);
    // ntfy keeps messages for about 12 hours and rate-limits publishers.
    // A failed public publish still leaves the local discovery record.
    let _ = ureq::post(&format!("https://ntfy.sh/{topic}"))
        .timeout(std::time::Duration::from_secs(8))
        .send_string(&body);
    Ok(())
}

pub fn poll_presence(topic: &str) -> Result<Vec<HivePresence>, String> {
    let mut out = read_local_presence(topic);
    let url = format!("https://ntfy.sh/{topic}/json?poll=1&since=24h");
    let text = match ureq::get(&url)
        .timeout(std::time::Duration::from_secs(8))
        .call()
    {
        Ok(resp) => resp.into_string().unwrap_or_default(),
        Err(_) => String::new(),
    };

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
            let _ = write_local_presence(topic, &message);
            out.push(item);
        }
    }
    Ok(out)
}

fn discovery_dir() -> std::path::PathBuf {
    std::env::var_os("HIVE_DISCOVERY_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hive-discovery"))
}

fn write_local_presence(topic: &str, body: &str) -> Result<(), String> {
    let dir = discovery_dir().join(topic);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let id = extract(body, "id").unwrap_or_else(|| "node".into());
    std::fs::write(dir.join(format!("{id}.json")), body).map_err(|e| e.to_string())
}

fn read_local_presence(topic: &str) -> Vec<HivePresence> {
    let dir = discovery_dir().join(topic);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(body) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let Some(id) = extract(&body, "id") else {
            continue;
        };
        out.push(HivePresence {
            endpoint_id: id,
            name: extract(&body, "name").unwrap_or_else(|| "Hive device".into()),
            kind: extract(&body, "kind").unwrap_or_else(|| "phone".into()),
            salt_hex: extract(&body, "salt").unwrap_or_default(),
            public_key_hex: extract(&body, "pub").unwrap_or_default(),
        });
    }
    out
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

