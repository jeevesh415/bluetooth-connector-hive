use hive_core::crypto::sha256;

#[derive(Clone, Debug)]
pub struct PairingOffer {
    pub code: String,
    pub endpoint_id: String,
    pub name: String,
    pub kind: String,
}

pub fn pairing_topic(code: &str) -> String {
    let mut input = b"hive-pair-code-v1:".to_vec();
    input.extend_from_slice(code.trim().to_ascii_uppercase().as_bytes());
    hex(&sha256(&input))
}

pub fn publish_pairing(offer: &PairingOffer) -> Result<(), String> {
    let topic = pairing_topic(&offer.code);
    let body = format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\"}}",
        offer.endpoint_id,
        offer.name.replace('\\', "\\\\").replace('"', "\\\""),
        if offer.kind.is_empty() { "phone" } else { offer.kind.as_str() }
    );
    ureq::post(&format!("https://ntfy.sh/{topic}"))
        .timeout(std::time::Duration::from_secs(8))
        .send_string(&body)
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn resolve_pairing(code: &str) -> Result<PairingOffer, String> {
    let topic = pairing_topic(code);
    let url = format!("https://ntfy.sh/{topic}/json?poll=1&since=12h");
    let text = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(8))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    for line in text.lines().rev() {
        if let Some(id) = extract(line, "id") {
            if id.len() >= 16 && !id.contains(' ') {
                // ntfy wraps the published body in a message field.
            }
        }
        if let Some(message) = extract_raw_message(line) {
            if let Some(id) = extract(&message, "id") {
                let name = extract(&message, "name").unwrap_or_else(|| "Hive device".into());
                let kind = extract(&message, "kind").unwrap_or_else(|| "phone".into());
                return Ok(PairingOffer {
                    code: code.trim().to_ascii_uppercase(),
                    endpoint_id: id,
                    name,
                    kind,
                });
            }
        }
    }
    Err("pairing code not found or expired".into())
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
    if out.is_empty() { None } else { Some(out) }
}

fn extract(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = json.find(&pat)? + pat.len();
    let end = json[start..].find('"')? + start;
    Some(json[start..end].to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_topic_is_stable_and_case_insensitive() {
        assert_eq!(pairing_topic("ab12cd34"), pairing_topic("AB12CD34"));
        assert_ne!(pairing_topic("AB12CD34"), pairing_topic("AB12CD35"));
    }
}
