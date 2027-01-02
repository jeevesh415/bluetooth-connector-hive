use hive_core::crypto::{hmac_sha256, random_bytes_32, sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_OFFER_AGE_SECS: u64 = 900;
const MIN_CODE_CHARS: usize = 12;
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone, Debug)]
pub struct PairingOffer {
    pub code: String,
    pub endpoint_id: String,
    pub name: String,
    pub kind: String,
}

pub fn normalize_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn generate_pairing_code() -> Result<String, String> {
    let bytes = random_bytes_32().map_err(|_| "rng failed".to_string())?;
    let mut raw = String::with_capacity(19);
    for (i, &b) in bytes[..16].iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            raw.push('-');
        }
        raw.push(CODE_ALPHABET[(b as usize) % CODE_ALPHABET.len()] as char);
    }
    Ok(raw)
}

pub fn pairing_topic(code: &str) -> String {
    let norm = normalize_code(code);
    let key = hmac_sha256(norm.as_bytes(), b"hive-pair-topic-key-v2");
    let mut input = b"hive-pair-topic-v2:".to_vec();
    input.extend_from_slice(&key);
    hex(&sha256(&input))
}

fn pairing_mac(code: &str, endpoint_id: &str, name: &str, kind: &str, ts: u64) -> String {
    let norm = normalize_code(code);
    let mac_key = hmac_sha256(norm.as_bytes(), b"hive-pair-mac-v2");
    let msg = format!("v2|{endpoint_id}|{name}|{kind}|{ts}");
    hex(&hmac_sha256(&mac_key, msg.as_bytes()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn valid_endpoint_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (16..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn build_offer_json(offer: &PairingOffer, ts: u64) -> Result<String, String> {
    if normalize_code(&offer.code).len() < MIN_CODE_CHARS {
        return Err("pairing code must be at least 12 characters".into());
    }
    if !valid_endpoint_id(&offer.endpoint_id) {
        return Err("invalid endpoint id".into());
    }
    let safe_name = offer.name.replace('\\', "\\\\").replace('"', "\\\"");
    let kind = if offer.kind.is_empty() { "phone" } else { offer.kind.as_str() };
    let mac = pairing_mac(&offer.code, &offer.endpoint_id, &offer.name, kind, ts);
    Ok(format!(
        "{{\"v\":2,\"id\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"ts\":{ts},\"mac\":\"{mac}\"}}",
        offer.endpoint_id, safe_name, kind
    ))
}

fn parse_verified_offer(code: &str, message: &str, now: u64) -> Option<PairingOffer> {
    let id = extract(message, "id")?;
    if !valid_endpoint_id(&id) {
        return None;
    }
    let name = extract(message, "name").unwrap_or_else(|| "Hive device".into());
    let kind = extract(message, "kind").unwrap_or_else(|| "phone".into());
    let ts = extract_u64(message, "ts")?;
    if now.abs_diff(ts) > MAX_OFFER_AGE_SECS {
        return None;
    }
    let mac = extract(message, "mac")?;
    let expected = pairing_mac(code, &id, &name, &kind, ts);
    if !ct_eq(mac.as_bytes(), expected.as_bytes()) {
        return None;
    }
    Some(PairingOffer {
        code: normalize_code(code),
        endpoint_id: id,
        name,
        kind,
    })
}

fn select_verified_offer(code: &str, ntfy_lines: &str, now: u64) -> Result<PairingOffer, String> {
    let mut matched: Option<PairingOffer> = None;
    for line in ntfy_lines.lines().rev() {
        if let Some(message) = extract_raw_message(line) {
            if let Some(offer) = parse_verified_offer(code, &message, now) {
                if let Some(existing) = &matched {
                    if existing.endpoint_id != offer.endpoint_id {
                        return Err("conflicting authenticated pairing offers received".into());
                    }
                } else {
                    matched = Some(offer);
                }
            }
        }
    }
    matched.ok_or_else(|| "pairing code not found, unauthenticated, or expired".into())
}

pub fn publish_pairing(offer: &PairingOffer) -> Result<(), String> {
    let topic = pairing_topic(&offer.code);
    let body = build_offer_json(offer, now_secs())?;
    ureq::post(&format!("https://ntfy.sh/{topic}"))
        .timeout(std::time::Duration::from_secs(8))
        .send_string(&body)
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn resolve_pairing(code: &str) -> Result<PairingOffer, String> {
    if normalize_code(code).len() < MIN_CODE_CHARS {
        return Err("pairing code must be at least 12 characters".into());
    }
    let topic = pairing_topic(code);
    let url = format!("https://ntfy.sh/{topic}/json?poll=1&since=15m");
    let text = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(8))
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    select_verified_offer(code, &text, now_secs())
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
                match next {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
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
    let rest = &json[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next()?;
            out.push(next);
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = json.find(&pat)? + pat.len();
    let rest = json[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_ntfy(body: &str) -> String {
        let escaped = body.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{{\"event\":\"message\",\"message\":\"{escaped}\"}}\n")
    }

    #[test]
    fn pairing_topic_is_stable_and_case_insensitive() {
        assert_eq!(
            pairing_topic("abcd-efgh-jkmn-pqrs"),
            pairing_topic("abcdefghjkmnpqrs")
        );
        assert_ne!(
            pairing_topic("abcd-efgh-jkmn-pqrs"),
            pairing_topic("abcd-efgh-jkmn-pqrt")
        );
    }

    #[test]
    fn generate_pairing_code_has_expected_entropy_format() {
        let a = generate_pairing_code().unwrap();
        let b = generate_pairing_code().unwrap();
        assert_eq!(a.len(), 19);
        assert_eq!(normalize_code(&a).len(), 16);
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_unauthenticated_stale_and_conflicting_offers() {
        let code = "ABCD-EFGH-JKMN-PQRS";
        let now = 1_700_000_000u64;
        let good = build_offer_json(
            &PairingOffer {
                code: code.into(),
                endpoint_id: "0123456789abcdef0123456789abcdef".into(),
                name: "Pixel".into(),
                kind: "phone".into(),
            },
            now,
        )
        .unwrap();
        let forged = "{\"v\":2,\"id\":\"fedcba9876543210fedcba9876543210\",\"name\":\"Evil\",\"kind\":\"phone\",\"ts\":1700000000,\"mac\":\"0000\"}";
        let stream = format!("{}{}", wrap_ntfy(&good), wrap_ntfy(forged));
        let picked = select_verified_offer(code, &stream, now).unwrap();
        assert_eq!(picked.endpoint_id, "0123456789abcdef0123456789abcdef");

        let stale = build_offer_json(
            &PairingOffer {
                code: code.into(),
                endpoint_id: "0123456789abcdef0123456789abcdef".into(),
                name: "Pixel".into(),
                kind: "phone".into(),
            },
            now - MAX_OFFER_AGE_SECS - 10,
        )
        .unwrap();
        assert!(select_verified_offer(code, &wrap_ntfy(&stale), now).is_err());

        let second = build_offer_json(
            &PairingOffer {
                code: code.into(),
                endpoint_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                name: "Other".into(),
                kind: "phone".into(),
            },
            now,
        )
        .unwrap();
        let conflict = format!("{}{}", wrap_ntfy(&good), wrap_ntfy(&second));
        assert!(select_verified_offer(code, &conflict, now).is_err());
    }
}
