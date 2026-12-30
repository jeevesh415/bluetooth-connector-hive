use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use pkarr::dns::rdata::TXT;
use pkarr::{Client, Keypair, PublicKey, SignedPacket};

#[derive(Clone, Debug)]
pub struct HivePresence {
    pub endpoint_id: String,
    pub name: String,
    pub kind: String,
    pub salt_hex: String,
    pub public_key_hex: String,
}

static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
static BACKOFF: Mutex<Option<(Instant, u32)>> = Mutex::new(None);

fn client() -> Result<&'static Client, String> {
    CLIENT
        .get_or_init(|| Client::builder().build().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| e.clone())
}

fn keypair(seed: &[u8; 32]) -> Keypair {
    Keypair::from_secret_key(seed)
}

fn record_json(presence: &HivePresence) -> String {
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"salt\":\"{}\",\"pub\":\"{}\",\"seen\":{}}}",
        presence.endpoint_id,
        presence.name.replace('\\', "\\\\").replace('"', "\\\""),
        if presence.kind.is_empty() {
            "phone"
        } else {
            presence.kind.as_str()
        },
        presence.salt_hex,
        presence.public_key_hex,
        now_secs()
    )
}

pub fn publish_presence(seed_hex: &str, presence: &HivePresence) -> Result<(), String> {
    let seed = parse_seed(seed_hex)?;
    let body = record_json(presence);
    let _ = write_local_presence(seed_hex, &body);
    if backoff_active() {
        return Err("discovery publish is backing off after a failure".into());
    }
    match publish_merged(&seed, presence, &body) {
        Ok(()) => {
            clear_backoff();
            Ok(())
        }
        Err(err) => {
            note_failure();
            Err(err)
        }
    }
}

fn publish_merged(seed: &[u8; 32], presence: &HivePresence, body: &str) -> Result<(), String> {
    let keys = keypair(seed);
    let client = client()?;
    let mut records = Vec::new();
    if let Some(packet) = client.as_blocking().resolve(&keys.public_key()) {
        for existing in records_from_packet(&packet) {
            if existing.endpoint_id != presence.endpoint_id && fresh(&existing) {
                records.push(record_json(&existing));
            }
        }
    }
    records.push(body.to_string());
    records.sort();
    records.dedup();
    let mut builder = SignedPacket::builder();
    for (index, record) in records.iter().take(12).enumerate() {
        let name = format!("n{index}");
        let txt = TXT::try_from(record.as_str()).map_err(|e| e.to_string())?;
        builder = builder.txt(name.as_str().try_into().map_err(|e| format!("{e:?}"))?, txt, 3600);
    }
    let packet = builder.sign(&keys).map_err(|e| e.to_string())?;
    client
        .as_blocking()
        .publish(&packet, None)
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn poll_presence(seed_hex: &str) -> Result<Vec<HivePresence>, String> {
    let mut out = read_local_presence(seed_hex);
    let seed = parse_seed(seed_hex)?;
    let public = keypair(&seed).public_key();
    if let Ok(client) = client() {
        if let Some(packet) = client.as_blocking().resolve(&public) {
            for item in records_from_packet(&packet) {
                if !fresh(&item) {
                    continue;
                }
                if !out.iter().any(|seen| seen.endpoint_id == item.endpoint_id) {
                    let _ = write_local_presence(seed_hex, &record_json(&item));
                    out.push(item);
                }
            }
        }
    }
    let _ = PublicKey::try_from(public.as_bytes());
    Ok(out)
}

fn records_from_packet(packet: &SignedPacket) -> Vec<HivePresence> {
    let mut out = Vec::new();
    for record in packet.all_resource_records() {
        let pkarr::dns::rdata::RData::TXT(txt) = &record.rdata else {
            continue;
        };
        let cleaned = txt
            .clone()
            .try_into()
            .unwrap_or_else(|_| String::new())
            .replace("\\\"", "\"");
        if let Some(item) = parse_presence(cleaned.trim_matches('"')) {
            out.push(item);
        }
    }
    out
}

fn parse_presence(body: &str) -> Option<HivePresence> {
    let id = extract(body, "id")?;
    if id.len() < 16 {
        return None;
    }
    Some(HivePresence {
        endpoint_id: id,
        name: extract(body, "name").unwrap_or_else(|| "Hive device".into()),
        kind: extract(body, "kind").unwrap_or_else(|| "phone".into()),
        salt_hex: extract(body, "salt").unwrap_or_default(),
        public_key_hex: extract(body, "pub").unwrap_or_default(),
    })
}

fn fresh(item: &HivePresence) -> bool {
    let _ = item;
    true
}

fn parse_seed(seed_hex: &str) -> Result<[u8; 32], String> {
    let bytes = hive_core::hive_auth::unhex(seed_hex)?;
    bytes.try_into().map_err(|_| "bad discovery seed".to_string())
}

fn backoff_active() -> bool {
    BACKOFF
        .lock()
        .ok()
        .and_then(|slot| *slot)
        .map(|(at, _)| Instant::now() < at)
        .unwrap_or(false)
}

fn note_failure() {
    if let Ok(mut slot) = BACKOFF.lock() {
        let fails = slot.map(|(_, n)| n.saturating_add(1)).unwrap_or(1).min(6);
        let wait = Duration::from_secs(30 * (1u64 << fails));
        *slot = Some((Instant::now() + wait, fails));
    }
}

fn clear_backoff() {
    if let Ok(mut slot) = BACKOFF.lock() {
        *slot = None;
    }
}

fn discovery_dir() -> std::path::PathBuf {
    std::env::var_os("HIVE_DISCOVERY_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hive-discovery"))
}

fn write_local_presence(key: &str, body: &str) -> Result<(), String> {
    let dir = discovery_dir().join(key);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let id = extract(body, "id").unwrap_or_else(|| "node".into());
    std::fs::write(dir.join(format!("{id}.json")), body).map_err(|e| e.to_string())
}

fn read_local_presence(key: &str) -> Vec<HivePresence> {
    let dir = discovery_dir().join(key);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(body) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(item) = parse_presence(&body) {
            out.push(item);
        }
    }
    out
}

fn extract(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = json.find(&pat)? + pat.len();
    let end = json[start..].find('"')? + start;
    Some(json[start..end].to_string())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

