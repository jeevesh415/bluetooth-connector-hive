use std::io::Read;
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
    pub caps: String,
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

fn record_line(presence: &HivePresence) -> String {
    let name: String = presence
        .name
        .chars()
        .map(|ch| if ch == '|' { '/' } else { ch })
        .take(24)
        .collect();
    let kind = if presence.kind.is_empty() {
        "phone"
    } else {
        presence.kind.as_str()
    };
    format!(
        "v1|{}|{}|{}|{}|{}|{}|{}",
        presence.endpoint_id,
        name,
        kind,
        presence.salt_hex,
        presence.public_key_hex,
        now_secs(),
        presence.caps.replace('|', "/")
    )
}

pub fn publish_presence(seed_hex: &str, presence: &HivePresence) -> Result<(), String> {
    let seed = parse_seed(seed_hex)?;
    let body = record_line(presence);
    let _ = write_local_presence(seed_hex, &body);
    if backoff_active() {
        return Err("discovery publish is backing off after a failure".into());
    }
    let mut last_err = String::new();
    for attempt in 0..4 {
        match publish_merged(&seed, presence, &body) {
            Ok(()) => {
                clear_backoff();
                return Ok(());
            }
            Err(err) => {
                last_err = err;
                if attempt < 3 {
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    }
    note_failure();
    Err(last_err)
}

fn publish_merged(seed: &[u8; 32], presence: &HivePresence, body: &str) -> Result<(), String> {
    let shard = hive_core::hive_auth::shard_for_endpoint(&presence.endpoint_id);
    let shard_seed = hive_core::hive_auth::shard_seed(seed, shard);
    let keys = keypair(&shard_seed);
    let pkarr_client = client()?;
    let mut records = Vec::new();
    let existing = match relay_resolve(&keys.public_key()) {
        RelayLookup::Found(packet) => Some(packet),
        RelayLookup::Missing => None,
        RelayLookup::Unavailable =>         pkarr_client
            .as_blocking()
            .resolve_most_recent(&keys.public_key()),
    };
    if let Some(packet) = existing {
        for existing in records_from_packet(&packet) {
            if existing.endpoint_id != presence.endpoint_id
                && hive_core::hive_auth::shard_for_endpoint(&existing.endpoint_id) == shard
            {
                records.push(record_line(&existing));
            }
        }
    }
    records.push(body.to_string());
    records.sort();
    records.dedup();
    // A pkarr packet is limited to 1000 bytes. Keep this device and as many
    // recent peers as fit, dropping older merged entries first.
    loop {
        match sign_records(&keys, &records) {
            Ok(packet) => {
                if relay_publish(&packet).is_ok() {
                    let packet = packet.clone();
                    std::thread::spawn(move || {
                        if let Ok(client) = client() {
                            let _ = client.as_blocking().publish(&packet, None);
                        }
                    });
                    return Ok(());
                }
                return pkarr_client
                    .as_blocking()
                    .publish(&packet, None)
                    .map_err(|e| e.to_string());
            }
            Err(err) if records.len() > 1 && err.contains("too large") => {
                if let Some(index) = records.iter().position(|record| record != body) {
                    records.remove(index);
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

fn sign_records(keys: &Keypair, records: &[String]) -> Result<SignedPacket, String> {
    let mut builder = SignedPacket::builder();
    for (index, record) in records.iter().enumerate() {
        if record.len() > 255 {
            return Err("discovery record is too long".into());
        }
        let name = format!("n{index}");
        let txt = TXT::try_from(record.as_str()).map_err(|e| e.to_string())?;
        builder = builder.txt(name.as_str().try_into().map_err(|e| format!("{e:?}"))?, txt, 3600);
    }
    builder.sign(keys).map_err(|e| e.to_string())
}

pub fn poll_presence(seed_hex: &str) -> Result<Vec<HivePresence>, String> {
    let mut out = read_local_presence(seed_hex);
    let seed = parse_seed(seed_hex)?;
    let packets = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for shard in 0..hive_core::hive_auth::DISCOVERY_SHARDS {
            let public = keypair(&hive_core::hive_auth::shard_seed(&seed, shard)).public_key();
            handles.push(scope.spawn(move || match relay_resolve(&public) {
                RelayLookup::Found(packet) => Some(packet),
                RelayLookup::Missing => None,
                RelayLookup::Unavailable => client()
                    .ok()
                    .and_then(|client| client.as_blocking().resolve_most_recent(&public)),
            }));
        }
        handles
            .into_iter()
            .filter_map(|handle| handle.join().ok().flatten())
            .collect::<Vec<_>>()
    });
    for packet in packets {
        for item in records_from_packet(&packet) {
            if !out.iter().any(|seen| seen.endpoint_id == item.endpoint_id) {
                let _ = write_local_presence(seed_hex, &record_line(&item));
                out.push(item);
            }
        }
    }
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

fn valid_endpoint_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (16..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

fn cache_bucket(seed_hex: &str) -> String {
    let mut input = b"hive-discovery-cache-v1:".to_vec();
    input.extend_from_slice(seed_hex.as_bytes());
    let digest = hive_core::crypto::sha256(&input);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_presence(body: &str) -> Option<HivePresence> {
    if let Some(rest) = body.strip_prefix("v1|") {
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() < 5 || !valid_endpoint_id(parts[0]) {
            return None;
        }
        return Some(HivePresence {
            endpoint_id: parts[0].to_string(),
            name: if parts[1].is_empty() {
                "Hive device".into()
            } else {
                parts[1].to_string()
            },
            kind: if parts[2].is_empty() {
                "phone".into()
            } else {
                parts[2].to_string()
            },
            salt_hex: parts[3].to_string(),
            public_key_hex: parts[4].to_string(),
            caps: parts.get(6).unwrap_or(&"").to_string(),
        });
    }
    let id = extract(body, "id")?;
    if !valid_endpoint_id(&id) {
        return None;
    }
    Some(HivePresence {
        endpoint_id: id,
        name: extract(body, "name").unwrap_or_else(|| "Hive device".into()),
        kind: extract(body, "kind").unwrap_or_else(|| "phone".into()),
        salt_hex: extract(body, "salt").unwrap_or_default(),
        public_key_hex: extract(body, "pub").unwrap_or_default(),
        caps: extract(body, "caps").unwrap_or_default(),
    })
}

const RELAYS: [&str; 2] = ["https://relay.pkarr.org", "https://pkarr.pubky.org"];

fn relay_publish(packet: &SignedPacket) -> Result<(), String> {
    let key = packet.public_key().to_z32();
    let body = packet.to_relay_payload();
    let mut last = "pkarr relay publish failed".to_string();
    for relay in RELAYS {
        match ureq::put(&format!("{relay}/{key}"))
            .timeout(Duration::from_secs(20))
            .send_bytes(body.as_ref())
        {
            Ok(_) => return Ok(()),
            Err(err) => last = err.to_string(),
        }
    }
    Err(last)
}

enum RelayLookup {
    Found(SignedPacket),
    Missing,
    Unavailable,
}

fn relay_resolve(public: &PublicKey) -> RelayLookup {
    let key = public.to_z32();
    let mut reached = false;
    for relay in RELAYS {
        match ureq::get(&format!("{relay}/{key}"))
            .timeout(Duration::from_secs(8))
            .call()
        {
            Ok(resp) => {
                reached = true;
                let mut body = Vec::new();
                if resp.into_reader().read_to_end(&mut body).is_err() {
                    continue;
                }
                if let Ok(packet) =
                    SignedPacket::from_relay_payload(public, &bytes::Bytes::from(body))
                {
                    return RelayLookup::Found(packet);
                }
            }
            Err(ureq::Error::Status(404, _)) => reached = true,
            Err(_) => {}
        }
    }
    if reached {
        RelayLookup::Missing
    } else {
        RelayLookup::Unavailable
    }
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

fn create_private_dir(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path).map_err(|e| e.to_string())
    }
}

fn write_local_presence(key: &str, body: &str) -> Result<(), String> {
    let Some(item) = parse_presence(body) else {
        return Err("invalid presence record".into());
    };
    if !valid_endpoint_id(&item.endpoint_id) {
        return Err("invalid endpoint id".into());
    }
    let root = discovery_dir();
    create_private_dir(&root)?;
    let dir = root.join(cache_bucket(key));
    create_private_dir(&dir)?;
    let path = dir.join(format!("{}.json", item.endpoint_id));
    if path.parent() != Some(dir.as_path()) {
        return Err("invalid presence cache path".into());
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| e.to_string())?;
        file.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&path, body).map_err(|e| e.to_string())
    }
}

fn read_local_presence(key: &str) -> Vec<HivePresence> {
    let dir = discovery_dir().join(cache_bucket(key));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_endpoint_ids() {
        assert!(parse_presence("v1|../../../../../../tmp/evil|x|phone|salt|pub|1|").is_none());
        assert!(parse_presence("v1|abc/def/ghi/jkl/mno|x|phone|salt|pub|1|").is_none());
        assert!(parse_presence("{\"id\":\"../../../../etc/passwd\"}").is_none());
    }

    #[test]
    fn cache_bucket_does_not_leak_raw_seed() {
        let secret_seed = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let bucket = cache_bucket(secret_seed);
        assert_ne!(bucket, secret_seed);
        assert!(!bucket.contains("0123456789abcdef"));
        assert_eq!(bucket.len(), 64);
    }

    #[test]
    fn write_local_presence_rejects_traversal_and_hashes_dir() {
        let dir = std::env::temp_dir().join(format!("hive-pres-test-{}", now_secs()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("HIVE_DISCOVERY_DIR", &dir);
        let secret_seed = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert!(write_local_presence(secret_seed, "v1|../../../../tmp/pwned|n|phone|s|p|1|").is_err());
        let valid = "v1|abcdef0123456789abcdef0123456789|phone|phone|0123456789abcdef|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|1|screen";
        write_local_presence(secret_seed, valid).unwrap();
        assert!(!dir.join(secret_seed).exists());
        assert_eq!(read_local_presence(secret_seed).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
        std::env::remove_var("HIVE_DISCOVERY_DIR");
    }
}

