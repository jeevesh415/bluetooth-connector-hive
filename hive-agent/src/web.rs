//! Local controller page for Windows, macOS, and Linux.
//! Bound to 127.0.0.1 so only this computer can open it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::phone::{iroh_net, save_hive, HiveRecord, PhonePlane};

static CODE: Mutex<String> = Mutex::new(String::new());
static SALT: Mutex<String> = Mutex::new(String::new());
static CONTROLLER_HIVE: Mutex<HiveRecord> = Mutex::new(HiveRecord {
    salt_hex: String::new(),
    public_hex: String::new(),
    topic: String::new(),
    bootstrap: String::new(),
    seed_hex: String::new(),
    bootstrap_seed_hex: String::new(),
});

pub fn controller_code() -> Option<String> {
    CODE.lock().ok().and_then(|g| {
        if g.len() >= 8 {
            Some(g.clone())
        } else {
            None
        }
    })
}

pub fn controller_salt() -> String {
    SALT.lock().ok().map(|g| g.clone()).unwrap_or_default()
}

pub fn start(plane: Arc<PhonePlane>) {
    thread::spawn(move || {
        let listener = match TcpListener::bind("127.0.0.1:47820") {
            Ok(l) => l,
            Err(err) => {
                eprintln!("[hive-agent] controller page failed to bind: {err}");
                return;
            }
        };
        println!("[hive-agent] controller page http://127.0.0.1:47820");
        open_browser();
        for incoming in listener.incoming().flatten() {
            let plane = Arc::clone(&plane);
            thread::spawn(move || {
                let _ = handle(incoming, plane);
            });
        }
    });
}

fn handle(mut stream: TcpStream, plane: Arc<PhonePlane>) -> Result<(), String> {
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    let mut buf = vec![0u8; 16 * 1024];
    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.split("\r\n");
    let start = lines.next().unwrap_or("");
    let mut parts = start.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    if !request_is_local(&req) {
        let payload = b"cross-origin request rejected";
        let header = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
        stream.write_all(payload).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let (status, ctype, payload) = route(method, path, body, &plane);
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    Ok(())
}

fn route(method: &str, path: &str, body: &str, plane: &PhonePlane) -> (&'static str, &'static str, Vec<u8>) {
    if method == "GET" && (path == "/" || path.starts_with("/index")) {
        return ("200 OK", "text/html; charset=utf-8", PAGE.as_bytes().to_vec());
    }
    if method == "GET" && path == "/api/status" {
        let unlocked = controller_code().is_some();
        let enrolled = plane.hive.lock().ok().map(|h| h.enrolled()).unwrap_or(false);
        let controlled = plane.remote_active.load(std::sync::atomic::Ordering::SeqCst);
        let json = format!(
            "{{\"unlocked\":{unlocked},\"enrolled\":{enrolled},\"controlled\":{controlled},\"name\":\"{}\"}}",
            escape(&plane.node_name)
        );
        return ("200 OK", "application/json", json.into_bytes());
    }
    if method == "POST" && path == "/api/unlock" {
        let code = json_field(body, "code");
        return json_result(unlock(plane, &code));
    }
    if method == "POST" && path == "/api/enroll-self" {
        let code = json_field(body, "code");
        return json_result(unlock(plane, &code).and_then(|_| {
            let mut hive = plane.hive.lock().ok().map(|h| h.clone()).unwrap_or_default();
            if !hive.enrolled() {
                hive = CONTROLLER_HIVE.lock().ok().map(|h| h.clone()).unwrap_or_default();
            }
            if hive.public_hex.len() != 64 {
                return Err("unlock or create the hive before enrolling".into());
            }
            save_hive(&hive);
            if let Ok(mut slot) = plane.hive.lock() {
                *slot = hive.clone();
            }
            if let Some(net) = iroh_net() {
                let _ = net.set_hive_public_key(&hive.public_hex);
                let presence = hive_net::HivePresence {
                    endpoint_id: net.endpoint_id(),
                    name: plane.node_name.clone(),
                    kind: if crate::phone::advertised_caps().contains("status") { "server".into() } else { "desktop".into() },
                    salt_hex: hive.salt_hex.clone(),
                    public_key_hex: hive.public_hex.clone(),
                    caps: crate::phone::advertised_caps(),
                };
                let _ = hive_net::publish_presence(&hive.seed_hex, &presence);
                let _ = hive_net::publish_presence(&hive.bootstrap_seed_hex, &presence);
            }
            Ok("enrolled".into())
        }));
    }
    if method == "POST" && path == "/api/create" {
        let code = json_field(body, "code");
        return json_result(create_hive(plane, &code));
    }
    if method == "POST" && path == "/api/lock" {
        if let Ok(mut code) = CODE.lock() {
            code.clear();
        }
        if let Some(net) = iroh_net() {
            net.clear_controller();
        }
        return json_result(Ok("locked".into()));
    }
    if method == "POST" && path == "/api/leave" {
        if let Ok(mut code) = CODE.lock() {
            code.clear();
        }
        save_hive(&HiveRecord::default());
        if let Ok(mut hive) = plane.hive.lock() {
            *hive = HiveRecord::default();
        }
        plane.allow_control.store(false, std::sync::atomic::Ordering::SeqCst);
        return json_result(Ok("left".into()));
    }
    if method == "POST" && path == "/api/disconnect" {
        plane.remote_active.store(false, std::sync::atomic::Ordering::SeqCst);
        plane.allow_control.store(false, std::sync::atomic::Ordering::SeqCst);
        return json_result(Ok("disconnected".into()));
    }
    if method == "POST" && path == "/api/allow" {
        plane.allow_control.store(true, std::sync::atomic::Ordering::SeqCst);
        return json_result(Ok("allowed".into()));
    }
    if method == "GET" && path == "/api/devices" {
        if controller_code().is_none() {
            return json_result(Err("unlock first".into()));
        }
        return json_result(list_devices(plane));
    }
    if method == "POST" && path == "/api/enroll" {
        if controller_code().is_none() {
            return json_result(Err("unlock first".into()));
        }
        let code = json_field(body, "code");
        return json_result(enroll_peer(plane, &code));
    }
    if method == "GET" && path.starts_with("/api/screen") {
        if controller_code().is_none() {
            return ("403 Forbidden", "text/plain", b"unlock first".to_vec());
        }
        let id = query(path, "id");
        return match screen_jpeg(&id, plane) {
            Ok(jpeg) => ("200 OK", "image/jpeg", jpeg),
            Err(err) => ("500 Internal Server Error", "text/plain", err.into_bytes()),
        };
    }
    if method == "POST" && path == "/api/input" {
        if controller_code().is_none() {
            return json_result(Err("unlock first".into()));
        }
        return json_result(send_input(body, plane));
    }
    if method == "GET" && path.starts_with("/api/status-device") {
        if controller_code().is_none() {
            return json_result(Err("unlock first".into()));
        }
        let id = query(path, "id");
        return json_result(device_status(&id, plane));
    }
    if method == "POST" && path == "/api/terminal" {
        if controller_code().is_none() {
            return json_result(Err("unlock first".into()));
        }
        return json_result(run_terminal(body, plane));
    }
    if method == "GET" && path.starts_with("/api/files") {
        if controller_code().is_none() {
            return json_result(Err("unlock first".into()));
        }
        let id = query(path, "id");
        return json_result(list_files(&id, plane));
    }
    ("404 Not Found", "text/plain", b"not found".to_vec())
}

fn json_result(result: Result<String, String>) -> (&'static str, &'static str, Vec<u8>) {
    match result {
        Ok(body) => ("200 OK", "application/json", format!("{{\"ok\":true,\"data\":{}}}", json_wrap(&body)).into_bytes()),
        Err(err) => (
            "400 Bad Request",
            "application/json",
            format!("{{\"ok\":false,\"error\":\"{}\"}}", escape(&err)).into_bytes(),
        ),
    }
}

fn json_wrap(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        trimmed.to_string()
    } else {
        format!("\"{}\"", escape(trimmed))
    }
}

fn unlock(plane: &PhonePlane, code: &str) -> Result<String, String> {
    if code.trim().chars().count() < 8 {
        return Err("hive code must be at least 8 characters".into());
    }
    let enrolled = plane.hive.lock().ok().map(|h| h.clone()).unwrap_or_default();
    if enrolled.enrolled() {
        let salt = hive_core::hive_auth::unhex(&enrolled.salt_hex)?;
        let public = hive_core::hive_auth::controller_public_key(code, &salt)?;
        if hive_core::hive_auth::hex(&public) != enrolled.public_hex {
            return Err("code does not match this hive".into());
        }
        remember(code, &enrolled.salt_hex);
        if let Some(net) = iroh_net() {
            let _ = net.cache_controller(code, &enrolled.salt_hex);
            let _ = net.set_hive_public_key(&enrolled.public_hex);
        }
        return Ok("unlocked".into());
    }
    let topic = hive_core::hive_auth::hex(&hive_core::hive_auth::bootstrap_seed(code)?);
    let found = hive_net::poll_presence(&topic)?;
    let salt_hex = found
        .iter()
        .find(|p| p.salt_hex.len() >= 16 && p.public_key_hex.len() == 64)
        .map(|p| (p.salt_hex.clone(), p.public_key_hex.clone()))
        .ok_or_else(|| "no hive found for this code yet".to_string())?;
    let salt = hive_core::hive_auth::unhex(&salt_hex.0)?;
    let public = hive_core::hive_auth::hex(&hive_core::hive_auth::controller_public_key(code, &salt)?);
    if public != salt_hex.1 {
        return Err("code does not match this hive".into());
    }
    let record = HiveRecord {
        salt_hex: salt_hex.0.clone(),
        public_hex: public,
        topic: hive_core::hive_auth::discovery_topic(code, &salt)?,
        bootstrap: hive_core::hive_auth::bootstrap_topic(code)?,
        seed_hex: hive_core::hive_auth::hex(&hive_core::hive_auth::discovery_seed(code, &salt)?),
        bootstrap_seed_hex: hive_core::hive_auth::hex(&hive_core::hive_auth::bootstrap_seed(code)?),
    };
    if let Ok(mut slot) = CONTROLLER_HIVE.lock() {
        *slot = record;
    }
    remember(code, &salt_hex.0);
    if let Some(net) = iroh_net() {
        let _ = net.cache_controller(code, &salt_hex.0);
    }
    Ok("unlocked".into())
}

fn create_hive(plane: &PhonePlane, code: &str) -> Result<String, String> {
    if code.trim().chars().count() < 8 {
        return Err("hive code must be at least 8 characters".into());
    }
    let salt = hive_core::crypto::random_bytes_32().map_err(|_| "rng")?;
    let salt = &salt[..16];
    let public = hive_core::hive_auth::controller_public_key(code, salt)?;
    let record = HiveRecord {
        salt_hex: hive_core::hive_auth::hex(salt),
        public_hex: hive_core::hive_auth::hex(&public),
        topic: hive_core::hive_auth::discovery_topic(code, salt)?,
        bootstrap: hive_core::hive_auth::bootstrap_topic(code)?,
        seed_hex: hive_core::hive_auth::hex(&hive_core::hive_auth::discovery_seed(code, salt)?),
        bootstrap_seed_hex: hive_core::hive_auth::hex(&hive_core::hive_auth::bootstrap_seed(code)?),
    };
    save_hive(&record);
    if let Some(net) = iroh_net() {
        let presence = hive_net::HivePresence {
            endpoint_id: net.endpoint_id(),
            name: plane.node_name.clone(),
            kind: if crate::phone::advertised_caps().contains("status") { "server".into() } else { "desktop".into() },
            salt_hex: record.salt_hex.clone(),
            public_key_hex: record.public_hex.clone(),
            caps: crate::phone::advertised_caps(),
        };
        let _ = hive_net::publish_presence(&record.seed_hex, &presence);
        let _ = hive_net::publish_presence(&record.bootstrap_seed_hex, &presence);
    }
    if let Ok(mut hive) = plane.hive.lock() {
        *hive = record.clone();
    }
    remember(code, &record.salt_hex);
    if let Some(net) = iroh_net() {
        let _ = net.cache_controller(code, &record.salt_hex);
        let _ = net.set_hive_public_key(&record.public_hex);
    }
    Ok("created".into())
}

fn remember(code: &str, salt: &str) {
    if let Ok(mut slot) = CODE.lock() {
        *slot = code.trim().to_string();
    }
    if let Ok(mut slot) = SALT.lock() {
        *slot = salt.to_string();
    }
}

fn list_devices(plane: &PhonePlane) -> Result<String, String> {
    let mut hive = plane.hive.lock().ok().map(|h| h.clone()).unwrap_or_default();
    if !hive.enrolled() {
        hive = CONTROLLER_HIVE.lock().ok().map(|h| h.clone()).unwrap_or_default();
    }
    let mut items = hive_net::poll_presence(&hive.seed_hex).unwrap_or_default();
    if items.is_empty() {
        items = hive_net::poll_presence(&hive.bootstrap_seed_hex).unwrap_or_default();
    }
    let self_id = iroh_net().map(|n| n.endpoint_id()).unwrap_or_default();
    let mut json = String::from("[");
    let mut first = true;
    for item in items {
        if item.endpoint_id == self_id {
            continue;
        }
        if !first {
            json.push(',');
        }
        first = false;
        json.push_str(&format!(
            "{{\"id\":\"{}\",\"name\":\"{}\",\"kind\":\"{}\",\"caps\":\"{}\"}}",
            escape(&item.endpoint_id),
            escape(&item.name),
            escape(&item.kind),
            escape(&item.caps)
        ));
        if let Some(net) = iroh_net() {
            let _ = net.prove_peer(&item.endpoint_id);
        }
    }
    json.push(']');
    Ok(json)
}

fn enroll_peer(_plane: &PhonePlane, _pair_code: &str) -> Result<String, String> {
    Err("enroll each device by entering the hive code directly on that device".into())
}

fn screen_jpeg(peer_id: &str, plane: &PhonePlane) -> Result<Vec<u8>, String> {
    let net = iroh_net().ok_or("internet transport is not ready")?;
    let _ = prove_and_ready(&net, peer_id, plane);
    net.start_screen_stream(peer_id)?;
    for _ in 0..25 {
        if let Some(frame) = net.latest_screen_frame() {
            if !frame.is_empty() {
                return Ok(frame);
            }
        }
        thread::sleep(Duration::from_millis(120));
    }
    Err("no screen frame yet".into())
}

fn send_input(body: &str, plane: &PhonePlane) -> Result<String, String> {
    let id = json_field(body, "id");
    let net = iroh_net().ok_or("internet transport is not ready")?;
    let session = prove_and_ready(&net, &id, plane)?;
    let kind = json_field(body, "type");
    let payload = if kind == "back" || kind == "home" {
        format!(
            "{{\"capability\":\"remote.control\",\"operation\":\"input\",\"requestId\":\"web\",\"arguments\":{{\"type\":\"{kind}\"}}}}"
        )
    } else if kind == "text" {
        format!(
            "{{\"capability\":\"remote.control\",\"operation\":\"input\",\"requestId\":\"web\",\"arguments\":{{\"type\":\"text\",\"text\":\"{}\"}}}}",
            escape(&json_field(body, "text"))
        )
    } else {
        format!(
            "{{\"capability\":\"remote.control\",\"operation\":\"input\",\"requestId\":\"web\",\"arguments\":{{\"type\":\"tap\",\"button\":\"left\",\"x\":{},\"y\":{}}}}}",
            json_field(body, "x"),
            json_field(body, "y")
        )
    };
    let frame = format!("{{\"v\":1,\"type\":\"COMMAND\",\"seq\":9,\"ts\":1,\"payload\":{payload}}}");
    write_session(&net, session, &frame)?;
    Ok("sent".into())
}

fn device_status(peer_id: &str, plane: &PhonePlane) -> Result<String, String> {
    let net = iroh_net().ok_or("internet transport is not ready")?;
    let session = prove_and_ready(&net, peer_id, plane)?;
    write_session(
        &net,
        session,
        r#"{"v":1,"type":"COMMAND","seq":6,"ts":1,"payload":{"capability":"device.state","operation":"get","requestId":"status"}}"#,
    )?;
    for _ in 0..20 {
        let reply = read_session(&net, session).unwrap_or_default();
        if reply.contains("RESULT") {
            return Ok(reply);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("server status timed out".into())
}

fn run_terminal(body: &str, plane: &PhonePlane) -> Result<String, String> {
    let id = json_field(body, "id");
    let text = json_field(body, "text");
    let net = iroh_net().ok_or("internet transport is not ready")?;
    net.prove_peer(&id)?;
    net.open_terminal(&id)?;
    let mut line = text;
    if !line.ends_with('\n') {
        line.push('\n');
    }
    net.terminal_write(line.as_bytes())?;
    let mut out = String::new();
    let mut idle_ticks = 0u32;
    for _ in 0..30 {
        let mut got_any = false;
        while let Some(chunk) = net.terminal_read() {
            got_any = true;
            out.push_str(&String::from_utf8_lossy(&chunk));
            if out.len() >= 64 * 1024 {
                break;
            }
        }
        if out.len() >= 64 * 1024 {
            break;
        }
        if got_any {
            idle_ticks = 0;
        } else if !out.is_empty() {
            idle_ticks += 1;
            if idle_ticks >= 4 {
                break;
            }
        }
        thread::sleep(Duration::from_millis(80));
    }
    let _ = plane;
    Ok(out)
}

fn list_files(peer_id: &str, plane: &PhonePlane) -> Result<String, String> {
    let net = iroh_net().ok_or("internet transport is not ready")?;
    let session = prove_and_ready(&net, peer_id, plane)?;
    write_session(
        &net,
        session,
        r#"{"v":1,"type":"COMMAND","seq":4,"ts":1,"payload":{"capability":"files.manage","operation":"list","requestId":"files"}}"#,
    )?;
    for _ in 0..20 {
        let reply = read_session(&net, session).unwrap_or_default();
        if reply.contains("RESULT") || reply.contains("files") {
            return Ok(reply);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("remote file list timed out".into())
}

fn prove_and_ready(net: &hive_net::HiveNet, peer_id: &str, plane: &PhonePlane) -> Result<u64, String> {
    net.prove_peer(peer_id)?;
    let session = net.connect_control(peer_id)?;
    let hello = read_session(net, session)?;
    if hello.contains("ephKey") {
        return android_handshake(net, session, peer_id, plane, &hello);
    }
    let remote_key = b64_decode_local(&json_field(&hello, "identityKey")).unwrap_or_default();
    let remote_nonce = b64_decode_local(&json_field(&hello, "authNonce")).unwrap_or_default();
    let local_nonce = hive_core::crypto::random_bytes_32().map_err(|_| "rng")?;
    let local_hello = format!(
        "{{\"v\":1,\"type\":\"HELLO\",\"seq\":1,\"ts\":1,\"payload\":{{\"identityKey\":\"{}\",\"authNonce\":\"{}\",\"hiveId\":\"{}\"}}}}",
        b64_local(plane.public_spki()),
        b64_local(&local_nonce),
        plane.hive_id
    );
    write_session(net, session, &local_hello)?;
    if !remote_key.is_empty() && !remote_nonce.is_empty() {
        let transcript = auth_transcript(plane.public_spki(), &local_nonce, &remote_key, &remote_nonce);
        let signature = plane.sign_bytes(&transcript);
        let auth = format!(
            "{{\"v\":1,\"type\":\"AUTH\",\"seq\":2,\"ts\":1,\"payload\":{{\"identityKey\":\"{}\",\"signature\":\"{}\"}}}}",
            b64_local(plane.public_spki()),
            b64_local(&signature)
        );
        write_session(net, session, &auth)?;
        let mut remote_auth_verified = false;
        let mut challenge_sent = false;
        for _ in 0..12 {
            let frame = read_session(net, session).unwrap_or_default();
            if frame.contains("\"AUTH\"") && !frame.contains("AUTH_OK") {
                let remote_sig = b64_decode_local(&json_field(&frame, "signature")).unwrap_or_default();
                verify_p256_der(&remote_key, &transcript, &remote_sig)?;
                remote_auth_verified = true;
                let ok = format!(
                    "{{\"v\":1,\"type\":\"AUTH_OK\",\"seq\":3,\"ts\":1,\"payload\":{{\"fingerprint\":\"{}\"}}}}",
                    android_fingerprint(plane.public_spki())
                );
                write_session(net, session, &ok)?;
            } else if frame.contains("HIVE_CHALLENGE") {
                if !remote_auth_verified {
                    return Err("peer sent HIVE_CHALLENGE before AUTH".into());
                }
                if let Some(code) = controller_code() {
                    let nonce = json_field(&frame, "nonce");
                    let salt = hive_core::hive_auth::unhex(&controller_salt())?;
                    let nonce_bytes = hive_core::hive_auth::unhex(&nonce)?;
                    let controller = net.endpoint_id();
                    let sig = hive_core::hive_auth::sign_challenge(
                        &code,
                        &salt,
                        &nonce_bytes,
                        peer_id,
                        &controller,
                    )?;
                    let proof = format!(
                        "{{\"v\":1,\"type\":\"HIVE_PROOF\",\"seq\":5,\"ts\":1,\"payload\":{{\"sig\":\"{}\",\"controller\":\"{}\",\"node\":\"{}\"}}}}",
                        hive_core::hive_auth::hex(&sig),
                        controller,
                        peer_id
                    );
                    write_session(net, session, &proof)?;
                    challenge_sent = true;
                    break;
                }
            } else if frame.contains("AUTH_OK") || frame.contains("CAPABILITIES") {
                if remote_auth_verified && controller_code().is_none() {
                    break;
                }
            }
        }
        if !remote_auth_verified {
            return Err("peer did not verify AUTH".into());
        }
        let _ = challenge_sent;
    }
    Ok(session)
}

fn read_session(net: &hive_net::HiveNet, session: u64) -> Result<String, String> {
    let chunk = net.session_read(session, 64 * 1024)?;
    if chunk.len() < 4 {
        return Ok(String::new());
    }
    let len = u32::from_be_bytes(chunk[..4].try_into().unwrap()) as usize;
    if chunk.len() >= 4 + len {
        String::from_utf8(chunk[4..4 + len].to_vec()).map_err(|e| e.to_string())
    } else {
        String::from_utf8(chunk).map_err(|e| e.to_string())
    }
}

fn write_session(net: &hive_net::HiveNet, session: u64, json: &str) -> Result<(), String> {
    let mut bytes = (json.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(json.as_bytes());
    net.session_write(session, &bytes)
}

fn json_field(body: &str, key: &str) -> String {
    let pat = format!("\"{key}\"");
    let Some(idx) = body.find(&pat) else {
        return String::new();
    };
    let rest = &body[idx + pat.len()..];
    let Some(colon) = rest.find(':') else {
        return String::new();
    };
    let value = rest[colon + 1..].trim();
    if let Some(stripped) = value.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("").to_string()
    } else {
        value
            .split(|c: char| c == ',' || c == '}' || c == ' ')
            .next()
            .unwrap_or("")
            .to_string()
    }
}

fn query(path: &str, key: &str) -> String {
    let Some(q) = path.split('?').nth(1) else {
        return String::new();
    };
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        if it.next() == Some(key) {
            return it.next().unwrap_or("").to_string();
        }
    }
    String::new()
}

fn request_is_local(req: &str) -> bool {
    let mut host_ok = false;
    for line in req.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(host) = lower.strip_prefix("host:") {
            let host = host.trim();
            host_ok = host == "127.0.0.1:47820" || host == "localhost:47820";
        }
        if let Some(origin) = lower.strip_prefix("origin:") {
            let origin = origin.trim();
            if origin != "http://127.0.0.1:47820" && origin != "http://localhost:47820" {
                return false;
            }
        }
        if let Some(site) = lower.strip_prefix("sec-fetch-site:") {
            let site = site.trim();
            if site == "cross-site" {
                return false;
            }
        }
    }
    host_ok
}

fn open_browser() {
    let url = "http://127.0.0.1:47820";
    let _ = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(target_os = "windows") {
        std::process::Command::new("cmd").args(["/C", "start", url]).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
}

fn b64_local(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode_local(text: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = text.bytes().filter(|b| *b != b'=' && !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            n |= (val(*b).ok_or("bad base64")? as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 { out.push((n >> 8) as u8); }
        if chunk.len() > 3 { out.push(n as u8); }
    }
    Ok(out)
}

fn auth_transcript(local_key: &[u8], local_nonce: &[u8], remote_key: &[u8], remote_nonce: &[u8]) -> Vec<u8> {
    let (k1, n1, k2, n2) = if local_key < remote_key {
        (local_key, local_nonce, remote_key, remote_nonce)
    } else {
        (remote_key, remote_nonce, local_key, local_nonce)
    };
    let mut out = Vec::new();
    out.extend_from_slice(&(10u16).to_be_bytes());
    out.extend_from_slice(b"BCL-AUTH-1");
    for (key, nonce) in [(k1, n1), (k2, n2)] {
        out.extend_from_slice(&(key.len() as u32).to_be_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
        out.extend_from_slice(nonce);
    }
    out
}

fn android_handshake(
    net: &hive_net::HiveNet,
    session: u64,
    peer_id: &str,
    plane: &PhonePlane,
    hello: &str,
) -> Result<u64, String> {
    let remote_key = b64_decode_local(&json_field(hello, "identityKey")).unwrap_or_default();
    let remote_nonce = b64_decode_local(&json_field(hello, "authNonce")).unwrap_or_default();
    let remote_eph = b64_decode_local(&json_field(hello, "ephKey")).unwrap_or_default();
    let local_nonce = hive_core::crypto::random_bytes_32().map_err(|_| "rng")?;
    let eph = p256::SecretKey::random(&mut rand_core::OsRng);
    let local_eph = p256::pkcs8::EncodePublicKey::to_public_key_der(&eph.public_key())
        .map_err(|e| e.to_string())?
        .as_bytes()
        .to_vec();
    let local_hello = format!(
        "{{\"v\":1,\"type\":\"HELLO\",\"seq\":1,\"ts\":1,\"payload\":{{\"identityKey\":\"{}\",\"authNonce\":\"{}\",\"ephKey\":\"{}\",\"hiveId\":\"{}\"}}}}",
        b64_local(plane.public_spki()),
        b64_local(&local_nonce),
        b64_local(&local_eph),
        plane.hive_id
    );
    write_session(net, session, &local_hello)?;
    let transcript = android_transcript(
        &remote_key,
        &remote_nonce,
        &remote_eph,
        plane.public_spki(),
        &local_nonce,
        &local_eph,
    );
    for _ in 0..12 {
        let frame = read_session(net, session).unwrap_or_default();
        if frame.contains("\"AUTH\"") && !frame.contains("AUTH_OK") {
            let signature = b64_decode_local(&json_field(&frame, "signature")).unwrap_or_default();
            verify_p256_der(&remote_key, &transcript, &signature)?;
            let sig = plane.sign_bytes(&transcript);
            let auth = format!(
                "{{\"v\":1,\"type\":\"AUTH\",\"seq\":2,\"ts\":1,\"payload\":{{\"identityKey\":\"{}\",\"signature\":\"{}\"}}}}",
                b64_local(plane.public_spki()),
                b64_local(&sig)
            );
            write_session(net, session, &auth)?;
            let fingerprint = android_fingerprint(plane.public_spki());
            let ok = format!(
                "{{\"v\":1,\"type\":\"AUTH_OK\",\"seq\":3,\"ts\":1,\"payload\":{{\"fingerprint\":\"{fingerprint}\"}}}}"
            );
            write_session(net, session, &ok)?;
        } else if frame.contains("HIVE_CHALLENGE") {
            if let Some(code) = controller_code() {
                let nonce = json_field(&frame, "nonce");
                let salt = hive_core::hive_auth::unhex(&controller_salt())?;
                let nonce_bytes = hive_core::hive_auth::unhex(&nonce)?;
                let controller = net.endpoint_id();
                let sig = hive_core::hive_auth::sign_challenge(
                    &code,
                    &salt,
                    &nonce_bytes,
                    peer_id,
                    &controller,
                )?;
                let proof = format!(
                    "{{\"v\":1,\"type\":\"HIVE_PROOF\",\"seq\":5,\"ts\":1,\"payload\":{{\"sig\":\"{}\",\"controller\":\"{}\",\"node\":\"{}\"}}}}",
                    hive_core::hive_auth::hex(&sig),
                    controller,
                    peer_id
                );
                write_session(net, session, &proof)?;
                return Ok(session);
            }
        }
    }
    Ok(session)
}

fn android_transcript(
    key_a: &[u8],
    nonce_a: &[u8],
    eph_a: &[u8],
    key_b: &[u8],
    nonce_b: &[u8],
    eph_b: &[u8],
) -> Vec<u8> {
    let first = key_a < key_b;
    let (k1, n1, e1, k2, n2, e2) = if first {
        (key_a, nonce_a, eph_a, key_b, nonce_b, eph_b)
    } else {
        (key_b, nonce_b, eph_b, key_a, nonce_a, eph_a)
    };
    let mut out = Vec::new();
    out.extend_from_slice(&(10u16).to_be_bytes());
    out.extend_from_slice(b"BCL-AUTH-2");
    for (key, nonce, eph) in [(k1, n1, e1), (k2, n2, e2)] {
        out.extend_from_slice(&(key.len() as u32).to_be_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&(eph.len() as u32).to_be_bytes());
        out.extend_from_slice(eph);
    }
    out
}

fn android_fingerprint(spki: &[u8]) -> String {
    hive_core::hive_auth::hex(&hive_core::crypto::sha256(spki))
}

fn verify_p256_der(spki: &[u8], transcript: &[u8], signature: &[u8]) -> Result<(), String> {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_der(spki).map_err(|e| e.to_string())?;
    let sig = Signature::from_der(signature).map_err(|e| e.to_string())?;
    key.verify(transcript, &sig).map_err(|e| e.to_string())
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

const PAGE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hive Controller</title>
<style>
body{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
card,section{display:block;background:#1e293b;border-radius:16px;padding:16px;margin:12px 0}
button,input{font-size:16px;padding:10px 12px;border-radius:10px;border:0;margin:4px}
button{background:#38bdf8;color:#082f49;cursor:pointer}
img{max-width:100%;background:#020617;border-radius:12px}
.muted{color:#94a3b8}
</style>
</head>
<body>
<h1>Hive Controller</h1>
<p class="muted">Enter the hive code on this computer to control enrolled devices. The code stays on this computer.</p>
<section>
<input id="code" type="password" placeholder="Hive code (min 8 characters)">
<button onclick="post('/api/unlock')">Unlock</button>
<button onclick="post('/api/create')">Create hive</button>
<button onclick="post('/api/enroll-self')">Enroll this computer</button>
<button onclick="post('/api/lock')">Lock</button>
<button onclick="post('/api/leave')">Leave hive</button>
<button onclick="post('/api/disconnect')">Disconnect control</button>
<p id="statusLine" class="muted">Loading…</p>
</section>
<section>
<h2>Devices</h2>
<button onclick="refresh()">Refresh</button>
<div id="devices"></div>
</section>
<section>
<h2>Enroll a device</h2>
<input id="pair" placeholder="Pairing code shown on the other device">
<button onclick="enroll()">Enroll</button>
</section>
<section>
<h2>Screen</h2>
<img id="screenView" alt="Select a device to view its screen" style="display:none">
<input id="text" placeholder="Type on the remote device">
<button onclick="sendText()">Send text</button>
<button onclick="sendKey('back')">Back</button>
<button onclick="sendKey('home')">Home</button>
</section>
<section>
<h2>Server</h2>
<pre id="server" class="muted">Select a server for status and terminal.</pre>
<input id="term" placeholder="Terminal command">
<button onclick="sendTerm()">Run</button>
</section>
<section>
<h2>Files</h2>
<pre id="files" class="muted">Select a device to list files.</pre>
</section>
<script>
const statusLine = document.getElementById('statusLine');
const code = document.getElementById('code');
const devices = document.getElementById('devices');
const screenView = document.getElementById('screenView');
const files = document.getElementById('files');
const text = document.getElementById('text');
const pair = document.getElementById('pair');
let current = '';
let holdError = false;
async function post(path, body){
  const res = await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body||{code:code.value})});
  const data = await res.json();
  if(!data.ok){
    holdError = true;
    statusLine.textContent = data.error;
    return;
  }
  holdError = false;
  await refreshStatus();
}
async function refreshStatus(){
  if(holdError) return;
  const s = await (await fetch('/api/status')).json();
  statusLine.textContent = (s.unlocked?'Controller unlocked':'Node mode') + (s.enrolled?' • enrolled':'') + (s.controlled?' • REMOTE CONTROL ACTIVE':'');
}
async function refresh(){
  const res = await fetch('/api/devices');
  const data = await res.json();
  devices.innerHTML = '';
  if(!data.ok){ holdError = true; statusLine.textContent = data.error; return; }
  (data.data||[]).forEach(d=>{
    const b=document.createElement('button');
    b.textContent = d.name + ' • ' + d.kind + (d.caps ? ' • ' + d.caps : '');
    b.onclick=()=>select(d.id, d.kind, d.caps||'');
    devices.appendChild(b);
  });
}
let currentKind = '';
function select(id, kind, caps){
  current=id;
  currentKind = kind || '';
  const server = kind === 'server' || (caps||'').includes('status');
  screenView.style.display = server ? 'none' : 'block';
  if(!server) screenView.src='/api/screen?id='+encodeURIComponent(id)+'&t='+Date.now();
  fetch('/api/files?id='+encodeURIComponent(id)).then(r=>r.json()).then(d=>{files.textContent=JSON.stringify(d.data||d,null,2)});
  if(server) fetch('/api/status-device?id='+encodeURIComponent(id)).then(r=>r.json()).then(d=>{document.getElementById('server').textContent=JSON.stringify(d.data||d,null,2)});
}
function sendKey(key){ if(current) post('/api/input',{id:current,type:key}); }
function sendTerm(){
  if(!current) return;
  fetch('/api/terminal',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:current,text:document.getElementById('term').value})})
    .then(r=>r.json()).then(d=>{document.getElementById('server').textContent=(d.data||d.error||'');});
}
screenView.onclick = (e)=>{
  if(!current) return;
  const r=screenView.getBoundingClientRect();
  post('/api/input',{id:current,type:'tap',x:((e.clientX-r.left)/r.width).toFixed(3),y:((e.clientY-r.top)/r.height).toFixed(3)});
};
function sendText(){ if(current) post('/api/input',{id:current,type:'text',text:text.value}); }
function enroll(){ post('/api/enroll',{code:pair.value}); }
setInterval(()=>{ if(current) screenView.src='/api/screen?id='+encodeURIComponent(current)+'&t='+Date.now(); refreshStatus(); }, 1500);
refreshStatus();
</script>
</body>
</html>
"##;
