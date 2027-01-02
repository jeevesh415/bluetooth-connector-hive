//! Android JSON control plane, internet overlay, pairing, and desktop actions.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hive_core::crypto::{hmac_sha256, random_bytes_32};
use hive_core::identity::format_device_id;
use hive_core::internet::{
    overlay_hello_mac, overlay_session_key, pairing_topic, JSON_CONTROL_PORT, OVERLAY_MAGIC,
};
use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding};
use rand_core::OsRng;

const OVERLAY_PORT: u16 = 47826;
const MAX_FRAME: usize = 64 * 1024;

pub struct PhonePlane {
    pub hive_id: String,
    pub node_name: String,
    signing: SigningKey,
    public_spki: Vec<u8>,
    pairs: Arc<Mutex<HashMap<String, PairRecord>>>,
    pub remote_active: Arc<AtomicBool>,
    pub allow_control: Arc<AtomicBool>,
    pub hive: Arc<Mutex<HiveRecord>>,
    proof_limiter: Arc<Mutex<HashMap<String, hive_core::hive_auth::AttemptLimiter>>>,
}

#[derive(Clone, Default)]
pub struct HiveRecord {
    pub salt_hex: String,
    pub public_hex: String,
    pub topic: String,
    pub bootstrap: String,
    pub seed_hex: String,
    pub bootstrap_seed_hex: String,
}

impl HiveRecord {
    pub fn enrolled(&self) -> bool {
        self.salt_hex.len() >= 16 && self.public_hex.len() == 64
    }
}

#[derive(Clone)]
struct PairRecord {
    name: String,
    secret: [u8; 32],
}

impl PhonePlane {
    pub fn public_spki(&self) -> &[u8] {
        &self.public_spki
    }

    pub fn sign_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        let sig: Signature = self.signing.sign(bytes);
        sig.to_der().as_bytes().to_vec()
    }

    pub fn start(node_name: String, bind_host: &str) -> Result<Arc<Self>, String> {
        let signing = load_or_create_identity()?;
        let public_spki = signing
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| e.to_string())?
            .as_bytes()
            .to_vec();
        let hive_id = format_device_id(&format!("desktop-{}", node_name));
        let plane = Arc::new(Self {
            hive_id,
            node_name,
            signing,
            public_spki,
            pairs: Arc::new(Mutex::new(load_pairs())),
            remote_active: Arc::new(AtomicBool::new(false)),
            allow_control: Arc::new(AtomicBool::new(true)),
            hive: Arc::new(Mutex::new(load_hive())),
            proof_limiter: Arc::new(Mutex::new(HashMap::new())),
        });
        let lan = bind_host == "0.0.0.0" || std::env::var("HIVE_LAN").ok().as_deref() == Some("1");
        if lan {
            let json_bind = format!("{bind_host}:{JSON_CONTROL_PORT}");
            spawn_listener(Arc::clone(&plane), json_bind, false);
        }
        spawn_iroh(Arc::clone(&plane));
        spawn_console(Arc::clone(&plane));
        crate::web::start(Arc::clone(&plane));
        println!(
            "[hive-agent] internet-first iroh control, hive id {}",
            plane.hive_id
        );
        println!("[hive-agent] Open http://127.0.0.1:47820 to control hive devices from this computer.");
        println!("[hive-agent] Type 'disconnect' to drop remote control, 'leave' to leave the hive.");
        Ok(plane)
    }
}

fn spawn_listener(plane: Arc<PhonePlane>, bind: String, overlay: bool) {
    thread::spawn(move || {
        let listener = match TcpListener::bind(&bind) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("[hive-agent] bind {bind} failed: {err}");
                return;
            }
        };
        for incoming in listener.incoming() {
            if let Ok(stream) = incoming {
                let plane = Arc::clone(&plane);
                thread::spawn(move || {
                    let _ = handle_phone_client(stream, plane, overlay);
                });
            }
        }
    });
}

fn handle_phone_client(
    mut stream: TcpStream,
    plane: Arc<PhonePlane>,
    overlay: bool,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok();
    let (mut reader, mut writer): (Box<dyn Read + Send>, Box<dyn Write + Send>) = if overlay {
        let (r, w) = overlay_handshake(&mut stream, &plane)?;
        (Box::new(r), Box::new(w))
    } else {
        (
            Box::new(stream.try_clone().map_err(|e| e.to_string())?),
            Box::new(stream),
        )
    };
    let _ = writer.flush();
    run_json_session(&mut reader, &mut writer, plane, "", overlay)
}

fn overlay_handshake(
    stream: &mut TcpStream,
    plane: &PhonePlane,
) -> Result<(OverlayReader, OverlayWriter), String> {
    stream.write_all(OVERLAY_MAGIC).map_err(|e| e.to_string())?;
    let mut magic = [0u8; 7];
    stream.read_exact(&mut magic).map_err(|e| e.to_string())?;
    if magic != *OVERLAY_MAGIC {
        return Err("bad overlay magic".into());
    }
    let local_nonce = random_bytes_32().map_err(|_| "rng")?[..16].to_vec();
    let hello = format!(
        "{{\"t\":\"hello\",\"id\":\"{}\",\"nonce\":\"{}\"}}",
        plane.hive_id,
        b64(&local_nonce)
    );
    write_plain(stream, hello.as_bytes())?;
    let peer_hello = read_plain(stream)?;
    let peer_txt = String::from_utf8_lossy(&peer_hello);
    let remote_id = json_str(&peer_txt, "id").ok_or("missing overlay id")?;
    let remote_nonce = b64_decode(&json_str(&peer_txt, "nonce").ok_or("missing nonce")?)?;
    let secret = plane
        .pairs
        .lock()
        .ok()
        .and_then(|g| g.get(&remote_id).map(|p| p.secret))
        .ok_or_else(|| format!("unpaired internet peer {remote_id}"))?;
    let mac = overlay_hello_mac(&secret, &plane.hive_id, &local_nonce);
    write_plain(
        stream,
        format!("{{\"t\":\"mac\",\"mac\":\"{}\"}}", b64(&mac)).as_bytes(),
    )?;
    let peer_mac_raw = read_plain(stream)?;
    let peer_mac_txt = String::from_utf8_lossy(&peer_mac_raw);
    let peer_mac = b64_decode(&json_str(&peer_mac_txt, "mac").ok_or("missing mac")?)?;
    let expected = overlay_hello_mac(&secret, &remote_id, &remote_nonce);
    if peer_mac != expected {
        return Err("overlay mac mismatch".into());
    }
    let key = overlay_session_key(&secret, &local_nonce, &remote_nonce);
    Ok((
        OverlayReader {
            inner: stream.try_clone().map_err(|e| e.to_string())?,
            key,
            buf: Vec::new(),
            pos: 0,
        },
        OverlayWriter {
            inner: stream.try_clone().map_err(|e| e.to_string())?,
            key,
        },
    ))
}

struct OverlayReader {
    inner: TcpStream,
    key: [u8; 32],
    buf: Vec<u8>,
    pos: usize,
}
struct OverlayWriter {
    inner: TcpStream,
    key: [u8; 32],
}

impl Read for OverlayReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.buf.len() {
            let rec = read_plain(&mut self.inner)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            let cipher = Aes256Gcm::new_from_slice(&self.key).unwrap();
            if rec.len() < 12 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "short"));
            }
            let nonce = Nonce::from_slice(&rec[..12]);
            self.buf = cipher
                .decrypt(nonce, &rec[12..])
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "decrypt"))?;
            self.pos = 0;
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for OverlayWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).unwrap();
        let iv = getrandom_12()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let nonce = Nonce::from_slice(&iv);
        let ct = cipher
            .encrypt(nonce, buf)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "encrypt"))?;
        let mut rec = iv.to_vec();
        rec.extend_from_slice(&ct);
        write_plain(&mut self.inner, &rec)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn run_json_session(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    plane: Arc<PhonePlane>,
    peer_id: &str,
    paired_transport: bool,
) -> Result<(), String> {
    let local_nonce = random_bytes_32().map_err(|_| "rng")?;
    let hello = json_frame(
        "HELLO",
        1,
        &format!(
            "{{\"role\":\"peer\",\"transport\":\"tcp-ip\",\"device\":\"{}\",\"hiveId\":\"{}\",\"identityKey\":\"{}\",\"authNonce\":\"{}\"}}",
            escape(&plane.node_name),
            plane.hive_id,
            b64(&plane.public_spki),
            b64(&local_nonce)
        ),
    );
    write_json(writer, &hello)?;

    let mut seq = 1u64;
    let mut remote_key: Option<Vec<u8>> = None;
    let mut remote_nonce: Option<Vec<u8>> = None;
    let mut remote_auth_verified = false;
    let mut authenticated = false;
    let mut hive_proved = false;
    let mut challenge_nonce = String::new();
    let mut remote_id = String::new();
    let limiter_key = if peer_id.is_empty() {
        "direct".to_string()
    } else {
        peer_id.to_string()
    };

    loop {
        let frame = read_json(reader)?;
        let typ = json_str(&frame, "type").unwrap_or_default();
        if typ == "HELLO" {
            remote_key = Some(b64_decode(
                &json_str(&frame, "identityKey").ok_or("HELLO missing identity")?,
            )?);
            remote_nonce = Some(b64_decode(
                &json_str(&frame, "authNonce").ok_or("HELLO missing nonce")?,
            )?);
            remote_id = json_str(&frame, "hiveId").unwrap_or_else(|| "phone".into());
            let transcript = transcript(
                &plane.public_spki,
                &local_nonce,
                remote_key.as_ref().unwrap(),
                remote_nonce.as_ref().unwrap(),
            )?;
            let sig: Signature = plane.signing.sign(&transcript);
            seq += 1;
            write_json(
                writer,
                &json_frame(
                    "AUTH",
                    seq,
                    &format!(
                        "{{\"identityKey\":\"{}\",\"signature\":\"{}\"}}",
                        b64(&plane.public_spki),
                        b64(sig.to_der().as_bytes())
                    ),
                ),
            )?;
        } else if typ == "AUTH" {
            let presented = b64_decode(&json_str(&frame, "identityKey").unwrap_or_default())?;
            let signature = b64_decode(&json_str(&frame, "signature").unwrap_or_default())?;
            let remote_key = remote_key.clone().ok_or("AUTH before HELLO")?;
            if presented != remote_key {
                return Err("AUTH identity mismatch".into());
            }
            let transcript = transcript(
                &plane.public_spki,
                &local_nonce,
                &remote_key,
                remote_nonce.as_ref().ok_or("nonce")?,
            )?;
            verify_p256(&presented, &transcript, &signature)?;
            remote_auth_verified = true;
            seq += 1;
            write_json(
                writer,
                &json_frame(
                    "AUTH_OK",
                    seq,
                    &format!(
                        "{{\"fingerprint\":\"{}\"}}",
                        hex(&hive_core::crypto::sha256(&plane.public_spki))
                    ),
                ),
            )?;
        } else if typ == "AUTH_OK" {
            if !remote_auth_verified {
                return Err("AUTH_OK before peer AUTH verification".into());
            }
            authenticated = true;
            seq += 1;
            write_json(writer, &capabilities_frame(seq, &plane))?;
            if let Some(secret) = ensure_pair(&plane, &remote_id) {
                seq += 1;
                write_json(
                    writer,
                    &json_frame(
                        "PAIR_INTERNET",
                        seq,
                        &format!(
                            "{{\"hiveId\":\"{}\",\"secret\":\"{}\"}}",
                            plane.hive_id,
                            b64(&secret)
                        ),
                    ),
                )?;
            }
            if plane.hive.lock().ok().map(|h| h.enrolled()).unwrap_or(false) {
                let nonce = random_bytes_32().map_err(|_| "rng")?;
                let nonce_hex = hex(&nonce[..16]);
                seq += 1;
                write_json(
                    writer,
                    &json_frame("HIVE_CHALLENGE", seq, &format!("{{\"nonce\":\"{nonce_hex}\"}}")),
                )?;
                hive_proved = false;
                challenge_nonce = nonce_hex;
            }
        } else if typ == "HIVE_PROOF" {
            if !authenticated {
                return Err("hive proof before auth".into());
            }
            let nonce = std::mem::take(&mut challenge_nonce);
            if nonce.is_empty() {
                return Err("unexpected hive proof without active challenge".into());
            }
            let signature = json_str(&frame, "sig").unwrap_or_default();
            let controller = json_str(&frame, "controller").unwrap_or_default();
            let expected_controller = if !peer_id.is_empty() {
                peer_id
            } else {
                controller.as_str()
            };
            let node = json_str(&frame, "node").unwrap_or_else(|| peer_id.to_string());
            let now = now_secs();
            let mut limiters = plane
                .proof_limiter
                .lock()
                .map_err(|_| "proof limiter unavailable".to_string())?;
            if limiters.len() >= 256 && !limiters.contains_key(&limiter_key) {
                limiters.retain(|_, limiter| limiter.check(now).is_err());
            }
            if limiters.len() >= 256 && !limiters.contains_key(&limiter_key) {
                return Err("too many failed proof attempts".into());
            }
            if let Some(limiter) = limiters.get(&limiter_key) {
                limiter.check(now)?;
            }
            let public_hex = plane
                .hive
                .lock()
                .ok()
                .map(|h| h.public_hex.clone())
                .unwrap_or_default();
            let identity_bound = controller == expected_controller
                && (peer_id.is_empty()
                    || node == plane.hive_id
                    || node == iroh_net().map(|n| n.endpoint_id()).unwrap_or_default());
            let ok = identity_bound
                && hive_core::hive_auth::unhex(&public_hex)
                    .ok()
                    .zip(hive_core::hive_auth::unhex(&signature).ok())
                    .zip(hive_core::hive_auth::unhex(&nonce).ok())
                    .map(|((pk, sig), n)| {
                        hive_core::hive_auth::verify_challenge(&pk, &sig, &n, &node, &controller)
                    })
                    .unwrap_or(false);
            if ok {
                hive_proved = true;
                if let Some(limiter) = limiters.get_mut(&limiter_key) {
                    limiter.record_success();
                }
                limiters.remove(&limiter_key);
            } else {
                limiters
                    .entry(limiter_key.clone())
                    .or_default()
                    .record_failure(now);
                return Err("hive proof rejected".into());
            }
        } else if typ == "HIVE_ENROLL" {
            return Err("enroll this computer by entering the hive code on this computer".into());
        } else if typ == "HIVE_CHALLENGE" {
            if let Some(code) = crate::web::controller_code() {
                let nonce = json_str(&frame, "nonce").unwrap_or_default();
                let salt = crate::web::controller_salt();
                let node = if peer_id.is_empty() { remote_id.clone() } else { peer_id.to_string() };
                let controller = plane.hive_id.clone();
                if let (Ok(salt_bytes), Ok(nonce_bytes)) = (
                    hive_core::hive_auth::unhex(&salt),
                    hive_core::hive_auth::unhex(&nonce),
                ) {
                    if let Ok(sig) = hive_core::hive_auth::sign_challenge(
                        &code,
                        &salt_bytes,
                        &nonce_bytes,
                        &node,
                        &controller,
                    ) {
                        seq += 1;
                        write_json(
                            writer,
                            &json_frame(
                                "HIVE_PROOF",
                                seq,
                                &format!(
                                    "{{\"sig\":\"{}\",\"controller\":\"{}\",\"node\":\"{}\"}}",
                                    hex(&sig),
                                    controller,
                                    node
                                ),
                            ),
                        )?;
                    }
                }
            }
        } else if typ == "PAIR_INTERNET" {
            if !authenticated {
                return Err("pairing before auth".into());
            }
            if let (Some(id), Some(secret_b64)) =
                (json_str(&frame, "hiveId"), json_str(&frame, "secret"))
            {
                if let Ok(secret) = b64_decode(&secret_b64) {
                    if secret.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&secret);
                        if let Ok(mut g) = plane.pairs.lock() {
                            g.insert(
                                id.clone(),
                                PairRecord {
                                    name: id,
                                    secret: arr,
                                },
                            );
                            save_pairs(&g);
                        }
                    }
                }
            }
        } else if typ == "PING" {
            seq += 1;
            write_json(writer, &json_frame("PONG", seq, "{\"t0\":0}"))?;
        } else if typ == "COMMAND" {
            if !authenticated {
                return Err("command before auth".into());
            }
            let enrolled = plane.hive.lock().ok().map(|h| h.enrolled()).unwrap_or(false);
            let iroh_proved = !peer_id.is_empty()
                && iroh_net().map(|net| net.is_hive_proved(peer_id)).unwrap_or(false);
            let iroh_paired = !peer_id.is_empty()
                && iroh_net().map(|net| net.is_paired(peer_id)).unwrap_or(false);
            if enrolled {
                if !hive_proved && !iroh_proved {
                    return Err("hive controller proof required".into());
                }
            } else if !paired_transport && !iroh_paired && !iroh_proved {
                return Err("pair this device or enroll in a hive before running commands".into());
            }
            seq += 1;
            let result = handle_command(&frame, &plane);
            write_json(writer, &json_frame("RESULT", seq, &result))?;
        }
    }
}

fn handle_command(frame: &str, plane: &PhonePlane) -> String {
    let request_id = json_str(frame, "requestId").unwrap_or_default();
    let cap = json_str(frame, "capability").unwrap_or_default();
    let op = json_str(frame, "operation").unwrap_or_default();
    if !plane.allow_control.load(Ordering::SeqCst) {
        return format!(
            "{{\"requestId\":\"{}\",\"status\":\"error\",\"code\":\"REVOKED\",\"message\":\"Remote control revoked on this computer\"}}",
            escape(&request_id)
        );
    }
    plane.remote_active.store(true, Ordering::SeqCst);
    println!(
        "\n*** REMOTE CONTROL ACTIVE from Phone A ({cap}.{op}) — type disconnect to stop ***\n"
    );
    let outcome = match (cap.as_str(), op.as_str()) {
        ("device.info", _) | ("device.state", _) => Ok(server_status(plane)),
        ("remote.control", "input") if !SERVER_MODE.load(Ordering::SeqCst) => desktop_input(frame),
        ("files.manage", "list") | ("device.files", "list") => desktop_list(),
        ("files.manage", "download") | ("device.files", "download") => desktop_download(frame),
        ("desktop.screen", "snapshot") | ("remote.control", "screen") | ("desktop.screen", "start")
            if !SERVER_MODE.load(Ordering::SeqCst) => desktop_screenshot(),
        _ => Ok("{\"ok\":true}".into()),
    };
    match outcome {
        Ok(result) => format!(
            "{{\"requestId\":\"{}\",\"status\":\"ok\",\"result\":{}}}",
            escape(&request_id),
            result
        ),
        Err(err) => format!(
            "{{\"requestId\":\"{}\",\"status\":\"error\",\"code\":\"DESKTOP\",\"message\":\"{}\"}}",
            escape(&request_id),
            escape(&err)
        ),
    }
}

pub fn desktop_input(frame: &str) -> Result<String, String> {
    let args = input_args_slice(frame);
    let kind = json_str(args, "type").unwrap_or_else(|| "tap".into());
    if kind == "text" {
        let text = json_str(args, "text").unwrap_or_default();
        run_input_text(&text)?;
        return Ok("{\"ok\":true}".into());
    }
    if kind == "key" {
        run_key(&json_str(args, "key").unwrap_or_default())?;
        return Ok("{\"ok\":true}".into());
    }
    if kind == "scroll" {
        let dy = json_f64(args, "dy").unwrap_or(-3.0) as i32;
        run_scroll(dy)?;
        return Ok("{\"ok\":true}".into());
    }
    let x = json_f64(args, "x").unwrap_or(0.5);
    let y = json_f64(args, "y").unwrap_or(0.5);
    let button = json_str(args, "button").unwrap_or_else(|| "left".into());
    run_click(x, y, &button)?;
    Ok("{\"ok\":true}".into())
}

fn input_args_slice(frame: &str) -> &str {
    if let Some(args) = json_object_slice(frame, "arguments") {
        return args;
    }
    if let Some(payload) = json_object_slice(frame, "payload") {
        return payload;
    }
    frame
}

fn run_click(x: f64, y: f64, button: &str) -> Result<(), String> {
    use enigo::{Button, Coordinate, Direction, Enigo, Mouse, Settings};
    let mut enigo = Enigo::new(&Settings::default()).map_err(|e| e.to_string())?;
    let (w, h) = enigo.main_display().map_err(|e| e.to_string())?;
    let px = (x.clamp(0.0, 1.0) * w as f64) as i32;
    let py = (y.clamp(0.0, 1.0) * h as f64) as i32;
    enigo.move_mouse(px, py, Coordinate::Abs).map_err(|e| e.to_string())?;
    let btn = if button == "right" { Button::Right } else { Button::Left };
    enigo.button(btn, Direction::Click).map_err(|e| e.to_string())?;
    Ok(())
}

fn run_key(key: &str) -> Result<(), String> {
    use enigo::{Direction, Enigo, Key, Keyboard, Settings};
    let mut enigo = Enigo::new(&Settings::default()).map_err(|e| e.to_string())?;
    let mapped = match key {
        "enter" => Key::Return,
        "backspace" => Key::Backspace,
        _ => return Err(format!("unsupported key {key}")),
    };
    enigo.key(mapped, Direction::Click).map_err(|e| e.to_string())?;
    Ok(())
}

fn run_scroll(dy: i32) -> Result<(), String> {
    use enigo::{Axis, Enigo, Mouse, Settings};
    let mut enigo = Enigo::new(&Settings::default()).map_err(|e| e.to_string())?;
    enigo.scroll(dy, Axis::Vertical).map_err(|e| e.to_string())?;
    Ok(())
}

fn run_input_text(text: &str) -> Result<(), String> {
    use enigo::{Enigo, Keyboard, Settings};
    let mut enigo = Enigo::new(&Settings::default()).map_err(|e| e.to_string())?;
    enigo.text(text).map_err(|e| e.to_string())?;
    Ok(())
}

fn desktop_download(frame: &str) -> Result<String, String> {
    let args = input_args_slice(frame);
    let name = json_str(args, "name").unwrap_or_default();
    if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err("invalid file name".into());
    }
    Ok(format!("{{\"name\":\"{}\",\"ready\":true}}", escape(&name)))
}

pub fn desktop_list() -> Result<String, String> {
    let home = dirs_home();
    let mut items = Vec::new();
    if let Ok(rd) = fs::read_dir(&home) {
        for entry in rd.flatten().take(50) {
            items.push(format!(
                "\"{}\"",
                escape(&entry.file_name().to_string_lossy())
            ));
        }
    }
    Ok(format!("{{\"files\":[{}]}}", items.join(",")))
}

fn server_status(plane: &PhonePlane) -> String {
    let load = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
    format!(
        "{{\"os\":\"{}\",\"arch\":\"{}\",\"name\":\"{}\",\"hiveId\":\"{}\",\"kind\":\"{}\",\"load\":\"{}\",\"uptime\":\"{}\"}}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        escape(&plane.node_name),
        plane.hive_id,
        if SERVER_MODE.load(Ordering::SeqCst) { "server" } else { "desktop" },
        escape(load.trim()),
        escape(uptime.split_whitespace().next().unwrap_or(""))
    )
}

fn pump_terminal(net: &hive_net::HiveNet) {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let mut child = match Command::new("/bin/bash")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return,
    };
    let mut stdin = child.stdin.take();
    if let Some(mut out) = child.stdout.take() {
        thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Some(net) = iroh_net() {
                    let _ = net.terminal_write(&buf[..n]);
                }
            }
        });
    }
    if let Some(mut err) = child.stderr.take() {
        thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while let Ok(n) = err.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Some(net) = iroh_net() {
                    let _ = net.terminal_write(&buf[..n]);
                }
            }
        });
    }
    while net.poll_terminal_request().is_some() {
        if let Ok(Some(_status)) = child.try_wait() {
            break;
        }
        if let Some(chunk) = net.terminal_read() {
            if let Some(stdin) = stdin.as_mut() {
                if stdin.write_all(&chunk).is_err() || stdin.flush().is_err() {
                    break;
                }
            }
        } else {
            thread::sleep(Duration::from_millis(40));
        }
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

fn desktop_screenshot() -> Result<String, String> {
    let jpeg = capture_jpeg()?;
    if jpeg.len() > 40_000 {
        return Ok(format!("{{\"bytes\":{}}}", jpeg.len()));
    }
    Ok(format!("{{\"jpeg\":\"{}\"}}", b64(&jpeg)))
}

pub fn capture_jpeg() -> Result<Vec<u8>, String> {
    let monitors = xcap::Monitor::all().map_err(|e| e.to_string())?;
    let monitor = monitors.into_iter().next().ok_or("no monitor")?;
    let image = monitor.capture_image().map_err(|e| e.to_string())?;
    let mut jpeg = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut jpeg);
    image
        .write_to(&mut cursor, image::ImageFormat::Jpeg)
        .map_err(|e| e.to_string())?;
    Ok(jpeg)
}

#[cfg(target_os = "linux")]
fn linux_screen_size() -> (i32, i32) {
    (1920, 1080)
}

fn capabilities_frame(seq: u64, plane: &PhonePlane) -> String {
    json_frame(
        "CAPABILITIES",
        seq,
        &format!(
            "{{\"protocol\":1,\"capabilities\":[{}],\"hiveId\":\"{}\",\"kind\":\"{}\"}}",
            if SERVER_MODE.load(Ordering::SeqCst) {
                "\"device.info\",\"device.state\",\"files.manage\""
            } else {
                "\"device.info\",\"device.state\",\"remote.control\",\"files.manage\",\"desktop.screen\""
            },
            plane.hive_id,
            if SERVER_MODE.load(Ordering::SeqCst) { "server" } else { "desktop" }
        ),
    )
}

fn ensure_pair(plane: &PhonePlane, remote_id: &str) -> Option<[u8; 32]> {
    if remote_id.is_empty() {
        return None;
    }
    let g = plane.pairs.lock().ok()?;
    g.get(remote_id).map(|existing| existing.secret)
}

fn spawn_internet(plane: Arc<PhonePlane>) {
    thread::spawn(move || loop {
        let pairs = plane.pairs.lock().ok().map(|g| g.clone()).unwrap_or_default();
        for (id, rec) in pairs {
            let topic = pairing_topic(&rec.secret);
            let body = format!(
                "{{\"id\":\"{}\",\"host\":\"{}\",\"port\":{OVERLAY_PORT}}}",
                plane.hive_id,
                local_ipv4().unwrap_or_default()
            );
            let key = hmac_sha256(&rec.secret, b"hive-presence-v1");
            if let Ok(record) = encrypt_record(&key, body.as_bytes()) {
                let _ = ntfy_post(&topic, &hex(&record));
            }
            let _ = id;
        }
        if let Ok(rendezvous) = std::env::var("HIVE_RENDEZVOUS") {
            if !rendezvous.trim().is_empty() {
                let _ = rendezvous_register(&rendezvous, &plane.hive_id);
            }
        }
        thread::sleep(Duration::from_secs(8));
    });
}

static IROH: Mutex<Option<Arc<hive_net::HiveNet>>> = Mutex::new(None);
static SERVER_MODE: AtomicBool = AtomicBool::new(false);
static TERMINAL_ENABLED: AtomicBool = AtomicBool::new(false);
static TERMINAL_BUSY: AtomicBool = AtomicBool::new(false);

pub fn set_server_mode(server: bool, terminal: bool) {
    SERVER_MODE.store(server, Ordering::SeqCst);
    TERMINAL_ENABLED.store(terminal, Ordering::SeqCst);
}

pub fn advertised_caps() -> String {
    if SERVER_MODE.load(Ordering::SeqCst) {
        if TERMINAL_ENABLED.load(Ordering::SeqCst) {
            "status,files,terminal".into()
        } else {
            "status,files".into()
        }
    } else {
        "screen,input,files,device".into()
    }
}

pub fn enroll_with_code(code: &str) -> Result<(), String> {
    if code.trim().chars().count() < 8 {
        return Err("hive code must be at least 8 characters".into());
    }
    let bootstrap = hive_core::hive_auth::hex(&hive_core::hive_auth::bootstrap_seed(code)?);
    let found = hive_net::poll_presence(&bootstrap)?;
    let peer = found
        .iter()
        .find(|item| item.salt_hex.len() >= 16 && item.public_key_hex.len() == 64)
        .ok_or("no hive found for this code yet")?;
    let salt = hive_core::hive_auth::unhex(&peer.salt_hex)?;
    let public = hive_core::hive_auth::hex(&hive_core::hive_auth::controller_public_key(code, &salt)?);
    if public != peer.public_key_hex {
        return Err("code does not match this hive".into());
    }
    let record = HiveRecord {
        salt_hex: peer.salt_hex.clone(),
        public_hex: public,
        topic: hive_core::hive_auth::discovery_topic(code, &salt)?,
        bootstrap: hive_core::hive_auth::bootstrap_topic(code)?,
        seed_hex: hive_core::hive_auth::hex(&hive_core::hive_auth::discovery_seed(code, &salt)?),
        bootstrap_seed_hex: bootstrap,
    };
    save_hive(&record);
    Ok(())
}

pub fn iroh_net() -> Option<Arc<hive_net::HiveNet>> {
    IROH.lock().ok().and_then(|g| g.clone())
}

fn spawn_iroh(plane: Arc<PhonePlane>) {
    thread::spawn(move || {
        let key_path = dirs_home().join(".hive-agent-iroh.key");
        let inbox = dirs_home().join("HiveInbox");
        let _ = fs::create_dir_all(&inbox);
        let net = match hive_net::HiveNet::start_with_dirs(&key_path, &inbox, &dirs_home()) {
            Ok(net) => Arc::new(net),
            Err(err) => {
                eprintln!("[hive-agent] internet transport failed: {err}");
                return;
            }
        };
        net.set_terminal_enabled(TERMINAL_ENABLED.load(Ordering::SeqCst));
        if let Ok(pairs) = plane.pairs.lock() {
            for peer in pairs.keys() {
                net.allow_peer(peer);
            }
        }
        if let Ok(mut slot) = IROH.lock() {
            *slot = Some(Arc::clone(&net));
        }
        if let Ok(hive) = plane.hive.lock() {
            if hive.enrolled() {
                let _ = net.set_hive_public_key(&hive.public_hex);
            }
        }
        let code = match hive_net::generate_pairing_code() {
            Ok(code) => code,
            Err(err) => {
                eprintln!("[hive-agent] pairing code generation failed: {err}");
                return;
            }
        };
        net.open_pairing();
        let offer = hive_net::PairingOffer {
            code: code.clone(),
            endpoint_id: net.endpoint_id(),
            name: plane.node_name.clone(),
            kind: if SERVER_MODE.load(Ordering::SeqCst) { "server".into() } else { "desktop".into() },
        };
        let _ = hive_net::publish_pairing(&offer);
        let pairing_until = Instant::now() + Duration::from_secs(600);
        println!("[hive-agent] INTERNET PAIRING CODE: {code}");
        println!("[hive-agent] iroh id {}", net.endpoint_id());
        println!("[hive-agent] Confirm pairing by typing 'yes' when a phone requests it.");
        let mut last_publish = Instant::now();
        let session_net = Arc::clone(&net);
        let session_plane = Arc::clone(&plane);
        thread::spawn(move || loop {
            if let Some(incoming) = session_net.poll_incoming_session() {
                let net = Arc::clone(&session_net);
                let plane = Arc::clone(&session_plane);
                thread::spawn(move || {
                    let _ = run_iroh_session(net, incoming.id, incoming.peer_id, plane);
                });
            } else {
                thread::sleep(Duration::from_millis(80));
            }
        });
        loop {
            if last_publish.elapsed() > Duration::from_secs(1800) {
                if Instant::now() < pairing_until {
                    let _ = hive_net::publish_pairing(&offer);
                }
                if let Ok(hive) = plane.hive.lock() {
                    if hive.enrolled() {
                        let presence = hive_net::HivePresence {
                            endpoint_id: net.endpoint_id(),
                            name: plane.node_name.clone(),
                            kind: if SERVER_MODE.load(Ordering::SeqCst) { "server".into() } else { "desktop".into() },
                            salt_hex: hive.salt_hex.clone(),
                            public_key_hex: hive.public_hex.clone(),
                            caps: advertised_caps(),
                        };
                        if !hive.seed_hex.is_empty() {
                            let _ = hive_net::publish_presence(&hive.seed_hex, &presence);
                        }
                        if !hive.bootstrap_seed_hex.is_empty() {
                            let _ = hive_net::publish_presence(&hive.bootstrap_seed_hex, &presence);
                        }
                    }
                }
                last_publish = Instant::now();
            }
            if let Some(peer) = net.poll_pair_request() {
                println!("[hive-agent] Pair request from {peer}. Type yes or no.");
            }
            if !SERVER_MODE.load(Ordering::SeqCst)
                && net.poll_screen_request().is_some()
                && plane.allow_control.load(Ordering::SeqCst)
            {
                plane.remote_active.store(true, Ordering::SeqCst);
                if let Ok(jpeg) = capture_jpeg() {
                    let _ = net.push_screen_frame(&jpeg);
                }
            }
            if TERMINAL_ENABLED.load(Ordering::SeqCst)
                && net.poll_terminal_request().is_some()
                && !TERMINAL_BUSY.swap(true, Ordering::SeqCst)
            {
                let terminal_net = Arc::clone(&net);
                thread::spawn(move || {
                    pump_terminal(&terminal_net);
                    TERMINAL_BUSY.store(false, Ordering::SeqCst);
                });
            }
            thread::sleep(Duration::from_millis(200));
        }
    });
}

fn run_iroh_session(
    net: Arc<hive_net::HiveNet>,
    session_id: u64,
    peer_id: String,
    plane: Arc<PhonePlane>,
) -> Result<(), String> {
    let mut reader = IrohReader {
        net: Arc::clone(&net),
        session_id,
        buf: Vec::new(),
        pos: 0,
    };
    let mut writer = IrohWriter {
        net,
        session_id,
    };
    println!("[hive-agent] internet session from {peer_id}");
    run_json_session(&mut reader, &mut writer, plane, &peer_id, false)
}

struct IrohReader {
    net: Arc<hive_net::HiveNet>,
    session_id: u64,
    buf: Vec<u8>,
    pos: usize,
}

struct IrohWriter {
    net: Arc<hive_net::HiveNet>,
    session_id: u64,
}

impl Read for IrohReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.net.session_read(self.session_id, 64 * 1024) {
                Ok(chunk) if chunk.is_empty() => continue,
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(err) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, err));
                }
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for IrohWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.net
            .session_write(self.session_id, buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn spawn_console(plane: Arc<PhonePlane>) {
    thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut line = String::new();
        loop {
            line.clear();
            if stdin.read_line(&mut line).is_err() {
                break;
            }
            match line.trim() {
                "yes" | "no" => {
                    if let Ok(slot) = IROH.lock() {
                        if let Some(net) = slot.as_ref() {
                            if let Some(peer) = net.poll_pair_request() {
                                let accept = line.trim() == "yes";
                                net.confirm_pair(&peer, accept);
                                if accept {
                                    net.allow_peer(&peer);
                                    if let Ok(mut pairs) = plane.pairs.lock() {
                                        pairs.insert(peer.clone(), PairRecord {
                                            name: peer.clone(),
                                            secret: [0u8; 32],
                                        });
                                        save_pairs(&pairs);
                                    }
                                    println!("[hive-agent] Pairing confirmed.");
                                } else {
                                    net.confirm_pair(&peer, false);
                                    println!("[hive-agent] Pairing denied.");
                                }
                            }
                        }
                    }
                }
                "disconnect" => {
                    plane.remote_active.store(false, Ordering::SeqCst);
                    plane.allow_control.store(false, Ordering::SeqCst);
                    println!("[hive-agent] Remote control disconnected. Type 'allow' to enable again.");
                }
                "allow" => {
                    plane.allow_control.store(true, Ordering::SeqCst);
                    println!("[hive-agent] Remote control allowed.");
                }
                "leave" => {
                    save_hive(&HiveRecord::default());
                    if let Ok(mut slot) = plane.hive.lock() {
                        *slot = HiveRecord::default();
                    }
                    plane.allow_control.store(false, Ordering::SeqCst);
                    if let Some(net) = iroh_net() {
                        net.revoke_proof_grants();
                    }
                    println!("[hive-agent] Left the hive. This computer is no longer enrolled.");
                }
                "revoke" => {
                    if let Ok(mut g) = plane.pairs.lock() {
                        g.clear();
                        save_pairs(&g);
                    }
                    plane.allow_control.store(false, Ordering::SeqCst);
                    println!("[hive-agent] Pairings revoked. Phone A must pair again.");
                }
                _ => {}
            }
        }
    });
}

fn encrypt_record(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let iv = getrandom_12()?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), plain)
        .map_err(|e| e.to_string())?;
    let mut out = iv.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn ntfy_post(topic: &str, body: &str) -> Result<(), String> {
    let _ = (topic, body);
    Err("ntfy fallback is disabled; discovery uses pkarr".into())
}

fn rendezvous_register(addr: &str, hive_id: &str) -> Result<(), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let host = local_ipv4().unwrap_or_default();
    if let Ok(token) = std::env::var("HIVE_RENDEZVOUS_TOKEN") {
        let token = token.trim();
        if !token.is_empty() {
            writeln!(stream, "AUTH {token} REGISTER {hive_id} {host}:{OVERLAY_PORT}")
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    writeln!(stream, "REGISTER {hive_id} {host}:{OVERLAY_PORT}").map_err(|e| e.to_string())?;
    Ok(())
}

fn load_or_create_identity() -> Result<SigningKey, String> {
    let path = identity_path();
    if let Ok(pem) = fs::read_to_string(&path) {
        if let Ok(key) = pem.parse::<SigningKey>() {
            return Ok(key);
        }
    }
    let key = SigningKey::random(&mut OsRng);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(pem) = key.to_pkcs8_pem(LineEnding::LF) {
        let _ = fs::write(&path, pem.as_bytes());
    }
    Ok(key)
}

fn identity_path() -> PathBuf {
    dirs_home().join(".hive-agent-identity.pem")
}
fn pairs_path() -> PathBuf {
    dirs_home().join(".hive-agent-pairs.txt")
}
fn hive_path() -> PathBuf {
    dirs_home().join(".hive-agent-hive.txt")
}
fn load_hive() -> HiveRecord {
    let txt = fs::read_to_string(hive_path()).unwrap_or_default();
    let mut lines = txt.lines();
    HiveRecord {
        salt_hex: lines.next().unwrap_or("").to_string(),
        public_hex: lines.next().unwrap_or("").to_string(),
        topic: lines.next().unwrap_or("").to_string(),
        bootstrap: lines.next().unwrap_or("").to_string(),
        seed_hex: lines.next().unwrap_or("").to_string(),
        bootstrap_seed_hex: lines.next().unwrap_or("").to_string(),
    }
}
pub fn save_hive(record: &HiveRecord) {
    let _ = fs::write(
        hive_path(),
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            record.salt_hex, record.public_hex, record.topic, record.bootstrap,
            record.seed_hex, record.bootstrap_seed_hex
        ),
    );
}
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn load_pairs() -> HashMap<String, PairRecord> {
    let mut out = HashMap::new();
    if let Ok(txt) = fs::read_to_string(pairs_path()) {
        for line in txt.lines() {
            let mut p = line.split_whitespace();
            if let (Some(id), Some(sec)) = (p.next(), p.next()) {
                if let Ok(bytes) = hex_decode(sec) {
                    if bytes.len() == 32 {
                        let mut secret = [0u8; 32];
                        secret.copy_from_slice(&bytes);
                        out.insert(
                            id.to_string(),
                            PairRecord {
                                name: id.to_string(),
                                secret,
                            },
                        );
                    }
                }
            }
        }
    }
    out
}

fn save_pairs(pairs: &HashMap<String, PairRecord>) {
    let mut txt = String::new();
    for (id, rec) in pairs {
        txt.push_str(&format!("{id} {}\n", hex(&rec.secret)));
    }
    let _ = fs::write(pairs_path(), txt);
}

fn transcript(
    local_key: &[u8],
    local_nonce: &[u8],
    remote_key: &[u8],
    remote_nonce: &[u8],
) -> Result<Vec<u8>, String> {
    let (k1, n1, k2, n2) = if local_key < remote_key {
        (local_key, local_nonce, remote_key, remote_nonce)
    } else {
        (remote_key, remote_nonce, local_key, local_nonce)
    };
    let mut out = Vec::new();
    write_utf(&mut out, "BCL-AUTH-1");
    write_tuple(&mut out, k1, n1);
    write_tuple(&mut out, k2, n2);
    Ok(out)
}

fn write_utf(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}
fn write_tuple(out: &mut Vec<u8>, key: &[u8], nonce: &[u8]) {
    out.extend_from_slice(&(key.len() as u32).to_be_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
    out.extend_from_slice(nonce);
}

fn verify_p256(spki: &[u8], transcript: &[u8], der_sig: &[u8]) -> Result<(), String> {
    let vk = VerifyingKey::from_public_key_der(spki).map_err(|e| e.to_string())?;
    let sig = Signature::from_der(der_sig).map_err(|e| e.to_string())?;
    use p256::ecdsa::signature::Verifier;
    vk.verify(transcript, &sig).map_err(|e| e.to_string())
}

fn json_frame(typ: &str, seq: u64, payload: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("{{\"v\":1,\"type\":\"{typ}\",\"seq\":{seq},\"ts\":{ts},\"payload\":{payload}}}")
}

fn write_json(writer: &mut dyn Write, json: &str) -> Result<(), String> {
    let bytes = json.as_bytes();
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(|e| e.to_string())?;
    writer.write_all(bytes).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn read_json(reader: &mut dyn Read) -> Result<String, String> {
    let mut lenb = [0u8; 4];
    reader.read_exact(&mut lenb).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("bad json frame".into());
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map_err(|e| e.to_string())
}

fn write_plain(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(payload).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}
fn read_plain(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut lenb = [0u8; 4];
    stream.read_exact(&mut lenb).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len == 0 || len > 128 * 1024 {
        return Err("bad overlay record".into());
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn json_object_slice<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(rel) = json[search..].find(&pat) {
        let idx = search + rel;
        let rest = &json[idx + pat.len()..];
        let Some(colon) = rest.find(':') else {
            return None;
        };
        let after_colon = rest[colon + 1..].trim_start();
        if !after_colon.starts_with('{') {
            search = idx + pat.len();
            continue;
        }
        let start = json.len() - after_colon.len();
        let bytes = json.as_bytes();
        let mut depth = 0usize;
        let mut in_str = false;
        let mut escaped = false;
        for i in start..bytes.len() {
            let b = bytes[i];
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(&json[start..=i]);
                    }
                }
                _ => {}
            }
        }
        return None;
    }
    None
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(rel) = json[search..].find(&pat) {
        let idx = search + rel;
        let rest = &json[idx + pat.len()..];
        let Some(colon) = rest.find(':') else {
            return None;
        };
        let trimmed = rest[colon + 1..].trim_start();
        if !trimmed.starts_with('"') {
            search = idx + pat.len();
            continue;
        }
        let mut out = String::new();
        let mut chars = trimmed[1..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                },
                '"' => return Some(out),
                other => out.push(other),
            }
        }
        return None;
    }
    None
}
fn json_f64(json: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\"");
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let end = rest
        .find(|c: char| c == ',' || c == '}' || c == ']')
        .unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let a = chunk[0] as u32;
        let b = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let c = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (a << 16) | (b << 8) | c;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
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
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 < bytes.len() {
        let a = val(bytes[i]).unwrap_or(0);
        let b = val(bytes[i + 1]).unwrap_or(0);
        let c = if bytes[i + 2] == b'=' {
            0
        } else {
            val(bytes[i + 2]).unwrap_or(0)
        };
        let d = if bytes[i + 3] == b'=' {
            0
        } else {
            val(bytes[i + 3]).unwrap_or(0)
        };
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
        out.push((n >> 16) as u8);
        if bytes[i + 2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if bytes[i + 3] != b'=' {
            out.push(n as u8);
        }
        i += 4;
    }
    Ok(out)
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
fn getrandom_12() -> Result<[u8; 12], String> {
    let n = random_bytes_32().map_err(|_| "rng failed".to_string())?;
    let mut out = [0u8; 12];
    out.copy_from_slice(&n[..12]);
    Ok(out)
}
fn local_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip().to_string())
}

use p256::pkcs8::DecodePrivateKey;
use p256::pkcs8::EncodePrivateKey;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_args_slice_reads_nested_command_type_and_escapes() {
        let frame = r#"{"v":1,"type":"COMMAND","seq":9,"payload":{"capability":"remote.control","operation":"input","arguments":{"type":"text","text":"a\"b\\c\n"}}}"#;
        let args = input_args_slice(frame);
        assert_eq!(json_str(args, "type").as_deref(), Some("text"));
        assert_eq!(json_str(args, "text").as_deref(), Some("a\"b\\c\n"));
    }

    #[test]
    fn getrandom_12_returns_nonzero_iv() {
        let a = getrandom_12().unwrap();
        let b = getrandom_12().unwrap();
        assert_ne!(a, [0u8; 12]);
        assert_ne!(a, b);
    }

    #[test]
    fn ntfy_post_reports_disabled_explicitly() {
        assert!(ntfy_post("topic", "body").is_err());
    }

    #[test]
    fn unenrolled_unpaired_lan_session_rejects_command() {
        let server_key = SigningKey::random(&mut OsRng);
        let server_spki = server_key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let plane = Arc::new(PhonePlane {
            hive_id: "test-server".into(),
            node_name: "test-host".into(),
            signing: server_key,
            public_spki: server_spki.clone(),
            pairs: Arc::new(Mutex::new(HashMap::new())),
            remote_active: Arc::new(AtomicBool::new(false)),
            allow_control: Arc::new(AtomicBool::new(true)),
            hive: Arc::new(Mutex::new(HiveRecord::default())),
            proof_limiter: Arc::new(Mutex::new(HashMap::new())),
        });

        let client_key = SigningKey::random(&mut OsRng);
        let client_spki = client_key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let client_nonce = [7u8; 32];
        let (mut c_stream, mut s_stream) = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let c = TcpStream::connect(addr).unwrap();
            let (s, _) = listener.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            (c, s)
        };
        let s_clone = s_stream.try_clone().unwrap();
        let handle = thread::spawn(move || {
            run_json_session(&mut s_stream, &mut s_clone.try_clone().unwrap(), plane, "", false)
        });

        let server_hello = read_json(&mut c_stream).unwrap();
        let server_nonce = b64_decode(&json_str(&server_hello, "authNonce").unwrap()).unwrap();
        let hello = json_frame(
            "HELLO",
            1,
            &format!(
                "{{\"identityKey\":\"{}\",\"authNonce\":\"{}\",\"hiveId\":\"attacker\"}}",
                b64(&client_spki),
                b64(&client_nonce)
            ),
        );
        write_json(&mut c_stream, &hello).unwrap();
        let _server_auth = read_json(&mut c_stream).unwrap();
        let tr = transcript(&client_spki, &client_nonce, &server_spki, &server_nonce).unwrap();
        let sig: Signature = client_key.sign(&tr);
        let auth = json_frame(
            "AUTH",
            2,
            &format!(
                "{{\"identityKey\":\"{}\",\"signature\":\"{}\"}}",
                b64(&client_spki),
                b64(sig.to_der().as_bytes())
            ),
        );
        write_json(&mut c_stream, &auth).unwrap();
        let _server_ok = read_json(&mut c_stream).unwrap();
        let auth_ok = json_frame("AUTH_OK", 3, "{\"fingerprint\":\"00\"}");
        write_json(&mut c_stream, &auth_ok).unwrap();
        let _caps = read_json(&mut c_stream).unwrap();
        let cmd = json_frame(
            "COMMAND",
            4,
            "{\"capability\":\"files.manage\",\"operation\":\"list\",\"requestId\":\"r1\"}",
        );
        write_json(&mut c_stream, &cmd).unwrap();
        let err = handle.join().unwrap().unwrap_err();
        assert!(err.contains("pair this device"), "unexpected error: {err}");
    }
}
