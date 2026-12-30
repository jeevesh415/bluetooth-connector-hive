//! Lightweight desktop Hive node agent.
//!
//! Speaks the `hive-core` binary framed protocol (magic `HV`, version 1, IEEE 802.3 CRC32,
//! 64-wide per-connection sliding-window replay guard, optional RFC 2104 HMAC-SHA256
//! authentication) and can broadcast a compact `HIVE1` UDP discovery beacon so Phone A
//! finds it automatically.
//!
//! Usage:
//!   hive-agent [bind_addr] [--key <secret> | --key-file <path>] [--beacon]
//!              [--allow-loopback-beacon] [--name <device-name>]
//! Environment:
//!   HIVE_SESSION_KEY  Shared session key enabling mandatory HMAC-SHA256 framing.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

mod phone;
mod web;

use hive_core::crypto::random_bytes_32;
use hive_core::discovery::{DiscoveryBeacon, NodeKind, DISCOVERY_PORT, MAX_NAME_LEN};
use hive_core::protocol::{
    compute_server_auth_ok, derive_session_key, validate_header, verify_client_auth_proof,
    CodecError, Frame, FrameKind, ReplayGuard, AUTH_TAG_LEN, HEADER_LEN, MAX_UNAUTH_PAYLOAD_LEN,
    SESSION_NONCE_LEN,
};

const DEFAULT_BIND: &str = "127.0.0.1:47821";
const BEACON_INTERVAL: Duration = Duration::from_secs(2);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 32;

struct Config {
    bind_addr: String,
    session_key: Option<Vec<u8>>,
    enable_beacon: bool,
    allow_loopback_beacon: bool,
    node_name: String,
    server: bool,
    enroll_stdin: bool,
    confirm_enroll: bool,
    enable_terminal: bool,
    install_service: bool,
}

fn install_service(server: bool, terminal: bool, name: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut args = format!("--name {}", name);
    if server {
        args.push_str(" --server");
    }
    if terminal {
        args.push_str(" --enable-terminal");
    }
    let unit = format!(
        "[Unit]\nDescription=Hive node\nAfter=network-online.target\n\n[Service]\nExecStart={} {}\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n",
        exe.display(),
        args
    );
    let dir = if unsafe { libc_geteuid() } == 0 {
        PathBuf::from("/etc/systemd/system")
    } else {
        dirs_home_main().join(".config/systemd/user")
    };
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("hive-agent.service");
    fs::write(&path, unit).map_err(|e| e.to_string())?;
    let _ = std::process::Command::new("systemctl")
        .args(if dir.starts_with("/etc") {
            vec!["enable", "--now", "hive-agent.service"]
        } else {
            vec!["--user", "enable", "--now", "hive-agent.service"]
        })
        .status();
    Ok(())
}

fn libc_geteuid() -> u32 {
    #[cfg(unix)]
    {
        extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() }
    }
    #[cfg(not(unix))]
    {
        1
    }
}

fn dirs_home_main() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

use std::path::PathBuf;

fn validate_node_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("node name must not be empty".to_string());
    }
    if name.len() > MAX_NAME_LEN {
        return Err(format!("node name exceeds {MAX_NAME_LEN} UTF-8 bytes"));
    }
    if name.chars().any(char::is_control) {
        return Err("node name must not contain control characters".to_string());
    }
    Ok(())
}

fn parse_args_from<I>(args: I) -> Result<Config, String>
where
    I: IntoIterator<Item = String>,
{
    let mut bind_addr: Option<String> = None;
    let mut session_key = match std::env::var("HIVE_SESSION_KEY") {
        Ok(s) if s.is_empty() => return Err("HIVE_SESSION_KEY is set but empty".to_string()),
        Ok(s) => Some(s.into_bytes()),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("HIVE_SESSION_KEY is set but contains invalid UTF-8".to_string())
        }
    };
    let mut enable_beacon = false;
    let mut allow_loopback_beacon = false;
    let mut node_name = format!("hive-{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let mut server = false;
    let mut enroll_stdin = false;
    let mut confirm_enroll = false;
    let mut enable_terminal = false;
    let mut install_service = false;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--key" => {
                let k = iter.next().ok_or("missing value for --key")?;
                if k.is_empty() {
                    return Err("--key must not be empty".to_string());
                }
                eprintln!("[hive-agent] warning: passing secrets via --key exposes them in process listings; prefer HIVE_SESSION_KEY or --key-file.");
                session_key = Some(k.into_bytes());
            }
            "--key-file" => {
                let path = iter.next().ok_or("missing value for --key-file")?;
                let content = fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read --key-file '{path}': {e}"))?;
                let trimmed = content.trim_end_matches(&['\r', '\n'][..]);
                if trimmed.is_empty() {
                    return Err("--key-file is empty".to_string());
                }
                session_key = Some(trimmed.as_bytes().to_vec());
            }
            "--beacon" => enable_beacon = true,
            "--no-beacon" => enable_beacon = false,
            "--allow-loopback-beacon" => allow_loopback_beacon = true,
            "--server" => server = true,
            "--enroll-stdin" => enroll_stdin = true,
            "--confirm-enroll" => confirm_enroll = true,
            "--enable-terminal" => enable_terminal = true,
            "--install-service" => install_service = true,
            "--name" => {
                let n = iter.next().ok_or("missing value for --name")?;
                validate_node_name(&n)?;
                node_name = n;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}"));
            }
            other => {
                if bind_addr.is_some() {
                    return Err(format!("unexpected extra positional argument: {other}"));
                }
                bind_addr = Some(other.to_string());
            }
        }
    }

    validate_node_name(&node_name)?;
    Ok(Config {
        bind_addr: bind_addr.unwrap_or_else(|| DEFAULT_BIND.to_string()),
        session_key,
        enable_beacon,
        allow_loopback_beacon,
        node_name,
        server,
        enroll_stdin,
        confirm_enroll,
        enable_terminal,
        install_service,
    })
}

fn read_exact_deadline(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "frame read deadline exceeded"));
        }
        let rem = deadline.duration_since(now);
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut buf[off..]) {
            Ok(0) => {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed stream"));
            }
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame_deadline(
    stream: &mut TcpStream,
    auth_key: Option<&[u8]>,
    deadline: Instant,
) -> io::Result<Result<Frame, CodecError>> {
    let mut header = [0u8; HEADER_LEN];
    read_exact_deadline(stream, &mut header, deadline)?;
    // Validate magic, version, kind, and bounded length BEFORE allocating payload memory.
    let (_kind, _seq, len, _crc) = match validate_header(&header, MAX_UNAUTH_PAYLOAD_LEN) {
        Ok(parsed) => parsed,
        Err(err) => return Ok(Err(err)),
    };
    let tag_len = if auth_key.is_some() { AUTH_TAG_LEN } else { 0 };
    let mut full = Vec::with_capacity(HEADER_LEN + len + tag_len);
    full.extend_from_slice(&header);
    let mut tail = vec![0u8; len + tag_len];
    read_exact_deadline(stream, &mut tail, deadline)?;
    full.extend_from_slice(&tail);
    Ok(match auth_key {
        Some(key) => Frame::decode_verified(&full, key),
        None => Frame::decode(&full),
    })
}

#[cfg(test)]
fn read_frame<R: Read>(reader: &mut R, auth_key: Option<&[u8]>) -> io::Result<Result<Frame, CodecError>> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    // Validate magic, version, kind, and bounded length BEFORE allocating payload memory.
    let (_kind, _seq, len, _crc) = match validate_header(&header, MAX_UNAUTH_PAYLOAD_LEN) {
        Ok(parsed) => parsed,
        Err(err) => return Ok(Err(err)),
    };
    let tag_len = if auth_key.is_some() { AUTH_TAG_LEN } else { 0 };
    let mut full = Vec::with_capacity(HEADER_LEN + len + tag_len);
    full.extend_from_slice(&header);
    let mut tail = vec![0u8; len + tag_len];
    reader.read_exact(&mut tail)?;
    full.extend_from_slice(&tail);
    Ok(match auth_key {
        Some(key) => Frame::decode_verified(&full, key),
        None => Frame::decode(&full),
    })
}

fn write_frame<W: Write>(writer: &mut W, frame: &Frame, auth_key: Option<&[u8]>) -> io::Result<()> {
    let bytes = match auth_key {
        Some(key) => frame.encode_signed(key),
        None => frame.encode(),
    }
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn handle_frame(frame: Frame, replay: &mut ReplayGuard, next_seq: &mut u64) -> Option<Frame> {
    if !replay.accept(frame.seq) {
        let resp_seq = next_seq.saturating_add(1);
        *next_seq = resp_seq;
        return Some(Frame {
            kind: FrameKind::Error,
            seq: resp_seq,
            payload: b"replay_or_invalid_seq".to_vec(),
        });
    }

    let reply = match frame.kind {
        FrameKind::Hello => Some((
            FrameKind::Capability,
            format!(
                "{{\"node\":\"desktop\",\"os\":\"{}\",\"arch\":\"{}\",\"caps\":[\"heartbeat\",\"capability\",\"control.dryrun\"]}}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
            .into_bytes(),
        )),
        FrameKind::Heartbeat => Some((FrameKind::Heartbeat, frame.payload)),
        FrameKind::Capability => Some((
            FrameKind::Capability,
            b"[\"heartbeat\",\"capability\",\"control.dryrun\"]".to_vec(),
        )),
        FrameKind::Control => {
            let mut body = b"ack:".to_vec();
            body.extend_from_slice(&frame.payload);
            Some((FrameKind::Control, body))
        }
        _ => None,
    };

    reply.map(|(kind, payload)| {
        let resp_seq = next_seq.saturating_add(1);
        *next_seq = resp_seq;
        Frame {
            kind,
            seq: resp_seq,
            payload,
        }
    })
}

fn is_fatal_codec_error(err: CodecError) -> bool {
    matches!(
        err,
        CodecError::BadMagic
            | CodecError::UnsupportedVersion(_)
            | CodecError::UnknownKind(_)
            | CodecError::PayloadTooLarge(_)
            | CodecError::AuthenticationFailed
    )
}

struct ClientSlot {
    active: Arc<AtomicUsize>,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_client(active: &Arc<AtomicUsize>) -> Option<ClientSlot> {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= MAX_CLIENTS {
            return None;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(ClientSlot {
                    active: Arc::clone(active),
                })
            }
            Err(observed) => current = observed,
        }
    }
}

fn perform_server_handshake(
    stream: &mut TcpStream,
    master_key: &[u8],
    peer: &str,
) -> Option<[u8; 32]> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let server_nonce = match random_bytes_32() {
        Ok(n) => n,
        Err(err) => {
            eprintln!("[hive-agent] CSPRNG unavailable for {peer}: {err:?}");
            return None;
        }
    };
    let challenge = Frame {
        kind: FrameKind::Challenge,
        seq: 1,
        payload: server_nonce.to_vec(),
    };
    if let Err(err) = write_frame(stream, &challenge, Some(master_key)) {
        eprintln!("[hive-agent] challenge send error for {peer}: {err}");
        return None;
    }

    let proof_frame = match read_frame_deadline(stream, Some(master_key), deadline) {
        Ok(Ok(f)) => f,
        Ok(Err(err)) => {
            eprintln!("[hive-agent] auth proof rejected for {peer}: {err:?}");
            return None;
        }
        Err(err) => {
            if err.kind() != io::ErrorKind::UnexpectedEof {
                eprintln!("[hive-agent] auth proof read error for {peer}: {err}");
            }
            return None;
        }
    };
    if proof_frame.kind != FrameKind::AuthProof
        || proof_frame.seq != 1
        || proof_frame.payload.len() != SESSION_NONCE_LEN + 32
    {
        eprintln!("[hive-agent] malformed auth proof frame from {peer}");
        return None;
    }

    let client_nonce: &[u8; SESSION_NONCE_LEN] =
        proof_frame.payload[..SESSION_NONCE_LEN].try_into().unwrap();
    let client_proof: &[u8; 32] =
        proof_frame.payload[SESSION_NONCE_LEN..].try_into().unwrap();
    if !verify_client_auth_proof(master_key, &server_nonce, client_nonce, client_proof) {
        eprintln!("[hive-agent] invalid client auth proof from {peer}");
        return None;
    }

    let session_key = derive_session_key(master_key, &server_nonce, client_nonce);
    let ok_mac = compute_server_auth_ok(&session_key, &server_nonce, client_nonce);
    let ok_frame = Frame {
        kind: FrameKind::AuthOk,
        seq: 1,
        payload: ok_mac.to_vec(),
    };
    if let Err(err) = write_frame(stream, &ok_frame, Some(&session_key)) {
        eprintln!("[hive-agent] auth_ok send error for {peer}: {err}");
        return None;
    }
    Some(session_key)
}

fn handle_client(mut stream: TcpStream, auth_key: Option<Arc<Vec<u8>>>) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    // When HMAC auth is enabled, derive a unique ephemeral session key from fresh
    // server + client 256-bit nonces so captured frames cannot replay across reconnects.
    let ephemeral_key: Option<[u8; 32]> = match auth_key.as_deref() {
        Some(master_key) => match perform_server_handshake(&mut stream, master_key, &peer) {
            Some(k) => Some(k),
            None => return,
        },
        None => None,
    };
    let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));
    let key_ref = ephemeral_key.as_ref().map(|k| k.as_slice());
    let mut replay = ReplayGuard::new();
    let mut next_seq = if ephemeral_key.is_some() { 1u64 } else { 0u64 };

    loop {
        let frame_deadline = Instant::now() + CLIENT_TIMEOUT;
        match read_frame_deadline(&mut stream, key_ref, frame_deadline) {
            Ok(Ok(frame)) => {
                if let Some(reply) = handle_frame(frame, &mut replay, &mut next_seq) {
                    if let Err(err) = write_frame(&mut stream, &reply, key_ref) {
                        eprintln!("[hive-agent] write error for {peer}: {err}");
                        break;
                    }
                }
            }
            Ok(Err(codec_err)) => {
                if is_fatal_codec_error(codec_err) {
                    // Never act as a signing oracle or leave stream desynced after header/auth errors.
                    eprintln!("[hive-agent] closing {peer} on fatal codec error: {codec_err:?}");
                    break;
                }
                let resp_seq = next_seq.saturating_add(1);
                next_seq = resp_seq;
                let err_frame = Frame {
                    kind: FrameKind::Error,
                    seq: resp_seq,
                    payload: format!("codec:{codec_err:?}").into_bytes(),
                };
                if let Err(err) = write_frame(&mut stream, &err_frame, key_ref) {
                    eprintln!("[hive-agent] write error for {peer}: {err}");
                    break;
                }
            }
            Err(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(io_err) => {
                eprintln!("[hive-agent] read error for {peer}: {io_err}");
                break;
            }
        }
    }
}

fn spawn_beacon_broadcaster(tcp_port: u16, node_name: String) {
    thread::spawn(move || {
        let socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(err) => {
                eprintln!("[hive-agent] beacon bind failed: {err}");
                return;
            }
        };
        if let Err(err) = socket.set_broadcast(true) {
            eprintln!("[hive-agent] beacon broadcast setup failed: {err}");
            return;
        }
        let beacon = DiscoveryBeacon {
            kind: NodeKind::Desktop,
            tcp_port,
            name: node_name,
        };
        let payload = match beacon.encode() {
            Ok(p) => p,
            Err(err) => {
                eprintln!("[hive-agent] beacon encode failed: {err:?}");
                return;
            }
        };
        let target = format!("255.255.255.255:{DISCOVERY_PORT}");
        loop {
            if let Err(err) = socket.send_to(&payload, &target) {
                eprintln!("[hive-agent] beacon send error: {err}");
            }
            thread::sleep(BEACON_INTERVAL);
        }
    });
}

fn main() -> io::Result<()> {
    let cfg = parse_args_from(std::env::args().skip(1))
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    let local_addr = listener.local_addr()?;
    let _tcp_port = local_addr.port();
    let is_loopback = matches!(local_addr.ip(), IpAddr::V4(v4) if v4.is_loopback())
        || matches!(local_addr.ip(), IpAddr::V6(v6) if v6.is_loopback());
    if cfg.enable_beacon && is_loopback && !cfg.allow_loopback_beacon {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to broadcast UDP discovery beacon while bound to loopback; bind to 0.0.0.0:<port> or pass --allow-loopback-beacon",
        ));
    }

    let auth_key = cfg.session_key.map(Arc::new);
    let active_clients = Arc::new(AtomicUsize::new(0));

    println!(
        "hive-agent listening on {} (protocol v1, auth={}, beacon={}, replay=mutual-nonce-kdf-v2, max_clients={MAX_CLIENTS})",
        local_addr,
        if auth_key.is_some() { "hmac-sha256+nonce-kdf" } else { "off" },
        if cfg.enable_beacon { "on" } else { "off" }
    );

    if cfg.enable_beacon {
        spawn_beacon_broadcaster(hive_core::internet::JSON_CONTROL_PORT, cfg.node_name.clone());
    }

    let bind_host = if is_loopback { "127.0.0.1" } else { "0.0.0.0" };
    phone::set_server_mode(cfg.server, cfg.enable_terminal);
    if cfg.install_service {
        if let Err(err) = install_service(cfg.server, cfg.enable_terminal, &cfg.node_name) {
            return Err(io::Error::new(io::ErrorKind::Other, err));
        }
        println!("hive-agent service installed. It starts on boot and does not store the hive code in the unit file.");
        return Ok(());
    }
    if cfg.enroll_stdin {
        if !cfg.confirm_enroll {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enrollment needs --confirm-enroll after you confirm this machine should join the hive",
            ));
        }
        let mut code = String::new();
        io::stdin().read_line(&mut code)?;
        let code = code.trim().to_string();
        phone::enroll_with_code(&code).map_err(|err| io::Error::new(io::ErrorKind::Other, err))?;
        println!("enrolled");
    }
    if let Err(err) = phone::PhonePlane::start(cfg.node_name.clone(), bind_host) {
        eprintln!("[hive-agent] phone/internet plane failed: {err}");
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let Some(slot) = try_acquire_client(&active_clients) else {
                    eprintln!("[hive-agent] max clients ({MAX_CLIENTS}) reached; dropping connection");
                    continue;
                };
                let key = auth_key.clone();
                thread::spawn(move || {
                    let _slot = slot;
                    handle_client(stream, key);
                });
            }
            Err(err) => {
                eprintln!("[hive-agent] accept error: {err}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_rejects_bad_flags_and_names() {
        assert!(parse_args_from(["--unknown".to_string()]).is_err());
        assert!(parse_args_from(["--key".to_string()]).is_err());
        assert!(parse_args_from(["--key".to_string(), "".to_string()]).is_err());
        assert!(parse_args_from(["--name".to_string(), "bad\nname".to_string()]).is_err());
        assert!(parse_args_from(["127.0.0.1:1".to_string(), "127.0.0.1:2".to_string()]).is_err());
        let ok = parse_args_from([
            "0.0.0.0:47821".to_string(),
            "--beacon".to_string(),
            "--name".to_string(),
            "devbox".to_string(),
        ])
        .unwrap();
        assert!(ok.enable_beacon);
        assert_eq!(ok.node_name, "devbox");
    }

    #[test]
    fn loopback_hello_heartbeat_and_replay_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, None);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Hello,
                seq: 1,
                payload: b"phone-a".to_vec(),
            },
            None,
        )
        .unwrap();
        let cap = read_frame(&mut client, None).unwrap().unwrap();
        assert_eq!(cap.kind, FrameKind::Capability);
        let cap_str = String::from_utf8(cap.payload).unwrap();
        assert!(cap_str.contains("\"node\":\"desktop\""));

        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Heartbeat,
                seq: 2,
                payload: b"ping".to_vec(),
            },
            None,
        )
        .unwrap();
        let pong = read_frame(&mut client, None).unwrap().unwrap();
        assert_eq!(pong.kind, FrameKind::Heartbeat);
        assert_eq!(pong.payload, b"ping");

        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Heartbeat,
                seq: 2,
                payload: b"replay".to_vec(),
            },
            None,
        )
        .unwrap();
        let err = read_frame(&mut client, None).unwrap().unwrap();
        assert_eq!(err.kind, FrameKind::Error);

        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn loopback_hmac_signed_frames_and_cross_reconnect_replay_rejected() {
        use hive_core::protocol::{compute_client_auth_proof, verify_server_auth_ok};

        let key = Arc::new(b"shared-hive-secret-key".to_vec());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let k_s1 = key.clone();
        let k_s2 = key.clone();
        let server = thread::spawn(move || {
            let (s1, _) = listener.accept().unwrap();
            handle_client(s1, Some(k_s1));
            let (s2, _) = listener.accept().unwrap();
            handle_client(s2, Some(k_s2));
        });

        let client_handshake = |stream: &mut TcpStream| -> [u8; 32] {
            let ch = read_frame(stream, Some(&key)).unwrap().unwrap();
            assert_eq!(ch.kind, FrameKind::Challenge);
            let s_nonce: [u8; SESSION_NONCE_LEN] = ch.payload.try_into().unwrap();
            let c_nonce = random_bytes_32().unwrap();
            let proof = compute_client_auth_proof(&key, &s_nonce, &c_nonce);
            let mut payload = Vec::with_capacity(SESSION_NONCE_LEN + 32);
            payload.extend_from_slice(&c_nonce);
            payload.extend_from_slice(&proof);
            write_frame(
                stream,
                &Frame {
                    kind: FrameKind::AuthProof,
                    seq: 1,
                    payload,
                },
                Some(&key),
            )
            .unwrap();
            let sess = derive_session_key(&key, &s_nonce, &c_nonce);
            let ok = read_frame(stream, Some(&sess)).unwrap().unwrap();
            assert_eq!(ok.kind, FrameKind::AuthOk);
            let ok_mac: [u8; 32] = ok.payload.try_into().unwrap();
            assert!(verify_server_auth_ok(&sess, &s_nonce, &c_nonce, &ok_mac));
            sess
        };

        // Connection 1: valid handshake + signed control frame.
        let mut c1 = TcpStream::connect(addr).unwrap();
        let sess1 = client_handshake(&mut c1);
        let captured_frame = Frame {
            kind: FrameKind::Control,
            seq: 1,
            payload: b"tap:0.5,0.5".to_vec(),
        };
        let captured_wire = captured_frame.encode_signed(&sess1).unwrap();
        c1.write_all(&captured_wire).unwrap();
        c1.flush().unwrap();
        let reply = read_frame(&mut c1, Some(&sess1)).unwrap().unwrap();
        assert_eq!(reply.kind, FrameKind::Control);
        assert_eq!(reply.payload, b"ack:tap:0.5,0.5");
        drop(c1);

        // Connection 2: replay exact captured raw wire bytes from connection 1 -> must close immediately.
        let mut c2 = TcpStream::connect(addr).unwrap();
        let sess2 = client_handshake(&mut c2);
        assert_ne!(sess1, sess2);
        c2.write_all(&captured_wire).unwrap();
        c2.flush().unwrap();
        let res = read_frame(&mut c2, Some(&sess2));
        assert!(matches!(res, Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof));
        drop(c2);
        server.join().unwrap();
    }

    #[test]
    fn invalid_header_closes_immediately_without_allocating_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, None);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let mut bad = [0u8; HEADER_LEN];
        bad[0..2].copy_from_slice(b"NO");
        bad[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        client.write_all(&bad).unwrap();
        client.flush().unwrap();

        let res = read_frame(&mut client, None);
        assert!(matches!(res, Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof));
        server.join().unwrap();
    }

    #[test]
    fn udp_discovery_beacon_loopback_roundtrip() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let dst = receiver.local_addr().unwrap();

        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let beacon = DiscoveryBeacon {
            kind: NodeKind::Desktop,
            tcp_port: 47821,
            name: "studio-pc".to_string(),
        };
        let bytes = beacon.encode().unwrap();
        sender.send_to(&bytes, dst).unwrap();

        let mut buf = [0u8; 128];
        let (n, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(DiscoveryBeacon::decode(&buf[..n]).unwrap(), beacon);
    }
}
