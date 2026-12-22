//! Lightweight desktop Hive node agent.
//!
//! Speaks the `hive-core` binary framed protocol (magic `HV`, version 1, IEEE 802.3 CRC32,
//! 64-wide sliding-window replay guard, optional RFC 2104 HMAC-SHA256 authentication) and can
//! broadcast a compact `HIVE1` UDP discovery beacon so Phone A finds it automatically.
//!
//! Usage:
//!   hive-agent [bind_addr] [--key <secret>] [--beacon] [--name <device-name>]
//! Environment:
//!   HIVE_SESSION_KEY  Shared session key enabling mandatory HMAC-SHA256 framing.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hive_core::discovery::{DiscoveryBeacon, NodeKind, DISCOVERY_PORT};
use hive_core::protocol::{
    CodecError, Frame, FrameKind, ReplayGuard, AUTH_TAG_LEN, HEADER_LEN, MAX_PAYLOAD_LEN,
};

const DEFAULT_BIND: &str = "127.0.0.1:47821";
const BEACON_INTERVAL: Duration = Duration::from_secs(2);

struct Config {
    bind_addr: String,
    session_key: Option<Vec<u8>>,
    enable_beacon: bool,
    node_name: String,
}

fn parse_args() -> Config {
    let mut bind_addr = DEFAULT_BIND.to_string();
    let mut session_key = std::env::var("HIVE_SESSION_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.into_bytes());
    let mut enable_beacon = false;
    let mut node_name = format!("hive-{}-{}", std::env::consts::OS, std::env::consts::ARCH);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--key" => {
                if let Some(k) = args.next() {
                    if !k.is_empty() {
                        session_key = Some(k.into_bytes());
                    }
                }
            }
            "--beacon" => enable_beacon = true,
            "--name" => {
                if let Some(n) = args.next() {
                    if !n.is_empty() {
                        node_name = n;
                    }
                }
            }
            other if !other.starts_with('-') => bind_addr = other.to_string(),
            _ => {}
        }
    }

    Config {
        bind_addr,
        session_key,
        enable_beacon,
        node_name,
    }
}

fn read_frame<R: Read>(reader: &mut R, auth_key: Option<&[u8]>) -> io::Result<Result<Frame, CodecError>> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if len > MAX_PAYLOAD_LEN {
        return Ok(Err(CodecError::PayloadTooLarge(len)));
    }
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
        *next_seq += 1;
        return Some(Frame {
            kind: FrameKind::Error,
            seq: *next_seq,
            payload: b"replay_or_invalid_seq".to_vec(),
        });
    }

    *next_seq += 1;
    let resp_seq = *next_seq;
    match frame.kind {
        FrameKind::Hello => Some(Frame {
            kind: FrameKind::Capability,
            seq: resp_seq,
            payload: format!(
                "{{\"node\":\"desktop\",\"os\":\"{}\",\"arch\":\"{}\",\"caps\":[\"heartbeat\",\"capability\",\"control.dryrun\"]}}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
            .into_bytes(),
        }),
        FrameKind::Heartbeat => Some(Frame {
            kind: FrameKind::Heartbeat,
            seq: resp_seq,
            payload: frame.payload,
        }),
        FrameKind::Capability => Some(Frame {
            kind: FrameKind::Capability,
            seq: resp_seq,
            payload: b"[\"heartbeat\",\"capability\",\"control.dryrun\"]".to_vec(),
        }),
        FrameKind::Control => {
            let mut body = b"ack:".to_vec();
            body.extend_from_slice(&frame.payload);
            Some(Frame {
                kind: FrameKind::Control,
                seq: resp_seq,
                payload: body,
            })
        }
        _ => None,
    }
}

fn handle_client(mut stream: TcpStream, auth_key: Option<Arc<Vec<u8>>>) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let key_ref = auth_key.as_deref().map(|v| v.as_slice());
    let mut replay = ReplayGuard::new();
    let mut next_seq = 0u64;

    loop {
        match read_frame(&mut stream, key_ref) {
            Ok(Ok(frame)) => {
                if let Some(reply) = handle_frame(frame, &mut replay, &mut next_seq) {
                    if let Err(err) = write_frame(&mut stream, &reply, key_ref) {
                        eprintln!("[hive-agent] write error for {peer}: {err}");
                        break;
                    }
                }
            }
            Ok(Err(codec_err)) => {
                next_seq += 1;
                let err_frame = Frame {
                    kind: FrameKind::Error,
                    seq: next_seq,
                    payload: format!("codec:{codec_err:?}").into_bytes(),
                };
                let _ = write_frame(&mut stream, &err_frame, key_ref);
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
    let cfg = parse_args();
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    let tcp_port = listener.local_addr()?.port();
    let auth_key = cfg.session_key.map(Arc::new);

    println!(
        "hive-agent listening on {} (protocol v1, auth={}, beacon={})",
        cfg.bind_addr,
        if auth_key.is_some() { "hmac-sha256" } else { "off" },
        if cfg.enable_beacon { "on" } else { "off" }
    );

    if cfg.enable_beacon {
        spawn_beacon_broadcaster(tcp_port, cfg.node_name);
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let key = auth_key.clone();
                thread::spawn(move || handle_client(stream, key));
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
    fn loopback_hmac_signed_frames_accept_valid_and_reject_wrong_key() {
        let key = Arc::new(b"shared-hive-secret-key".to_vec());
        let server_key = key.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(stream, Some(server_key));
        });

        let mut client = TcpStream::connect(addr).unwrap();
        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Control,
                seq: 1,
                payload: b"tap:0.5,0.5".to_vec(),
            },
            Some(&key),
        )
        .unwrap();
        let reply = read_frame(&mut client, Some(&key)).unwrap().unwrap();
        assert_eq!(reply.kind, FrameKind::Control);
        assert_eq!(reply.payload, b"ack:tap:0.5,0.5");

        // Wrong key must trigger Error(codec:AuthenticationFailed).
        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Control,
                seq: 2,
                payload: b"tap:0.1,0.1".to_vec(),
            },
            Some(b"wrong-key"),
        )
        .unwrap();
        let err = read_frame(&mut client, Some(&key)).unwrap().unwrap();
        assert_eq!(err.kind, FrameKind::Error);
        assert!(String::from_utf8_lossy(&err.payload).contains("AuthenticationFailed"));

        drop(client);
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
