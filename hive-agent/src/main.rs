//! Lightweight desktop Hive node agent.
//!
//! Speaks the exact `hive-core` binary framed protocol (magic `HV`, version 1, IEEE 802.3 CRC32,
//! 64-wide sliding-window replay guard) so Phone A can discover, verify, ping, and control
//! computers alongside Android phones inside one unified Hive.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use hive_core::protocol::{CodecError, Frame, FrameKind, ReplayGuard, HEADER_LEN, MAX_PAYLOAD_LEN};

const DEFAULT_BIND: &str = "127.0.0.1:47821";

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Result<Frame, CodecError>> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if len > MAX_PAYLOAD_LEN {
        return Ok(Err(CodecError::PayloadTooLarge(len)));
    }
    let mut full = Vec::with_capacity(HEADER_LEN + len);
    full.extend_from_slice(&header);
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    full.extend_from_slice(&payload);
    Ok(Frame::decode(&full))
}

fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let bytes = frame
        .encode()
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
            // Safe default: acknowledge receipt without executing arbitrary OS actions
            // until explicit owner-approved capability grants are wired.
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

fn handle_client(mut stream: TcpStream) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut replay = ReplayGuard::new();
    let mut next_seq = 0u64;

    loop {
        match read_frame(&mut stream) {
            Ok(Ok(frame)) => {
                if let Some(reply) = handle_frame(frame, &mut replay, &mut next_seq) {
                    if let Err(err) = write_frame(&mut stream, &reply) {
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
                let _ = write_frame(&mut stream, &err_frame);
            }
            Err(io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(io_err) => {
                eprintln!("[hive-agent] read error for {peer}: {io_err}");
                break;
            }
        }
    }
}

fn main() -> io::Result<()> {
    let bind_addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_BIND.to_string());
    let listener = TcpListener::bind(&bind_addr)?;
    println!("hive-agent listening on {bind_addr} (protocol v1, CRC32 + ReplayGuard)");

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                thread::spawn(move || handle_client(stream));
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
            handle_client(stream);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Hello,
                seq: 1,
                payload: b"phone-a".to_vec(),
            },
        )
        .unwrap();
        let cap = read_frame(&mut client).unwrap().unwrap();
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
        )
        .unwrap();
        let pong = read_frame(&mut client).unwrap().unwrap();
        assert_eq!(pong.kind, FrameKind::Heartbeat);
        assert_eq!(pong.payload, b"ping");

        // Replaying seq=2 must return Error frame.
        write_frame(
            &mut client,
            &Frame {
                kind: FrameKind::Heartbeat,
                seq: 2,
                payload: b"replay".to_vec(),
            },
        )
        .unwrap();
        let err = read_frame(&mut client).unwrap().unwrap();
        assert_eq!(err.kind, FrameKind::Error);

        drop(client);
        server.join().unwrap();
    }
}
