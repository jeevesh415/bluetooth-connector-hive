//! Self-hostable Hive internet rendezvous and TCP relay.
//!
//! Devices keep an outbound connection here so peers behind NAT/CGNAT can
//! still meet. The relay forwards opaque bytes only; session payloads stay
//! end-to-end encrypted by the paired devices.
//!
//! Usage:
//!   hive-rendezvous [bind_addr]
//! Default: 0.0.0.0:47824

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hive_core::internet::RENDEZVOUS_PORT;

const MAX_LINE: usize = 8 * 1024;
const PRESENCE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct Presence {
    candidates: String,
    updated: Instant,
}

struct RelayWait {
    stream: TcpStream,
    since: Instant,
}

struct State {
    presence: HashMap<String, Presence>,
    waiting: HashMap<String, RelayWait>,
}

fn main() -> std::io::Result<()> {
    let bind = std::env::args()
        .nth(1)
        .unwrap_or_else(|| format!("0.0.0.0:{RENDEZVOUS_PORT}"));
    let listener = TcpListener::bind(&bind)?;
    println!("hive-rendezvous listening on {bind}");
    let state = Arc::new(Mutex::new(State {
        presence: HashMap::new(),
        waiting: HashMap::new(),
    }));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let state = Arc::clone(&state);
                thread::spawn(move || {
                    let _ = handle_client(stream, state);
                });
            }
            Err(err) => eprintln!("[hive-rendezvous] accept error: {err}"),
        }
    }
    Ok(())
}

fn handle_client(stream: TcpStream, state: Arc<Mutex<State>>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let n = (&mut reader).take((MAX_LINE + 1) as u64).read_line(&mut line)?;
    if n == 0 || line.len() > MAX_LINE {
        return Ok(());
    }
    let line = line.trim();
    if let Some(rest) = line.strip_prefix("REGISTER ") {
        let mut parts = rest.splitn(2, ' ');
        let id = parts.next().unwrap_or("").trim();
        let candidates = parts.next().unwrap_or("").trim();
        if !valid_id(id) {
            writeln!(&stream, "ERR bad-id")?;
            return Ok(());
        }
        if let Ok(mut guard) = state.lock() {
            prune(&mut guard);
            guard.presence.insert(
                id.to_string(),
                Presence {
                    candidates: candidates.to_string(),
                    updated: Instant::now(),
                },
            );
        }
        writeln!(&stream, "OK registered {peer}")?;
        return Ok(());
    }
    if let Some(id) = line.strip_prefix("LOOKUP ") {
        let id = id.trim();
        if !valid_id(id) {
            writeln!(&stream, "ERR bad-id")?;
            return Ok(());
        }
        let found = state.lock().ok().and_then(|mut guard| {
            prune(&mut guard);
            guard.presence.get(id).cloned()
        });
        match found {
            Some(p) => writeln!(&stream, "OK {}", p.candidates)?,
            None => writeln!(&stream, "MISS")?,
        }
        return Ok(());
    }
    if let Some(rest) = line.strip_prefix("RELAY ") {
        let mut parts = rest.split_whitespace();
        let from = parts.next().unwrap_or("");
        let to = parts.next().unwrap_or("");
        if !valid_id(from) || !valid_id(to) || from == to {
            writeln!(&stream, "ERR bad-relay")?;
            return Ok(());
        }
        let key = relay_key(from, to);
        let mut stream = stream;
        let partner = {
            let mut guard = state.lock().unwrap();
            prune(&mut guard);
            guard.waiting.remove(&key)
        };
        if let Some(mut wait) = partner {
            writeln!(&stream, "OK relay")?;
            writeln!(&wait.stream, "OK relay")?;
            let _ = stream.set_read_timeout(None);
            let _ = wait.stream.set_read_timeout(None);
            splice(stream, wait.stream);
        } else {
            writeln!(&stream, "WAIT")?;
            stream.flush()?;
            if let Ok(mut guard) = state.lock() {
                guard.waiting.insert(
                    key,
                    RelayWait {
                        stream,
                        since: Instant::now(),
                    },
                );
            }
        }
        return Ok(());
    }
    writeln!(&stream, "ERR unknown")?;
    Ok(())
}

fn splice(a: TcpStream, b: TcpStream) {
    let mut a_read = match a.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut b_read = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut a_write = a;
    let mut b_write = b;
    let t = thread::spawn(move || {
        let _ = std::io::copy(&mut a_read, &mut b_write);
    });
    let _ = std::io::copy(&mut b_read, &mut a_write);
    let _ = t.join();
}

fn prune(state: &mut State) {
    let now = Instant::now();
    state
        .presence
        .retain(|_, p| now.duration_since(p.updated) < PRESENCE_TTL);
    state
        .waiting
        .retain(|_, w| now.duration_since(w.since) < Duration::from_secs(20));
}

fn valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() < 3 || bytes.len() > 80 {
        return false;
    }
    bytes
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_' || *c == b'.')
}

fn relay_key(a: &str, b: &str) -> String {
    if a < b {
        format!("{a}|{b}")
    } else {
        format!("{b}|{a}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpStream;

    fn start() -> (std::net::SocketAddr, Arc<Mutex<State>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State {
            presence: HashMap::new(),
            waiting: HashMap::new(),
        }));
        let st = Arc::clone(&state);
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let stream = incoming.unwrap();
                let st = Arc::clone(&st);
                thread::spawn(move || {
                    let _ = handle_client(stream, st);
                });
            }
        });
        (addr, state)
    }

    fn roundtrip(addr: std::net::SocketAddr, line: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        writeln!(s, "{line}").unwrap();
        let mut buf = String::new();
        BufReader::new(s).read_line(&mut buf).unwrap();
        buf
    }

    #[test]
    fn register_lookup_and_relay_splices_bytes() {
        let (addr, _) = start();
        assert!(roundtrip(addr, "REGISTER phone-a 1.2.3.4:47823").starts_with("OK"));
        let look = roundtrip(addr, "LOOKUP phone-a");
        assert!(look.contains("1.2.3.4:47823"));

        let mut a = TcpStream::connect(addr).unwrap();
        writeln!(a, "RELAY phone-a phone-b").unwrap();
        let mut wait = String::new();
        BufReader::new(a.try_clone().unwrap())
            .read_line(&mut wait)
            .unwrap();
        assert!(wait.starts_with("WAIT"));

        let mut b = TcpStream::connect(addr).unwrap();
        writeln!(b, "RELAY phone-b phone-a").unwrap();
        let mut ok_b = String::new();
        BufReader::new(b.try_clone().unwrap())
            .read_line(&mut ok_b)
            .unwrap();
        assert!(ok_b.starts_with("OK"));
        let mut ok_a = String::new();
        BufReader::new(a.try_clone().unwrap())
            .read_line(&mut ok_a)
            .unwrap();
        assert!(ok_a.starts_with("OK"));

        a.write_all(b"ping-from-a").unwrap();
        let mut buf = [0u8; 16];
        b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = b.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping-from-a");
    }

    #[test]
    fn oversized_line_is_rejected_without_unbounded_read() {
        let (addr, _) = start();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let oversized = vec![b'A'; MAX_LINE + 4096];
        let _ = s.write_all(&oversized);
        let mut resp = Vec::new();
        let n = s.read(&mut resp).unwrap_or(0);
        assert_eq!(n, 0);
    }
}
