use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use hive_net::HiveNet;

fn temp_dir() -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hive-net-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_session(net: &HiveNet) -> hive_net::IncomingSession {
    for _ in 0..40 {
        if let Some(session) = net.poll_incoming_session() {
            return session;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("incoming session missing");
}

fn read_until(net: &HiveNet, id: u64, needle: &str) -> Vec<u8> {
    let mut got = Vec::new();
    for _ in 0..40 {
        match net.session_read(id, 64 * 1024) {
            Ok(chunk) if !chunk.is_empty() => {
                got.extend_from_slice(&chunk);
                if String::from_utf8_lossy(&got).contains(needle) {
                    return got;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    got
}

#[test]
fn two_endpoints_pair_control_screen_and_file_over_public_relays() {
    let dir = temp_dir();
    let inbox_a = dir.join("inbox-a");
    let inbox_b = dir.join("inbox-b");
    let a = HiveNet::start_with_dirs(&dir.join("a.key"), &inbox_a, &inbox_a).expect("start a");
    let b = HiveNet::start_with_dirs(&dir.join("b.key"), &inbox_b, &inbox_b).expect("start b");

    b.open_pairing();
    let pair = std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            for _ in 0..40 {
                if let Some(peer) = b.poll_pair_request() {
                    b.confirm_pair(&peer, true);
                    return peer;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            panic!("pair request missing");
        });
        a.request_pair(&b.endpoint_id(), "phone-a")
            .expect("pairing confirmed");
        waiter.join().unwrap()
    });
    assert_eq!(pair, a.endpoint_id());
    a.allow_peer(&b.endpoint_id());

    let session_a = a.connect_control(&b.endpoint_id()).expect("control session");
    a.session_write(session_a, br#"{"type":"PING","requestId":"1"}"#)
        .expect("write ping");
    let incoming = wait_session(&b);
    assert_eq!(incoming.peer_id, a.endpoint_id());
    let ping = read_until(&b, incoming.id, "PING");
    assert!(String::from_utf8_lossy(&ping).contains("PING"));
    b.session_write(incoming.id, br#"{"type":"PONG","ok":true,"echo":"PING"}"#)
        .expect("write real reply");
    let pong = read_until(&a, session_a, "PONG");
    assert!(
        String::from_utf8_lossy(&pong).contains("\"ok\":true"),
        "expected a real control reply, got {}",
        String::from_utf8_lossy(&pong)
    );

    a.start_screen_stream(&b.endpoint_id()).expect("start screen");
    let mut screen_peer = None;
    for _ in 0..40 {
        screen_peer = b.poll_screen_request();
        if screen_peer.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(screen_peer.as_deref(), Some(a.endpoint_id().as_str()));
    b.push_screen_frame(b"jpeg-frame-bytes").expect("push frame");
    let mut frame = None;
    for _ in 0..40 {
        frame = a.latest_screen_frame();
        if frame.as_deref() == Some(b"jpeg-frame-bytes".as_slice()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(frame.as_deref(), Some(b"jpeg-frame-bytes".as_slice()));
    a.stop_screen_stream();

    let source = dir.join("payload.bin");
    let mut payload = vec![0u8; 2 * 1024 * 1024];
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    std::fs::File::create(&source)
        .unwrap()
        .write_all(&payload)
        .unwrap();
    a.send_file_path(&b.endpoint_id(), &source, "payload.bin")
        .expect("stream file to disk");
    let received = inbox_b.join("payload.bin");
    let mut found = false;
    for _ in 0..40 {
        if received.is_file() && std::fs::read(&received).ok().as_deref() == Some(payload.as_slice())
        {
            found = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(found, "streamed file missing or corrupt");

    let download = dir.join("download.bin");
    a.request_file(&b.endpoint_id(), "payload.bin", &download)
        .expect("download file from peer");
    assert_eq!(std::fs::read(&download).unwrap(), payload);
}

#[test]
fn pairing_denial_returns_promptly() {
    let dir = temp_dir();
    let a = HiveNet::start(&dir.join("deny-a.key")).expect("start a");
    let b = HiveNet::start(&dir.join("deny-b.key")).expect("start b");
    b.open_pairing();
    let started = std::time::Instant::now();
    let denied = std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..40 {
                if let Some(peer) = b.poll_pair_request() {
                    b.confirm_pair(&peer, false);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        a.request_pair(&b.endpoint_id(), "phone-a")
    });
    assert!(denied.is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
}
