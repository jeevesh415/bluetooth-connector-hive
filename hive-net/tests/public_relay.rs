use std::time::{SystemTime, UNIX_EPOCH};

use hive_net::HiveNet;

#[test]
fn two_endpoints_exchange_control_over_public_iroh_relays() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hive-net-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let a = HiveNet::start(&dir.join("a.key")).expect("start a");
    let b = HiveNet::start(&dir.join("b.key")).expect("start b");
    a.allow_peer(&b.endpoint_id());
    b.allow_peer(&a.endpoint_id());

    let reply = a
        .send_control(&b.endpoint_id(), br#"{"type":"PING"}"#)
        .expect("public relay control exchange");
    assert!(String::from_utf8_lossy(&reply).contains("ok"));

    let incoming = (0..20).find_map(|_| {
        let got = b.poll_incoming();
        if got.is_none() {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        got
    });
    let incoming = incoming.expect("receiver saw control frame");
    assert_eq!(incoming.peer_id, a.endpoint_id());
    assert!(String::from_utf8_lossy(&incoming.payload).contains("PING"));

    a.send_file(&b.endpoint_id(), "hello-hive.txt", b"internet-file")
        .expect("public relay file transfer");
    let inbox = hive_net::inbox_dir().join("hello-hive.txt");
    let mut found = false;
    for _ in 0..30 {
        if inbox.is_file() {
            found = std::fs::read(&inbox).ok().as_deref() == Some(b"internet-file");
            if found {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(found, "received file missing from HiveInbox");
}
