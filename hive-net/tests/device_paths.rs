use std::time::{SystemTime, UNIX_EPOCH};

use hive_core::hive_auth::{controller_public_key, hex};
use hive_net::HiveNet;

fn dirs(label: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hive-{label}-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    (dir.join("key"), dir.join("inbox"), dir.join("files"))
}

#[test]
fn proved_controller_receives_phone_screen_frames() {
    let (node_key, node_inbox, node_files) = dirs("phone-node");
    let (ctrl_key, ctrl_inbox, ctrl_files) = dirs("phone-ctrl");
    let salt = b"0123456789abcdef";
    let public = hex(&controller_public_key("correct-horse", salt).unwrap());

    let node = HiveNet::start_with_dirs(&node_key, &node_inbox, &node_files).unwrap();
    node.set_hive_public_key(&public).unwrap();
    let node_id = node.endpoint_id();

    let controller = HiveNet::start_with_dirs(&ctrl_key, &ctrl_inbox, &ctrl_files).unwrap();
    assert!(controller.start_screen_stream(&node_id).is_err());
    controller.cache_controller("correct-horse", &hex(salt)).unwrap();
    controller.prove_peer(&node_id).unwrap();
    controller.start_screen_stream(&node_id).unwrap();

    let jpeg = b"fake-phone-jpeg-frame";
    let mut pushed = false;
    for _ in 0..40 {
        if node.poll_screen_request().is_some() {
            node.push_screen_frame(jpeg).unwrap();
            pushed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(pushed, "phone node did not receive a screen request");

    let mut got = None;
    for _ in 0..40 {
        if let Some(frame) = controller.latest_screen_frame() {
            if frame == jpeg {
                got = Some(frame);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(got.as_deref(), Some(jpeg.as_slice()));
}

#[test]
fn server_terminal_requires_proof_and_owner_enrollment() {
    let (server_key, server_inbox, server_files) = dirs("term-server");
    let (ctrl_key, ctrl_inbox, ctrl_files) = dirs("term-ctrl");
    let (bad_key, bad_inbox, bad_files) = dirs("term-bad");
    let salt = b"0123456789abcdef";
    let public = hex(&controller_public_key("correct-horse", salt).unwrap());

    let server = HiveNet::start_with_dirs(&server_key, &server_inbox, &server_files).unwrap();
    server.set_hive_public_key(&public).unwrap();
    let server_id = server.endpoint_id();

    let controller = HiveNet::start_with_dirs(&ctrl_key, &ctrl_inbox, &ctrl_files).unwrap();
    controller.cache_controller("correct-horse", &hex(salt)).unwrap();
    controller.prove_peer(&server_id).unwrap();
    let _ = controller.open_terminal(&server_id);
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert!(server.poll_terminal_request().is_none());

    server.set_terminal_enabled(true);
    let bad = HiveNet::start_with_dirs(&bad_key, &bad_inbox, &bad_files).unwrap();
    bad.cache_controller("wrong-code!", &hex(salt)).unwrap();
    assert!(bad.prove_peer(&server_id).is_err());
    assert!(bad.open_terminal(&server_id).is_err());

    controller.open_terminal(&server_id).unwrap();
    let mut opened = false;
    for _ in 0..40 {
        if server.poll_terminal_request().as_deref() == Some(controller.endpoint_id().as_str()) {
            opened = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(opened, "proved controller did not open the enrolled terminal");
    controller.terminal_write(b"echo hive-terminal\n").unwrap();
    let mut saw = false;
    for _ in 0..40 {
        if let Some(chunk) = server.terminal_read() {
            if chunk.windows(4).any(|w| w == b"echo") {
                saw = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(saw, "server did not receive terminal input");
    server.terminal_write(b"hive-terminal\n").unwrap();
    let mut echoed = false;
    for _ in 0..40 {
        if let Some(chunk) = controller.terminal_read() {
            if chunk.windows(13).any(|w| w == b"hive-terminal") {
                echoed = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(echoed, "controller did not receive terminal output");
}
