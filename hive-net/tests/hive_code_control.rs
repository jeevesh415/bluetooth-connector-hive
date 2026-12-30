use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hive_core::hive_auth::{controller_public_key, hex};
use hive_net::{publish_presence, HiveNet, HivePresence};

fn read_frame(reader: &mut dyn Read) -> String {
    let mut lenb = [0u8; 4];
    reader.read_exact(&mut lenb).unwrap();
    let len = u32::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

fn write_frame(writer: &mut dyn Write, json: &str) {
    writer.write_all(&(json.len() as u32).to_be_bytes()).unwrap();
    writer.write_all(json.as_bytes()).unwrap();
    writer.flush().unwrap();
}

struct SessionIo {
    net: Arc<HiveNet>,
    id: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for SessionIo {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.net.session_read(self.id, 64 * 1024) {
                Ok(chunk) if chunk.is_empty() => continue,
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(err) => return Err(std::io::Error::new(std::io::ErrorKind::Other, err)),
            }
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for SessionIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.net
            .session_write(self.id, buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn code_only_controller_discovers_node_and_wrong_code_fails() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hive-code-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let node_dir = dir.join("node-discovery");
    let controller_dir = dir.join("controller-discovery");
    std::fs::create_dir_all(&node_dir).unwrap();
    std::fs::create_dir_all(&controller_dir).unwrap();
    std::env::set_var("HIVE_DISCOVERY_DIR", &node_dir);

    let code = "correct-horse";
    let salt_hex = format!("{stamp:032x}");
    let salt_hex = salt_hex[salt_hex.len() - 32..].to_string();
    let salt = hive_core::hive_auth::unhex(&salt_hex).unwrap();
    let public = hex(&controller_public_key(code, &salt).unwrap());
    let topic = hex(&hive_core::hive_auth::discovery_seed(code, &salt).unwrap());

    let node = HiveNet::start_with_dirs(&dir.join("node.key"), &dir.join("node"), &dir.join("node")).unwrap();
    let node_id = node.endpoint_id();
    node.set_hive_public_key(&public).unwrap();
    publish_presence(
        &topic,
        &HivePresence {
            endpoint_id: node_id.clone(),
            name: "enrolled-node".into(),
            kind: "desktop".into(),
            salt_hex: salt_hex.clone(),
            public_key_hex: public.clone(),
            caps: "screen,input,files".into(),
        },
    )
    .unwrap();

    let node = Arc::new(node);
    let server = Arc::clone(&node);
    std::thread::spawn(move || {
        let incoming = loop {
            if let Some(session) = server.poll_incoming_session() {
                break session;
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
        };
        let mut io = SessionIo {
            net: Arc::clone(&server),
            id: incoming.id,
            buf: Vec::new(),
            pos: 0,
        };
        let command = read_frame(&mut io);
        assert!(command.contains("COMMAND"));
        write_frame(
            &mut io,
            r#"{"v":1,"type":"RESULT","seq":2,"ts":1,"payload":{"requestId":"r1","status":"ok","result":{"pong":true}}}"#,
        );
    });

    std::env::set_var("HIVE_DISCOVERY_DIR", &controller_dir);
    let mut found = Vec::new();
    for _ in 0..20 {
        found = hive_net::poll_presence(&topic).unwrap();
        if found.iter().any(|item| item.endpoint_id == node_id) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    let peer = found
        .iter()
        .find(|item| item.endpoint_id == node_id)
        .expect("enrolled node discovered without the node's local discovery files");

    let controller =
        HiveNet::start_with_dirs(&dir.join("ctrl.key"), &dir.join("ctrl"), &dir.join("ctrl")).unwrap();
    assert!(controller.connect_control(&peer.endpoint_id).is_err());

    let bad = HiveNet::start_with_dirs(&dir.join("bad.key"), &dir.join("bad"), &dir.join("bad")).unwrap();
    bad.cache_controller("wrong-code!", &salt_hex).unwrap();
    assert!(bad.prove_peer(&peer.endpoint_id).is_err());
    assert!(bad.connect_control(&peer.endpoint_id).is_err());

    controller.cache_controller(code, &salt_hex).unwrap();
    controller.prove_peer(&peer.endpoint_id).unwrap();
    let session = controller.connect_control(&peer.endpoint_id).unwrap();
    let mut client = SessionIo {
        net: Arc::new(controller),
        id: session,
        buf: Vec::new(),
        pos: 0,
    };
    write_frame(
        &mut client,
        r#"{"v":1,"type":"COMMAND","seq":1,"ts":1,"payload":{"capability":"device.info","operation":"get","requestId":"r1"}}"#,
    );
    let reply = read_frame(&mut client);
    assert!(reply.contains("\"status\":\"ok\""));
    assert!(reply.contains("\"pong\":true"));
}
