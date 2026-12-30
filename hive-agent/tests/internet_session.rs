use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hive_net::HiveNet;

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
fn phone_and_desktop_nodes_pair_control_screen_and_files() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hive-agent-iroh-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let phone_inbox = dir.join("phone");
    let desktop_inbox = dir.join("desktop");
    let phone = HiveNet::start_with_dirs(&dir.join("phone.key"), &phone_inbox, &phone_inbox).unwrap();
    let desktop =
        HiveNet::start_with_dirs(&dir.join("desktop.key"), &desktop_inbox, &desktop_inbox).unwrap();

    desktop.open_pairing();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..50 {
                if let Some(peer) = desktop.poll_pair_request() {
                    desktop.confirm_pair(&peer, true);
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        phone.request_pair(&desktop.endpoint_id(), "phone-a").unwrap();
    });
    phone.allow_peer(&desktop.endpoint_id());

    let desktop = Arc::new(desktop);
    let server = Arc::clone(&desktop);
    std::thread::spawn(move || {
        let incoming = loop {
            if let Some(session) = server.poll_incoming_session() {
                break session;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let mut io = SessionIo {
            net: Arc::clone(&server),
            id: incoming.id,
            buf: Vec::new(),
            pos: 0,
        };
        let hello = read_frame(&mut io);
        assert!(hello.contains("HELLO") || hello.contains("COMMAND"));
        write_frame(
            &mut io,
            r#"{"v":1,"type":"RESULT","seq":2,"ts":1,"payload":{"requestId":"r1","status":"ok","result":{"pong":true}}}"#,
        );
    });

    let session = phone.connect_control(&desktop.endpoint_id()).unwrap();
    let mut client = SessionIo {
        net: Arc::new(phone),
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

    client.net.start_screen_stream(&desktop.endpoint_id()).unwrap();
    for _ in 0..40 {
        if desktop.poll_screen_request().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    desktop.push_screen_frame(b"desktop-jpeg").unwrap();
    let mut frame = None;
    for _ in 0..40 {
        frame = client.net.latest_screen_frame();
        if frame.as_deref() == Some(b"desktop-jpeg".as_slice()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(frame.as_deref(), Some(b"desktop-jpeg".as_slice()));

    let source = dir.join("from-phone.bin");
    std::fs::write(&source, b"phone-to-desktop-bytes").unwrap();
    client
        .net
        .send_file_path(&desktop.endpoint_id(), &source, "from-phone.bin")
        .unwrap();
    let stored = desktop_inbox.join("from-phone.bin");
    let mut ok = false;
    for _ in 0..40 {
        if std::fs::read(&stored).ok().as_deref() == Some(b"phone-to-desktop-bytes".as_slice()) {
            ok = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(ok);
    let download = dir.join("back.bin");
    client
        .net
        .request_file(&desktop.endpoint_id(), "from-phone.bin", &download)
        .unwrap();
    assert_eq!(std::fs::read(download).unwrap(), b"phone-to-desktop-bytes");
}
