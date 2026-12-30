//! Zero-setup internet transport for Hive.
//!
//! iroh dials peers by public key, hole-punches a direct QUIC path when it can,
//! and falls back to n0 public relays. No owner-hosted server is required.

mod pairing;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

pub use pairing::{pairing_topic, publish_pairing, resolve_pairing, PairingOffer};

pub const CONTROL_ALPN: &[u8] = b"hive/1";
pub const FILE_ALPN: &[u8] = b"hive-file/1";
pub const SCREEN_ALPN: &[u8] = b"hive-screen/1";
pub const PAIR_ALPN: &[u8] = b"hive-pair/1";

pub struct HiveNet {
    runtime: Runtime,
    endpoint: Endpoint,
    allowed: Arc<Mutex<HashSet<String>>>,
    pairing_open: Arc<Mutex<bool>>,
    pending_pair: Arc<Mutex<Option<String>>>,
    incoming: Mutex<mpsc::UnboundedReceiver<IncomingControl>>,
    incoming_tx: mpsc::UnboundedSender<IncomingControl>,
    frames: Arc<Mutex<Option<Vec<u8>>>>,
}

pub struct IncomingControl {
    pub peer_id: String,
    pub payload: Vec<u8>,
}

impl HiveNet {
    pub fn start(secret_path: &Path) -> Result<Self, String> {
        let runtime = Runtime::new().map_err(|e| e.to_string())?;
        let secret = load_or_create_secret(secret_path)?;
        let endpoint = runtime
            .block_on(async {
                Endpoint::builder(presets::N0)
                    .secret_key(secret)
                    .alpns(vec![
                        CONTROL_ALPN.to_vec(),
                        FILE_ALPN.to_vec(),
                        SCREEN_ALPN.to_vec(),
                        PAIR_ALPN.to_vec(),
                    ])
                    .bind()
                    .await
            })
            .map_err(|e| e.to_string())?;
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let net = Self {
            runtime,
            endpoint,
            allowed: Arc::new(Mutex::new(HashSet::new())),
            pairing_open: Arc::new(Mutex::new(false)),
            pending_pair: Arc::new(Mutex::new(None)),
            incoming: Mutex::new(incoming_rx),
            incoming_tx,
            frames: Arc::new(Mutex::new(None)),
        };
        net.spawn_accept_loop();
        net.runtime.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(8), net.endpoint.online()).await;
        });
        Ok(net)
    }

    pub fn endpoint_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    pub fn allow_peer(&self, peer_id: &str) {
        if let Ok(mut allowed) = self.allowed.lock() {
            allowed.insert(peer_id.to_string());
        }
    }

    pub fn revoke_peer(&self, peer_id: &str) {
        if let Ok(mut allowed) = self.allowed.lock() {
            allowed.remove(peer_id);
        }
    }

    pub fn is_allowed(&self, peer_id: &str) -> bool {
        self.allowed
            .lock()
            .map(|allowed| allowed.contains(peer_id))
            .unwrap_or(false)
    }

    pub fn send_control(&self, peer_id: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        if !self.is_allowed(peer_id) {
            return Err("peer is not paired".into());
        }
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let payload = payload.to_vec();
        self.runtime.block_on(async move {
            let conn = endpoint
                .connect(EndpointAddr::from(peer), CONTROL_ALPN)
                .await
                .map_err(|e| e.to_string())?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            write_frame(&mut send, &payload).await?;
            send.finish().map_err(|e| e.to_string())?;
            let reply = read_frame(&mut recv).await?;
            conn.close(0u8.into(), b"done");
            Ok(reply)
        })
    }

    pub fn send_file(&self, peer_id: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        if !self.is_allowed(peer_id) {
            return Err("peer is not paired".into());
        }
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let name = name.to_string();
        let bytes = bytes.to_vec();
        self.runtime.block_on(async move {
            let conn = endpoint
                .connect(EndpointAddr::from(peer), FILE_ALPN)
                .await
                .map_err(|e| e.to_string())?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let header = format!("{{\"name\":\"{}\",\"size\":{}}}", escape(&name), bytes.len());
            write_frame(&mut send, header.as_bytes()).await?;
            send.write_all(&bytes).await.map_err(|e| e.to_string())?;
            send.finish().map_err(|e| e.to_string())?;
            let ack = read_frame(&mut recv).await?;
            conn.close(0u8.into(), b"done");
            if ack != b"ok" {
                return Err("file receiver rejected transfer".into());
            }
            Ok(())
        })
    }

    pub fn poll_incoming(&self) -> Option<IncomingControl> {
        self.incoming.lock().ok()?.try_recv().ok()
    }

    pub fn open_pairing(&self) {
        if let Ok(mut open) = self.pairing_open.lock() {
            *open = true;
        }
    }

    pub fn close_pairing(&self) {
        if let Ok(mut open) = self.pairing_open.lock() {
            *open = false;
        }
    }

    pub fn poll_pair_request(&self) -> Option<String> {
        self.pending_pair.lock().ok()?.clone()
    }

    pub fn confirm_pair(&self, peer_id: &str, accept: bool) {
        if accept {
            self.allow_peer(peer_id);
        }
        if let Ok(mut pending) = self.pending_pair.lock() {
            *pending = None;
        }
        self.close_pairing();
    }

    pub fn request_pair(&self, peer_id: &str, local_name: &str) -> Result<(), String> {
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let local_name = local_name.to_string();
        let local_id = self.endpoint_id();
        self.runtime.block_on(async move {
            let conn = endpoint
                .connect(EndpointAddr::from(peer), PAIR_ALPN)
                .await
                .map_err(|e| e.to_string())?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let body = format!("{{\"id\":\"{local_id}\",\"name\":\"{}\"}}", escape(&local_name));
            write_frame(&mut send, body.as_bytes()).await?;
            send.finish().map_err(|e| e.to_string())?;
            let reply = read_frame(&mut recv).await?;
            conn.close(0u8.into(), b"done");
            if reply == b"yes" {
                Ok(())
            } else {
                Err("pairing was not confirmed on the other device".into())
            }
        })
    }

    pub fn latest_screen_frame(&self) -> Option<Vec<u8>> {
        self.frames.lock().ok()?.clone()
    }

    pub fn send_screen_frame(&self, peer_id: &str, jpeg: &[u8]) -> Result<(), String> {
        if !self.is_allowed(peer_id) {
            return Err("peer is not paired".into());
        }
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let jpeg = jpeg.to_vec();
        self.runtime.block_on(async move {
            let conn = endpoint
                .connect(EndpointAddr::from(peer), SCREEN_ALPN)
                .await
                .map_err(|e| e.to_string())?;
            let (mut send, _recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            write_frame(&mut send, &jpeg).await?;
            send.finish().map_err(|e| e.to_string())?;
            conn.close(0u8.into(), b"done");
            Ok(())
        })
    }

    fn spawn_accept_loop(&self) {
        let endpoint = self.endpoint.clone();
        let allowed = Arc::clone(&self.allowed);
        let pairing_open = Arc::clone(&self.pairing_open);
        let pending_pair = Arc::clone(&self.pending_pair);
        let frames = Arc::clone(&self.frames);
        let tx = self.incoming_tx.clone();
        self.runtime.spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let allowed = Arc::clone(&allowed);
                let pairing_open = Arc::clone(&pairing_open);
                let pending_pair = Arc::clone(&pending_pair);
                let frames = Arc::clone(&frames);
                let tx = tx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let peer_id = conn.remote_id().to_string();
                    let alpn = conn.alpn();
                    if alpn == PAIR_ALPN {
                        let open = pairing_open.lock().map(|v| *v).unwrap_or(false);
                        if !open {
                            conn.close(1u8.into(), b"pairing-closed");
                            return;
                        }
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let _ = read_frame(&mut recv).await;
                            if let Ok(mut pending) = pending_pair.lock() {
                                *pending = Some(peer_id.clone());
                            }
                            let accepted = wait_for_pair_decision(&allowed, &peer_id).await;
                            let _ = write_frame(&mut send, if accepted { b"yes" } else { b"no" }).await;
                            let _ = send.finish();
                        }
                        conn.closed().await;
                        return;
                    }
                    let paired = allowed
                        .lock()
                        .map(|set| set.contains(&peer_id))
                        .unwrap_or(false);
                    if !paired {
                        conn.close(1u8.into(), b"unpaired");
                        return;
                    }
                    if alpn == SCREEN_ALPN {
                        if let Ok((_send, mut recv)) = conn.accept_bi().await {
                            if let Ok(jpeg) = read_frame(&mut recv).await {
                                if let Ok(mut slot) = frames.lock() {
                                    *slot = Some(jpeg);
                                }
                            }
                        }
                        conn.closed().await;
                        return;
                    }
                    if alpn == CONTROL_ALPN {
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            if let Ok(payload) = read_frame(&mut recv).await {
                                let _ = tx.send(IncomingControl {
                                    peer_id,
                                    payload: payload.clone(),
                                });
                                let _ = write_frame(&mut send, b"{\"ok\":true}").await;
                                let _ = send.finish();
                            }
                        }
                    } else if alpn == FILE_ALPN {
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            if let Ok(header) = read_frame(&mut recv).await {
                                let header = String::from_utf8_lossy(&header);
                                let name = json_name(&header).unwrap_or_else(|| "received.bin".into());
                                let size = json_size(&header).unwrap_or(0);
                                if size > 0 && size <= 512 * 1024 * 1024 {
                                    let mut buf = vec![0u8; size as usize];
                                    if recv.read_exact(&mut buf).await.is_ok() {
                                        let dir = inbox_dir();
                                        let _ = fs::create_dir_all(&dir);
                                        let _ = fs::write(dir.join(sanitize(&name)), buf);
                                        let _ = write_frame(&mut send, b"ok").await;
                                        let _ = send.finish();
                                    }
                                }
                            }
                        }
                    }
                    conn.closed().await;
                });
            }
        });
    }
}

async fn wait_for_pair_decision(allowed: &Mutex<HashSet<String>>, peer_id: &str) -> bool {
    for _ in 0..120 {
        if allowed.lock().map(|set| set.contains(peer_id)).unwrap_or(false) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

pub fn inbox_dir() -> PathBuf {
    dirs_home().join("HiveInbox")
}

fn load_or_create_secret(path: &Path) -> Result<SecretKey, String> {
    if let Ok(bytes) = fs::read(path) {
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(SecretKey::from_bytes(&arr));
        }
    }
    let key = SecretKey::generate();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(path, key.to_bytes()).map_err(|e| e.to_string())?;
    Ok(key)
}

fn parse_id(id: &str) -> Result<EndpointId, String> {
    id.parse().map_err(|e| format!("bad endpoint id: {e}"))
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.write_all(payload).await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut lenb = [0u8; 4];
    reader.read_exact(&mut lenb).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len == 0 || len > 2 * 1024 * 1024 {
        return Err("bad frame length".into());
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

fn json_name(header: &str) -> Option<String> {
    let key = "\"name\":\"";
    let start = header.find(key)? + key.len();
    let end = header[start..].find('"')? + start;
    Some(header[start..end].to_string())
}

fn json_size(header: &str) -> Option<u64> {
    let key = "\"size\":";
    let start = header.find(key)? + key.len();
    let rest = &header[start..];
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn sanitize(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
        .collect();
    if cleaned.is_empty() { "received.bin".into() } else { cleaned }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub mod jni_bridge;
