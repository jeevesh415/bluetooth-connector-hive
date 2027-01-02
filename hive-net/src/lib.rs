//! Zero-setup internet transport for Hive.
//!
//! iroh dials peers by public key, hole-punches a direct QUIC path when it can,
//! and falls back to n0 public relays. Control sessions stay open so the
//! existing framed protocol can run over one persistent stream per peer.

mod assembly;
mod pairing;
mod presence;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::presets;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

pub use pairing::{generate_pairing_code, pairing_topic, publish_pairing, resolve_pairing, PairingOffer};
pub use presence::{poll_presence, publish_presence, HivePresence};

pub const CONTROL_ALPN: &[u8] = b"hive/1";
pub const FILE_ALPN: &[u8] = b"hive-file/1";
pub const SCREEN_ALPN: &[u8] = b"hive-screen/1";
pub const PAIR_ALPN: &[u8] = b"hive-pair/1";
pub const PROOF_ALPN: &[u8] = b"hive-proof/1";
pub const TERM_ALPN: &[u8] = b"hive-term/1";

const FILE_CHUNK: usize = 256 * 1024;
const MAX_CONTROL_CHUNK: usize = 256 * 1024;

pub struct HiveNet {
    runtime: Runtime,
    endpoint: Endpoint,
    inner: Arc<Inner>,
}

const PROOF_TTL_SECS: u64 = 3600;

struct Inner {
    allowed: Mutex<HashSet<String>>,
    /// Inbound peers that proved the hive code to US (peer_id -> expiry epoch secs).
    proof_grants: Mutex<HashMap<String, u64>>,
    /// Outbound peers to which WE proved the hive code (peer_id -> expiry epoch secs).
    outbound_proofs: Mutex<HashMap<String, u64>>,
    hive_public: Mutex<Option<[u8; 32]>>,
    controller_seed: Mutex<Option<[u8; 32]>>,
    proof_limiter: Mutex<HashMap<String, hive_core::hive_auth::AttemptLimiter>>,
    pairing_open: AtomicBool,
    pending_pair: Mutex<Option<String>>,
    pair_denied: Mutex<HashSet<String>>,
    incoming_sessions: Mutex<mpsc::UnboundedReceiver<IncomingSession>>,
    incoming_tx: mpsc::UnboundedSender<IncomingSession>,
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    next_session: AtomicU64,
    connections: Mutex<HashMap<(String, Vec<u8>), Connection>>,
    frames: Mutex<Option<Vec<u8>>>,
    screen_stop: AtomicBool,
    screen_request: Mutex<Option<String>>,
    screen_out: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    terminal_enabled: AtomicBool,
    terminal_request: Mutex<Option<String>>,
    terminal_in: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    terminal_out: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    inbox: Mutex<PathBuf>,
    files_root: Mutex<PathBuf>,
    progress: Mutex<FileProgress>,
    local_id: Mutex<String>,
}

#[derive(Clone, Debug, Default)]
pub struct FileProgress {
    pub name: String,
    pub done: u64,
    pub total: u64,
    pub error: String,
}

pub struct IncomingSession {
    pub id: u64,
    pub peer_id: String,
}

struct Session {
    peer_id: String,
    read_rx: Mutex<std::sync::mpsc::Receiver<Vec<u8>>>,
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
    closed: AtomicBool,
}

impl HiveNet {
    pub fn start(secret_path: &Path) -> Result<Self, String> {
        Self::start_with_dirs(secret_path, &default_inbox(), &default_inbox())
    }

    pub fn start_with_dirs(
        secret_path: &Path,
        inbox: &Path,
        files_root: &Path,
    ) -> Result<Self, String> {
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
                        PROOF_ALPN.to_vec(),
                        TERM_ALPN.to_vec(),
                    ])
                    .bind()
                    .await
            })
            .map_err(|e| e.to_string())?;
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            allowed: Mutex::new(HashSet::new()),
            proof_grants: Mutex::new(HashMap::new()),
            outbound_proofs: Mutex::new(HashMap::new()),
            hive_public: Mutex::new(None),
            controller_seed: Mutex::new(None),
            proof_limiter: Mutex::new(HashMap::new()),
            pairing_open: AtomicBool::new(false),
            pending_pair: Mutex::new(None),
            pair_denied: Mutex::new(HashSet::new()),
            incoming_sessions: Mutex::new(incoming_rx),
            incoming_tx,
            sessions: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
            connections: Mutex::new(HashMap::new()),
            frames: Mutex::new(None),
            screen_stop: AtomicBool::new(false),
            screen_request: Mutex::new(None),
            screen_out: Mutex::new(None),
            terminal_enabled: AtomicBool::new(false),
            terminal_request: Mutex::new(None),
            terminal_in: Mutex::new(None),
            terminal_out: Mutex::new(None),
            inbox: Mutex::new(inbox.to_path_buf()),
            files_root: Mutex::new(files_root.to_path_buf()),
            progress: Mutex::new(FileProgress::default()),
            local_id: Mutex::new(String::new()),
        });
        if let Ok(mut slot) = inner.local_id.lock() {
            *slot = endpoint.id().to_string();
        }
        let _ = fs::create_dir_all(inbox);
        let net = Self {
            runtime,
            endpoint,
            inner,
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

    pub fn set_inbox(&self, inbox: &Path) {
        if let Ok(mut slot) = self.inner.inbox.lock() {
            *slot = inbox.to_path_buf();
        }
        let _ = fs::create_dir_all(inbox);
    }

    pub fn allow_peer(&self, peer_id: &str) {
        if let Ok(mut allowed) = self.inner.allowed.lock() {
            allowed.insert(peer_id.to_string());
        }
        if let Ok(mut denied) = self.inner.pair_denied.lock() {
            denied.remove(peer_id);
        }
    }

    pub fn revoke_peer(&self, peer_id: &str) {
        if let Ok(mut allowed) = self.inner.allowed.lock() {
            allowed.remove(peer_id);
        }
        self.close_peer_sessions(peer_id);
    }

    fn ensure_access(&self, peer_id: &str) -> Result<(), String> {
        let paired = self
            .inner
            .allowed
            .lock()
            .map(|allowed| allowed.contains(peer_id))
            .unwrap_or(false);
        if paired || has_valid_grant(&self.inner.outbound_proofs, peer_id) {
            return Ok(());
        }
        let unlocked = self
            .inner
            .controller_seed
            .lock()
            .ok()
            .and_then(|slot| *slot)
            .is_some();
        if unlocked {
            return self.prove_peer(peer_id);
        }
        Err("peer is not paired".into())
    }

    pub fn is_allowed(&self, peer_id: &str) -> bool {
        let paired = self
            .inner
            .allowed
            .lock()
            .map(|allowed| allowed.contains(peer_id))
            .unwrap_or(false);
        paired
            || has_valid_grant(&self.inner.proof_grants, peer_id)
            || has_valid_grant(&self.inner.outbound_proofs, peer_id)
    }

    pub fn is_hive_proved(&self, peer_id: &str) -> bool {
        has_valid_grant(&self.inner.proof_grants, peer_id)
    }

    pub fn is_paired(&self, peer_id: &str) -> bool {
        self.inner
            .allowed
            .lock()
            .map(|allowed| allowed.contains(peer_id))
            .unwrap_or(false)
    }

    pub fn set_hive_public_key(&self, public_hex: &str) -> Result<(), String> {
        let bytes = hive_core::hive_auth::unhex(public_hex)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| "bad hive public key".to_string())?;
        if let Ok(mut slot) = self.inner.hive_public.lock() {
            *slot = Some(key);
        }
        Ok(())
    }

    pub fn cache_controller(&self, code: &str, salt_hex: &str) -> Result<(), String> {
        let salt = hive_core::hive_auth::unhex(salt_hex)?;
        let seed = hive_core::hive_auth::derive_verifier(code, &salt)?;
        if let Ok(mut slot) = self.inner.controller_seed.lock() {
            *slot = Some(seed);
        }
        Ok(())
    }

    pub fn clear_controller(&self) {
        if let Ok(mut slot) = self.inner.controller_seed.lock() {
            *slot = None;
        }
        self.revoke_proof_grants();
    }

    pub fn prove_peer(&self, peer_id: &str) -> Result<(), String> {
        let seed = self
            .inner
            .controller_seed
            .lock()
            .ok()
            .and_then(|slot| *slot)
            .ok_or_else(|| "controller is locked".to_string())?;
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let inner = Arc::clone(&self.inner);
        let local_id = self.endpoint_id();
        self.runtime.block_on(async move {
            let conn = connect_cached(&endpoint, &inner, peer_id, peer, PROOF_ALPN).await?;
            let remote_id = conn.remote_id().to_string();
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            write_frame(&mut send, b"prove").await?;
            let nonce = read_frame(&mut recv).await?;
            let sig = hive_core::hive_auth::sign_with_seed(&seed, &nonce, &remote_id, &local_id);
            write_frame(&mut send, &sig).await?;
            send.finish().map_err(|e| e.to_string())?;
            let reply = read_frame(&mut recv).await?;
            if reply == b"yes" {
                // Only record outbound reachability; never grant inbound access based on a remote "yes".
                grant_with_ttl(&inner.outbound_proofs, remote_id);
                Ok(())
            } else {
                Err("hive proof rejected".into())
            }
        })
    }

    pub fn revoke_proof_grants(&self) {
        let mut peers: HashSet<String> = self
            .inner
            .proof_grants
            .lock()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default();
        if let Ok(out) = self.inner.outbound_proofs.lock() {
            peers.extend(out.keys().cloned());
        }
        for peer_id in peers {
            let endpoint = self.endpoint.clone();
            let inner = Arc::clone(&self.inner);
            if let Ok(peer) = parse_id(&peer_id) {
                let peer_owned = peer_id.clone();
                let _ = self.runtime.block_on(async move {
                    if let Ok(conn) = connect_cached(&endpoint, &inner, &peer_owned, peer, PROOF_ALPN).await
                    {
                        if let Ok((mut send, _recv)) = conn.open_bi().await {
                            let _ = write_frame(&mut send, b"revoke").await;
                            let _ = send.finish();
                        }
                    }
                    Ok::<(), String>(())
                });
            }
            self.close_peer_sessions(&peer_id);
        }
        if let Ok(mut grants) = self.inner.proof_grants.lock() {
            grants.clear();
        }
        if let Ok(mut out) = self.inner.outbound_proofs.lock() {
            out.clear();
        }
    }

    pub fn open_pairing(&self) {
        self.inner.pairing_open.store(true, Ordering::SeqCst);
    }

    pub fn close_pairing(&self) {
        self.inner.pairing_open.store(false, Ordering::SeqCst);
    }

    pub fn poll_pair_request(&self) -> Option<String> {
        self.inner.pending_pair.lock().ok()?.clone()
    }

    pub fn confirm_pair(&self, peer_id: &str, accept: bool) {
        if accept {
            self.allow_peer(peer_id);
        } else if let Ok(mut denied) = self.inner.pair_denied.lock() {
            denied.insert(peer_id.to_string());
        }
        if let Ok(mut pending) = self.inner.pending_pair.lock() {
            *pending = None;
        }
        self.close_pairing();
    }

    pub fn request_pair(&self, peer_id: &str, local_name: &str) -> Result<(), String> {
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let local_name = local_name.to_string();
        let local_id = self.endpoint_id();
        let inner = Arc::clone(&self.inner);
        self.runtime.block_on(async move {
            let conn = connect_cached(&endpoint, &inner, peer_id, peer, PAIR_ALPN).await?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let body = format!(
                "{{\"id\":\"{local_id}\",\"name\":\"{}\",\"kind\":\"phone\"}}",
                escape(&local_name)
            );
            write_frame(&mut send, body.as_bytes()).await?;
            send.finish().map_err(|e| e.to_string())?;
            let reply = read_frame(&mut recv).await?;
            if reply == b"yes" {
                Ok(())
            } else {
                Err("pairing was not confirmed on the other device".into())
            }
        })
    }

    pub fn connect_control(&self, peer_id: &str) -> Result<u64, String> {
        self.ensure_access(peer_id)?;
        if let Some(existing) = self.live_session_for(peer_id) {
            return Ok(existing);
        }
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let inner = Arc::clone(&self.inner);
        let peer_owned = peer_id.to_string();
        self.runtime.block_on(async move {
            let conn = connect_cached(&endpoint, &inner, &peer_owned, peer, CONTROL_ALPN).await?;
            let (send, recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            Ok(register_session(&inner, peer_owned, send, recv))
        })
    }

    pub fn poll_incoming_session(&self) -> Option<IncomingSession> {
        self.inner.incoming_sessions.lock().ok()?.try_recv().ok()
    }

    pub fn session_peer(&self, id: u64) -> Option<String> {
        self.session(id).map(|s| s.peer_id.clone())
    }

    pub fn session_read(&self, id: u64, max: usize) -> Result<Vec<u8>, String> {
        let session = self.session(id).ok_or("session closed")?;
        let max = max.clamp(1, MAX_CONTROL_CHUNK);
        let rx = session.read_rx.lock().map_err(|_| "session lock")?;
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(mut chunk) => {
                if chunk.len() > max {
                    chunk.truncate(max);
                }
                Ok(chunk)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(Vec::new()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err("session closed".into()),
        }
    }

    pub fn session_write(&self, id: u64, bytes: &[u8]) -> Result<(), String> {
        let session = self.session(id).ok_or("session closed")?;
        if session.closed.load(Ordering::SeqCst) {
            return Err("session closed".into());
        }
        session
            .write_tx
            .send(bytes.to_vec())
            .map_err(|_| "session closed".into())
    }

    pub fn session_close(&self, id: u64) {
        if let Ok(mut sessions) = self.inner.sessions.lock() {
            if let Some(session) = sessions.remove(&id) {
                session.closed.store(true, Ordering::SeqCst);
            }
        }
    }

    pub fn send_file_path(&self, peer_id: &str, path: &Path, name: &str) -> Result<(), String> {
        self.send_file_range(peer_id, path, name, 0, None)
    }

    pub fn send_file_range(
        &self,
        peer_id: &str,
        path: &Path,
        name: &str,
        offset: u64,
        length: Option<u64>,
    ) -> Result<(), String> {
        self.ensure_access(peer_id)?;
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        let total = meta.len();
        let length = length.unwrap_or(total.saturating_sub(offset));
        if offset > total || offset + length > total {
            return Err("file range is outside the source file".into());
        }
        set_progress(&self.inner, name, 0, length, "");
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let inner = Arc::clone(&self.inner);
        let peer_owned = peer_id.to_string();
        let path = path.to_path_buf();
        let name = assembly::sanitize(&name);
        let sha256 = assembly::sha256_file(&path)?;
        self.runtime.block_on(async move {
            let conn = connect_cached(&endpoint, &inner, &peer_owned, peer, FILE_ALPN).await?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let header = format!(
                "{{\"op\":\"put\",\"name\":\"{}\",\"size\":{},\"offset\":{},\"length\":{},\"sha256\":\"{}\"}}",
                escape(&name),
                total,
                offset,
                length,
                sha256
            );
            write_frame(&mut send, header.as_bytes()).await?;
            let mut file = File::open(&path).map_err(|e| e.to_string())?;
            file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            let mut remaining = length;
            let mut buf = vec![0u8; FILE_CHUNK];
            let mut done = 0u64;
            while remaining > 0 {
                let want = remaining.min(FILE_CHUNK as u64) as usize;
                let n = file.read(&mut buf[..want]).map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("source file ended early".into());
                }
                send.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
                remaining -= n as u64;
                done += n as u64;
                set_progress(&inner, &name, done, length, "");
            }
            send.finish().map_err(|e| e.to_string())?;
            let ack = read_frame(&mut recv).await?;
            if ack != b"ok" {
                let err = String::from_utf8_lossy(&ack).into_owned();
                set_progress(&inner, &name, done, length, &err);
                return Err(err);
            }
            Ok(())
        })
    }

    pub fn request_file(&self, peer_id: &str, name: &str, dest: &Path) -> Result<(), String> {
        self.ensure_access(peer_id)?;
        set_progress(&self.inner, name, 0, 0, "");
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let inner = Arc::clone(&self.inner);
        let peer_owned = peer_id.to_string();
        let name = name.to_string();
        let dest = dest.to_path_buf();
        self.runtime.block_on(async move {
            let conn = connect_cached(&endpoint, &inner, &peer_owned, peer, FILE_ALPN).await?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let header = format!("{{\"op\":\"get\",\"name\":\"{}\"}}", escape(&name));
            write_frame(&mut send, header.as_bytes()).await?;
            send.finish().map_err(|e| e.to_string())?;
            let reply = tokio::time::timeout(Duration::from_secs(15), read_frame(&mut recv))
                .await
                .map_err(|_| "download reply timed out".to_string())??;
            let reply = String::from_utf8_lossy(&reply);
            if reply.starts_with("ERR:") {
                set_progress(&inner, &name, 0, 0, &reply);
                return Err(reply.into_owned());
            }
            let size = json_size(&reply).ok_or("download missing size")?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let mut file = File::create(&dest).map_err(|e| e.to_string())?;
            let mut remaining = size;
            let mut buf = vec![0u8; FILE_CHUNK];
            let mut done = 0u64;
            while remaining > 0 {
                let want = remaining.min(FILE_CHUNK as u64) as usize;
                recv.read_exact(&mut buf[..want])
                    .await
                    .map_err(|e| e.to_string())?;
                file.write_all(&buf[..want]).map_err(|e| e.to_string())?;
                remaining -= want as u64;
                done += want as u64;
                set_progress(&inner, &name, done, size, "");
            }
            file.flush().map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    pub fn file_progress(&self) -> FileProgress {
        self.inner
            .progress
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub fn start_screen_stream(&self, peer_id: &str) -> Result<(), String> {
        self.ensure_access(peer_id)?;
        self.inner.screen_stop.store(false, Ordering::SeqCst);
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let inner = Arc::clone(&self.inner);
        let peer_owned = peer_id.to_string();
        self.runtime.spawn(async move {
            let Ok(conn) = connect_cached(&endpoint, &inner, &peer_owned, peer, SCREEN_ALPN).await
            else {
                return;
            };
            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                return;
            };
            let _ = write_frame(&mut send, b"start").await;
            while !inner.screen_stop.load(Ordering::SeqCst) {
                match tokio::time::timeout(Duration::from_secs(2), read_frame(&mut recv)).await {
                    Ok(Ok(jpeg)) => {
                        if let Ok(mut slot) = inner.frames.lock() {
                            *slot = Some(jpeg);
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                }
            }
            let _ = send.finish();
        });
        Ok(())
    }

    pub fn set_terminal_enabled(&self, enabled: bool) {
        self.inner.terminal_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn open_terminal(&self, peer_id: &str) -> Result<(), String> {
        self.ensure_access(peer_id)?;
        let endpoint = self.endpoint.clone();
        let peer = parse_id(peer_id)?;
        let inner = Arc::clone(&self.inner);
        let peer_owned = peer_id.to_string();
        self.runtime.block_on(async move {
            let conn = connect_cached(&endpoint, &inner, &peer_owned, peer, TERM_ALPN).await?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
            write_frame(&mut send, b"open").await?;
            let (to_peer, mut from_ctrl) = mpsc::unbounded_channel::<Vec<u8>>();
            let (from_peer, peer_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            if let Ok(mut slot) = inner.terminal_out.lock() {
                *slot = Some(to_peer);
            }
            if let Ok(mut slot) = inner.terminal_in.lock() {
                *slot = Some(peer_rx);
            }
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        chunk = from_ctrl.recv() => {
                            let Some(chunk) = chunk else { break };
                            if write_frame(&mut send, &chunk).await.is_err() { break; }
                        }
                        frame = read_frame(&mut recv) => {
                            match frame {
                                Ok(bytes) => { let _ = from_peer.send(bytes); }
                                Err(_) => break,
                            }
                        }
                    }
                }
            });
            Ok(())
        })
    }

    pub fn terminal_write(&self, bytes: &[u8]) -> Result<(), String> {
        let tx = self.inner.terminal_out.lock().map_err(|_| "terminal")?.clone()
            .ok_or("terminal is not open")?;
        tx.send(bytes.to_vec()).map_err(|_| "terminal closed".into())
    }

    pub fn terminal_read(&self) -> Option<Vec<u8>> {
        self.inner.terminal_in.lock().ok()?.as_mut()?.try_recv().ok()
    }

    pub fn poll_terminal_request(&self) -> Option<String> {
        self.inner.terminal_request.lock().ok()?.clone()
    }

    pub fn stop_screen_stream(&self) {
        self.inner.screen_stop.store(true, Ordering::SeqCst);
    }

    pub fn latest_screen_frame(&self) -> Option<Vec<u8>> {
        self.inner.frames.lock().ok()?.clone()
    }

    pub fn poll_screen_request(&self) -> Option<String> {
        self.inner.screen_request.lock().ok()?.clone()
    }

    pub fn push_screen_frame(&self, jpeg: &[u8]) -> Result<(), String> {
        let tx = self
            .inner
            .screen_out
            .lock()
            .map_err(|_| "screen lock")?
            .clone()
            .ok_or("no active screen viewer")?;
        tx.send(jpeg.to_vec()).map_err(|_| "screen viewer closed".into())
    }

    pub fn send_screen_frame(&self, peer_id: &str, jpeg: &[u8]) -> Result<(), String> {
        let _ = peer_id;
        self.push_screen_frame(jpeg)
    }

    fn live_session_for(&self, peer_id: &str) -> Option<u64> {
        let sessions = self.inner.sessions.lock().ok()?;
        sessions.iter().find_map(|(id, session)| {
            if session.peer_id == peer_id && !session.closed.load(Ordering::SeqCst) {
                Some(*id)
            } else {
                None
            }
        })
    }

    fn session(&self, id: u64) -> Option<Arc<Session>> {
        self.inner.sessions.lock().ok()?.get(&id).cloned()
    }

    fn close_peer_sessions(&self, peer_id: &str) {
        if let Ok(mut sessions) = self.inner.sessions.lock() {
            sessions.retain(|_, session| {
                if session.peer_id == peer_id {
                    session.closed.store(true, Ordering::SeqCst);
                    false
                } else {
                    true
                }
            });
        }
    }

    fn spawn_accept_loop(&self) {
        let endpoint = self.endpoint.clone();
        let inner = Arc::clone(&self.inner);
        self.runtime.spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let inner = Arc::clone(&inner);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let peer_id = conn.remote_id().to_string();
                    let alpn = conn.alpn().to_vec();
                    if alpn == PAIR_ALPN {
                        handle_pair(inner, conn, peer_id).await;
                        return;
                    }
                    if alpn == PROOF_ALPN {
                        handle_proof(inner, conn, peer_id).await;
                        return;
                    }
                    let enrolled = inner
                        .hive_public
                        .lock()
                        .map(|slot| slot.is_some())
                        .unwrap_or(true);
                    let proved = has_valid_grant(&inner.proof_grants, &peer_id);
                    let paired = inner
                        .allowed
                        .lock()
                        .map(|set| set.contains(&peer_id))
                        .unwrap_or(false);
                    let authorized = if enrolled { proved } else { paired || proved };
                    if !authorized {
                        conn.close(
                            1u8.into(),
                            if enrolled { b"hive-proof-required" } else { b"unpaired" },
                        );
                        return;
                    }
                    if alpn == CONTROL_ALPN {
                        if let Ok((send, recv)) = conn.accept_bi().await {
                            let id = register_session(&inner, peer_id.clone(), send, recv);
                            let _ = inner.incoming_tx.send(IncomingSession { id, peer_id });
                        }
                    } else if alpn == SCREEN_ALPN {
                        handle_screen(inner, conn, peer_id).await;
                    } else if alpn == FILE_ALPN {
                        handle_file(inner, conn).await;
                    } else if alpn == TERM_ALPN {
                        handle_terminal(inner, conn, peer_id).await;
                    }
                });
            }
        });
    }
}

async fn handle_proof(inner: Arc<Inner>, conn: Connection, peer_id: String) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let first = read_frame(&mut recv).await.unwrap_or_default();
    if first == b"revoke" {
        if let Ok(mut grants) = inner.proof_grants.lock() {
            grants.remove(&peer_id);
        }
        let _ = write_frame(&mut send, b"yes").await;
        let _ = send.finish();
        return;
    }
    if first != b"prove" {
        let _ = write_frame(&mut send, b"no").await;
        let _ = send.finish();
        return;
    }
    let now = now_secs();
    let locked_out = inner
        .proof_limiter
        .lock()
        .map(|mut limiters| {
            if limiters.len() >= 256 && !limiters.contains_key(&peer_id) {
                limiters.retain(|_, limiter| limiter.check(now).is_err());
            }
            if limiters.len() >= 256 && !limiters.contains_key(&peer_id) {
                return true;
            }
            limiters
                .get(&peer_id)
                .map(|limiter| limiter.check(now).is_err())
                .unwrap_or(false)
        })
        .unwrap_or(true);
    if locked_out {
        let _ = write_frame(&mut send, b"no").await;
        return;
    }
    let public = inner.hive_public.lock().ok().and_then(|slot| *slot);
    let Some(public) = public else {
        let _ = write_frame(&mut send, b"no").await;
        return;
    };
    let Ok(rand) = hive_core::crypto::random_bytes_32() else {
        let _ = write_frame(&mut send, b"no").await;
        return;
    };
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&rand[..16]);
    if write_frame(&mut send, &nonce).await.is_err() {
        return;
    }
    let signature = read_frame(&mut recv).await.unwrap_or_default();
    let node_id = inner
        .local_id
        .lock()
        .map(|id| id.clone())
        .unwrap_or_default();
    let controller_id = conn.remote_id().to_string();
    let ok = hive_core::hive_auth::verify_challenge(
        &public,
        &signature,
        &nonce,
        &node_id,
        &controller_id,
    );
    if ok {
        grant_with_ttl(&inner.proof_grants, peer_id.clone());
        if let Ok(mut limiters) = inner.proof_limiter.lock() {
            if let Some(limiter) = limiters.get_mut(&peer_id) {
                limiter.record_success();
            }
            limiters.remove(&peer_id);
        }
        let _ = write_frame(&mut send, b"yes").await;
    } else {
        if let Ok(mut limiters) = inner.proof_limiter.lock() {
            limiters
                .entry(peer_id)
                .or_default()
                .record_failure(now);
        }
        let _ = write_frame(&mut send, b"no").await;
    }
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
}

async fn handle_pair(inner: Arc<Inner>, conn: Connection, peer_id: String) {
    let open = inner.pairing_open.load(Ordering::SeqCst);
    if !open {
        conn.close(1u8.into(), b"pairing-closed");
        return;
    }
    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let _ = read_frame(&mut recv).await;
        if let Ok(mut pending) = inner.pending_pair.lock() {
            *pending = Some(peer_id.clone());
        }
        let accepted = wait_for_pair_decision(&inner, &peer_id).await;
        let _ = write_frame(&mut send, if accepted { b"yes" } else { b"no" }).await;
        let _ = send.finish();
    }
    conn.closed().await;
}

async fn handle_screen(inner: Arc<Inner>, conn: Connection, peer_id: String) {
    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let start = read_frame(&mut recv).await.unwrap_or_default();
        if start != b"start" && !start.is_empty() {
            if let Ok(mut slot) = inner.frames.lock() {
                *slot = Some(start);
            }
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        {
            let Ok(mut slot) = inner.screen_request.lock() else {
                return;
            };
            if slot.as_deref().is_some_and(|active| active != peer_id) {
                conn.close(1u8.into(), b"screen-busy");
                return;
            }
            *slot = Some(peer_id.clone());
        }
        if let Ok(mut slot) = inner.screen_out.lock() {
            *slot = Some(tx);
        }
        while let Some(jpeg) = rx.recv().await {
            if write_frame(&mut send, &jpeg).await.is_err() {
                break;
            }
        }
        if let Ok(mut slot) = inner.screen_request.lock() {
            if slot.as_deref() == Some(peer_id.as_str()) {
                *slot = None;
                if let Ok(mut out) = inner.screen_out.lock() {
                    *out = None;
                }
            }
        }
        let _ = send.finish();
    }
    conn.closed().await;
}

async fn handle_terminal(inner: Arc<Inner>, conn: Connection, peer_id: String) {
    if !inner.terminal_enabled.load(Ordering::SeqCst) {
        conn.close(1u8.into(), b"terminal disabled");
        return;
    }
    let enrolled = inner
        .hive_public
        .lock()
        .map(|slot| slot.is_some())
        .unwrap_or(true);
    if enrolled && !has_valid_grant(&inner.proof_grants, &peer_id) {
        conn.close(1u8.into(), b"hive-proof-required");
        return;
    }
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let start = read_frame(&mut recv).await.unwrap_or_default();
    if start != b"open" {
        return;
    }
    let (to_shell, shell_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (from_shell, mut shell_out) = mpsc::unbounded_channel::<Vec<u8>>();
    {
        let Ok(mut slot) = inner.terminal_request.lock() else {
            return;
        };
        if slot.as_deref().is_some_and(|active| active != peer_id) {
            conn.close(1u8.into(), b"terminal-busy");
            return;
        }
        *slot = Some(peer_id.clone());
    }
    if let Ok(mut slot) = inner.terminal_in.lock() {
        *slot = Some(shell_rx);
    }
    if let Ok(mut slot) = inner.terminal_out.lock() {
        *slot = Some(from_shell);
    }
    loop {
        tokio::select! {
            frame = read_frame(&mut recv) => {
                match frame {
                    Ok(bytes) => { let _ = to_shell.send(bytes); }
                    Err(_) => break,
                }
            }
            chunk = shell_out.recv() => {
                let Some(chunk) = chunk else { break };
                if write_frame(&mut send, &chunk).await.is_err() { break; }
            }
        }
    }
    if let Ok(mut slot) = inner.terminal_request.lock() {
        if slot.as_deref() == Some(peer_id.as_str()) {
            *slot = None;
        }
    }
}

async fn handle_file(inner: Arc<Inner>, conn: Connection) {
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        handle_file_stream(Arc::clone(&inner), &mut send, &mut recv).await;
    }
}

async fn handle_file_stream(
    inner: Arc<Inner>,
    mut send: &mut iroh::endpoint::SendStream,
    mut recv: &mut iroh::endpoint::RecvStream,
) {
    let Ok(header) = read_frame(&mut recv).await else {
        return;
    };
    let header = String::from_utf8_lossy(&header).into_owned();
    let op = json_str(&header, "op").unwrap_or_else(|| "put".into());
    let name = assembly::sanitize(&json_name(&header).unwrap_or_else(|| "received.bin".into()));
    if op == "get" {
        let root = inner
            .files_root
            .lock()
            .map(|p| p.clone())
            .unwrap_or_else(|_| default_inbox());
        let path = root.join(&name);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let size = meta.len();
                let reply = format!("{{\"name\":\"{}\",\"size\":{size}}}", escape(&name));
                if write_frame(&mut send, reply.as_bytes()).await.is_err() {
                    return;
                }
                if let Ok(mut file) = File::open(&path) {
                    let mut buf = vec![0u8; FILE_CHUNK];
                    loop {
                        match file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if send.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                            Err(_) => return,
                        }
                    }
                    let _ = send.finish();
                }
            }
            _ => {
                let _ = write_frame(&mut send, b"ERR:file not found").await;
                let _ = send.finish();
            }
        }
        return;
    }

    let size = json_u64(&header, "size").unwrap_or(0);
    let offset = json_u64(&header, "offset").unwrap_or(0);
    let length = json_u64(&header, "length").unwrap_or(size);
    let sha256 = json_str(&header, "sha256").unwrap_or_default();
    let inbox = inner
        .inbox
        .lock()
        .map(|p| p.clone())
        .unwrap_or_else(|_| default_inbox());
    if let Err(err) = fs::create_dir_all(&inbox) {
        let _ = write_frame(&mut send, format!("ERR:{err}").as_bytes()).await;
        return;
    }
    let part = inbox.join(format!("{name}.part"));
    let lock_path = inbox.join(format!("{name}.lock"));
    if let Err(err) = acquire_assembly_lock(&lock_path).await {
        let _ = write_frame(&mut send, format!("ERR:{err}").as_bytes()).await;
        return;
    }
    let result = write_range(&mut recv, &part, offset, length, size, &inner, &name).await;
    let commit = if result.is_ok() {
        assembly::commit_written_range_unlocked(&inbox, &name, size, offset, length, &sha256)
    } else {
        Err(result.err().unwrap_or_else(|| "range write failed".into()))
    };
    let _ = std::fs::remove_file(&lock_path);
    match commit {
        Ok(_) => {
            let _ = write_frame(&mut send, b"ok").await;
        }
        Err(err) => {
            set_progress(&inner, &name, 0, length, &err);
            let _ = write_frame(&mut send, format!("ERR:{err}").as_bytes()).await;
        }
    }
    let _ = send.finish();
}

async fn acquire_assembly_lock(path: &Path) -> Result<(), String> {
    for _ in 0..200 {
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(_) => return Ok(()),
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    Err("assembly lock timeout".into())
}

async fn write_range<R: AsyncReadExt + Unpin>(
    recv: &mut R,
    part: &Path,
    offset: u64,
    length: u64,
    size: u64,
    inner: &Inner,
    name: &str,
) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .read(true)
        .open(part)
        .map_err(|e| e.to_string())?;
    if size > 0 {
        file.set_len(size).map_err(|e| e.to_string())?;
    }
    file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut remaining = length;
    let mut buf = vec![0u8; FILE_CHUNK];
    let mut done = 0u64;
    while remaining > 0 {
        let want = remaining.min(FILE_CHUNK as u64) as usize;
        recv.read_exact(&mut buf[..want])
            .await
            .map_err(|e| e.to_string())?;
        file.write_all(&buf[..want]).map_err(|e| e.to_string())?;
        remaining -= want as u64;
        done += want as u64;
        set_progress(inner, name, done, length, "");
    }
    file.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn register_session(
    inner: &Inner,
    peer_id: String,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) -> u64 {
    let id = inner.next_session.fetch_add(1, Ordering::SeqCst);
    let (read_tx, read_rx) = std::sync::mpsc::channel();
    let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let session = Arc::new(Session {
        peer_id,
        read_rx: Mutex::new(read_rx),
        write_tx,
        closed: AtomicBool::new(false),
    });
    if let Ok(mut sessions) = inner.sessions.lock() {
        sessions.insert(id, Arc::clone(&session));
    }
    tokio::spawn(async move {
        loop {
            tokio::select! {
                read = recv.read_chunk(MAX_CONTROL_CHUNK) => {
                    match read {
                        Ok(Some(chunk)) => {
                            if read_tx.send(chunk.to_vec()).is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                write = write_rx.recv() => {
                    match write {
                        Some(bytes) => {
                            if send.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        session.closed.store(true, Ordering::SeqCst);
        let _ = send.finish();
    });
    id
}

async fn connect_cached(
    endpoint: &Endpoint,
    inner: &Inner,
    peer_id: &str,
    peer: EndpointId,
    alpn: &[u8],
) -> Result<Connection, String> {
    if let Ok(map) = inner.connections.lock() {
        if let Some(conn) = map.get(&(peer_id.to_string(), alpn.to_vec())) {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }
    }
    let conn = endpoint
        .connect(EndpointAddr::from(peer), alpn)
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(mut map) = inner.connections.lock() {
        map.insert((peer_id.to_string(), alpn.to_vec()), conn.clone());
    }
    Ok(conn)
}

async fn wait_for_pair_decision(inner: &Inner, peer_id: &str) -> bool {
    for _ in 0..240 {
        if inner
            .allowed
            .lock()
            .map(|set| set.contains(peer_id))
            .unwrap_or(false)
        {
            return true;
        }
        if inner
            .pair_denied
            .lock()
            .map(|set| set.contains(peer_id))
            .unwrap_or(false)
        {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

fn set_progress(inner: &Inner, name: &str, done: u64, total: u64, error: &str) {
    if let Ok(mut progress) = inner.progress.lock() {
        progress.name = name.to_string();
        progress.done = done;
        progress.total = total;
        progress.error = error.to_string();
    }
}

pub fn inbox_dir() -> PathBuf {
    default_inbox()
}

fn default_inbox() -> PathBuf {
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
    if len == 0 || len > 8 * 1024 * 1024 {
        return Err("bad frame length".into());
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

fn json_name(header: &str) -> Option<String> {
    json_str(header, "name")
}

fn json_size(header: &str) -> Option<u64> {
    json_u64(header, "size")
}

fn json_u64(header: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = header.find(&pat)? + pat.len();
    let rest = header[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = json.find(&pat)? + pat.len();
    let end = json[start..].find('"')? + start;
    Some(json[start..end].to_string())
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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn grant_with_ttl(map: &Mutex<HashMap<String, u64>>, peer_id: String) {
    let now = now_secs();
    if let Ok(mut guard) = map.lock() {
        guard.retain(|_, exp| *exp > now);
        guard.insert(peer_id, now.saturating_add(PROOF_TTL_SECS));
    }
}

fn has_valid_grant(map: &Mutex<HashMap<String, u64>>, peer_id: &str) -> bool {
    let now = now_secs();
    let Ok(mut guard) = map.lock() else {
        return false;
    };
    guard.retain(|_, exp| *exp > now);
    guard.get(peer_id).copied().unwrap_or(0) > now
}

pub mod jni_bridge;

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn outbound_and_inbound_proofs_are_separate_and_expire() {
        let inbound: Mutex<HashMap<String, u64>> = Mutex::new(HashMap::new());
        let outbound: Mutex<HashMap<String, u64>> = Mutex::new(HashMap::new());

        grant_with_ttl(&outbound, "remote-node".into());
        assert!(has_valid_grant(&outbound, "remote-node"));
        assert!(!has_valid_grant(&inbound, "remote-node"));

        let past = now_secs().saturating_sub(1);
        inbound.lock().unwrap().insert("expired-peer".into(), past);
        assert!(!has_valid_grant(&inbound, "expired-peer"));
        assert!(inbound.lock().unwrap().is_empty());
    }
}
