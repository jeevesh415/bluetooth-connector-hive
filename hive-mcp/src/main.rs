//! Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server for the Bluetooth Connector Hive.
//!
//! Lets any MCP-compatible AI agent (Antigravity, Claude, Gemini CLI, Codex, etc.) inspect
//! the Hive, compute optimal multipath transfer/control parameters, ping live `hive-agent`
//! nodes, and send authenticated control commands from natural-language user requests.
//!
//! Auth boundary:
//! - Set `HIVE_MCP_BEARER_TOKEN` to require `auth_token` on live agent calls (`hive_ping_agent`
//!   and `hive_send_control`), verified in constant time with `hive_core::crypto::ct_eq`.
//! - By default, live agent calls are restricted to loopback addresses (`127.0.0.1`, `::1`,
//!   `localhost`) to prevent SSRF / HMAC-oracle abuse. Set `HIVE_MCP_ALLOWED_HOSTS` (comma-separated
//!   host:port entries) to explicitly permit LAN targets.
//! - Set `HIVE_SESSION_KEY` to sign `hive-agent` TCP frames with HMAC-SHA256.

mod json;
mod oauth;

use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hive_core::crypto::{ct_eq, random_bytes_32};
use hive_core::math::{optimal_inflight_window_f64, recommended_fec_parity, KalmanMotion1D};
use hive_core::photon::{compute_link_budget, select_best_band_with_loss, Band};
use hive_core::protocol::{
    compute_client_auth_proof, derive_session_key, validate_header, verify_server_auth_ok, Frame,
    FrameKind, AUTH_TAG_LEN, HEADER_LEN, MAX_UNAUTH_PAYLOAD_LEN, SESSION_NONCE_LEN,
};
use json::{quote_str, Json};
use oauth::{spawn_loopback_gateway, PkceStore};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const DEFAULT_AGENT_ADDR: &str = "127.0.0.1:47821";
const MAX_LINE_BYTES: usize = 1024 * 1024; // 1 MiB cap per JSON-RPC message.
const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DATA_SHARDS: u64 = 256;

static NEXT_AGENT_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_agent_seq() -> u64 {
    NEXT_AGENT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn rpc_result(id: &Json, result_json: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result_json}}}",
        id.to_json_string()
    )
}

fn rpc_error(id: &Json, code: i32, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        id.to_json_string(),
        quote_str(message)
    )
}

fn tool_text(text: &str, is_error: bool) -> String {
    format!(
        "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{is_error}}}",
        quote_str(text)
    )
}

fn tools_list_json() -> &'static str {
    r#"{"tools":[
      {"name":"hive_status","description":"Show Hive engine status, protocol version, math/physics modules, mutual nonce handshake, and auth mode.","inputSchema":{"type":"object","properties":{}}},
      {"name":"hive_list_capabilities","description":"List available Hive capabilities across Phone A/B and desktop nodes.","inputSchema":{"type":"object","properties":{}}},
      {"name":"hive_photon_link_budget","description":"Compute EM/photon carrier energy, Friis FSPL, thermal noise floor, SNR, Shannon-Hartley capacity, and optimal band for RF (BLE/BT/Wi-Fi 2.4/5/6 GHz) or visible 550nm torch/camera links.","inputSchema":{"type":"object","properties":{"distance_m":{"type":"number"},"band":{"type":"string"},"excess_loss_db":{"type":"number"}},"required":["distance_m"]}},
      {"name":"hive_optimal_transfer_plan","description":"Compute optimal BDP in-flight chunk window and adaptive FEC parity shards for a wireless link.","inputSchema":{"type":"object","properties":{"throughput_bps":{"type":"number"},"rtt_ms":{"type":"number"},"chunk_bytes":{"type":"integer"},"data_shards":{"type":"integer"},"loss_rate":{"type":"number"}},"required":["throughput_bps","rtt_ms"]}},
      {"name":"hive_predict_pointer","description":"Predict latency-compensated pointer position using the 2-state KalmanMotion1D filter.","inputSchema":{"type":"object","properties":{"samples":{"type":"array","items":{"type":"object","properties":{"pos":{"type":"number"},"t_sec":{"type":"number"}},"required":["pos","t_sec"]}},"lookahead_sec":{"type":"number"}},"required":["samples","lookahead_sec"]}},
      {"name":"hive_oauth_status","description":"Show RFC 7636 OAuth 2.0 PKCE loopback gateway active code/token counts.","inputSchema":{"type":"object","properties":{}}},
      {"name":"hive_oauth_revoke","description":"Revoke a specific OAuth token or all active tokens/codes.","inputSchema":{"type":"object","properties":{"token":{"type":"string"},"all":{"type":"boolean"},"auth_token":{"type":"string"}}}},
      {"name":"hive_ping_agent","description":"Ping a live hive-agent node over the Hive binary protocol with mutual fresh-nonce auth when HIVE_SESSION_KEY is set.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"payload":{"type":"string"},"auth_token":{"type":"string"}}}},
      {"name":"hive_send_control","description":"Send a control command to a hive-agent node with mutual fresh-nonce auth when HIVE_SESSION_KEY is set.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"command":{"type":"string"},"auth_token":{"type":"string"}},"required":["command"]}}
    ]}"#
}

fn is_allowlisted_host(addr: &str) -> bool {
    if let Ok(allowlist) = std::env::var("HIVE_MCP_ALLOWED_HOSTS") {
        return allowlist
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|entry| entry == addr);
    }
    false
}

fn resolve_allowed_agent_addr(addr: &str) -> Result<SocketAddr, String> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        if sock.ip().is_loopback() || is_allowlisted_host(addr) {
            return Ok(sock);
        }
        return Err(format!(
            "target address '{addr}' is not loopback or in HIVE_MCP_ALLOWED_HOSTS"
        ));
    }
    let allowlisted = is_allowlisted_host(addr);
    let is_localhost_port = addr
        .strip_prefix("localhost:")
        .and_then(|p| p.parse::<u16>().ok())
        .is_some();
    if !allowlisted && !is_localhost_port {
        return Err(format!(
            "target address '{addr}' is not loopback or in HIVE_MCP_ALLOWED_HOSTS"
        ));
    }
    let mut addrs = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve failed ({addr}): {e}"))?;
    let first = addrs
        .next()
        .ok_or_else(|| format!("resolve failed ({addr}): no addresses"))?;
    if !allowlisted && !first.ip().is_loopback() {
        return Err(format!(
            "target address '{addr}' resolved to non-loopback IP {}",
            first.ip()
        ));
    }
    Ok(first)
}

fn check_auth(
    args: &Json,
    mcp_bearer: Option<&[u8]>,
    oauth_store: Option<&Arc<Mutex<PkceStore>>>,
    required_scope: &str,
) -> Result<(), String> {
    let provided = args
        .get("auth_token")
        .and_then(Json::as_str)
        .unwrap_or("");
    if mcp_bearer.is_none() && oauth_store.is_none() {
        return Ok(());
    }
    if let Some(required_token) = mcp_bearer {
        if ct_eq(provided.as_bytes(), required_token) {
            return Ok(());
        }
    }
    if let Some(store) = oauth_store {
        if !provided.is_empty() {
            if let Ok(mut guard) = store.lock() {
                if guard.verify_access_token(provided, required_scope) {
                    return Ok(());
                }
            }
        }
    }
    Err("Unauthorized: invalid or missing auth_token (bearer or OAuth PKCE access token).".to_string())
}

fn read_verified_frame(
    stream: &mut TcpStream,
    auth_key: Option<&[u8]>,
) -> Result<Frame, String> {
    let mut header = [0u8; HEADER_LEN];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("read header error: {e}"))?;
    let (_kind, _seq, len, _crc) = validate_header(&header, MAX_UNAUTH_PAYLOAD_LEN)
        .map_err(|e| format!("invalid response header: {e:?}"))?;
    let tag_len = if auth_key.is_some() { AUTH_TAG_LEN } else { 0 };
    let mut full = Vec::with_capacity(HEADER_LEN + len + tag_len);
    full.extend_from_slice(&header);
    let mut tail = vec![0u8; len + tag_len];
    stream
        .read_exact(&mut tail)
        .map_err(|e| format!("read body error: {e}"))?;
    full.extend_from_slice(&tail);
    match auth_key {
        Some(k) => Frame::decode_verified(&full, k),
        None => Frame::decode(&full),
    }
    .map_err(|e| format!("decode error: {e:?}"))
}

fn write_signed_frame(
    stream: &mut TcpStream,
    frame: &Frame,
    auth_key: Option<&[u8]>,
) -> Result<(), String> {
    let encoded = match auth_key {
        Some(k) => frame.encode_signed(k),
        None => frame.encode(),
    }
    .map_err(|e| format!("encode error: {e:?}"))?;
    stream
        .write_all(&encoded)
        .map_err(|e| format!("write error: {e}"))?;
    stream.flush().map_err(|e| format!("flush error: {e}"))
}

fn connect_agent(addr: &str, timeout: Duration) -> Result<TcpStream, String> {
    use std::net::ToSocketAddrs;
    let mut last_err = format!("could not resolve {addr}");
    let addrs = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve failed ({addr}): {e}"))?;
    for sock in addrs {
        match TcpStream::connect_timeout(&sock, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(last_err)
}

fn exchange_agent_frame(
    addr: &str,
    frame: &Frame,
    session_key: Option<&[u8]>,
    expected_kind: FrameKind,
) -> Result<(Frame, f64), String> {
    let sock_addr = resolve_allowed_agent_addr(addr)?;
    let start = Instant::now();
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("connect failed ({addr}): {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // Perform mutual fresh-nonce handshake when master key is configured.
    let ephemeral_key: Option<[u8; 32]> = match session_key {
        Some(master_key) => {
            let challenge = read_verified_frame(&mut stream, Some(master_key))?;
            if challenge.kind != FrameKind::Challenge || challenge.payload.len() != SESSION_NONCE_LEN {
                return Err("agent failed to present valid fresh challenge nonce".to_string());
            }
            let server_nonce: [u8; SESSION_NONCE_LEN] = challenge
                .payload
                .try_into()
                .map_err(|_| "invalid server nonce length".to_string())?;
            let client_nonce = random_bytes_32()
                .map_err(|_| "OS CSPRNG unavailable for client nonce".to_string())?;
            let proof = compute_client_auth_proof(master_key, &server_nonce, &client_nonce);
            let mut proof_payload = Vec::with_capacity(SESSION_NONCE_LEN + 32);
            proof_payload.extend_from_slice(&client_nonce);
            proof_payload.extend_from_slice(&proof);
            write_signed_frame(
                &mut stream,
                &Frame {
                    kind: FrameKind::AuthProof,
                    seq: 1,
                    payload: proof_payload,
                },
                Some(master_key),
            )?;
            let derived = derive_session_key(master_key, &server_nonce, &client_nonce);
            let ok_frame = read_verified_frame(&mut stream, Some(&derived))?;
            if ok_frame.kind != FrameKind::AuthOk || ok_frame.payload.len() != 32 {
                return Err("agent mutual auth_ok frame invalid".to_string());
            }
            let ok_mac: [u8; 32] = ok_frame
                .payload
                .try_into()
                .map_err(|_| "invalid auth_ok mac length".to_string())?;
            if !verify_server_auth_ok(&derived, &server_nonce, &client_nonce, &ok_mac) {
                return Err("agent mutual authentication failed".to_string());
            }
            Some(derived)
        }
        None => None,
    };

    let active_key = ephemeral_key.as_ref().map(|k| k.as_slice());
    write_signed_frame(&mut stream, frame, active_key)?;
    let reply = read_verified_frame(&mut stream, active_key)?;

    if reply.seq == 0 {
        return Err("agent returned invalid zero sequence number".to_string());
    }
    if reply.kind == FrameKind::Error {
        return Err(format!("agent error: {}", String::from_utf8_lossy(&reply.payload)));
    }
    if reply.kind != expected_kind {
        return Err(format!(
            "unexpected reply kind: {:?} (expected {expected_kind:?})",
            reply.kind
        ));
    }

    Ok((reply, start.elapsed().as_secs_f64() * 1000.0))
}

fn call_tool(
    name: &str,
    args: &Json,
    session_key: Option<&[u8]>,
    mcp_bearer: Option<&[u8]>,
    oauth_store: Option<&Arc<Mutex<PkceStore>>>,
) -> String {
    match name {
        "hive_status" => {
            let auth_mode = match (mcp_bearer.is_some(), oauth_store.is_some()) {
                (true, true) => "bearer-and-oauth-pkce",
                (true, false) => "bearer-token-required",
                (false, true) => "oauth-pkce-required",
                (false, false) => "local-open",
            };
            let oauth_state = if oauth_store.is_some() {
                "rfc7636-s256-loopback"
            } else {
                "disabled"
            };
            let wire_auth = if session_key.is_some() {
                "hmac-sha256-mutual-nonce-kdf-v2"
            } else {
                "unsigned-crc32"
            };
            tool_text(
                &format!(
                    "{{\"engine\":\"hive-core\",\"version\":\"0.1.0\",\"mcp_protocol\":\"{MCP_PROTOCOL_VERSION}\",\"mcp_auth\":\"{auth_mode}\",\"wire_auth\":\"{wire_auth}\",\"photon_physics\":\"enabled\",\"oauth_pkce\":\"{oauth_state}\"}}"
                ),
                false,
            )
        }
        "hive_list_capabilities" => tool_text(
            r#"{"android":["screen_share_webrtc","camera_webrtc_remote_trigger","touch_motion_control_accessibility","flashlight_torch","device_state","app_launch","sensors_fusion","wifi_direct_aware_bulk","access_code_gate","jni_native_hive_core"],"desktop_hive_agent":["hello_capabilities","heartbeat","control_dryrun","udp_auto_discovery_beacon","mutual_nonce_kdf_v2_auth"]}"#,
            false,
        ),
        "hive_photon_link_budget" => {
            let distance = args.get("distance_m").and_then(Json::as_f64).unwrap_or(-1.0);
            if !distance.is_finite() || distance <= 0.0 {
                return tool_text("distance_m must be a finite positive number.", true);
            }
            let excess = args.get("excess_loss_db").and_then(Json::as_f64);
            if let Some(el) = excess {
                if !el.is_finite() || el < 0.0 {
                    return tool_text("excess_loss_db must be finite and >= 0.", true);
                }
            }
            let budget = match args.get("band").and_then(Json::as_str) {
                Some(name) if !name.trim().is_empty() => match Band::from_name(name) {
                    Some(b) => compute_link_budget(b, distance, excess),
                    None => {
                        return tool_text(
                            "Unknown band. Use ble, bt-classic, wifi24, wifi5, wifi6, or optical.",
                            true,
                        );
                    }
                },
                _ => match select_best_band_with_loss(distance, &Band::ALL, excess) {
                    Some(best) => best,
                    None => compute_link_budget(Band::BtClassic2400, distance, excess),
                },
            };
            tool_text(
                &format!(
                    "{{\"band\":\"{}\",\"distance_m\":{:.2},\"carrier_hz\":{:.3e},\"wavelength_m\":{:.6e},\"photon_energy_ev\":{:.6e},\"fspl_db\":{:.2},\"rx_power_dbm\":{:.2},\"noise_floor_dbm\":{:.2},\"snr_db\":{:.2},\"shannon_capacity_bps\":{:.2},\"practical_goodput_bps\":{:.2},\"viable\":{}}}",
                    budget.band.name(),
                    budget.distance_m,
                    budget.carrier_hz,
                    budget.wavelength_m,
                    budget.photon_energy_ev,
                    budget.fspl_db,
                    budget.rx_power_dbm,
                    budget.noise_floor_dbm,
                    budget.snr_db,
                    budget.shannon_capacity_bps,
                    budget.practical_goodput_bps,
                    budget.viable
                ),
                false,
            )
        }
        "hive_oauth_status" => {
            if let Some(store) = oauth_store {
                if let Ok(mut guard) = store.lock() {
                    let (codes, access, refresh) = guard.active_counts();
                    return tool_text(
                        &format!(
                            "{{\"enabled\":true,\"pending_codes\":{codes},\"active_access_tokens\":{access},\"active_refresh_tokens\":{refresh},\"mode\":\"loopback-rfc8252-pkce-s256\"}}"
                        ),
                        false,
                    );
                }
            }
            tool_text(
                r#"{"enabled":false,"note":"Start hive-mcp with --oauth-loopback 127.0.0.1:<port> to enable RFC 7636 PKCE."}"#,
                false,
            )
        }
        "hive_oauth_revoke" => {
            if let Err(msg) = check_auth(args, mcp_bearer, oauth_store, "hive:control") {
                return tool_text(&msg, true);
            }
            let Some(store) = oauth_store else {
                return tool_text("OAuth loopback gateway is not enabled.", true);
            };
            let Ok(mut guard) = store.lock() else {
                return tool_text("OAuth store lock unavailable.", true);
            };
            if matches!(args.get("all"), Some(Json::Bool(true))) {
                guard.revoke_all();
                return tool_text(r#"{"revoked_all":true}"#, false);
            }
            let token = args.get("token").and_then(Json::as_str).unwrap_or("");
            if token.is_empty() {
                return tool_text("Provide 'token' or 'all': true.", true);
            }
            let removed = guard.revoke(token);
            tool_text(&format!("{{\"revoked\":{removed}}}"), false)
        }
        "hive_optimal_transfer_plan" => {
            let bps = args.get("throughput_bps").and_then(Json::as_f64).unwrap_or(0.0);
            let rtt = args.get("rtt_ms").and_then(Json::as_f64).unwrap_or(0.0);
            let chunk = args
                .get("chunk_bytes")
                .and_then(Json::as_u64)
                .unwrap_or(1_048_576)
                .clamp(1, MAX_CHUNK_BYTES);
            let shards = args
                .get("data_shards")
                .and_then(Json::as_u64)
                .unwrap_or(16)
                .clamp(1, MAX_DATA_SHARDS) as usize;
            let loss = args.get("loss_rate").and_then(Json::as_f64).unwrap_or(0.0);
            if !bps.is_finite() || !rtt.is_finite() || !loss.is_finite() {
                return tool_text("Numeric parameters must be finite.", true);
            }
            let clamped_loss = loss.clamp(0.0, 0.49);
            let bytes_per_sec = bps / 8.0;
            let window = optimal_inflight_window_f64(bytes_per_sec, rtt, chunk as f64, 1, 64);
            let parity = recommended_fec_parity(shards, clamped_loss);
            tool_text(
                &format!(
                    "{{\"optimal_inflight_chunks\":{window},\"chunk_bytes\":{chunk},\"data_shards\":{shards},\"recommended_fec_parity_shards\":{parity},\"loss_rate\":{clamped_loss:.4}}}"
                ),
                false,
            )
        }
        "hive_predict_pointer" => {
            let lookahead = args.get("lookahead_sec").and_then(Json::as_f64).unwrap_or(0.03);
            if !lookahead.is_finite() {
                return tool_text("lookahead_sec must be finite.", true);
            }
            let mut kf = KalmanMotion1D::default();
            let mut count = 0usize;
            if let Some(Json::Arr(samples)) = args.get("samples") {
                for s in samples {
                    if let (Some(pos), Some(t)) = (
                        s.get("pos").and_then(Json::as_f64),
                        s.get("t_sec").and_then(Json::as_f64),
                    ) {
                        if pos.is_finite() && t.is_finite() {
                            kf.update(pos, t);
                            count += 1;
                        }
                    }
                }
            }
            if count == 0 {
                return tool_text("samples must contain at least one finite {pos, t_sec} entry.", true);
            }
            let pos = kf.position();
            let vel = kf.velocity();
            let pred = kf.predict(lookahead);
            if !pos.is_finite() || !vel.is_finite() || !pred.is_finite() {
                return tool_text("Kalman prediction produced non-finite output.", true);
            }
            tool_text(
                &format!("{{\"position\":{pos:.6},\"velocity\":{vel:.6},\"predicted\":{pred:.6}}}"),
                false,
            )
        }
        "hive_ping_agent" => {
            if let Err(msg) = check_auth(args, mcp_bearer, oauth_store, "hive:read") {
                return tool_text(&msg, true);
            }
            let addr = args.get("addr").and_then(Json::as_str).unwrap_or(DEFAULT_AGENT_ADDR);
            let payload = args.get("payload").and_then(Json::as_str).unwrap_or("mcp-ping");
            let frame = Frame {
                kind: FrameKind::Heartbeat,
                seq: next_agent_seq(),
                payload: payload.as_bytes().to_vec(),
            };
            match exchange_agent_frame(addr, &frame, session_key, FrameKind::Heartbeat) {
                Ok((reply, rtt_ms)) => tool_text(
                    &format!(
                        "{{\"addr\":{},\"rtt_ms\":{rtt_ms:.2},\"echo\":{}}}",
                        quote_str(addr),
                        quote_str(&String::from_utf8_lossy(&reply.payload))
                    ),
                    false,
                ),
                Err(err) => tool_text(&err, true),
            }
        }
        "hive_send_control" => {
            if let Err(msg) = check_auth(args, mcp_bearer, oauth_store, "hive:control") {
                return tool_text(&msg, true);
            }
            let addr = args.get("addr").and_then(Json::as_str).unwrap_or(DEFAULT_AGENT_ADDR);
            let command = match args.get("command").and_then(Json::as_str) {
                Some(c) if !c.is_empty() => c,
                _ => return tool_text("Missing required 'command' argument.", true),
            };
            let frame = Frame {
                kind: FrameKind::Control,
                seq: next_agent_seq(),
                payload: command.as_bytes().to_vec(),
            };
            match exchange_agent_frame(addr, &frame, session_key, FrameKind::Control) {
                Ok((reply, rtt_ms)) => tool_text(
                    &format!(
                        "{{\"addr\":{},\"rtt_ms\":{rtt_ms:.2},\"reply\":{}}}",
                        quote_str(addr),
                        quote_str(&String::from_utf8_lossy(&reply.payload))
                    ),
                    false,
                ),
                Err(err) => tool_text(&err, true),
            }
        }
        other => tool_text(&format!("Unknown tool: {other}"), true),
    }
}

pub fn handle_rpc_line(
    line: &str,
    session_key: Option<&[u8]>,
    mcp_bearer: Option<&[u8]>,
) -> Option<String> {
    handle_rpc_line_with_oauth(line, session_key, mcp_bearer, None)
}

fn handle_rpc_line_with_oauth(
    line: &str,
    session_key: Option<&[u8]>,
    mcp_bearer: Option<&[u8]>,
    oauth_store: Option<&Arc<Mutex<PkceStore>>>,
) -> Option<String> {
    if line.len() > MAX_LINE_BYTES {
        return Some(rpc_error(&Json::Null, -32600, "Request exceeds 1 MiB limit"));
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let msg = match json::parse(trimmed) {
        Ok(v) => v,
        Err(err) => return Some(rpc_error(&Json::Null, -32700, &format!("Parse error: {err}"))),
    };
    let id = msg.get("id").cloned();
    if msg.get("jsonrpc").and_then(Json::as_str) != Some("2.0") {
        let err_id = id.unwrap_or(Json::Null);
        return Some(rpc_error(&err_id, -32600, "Invalid Request: jsonrpc must be \"2.0\""));
    }
    let method = match msg.get("method").and_then(Json::as_str) {
        Some(m) if !m.is_empty() => m,
        _ => {
            let err_id = id.unwrap_or(Json::Null);
            return Some(rpc_error(&err_id, -32600, "Invalid Request: missing string method"));
        }
    };

    // Notifications (no id) require no response.
    let id = id?;

    match method {
        "initialize" => Some(rpc_result(
            &id,
            &format!(
                "{{\"protocolVersion\":\"{MCP_PROTOCOL_VERSION}\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"hive-mcp\",\"version\":\"0.1.0\"}}}}"
            ),
        )),
        "ping" => Some(rpc_result(&id, "{}")),
        "tools/list" => Some(rpc_result(&id, tools_list_json())),
        "tools/call" => {
            let params = msg.get("params");
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(Json::as_str)
                .unwrap_or("");
            let default_args = Json::Obj(Default::default());
            let args = params
                .and_then(|p| p.get("arguments"))
                .unwrap_or(&default_args);
            Some(rpc_result(
                &id,
                &call_tool(name, args, session_key, mcp_bearer, oauth_store),
            ))
        }
        _ => Some(rpc_error(&id, -32601, &format!("Method not found: {method}"))),
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<Option<(String, bool)>> {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !truncated {
                return Ok(None);
            }
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            if !truncated {
                let take = &available[..nl];
                if buf.len() + take.len() > limit {
                    truncated = true;
                } else {
                    buf.extend_from_slice(take);
                }
            }
            reader.consume(nl + 1);
            break;
        }
        let len = available.len();
        if !truncated {
            if buf.len() + len > limit {
                truncated = true;
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
    if truncated {
        return Ok(Some((String::new(), true)));
    }
    let line = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "stdin line is not valid UTF-8"))?;
    Ok(Some((line, false)))
}

fn main() -> io::Result<()> {
    let session_key = match std::env::var("HIVE_SESSION_KEY") {
        Ok(s) if s.is_empty() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HIVE_SESSION_KEY is set but empty",
            ))
        }
        Ok(s) => Some(s.into_bytes()),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HIVE_SESSION_KEY is set but contains invalid UTF-8",
            ))
        }
    };
    let mcp_bearer = match std::env::var("HIVE_MCP_BEARER_TOKEN") {
        Ok(s) if s.is_empty() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HIVE_MCP_BEARER_TOKEN is set but empty",
            ))
        }
        Ok(s) => Some(s.into_bytes()),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HIVE_MCP_BEARER_TOKEN is set but contains invalid UTF-8",
            ))
        }
    };

    let mut oauth_bind: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--oauth-loopback" => {
                let addr = args.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing value for --oauth-loopback")
                })?;
                oauth_bind = Some(addr);
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag: {other}"),
                ));
            }
        }
    }

    let oauth_store = match oauth_bind {
        Some(bind) => {
            let store = Arc::new(Mutex::new(PkceStore::new()));
            let local = spawn_loopback_gateway(&bind, Arc::clone(&store))?;
            eprintln!("[hive-mcp] OAuth 2.0 PKCE loopback gateway listening on http://{local}");
            Some(store)
        }
        None => None,
    };

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout().lock();
    while let Some((line, truncated)) = read_bounded_line(&mut reader, MAX_LINE_BYTES)? {
        if truncated {
            let err = rpc_error(&Json::Null, -32600, "Request exceeds 1 MiB limit");
            writeln!(stdout, "{err}")?;
            stdout.flush()?;
            continue;
        }
        if let Some(resp) = handle_rpc_line_with_oauth(
            &line,
            session_key.as_deref(),
            mcp_bearer.as_deref(),
            oauth_store.as_ref(),
        ) {
            writeln!(stdout, "{resp}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn mcp_initialize_and_tools_list() {
        let init = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(init.contains(MCP_PROTOCOL_VERSION));
        assert!(init.contains("hive-mcp"));

        let list = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            None,
            None,
        )
        .unwrap();
        assert!(list.contains("hive_optimal_transfer_plan"));
        assert!(list.contains("hive_photon_link_budget"));
        assert!(list.contains("hive_oauth_status"));
        assert!(list.contains("hive_predict_pointer"));
        assert!(list.contains("hive_send_control"));
        assert!(list.contains("\"hive_oauth_revoke\""));
        assert!(list.contains("\"auth_token\""));

        let bad_ver = handle_rpc_line(r#"{"jsonrpc":"1.0","id":9,"method":"ping"}"#, None, None).unwrap();
        assert!(bad_ver.contains("-32600"));
        let bad_method = handle_rpc_line(r#"{"jsonrpc":"2.0","id":10,"method":123}"#, None, None).unwrap();
        assert!(bad_method.contains("-32600"));
    }

    #[test]
    fn mcp_transfer_plan_photon_budget_and_kalman_tools() {
        let plan = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hive_optimal_transfer_plan","arguments":{"throughput_bps":800000000,"rtt_ms":20,"chunk_bytes":1048576,"data_shards":16,"loss_rate":0.05}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(plan.contains("\\\"optimal_inflight_chunks\\\":2"), "unexpected plan: {plan}");
        assert!(plan.contains("\"isError\":false"));

        let plan_100m = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"hive_optimal_transfer_plan","arguments":{"throughput_bps":100000000,"rtt_ms":20,"chunk_bytes":1048576,"data_shards":16,"loss_rate":0.9}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(plan_100m.contains("\\\"optimal_inflight_chunks\\\":1"), "unexpected 100Mbps plan: {plan_100m}");
        assert!(plan_100m.contains("\\\"loss_rate\\\":0.4900"), "loss clamp mismatch: {plan_100m}");

        let status = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"hive_status","arguments":{}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(status.contains("\\\"oauth_pkce\\\":\\\"disabled\\\""), "unexpected status: {status}");

        let photon = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"hive_photon_link_budget","arguments":{"distance_m":3.0,"band":"wifi6"}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(photon.contains("wifi-6ghz"));
        assert!(photon.contains("shannon_capacity_bps"));
        assert!(photon.contains("\"isError\":false"));

        let empty_pred = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"hive_predict_pointer","arguments":{"lookahead_sec":0.05,"samples":[]}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(empty_pred.contains("\"isError\":true"));

        let pred = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hive_predict_pointer","arguments":{"lookahead_sec":0.05,"samples":[{"pos":0.1,"t_sec":0.0},{"pos":0.15,"t_sec":0.1},{"pos":0.20,"t_sec":0.2}]}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(pred.contains("predicted"));
    }

    #[test]
    fn mcp_bearer_auth_oauth_scope_and_loopback_policy() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut header = [0u8; HEADER_LEN];
            s.read_exact(&mut header).unwrap();
            let len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            let reply = Frame {
                kind: FrameKind::Control,
                seq: 1,
                payload: b"ack:open-camera".to_vec(),
            };
            s.write_all(&reply.encode().unwrap()).unwrap();
        });

        let denied = handle_rpc_line(
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"hive_send_control","arguments":{{"addr":"{addr}","command":"open-camera","auth_token":"wrong"}}}}}}"#
            ),
            None,
            Some(b"secret-token"),
        )
        .unwrap();
        assert!(denied.contains("Unauthorized"));

        let denied_ping = handle_rpc_line(
            &format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"hive_ping_agent","arguments":{{"addr":"{addr}"}}}}}}"#
            ),
            None,
            Some(b"secret-token"),
        )
        .unwrap();
        assert!(denied_ping.contains("Unauthorized"));

        let denied_ssrf = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"hive_ping_agent","arguments":{"addr":"198.51.100.10:47821","auth_token":"secret-token"}}}"#,
            None,
            Some(b"secret-token"),
        )
        .unwrap();
        assert!(denied_ssrf.contains("not loopback"));

        let allowed = handle_rpc_line(
            &format!(
                r#"{{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{{"name":"hive_send_control","arguments":{{"addr":"{addr}","command":"open-camera","auth_token":"secret-token"}}}}}}"#
            ),
            None,
            Some(b"secret-token"),
        )
        .unwrap();
        assert!(allowed.contains("ack:open-camera"));
        server.join().unwrap();

        // OAuth PKCE read-only scope cannot execute control commands.
        let store = Arc::new(Mutex::new(PkceStore::new()));
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = oauth::pkce_s256_challenge(verifier);
        let pair = {
            let mut g = store.lock().unwrap();
            let code = g
                .issue_code("cli", "http://127.0.0.1:8080/cb", "hive:read", &challenge, "S256")
                .unwrap();
            g.exchange_code(&code, "cli", "http://127.0.0.1:8080/cb", verifier)
                .unwrap()
        };
        let blocked = handle_rpc_line_with_oauth(
            &format!(
                r#"{{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{{"name":"hive_send_control","arguments":{{"addr":"127.0.0.1:9","command":"lock","auth_token":"{}"}}}}}}"#,
                pair.access_token
            ),
            None,
            None,
            Some(&store),
        )
        .unwrap();
        assert!(blocked.contains("Unauthorized"));
    }

    #[test]
    fn connect_agent_times_out_quickly_on_unresponsive_target() {
        let start = Instant::now();
        let result = connect_agent("192.0.2.1:9", Duration::from_millis(250));
        assert!(result.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "connect_timeout should fail well before the OS default hang"
        );
    }
}
