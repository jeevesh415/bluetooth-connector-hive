//! Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server for the Bluetooth Connector Hive.
//!
//! Lets any MCP-compatible AI agent (Antigravity, Claude, Gemini CLI, Codex, etc.) inspect
//! the Hive, compute optimal multipath transfer/control parameters, ping live `hive-agent`
//! nodes, and send authenticated control commands from natural-language user requests.
//!
//! Auth boundary:
//! - Set `HIVE_MCP_BEARER_TOKEN` (OAuth 2.0 / personal bearer token) to require `auth_token`
//!   on mutating `hive_send_control` calls, verified in constant time with `hive_core::crypto::ct_eq`.
//! - Set `HIVE_SESSION_KEY` to sign `hive-agent` TCP frames with HMAC-SHA256.

mod json;

use std::io::{self, BufRead, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use hive_core::crypto::ct_eq;
use hive_core::math::{optimal_inflight_window, recommended_fec_parity, KalmanMotion1D};
use hive_core::protocol::{Frame, FrameKind, AUTH_TAG_LEN, HEADER_LEN, MAX_PAYLOAD_LEN};
use json::{quote_str, Json};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const DEFAULT_AGENT_ADDR: &str = "127.0.0.1:47821";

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
      {"name":"hive_status","description":"Show Hive engine status, protocol version, math modules, and auth mode.","inputSchema":{"type":"object","properties":{}}},
      {"name":"hive_list_capabilities","description":"List available Hive capabilities across Phone A/B and desktop nodes.","inputSchema":{"type":"object","properties":{}}},
      {"name":"hive_optimal_transfer_plan","description":"Compute optimal BDP in-flight chunk window and adaptive FEC parity shards for a wireless link.","inputSchema":{"type":"object","properties":{"throughput_bps":{"type":"number"},"rtt_ms":{"type":"number"},"chunk_bytes":{"type":"integer"},"data_shards":{"type":"integer"},"loss_rate":{"type":"number"}},"required":["throughput_bps","rtt_ms"]}},
      {"name":"hive_predict_pointer","description":"Predict latency-compensated pointer position using the 2-state KalmanMotion1D filter.","inputSchema":{"type":"object","properties":{"samples":{"type":"array","items":{"type":"object","properties":{"pos":{"type":"number"},"t_sec":{"type":"number"}},"required":["pos","t_sec"]}},"lookahead_sec":{"type":"number"}},"required":["samples","lookahead_sec"]}},
      {"name":"hive_ping_agent","description":"Ping a live hive-agent node over the Hive binary protocol and measure round-trip time.","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"payload":{"type":"string"}}}},
      {"name":"hive_send_control","description":"Send a control command to a hive-agent node (requires matching auth_token when HIVE_MCP_BEARER_TOKEN is set).","inputSchema":{"type":"object","properties":{"addr":{"type":"string"},"command":{"type":"string"},"auth_token":{"type":"string"}},"required":["command"]}}
    ]}"#
}

fn exchange_agent_frame(
    addr: &str,
    frame: &Frame,
    session_key: Option<&[u8]>,
) -> Result<(Frame, f64), String> {
    let start = Instant::now();
    let mut stream = TcpStream::connect(addr)
        .map_err(|e| format!("connect failed ({addr}): {e}"))?;
    let timeout = Some(Duration::from_secs(3));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    let encoded = match session_key {
        Some(k) => frame.encode_signed(k),
        None => frame.encode(),
    }
    .map_err(|e| format!("encode error: {e:?}"))?;
    stream.write_all(&encoded).map_err(|e| format!("write error: {e}"))?;
    stream.flush().map_err(|e| format!("flush error: {e}"))?;

    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).map_err(|e| format!("read header error: {e}"))?;
    let len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if len > MAX_PAYLOAD_LEN {
        return Err(format!("payload too large: {len}"));
    }
    let tag_len = if session_key.is_some() { AUTH_TAG_LEN } else { 0 };
    let mut full = Vec::with_capacity(HEADER_LEN + len + tag_len);
    full.extend_from_slice(&header);
    let mut tail = vec![0u8; len + tag_len];
    stream.read_exact(&mut tail).map_err(|e| format!("read body error: {e}"))?;
    full.extend_from_slice(&tail);

    let reply = match session_key {
        Some(k) => Frame::decode_verified(&full, k),
        None => Frame::decode(&full),
    }
    .map_err(|e| format!("decode error: {e:?}"))?;

    Ok((reply, start.elapsed().as_secs_f64() * 1000.0))
}

fn call_tool(
    name: &str,
    args: &Json,
    session_key: Option<&[u8]>,
    mcp_bearer: Option<&[u8]>,
) -> String {
    match name {
        "hive_status" => {
            let auth_mode = if mcp_bearer.is_some() { "bearer-token-required" } else { "local-open" };
            let wire_auth = if session_key.is_some() { "hmac-sha256" } else { "unsigned-crc32" };
            tool_text(
                &format!(
                    "{{\"engine\":\"hive-core\",\"version\":\"0.1.0\",\"mcp_protocol\":\"{MCP_PROTOCOL_VERSION}\",\"mcp_auth\":\"{auth_mode}\",\"wire_auth\":\"{wire_auth}\",\"oauth_note\":\"OAuth 2.0 PKCE remote gateway planned; use HIVE_MCP_BEARER_TOKEN for agent auth now.\"}}"
                ),
                false,
            )
        }
        "hive_list_capabilities" => tool_text(
            r#"{"android":["screen_share_webrtc","touch_motion_control_accessibility","device_state","app_launch","sensors_fusion","wifi_direct_aware_bulk","access_code_gate","camera_webrtc_ready"],"desktop_hive_agent":["hello_capabilities","heartbeat","control_dryrun","udp_auto_discovery_beacon","hmac_sha256_auth"]}"#,
            false,
        ),
        "hive_optimal_transfer_plan" => {
            let bps = args.get("throughput_bps").and_then(Json::as_f64).unwrap_or(0.0);
            let rtt = args.get("rtt_ms").and_then(Json::as_f64).unwrap_or(0.0);
            let chunk = args.get("chunk_bytes").and_then(Json::as_u64).unwrap_or(1_048_576) as usize;
            let shards = args.get("data_shards").and_then(Json::as_u64).unwrap_or(16) as usize;
            let loss = args.get("loss_rate").and_then(Json::as_f64).unwrap_or(0.0);
            let window = optimal_inflight_window(bps, rtt, chunk, 1, 64);
            let parity = recommended_fec_parity(shards, loss);
            tool_text(
                &format!(
                    "{{\"optimal_inflight_chunks\":{window},\"chunk_bytes\":{chunk},\"data_shards\":{shards},\"recommended_fec_parity_shards\":{parity},\"loss_rate\":{loss:.4}}}"
                ),
                false,
            )
        }
        "hive_predict_pointer" => {
            let lookahead = args.get("lookahead_sec").and_then(Json::as_f64).unwrap_or(0.03);
            let mut kf = KalmanMotion1D::default();
            if let Some(Json::Arr(samples)) = args.get("samples") {
                for s in samples {
                    if let (Some(pos), Some(t)) = (
                        s.get("pos").and_then(Json::as_f64),
                        s.get("t_sec").and_then(Json::as_f64),
                    ) {
                        kf.update(pos, t);
                    }
                }
            }
            tool_text(
                &format!(
                    "{{\"position\":{:.6},\"velocity\":{:.6},\"predicted\":{:.6}}}",
                    kf.position(),
                    kf.velocity(),
                    kf.predict(lookahead)
                ),
                false,
            )
        }
        "hive_ping_agent" => {
            let addr = args.get("addr").and_then(Json::as_str).unwrap_or(DEFAULT_AGENT_ADDR);
            let payload = args.get("payload").and_then(Json::as_str).unwrap_or("mcp-ping");
            let frame = Frame {
                kind: FrameKind::Heartbeat,
                seq: 1,
                payload: payload.as_bytes().to_vec(),
            };
            match exchange_agent_frame(addr, &frame, session_key) {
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
            if let Some(required_token) = mcp_bearer {
                let provided = args
                    .get("auth_token")
                    .and_then(Json::as_str)
                    .unwrap_or("");
                if !ct_eq(provided.as_bytes(), required_token) {
                    return tool_text("Unauthorized: invalid or missing auth_token.", true);
                }
            }
            let addr = args.get("addr").and_then(Json::as_str).unwrap_or(DEFAULT_AGENT_ADDR);
            let command = match args.get("command").and_then(Json::as_str) {
                Some(c) if !c.is_empty() => c,
                _ => return tool_text("Missing required 'command' argument.", true),
            };
            let frame = Frame {
                kind: FrameKind::Control,
                seq: 1,
                payload: command.as_bytes().to_vec(),
            };
            match exchange_agent_frame(addr, &frame, session_key) {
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
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let msg = match json::parse(trimmed) {
        Ok(v) => v,
        Err(err) => return Some(rpc_error(&Json::Null, -32700, &format!("Parse error: {err}"))),
    };
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Json::as_str).unwrap_or("");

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
            Some(rpc_result(&id, &call_tool(name, args, session_key, mcp_bearer)))
        }
        _ => Some(rpc_error(&id, -32601, &format!("Method not found: {method}"))),
    }
}

fn main() -> io::Result<()> {
    let session_key = std::env::var("HIVE_SESSION_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);
    let mcp_bearer = std::env::var("HIVE_MCP_BEARER_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);

    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if let Some(resp) = handle_rpc_line(
            &line,
            session_key.as_deref(),
            mcp_bearer.as_deref(),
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
        assert!(list.contains("hive_predict_pointer"));
        assert!(list.contains("hive_send_control"));
    }

    #[test]
    fn mcp_transfer_plan_and_kalman_tools() {
        let plan = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hive_optimal_transfer_plan","arguments":{"throughput_bps":100000000,"rtt_ms":20,"chunk_bytes":1048576,"data_shards":16,"loss_rate":0.05}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(plan.contains("\\\"optimal_inflight_chunks\\\":2"));
        assert!(plan.contains("\\\"isError\\\":false") || plan.contains("\"isError\":false"));

        let pred = handle_rpc_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hive_predict_pointer","arguments":{"lookahead_sec":0.05,"samples":[{"pos":0.1,"t_sec":0.0},{"pos":0.15,"t_sec":0.1},{"pos":0.20,"t_sec":0.2}]}}}"#,
            None,
            None,
        )
        .unwrap();
        assert!(pred.contains("predicted"));
    }

    #[test]
    fn mcp_bearer_auth_blocks_unauthorized_control_and_allows_valid_loopback() {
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

        let allowed = handle_rpc_line(
            &format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"hive_send_control","arguments":{{"addr":"{addr}","command":"open-camera","auth_token":"secret-token"}}}}}}"#
            ),
            None,
            Some(b"secret-token"),
        )
        .unwrap();
        assert!(allowed.contains("ack:open-camera"));
        server.join().unwrap();
    }
}
