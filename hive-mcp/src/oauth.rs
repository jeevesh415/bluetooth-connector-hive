//! Zero-dependency RFC 7636 OAuth 2.0 Authorization Code + PKCE (`S256`) engine
//! and optional RFC 8252 loopback-only HTTP gateway for AI agents.
//!
//! Security boundary:
//! - Loopback-only (`127.0.0.1` / `::1`): refuses to bind to non-loopback interfaces.
//!   External LAN/internet exposure must sit behind an authenticated TLS reverse proxy.
//! - Rejects non-loopback `Host` headers (DNS rebinding protection).
//! - Single-use authorization codes (120 s TTL) bound to `client_id`, `redirect_uri`,
//!   `scope`, and `S256` `code_challenge`.
//! - Rotating single-use refresh tokens and constant-time digest verification.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hive_core::crypto::{ct_eq, random_bytes_32, sha256};

const AUTH_CODE_TTL: Duration = Duration::from_secs(120);
const ACCESS_TOKEN_TTL: Duration = Duration::from_secs(3600);
const REFRESH_TOKEN_TTL: Duration = Duration::from_secs(86400);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024;
const MAX_PENDING_CODES: usize = 64;
const MAX_ACTIVE_TOKENS: usize = 128;

const B64URL: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 unpadded base64url encoder.
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4 + 2) / 3);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16)
            | ((input[i + 1] as u32) << 8)
            | (input[i + 2] as u32);
        out.push(B64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

/// Validate RFC 7636 §4.1 code verifier syntax (43..=128 unreserved chars).
pub fn is_valid_code_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Compute `BASE64URL(SHA256(ASCII(code_verifier)))` (RFC 7636 S256).
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = sha256(verifier.as_bytes());
    base64url_encode(&digest)
}

/// Validate redirect URI is a loopback HTTP URI (RFC 8252 §7.3).
pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    uri.starts_with("http://127.0.0.1:")
        || uri.starts_with("http://[::1]:")
        || uri.starts_with("http://localhost:")
}

fn new_opaque_token() -> Result<String, &'static str> {
    let bytes = random_bytes_32().map_err(|_| "csprng_unavailable")?;
    Ok(base64url_encode(&bytes))
}

#[derive(Clone)]
struct AuthCodeEntry {
    client_id: String,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    expires_at: Instant,
}

#[derive(Clone)]
struct AccessTokenEntry {
    scope: String,
    expires_at: Instant,
}

#[derive(Clone)]
struct RefreshTokenEntry {
    client_id: String,
    scope: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_sec: u64,
    pub scope: String,
}

pub struct PkceStore {
    codes: HashMap<String, AuthCodeEntry>,
    access_tokens: HashMap<String, AccessTokenEntry>,
    refresh_tokens: HashMap<String, RefreshTokenEntry>,
}

impl Default for PkceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PkceStore {
    pub fn new() -> Self {
        Self {
            codes: HashMap::new(),
            access_tokens: HashMap::new(),
            refresh_tokens: HashMap::new(),
        }
    }

    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.codes.retain(|_, v| v.expires_at > now);
        self.access_tokens.retain(|_, v| v.expires_at > now);
        self.refresh_tokens.retain(|_, v| v.expires_at > now);
    }

    /// Issue a single-use authorization code bound to a PKCE `S256` challenge.
    pub fn issue_code(
        &mut self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        code_challenge: &str,
        code_challenge_method: &str,
    ) -> Result<String, &'static str> {
        self.prune_expired();
        if client_id.is_empty() || client_id.len() > 128 {
            return Err("invalid_client");
        }
        if !is_allowed_redirect_uri(redirect_uri) {
            return Err("invalid_redirect_uri");
        }
        if code_challenge_method != "S256" || !is_valid_code_verifier(code_challenge) {
            return Err("invalid_code_challenge");
        }
        if self.codes.len() >= MAX_PENDING_CODES {
            return Err("temporarily_unavailable");
        }
        let code = new_opaque_token()?;
        let normalized_scope = if scope.trim().is_empty() {
            "hive:read".to_string()
        } else {
            scope.trim().to_string()
        };
        self.codes.insert(
            code.clone(),
            AuthCodeEntry {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                scope: normalized_scope,
                code_challenge: code_challenge.to_string(),
                expires_at: Instant::now() + AUTH_CODE_TTL,
            },
        );
        Ok(code)
    }

    /// Exchange a single-use authorization code with RFC 7636 `S256` verifier.
    /// Code is consumed unconditionally on lookup attempt to prevent brute-force replay.
    pub fn exchange_code(
        &mut self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<TokenPair, &'static str> {
        self.prune_expired();
        if !is_valid_code_verifier(code_verifier) {
            // Still consume any matching pending code so brute force cannot retry.
            self.codes.remove(code);
            return Err("invalid_grant");
        }
        let entry = self.codes.remove(code).ok_or("invalid_grant")?;
        if entry.expires_at <= Instant::now() {
            return Err("invalid_grant");
        }
        if !ct_eq(entry.client_id.as_bytes(), client_id.as_bytes())
            || entry.redirect_uri != redirect_uri
        {
            return Err("invalid_grant");
        }
        let computed = pkce_s256_challenge(code_verifier);
        if !ct_eq(computed.as_bytes(), entry.code_challenge.as_bytes()) {
            return Err("invalid_grant");
        }
        self.mint_tokens(&entry.client_id, &entry.scope)
    }

    /// Rotate a single-use refresh token into a fresh access + refresh pair.
    pub fn exchange_refresh_token(
        &mut self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<TokenPair, &'static str> {
        self.prune_expired();
        let entry = self
            .refresh_tokens
            .remove(refresh_token)
            .ok_or("invalid_grant")?;
        if entry.expires_at <= Instant::now()
            || !ct_eq(entry.client_id.as_bytes(), client_id.as_bytes())
        {
            return Err("invalid_grant");
        }
        self.mint_tokens(&entry.client_id, &entry.scope)
    }

    fn mint_tokens(&mut self, client_id: &str, scope: &str) -> Result<TokenPair, &'static str> {
        if self.access_tokens.len() >= MAX_ACTIVE_TOKENS {
            self.access_tokens.clear();
        }
        if self.refresh_tokens.len() >= MAX_ACTIVE_TOKENS {
            self.refresh_tokens.clear();
        }
        let access_token = new_opaque_token()?;
        let refresh_token = new_opaque_token()?;
        let now = Instant::now();
        self.access_tokens.insert(
            access_token.clone(),
            AccessTokenEntry {
                scope: scope.to_string(),
                expires_at: now + ACCESS_TOKEN_TTL,
            },
        );
        self.refresh_tokens.insert(
            refresh_token.clone(),
            RefreshTokenEntry {
                client_id: client_id.to_string(),
                scope: scope.to_string(),
                expires_at: now + REFRESH_TOKEN_TTL,
            },
        );
        Ok(TokenPair {
            access_token,
            refresh_token,
            expires_in_sec: ACCESS_TOKEN_TTL.as_secs(),
            scope: scope.to_string(),
        })
    }

    /// Verify an opaque OAuth access token and required scope (`hive:read` or `hive:control`).
    pub fn verify_access_token(&mut self, token: &str, required_scope: &str) -> bool {
        self.prune_expired();
        let mut matched_scope: Option<String> = None;
        for (stored, entry) in &self.access_tokens {
            if ct_eq(stored.as_bytes(), token.as_bytes()) && entry.expires_at > Instant::now() {
                matched_scope = Some(entry.scope.clone());
            }
        }
        let Some(scope) = matched_scope else {
            return false;
        };
        scope
            .split_whitespace()
            .any(|s| s == required_scope || s == "hive:control")
    }

    pub fn revoke(&mut self, token: &str) -> bool {
        let mut removed = false;
        let keys_access: Vec<String> = self
            .access_tokens
            .keys()
            .filter(|k| ct_eq(k.as_bytes(), token.as_bytes()))
            .cloned()
            .collect();
        for k in keys_access {
            self.access_tokens.remove(&k);
            removed = true;
        }
        let keys_refresh: Vec<String> = self
            .refresh_tokens
            .keys()
            .filter(|k| ct_eq(k.as_bytes(), token.as_bytes()))
            .cloned()
            .collect();
        for k in keys_refresh {
            self.refresh_tokens.remove(&k);
            removed = true;
        }
        removed
    }

    pub fn revoke_all(&mut self) {
        self.codes.clear();
        self.access_tokens.clear();
        self.refresh_tokens.clear();
    }

    pub fn active_counts(&mut self) -> (usize, usize, usize) {
        self.prune_expired();
        (
            self.codes.len(),
            self.access_tokens.len(),
            self.refresh_tokens.len(),
        )
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_form(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn is_loopback_host_header(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "localhost"
        || h.starts_with("localhost:")
        || h == "127.0.0.1"
        || h.starts_with("127.0.0.1:")
        || h == "[::1]"
        || h.starts_with("[::1]:")
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_oauth_conn(mut stream: TcpStream, store: &Arc<Mutex<PkceStore>>, issuer: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0
        || request_line.len() > MAX_HTTP_HEADER_BYTES
    {
        return;
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() != 3 {
        write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"invalid_request"}"#);
        return;
    }
    let method = parts[0];
    let target = parts[1];

    let mut total_hdr = request_line.len();
    let mut host_ok = false;
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                total_hdr += n;
                if total_hdr > MAX_HTTP_HEADER_BYTES {
                    write_http(&mut stream, "431 Request Header Fields Too Large", "application/json", r#"{"error":"invalid_request"}"#);
                    return;
                }
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':') {
                    if k.eq_ignore_ascii_case("host") {
                        host_ok = is_loopback_host_header(v);
                    } else if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse::<usize>().unwrap_or(MAX_HTTP_BODY_BYTES + 1);
                    }
                }
            }
        }
    }

    if !host_ok {
        write_http(&mut stream, "403 Forbidden", "application/json", r#"{"error":"non_loopback_host_rejected"}"#);
        return;
    }
    if content_len > MAX_HTTP_BODY_BYTES {
        write_http(&mut stream, "413 Payload Too Large", "application/json", r#"{"error":"invalid_request"}"#);
        return;
    }
    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        return;
    }
    let body = String::from_utf8_lossy(&body_buf);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/.well-known/oauth-authorization-server") => {
            let doc = format!(
                "{{\"issuer\":\"{issuer}\",\"authorization_endpoint\":\"{issuer}/authorize\",\"token_endpoint\":\"{issuer}/token\",\"revocation_endpoint\":\"{issuer}/revoke\",\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],\"code_challenge_methods_supported\":[\"S256\"],\"scopes_supported\":[\"hive:read\",\"hive:control\"],\"token_endpoint_auth_methods_supported\":[\"none\"]}}"
            );
            write_http(&mut stream, "200 OK", "application/json", &doc);
        }
        ("GET", "/authorize") => {
            let q = parse_form(query);
            if q.get("response_type").map(String::as_str) != Some("code") {
                write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"unsupported_response_type"}"#);
                return;
            }
            let client_id = q.get("client_id").map(String::as_str).unwrap_or("");
            let redirect_uri = q.get("redirect_uri").map(String::as_str).unwrap_or("");
            let scope = q.get("scope").map(String::as_str).unwrap_or("hive:read");
            let challenge = q.get("code_challenge").map(String::as_str).unwrap_or("");
            let challenge_method = q.get("code_challenge_method").map(String::as_str).unwrap_or("");
            let state = q.get("state").map(String::as_str).unwrap_or("");
            let code_res = store.lock().map_err(|_| "server_error").and_then(|mut s| {
                s.issue_code(client_id, redirect_uri, scope, challenge, challenge_method)
            });
            match code_res {
                Ok(code) => {
                    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
                    let location = if state.is_empty() {
                        format!("{redirect_uri}{sep}code={code}")
                    } else {
                        format!("{redirect_uri}{sep}code={code}&state={state}")
                    };
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(err) => {
                    write_http(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":\"{err}\"}}"),
                    );
                }
            }
        }
        ("POST", "/token") => {
            let form = parse_form(&body);
            let grant = form.get("grant_type").map(String::as_str).unwrap_or("");
            let client_id = form.get("client_id").map(String::as_str).unwrap_or("");
            let result = store.lock().map_err(|_| "server_error").and_then(|mut s| match grant {
                "authorization_code" => {
                    let code = form.get("code").map(String::as_str).unwrap_or("");
                    let redirect_uri = form.get("redirect_uri").map(String::as_str).unwrap_or("");
                    let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
                    s.exchange_code(code, client_id, redirect_uri, verifier)
                }
                "refresh_token" => {
                    let rt = form.get("refresh_token").map(String::as_str).unwrap_or("");
                    s.exchange_refresh_token(rt, client_id)
                }
                _ => Err("unsupported_grant_type"),
            });
            match result {
                Ok(pair) => {
                    let doc = format!(
                        "{{\"access_token\":\"{}\",\"token_type\":\"Bearer\",\"expires_in\":{},\"refresh_token\":\"{}\",\"scope\":\"{}\"}}",
                        pair.access_token, pair.expires_in_sec, pair.refresh_token, pair.scope
                    );
                    write_http(&mut stream, "200 OK", "application/json", &doc);
                }
                Err(err) => {
                    write_http(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":\"{err}\"}}"),
                    );
                }
            }
        }
        ("POST", "/revoke") => {
            let form = parse_form(&body);
            let token = form.get("token").map(String::as_str).unwrap_or("");
            if let Ok(mut s) = store.lock() {
                s.revoke(token);
            }
            write_http(&mut stream, "200 OK", "application/json", r#"{"revoked":true}"#);
        }
        _ => {
            write_http(&mut stream, "404 Not Found", "application/json", r#"{"error":"not_found"}"#);
        }
    }
}

/// Bind and spawn the loopback-only RFC 8252 OAuth 2.0 PKCE HTTP listener.
/// Refuses non-loopback bind addresses by design.
pub fn spawn_loopback_gateway(
    bind_addr: &str,
    store: Arc<Mutex<PkceStore>>,
) -> std::io::Result<SocketAddr> {
    let parsed: SocketAddr = bind_addr.parse().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("bad oauth addr: {e}"))
    })?;
    if !parsed.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "OAuth PKCE gateway refuses non-loopback bind addresses; place behind a TLS reverse proxy on localhost.",
        ));
    }
    let listener = TcpListener::bind(parsed)?;
    let local = listener.local_addr()?;
    let issuer = format!("http://{local}");
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let st = Arc::clone(&store);
            let iss = issuer.clone();
            std::thread::spawn(move || handle_oauth_conn(conn, &st, &iss));
        }
    });
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        // RFC 7636 Appendix B test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(is_valid_code_verifier(verifier));
        assert_eq!(pkce_s256_challenge(verifier), expected);
    }

    #[test]
    fn code_exchange_is_single_use_and_refresh_rotates() {
        let mut store = PkceStore::new();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier);
        let code = store
            .issue_code("ai-agent", "http://127.0.0.1:9999/cb", "hive:read hive:control", &challenge, "S256")
            .unwrap();
        let pair1 = store
            .exchange_code(&code, "ai-agent", "http://127.0.0.1:9999/cb", verifier)
            .unwrap();
        assert!(store.verify_access_token(&pair1.access_token, "hive:control"));
        // Replay of authorization code must fail.
        assert_eq!(
            store.exchange_code(&code, "ai-agent", "http://127.0.0.1:9999/cb", verifier),
            Err("invalid_grant")
        );
        // Refresh token rotates and invalidates old refresh token.
        let pair2 = store.exchange_refresh_token(&pair1.refresh_token, "ai-agent").unwrap();
        assert_ne!(pair1.refresh_token, pair2.refresh_token);
        assert_eq!(
            store.exchange_refresh_token(&pair1.refresh_token, "ai-agent"),
            Err("invalid_grant")
        );
        // Revoke removes token immediately.
        assert!(store.revoke(&pair2.access_token));
        assert!(!store.verify_access_token(&pair2.access_token, "hive:control"));
    }

    #[test]
    fn loopback_gateway_rejects_non_loopback_bind() {
        let store = Arc::new(Mutex::new(PkceStore::new()));
        assert!(spawn_loopback_gateway("0.0.0.0:0", store).is_err());
    }
}
