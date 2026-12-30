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
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hive_core::crypto::{ct_eq, random_bytes_32, sha256};

use crate::json::quote_str;

const AUTH_CODE_TTL: Duration = Duration::from_secs(120);
const CONSENT_TTL: Duration = Duration::from_secs(120);
const ACCESS_TOKEN_TTL: Duration = Duration::from_secs(3600);
const REFRESH_TOKEN_TTL: Duration = Duration::from_secs(86400);
const HTTP_DEADLINE: Duration = Duration::from_secs(5);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024;
const MAX_PENDING_CODES: usize = 64;
const MAX_PENDING_CONSENTS: usize = 64;
const MAX_ACTIVE_TOKENS: usize = 128;
const MAX_CLIENTS: usize = 32;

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

/// Validate RFC 7636 S256 challenge syntax (exact 43 unpadded base64url chars).
pub fn is_valid_s256_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Compute `BASE64URL(SHA256(ASCII(code_verifier)))` (RFC 7636 S256).
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = sha256(verifier.as_bytes());
    base64url_encode(&digest)
}

fn is_valid_client_id(client_id: &str) -> bool {
    !client_id.is_empty()
        && client_id.len() <= 64
        && client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn normalize_scope(scope: &str) -> Result<String, &'static str> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return Ok("hive:read".to_string());
    }
    let mut has_read = false;
    let mut has_control = false;
    for tok in trimmed.split_whitespace() {
        match tok {
            "hive:read" => has_read = true,
            "hive:control" => has_control = true,
            _ => return Err("invalid_scope"),
        }
    }
    let mut out = Vec::with_capacity(2);
    if has_read {
        out.push("hive:read");
    }
    if has_control {
        out.push("hive:control");
    }
    Ok(out.join(" "))
}

/// Validate redirect URI is a strict loopback HTTP URI (RFC 8252 §7.3).
/// Rejects control characters, fragments, userinfo (`@`), backslashes, whitespace, and non-numeric ports.
pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 512 {
        return false;
    }
    if uri
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'#' | b'\\' | b'@'))
    {
        return false;
    }
    let rest = if let Some(r) = uri.strip_prefix("http://127.0.0.1:") {
        r
    } else if let Some(r) = uri.strip_prefix("http://[::1]:") {
        r
    } else if let Some(r) = uri.strip_prefix("http://localhost:") {
        r
    } else {
        return false;
    };
    let port_end = rest
        .bytes()
        .position(|b| matches!(b, b'/' | b'?'))
        .unwrap_or(rest.len());
    let port_str = &rest[..port_end];
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(v: u8) -> char {
    match v {
        0..=9 => (b'0' + v) as char,
        _ => (b'A' + (v - 10)) as char,
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn new_opaque_token() -> Result<String, &'static str> {
    let bytes = random_bytes_32().map_err(|_| "csprng_unavailable")?;
    Ok(base64url_encode(&bytes))
}

#[derive(Clone)]
struct PendingConsent {
    client_id: String,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    state: String,
    expires_at: Instant,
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
    consents: HashMap<String, PendingConsent>,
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
            consents: HashMap::new(),
            codes: HashMap::new(),
            access_tokens: HashMap::new(),
            refresh_tokens: HashMap::new(),
        }
    }

    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.consents.retain(|_, v| v.expires_at > now);
        self.codes.retain(|_, v| v.expires_at > now);
        self.access_tokens.retain(|_, v| v.expires_at > now);
        self.refresh_tokens.retain(|_, v| v.expires_at > now);
    }

    fn create_consent(
        &mut self,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
        code_challenge: &str,
        code_challenge_method: &str,
        state: &str,
    ) -> Result<(String, String), &'static str> {
        self.prune_expired();
        if !is_valid_client_id(client_id) {
            return Err("invalid_client");
        }
        if !is_allowed_redirect_uri(redirect_uri) {
            return Err("invalid_redirect_uri");
        }
        if code_challenge_method != "S256" || !is_valid_s256_challenge(code_challenge) {
            return Err("invalid_code_challenge");
        }
        if state.len() > 256 || state.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("invalid_request");
        }
        let normalized_scope = normalize_scope(scope)?;
        if self.consents.len() >= MAX_PENDING_CONSENTS {
            return Err("temporarily_unavailable");
        }
        let consent_token = new_opaque_token()?;
        self.consents.insert(
            consent_token.clone(),
            PendingConsent {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                scope: normalized_scope.clone(),
                code_challenge: code_challenge.to_string(),
                state: state.to_string(),
                expires_at: Instant::now() + CONSENT_TTL,
            },
        );
        Ok((consent_token, normalized_scope))
    }

    fn consume_consent(&mut self, consent_token: &str) -> Option<PendingConsent> {
        self.prune_expired();
        let entry = self.consents.remove(consent_token)?;
        if entry.expires_at <= Instant::now() {
            return None;
        }
        Some(entry)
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
        if !is_valid_client_id(client_id) {
            return Err("invalid_client");
        }
        if !is_allowed_redirect_uri(redirect_uri) {
            return Err("invalid_redirect_uri");
        }
        if code_challenge_method != "S256" || !is_valid_s256_challenge(code_challenge) {
            return Err("invalid_code_challenge");
        }
        let normalized_scope = normalize_scope(scope)?;
        if self.codes.len() >= MAX_PENDING_CODES {
            return Err("temporarily_unavailable");
        }
        let code = new_opaque_token()?;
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
        self.prune_expired();
        if self.access_tokens.len() >= MAX_ACTIVE_TOKENS
            || self.refresh_tokens.len() >= MAX_ACTIVE_TOKENS
        {
            return Err("temporarily_unavailable");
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
        self.consents.clear();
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
    if matches!(h.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
        return true;
    }
    let port_part = if let Some(p) = h.strip_prefix("localhost:") {
        p
    } else if let Some(p) = h.strip_prefix("127.0.0.1:") {
        p
    } else if let Some(p) = h.strip_prefix("[::1]:") {
        p
    } else {
        return false;
    };
    !port_part.is_empty()
        && port_part.bytes().all(|b| b.is_ascii_digit())
        && port_part.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

fn is_loopback_origin(origin: &str) -> bool {
    if origin.trim().eq_ignore_ascii_case("null") {
        return false;
    }
    origin
        .trim()
        .strip_prefix("http://")
        .map(is_loopback_host_header)
        .unwrap_or(false)
}

fn read_bounded_http_line(
    stream: &mut TcpStream,
    max_len: usize,
    deadline: Instant,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "http deadline exceeded",
            ));
        }
        let _ = stream.set_read_timeout(Some(deadline.duration_since(now)));
        match stream.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(_) => {
                if buf.len() >= max_len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "header line too large",
                    ));
                }
                buf.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid utf8 header"))
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut off = 0usize;
    while off < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "http body deadline exceeded",
            ));
        }
        let _ = stream.set_read_timeout(Some(deadline.duration_since(now)));
        match stream.read(&mut buf[off..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated body",
                ));
            }
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn write_redirect(stream: &mut TcpStream, redirect_uri: &str, params: &[(&str, &str)]) {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut location = String::from(redirect_uri);
    for (idx, (k, v)) in params.iter().enumerate() {
        location.push(if idx == 0 { sep } else { '&' });
        location.push_str(k);
        location.push('=');
        location.push_str(&percent_encode(v));
    }
    if location.bytes().any(|b| b < 0x20 || b == 0x7f) {
        write_http(
            stream,
            "400 Bad Request",
            "application/json",
            r#"{"error":"invalid_redirect_uri"}"#,
        );
        return;
    }
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_oauth_conn(mut stream: TcpStream, store: &Arc<Mutex<PkceStore>>, issuer: &str) {
    let deadline = Instant::now() + HTTP_DEADLINE;
    let _ = stream.set_write_timeout(Some(HTTP_DEADLINE));

    let request_line = match read_bounded_http_line(&mut stream, MAX_HTTP_HEADER_BYTES, deadline) {
        Ok(Some(l)) => l,
        _ => return,
    };
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() != 3 {
        write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"invalid_request"}"#);
        return;
    }
    let method = parts[0];
    let target = parts[1];

    let mut total_hdr = request_line.len();
    let mut host_ok = false;
    let mut seen_host = false;
    let mut origin_ok = true;
    let mut content_len = 0usize;
    let mut seen_content_len = false;
    loop {
        let rem = MAX_HTTP_HEADER_BYTES.saturating_sub(total_hdr);
        if rem == 0 {
            write_http(&mut stream, "431 Request Header Fields Too Large", "application/json", r#"{"error":"invalid_request"}"#);
            return;
        }
        let line = match read_bounded_http_line(&mut stream, rem, deadline) {
            Ok(Some(l)) => l,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                write_http(&mut stream, "431 Request Header Fields Too Large", "application/json", r#"{"error":"invalid_request"}"#);
                return;
            }
            _ => return,
        };
        total_hdr += line.len();
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                if seen_host {
                    write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"duplicate_host"}"#);
                    return;
                }
                seen_host = true;
                host_ok = is_loopback_host_header(v);
            } else if k.eq_ignore_ascii_case("origin") {
                origin_ok = is_loopback_origin(v);
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"transfer_encoding_unsupported"}"#);
                return;
            } else if k.eq_ignore_ascii_case("content-length") {
                if seen_content_len {
                    write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"duplicate_content_length"}"#);
                    return;
                }
                seen_content_len = true;
                match v.trim().parse::<usize>() {
                    Ok(n) => content_len = n,
                    Err(_) => {
                        write_http(&mut stream, "400 Bad Request", "application/json", r#"{"error":"invalid_content_length"}"#);
                        return;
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
    if content_len > 0 && read_exact_deadline(&mut stream, &mut body_buf, deadline).is_err() {
        return;
    }
    let body = String::from_utf8_lossy(&body_buf);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/.well-known/oauth-authorization-server") => {
            let iss = quote_str(issuer);
            let auth_ep = quote_str(&format!("{issuer}/authorize"));
            let tok_ep = quote_str(&format!("{issuer}/token"));
            let rev_ep = quote_str(&format!("{issuer}/revoke"));
            let doc = format!(
                "{{\"issuer\":{iss},\"authorization_endpoint\":{auth_ep},\"token_endpoint\":{tok_ep},\"revocation_endpoint\":{rev_ep},\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],\"code_challenge_methods_supported\":[\"S256\"],\"scopes_supported\":[\"hive:read\",\"hive:control\"],\"token_endpoint_auth_methods_supported\":[\"none\"]}}"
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
            let consent_res = store.lock().map_err(|_| "server_error").and_then(|mut s| {
                s.create_consent(client_id, redirect_uri, scope, challenge, challenge_method, state)
            });
            match consent_res {
                Ok((consent_token, normalized_scope)) => {
                    let html = format!(
                        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Authorize Hive MCP</title></head><body><h2>Authorize AI Client</h2><p>Client: <strong>{}</strong></p><p>Scope: <strong>{}</strong></p><p>Redirect: <code>{}</code></p><form method=\"POST\" action=\"/authorize\"><input type=\"hidden\" name=\"consent_token\" value=\"{}\"><button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button> <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form></body></html>",
                        html_escape(client_id),
                        html_escape(&normalized_scope),
                        html_escape(redirect_uri),
                        html_escape(&consent_token)
                    );
                    write_http(&mut stream, "200 OK", "text/html; charset=utf-8", &html);
                }
                Err(err) => {
                    write_http(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":{}}}", quote_str(err)),
                    );
                }
            }
        }
        ("POST", "/authorize") => {
            if !origin_ok {
                write_http(&mut stream, "403 Forbidden", "application/json", r#"{"error":"cross_origin_rejected"}"#);
                return;
            }
            let form = parse_form(&body);
            let consent_token = form.get("consent_token").map(String::as_str).unwrap_or("");
            let decision = form.get("decision").map(String::as_str).unwrap_or("deny");
            let outcome = store.lock().map_err(|_| "server_error").and_then(|mut s| {
                let pending = s.consume_consent(consent_token).ok_or("invalid_grant")?;
                if decision != "approve" {
                    return Ok((pending.redirect_uri, pending.state, None));
                }
                let code = s.issue_code(
                    &pending.client_id,
                    &pending.redirect_uri,
                    &pending.scope,
                    &pending.code_challenge,
                    "S256",
                )?;
                Ok((pending.redirect_uri, pending.state, Some(code)))
            });
            match outcome {
                Ok((redirect_uri, state, Some(code))) => {
                    if state.is_empty() {
                        write_redirect(&mut stream, &redirect_uri, &[("code", &code)]);
                    } else {
                        write_redirect(
                            &mut stream,
                            &redirect_uri,
                            &[("code", &code), ("state", &state)],
                        );
                    }
                }
                Ok((redirect_uri, state, None)) => {
                    if state.is_empty() {
                        write_redirect(&mut stream, &redirect_uri, &[("error", "access_denied")]);
                    } else {
                        write_redirect(
                            &mut stream,
                            &redirect_uri,
                            &[("error", "access_denied"), ("state", &state)],
                        );
                    }
                }
                Err(err) => {
                    write_http(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":{}}}", quote_str(err)),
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
                        "{{\"access_token\":{},\"token_type\":\"Bearer\",\"expires_in\":{},\"refresh_token\":{},\"scope\":{}}}",
                        quote_str(&pair.access_token),
                        pair.expires_in_sec,
                        quote_str(&pair.refresh_token),
                        quote_str(&pair.scope)
                    );
                    write_http(&mut stream, "200 OK", "application/json", &doc);
                }
                Err(err) => {
                    write_http(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!("{{\"error\":{}}}", quote_str(err)),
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

struct ClientSlot {
    active: Arc<AtomicUsize>,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_client(active: &Arc<AtomicUsize>) -> Option<ClientSlot> {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= MAX_CLIENTS {
            return None;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(ClientSlot {
                    active: Arc::clone(active),
                })
            }
            Err(observed) => current = observed,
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
    let active_clients = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let Some(slot) = try_acquire_client(&active_clients) else {
                continue;
            };
            let st = Arc::clone(&store);
            let iss = issuer.clone();
            std::thread::spawn(move || {
                let _slot = slot;
                handle_oauth_conn(conn, &st, &iss);
            });
        }
    });
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(is_valid_code_verifier(verifier));
        assert!(is_valid_s256_challenge(expected));
        assert_eq!(pkce_s256_challenge(verifier), expected);
    }

    #[test]
    fn redirect_uri_and_host_validation_block_smuggling() {
        assert!(is_allowed_redirect_uri("http://127.0.0.1:8080/cb"));
        assert!(is_allowed_redirect_uri("http://[::1]:9000/oauth?x=1"));
        assert!(is_allowed_redirect_uri("http://localhost:3000"));
        assert!(!is_allowed_redirect_uri("http://127.0.0.1:8080@evil.com/cb"));
        assert!(!is_allowed_redirect_uri("http://127.0.0.1:evil/cb"));
        assert!(!is_allowed_redirect_uri("http://127.0.0.1:8080/cb#frag"));
        assert!(!is_allowed_redirect_uri("http://127.0.0.1:8080/cb\r\nX-Inject: 1"));
        assert!(!is_allowed_redirect_uri("http://localhost:0/cb"));
        assert!(!is_loopback_host_header("localhost:evil"));
        assert!(!is_loopback_host_header("127.0.0.1:80@evil.com"));
        assert!(is_loopback_host_header("127.0.0.1:8080"));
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
        assert_eq!(
            store.exchange_code(&code, "ai-agent", "http://127.0.0.1:9999/cb", verifier),
            Err("invalid_grant")
        );
        let pair2 = store.exchange_refresh_token(&pair1.refresh_token, "ai-agent").unwrap();
        assert_ne!(pair1.refresh_token, pair2.refresh_token);
        assert_eq!(
            store.exchange_refresh_token(&pair1.refresh_token, "ai-agent"),
            Err("invalid_grant")
        );
        assert!(store.revoke(&pair2.access_token));
        assert!(!store.verify_access_token(&pair2.access_token, "hive:control"));
        // Reject unknown scopes and malformed challenge.
        assert_eq!(
            store.issue_code("ai-agent", "http://127.0.0.1:9999/cb", "admin", &challenge, "S256"),
            Err("invalid_scope")
        );
        assert_eq!(
            store.issue_code("ai-agent", "http://127.0.0.1:9999/cb", "hive:read", "short", "S256"),
            Err("invalid_code_challenge")
        );
    }

    #[test]
    fn authorize_requires_post_consent_and_escapes_state_crlf() {
        let store = Arc::new(Mutex::new(PkceStore::new()));
        let addr = spawn_loopback_gateway("127.0.0.1:0", Arc::clone(&store)).unwrap();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier);

        // GET /authorize must render consent HTML, NOT auto-issue 302.
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /authorize?response_type=code&client_id=cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&scope=hive%3Aread&code_challenge={challenge}&code_challenge_method=S256&state=ok%20state HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected response: {resp}");
        let marker = "name=\"consent_token\" value=\"";
        let start = resp.find(marker).unwrap() + marker.len();
        let end = resp[start..].find('"').unwrap() + start;
        let consent_token = &resp[start..end];

        // POST /authorize with approval returns 302 with percent-encoded state.
        let body = format!("consent_token={consent_token}&decision=approve");
        let mut s2 = TcpStream::connect(addr).unwrap();
        let post = format!(
            "POST /authorize HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s2.write_all(post.as_bytes()).unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 302 Found"), "unexpected POST response: {resp2}");
        assert!(resp2.contains("state=ok%20state"), "state not percent-encoded: {resp2}");
    }

    #[test]
    fn loopback_gateway_rejects_non_loopback_bind() {
        let store = Arc::new(Mutex::new(PkceStore::new()));
        assert!(spawn_loopback_gateway("0.0.0.0:0", store).is_err());
    }
}
