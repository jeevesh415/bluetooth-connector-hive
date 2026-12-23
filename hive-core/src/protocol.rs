//! Compact binary framing, table-driven IEEE 802.3 CRC32, optional HMAC-SHA256 authentication,
//! and 64-wide sliding-window replay guard.

use crate::crypto::{ct_eq_32, hmac_sha256};

pub const MAGIC: [u8; 2] = *b"HV";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 20;
pub const AUTH_TAG_LEN: usize = 32;
pub const MAX_UNAUTH_PAYLOAD_LEN: usize = 64 * 1024; // 64 KiB cap before authentication.
pub const MAX_PAYLOAD_LEN: usize = 4 * 1024 * 1024; // 4 MiB cap per authenticated frame.
pub const SESSION_NONCE_LEN: usize = 32;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Hello = 1,
    Heartbeat = 2,
    Control = 3,
    Capability = 4,
    BulkChunk = 5,
    BulkAck = 6,
    PathOffer = 7,
    Challenge = 8,
    AuthProof = 9,
    AuthOk = 10,
    Error = 255,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Hello),
            2 => Some(Self::Heartbeat),
            3 => Some(Self::Control),
            4 => Some(Self::Capability),
            5 => Some(Self::BulkChunk),
            6 => Some(Self::BulkAck),
            7 => Some(Self::PathOffer),
            8 => Some(Self::Challenge),
            9 => Some(Self::AuthProof),
            10 => Some(Self::AuthOk),
            255 => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion(u8),
    UnknownKind(u8),
    PayloadTooLarge(usize),
    ChecksumMismatch,
    AuthenticationFailed,
}

/// Validate a 20-byte frame header *before* allocating payload memory.
pub fn validate_header(
    header: &[u8; HEADER_LEN],
    max_payload: usize,
) -> Result<(FrameKind, u64, usize, u32), CodecError> {
    if header[0..2] != MAGIC {
        return Err(CodecError::BadMagic);
    }
    if header[2] != VERSION {
        return Err(CodecError::UnsupportedVersion(header[2]));
    }
    let kind = FrameKind::from_u8(header[3]).ok_or(CodecError::UnknownKind(header[3]))?;
    let seq = u64::from_be_bytes(header[4..12].try_into().unwrap());
    let len = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    if len > max_payload {
        return Err(CodecError::PayloadTooLarge(len));
    }
    let expected_crc = u32::from_be_bytes(header[16..20].try_into().unwrap());
    Ok((kind, seq, len, expected_crc))
}

impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(CodecError::PayloadTooLarge(self.payload.len()));
        }
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        let crc = crc32_pair(&out[..16], &self.payload);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Encode a frame and append a 32-byte RFC 2104 HMAC-SHA256 authentication tag.
    pub fn encode_signed(&self, key: &[u8]) -> Result<Vec<u8>, CodecError> {
        let mut encoded = self.encode()?;
        let tag = hmac_sha256(key, &encoded);
        encoded.extend_from_slice(&tag);
        Ok(encoded)
    }

    /// Strictly decode a single canonical frame (rejects trailing bytes).
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < HEADER_LEN {
            return Err(CodecError::Truncated);
        }
        let header: &[u8; HEADER_LEN] = buf[..HEADER_LEN].try_into().unwrap();
        let (kind, seq, len, expected_crc) = validate_header(header, MAX_PAYLOAD_LEN)?;
        let expected_total = HEADER_LEN + len;
        if buf.len() < expected_total {
            return Err(CodecError::Truncated);
        }
        if buf.len() > expected_total {
            return Err(CodecError::TrailingBytes);
        }
        let payload = &buf[HEADER_LEN..expected_total];
        let actual_crc = crc32_pair(&buf[..16], payload);
        if actual_crc != expected_crc {
            return Err(CodecError::ChecksumMismatch);
        }
        Ok(Self {
            kind,
            seq,
            payload: payload.to_vec(),
        })
    }

    /// Bound buffer size, verify trailing 32-byte HMAC-SHA256 tag in constant time, and decode strictly.
    pub fn decode_verified(buf: &[u8], key: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < HEADER_LEN + AUTH_TAG_LEN {
            return Err(CodecError::Truncated);
        }
        if buf.len() > HEADER_LEN + MAX_PAYLOAD_LEN + AUTH_TAG_LEN {
            return Err(CodecError::PayloadTooLarge(buf.len()));
        }
        let body_len = buf.len() - AUTH_TAG_LEN;
        let body = &buf[..body_len];
        let provided_tag: &[u8; AUTH_TAG_LEN] = buf[body_len..].try_into().unwrap();
        let expected_tag = hmac_sha256(key, body);
        if !ct_eq_32(provided_tag, &expected_tag) {
            return Err(CodecError::AuthenticationFailed);
        }
        Self::decode(body)
    }
}

/// 64-sequence sliding-window replay guard (RFC 6479-style).
#[derive(Debug, Clone, Copy, Default)]
pub struct ReplayGuard {
    max_seq: u64,
    window: u64,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if self.max_seq == 0 {
            self.max_seq = seq;
            self.window = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.window = if shift >= 64 {
                1
            } else {
                (self.window << shift) | 1
            };
            self.max_seq = seq;
            true
        } else {
            let diff = self.max_seq - seq;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if self.window & mask != 0 {
                return false;
            }
            self.window |= mask;
            true
        }
    }

    pub fn max_seq(&self) -> u64 {
        self.max_seq
    }
}

/// Fast table-driven IEEE 802.3 CRC32 (polynomial 0xEDB88320).
pub fn crc32_pair(a: &[u8], b: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in a.iter().chain(b.iter()) {
        let idx = ((crc ^ byte as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Derive a unique per-connection 256-bit HMAC session key from the master key
/// and both peers' fresh 32-byte nonces. Prevents cross-reconnect frame replay
/// without requiring persistent server-side sequence state.
pub fn derive_session_key(
    master_key: &[u8],
    server_nonce: &[u8; SESSION_NONCE_LEN],
    client_nonce: &[u8; SESSION_NONCE_LEN],
) -> [u8; 32] {
    let mut transcript = [0u8; 12 + SESSION_NONCE_LEN * 2];
    transcript[..12].copy_from_slice(b"HIVE-KDF-V2\0");
    transcript[12..12 + SESSION_NONCE_LEN].copy_from_slice(server_nonce);
    transcript[12 + SESSION_NONCE_LEN..].copy_from_slice(client_nonce);
    hmac_sha256(master_key, &transcript)
}

/// Compute the client's `AuthProof` MAC proving possession of `master_key`
/// over the fresh server challenge and client nonce.
pub fn compute_client_auth_proof(
    master_key: &[u8],
    server_nonce: &[u8; SESSION_NONCE_LEN],
    client_nonce: &[u8; SESSION_NONCE_LEN],
) -> [u8; 32] {
    let mut transcript = [0u8; 13 + SESSION_NONCE_LEN * 2];
    transcript[..13].copy_from_slice(b"HIVE-AUTH-V2\0");
    transcript[13..13 + SESSION_NONCE_LEN].copy_from_slice(server_nonce);
    transcript[13 + SESSION_NONCE_LEN..].copy_from_slice(client_nonce);
    hmac_sha256(master_key, &transcript)
}

/// Verify the client's `AuthProof` MAC in constant time.
pub fn verify_client_auth_proof(
    master_key: &[u8],
    server_nonce: &[u8; SESSION_NONCE_LEN],
    client_nonce: &[u8; SESSION_NONCE_LEN],
    provided_proof: &[u8; 32],
) -> bool {
    let expected = compute_client_auth_proof(master_key, server_nonce, client_nonce);
    ct_eq_32(&expected, provided_proof)
}

/// Compute the server's mutual-authentication confirmation MAC under the derived `session_key`.
pub fn compute_server_auth_ok(
    session_key: &[u8; 32],
    server_nonce: &[u8; SESSION_NONCE_LEN],
    client_nonce: &[u8; SESSION_NONCE_LEN],
) -> [u8; 32] {
    let mut transcript = [0u8; 11 + SESSION_NONCE_LEN * 2];
    transcript[..11].copy_from_slice(b"HIVE-OK-V2\0");
    transcript[11..11 + SESSION_NONCE_LEN].copy_from_slice(server_nonce);
    transcript[11 + SESSION_NONCE_LEN..].copy_from_slice(client_nonce);
    hmac_sha256(session_key, &transcript)
}

/// Verify the server's mutual-authentication confirmation MAC in constant time.
pub fn verify_server_auth_ok(
    session_key: &[u8; 32],
    server_nonce: &[u8; SESSION_NONCE_LEN],
    client_nonce: &[u8; SESSION_NONCE_LEN],
    provided_ok: &[u8; 32],
) -> bool {
    let expected = compute_server_auth_ok(session_key, server_nonce, client_nonce);
    ct_eq_32(&expected, provided_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_tamper_and_trailing_bytes() {
        let frame = Frame {
            kind: FrameKind::Control,
            seq: 42,
            payload: b"tap:0.5,0.5".to_vec(),
        };
        let mut encoded = frame.encode().unwrap();
        assert_eq!(Frame::decode(&encoded).unwrap(), frame);
        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert_eq!(Frame::decode(&with_trailing), Err(CodecError::TrailingBytes));
        encoded[HEADER_LEN + 2] ^= 0xFF;
        assert_eq!(Frame::decode(&encoded), Err(CodecError::ChecksumMismatch));
    }

    #[test]
    fn signed_frame_rejects_wrong_key_and_trailing_bytes() {
        let frame = Frame {
            kind: FrameKind::Control,
            seq: 7,
            payload: b"ping".to_vec(),
        };
        let signed = frame.encode_signed(b"good-key").unwrap();
        assert_eq!(Frame::decode_verified(&signed, b"good-key").unwrap(), frame);
        assert_eq!(
            Frame::decode_verified(&signed, b"bad-key"),
            Err(CodecError::AuthenticationFailed)
        );
        let mut bad_body = frame.encode().unwrap();
        bad_body.push(0xAA);
        let tag = hmac_sha256(b"good-key", &bad_body);
        bad_body.extend_from_slice(&tag);
        assert_eq!(
            Frame::decode_verified(&bad_body, b"good-key"),
            Err(CodecError::TrailingBytes)
        );
    }

    #[test]
    fn replay_guard_allows_bounded_reorder_and_rejects_duplicates() {
        let mut g = ReplayGuard::new();
        assert!(!g.accept(0));
        assert!(g.accept(10));
        assert!(!g.accept(10));
        assert!(g.accept(8));
        assert!(!g.accept(8));
        assert!(g.accept(100));
        assert!(!g.accept(20));
        assert!(g.accept(99));
    }

    #[test]
    fn fresh_nonce_handshake_prevents_cross_session_replay() {
        let master = b"master-hive-key";
        let s1 = [1u8; SESSION_NONCE_LEN];
        let c1 = [2u8; SESSION_NONCE_LEN];
        let s2 = [3u8; SESSION_NONCE_LEN];
        let c2 = [4u8; SESSION_NONCE_LEN];

        let k1 = derive_session_key(master, &s1, &c1);
        let k2 = derive_session_key(master, &s2, &c2);
        assert_ne!(k1, k2);

        let p1 = compute_client_auth_proof(master, &s1, &c1);
        assert!(verify_client_auth_proof(master, &s1, &c1, &p1));
        assert!(!verify_client_auth_proof(master, &s2, &c1, &p1));

        let ok1 = compute_server_auth_ok(&k1, &s1, &c1);
        assert!(verify_server_auth_ok(&k1, &s1, &c1, &ok1));
        assert!(!verify_server_auth_ok(&k2, &s2, &c2, &ok1));

        // A valid frame from session 1 must fail verification in session 2.
        let frame = Frame {
            kind: FrameKind::Control,
            seq: 1,
            payload: b"unlock".to_vec(),
        };
        let wire1 = frame.encode_signed(&k1).unwrap();
        assert_eq!(Frame::decode_verified(&wire1, &k1).unwrap(), frame);
        assert_eq!(
            Frame::decode_verified(&wire1, &k2),
            Err(CodecError::AuthenticationFailed)
        );
    }
}
