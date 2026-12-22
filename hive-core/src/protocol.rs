//! Compact binary framing, IEEE 802.3 CRC32 integrity check, optional HMAC-SHA256 authentication,
//! and sliding-window replay guard.

use crate::crypto::{ct_eq, hmac_sha256};

pub const MAGIC: [u8; 2] = *b"HV";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 20;
pub const AUTH_TAG_LEN: usize = 32;
pub const MAX_PAYLOAD_LEN: usize = 4 * 1024 * 1024; // 4 MiB safety cap per frame.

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
    BadMagic,
    UnsupportedVersion(u8),
    UnknownKind(u8),
    PayloadTooLarge(usize),
    ChecksumMismatch,
    AuthenticationFailed,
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

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < HEADER_LEN {
            return Err(CodecError::Truncated);
        }
        if buf[0..2] != MAGIC {
            return Err(CodecError::BadMagic);
        }
        if buf[2] != VERSION {
            return Err(CodecError::UnsupportedVersion(buf[2]));
        }
        let kind = FrameKind::from_u8(buf[3]).ok_or(CodecError::UnknownKind(buf[3]))?;
        let seq = u64::from_be_bytes(buf[4..12].try_into().unwrap());
        let len = u32::from_be_bytes(buf[12..16].try_into().unwrap()) as usize;
        if len > MAX_PAYLOAD_LEN {
            return Err(CodecError::PayloadTooLarge(len));
        }
        if buf.len() < HEADER_LEN + len {
            return Err(CodecError::Truncated);
        }
        let expected_crc = u32::from_be_bytes(buf[16..20].try_into().unwrap());
        let payload = &buf[HEADER_LEN..HEADER_LEN + len];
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

    /// Verify the trailing 32-byte HMAC-SHA256 tag in constant time before decoding.
    pub fn decode_verified(buf: &[u8], key: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < HEADER_LEN + AUTH_TAG_LEN {
            return Err(CodecError::Truncated);
        }
        let body_len = buf.len() - AUTH_TAG_LEN;
        let body = &buf[..body_len];
        let provided_tag = &buf[body_len..];
        let expected_tag = hmac_sha256(key, body);
        if !ct_eq(provided_tag, &expected_tag) {
            return Err(CodecError::AuthenticationFailed);
        }
        Self::decode(body)
    }
}

/// 64-sequence sliding-window replay guard (RFC 6479-style).
///
/// Rejects sequence `0`, duplicates, and packets older than `max_seen - 63`, while
/// permitting bounded out-of-order arrival across multipath links.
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

/// Pure-Rust IEEE 802.3 CRC32 (polynomial 0xEDB88320).
pub fn crc32_pair(a: &[u8], b: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in a.iter().chain(b.iter()) {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_tamper_detection() {
        let frame = Frame {
            kind: FrameKind::Control,
            seq: 42,
            payload: b"tap:0.5,0.5".to_vec(),
        };
        let mut encoded = frame.encode().unwrap();
        assert_eq!(Frame::decode(&encoded).unwrap(), frame);
        encoded[HEADER_LEN + 2] ^= 0xFF;
        assert_eq!(Frame::decode(&encoded), Err(CodecError::ChecksumMismatch));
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
        assert!(!g.accept(20)); // older than 100 - 63
        assert!(g.accept(99));
    }
}
