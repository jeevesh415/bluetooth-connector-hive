//! Internet rendezvous helpers shared by hive-agent and hive-rendezvous.
//!
//! Pairing secrets never leave the devices. Signaling topics and MACs are
//! derived with HMAC-SHA256 so a public mailbox cannot be guessed from a
//! device id alone.

use crate::crypto::{hmac_sha256, sha256};

pub const RENDEZVOUS_PORT: u16 = 47824;
pub const JSON_CONTROL_PORT: u16 = 47823;
pub const OVERLAY_MAGIC: &[u8] = b"HINET1\n";
pub const DEFAULT_NTFY_BASE: &str = "https://ntfy.sh";

pub fn pairing_topic(pair_secret: &[u8]) -> String {
    hex(&hmac_sha256(pair_secret, b"hive-ntfy-topic-v1"))
}

pub fn presence_mac(pair_secret: &[u8], body: &[u8]) -> [u8; 32] {
    hmac_sha256(pair_secret, body)
}

pub fn overlay_hello_mac(pair_secret: &[u8], device_id: &str, nonce: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(16 + device_id.len() + nonce.len());
    msg.extend_from_slice(b"HINET-HELLO-V1\0");
    msg.extend_from_slice(device_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(nonce);
    hmac_sha256(pair_secret, &msg)
}

pub fn overlay_session_key(pair_secret: &[u8], nonce_a: &[u8], nonce_b: &[u8]) -> [u8; 32] {
    let (first, second) = if nonce_a <= nonce_b {
        (nonce_a, nonce_b)
    } else {
        (nonce_b, nonce_a)
    };
    let mut msg = Vec::with_capacity(20 + first.len() + second.len());
    msg.extend_from_slice(b"HIVE-INET-KDF-1\0");
    msg.extend_from_slice(first);
    msg.extend_from_slice(second);
    hmac_sha256(pair_secret, &msg)
}

pub fn pair_code_mailbox(hive_id: &str, pair_code: &str) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"hive-pair-v1:");
    input.extend_from_slice(hive_id.as_bytes());
    input.push(b':');
    input.extend_from_slice(pair_code.as_bytes());
    hex(&sha256(&input))
}

fn hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(ALPHABET[(b >> 4) as usize] as char);
        out.push(ALPHABET[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_are_stable_and_secret_dependent() {
        let a = pairing_topic(&[7u8; 32]);
        let b = pairing_topic(&[7u8; 32]);
        let c = pairing_topic(&[8u8; 32]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn session_key_is_order_independent() {
        let secret = [3u8; 32];
        let n1 = [1u8; 16];
        let n2 = [2u8; 16];
        assert_eq!(
            overlay_session_key(&secret, &n1, &n2),
            overlay_session_key(&secret, &n2, &n1)
        );
    }
}
