//! Hive controller authority derived from the owner's secret code.
//!
//! The raw code is never stored or sent. Argon2id derives a verifier, and that
//! verifier seeds an Ed25519 controller key. Nodes keep only the public key and
//! accept control after a challenge-response signature.

use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use std::sync::Mutex;

use crate::crypto::{hmac_sha256, sha256};

static VERIFIER_CACHE: Mutex<Option<(String, [u8; 32])>> = Mutex::new(None);

pub const MIN_CODE_LEN: usize = 8;
pub const MAX_FAILED_ATTEMPTS: u32 = 5;
pub const LOCKOUT_SECONDS: u64 = 30;
const ARGON_M_KIB: u32 = 19_456;
const ARGON_T: u32 = 2;
const ARGON_P: u32 = 1;
const BOOTSTRAP_SALT: &[u8] = b"hive-bootstrap-v1";

pub fn code_is_strong_enough(code: &str) -> bool {
    code.trim().chars().count() >= MIN_CODE_LEN
}

pub fn derive_verifier(code: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    if !code_is_strong_enough(code) {
        return Err("hive code must be at least 8 characters".into());
    }
    if salt.len() < 8 {
        return Err("hive salt is too short".into());
    }
    let cache_key = format!("{}:{}", code.trim(), hex(salt));
    if let Ok(cache) = VERIFIER_CACHE.lock() {
        if let Some((key, value)) = cache.as_ref() {
            if key == &cache_key {
                return Ok(*value);
            }
        }
    }
    let params = Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(32)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(code.trim().as_bytes(), salt, &mut out)
        .map_err(|e| e.to_string())?;
    if let Ok(mut cache) = VERIFIER_CACHE.lock() {
        *cache = Some((cache_key, out));
    }
    Ok(out)
}

pub fn sign_with_seed(
    seed: &[u8; 32],
    nonce: &[u8],
    node_id: &str,
    controller_id: &str,
) -> [u8; 64] {
    SigningKey::from_bytes(seed)
        .sign(&challenge_message(nonce, node_id, controller_id))
        .to_bytes()
}

pub fn controller_public_key(code: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let seed = derive_verifier(code, salt)?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

pub fn bootstrap_topic(code: &str) -> Result<String, String> {
    let verifier = derive_verifier(code, BOOTSTRAP_SALT)?;
    Ok(hex(&sha256(&verifier)))
}

pub fn discovery_topic(code: &str, salt: &[u8]) -> Result<String, String> {
    let verifier = derive_verifier(code, salt)?;
    Ok(hex(&sha256(&discovery_key(&verifier))))
}

pub fn discovery_key(verifier: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(verifier, b"hive-discovery-v1")
}

pub fn discovery_seed(code: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let verifier = derive_verifier(code, salt)?;
    Ok(hmac_sha256(&verifier, b"hive-pkarr-v1"))
}

pub fn bootstrap_seed(code: &str) -> Result<[u8; 32], String> {
    let verifier = derive_verifier(code, BOOTSTRAP_SALT)?;
    Ok(hmac_sha256(&verifier, b"hive-pkarr-bootstrap-v1"))
}

pub const DISCOVERY_SHARDS: u8 = 8;

pub fn shard_seed(seed: &[u8; 32], shard: u8) -> [u8; 32] {
    let mut label = b"hive-pkarr-shard-v1".to_vec();
    label.push(shard);
    hmac_sha256(seed, &label)
}

pub fn shard_for_endpoint(endpoint_id: &str) -> u8 {
    sha256(endpoint_id.as_bytes())[0] % DISCOVERY_SHARDS
}

pub fn challenge_message(nonce: &[u8], node_id: &str, controller_id: &str) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"hive-proof-v1");
    msg.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&(node_id.len() as u32).to_be_bytes());
    msg.extend_from_slice(node_id.as_bytes());
    msg.extend_from_slice(&(controller_id.len() as u32).to_be_bytes());
    msg.extend_from_slice(controller_id.as_bytes());
    msg
}

pub fn sign_challenge(
    code: &str,
    salt: &[u8],
    nonce: &[u8],
    node_id: &str,
    controller_id: &str,
) -> Result<[u8; 64], String> {
    let seed = derive_verifier(code, salt)?;
    Ok(sign_with_seed(&seed, nonce, node_id, controller_id))
}

pub fn verify_challenge(
    public_key: &[u8],
    signature: &[u8],
    nonce: &[u8],
    node_id: &str,
    controller_id: &str,
) -> bool {
    let Ok(pk_bytes) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&challenge_message(nonce, node_id, controller_id), &sig)
        .is_ok()
}

#[derive(Debug, Default)]
pub struct AttemptLimiter {
    fails: u32,
    locked_until: u64,
}

impl AttemptLimiter {
    pub fn check(&self, now: u64) -> Result<(), String> {
        if now < self.locked_until {
            return Err(format!("locked for {}s", self.locked_until - now));
        }
        Ok(())
    }

    pub fn record_failure(&mut self, now: u64) {
        self.fails = self.fails.saturating_add(1);
        if self.fails >= MAX_FAILED_ATTEMPTS {
            self.fails = 0;
            self.locked_until = now.saturating_add(LOCKOUT_SECONDS);
        }
    }

    pub fn record_success(&mut self) {
        self.fails = 0;
        self.locked_until = 0;
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let clean = text.trim();
    if clean.len() % 2 != 0 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad hex".into());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_is_memory_hard_and_code_bound() {
        let salt = b"0123456789abcdef";
        let a = derive_verifier("correct-horse", salt).unwrap();
        let b = derive_verifier("correct-horse", salt).unwrap();
        let c = derive_verifier("correct-horse!", salt).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(derive_verifier("short", salt).is_err());
    }

    #[test]
    fn node_can_verify_proof_without_the_code_or_signing_key() {
        let salt = b"0123456789abcdef";
        let public = controller_public_key("correct-horse", salt).unwrap();
        let nonce = b"nonce-1";
        let sig = sign_challenge("correct-horse", salt, nonce, "node", "controller").unwrap();
        assert!(verify_challenge(&public, &sig, nonce, "node", "controller"));
        assert!(!verify_challenge(&public, &sig, b"nonce-2", "node", "controller"));
        let other = controller_public_key("correct-horse!", salt).unwrap();
        assert!(!verify_challenge(&other, &sig, nonce, "node", "controller"));
    }

    #[test]
    fn limiter_locks_after_repeated_failures() {
        let mut limiter = AttemptLimiter::default();
        for _ in 0..MAX_FAILED_ATTEMPTS {
            limiter.record_failure(10);
        }
        assert!(limiter.check(10).is_err());
        assert!(limiter.check(10 + LOCKOUT_SECONDS).is_ok());
    }

    #[test]
    fn bootstrap_topic_does_not_contain_the_raw_code() {
        let topic = bootstrap_topic("correct-horse").unwrap();
        assert_eq!(topic.len(), 64);
        assert!(!topic.contains("correct"));
        assert_ne!(topic, bootstrap_topic("correct-horse!").unwrap());
    }
}
