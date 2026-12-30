//! Controller role gating with length-prefixed salted SHA-256 verification and retry lockout.

use crate::crypto::ct_eq_32;

pub const MAX_FAILED_ATTEMPTS: u32 = 5;
pub const LOCKOUT_SECONDS: u64 = 30;
pub const MIN_CODE_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Node,
    Controller,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    CodeTooShort(usize),
    NotConfigured,
    InvalidCode { remaining_attempts: u32 },
    LockedOut { retry_after_secs: u64 },
}

/// Computes `SHA-256(len(salt) BE32 || salt || len(code) BE32 || code)`.
/// Length-prefixing prevents salt/code boundary collisions.
pub fn hash_access_code(salt: &[u8], code: &str) -> [u8; 32] {
    let code_bytes = code.as_bytes();
    let mut h = crate::crypto::Sha256::new();
    h.update(&(salt.len() as u32).to_be_bytes());
    h.update(salt);
    h.update(&(code_bytes.len() as u32).to_be_bytes());
    h.update(code_bytes);
    h.finalize()
}

/// Derive a deterministic 32-byte HMAC session key from a Controller Access Code.
/// Note: for strong offline resistance, prefer a high-entropy passphrase (>= 12 chars)
/// or random pairing secret over a short numeric PIN.
pub fn derive_controller_session_key(code: &str) -> [u8; 32] {
    // Stretched 10,000-round SHA-256 domain-separated KDF to slow offline guessing
    // without external dependencies (matched byte-for-byte in ControllerAccessGate.java).
    let mut acc = hash_access_code(b"hive-ctrl-v2", code.trim());
    for i in 0..10_000u32 {
        let mut h = crate::crypto::Sha256::new();
        h.update(&acc);
        h.update(&i.to_be_bytes());
        acc = h.finalize();
    }
    acc
}

#[derive(Debug, Clone)]
pub struct ControllerGate {
    salt: Vec<u8>,
    code_hash: Option<[u8; 32]>,
    role: Role,
    failed_attempts: u32,
    locked_until_sec: u64,
}

impl ControllerGate {
    pub fn new(salt: Vec<u8>) -> Self {
        Self {
            salt,
            code_hash: None,
            role: Role::Node,
            failed_attempts: 0,
            locked_until_sec: 0,
        }
    }

    pub fn from_hash(salt: Vec<u8>, code_hash: [u8; 32]) -> Self {
        Self {
            salt,
            code_hash: Some(code_hash),
            role: Role::Node,
            failed_attempts: 0,
            locked_until_sec: 0,
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn is_controller(&self) -> bool {
        self.role == Role::Controller
    }

    pub fn is_configured(&self) -> bool {
        self.code_hash.is_some()
    }

    /// Set or rotate the controller access code (minimum 4 Unicode scalar characters).
    pub fn set_code(&mut self, code: &str) -> Result<(), AccessError> {
        let trimmed = code.trim();
        let char_count = trimmed.chars().count();
        if char_count < MIN_CODE_LEN {
            return Err(AccessError::CodeTooShort(char_count));
        }
        self.code_hash = Some(hash_access_code(&self.salt, trimmed));
        self.failed_attempts = 0;
        self.locked_until_sec = 0;
        Ok(())
    }

    /// Set code while rotating salt (preferred for preventing cross-code correlation).
    pub fn rotate_code(&mut self, new_salt: Vec<u8>, code: &str) -> Result<(), AccessError> {
        let trimmed = code.trim();
        let char_count = trimmed.chars().count();
        if char_count < MIN_CODE_LEN {
            return Err(AccessError::CodeTooShort(char_count));
        }
        self.salt = new_salt;
        self.code_hash = Some(hash_access_code(&self.salt, trimmed));
        self.failed_attempts = 0;
        self.locked_until_sec = 0;
        Ok(())
    }

    /// Verify `code` at monotonic timestamp `now_sec`. On success, unlocks [`Role::Controller`].
    pub fn unlock(&mut self, code: &str, now_sec: u64) -> Result<(), AccessError> {
        if now_sec < self.locked_until_sec {
            return Err(AccessError::LockedOut {
                retry_after_secs: self.locked_until_sec - now_sec,
            });
        }
        let expected = self.code_hash.ok_or(AccessError::NotConfigured)?;
        let candidate = hash_access_code(&self.salt, code.trim());
        if ct_eq_32(&candidate, &expected) {
            self.role = Role::Controller;
            self.failed_attempts = 0;
            self.locked_until_sec = 0;
            Ok(())
        } else {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            if self.failed_attempts >= MAX_FAILED_ATTEMPTS {
                self.failed_attempts = 0;
                self.locked_until_sec = now_sec.saturating_add(LOCKOUT_SECONDS);
                Err(AccessError::LockedOut {
                    retry_after_secs: LOCKOUT_SECONDS,
                })
            } else {
                Err(AccessError::InvalidCode {
                    remaining_attempts: MAX_FAILED_ATTEMPTS - self.failed_attempts,
                })
            }
        }
    }

    pub fn lock(&mut self) {
        self.role = Role::Node;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256;

    #[test]
    fn length_prefix_prevents_salt_code_collision() {
        assert_ne!(
            hash_access_code(b"a", "b:c"),
            hash_access_code(b"a:b", "c")
        );
    }

    #[test]
    fn unlock_lock_and_rotation_check_unicode_char_count() {
        let mut gate = ControllerGate::new(b"salt-1".to_vec());
        assert_eq!(gate.set_code("😀😀"), Err(AccessError::CodeTooShort(2)));
        gate.set_code("8462hive").unwrap();
        gate.unlock("8462hive", 10).unwrap();
        assert!(gate.is_controller());
        gate.lock();
        assert_eq!(gate.role(), Role::Node);
        gate.rotate_code(b"salt-2".to_vec(), "4920hive").unwrap();
        assert!(matches!(
            gate.unlock("8462hive", 20),
            Err(AccessError::InvalidCode { remaining_attempts: 4 })
        ));
        gate.unlock("4920hive", 21).unwrap();
        assert!(gate.is_controller());
    }

    #[test]
    fn lockout_saturates_near_u64_max() {
        let mut gate = ControllerGate::new(b"lock-salt".to_vec());
        gate.set_code("5073hive").unwrap();
        for _ in 0..(MAX_FAILED_ATTEMPTS - 1) {
            let _ = gate.unlock("0000", u64::MAX - 5);
        }
        assert_eq!(
            gate.unlock("0000", u64::MAX - 5),
            Err(AccessError::LockedOut {
                retry_after_secs: LOCKOUT_SECONDS
            })
        );
    }

    #[test]
    fn derived_session_key_is_deterministic() {
        let k1 = derive_controller_session_key("2357");
        let k2 = derive_controller_session_key("2357");
        let k3 = derive_controller_session_key("2358");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        let hex: String = k1.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "2e9be5c882717aad4ed1260ffe746aac043a604432f9491dba97407f62d3e559"
        );
        let _ = sha256(&k1);
    }
}
