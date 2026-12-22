//! Controller role gating with salted SHA-256 access code verification and retry lockout.
//!
//! Devices start in [`Role::Node`] (cannot issue Hive-wide controller actions). Entering the
//! owner's secret access code promotes the device to [`Role::Controller`] ("Phone A").
//! Codes are never stored in plaintext—only `SHA-256(salt || code)` verified in constant time.

use crate::crypto::{ct_eq, sha256};

pub const MAX_FAILED_ATTEMPTS: u32 = 5;
pub const LOCKOUT_SECONDS: u64 = 30;
pub const MIN_CODE_LEN: usize = 4;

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

/// Computes `SHA-256(salt || ":" || code)`.
pub fn hash_access_code(salt: &[u8], code: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(salt.len() + 1 + code.len());
    buf.extend_from_slice(salt);
    buf.push(b':');
    buf.extend_from_slice(code.as_bytes());
    sha256(&buf)
}

/// Derive a deterministic 32-byte HMAC session key from the owner's Controller Access Code
/// so remote Hive nodes can cryptographically verify Phone A holds the code.
pub fn derive_controller_session_key(code: &str) -> [u8; 32] {
    hash_access_code(b"hive-ctrl-v1", code.trim())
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

    /// Set or rotate the controller access code (minimum 4 characters).
    pub fn set_code(&mut self, code: &str) -> Result<(), AccessError> {
        let trimmed = code.trim();
        if trimmed.len() < MIN_CODE_LEN {
            return Err(AccessError::CodeTooShort(trimmed.len()));
        }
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
        if ct_eq(&candidate, &expected) {
            self.role = Role::Controller;
            self.failed_attempts = 0;
            self.locked_until_sec = 0;
            Ok(())
        } else {
            self.failed_attempts += 1;
            if self.failed_attempts >= MAX_FAILED_ATTEMPTS {
                self.failed_attempts = 0;
                self.locked_until_sec = now_sec + LOCKOUT_SECONDS;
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

    /// Immediately return to [`Role::Node`].
    pub fn lock(&mut self) {
        self.role = Role::Node;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_lock_and_rotation_work_with_salted_hash() {
        let mut gate = ControllerGate::new(b"test-device-salt".to_vec());
        assert_eq!(gate.role(), Role::Node);
        assert_eq!(gate.unlock("9999", 10), Err(AccessError::NotConfigured));

        assert_eq!(gate.set_code("12"), Err(AccessError::CodeTooShort(2)));
        gate.set_code("8462").unwrap();
        assert!(gate.is_configured());
        assert_eq!(gate.role(), Role::Node);

        gate.unlock("8462", 10).unwrap();
        assert!(gate.is_controller());

        gate.lock();
        assert_eq!(gate.role(), Role::Node);

        gate.set_code("4920").unwrap();
        assert!(matches!(
            gate.unlock("8462", 20),
            Err(AccessError::InvalidCode { remaining_attempts: 4 })
        ));
        gate.unlock("4920", 21).unwrap();
        assert!(gate.is_controller());
    }

    #[test]
    fn lockout_triggers_after_max_failed_attempts() {
        let mut gate = ControllerGate::new(b"lockout-salt".to_vec());
        gate.set_code("5073").unwrap();

        for i in 0..(MAX_FAILED_ATTEMPTS - 1) {
            let res = gate.unlock("0000", 100 + i as u64);
            assert!(matches!(res, Err(AccessError::InvalidCode { .. })));
        }
        assert_eq!(
            gate.unlock("0000", 110),
            Err(AccessError::LockedOut {
                retry_after_secs: LOCKOUT_SECONDS
            })
        );
        // Even the right code is blocked during cooldown.
        assert!(matches!(
            gate.unlock("5073", 120),
            Err(AccessError::LockedOut { .. })
        ));
        // Succeeds once cooldown expires.
        gate.unlock("5073", 110 + LOCKOUT_SECONDS).unwrap();
        assert!(gate.is_controller());
    }
}
