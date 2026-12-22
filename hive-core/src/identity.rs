//! Stable, deterministic Hive Device Identity Number (`XXXX-XXXX-XXXX`).
//!
//! Derived from a platform-stable device identifier via `SHA-256("hive-id-v1:" || raw_id)`
//! mapped to a 12-digit decimal number grouped as `XXXX-XXXX-XXXX`.
//!
//! - On Android, `raw_id` is `Settings.Secure.ANDROID_ID` (persists across uninstall/reinstall
//!   when signed with the same persistent signing key).
//! - On desktop OSes, `raw_id` is the OS machine ID / hostname.

use crate::crypto::sha256;

const DOMAIN_PREFIX: &[u8] = b"hive-id-v1:";
const MOD_12_DIGITS: u64 = 1_000_000_000_000;

/// Compute a deterministic 12-digit Hive Identity Number formatted as `XXXX-XXXX-XXXX`.
pub fn format_device_id(platform_id: &str) -> String {
    let mut input = Vec::with_capacity(DOMAIN_PREFIX.len() + platform_id.len());
    input.extend_from_slice(DOMAIN_PREFIX);
    input.extend_from_slice(platform_id.trim().as_bytes());
    let digest = sha256(&input);

    let raw = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let value = raw % MOD_12_DIGITS;
    let part1 = value / 100_000_000;
    let part2 = (value / 10_000) % 10_000;
    let part3 = value % 10_000;
    format!("{part1:04}-{part2:04}-{part3:04}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_deterministic_and_grouped() {
        let a1 = format_device_id("android-9f8e7d6c5b4a3210");
        let a2 = format_device_id("android-9f8e7d6c5b4a3210");
        let b = format_device_id("android-1111222233334444");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_eq!(a1.len(), 14);
        assert_eq!(&a1[4..5], "-");
        assert_eq!(&a1[9..10], "-");
        assert!(a1.chars().all(|c| c.is_ascii_digit() || c == '-'));
    }
}
