use hive_core::hive_auth::{
    controller_public_key, sign_challenge, verify_challenge, AttemptLimiter, LOCKOUT_SECONDS,
    MAX_FAILED_ATTEMPTS,
};

#[test]
fn enrolled_node_accepts_code_proof_and_rejects_other_devices() {
    let salt = b"hive-test-salt-01";
    let public = controller_public_key("correct-horse", salt).unwrap();
    let nonce = b"challenge-nonce";
    let proof = sign_challenge("correct-horse", salt, nonce, "desktop-1", "phone-2").unwrap();
    assert!(verify_challenge(
        &public,
        &proof,
        nonce,
        "desktop-1",
        "phone-2"
    ));

    let forged = sign_challenge("wrong-code!", salt, nonce, "desktop-1", "phone-2").unwrap();
    assert!(!verify_challenge(
        &public,
        &forged,
        nonce,
        "desktop-1",
        "phone-2"
    ));
}

#[test]
fn proof_attempts_are_rate_limited() {
    let mut limiter = AttemptLimiter::default();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        limiter.record_failure(100);
    }
    assert!(limiter.check(100).is_err());
    assert!(limiter.check(100 + LOCKOUT_SECONDS).is_ok());
}
