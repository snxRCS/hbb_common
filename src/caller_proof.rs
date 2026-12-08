// CallerProof v1 token generation for outbound PunchHoleRequest / RequestRelay messages.
//
// Wire format (binding across the client, hbbs and remoteops-api -- do not change here without
// changing all three):
//
//   payload_json = {"tid":"<technician id>","ts":<unix seconds>,"nonce":"<16 random bytes, b64url-nopad>"}
//   payload_b64  = base64url-nopad(UTF-8 bytes of the COMPACT json.Marshal of payload_json)
//   signature    = Ed25519 signature over the UTF-8 BYTES OF THE payload_b64 STRING ITSELF
//                  (not the raw JSON -- signing the base64 string avoids cross-language
//                  re-encoding ambiguity)
//   sig_b64      = base64url-nopad(raw 64-byte Ed25519 signature)
//   token        = payload_b64 + "." + sig_b64
//
// The token is placed verbatim into the existing `licence_key` field already carried by
// PunchHoleRequest and RequestRelay, so no wire-schema change is needed. hbbs does not verify
// this token, it only forwards it; verification happens at remoteops-api against the
// `technicians` table keyed by `tid`.
//
// SECURITY NOTE: the signing key used here (see `config::CALLER_PROOF_PRIVATE_KEY_B64`) is now a
// real production keypair sourced at build time from a local, git-ignored `.env` file (see
// hbb_common's build.rs and `.env.example`), not a literal baked into this source file. That is a
// git-hygiene improvement only -- `env!()` still bakes the key into the compiled binary at
// compile time, same as a literal would, so it remains extractable from the built binary by
// anyone who obtains a copy of it. See the comment next to that constant in config.rs for the
// full explanation; a securely provisioned, per-technician key never compiled into the app is
// still the real fix for that exposure.

use crate::{
    base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _},
    config,
};
use rand::RngCore;
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::sign;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CallerProofPayload {
    pub tid: String,
    pub ts: i64,
    pub nonce: String,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_nonce_b64() -> String {
    let mut raw = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Loads the compile-time-baked technician signing key.
///
/// Panics if `config::CALLER_PROOF_PRIVATE_KEY_B64` is not a well-formed 64-byte Ed25519 secret
/// key -- that constant is a compile-time default, so a malformed value is a build-time bug, not
/// a runtime condition callers should need to handle.
fn signing_key() -> sign::SecretKey {
    let raw = URL_SAFE_NO_PAD
        .decode(config::CALLER_PROOF_PRIVATE_KEY_B64)
        .expect("CALLER_PROOF_PRIVATE_KEY_B64 is not valid base64url-nopad");
    sign::SecretKey::from_slice(&raw).expect("CALLER_PROOF_PRIVATE_KEY_B64 is not a 64-byte key")
}

/// Builds a fresh CallerProof v1 token (fresh timestamp + fresh random nonce) for the
/// compile-time-baked technician identity, signed with the compile-time-baked key.
pub fn generate_caller_proof_token() -> String {
    generate_caller_proof_token_for(config::CALLER_PROOF_TECHNICIAN_ID, &signing_key())
}

/// Same as [`generate_caller_proof_token`] but with an explicit technician id and key, so tests
/// (and any future per-technician-key provisioning) do not have to go through the baked-in
/// compile-time default.
pub fn generate_caller_proof_token_for(tid: &str, sk: &sign::SecretKey) -> String {
    let payload = CallerProofPayload {
        tid: tid.to_owned(),
        ts: now_unix(),
        nonce: random_nonce_b64(),
    };
    // serde_json's default struct serialization is compact (no extra whitespace) and preserves
    // field declaration order, matching the spec's example payload field order.
    let payload_json =
        serde_json::to_vec(&payload).expect("CallerProofPayload always serializes");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    // Sign over the UTF-8 bytes of the base64 string itself, per spec -- not the raw JSON.
    let sig = sign::sign_detached(payload_b64.as_bytes(), sk);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{payload_b64}.{sig_b64}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> (sign::PublicKey, sign::SecretKey) {
        let pk_raw = URL_SAFE_NO_PAD
            .decode(config::CALLER_PROOF_PUBLIC_KEY_B64)
            .unwrap();
        let sk_raw = URL_SAFE_NO_PAD
            .decode(config::CALLER_PROOF_PRIVATE_KEY_B64)
            .unwrap();
        (
            sign::PublicKey::from_slice(&pk_raw).unwrap(),
            sign::SecretKey::from_slice(&sk_raw).unwrap(),
        )
    }

    /// The test keypair's public half is exactly the last 32 bytes of its private half -- true
    /// for both Go's crypto/ed25519 key format and libsodium's crypto_sign key format, so a
    /// 64-byte value produced by Go's ed25519.GenerateKey can be fed straight into
    /// sodiumoxide::crypto::sign::SecretKey without any re-derivation.
    #[test]
    fn test_keypair_is_internally_consistent() {
        let (pk, sk) = test_keypair();
        assert_eq!(&sk.0[32..], pk.0.as_slice());
    }

    #[test]
    fn test_token_is_well_formed_and_verifies() {
        let (pk, sk) = test_keypair();
        let token = generate_caller_proof_token_for(config::CALLER_PROOF_TECHNICIAN_ID, &sk);
        println!("CallerProof v1 test token: {token}");

        // payload_b64 + "." + sig_b64, exactly one separator.
        let parts: Vec<&str> = token.rsplitn(2, '.').collect();
        assert_eq!(parts.len(), 2, "token must contain exactly one '.' separator");
        let sig_b64 = parts[0];
        let payload_b64 = parts[1];

        // Both halves must be valid base64url-nopad (no '+', '/', or '=' padding characters).
        assert!(!payload_b64.contains('+') && !payload_b64.contains('/') && !payload_b64.contains('='));
        assert!(!sig_b64.contains('+') && !sig_b64.contains('/') && !sig_b64.contains('='));

        let sig_raw = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .expect("sig_b64 must be valid base64url-nopad");
        assert_eq!(sig_raw.len(), 64, "Ed25519 signature must be exactly 64 bytes");

        let payload_raw = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("payload_b64 must be valid base64url-nopad");
        let payload: CallerProofPayload =
            serde_json::from_slice(&payload_raw).expect("payload must be well-formed JSON");
        assert_eq!(payload.tid, config::CALLER_PROOF_TECHNICIAN_ID);
        let nonce_raw = URL_SAFE_NO_PAD
            .decode(&payload.nonce)
            .expect("nonce must be valid base64url-nopad");
        assert_eq!(nonce_raw.len(), 16, "nonce must be 16 raw bytes");
        let skew = (now_unix() - payload.ts).abs();
        assert!(
            skew <= 2,
            "timestamp should be freshly generated, skew={}",
            skew
        );

        // The signature must verify over the UTF-8 bytes of the payload_b64 STRING, not the raw
        // JSON bytes -- this is the detail the spec calls out to avoid cross-language
        // re-encoding ambiguity.
        let sig = sign::Signature::from_bytes(&sig_raw).unwrap();
        assert!(
            sign::verify_detached(&sig, payload_b64.as_bytes(), &pk),
            "signature must verify over payload_b64's raw bytes with the technician's public key"
        );

        // Negative control: verifying over the raw JSON bytes instead of the base64 string must
        // fail, proving the implementation really signs the base64 string and not the JSON.
        assert!(
            !sign::verify_detached(&sig, &payload_raw, &pk),
            "signature must NOT verify over the raw JSON payload bytes"
        );

        // Negative control: a tampered payload must fail verification.
        let mut tampered = payload_b64.as_bytes().to_vec();
        tampered[0] ^= 0x01;
        assert!(
            !sign::verify_detached(&sig, &tampered, &pk),
            "signature must NOT verify after the payload is tampered with"
        );
    }

    #[test]
    fn test_two_tokens_use_fresh_nonces() {
        let (_, sk) = test_keypair();
        let t1 = generate_caller_proof_token_for("tobias.krug", &sk);
        let t2 = generate_caller_proof_token_for("tobias.krug", &sk);
        assert_ne!(t1, t2, "each generated token must carry a fresh nonce");
    }

    #[test]
    fn test_generate_caller_proof_token_uses_baked_in_defaults() {
        // Exercises the real entry point client.rs calls, including loading the compile-time
        // key from config:: rather than a test-local keypair.
        let token = generate_caller_proof_token();
        let payload_b64 = token.split('.').next().unwrap();
        let payload_raw = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
        let payload: CallerProofPayload = serde_json::from_slice(&payload_raw).unwrap();
        assert_eq!(payload.tid, "tobias.krug");
    }
}
