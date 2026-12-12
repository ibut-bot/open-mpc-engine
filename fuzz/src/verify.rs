//! Checks of results with code that shares nothing with the core's own
//! signing and verification: `k256::ecdsa` and `ed25519-dalek`, the two
//! verifiers the core's own tests use.

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

/// `r ‖ s ‖ recovery id` must verify for `digest` under the compressed public
/// key, have a low `s`, and its recovery id must recover that key.
pub fn ecdsa_signature(sig65: &[u8], digest: &[u8; 32], public_key: &[u8; 33]) -> Result<(), String> {
    if sig65.len() != 65 {
        return Err(format!("signature has {} bytes, expected 65", sig65.len()));
    }
    let vk = VerifyingKey::from_sec1_bytes(public_key).map_err(|e| format!("public key does not parse: {e}"))?;
    let sig = Signature::from_slice(&sig65[..64]).map_err(|e| format!("signature does not parse: {e}"))?;
    vk.verify_prehash(digest, &sig).map_err(|e| format!("signature does not verify: {e}"))?;
    if sig.normalize_s().is_some() {
        return Err("s is not low".to_string());
    }
    let rec = RecoveryId::from_byte(sig65[64]).ok_or("recovery id out of range")?;
    let recovered = VerifyingKey::recover_from_prehash(digest, &sig, rec).map_err(|e| format!("recovery failed: {e}"))?;
    if recovered != vk {
        return Err("recovery id recovers another key".to_string());
    }
    Ok(())
}

/// Strict RFC 8032 verification of `R ‖ S` under the 32-byte public key.
pub fn eddsa_signature(sig64: &[u8], message: &[u8], public_key: &[u8; 32]) -> Result<(), String> {
    if sig64.len() != 64 {
        return Err(format!("signature has {} bytes, expected 64", sig64.len()));
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(public_key).map_err(|e| format!("public key does not parse: {e}"))?;
    let mut raw = [0u8; 64];
    raw.copy_from_slice(sig64);
    vk.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&raw)).map_err(|e| format!("signature does not verify: {e}"))
}
