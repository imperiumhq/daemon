use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{keys, UpdateError};

const BINARY: &[u8] = b"imperium-binary-v1\n";

pub fn binary_message(binary: &[u8]) -> Vec<u8> {
    [BINARY, binary].concat()
}

pub fn signed_by(keys: &[VerifyingKey], message: &[u8], signature_b64: &str) -> bool {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .is_some_and(|signature| keys.iter().any(|k| k.verify(message, &signature).is_ok()))
}

pub fn verify_with(
    keys: &[VerifyingKey],
    binary: &[u8],
    expected_sha256: &str,
    signature_b64: &str,
) -> Result<(), UpdateError> {
    let digest = hex::encode(Sha256::digest(binary));

    if !digest.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(UpdateError::ChecksumMismatch);
    }
    if !signed_by(keys, &binary_message(binary), signature_b64) {
        return Err(UpdateError::BadSignature);
    }
    Ok(())
}

pub fn verify(
    binary: &[u8],
    expected_sha256: &str,
    signature_b64: &str,
) -> Result<(), UpdateError> {
    verify_with(&keys::trusted(), binary, expected_sha256, signature_b64)
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn b64(signature: Signature) -> String {
        base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
    }

    #[test]
    fn accepts_a_valid_signature_and_rejects_tampering() {
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let other = SigningKey::generate(&mut rand::rngs::OsRng).verifying_key();
        let key = signing.verifying_key();
        let binary = b"pretend this is imperiumd";
        let sha = hex::encode(Sha256::digest(binary));
        let sig = b64(signing.sign(&binary_message(binary)));

        assert!(verify_with(&[key], binary, &sha, &sig).is_ok());
        assert!(verify_with(&[other, key], binary, &sha, &sig).is_ok());
        assert!(matches!(
            verify_with(&[key], b"tampered", &sha, &sig),
            Err(UpdateError::ChecksumMismatch)
        ));

        let tampered_sha = hex::encode(Sha256::digest(b"tampered"));
        assert!(matches!(
            verify_with(&[key], b"tampered", &tampered_sha, &sig),
            Err(UpdateError::BadSignature)
        ));
        for keys in [&[other][..], &[][..]] {
            assert!(matches!(
                verify_with(keys, binary, &sha, &sig),
                Err(UpdateError::BadSignature)
            ));
        }
    }

    #[test]
    fn a_signature_over_anything_else_is_not_one_over_a_binary() {
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let list = b"imperium-release-index-v1\n{}";
        let sha = hex::encode(Sha256::digest(list));
        let sig = b64(signing.sign(list));
        assert!(matches!(
            verify_with(&[signing.verifying_key()], list, &sha, &sig),
            Err(UpdateError::BadSignature)
        ));
    }
}
