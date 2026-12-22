use std::path::Path;
use std::sync::Arc;

use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use super::sign::sha256;
use crate::settings::write_private;
use crate::{Error, Result};

pub const NAME: &str = "imperium-node";
const KEY: &str = "node.key";
const CERTIFICATE: &str = "node.crt";
const VOUCH: &str = "node.vouch";
const PURPOSE: &str = "imperium certificate v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vouch {
    pub was: String,
    pub now: String,
    pub signature: String,
}

impl Vouch {
    fn message(was: &str, now: &str) -> String {
        [PURPOSE, was, now].join("\n")
    }

    fn by(old_key: &str, was: &str, now: &str) -> Result<Self> {
        let key = PrivateKeyDer::from_pem_slice(old_key.as_bytes()).map_err(broken)?;
        let key = rustls::crypto::ring::sign::any_ecdsa_type(&key).map_err(broken)?;
        let signer = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or_else(|| broken("its key can't sign a new one"))?;
        let message = Vouch::message(was, now);
        let signature = signer.sign(message.as_bytes()).map_err(broken)?;
        Ok(Vouch {
            was: was.to_string(),
            now: now.to_string(),
            signature: hex::encode(signature),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub vouch: Option<Vouch>,
    pub pem: String,
    pub fingerprint: String,
    pub config: Arc<ServerConfig>,
}

fn broken(what: impl std::fmt::Display) -> Error {
    Error::Runtime(format!("this node's certificate can't be used: {what}"))
}

fn read(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn made() -> Result<(String, String)> {
    let key = KeyPair::generate().map_err(broken)?;
    let mut params = CertificateParams::new(vec![NAME.to_string()]).map_err(broken)?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, NAME);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = params.self_signed(&key).map_err(broken)?;
    Ok((key.serialize_pem(), certificate.pem()))
}

impl Identity {
    fn from_pem(key: &str, certificate: &str) -> Result<Self> {
        let der = CertificateDer::from_pem_slice(certificate.as_bytes()).map_err(broken)?;
        let fingerprint = sha256(&der);
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(broken)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(broken)?
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .map_err(broken)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Identity {
            vouch: None,
            pem: certificate.to_string(),
            fingerprint,
            config: Arc::new(config),
        })
    }

    pub fn load(dir: &Path) -> Result<Option<Self>> {
        match (read(&dir.join(KEY))?, read(&dir.join(CERTIFICATE))?) {
            (Some(key), Some(certificate)) => {
                let mut identity = Identity::from_pem(&key, &certificate)?;
                identity.vouch = read(&dir.join(VOUCH))?
                    .and_then(|text| serde_json::from_str::<Vouch>(&text).ok())
                    .filter(|vouch| vouch.now == identity.fingerprint);
                Ok(Some(identity))
            }
            _ => Ok(None),
        }
    }

    pub fn renew(dir: &Path) -> Result<Self> {
        let none = || Error::Invalid("this node has no certificate yet".into());
        let old = Identity::load(dir)?.ok_or_else(none)?;
        let old_key = read(&dir.join(KEY))?.ok_or_else(none)?;
        let (key, certificate) = made()?;
        let mut identity = Identity::from_pem(&key, &certificate)?;
        let vouch = Vouch::by(&old_key, &old.fingerprint, &identity.fingerprint)?;
        write_private(&dir.join(VOUCH), &serde_json::to_string(&vouch)?)?;
        write_private(&dir.join(KEY), &key)?;
        write_private(&dir.join(CERTIFICATE), &certificate)?;
        identity.vouch = Some(vouch);
        Ok(identity)
    }

    pub fn open(dir: &Path) -> Result<Self> {
        match Identity::load(dir) {
            Ok(Some(identity)) => return Ok(identity),
            Ok(None) => {}
            Err(Error::Io(e)) => return Err(e.into()),
            Err(e) => warn!(error = %e, "making a new certificate for this node"),
        }
        let (key, certificate) = made()?;
        let identity = Identity::from_pem(&key, &certificate)?;
        write_private(&dir.join(KEY), &key)?;
        write_private(&dir.join(CERTIFICATE), &certificate)?;
        info!(fingerprint = %identity.fingerprint, "made a certificate for this node");
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_keeps_its_certificate_and_only_its_own_key_opens_it() {
        use std::os::unix::fs::PermissionsExt;
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert!(Identity::load(one.path()).unwrap().is_none());
        let first = Identity::open(one.path()).unwrap();
        assert_eq!(first.fingerprint.len(), 64);
        let mode = std::fs::metadata(one.path().join(KEY))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let again = Identity::open(one.path()).unwrap();
        assert_eq!(first.fingerprint, again.fingerprint);
        let other = Identity::open(two.path()).unwrap();
        assert_ne!(first.fingerprint, other.fingerprint);
        std::fs::copy(two.path().join(KEY), one.path().join(KEY)).unwrap();
        let fresh = Identity::open(one.path()).unwrap();
        assert_ne!(fresh.fingerprint, first.fingerprint);
        assert_eq!(
            Identity::load(one.path()).unwrap().unwrap().fingerprint,
            fresh.fingerprint
        );
    }

    fn vouched_by(key: &KeyPair, vouch: &Vouch) -> bool {
        let provider = rustls::crypto::ring::default_provider();
        let known = provider.signature_verification_algorithms.mapping;
        let (_, checks) = known
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::ECDSA_NISTP256_SHA256)
            .unwrap();
        let signature = hex::decode(&vouch.signature).unwrap();
        let message = Vouch::message(&vouch.was, &vouch.now);
        checks.iter().any(|check| {
            check
                .verify_signature(key.public_key_raw(), message.as_bytes(), &signature)
                .is_ok()
        })
    }

    #[test]
    fn a_renewed_certificate_is_signed_by_the_one_before() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Identity::renew(dir.path()).is_err());
        let first = Identity::open(dir.path()).unwrap();
        assert_eq!(first.vouch, None);
        let key = std::fs::read_to_string(dir.path().join(KEY)).unwrap();
        let key = KeyPair::from_pem(&key).unwrap();
        let second = Identity::renew(dir.path()).unwrap();
        assert_ne!(first.fingerprint, second.fingerprint);
        let loaded = Identity::open(dir.path()).unwrap();
        assert_eq!(loaded.fingerprint, second.fingerprint);
        assert_eq!(loaded.vouch, second.vouch);
        let vouch = loaded.vouch.unwrap();
        assert_eq!(
            (&vouch.was, &vouch.now),
            (&first.fingerprint, &second.fingerprint)
        );
        assert!(vouched_by(&key, &vouch));
        assert!(!vouched_by(&KeyPair::generate().unwrap(), &vouch));
        for changed in [
            Vouch {
                now: "ab".repeat(32),
                ..vouch.clone()
            },
            Vouch {
                was: "ab".repeat(32),
                ..vouch
            },
        ] {
            assert!(!vouched_by(&key, &changed));
        }
    }

    #[test]
    fn a_signature_for_another_certificate_is_not_shown() {
        let dir = tempfile::tempdir().unwrap();
        Identity::open(dir.path()).unwrap();
        Identity::renew(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(KEY)).unwrap();
        assert_eq!(Identity::open(dir.path()).unwrap().vouch, None);
        Identity::renew(dir.path()).unwrap();
        std::fs::write(dir.path().join(VOUCH), "nonsense").unwrap();
        assert_eq!(Identity::open(dir.path()).unwrap().vouch, None);
    }

    #[test]
    fn a_broken_certificate_is_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let first = Identity::open(dir.path()).unwrap();
        std::fs::write(dir.path().join(CERTIFICATE), "nonsense").unwrap();
        assert!(Identity::load(dir.path()).is_err());
        let next = Identity::open(dir.path()).unwrap();
        assert_ne!(first.fingerprint, next.fingerprint);
    }
}
