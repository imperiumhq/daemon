use std::path::Path;
use std::sync::Arc;

use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tracing::{info, warn};

use super::sign::sha256;
use crate::settings::write_private;
use crate::{Error, Result};

pub const NAME: &str = "imperium-node";
const KEY: &str = "node.key";
const CERTIFICATE: &str = "node.crt";

#[derive(Debug, Clone)]
pub struct Identity {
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
            pem: certificate.to_string(),
            fingerprint,
            config: Arc::new(config),
        })
    }

    pub fn load(dir: &Path) -> Result<Option<Self>> {
        match (read(&dir.join(KEY))?, read(&dir.join(CERTIFICATE))?) {
            (Some(key), Some(certificate)) => Identity::from_pem(&key, &certificate).map(Some),
            _ => Ok(None),
        }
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
