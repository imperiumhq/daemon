use std::cmp::Ordering;
use std::collections::BTreeMap;

use base64::Engine;
use daemon_core::buildinfo::compare_versions;
use daemon_http::{Client, Trust};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::policy::Candidate;
use crate::{verify, UpdateError};

pub const INDEX_URL: &str = match option_env!("IMPERIUM_INDEX_URL") {
    Some(url) => url,
    None => "https://github.com/imperiumhq/daemon/releases/download/release-index/index.json",
};
pub const SCHEMA: u32 = 1;
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
const CONTEXT: &[u8] = b"imperium-release-index-v1\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Index {
    pub schema: u32,
    pub issued_at: i64,
    pub releases: Vec<Release>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub channel: String,
    pub released_at: i64,
    #[serde(default)]
    pub min_from: Option<String>,
    pub layout: u32,
    #[serde(default)]
    pub notes: String,
    pub images: BTreeMap<String, String>,
    pub daemon: BTreeMap<String, Binary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Binary {
    pub url: String,
    pub sha256: String,
    pub signature: String,
}

impl Index {
    pub fn empty() -> Self {
        Self {
            schema: SCHEMA,
            issued_at: 0,
            releases: Vec::new(),
        }
    }

    pub fn put(&mut self, release: Release) {
        self.releases.retain(|r| r.version != release.version);
        self.releases.push(release);
        self.releases
            .sort_by(|a, b| compare_versions(&b.version, &a.version).unwrap_or(Ordering::Equal));
    }

    pub fn find(&self, version: &str) -> Option<&Release> {
        self.releases.iter().find(|r| r.version == version)
    }

    pub fn check(&self) -> Result<(), UpdateError> {
        let refuse = |why: String| Err(UpdateError::Refused(why));
        if self.schema != SCHEMA {
            return refuse(format!(
                "the release index has format {}, and this build reads {SCHEMA}",
                self.schema
            ));
        }
        for r in &self.releases {
            if !valid_version(&r.version) {
                return refuse(format!("{:?} is not a release version", r.version));
            }
            if let Some((name, digest)) = r.images.iter().find(|(_, d)| !valid_digest(d)) {
                return refuse(format!(
                    "{} has a bad digest for {name}: {digest:?}",
                    r.version
                ));
            }
        }
        Ok(())
    }
}

impl Release {
    pub fn allows(&self, installed: &str) -> Result<(), UpdateError> {
        if compare_versions(&self.version, installed) != Some(Ordering::Greater) {
            return Err(UpdateError::Refused(format!(
                "{} is not newer than the installed {installed}",
                self.version
            )));
        }
        if let Some(from) = &self.min_from {
            if !matches!(
                compare_versions(installed, from),
                Some(Ordering::Greater | Ordering::Equal)
            ) {
                return Err(UpdateError::Refused(format!(
                    "{} updates from {from} or newer; install an earlier release first",
                    self.version
                )));
            }
        }
        Ok(())
    }

    pub fn candidate(&self, target: &str) -> Option<Candidate> {
        let binary = self.daemon.get(target)?;
        Some(Candidate {
            version: self.version.clone(),
            url: binary.url.clone(),
            sha256: binary.sha256.clone(),
            signature: binary.signature.clone(),
            channel: self.channel.clone(),
            min_from: self.min_from.clone(),
            notes_url: None,
        })
    }
}

pub fn valid_version(v: &str) -> bool {
    let (core, pre) = match v.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (v, None),
    };
    let number = |p: &str| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit());
    let word = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric());

    v.len() <= 64
        && core.split('.').count() == 3
        && core.split('.').all(number)
        && pre.is_none_or(|p| p.split('.').all(word))
}

pub fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub fn target() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "linux-arm64",
        _ => "linux-amd64",
    }
}

pub fn release_host(host: &str) -> bool {
    matches!(
        host,
        "github.com" | "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    )
}

fn message(payload: &[u8]) -> Vec<u8> {
    [CONTEXT, payload].concat()
}

pub fn seal(key: &SigningKey, index: &Index) -> Result<String, UpdateError> {
    index.check()?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let payload = serde_json::to_vec(index).map_err(|e| UpdateError::Refused(e.to_string()))?;
    let signature = key.sign(&message(&payload));
    let envelope = Envelope {
        payload: b64.encode(&payload),
        signature: b64.encode(signature.to_bytes()),
    };
    serde_json::to_string(&envelope).map_err(|e| UpdateError::Refused(e.to_string()))
}

pub fn open(key: &VerifyingKey, bytes: &[u8]) -> Result<Index, UpdateError> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| UpdateError::BadSignature)?;
    let payload = b64
        .decode(envelope.payload.trim())
        .map_err(|_| UpdateError::BadSignature)?;
    let signature = b64
        .decode(envelope.signature.trim())
        .ok()
        .and_then(|s| Signature::from_slice(&s).ok())
        .ok_or(UpdateError::BadSignature)?;
    key.verify(&message(&payload), &signature)
        .map_err(|_| UpdateError::BadSignature)?;

    let index: Index = serde_json::from_slice(&payload)
        .map_err(|e| UpdateError::Refused(format!("the release index was not understood: {e}")))?;
    index.check()?;
    Ok(index)
}

pub async fn fetch(current_version: &str) -> Result<Index, UpdateError> {
    let key = verify::release_key().ok_or(UpdateError::NoReleaseKey)?;
    let client = Client::new(
        Trust::WebPki,
        format!("imperiumd/{current_version} (release-index)"),
    )
    .with_max_body(MAX_BYTES);
    let response = client.get_through(INDEX_URL, release_host).await?;

    if response.status != 200 {
        return Err(UpdateError::Refused(format!(
            "the release index answered HTTP {}",
            response.status
        )));
    }
    open(&key, &response.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(version: &str) -> Release {
        Release {
            version: version.into(),
            channel: "stable".into(),
            released_at: 1,
            min_from: None,
            layout: 1,
            notes: "Fixes".into(),
            images: BTreeMap::from([("api".into(), format!("sha256:{}", "a".repeat(64)))]),
            daemon: BTreeMap::from([(
                "linux-amd64".into(),
                Binary {
                    url: "https://github.com/imperiumhq/daemon/releases/download/v1/x".into(),
                    sha256: "00".into(),
                    signature: "sig".into(),
                },
            )]),
        }
    }

    fn key() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    #[test]
    fn a_signed_index_opens_with_its_key_only() {
        let signing = key();
        let mut index = Index::empty();
        index.put(release("1.2.0"));
        let sealed = seal(&signing, &index).unwrap();

        assert_eq!(
            open(&signing.verifying_key(), sealed.as_bytes()).unwrap(),
            index
        );
        assert!(matches!(
            open(&key().verifying_key(), sealed.as_bytes()),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn changed_or_unprefixed_payloads_are_refused() {
        let signing = key();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut index = Index::empty();
        index.put(release("1.2.0"));
        let mut envelope: Envelope =
            serde_json::from_str(&seal(&signing, &index).unwrap()).unwrap();
        index.releases[0].version = "9.0.0".into();
        let forged = serde_json::to_vec(&index).unwrap();
        envelope.payload = b64.encode(&forged);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            open(&signing.verifying_key(), &bytes),
            Err(UpdateError::BadSignature)
        ));

        envelope.signature = b64.encode(signing.sign(&forged).to_bytes());
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            open(&signing.verifying_key(), &bytes),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn a_signed_index_with_odd_values_is_still_refused() {
        let signing = key();
        let mut index = Index::empty();
        let mut bad = release("1.2.0");
        bad.images.insert("panel".into(), "latest; rm -rf /".into());
        index.put(bad);
        assert!(seal(&signing, &index).is_err());

        let mut index = Index::empty();
        index.put(release("../../etc"));
        assert!(index.check().is_err());

        let mut index = Index::empty();
        index.schema = 2;
        assert!(index.check().is_err());
    }

    #[test]
    fn versions_and_digests_are_strict() {
        for good in ["1.2.3", "0.5.0-beta.1", "10.0.0-rc1"] {
            assert!(valid_version(good), "{good}");
        }
        for bad in [
            "",
            "1.2",
            "v1.2.3",
            "1.2.3-",
            "1.2.3-a b",
            "1.2.3/..",
            "1.2.3-a_b",
        ] {
            assert!(!valid_version(bad), "{bad}");
        }
        assert!(valid_digest(&format!("sha256:{}", "0f".repeat(32))));
        assert!(!valid_digest(&format!("sha256:{}", "0F".repeat(32))));
        assert!(!valid_digest("sha256:abc"));
    }

    #[test]
    fn only_newer_releases_on_an_allowed_path_install() {
        let mut r = release("1.2.0");
        assert!(r.allows("1.1.0").is_ok());
        assert!(r.allows("1.2.0-beta.3").is_ok());
        assert!(r.allows("1.2.0").is_err());
        assert!(r.allows("1.3.0").is_err());
        assert!(r.allows("garbage").is_err());

        r.min_from = Some("1.1.0".into());
        assert!(r.allows("1.1.0").is_ok());
        assert!(r.allows("1.0.9").is_err());
    }

    #[test]
    fn releases_stay_sorted_and_unique() {
        let mut index = Index::empty();
        for v in ["1.0.0", "1.2.0", "1.1.0-beta.1", "1.1.0", "1.2.0"] {
            index.put(release(v));
        }
        let versions: Vec<_> = index.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, ["1.2.0", "1.1.0", "1.1.0-beta.1", "1.0.0"]);
    }

    #[test]
    fn redirects_stay_on_github() {
        assert!(release_host("github.com"));
        assert!(release_host("release-assets.githubusercontent.com"));
        assert!(!release_host("raw.githubusercontent.com"));
        assert!(!release_host("github.com.evil.example"));
    }
}
