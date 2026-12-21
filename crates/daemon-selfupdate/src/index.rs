use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine;
use daemon_core::buildinfo::compare_versions;
use daemon_http::{Client, Trust};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::policy::Candidate;
use crate::{keys, verify, UpdateError};

pub const SCHEMA: u32 = 1;
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_NOTES: usize = 20_000;
const CONTEXT: &[u8] = b"imperium-release-index-v1\n";
const LIST_CONTEXT: &str = "imperium-install-list-v1\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Envelope {
    payload: String,
    signature: String,
    #[serde(default)]
    list: String,
    #[serde(default)]
    list_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Index {
    pub schema: u32,
    pub issued_at: i64,
    pub releases: Vec<Release>,
}

#[derive(Debug, Deserialize)]
struct Raw {
    schema: u32,
    issued_at: i64,
    releases: Vec<serde_json::Value>,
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
    pub withdrawn: Option<String>,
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

    pub fn put(&mut self, mut release: Release) -> Result<(), UpdateError> {
        if let Some(old) = self.find(&release.version) {
            if old.images != release.images || old.daemon != release.daemon {
                return Err(UpdateError::Refused(format!(
                    "{} is already published with other files; a version never changes, so publish a new one",
                    release.version
                )));
            }
            release.withdrawn = old.withdrawn.clone();
        }
        self.releases.retain(|r| r.version != release.version);
        self.releases.push(release);
        self.releases
            .sort_by(|a, b| compare_versions(&b.version, &a.version).unwrap_or(Ordering::Equal));
        Ok(())
    }

    pub fn withdraw(&mut self, version: &str, why: &str) -> Result<(), UpdateError> {
        let release = self
            .releases
            .iter_mut()
            .find(|r| r.version == version)
            .ok_or_else(|| UpdateError::Refused(format!("{version} is not in the list")))?;
        release.withdrawn = Some(why.trim().chars().take(300).collect());
        Ok(())
    }

    fn install_list(&self) -> String {
        let mut out = format!("issued {}\n", self.issued_at);
        for r in &self.releases {
            out.push_str(&format!(
                "{} {} layout={}",
                if r.withdrawn.is_some() {
                    "withdrawn"
                } else {
                    "release"
                },
                r.version,
                r.layout
            ));
            for (name, digest) in &r.images {
                out.push_str(&format!(" {name}={digest}"));
            }
            for (target, binary) in &r.daemon {
                out.push_str(&format!(" {target}={}", binary.sha256));
            }
            out.push('\n');
        }
        out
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
            r.check()
                .map_err(|why| UpdateError::Refused(format!("{:?}: {why}", r.version)))?;
        }
        Ok(())
    }
}

impl Release {
    fn check(&self) -> Result<(), String> {
        if !valid_version(&self.version) {
            return Err("that is not a release version".into());
        }
        if !matches!(self.channel.as_str(), "stable" | "beta") {
            return Err(format!("{:?} is not a channel", self.channel));
        }
        if self.released_at < 0 {
            return Err("the release date is not a date".into());
        }
        if let Some(from) = self.min_from.as_deref().filter(|v| !valid_version(v)) {
            return Err(format!("min_from is {from:?}, write it like 1.2.3"));
        }
        if self.notes.chars().count() > MAX_NOTES {
            return Err("the notes are too long".into());
        }
        for (name, digest) in &self.images {
            if !valid_name(name) || !valid_digest(digest) {
                return Err(format!("bad digest for {name}: {digest:?}"));
            }
        }
        for (target, binary) in &self.daemon {
            if !valid_name(target) || !valid_hash(&binary.sha256) {
                return Err(format!("bad checksum for {target}: {:?}", binary.sha256));
            }
        }
        Ok(())
    }

    pub fn allows(&self, installed: &str) -> Result<(), UpdateError> {
        if let Some(why) = &self.withdrawn {
            return Err(UpdateError::Refused(format!(
                "{} was withdrawn: {why}",
                self.version
            )));
        }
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

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_hash(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(valid_hash)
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
    let list = index.install_list();
    let signature = key.sign(&message(&payload));
    let list_signature = key.sign(format!("{LIST_CONTEXT}{list}").as_bytes());
    let envelope = Envelope {
        payload: b64.encode(&payload),
        signature: b64.encode(signature.to_bytes()),
        list: b64.encode(list),
        list_signature: b64.encode(list_signature.to_bytes()),
    };
    serde_json::to_string(&envelope).map_err(|e| UpdateError::Refused(e.to_string()))
}

pub fn open(keys: &[VerifyingKey], bytes: &[u8]) -> Result<Index, UpdateError> {
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| UpdateError::BadSignature)?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(envelope.payload.trim())
        .map_err(|_| UpdateError::BadSignature)?;
    if !verify::signed_by(keys, &message(&payload), &envelope.signature) {
        return Err(UpdateError::BadSignature);
    }

    let raw: Raw = serde_json::from_slice(&payload)
        .map_err(|e| UpdateError::Refused(format!("the release index was not understood: {e}")))?;
    let index = Index {
        schema: raw.schema,
        issued_at: raw.issued_at,
        releases: raw
            .releases
            .into_iter()
            .filter_map(|v| serde_json::from_value::<Release>(v).ok())
            .filter(|r| r.check().is_ok())
            .collect(),
    };
    index.check()?;
    Ok(index)
}

pub async fn fetch(current_version: &str) -> Result<Index, UpdateError> {
    let client = Client::new(
        Trust::WebPki,
        format!("imperiumd/{current_version} (release-index)"),
    )
    .with_max_body(MAX_BYTES);
    let response = client.get_through(keys::INDEX_URL, release_host).await?;

    if response.status != 200 {
        return Err(UpdateError::Refused(format!(
            "the release index answered HTTP {}",
            response.status
        )));
    }
    open(&keys::trusted(), &response.body)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Seen {
    issued_at: i64,
}

pub fn not_older_than_seen(path: &Path, issued_at: i64) -> Result<(), UpdateError> {
    let seen: Seen = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if issued_at < seen.issued_at {
        return Err(UpdateError::Refused(
            "the release list that was downloaded is older than one seen before, so it was not used"
                .into(),
        ));
    }
    if issued_at > seen.issued_at {
        let staged = path.with_extension("new");
        std::fs::write(
            &staged,
            serde_json::json!({"issued_at": issued_at}).to_string(),
        )?;
        std::fs::rename(&staged, path)?;
    }
    Ok(())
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
            withdrawn: None,
            notes: "Fixes".into(),
            images: BTreeMap::from([("api".into(), format!("sha256:{}", "a".repeat(64)))]),
            daemon: BTreeMap::from([(
                "linux-amd64".into(),
                Binary {
                    url: "https://github.com/imperiumhq/daemon/releases/download/v1/x".into(),
                    sha256: "0f".repeat(32),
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
        index.put(release("1.2.0")).unwrap();
        let sealed = seal(&signing, &index).unwrap();

        assert_eq!(
            open(&[signing.verifying_key()], sealed.as_bytes()).unwrap(),
            index
        );
        assert!(matches!(
            open(&[key().verifying_key()], sealed.as_bytes()),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn changed_or_unprefixed_payloads_are_refused() {
        let signing = key();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut index = Index::empty();
        index.put(release("1.2.0")).unwrap();
        let mut envelope: Envelope =
            serde_json::from_str(&seal(&signing, &index).unwrap()).unwrap();
        index.releases[0].version = "9.0.0".into();
        let forged = serde_json::to_vec(&index).unwrap();
        envelope.payload = b64.encode(&forged);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            open(&[signing.verifying_key()], &bytes),
            Err(UpdateError::BadSignature)
        ));

        envelope.signature = b64.encode(signing.sign(&forged).to_bytes());
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(matches!(
            open(&[signing.verifying_key()], &bytes),
            Err(UpdateError::BadSignature)
        ));
    }

    #[test]
    fn a_signed_index_with_odd_values_is_still_refused() {
        let signing = key();
        let mut index = Index::empty();
        let mut bad = release("1.2.0");
        bad.images.insert("panel".into(), "latest; rm -rf /".into());
        index.put(bad).unwrap();
        assert!(seal(&signing, &index).is_err());

        let mut index = Index::empty();
        index.put(release("../../etc")).unwrap();
        assert!(index.check().is_err());

        let mut index = Index::empty();
        index.schema = 2;
        assert!(index.check().is_err());
    }

    #[test]
    fn a_typo_never_reaches_the_published_list() {
        let signing = key();
        for (what, change) in [
            (
                "min_from",
                (|r| r.min_from = Some("v0.5.0".into())) as fn(&mut Release),
            ),
            ("channel", |r| r.channel = "canary".into()),
            ("date", |r| r.released_at = -1),
            ("notes", |r| r.notes = "x".repeat(MAX_NOTES + 1)),
            ("checksum", |r| {
                r.daemon.get_mut("linux-amd64").unwrap().sha256 = "00".into()
            }),
        ] {
            let mut index = Index::empty();
            let mut bad = release("1.2.0");
            change(&mut bad);
            index.put(bad).unwrap();
            assert!(seal(&signing, &index).is_err(), "{what}");
        }
    }

    #[test]
    fn a_published_version_never_changes_its_files() {
        let mut index = Index::empty();
        index.put(release("1.2.0")).unwrap();
        let mut again = release("1.2.0");
        again.notes = "Better words".into();
        index.put(again.clone()).unwrap();
        again
            .images
            .insert("api".into(), format!("sha256:{}", "b".repeat(64)));
        assert!(index.put(again).is_err());
        assert_eq!(index.releases[0].notes, "Better words");
    }

    #[test]
    fn a_withdrawn_release_is_never_installed() {
        let mut index = Index::empty();
        index.put(release("1.2.0")).unwrap();
        index.withdraw("1.2.0", " loses backups ").unwrap();
        assert!(index.withdraw("1.3.0", "x").is_err());
        index.put(release("1.2.0")).unwrap();
        let refused = index.releases[0].allows("1.0.0").unwrap_err().to_string();
        assert!(refused.contains("loses backups"));
        assert!(index.install_list().contains("\nwithdrawn 1.2.0 "));
    }

    #[test]
    fn the_installer_gets_a_plain_list_with_its_own_signature() {
        let signing = key();
        let mut index = Index::empty();
        index.issued_at = 7;
        index.put(release("1.2.0")).unwrap();
        let envelope: Envelope = serde_json::from_str(&seal(&signing, &index).unwrap()).unwrap();
        let list = base64::engine::general_purpose::STANDARD
            .decode(envelope.list)
            .unwrap();
        assert_eq!(
            String::from_utf8(list.clone()).unwrap(),
            format!(
                "issued 7\nrelease 1.2.0 layout=1 api=sha256:{} linux-amd64={}\n",
                "a".repeat(64),
                "0f".repeat(32)
            )
        );
        let keys = [signing.verifying_key()];
        let message = [LIST_CONTEXT.as_bytes(), &list].concat();
        assert!(verify::signed_by(&keys, &message, &envelope.list_signature));
        assert!(!verify::signed_by(&keys, &message, &envelope.signature));
    }

    #[test]
    fn an_older_list_than_one_seen_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seen.json");
        not_older_than_seen(&path, 100).unwrap();
        not_older_than_seen(&path, 100).unwrap();
        assert!(not_older_than_seen(&path, 99).is_err());
        not_older_than_seen(&path, 101).unwrap();
        assert!(not_older_than_seen(&path, 100).is_err());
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
            index.put(release(v)).unwrap();
        }
        let versions: Vec<_> = index.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, ["1.2.0", "1.1.0", "1.1.0-beta.1", "1.0.0"]);
    }

    #[test]
    fn reads_the_same_lists_as_the_api() {
        let shared: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/release-index.json")).unwrap();
        let bytes: [u8; 32] = hex::decode(shared["key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let key = VerifyingKey::from_bytes(&bytes).unwrap();
        for case in shared["cases"].as_array().unwrap() {
            let got = open(&[key], case["envelope"].as_str().unwrap().as_bytes())
                .ok()
                .map(|i| {
                    i.releases
                        .into_iter()
                        .map(|r| r.version)
                        .collect::<Vec<_>>()
                });
            let want: Option<Vec<String>> =
                serde_json::from_value(case["versions"].clone()).unwrap();
            assert_eq!(got, want, "{}", case["name"]);
        }
        let list = |name: &str| shared[name].as_array().unwrap().clone();
        for v in list("valid") {
            assert!(valid_version(v.as_str().unwrap()), "{v}");
        }
        for v in list("invalid") {
            assert!(!valid_version(v.as_str().unwrap()), "{v}");
        }
        for pair in list("newer") {
            let (a, b) = (pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
            assert_eq!(compare_versions(a, b), Some(Ordering::Greater), "{a} {b}");
            assert_eq!(compare_versions(b, a), Some(Ordering::Less), "{a} {b}");
        }
    }

    #[test]
    fn redirects_stay_on_github() {
        assert!(release_host("github.com"));
        assert!(release_host("release-assets.githubusercontent.com"));
        assert!(!release_host("raw.githubusercontent.com"));
        assert!(!release_host("github.com.evil.example"));
    }
}
