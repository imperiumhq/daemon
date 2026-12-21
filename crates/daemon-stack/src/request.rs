use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use daemon_selfupdate::index::valid_version;
use serde::Deserialize;
use uuid::Uuid;

pub const FILE: &str = "request.json";
const MAX_BYTES: u64 = 1024;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: Uuid,
    pub version: String,
}

pub fn take(inbox: &Path) -> anyhow::Result<Option<Request>> {
    let path = inbox.join(FILE);
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    let read = read(&path);
    if meta.is_dir() {
        std::fs::remove_dir_all(&path)?;
    } else {
        std::fs::remove_file(&path)?;
    }
    read.map(Some)
}

fn read(path: &Path) -> anyhow::Result<Request> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| anyhow::anyhow!("the request could not be opened: {e}"))?;
    let meta = file.metadata()?;
    anyhow::ensure!(meta.is_file(), "the request is not a plain file");
    anyhow::ensure!(meta.nlink() <= 1, "the request is linked from elsewhere");
    anyhow::ensure!(meta.len() <= MAX_BYTES, "the request is too long");

    let mut text = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut text)?;
    anyhow::ensure!(text.len() as u64 <= MAX_BYTES, "the request is too long");
    parse(&text)
}

pub fn parse(text: &[u8]) -> anyhow::Result<Request> {
    let request: Request = serde_json::from_slice(text)
        .map_err(|_| anyhow::anyhow!("the request was not understood"))?;
    anyhow::ensure!(
        valid_version(&request.version),
        "the request does not name a release version"
    );
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{"id":"6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11","version":"0.6.0-beta.1"}"#;

    #[test]
    fn a_plain_request_is_read_once() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), GOOD).unwrap();
        assert_eq!(take(dir.path()).unwrap().unwrap().version, "0.6.0-beta.1");
        assert!(take(dir.path()).unwrap().is_none());
    }

    #[test]
    fn anything_more_than_an_id_and_a_version_is_refused() {
        for bad in [
            "",
            "[]",
            r#"{"id":"6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11"}"#,
            r#"{"id":"../../etc","version":"1.0.0"}"#,
            r#"{"id":"6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11","version":"1.0.0; reboot"}"#,
            r#"{"id":"6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11","version":"latest"}"#,
            r#"{"id":"6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11","version":"1.0.0","image":"evil/api"}"#,
            r#"{"id":"6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11","version":"1.0.0","registry":"evil"}"#,
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn links_folders_pipes_and_long_files_are_refused_and_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let secret = dir.path().join("secret");
        std::fs::write(&secret, GOOD).unwrap();

        std::os::unix::fs::symlink(&secret, &path).unwrap();
        assert!(take(dir.path()).is_err());
        assert!(secret.exists());

        std::fs::hard_link(&secret, &path).unwrap();
        assert!(take(dir.path()).is_err());
        assert!(secret.exists());

        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), "x").unwrap();
        assert!(take(dir.path()).is_err());

        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(take(dir.path()).is_err());

        std::fs::write(&path, vec![b' '; 5000]).unwrap();
        assert!(take(dir.path()).is_err());
        assert!(std::fs::symlink_metadata(&path).is_err());
    }
}
