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

pub fn take(inbox: &Path, taken: &Path) -> anyhow::Result<Option<Request>> {
    let path = inbox.join(FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let private = taken.join(Uuid::new_v4().to_string());
    std::fs::rename(&path, &private)?;
    let request = read(&private);
    clear(taken);
    request.map(Some)
}

fn clear(taken: &Path) {
    for path in std::fs::read_dir(taken)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
    {
        if std::fs::remove_file(&path).is_err() {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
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
        let taken = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), GOOD).unwrap();
        let first = take(dir.path(), taken.path()).unwrap().unwrap();
        assert_eq!(first.version, "0.6.0-beta.1");
        assert!(take(dir.path(), taken.path()).unwrap().is_none());
        assert_eq!(std::fs::read_dir(taken.path()).unwrap().count(), 0);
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
        let taken = tempfile::tempdir().unwrap();
        let taken = taken.path();
        let path = dir.path().join(FILE);
        let secret = dir.path().join("secret");
        std::fs::write(&secret, GOOD).unwrap();

        std::os::unix::fs::symlink(&secret, &path).unwrap();
        assert!(take(dir.path(), taken).is_err());
        assert!(secret.exists());

        std::fs::hard_link(&secret, &path).unwrap();
        assert!(take(dir.path(), taken).is_err());
        assert!(secret.exists());

        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), "x").unwrap();
        assert!(take(dir.path(), taken).is_err());

        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(take(dir.path(), taken).is_err());

        std::fs::write(&path, vec![b' '; 5000]).unwrap();
        assert!(take(dir.path(), taken).is_err());
        assert!(std::fs::symlink_metadata(&path).is_err());
    }

    #[test]
    fn a_folder_that_can_not_be_deleted_still_leaves_the_inbox() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let taken = tempfile::tempdir().unwrap();
        let stuck = dir.path().join(FILE).join("inner");
        std::fs::create_dir_all(&stuck).unwrap();
        std::fs::write(stuck.join("x"), "x").unwrap();
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(take(dir.path(), taken.path()).is_err());
        assert!(!dir.path().join(FILE).exists());
        for left in std::fs::read_dir(taken.path()).unwrap().flatten() {
            let inner = left.path().join("inner");
            let _ = std::fs::set_permissions(inner, std::fs::Permissions::from_mode(0o700));
        }
        std::fs::write(dir.path().join(FILE), GOOD).unwrap();
        assert!(take(dir.path(), taken.path()).unwrap().is_some());
    }
}
