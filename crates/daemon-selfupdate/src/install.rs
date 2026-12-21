use std::path::{Path, PathBuf};

use daemon_http::{Client, Trust};
use tracing::info;

use crate::policy::Candidate;
use crate::rollback::{same_version, Marker};
use crate::{verify, UpdateError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub from: String,
    pub to: String,
    pub previous_binary: PathBuf,
}

pub async fn fetch_verified(
    current_version: &str,
    candidate: &Candidate,
    egress_ok: impl Fn(&str) -> bool,
) -> Result<Vec<u8>, UpdateError> {
    let host = url::host(&candidate.url)
        .ok_or_else(|| UpdateError::Refused(format!("{} is not a URL", candidate.url)))?;

    if !egress_ok(&host) {
        return Err(UpdateError::Refused(format!(
            "{host} is not a release host this daemon will download from"
        )));
    }

    info!(version = %candidate.version, url = %candidate.url, "downloading release");

    let client = Client::new(
        Trust::WebPki,
        format!("imperiumd/{current_version} (update)"),
    )
    .with_timeout(std::time::Duration::from_secs(600));
    let response = client.get_through(&candidate.url, egress_ok).await?;

    if response.status != 200 {
        return Err(UpdateError::Refused(format!(
            "release download answered HTTP {}",
            response.status
        )));
    }

    verify::verify(&response.body, &candidate.sha256, &candidate.signature)?;
    Ok(response.body)
}

pub fn swap(
    binary: &Path,
    bytes: &[u8],
    version: &str,
    checks: &[Vec<String>],
    before: impl FnOnce() -> std::io::Result<()>,
) -> Result<PathBuf, UpdateError> {
    let staged = binary.with_extension("new");
    let previous = binary.with_extension("previous");

    let ready = write_executable(&staged, bytes)
        .map_err(UpdateError::from)
        .and_then(|()| probe(&staged, version, checks))
        .and_then(|()| {
            if binary.exists() {
                let _ = std::fs::remove_file(&previous);
                if std::fs::hard_link(binary, &previous).is_err() {
                    std::fs::copy(binary, &previous)?;
                }
            }
            before()?;
            Ok(std::fs::rename(&staged, binary)?)
        });
    if let Err(e) = ready {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    Ok(previous)
}

pub async fn install(
    binary: &Path,
    state_dir: &Path,
    current_version: &str,
    candidate: &Candidate,
    egress_ok: impl Fn(&str) -> bool,
    checks: &[Vec<String>],
) -> Result<Installed, UpdateError> {
    let bytes = fetch_verified(current_version, candidate, egress_ok).await?;
    let marker = Marker {
        from: current_version.into(),
        to: candidate.version.clone(),
        installed_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        attempts: 0,
    };
    let previous = swap(binary, &bytes, &candidate.version, checks, || {
        marker.write(state_dir)
    })
    .inspect_err(|_| Marker::clear(state_dir))?;

    info!(from = current_version, to = %candidate.version, "release installed; restarting to apply");

    Ok(Installed {
        from: current_version.into(),
        to: candidate.version.clone(),
        previous_binary: previous,
    })
}

fn probe(staged: &Path, version: &str, checks: &[Vec<String>]) -> Result<(), UpdateError> {
    let refused = |why: String| {
        UpdateError::Refused(format!(
            "the new version does not work on this machine, so it was not installed: {why}"
        ))
    };
    let run = |args: &[String]| {
        let mut tries = 0;
        loop {
            let done = std::process::Command::new(staged)
                .args(args)
                .stdin(std::process::Stdio::null())
                .output();
            match done {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 40 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other.map_err(|e| refused(e.to_string())),
            }
        }
    };
    let out = run(&["version".to_string()])?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let said = text.split_whitespace().nth(1).unwrap_or_default();

    if !out.status.success() || !same_version(said, version) {
        return Err(refused(format!("it reports {said:?}, not {version}")));
    }
    for args in checks {
        let out = run(args)?;
        if !out.status.success() {
            let text = String::from_utf8_lossy(&out.stderr).into_owned();
            let why = text.lines().rfind(|l| !l.trim().is_empty());
            return Err(refused(
                why.unwrap_or("it stopped without saying why")
                    .chars()
                    .take(300)
                    .collect(),
            ));
        }
    }
    Ok(())
}

fn write_executable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }

    Ok(())
}

mod url {
    pub fn host(url: &str) -> Option<String> {
        let rest = url.strip_prefix("https://")?;
        let end = rest.find(['/', ':', '?']).unwrap_or(rest.len());
        let host = &rest[..end];
        (!host.is_empty()).then(|| host.to_string())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn extracts_hosts_from_https_urls_only() {
        assert_eq!(
            super::url::host("https://releases.imperiumpanel.com/v1.2.0/imperiumd-linux-amd64")
                .as_deref(),
            Some("releases.imperiumpanel.com")
        );
        assert_eq!(super::url::host("http://insecure/x"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_binary_that_runs_and_says_its_version_replaces_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("imperiumd");
        std::fs::write(&binary, b"old").unwrap();

        let good = b"#!/bin/sh\necho 'imperiumd v1.1.0 (abc, stable, linux-amd64)'\n";
        let previous = super::swap(&binary, good, "1.1.0", &[], || Ok(())).unwrap();
        assert_eq!(std::fs::read(&binary).unwrap(), good);
        assert_eq!(std::fs::read(previous).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn a_binary_that_does_not_run_or_lies_is_never_installed() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("imperiumd");
        std::fs::write(&binary, b"old").unwrap();

        for bad in [
            &b"not a program"[..],
            &b"#!/bin/sh\necho 'imperiumd v1.0.0 (abc)'\n"[..],
            &b"#!/bin/sh\necho 'imperiumd v1.1.0'\nexit 3\n"[..],
        ] {
            assert!(super::swap(&binary, bad, "1.1.0", &[], || Ok(())).is_err());
            assert_eq!(std::fs::read(&binary).unwrap(), b"old");
            assert!(!binary.with_extension("new").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_new_binary_has_to_accept_the_settings_on_this_machine() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("imperiumd");
        std::fs::write(&binary, b"old").unwrap();
        let picky = b"#!/bin/sh\n[ \"$1\" = version ] && { echo 'imperiumd v1.1.0 (a)'; exit 0; }\necho 'games.toml: unknown field' >&2\nexit 1\n";
        let checks = [vec!["games".to_string(), "check".to_string()]];
        let e = super::swap(&binary, picky, "1.1.0", &checks, || Ok(())).unwrap_err();
        assert!(e.to_string().contains("unknown field"), "{e}");
        assert_eq!(std::fs::read(&binary).unwrap(), b"old");
    }

    #[cfg(unix)]
    #[test]
    fn nothing_is_installed_when_the_way_back_can_not_be_saved() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("imperiumd");
        std::fs::write(&binary, b"old").unwrap();
        let good = b"#!/bin/sh\necho 'imperiumd v1.1.0 (abc)'\n";
        let full = || Err(std::io::Error::other("no space left"));
        assert!(super::swap(&binary, good, "1.1.0", &[], full).is_err());
        assert_eq!(std::fs::read(&binary).unwrap(), b"old");
        assert!(!binary.with_extension("new").exists());
    }
}
