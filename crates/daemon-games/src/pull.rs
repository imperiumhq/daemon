use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use sha2::{Digest, Sha256, Sha512};
use tokio::io::AsyncWriteExt;

use crate::files::VolumeFiles;
use crate::within::Spot;
use crate::{Error, Result};

pub const MAX_REDIRECTS: usize = 10;
pub const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const STALLED: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Clone)]
pub struct Expected {
    sha256: Option<Vec<u8>>,
    sha512: Option<Vec<u8>>,
}

fn digest(given: Option<&str>, name: &str, length: usize) -> Result<Option<Vec<u8>>> {
    let Some(text) = given.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    match hex::decode(text) {
        Ok(bytes) if bytes.len() == length => Ok(Some(bytes)),
        _ => Err(Error::Invalid(format!(
            "{name} must be {} hex characters",
            length * 2
        ))),
    }
}

impl Expected {
    pub fn new(sha256: Option<&str>, sha512: Option<&str>) -> Result<Self> {
        Ok(Expected {
            sha256: digest(sha256, "sha256", 32)?,
            sha512: digest(sha512, "sha512", 64)?,
        })
    }
}

struct Check {
    sha256: Option<(Vec<u8>, Sha256)>,
    sha512: Option<(Vec<u8>, Sha512)>,
}

impl Check {
    fn new(expected: Expected) -> Self {
        Check {
            sha256: expected.sha256.map(|want| (want, Sha256::new())),
            sha512: expected.sha512.map(|want| (want, Sha512::new())),
        }
    }

    fn update(&mut self, chunk: &[u8]) {
        if let Some((_, hash)) = &mut self.sha256 {
            hash.update(chunk);
        }
        if let Some((_, hash)) = &mut self.sha512 {
            hash.update(chunk);
        }
    }

    fn finish(self) -> Result<bool> {
        let verified = self.sha256.is_some() || self.sha512.is_some();
        if let Some((want, hash)) = self.sha256 {
            same("sha256", &want, &hash.finalize())?;
        }
        if let Some((want, hash)) = self.sha512 {
            same("sha512", &want, &hash.finalize())?;
        }
        Ok(verified)
    }
}

fn same(name: &str, want: &[u8], got: &[u8]) -> Result<()> {
    if want == got {
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "the download does not match its {name}: expected {}, got {}, so it was deleted",
        hex::encode(want),
        hex::encode(got)
    )))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pulled {
    pub path: String,
    pub bytes: u64,
    pub verified: bool,
}

struct Partial(Option<Spot>, u64, Option<crate::quota::Room>);

impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = path.remove_file();
            if let Some(room) = &self.2 {
                room.give(self.1);
            }
        }
    }
}

pub fn blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
                || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])
                || v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0
                || v4.octets()[0] == 198 && (18..20).contains(&v4.octets()[1])
                || v4.octets()[0] >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return blocked(IpAddr::V4(v4));
            }
            let w = v6.segments();
            let inside = match w {
                [0x64, 0xff9b, ..] | [0, 0, 0, 0, 0, 0, ..] => Some((w[6], w[7])),
                [0x2002, ..] => Some((w[1], w[2])),
                _ => None,
            };
            if let Some((a, b)) = inside {
                let bits = (u32::from(a) << 16) | u32::from(b);
                return blocked(IpAddr::V4(bits.into()));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xffc0) == 0xfec0
                || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0xdb8)
        }
    }
}

pub(crate) fn blocked_literal(url: &reqwest::Url) -> Option<IpAddr> {
    url.host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .filter(|ip| blocked(*ip))
}

pub(crate) const ONLY_PRIVATE: &str = "only points at private addresses";

pub(crate) struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_string();
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| !blocked(a.ip()))
                .collect();
            if found.is_empty() {
                return Err(format!("{host} {ONLY_PRIVATE}").into());
            }
            let addrs: Addrs = Box::new(found.into_iter());
            Ok(addrs)
        })
    }
}

fn client(allow_private: bool) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("imperiumd/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(30))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            if !allow_private && blocked_literal(attempt.url()).is_some() {
                return attempt.error("redirected to a private address");
            }
            attempt.follow()
        }));
    if !allow_private {
        builder = builder.dns_resolver(Arc::new(PublicOnly));
    }
    builder.build().map_err(|e| Error::Runtime(e.to_string()))
}

fn name_from(url: &reqwest::Url, header: Option<&str>) -> Option<String> {
    let from_header = header.and_then(|h| {
        h.split(';')
            .map(str::trim)
            .find_map(|part| part.strip_prefix("filename="))
            .map(|n| n.trim_matches('"').to_string())
    });
    let from_url = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    from_header
        .or(from_url)
        .map(|n| n.rsplit('/').next().unwrap_or_default().to_string())
        .filter(|n| !n.is_empty() && n != "." && n != "..")
}

pub async fn pull(
    files: &VolumeFiles,
    root: &str,
    url: &str,
    file_name: Option<&str>,
    expected: Expected,
    max_bytes: u64,
    allow_private: bool,
) -> Result<Pulled> {
    let limits = Limits {
        max_bytes,
        allow_private,
        overwrite: true,
    };
    pull_with(files, root, url, file_name, expected, limits).await
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_bytes: u64,
    pub allow_private: bool,
    pub overwrite: bool,
}

pub async fn pull_with(
    files: &VolumeFiles,
    root: &str,
    url: &str,
    file_name: Option<&str>,
    expected: Expected,
    limits: Limits,
) -> Result<Pulled> {
    let Limits {
        max_bytes,
        allow_private,
        overwrite,
    } = limits;
    let parsed = reqwest::Url::parse(url).map_err(|e| Error::Invalid(format!("bad url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::Invalid("only http and https can be pulled".into()));
    }
    if !allow_private && let Some(ip) = blocked_literal(&parsed) {
        return Err(Error::Invalid(format!("{ip} is a private address")));
    }
    files.writable()?;
    let dir = files.real_dir(root)?;
    let response = client(allow_private)?
        .get(parsed.clone())
        .send()
        .await
        .map_err(|e| Error::Runtime(format!("couldn't fetch {url}: {e}")))?;
    if !response.status().is_success() {
        return Err(Error::Runtime(format!(
            "{url} answered {}",
            response.status()
        )));
    }
    if response.content_length().is_some_and(|n| n > max_bytes) {
        return Err(Error::Invalid(format!(
            "{url} is over the {max_bytes} byte limit"
        )));
    }
    if let Some(room) = files.room() {
        room.fits(response.content_length().unwrap_or(0))?;
    }
    let header = response
        .headers()
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string);
    let name = match file_name {
        Some(n) if !n.trim().is_empty() => n.trim().to_string(),
        _ => name_from(response.url(), header.as_deref()).ok_or_else(|| {
            Error::Invalid("couldn't tell what to call the file; pass file_name".into())
        })?,
    };
    if name.contains('/') || name == ".." || name == "." || name.contains('\0') {
        return Err(Error::Invalid(format!("bad file name {name:?}")));
    }
    let target = dir.join(&name);
    let shown = files.inside(&target);
    let target = files.real_new(&shown)?;
    let spot = files.at(&target)?;
    let taken = || match !overwrite && spot.exists() {
        true => Err(Error::Conflict(format!("{shown} is there already"))),
        false => Ok(()),
    };
    taken()?;
    let partial = spot.beside(format!(".{}.pull", uuid::Uuid::new_v4()))?;
    let mut out = tokio::fs::File::from_std(partial.create(0o644)?);
    let mut cleanup = Partial(Some(partial), 0, files.room().cloned());
    let mut check = Check::new(expected);
    let mut total = 0u64;
    let mut body = response.bytes_stream();
    while let Some(chunk) = tokio::time::timeout(STALLED, body.next())
        .await
        .map_err(|_| Error::Runtime("download stopped: the other side went quiet".into()))?
    {
        let chunk = chunk.map_err(|e| Error::Runtime(format!("download stopped: {e}")))?;
        files.grow(chunk.len() as u64)?;
        cleanup.1 += chunk.len() as u64;
        total += chunk.len() as u64;
        if total > max_bytes {
            return Err(Error::Invalid(format!(
                "{url} is over the {max_bytes} byte limit"
            )));
        }
        check.update(&chunk);
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    let verified = check.finish()?;
    taken()?;
    let replaced = spot.bytes();
    if let Some(partial) = &cleanup.0 {
        partial.rename(&spot)?;
    }
    cleanup.0 = None;
    files.shrink(replaced);
    files.hand_over(&target);
    Ok(Pulled {
        path: shown,
        bytes: total,
        verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges_are_blocked() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.10",
            "172.16.5.4",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "0.1.2.3",
            "192.0.0.8",
            "198.18.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "::10.0.0.1",
            "fec0::1",
            "2001:db8::1",
        ] {
            assert!(blocked(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(!blocked(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn addresses_in_brackets_are_checked_too() {
        for url in [
            "http://[::1]:9000/x",
            "http://[fd00::1]/x",
            "http://127.0.0.1/x",
            "http://[::ffff:10.0.0.1]/x",
        ] {
            assert!(
                blocked_literal(&reqwest::Url::parse(url).unwrap()).is_some(),
                "{url}"
            );
        }
        for url in ["https://[2606:4700::1111]/x", "https://example.com/x"] {
            assert!(
                blocked_literal(&reqwest::Url::parse(url).unwrap()).is_none(),
                "{url}"
            );
        }
    }

    #[test]
    fn names_come_from_the_header_then_the_url() {
        let url = reqwest::Url::parse("https://example.com/files/paper-1.21.jar?x=1").unwrap();
        assert_eq!(name_from(&url, None).as_deref(), Some("paper-1.21.jar"));
        assert_eq!(
            name_from(&url, Some("attachment; filename=\"server.jar\"")).as_deref(),
            Some("server.jar")
        );
        assert_eq!(
            name_from(&url, Some("attachment; filename=\"../../etc/passwd\"")).as_deref(),
            Some("passwd")
        );
        let bare = reqwest::Url::parse("https://example.com/").unwrap();
        assert_eq!(name_from(&bare, None), None);
    }

    #[tokio::test]
    async fn private_urls_are_refused_before_connecting() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root);
        let err = pull(
            &files,
            "/",
            "http://127.0.0.1:1/x",
            None,
            Expected::default(),
            1024,
            false,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("private"), "{err}");
        assert!(
            pull(
                &files,
                "/",
                "file:///etc/passwd",
                None,
                Expected::default(),
                1024,
                false
            )
            .await
            .is_err()
        );
    }

    async fn serve(body: &'static [u8], promised: usize) -> String {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {promised}\r\nconnection: close\r\n\r\n"
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body).await;
            }
        });
        format!("http://{address}/mod.jar")
    }

    fn left(root: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_download_ends_in_the_folder_it_began_in() {
        use tokio::io::AsyncReadExt;

        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("vol");
        std::fs::create_dir_all(root.join("mods")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mod.jar", listener.local_addr().unwrap());
        let (volume, outside) = (root.clone(), base.join("outside"));
        let serving = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await;
            let head = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\n";
            socket.write_all(head).await.unwrap();
            while left(&volume.join("mods")).is_empty() {
                tokio::task::yield_now().await;
            }
            std::fs::rename(volume.join("mods"), volume.join("moved")).unwrap();
            std::os::unix::fs::symlink(outside, volume.join("mods")).unwrap();
            socket.write_all(b"mod").await.unwrap();
        });
        let files = VolumeFiles::new(root.clone());
        let none = Expected::default();
        pull(&files, "/mods", &url, None, none, 1024, true)
            .await
            .unwrap();
        serving.await.unwrap();
        assert_eq!(left(&root.join("moved")), ["mod.jar"]);
        assert!(left(&base.join("outside")).is_empty());
    }

    #[tokio::test]
    async fn digests_are_checked_and_reported_truthfully() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        let body = b"a small mod";
        let url = serve(body, body.len()).await;
        let sha256 = hex::encode(Sha256::digest(body));
        let sha512 = hex::encode(Sha512::digest(body));
        let get = |expected: Expected| pull(&files, "/", &url, None, expected, 1024, true);

        let plain = get(Expected::default()).await.unwrap();
        assert!(!plain.verified);
        assert_eq!(plain.bytes, 11);
        for (a, b) in [
            (Some(sha256.as_str()), None),
            (None, Some(sha512.as_str())),
            (Some(sha256.to_uppercase().as_str()), Some(sha512.as_str())),
        ] {
            let pulled = get(Expected::new(a, b).unwrap()).await.unwrap();
            assert!(pulled.verified);
            assert_eq!(pulled.path, "/mod.jar");
        }
        assert_eq!(left(&root), ["mod.jar"]);
    }

    #[tokio::test]
    async fn a_wrong_digest_deletes_the_download_and_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        let body = b"tampered";
        let url = serve(body, body.len()).await;
        let right = hex::encode(Sha256::digest(body));
        let wrong = "ab".repeat(64);
        for expected in [
            Expected::new(Some(&"cd".repeat(32)), None).unwrap(),
            Expected::new(Some(&right), Some(&wrong)).unwrap(),
        ] {
            let err = pull(&files, "/", &url, None, expected, 1024, true)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("does not match"), "{err}");
            assert!(left(&root).is_empty());
        }
        std::fs::write(root.join("mod.jar"), b"old").unwrap();
        let expected = Expected::new(None, Some(&wrong)).unwrap();
        assert!(
            pull(&files, "/", &url, None, expected, 1024, true)
                .await
                .is_err()
        );
        assert_eq!(left(&root), ["mod.jar"]);
        assert_eq!(std::fs::read(root.join("mod.jar")).unwrap(), b"old");
    }

    #[tokio::test]
    async fn a_file_that_is_there_can_be_kept() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        let url = serve(b"new", 3).await;
        std::fs::write(root.join("mod.jar"), b"old").unwrap();
        let mut limits = Limits {
            max_bytes: 1024,
            allow_private: true,
            overwrite: false,
        };
        let kept = pull_with(&files, "/", &url, None, Expected::default(), limits).await;
        assert!(matches!(kept, Err(Error::Conflict(_))));
        assert_eq!(std::fs::read(root.join("mod.jar")).unwrap(), b"old");
        assert_eq!(left(&root), ["mod.jar"]);
        limits.overwrite = true;
        pull_with(&files, "/", &url, None, Expected::default(), limits)
            .await
            .unwrap();
        assert_eq!(std::fs::read(root.join("mod.jar")).unwrap(), b"new");
    }

    #[tokio::test]
    async fn a_download_that_breaks_off_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        let url = serve(b"half", 100).await;
        assert!(
            pull(&files, "/", &url, None, Expected::default(), 1024, true)
                .await
                .is_err()
        );
        assert!(left(&root).is_empty());
    }

    #[test]
    fn digests_must_be_whole() {
        assert!(Expected::new(Some("abc"), None).is_err());
        assert!(Expected::new(Some(&"zz".repeat(32)), None).is_err());
        assert!(Expected::new(None, Some(&"ab".repeat(32))).is_err());
        assert!(Expected::new(Some(""), None).unwrap().sha256.is_none());
    }

    #[tokio::test]
    async fn pulls_a_public_file_through_redirects() {
        if std::env::var("IMPERIUM_LIVE_NET").is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        let pulled = pull(
            &files,
            "/",
            "https://github.com/pelican-eggs/games-standalone/raw/main/gta/fivem/server.cfg",
            None,
            Expected::default(),
            1024 * 1024,
            false,
        )
        .await
        .unwrap();
        assert_eq!(pulled.path, "/server.cfg");
        assert!(pulled.bytes > 100);
        assert!(root.join("server.cfg").exists());
    }
}
