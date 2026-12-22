use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::io::AsyncWriteExt;

use crate::files::VolumeFiles;
use crate::{Error, Result};

pub const MAX_REDIRECTS: usize = 10;
pub const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;

pub fn blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])
                || v4.octets()[0] >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return blocked(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_string();
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| !blocked(a.ip()))
                .collect();
            if found.is_empty() {
                return Err(format!("{host} only points at private addresses").into());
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
            if !allow_private
                && let Some(ip) = attempt
                    .url()
                    .host_str()
                    .and_then(|h| h.parse::<IpAddr>().ok())
                && blocked(ip)
            {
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
    max_bytes: u64,
    allow_private: bool,
) -> Result<(String, u64)> {
    let parsed = reqwest::Url::parse(url).map_err(|e| Error::Invalid(format!("bad url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::Invalid("only http and https can be pulled".into()));
    }
    if !allow_private
        && let Some(ip) = parsed
            .host_str()
            .and_then(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        && blocked(ip)
    {
        return Err(Error::Invalid(format!("{ip} is a private address")));
    }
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
    let partial = dir.join(format!(".{name}.pull"));
    let mut out = tokio::fs::File::from_std(crate::fileops::fresh(&partial)?);
    let mut total = 0u64;
    let mut body = response.bytes_stream();
    let copied: Result<()> = async {
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| Error::Runtime(format!("download stopped: {e}")))?;
            total += chunk.len() as u64;
            if total > max_bytes {
                return Err(Error::Invalid(format!(
                    "{url} is over the {max_bytes} byte limit"
                )));
            }
            out.write_all(&chunk).await?;
        }
        out.flush().await?;
        Ok(())
    }
    .await;
    if let Err(e) = copied {
        let _ = tokio::fs::remove_file(&partial).await;
        return Err(e);
    }
    tokio::fs::rename(&partial, &target).await?;
    Ok((shown, total))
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
        ] {
            assert!(blocked(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(!blocked(ip.parse().unwrap()), "{ip}");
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
        let err = pull(&files, "/", "http://127.0.0.1:1/x", None, 1024, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("private"), "{err}");
        assert!(
            pull(&files, "/", "file:///etc/passwd", None, 1024, false)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn pulls_a_public_file_through_redirects() {
        if std::env::var("IMPERIUM_LIVE_NET").is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let files = VolumeFiles::new(root.clone());
        let (name, bytes) = pull(
            &files,
            "/",
            "https://github.com/pelican-eggs/games-standalone/raw/main/gta/fivem/server.cfg",
            None,
            1024 * 1024,
            false,
        )
        .await
        .unwrap();
        assert_eq!(name, "/server.cfg");
        assert!(bytes > 100);
        assert!(root.join("server.cfg").exists());
    }
}
