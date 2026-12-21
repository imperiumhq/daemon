use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

pub const UNSIGNED: &str = "UNSIGNED-PAYLOAD";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Bucket {
    pub endpoint: String,
    #[serde(default = "default_region")]
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    #[serde(default)]
    pub path_style: bool,
    #[serde(default)]
    pub prefix: String,
}

fn default_region() -> String {
    "us-east-1".into()
}

fn encode(input: &str, slash: bool) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b'/' if slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac takes any key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

impl Bucket {
    fn base(&self) -> Result<(String, String)> {
        let endpoint = self.endpoint.trim_end_matches('/');
        let (scheme, host) = match endpoint.split_once("://") {
            Some((scheme, host)) => (scheme.to_string(), host.to_string()),
            None => ("https".to_string(), endpoint.to_string()),
        };
        if scheme != "https" && scheme != "http" {
            return Err(Error::Invalid(format!("bad endpoint {}", self.endpoint)));
        }
        let host = if self.path_style {
            host
        } else {
            format!("{}.{host}", self.bucket)
        };
        Ok((scheme, host))
    }

    pub fn key(&self, name: &str) -> String {
        let prefix = self.prefix.trim_matches('/');
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        }
    }

    fn path(&self, key: &str) -> String {
        if self.path_style {
            format!("/{}/{}", self.bucket, encode(key, true))
        } else {
            format!("/{}", encode(key, true))
        }
    }

    pub fn url(&self, key: &str) -> Result<String> {
        let (scheme, host) = self.base()?;
        Ok(format!("{scheme}://{host}{}", self.path(key)))
    }

    pub fn sign(&self, method: &str, key: &str, stamp: &str) -> Result<Vec<(String, String)>> {
        let (_, host) = self.base()?;
        let date = &stamp[..8];
        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{UNSIGNED}\nx-amz-date:{stamp}\n");
        let signed = "host;x-amz-content-sha256;x-amz-date";
        let request = format!(
            "{method}\n{}\n\n{canonical_headers}\n{signed}\n{UNSIGNED}",
            self.path(key)
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hex::encode(Sha256::digest(request.as_bytes()))
        );
        let k = hmac(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date.as_bytes(),
        );
        let k = hmac(&k, self.region.as_bytes());
        let k = hmac(&k, b"s3");
        let k = hmac(&k, b"aws4_request");
        let signature = hex::encode(hmac(&k, to_sign.as_bytes()));
        Ok(vec![
            ("x-amz-date".into(), stamp.into()),
            ("x-amz-content-sha256".into(), UNSIGNED.into()),
            (
                "authorization".into(),
                format!(
                    "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
                    self.access_key
                ),
            ),
        ])
    }

    fn client() -> Result<reqwest::Client> {
        reqwest::Client::builder()
            .user_agent(concat!("imperiumd/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| Error::Runtime(e.to_string()))
    }

    fn request(&self, method: reqwest::Method, key: &str) -> Result<reqwest::RequestBuilder> {
        let stamp = stamp();
        let mut req = Self::client()?.request(method.clone(), self.url(key)?);
        for (name, value) in self.sign(method.as_str(), key, &stamp)? {
            req = req.header(name, value);
        }
        Ok(req)
    }

    async fn check(response: reqwest::Response, what: &str) -> Result<reqwest::Response> {
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        Err(Error::Runtime(format!(
            "storage answered {status} to {what}: {}",
            body.chars().take(300).collect::<String>()
        )))
    }

    pub async fn put(&self, key: &str, file: &Path) -> Result<u64> {
        let path = file.to_path_buf();
        let md5 = tokio::task::spawn_blocking(move || crate::upload::digest(&path, u64::MAX))
            .await
            .map_err(|e| Error::Runtime(e.to_string()))??
            .parts
            .into_iter()
            .next()
            .unwrap_or_default();
        let handle = tokio::fs::File::open(file).await?;
        let len = handle.metadata().await?.len();
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(handle));
        let response = self
            .request(reqwest::Method::PUT, key)?
            .header(reqwest::header::CONTENT_LENGTH, len)
            .header("content-md5", crate::upload::base64_of(&md5))
            .body(body)
            .send()
            .await
            .map_err(|e| Error::Runtime(format!("upload failed: {e}")))?;
        Self::check(response, "the upload").await?;
        Ok(len)
    }

    pub async fn get(&self, key: &str, out: &Path) -> Result<u64> {
        let response = self
            .request(reqwest::Method::GET, key)?
            .send()
            .await
            .map_err(|e| Error::Runtime(format!("download failed: {e}")))?;
        let response = Self::check(response, "the download").await?;
        let mut file = tokio::fs::File::create(out).await?;
        let mut body = response.bytes_stream();
        let mut total = 0u64;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| Error::Runtime(format!("download stopped: {e}")))?;
            total += chunk.len() as u64;
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok(total)
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        let response = self
            .request(reqwest::Method::DELETE, key)?
            .send()
            .await
            .map_err(|e| Error::Runtime(format!("delete failed: {e}")))?;
        Self::check(response, "the delete").await?;
        Ok(())
    }
}

pub fn stamp() -> String {
    let now = time::OffsetDateTime::now_utc();
    now.format(&time::macros::format_description!(
        "[year][month][day]T[hour][minute][second]Z"
    ))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bucket(path_style: bool) -> Bucket {
        Bucket {
            endpoint: "s3.example.test".into(),
            region: "eu-west-1".into(),
            bucket: "games".into(),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
            path_style,
            prefix: "/nodes/one/".into(),
        }
    }

    #[test]
    fn keys_and_urls() {
        let b = bucket(false);
        assert_eq!(b.key("a b.tar.zst"), "nodes/one/a b.tar.zst");
        assert_eq!(
            b.url(&b.key("a b.tar.zst")).unwrap(),
            "https://games.s3.example.test/nodes/one/a%20b.tar.zst"
        );
        let mut p = bucket(true);
        p.endpoint = "http://127.0.0.1:9000/".into();
        assert_eq!(p.url("x").unwrap(), "http://127.0.0.1:9000/games/x");
        p.endpoint = "ftp://x".into();
        assert!(p.url("x").is_err());
    }

    #[test]
    fn signatures_are_stable_and_scoped() {
        let b = bucket(true);
        let one = b.sign("PUT", "k", "20261219T230000Z").unwrap();
        let two = b.sign("PUT", "k", "20261219T230000Z").unwrap();
        assert_eq!(one, two);
        assert!(
            one[2]
                .1
                .contains("Credential=AKID/20261219/eu-west-1/s3/aws4_request")
        );
        assert_ne!(one, b.sign("GET", "k", "20261219T230000Z").unwrap());
        assert_eq!(stamp().len(), 16);
    }
}
