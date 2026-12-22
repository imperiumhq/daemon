use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use futures_util::{FutureExt, StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::{Error, Result};

pub const MAX_PARTS: usize = 10_000;
pub const PARTS_AT_ONCE: usize = 3;
pub const UPLOADS_AT_ONCE: usize = 2;
pub const TRIES: u32 = 7;
pub const STALL: Duration = Duration::from_secs(60);
pub const KEEP: Duration = Duration::from_secs(24 * 60 * 60);
const PRIVATE: &str = "private";

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Fault {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub region: String,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(f, "storage answered {status}")?,
            None => write!(f, "{}", self.kind)?,
        }
        if !self.code.is_empty() {
            write!(f, " {}", self.code)?;
        }
        if !self.message.is_empty() {
            write!(f, ": {}", self.message)?;
        }
        Ok(())
    }
}

fn tag(xml: &str, name: &str) -> String {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    xml.split_once(&open)
        .and_then(|(_, rest)| rest.split_once(&close))
        .map(|(inside, _)| inside.chars().take(300).collect())
        .unwrap_or_default()
}

impl Fault {
    fn plain(kind: &'static str, message: impl Into<String>) -> Self {
        Fault {
            kind,
            message: message.into(),
            ..Fault::default()
        }
    }

    fn request(e: reqwest::Error) -> Self {
        let timeout = e.is_timeout();
        let e = e.without_url();
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(inner) = source {
            text = format!("{text}: {inner}");
            source = inner.source();
        }
        let lower = text.to_ascii_lowercase();
        let kind = if lower.contains(crate::pull::ONLY_PRIVATE) {
            PRIVATE
        } else if timeout {
            "timeout"
        } else if lower.contains("dns") || lower.contains("lookup address") {
            "dns"
        } else if lower.contains("certificate") || lower.contains("tls") {
            "tls"
        } else if lower.contains("refused") {
            "refused"
        } else {
            "network"
        };
        Fault::plain(kind, text.chars().take(300).collect::<String>())
    }

    pub fn answer(status: u16, body: &str, region: &str) -> Self {
        let named = tag(body, "Region");
        Fault {
            kind: "http",
            status: Some(status),
            code: tag(body, "Code"),
            message: tag(body, "Message"),
            region: if named.is_empty() {
                region.chars().take(100).collect()
            } else {
                named
            },
        }
    }

    pub fn passing(&self) -> bool {
        match self.status {
            Some(status) => {
                status >= 500 || matches!(status, 408 | 429) || self.code == "RequestTimeout"
            }
            None => !matches!(self.kind, "file" | PRIVATE),
        }
    }
}

impl From<std::io::Error> for Fault {
    fn from(e: std::io::Error) -> Self {
        Fault::plain("file", e.to_string())
    }
}

async fn refused(response: reqwest::Response) -> Fault {
    let status = response.status().as_u16();
    let region = response
        .headers()
        .get("x-amz-bucket-region")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = tokio::time::timeout(Duration::from_secs(10), response.text())
        .await
        .ok()
        .and_then(|b| b.ok())
        .unwrap_or_default();
    Fault::answer(status, &body, &region)
}

fn client(private: Option<bool>) -> std::result::Result<reqwest::Client, Fault> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("imperiumd/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none());
    if private == Some(false) {
        builder = builder
            .no_proxy()
            .dns_resolver(Arc::new(crate::pull::PublicOnly));
    }
    builder.build().map_err(Fault::request)
}

fn client_for<'a>(
    private: Option<bool>,
    links: impl IntoIterator<Item = &'a str>,
) -> std::result::Result<reqwest::Client, Fault> {
    if private == Some(false) {
        for link in links {
            let url = reqwest::Url::parse(link)
                .map_err(|_| Fault::plain("network", "that storage link is not an address"))?;
            if let Some(ip) = crate::pull::blocked_literal(&url) {
                return Err(Fault::plain(PRIVATE, format!("{ip} is a private address")));
            }
        }
    }
    client(private)
}

pub fn web(url: &str) -> Result<()> {
    match reqwest::Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => Ok(()),
        _ => Err(Error::Invalid("storage links must be http or https".into())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests {
    pub bytes: u64,
    pub sha256: String,
    pub parts: Vec<String>,
}

pub fn digest(path: &Path, part_size: u64) -> std::io::Result<Digests> {
    let mut file = std::fs::File::open(path)?;
    let mut whole = Sha256::new();
    let mut part = md5::Context::new();
    let mut parts = Vec::new();
    let (mut bytes, mut inside) = (0u64, 0u64);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let want = (part_size - inside).min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        whole.update(&buf[..n]);
        part.consume(&buf[..n]);
        bytes += n as u64;
        inside += n as u64;
        if inside == part_size {
            let done = std::mem::replace(&mut part, md5::Context::new());
            parts.push(hex::encode(done.finalize().0));
            inside = 0;
        }
    }
    if inside > 0 || parts.is_empty() {
        parts.push(hex::encode(part.finalize().0));
    }
    Ok(Digests {
        bytes,
        sha256: hex::encode(whole.finalize()),
        parts,
    })
}

pub fn base64_of(hexed: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(hex::decode(hexed).unwrap_or_default())
}

#[derive(Debug, Clone, Deserialize)]
pub struct Part {
    pub number: u32,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Sent {
    pub number: u32,
    pub etag: String,
}

#[derive(Debug, Clone, Default)]
pub struct Meter {
    total: Arc<AtomicU64>,
}

impl Meter {
    fn add(&self, n: u64) {
        self.total.fetch_add(n, Ordering::Relaxed);
    }

    fn take_back(&self, n: u64) {
        self.total.fetch_sub(n, Ordering::Relaxed);
    }

    pub fn read(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

async fn stalled(moved: &AtomicU64, limit: Duration) {
    let mut last = moved.load(Ordering::Relaxed);
    let mut since = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(1).min(limit)).await;
        let now = moved.load(Ordering::Relaxed);
        if now != last {
            last = now;
            since = Instant::now();
        } else if since.elapsed() >= limit {
            return;
        }
    }
}

struct Piece<'a> {
    file: &'a Path,
    offset: u64,
    length: u64,
    md5: &'a str,
}

async fn put_once(
    client: &reqwest::Client,
    url: &str,
    piece: &Piece<'_>,
    meter: &Meter,
) -> std::result::Result<String, Fault> {
    let mut file = tokio::fs::File::open(piece.file).await?;
    file.seek(std::io::SeekFrom::Start(piece.offset)).await?;
    let moved = Arc::new(AtomicU64::new(0));
    let (count, shown) = (Arc::clone(&moved), meter.clone());
    let body = tokio_util::io::ReaderStream::with_capacity(file.take(piece.length), 128 * 1024)
        .inspect_ok(move |chunk| {
            count.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            shown.add(chunk.len() as u64);
        });
    let request = client
        .put(url)
        .header(reqwest::header::CONTENT_LENGTH, piece.length)
        .header("content-md5", base64_of(piece.md5))
        .body(reqwest::Body::wrap_stream(body))
        .send();
    let sent = tokio::select! {
        answer = request => match answer {
            Ok(r) if r.status().is_success() => r
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .ok_or_else(|| Fault::plain("network", "storage gave no ETag for a part")),
            Ok(r) => Err(refused(r).await),
            Err(e) => Err(Fault::request(e)),
        },
        _ = stalled(&moved, STALL) => Err(Fault::plain("timeout", "the upload stopped moving")),
    };
    if sent.is_err() {
        meter.take_back(moved.load(Ordering::Relaxed));
    }
    sent
}

fn pause(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(5)).min(30))
}

async fn put_part(
    client: &reqwest::Client,
    url: &str,
    piece: Piece<'_>,
    meter: &Meter,
) -> std::result::Result<String, Fault> {
    let mut attempt = 0;
    loop {
        match put_once(client, url, &piece, meter).await {
            Ok(etag) => return Ok(etag),
            Err(fault) if fault.passing() && attempt + 1 < TRIES => {
                tokio::time::sleep(pause(attempt)).await;
                attempt += 1;
            }
            Err(fault) => return Err(fault),
        }
    }
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub md5: Vec<String>,
    pub parts: Vec<Sent>,
    pub fault: Option<Fault>,
}

pub async fn send_parts(
    file: PathBuf,
    sha256: String,
    part_size: u64,
    parts: Vec<Part>,
    private: Option<bool>,
    meter: Meter,
) -> Outcome {
    let mut out = Outcome::default();
    let path = file.clone();
    let digests = match tokio::task::spawn_blocking(move || digest(&path, part_size)).await {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            out.fault = Some(e.into());
            return out;
        }
        Err(e) => {
            out.fault = Some(Fault::plain("file", e.to_string()));
            return out;
        }
    };
    if !sha256.is_empty() && digests.sha256 != sha256 {
        out.fault = Some(Fault {
            kind: "file",
            code: "Damaged".into(),
            message: "the copy on this node no longer matches its checksum".into(),
            ..Fault::default()
        });
        return out;
    }
    let count = digests.parts.len();
    if parts
        .iter()
        .any(|p| p.number == 0 || p.number as usize > count)
    {
        out.fault = Some(Fault::plain("file", "the parts don't fit the backup"));
        return out;
    }
    out.md5 = digests.parts.clone();
    let asked: u64 = parts
        .iter()
        .map(|p| part_size.min(digests.bytes - (p.number as u64 - 1) * part_size))
        .sum();
    meter.add(digests.bytes - asked);
    let client = match client_for(private, parts.iter().map(|p| p.url.as_str())) {
        Ok(c) => c,
        Err(fault) => {
            out.fault = Some(fault);
            return out;
        }
    };
    let (client, file, meter, digests) = (&client, &file, &meter, &digests);
    let mut work = futures_util::stream::iter(parts.into_iter().map(|part| async move {
        let offset = (part.number as u64 - 1) * part_size;
        let piece = Piece {
            file,
            offset,
            length: part_size.min(digests.bytes - offset),
            md5: &digests.parts[part.number as usize - 1],
        };
        let etag = put_part(client, &part.url, piece, meter).await?;
        Ok::<_, Fault>(Sent {
            number: part.number,
            etag,
        })
    }))
    .buffer_unordered(PARTS_AT_ONCE);
    while let Some(done) = work.next().await {
        match done {
            Ok(sent) => out.parts.push(sent),
            Err(fault) => {
                out.fault = Some(fault);
                break;
            }
        }
    }
    out.parts.sort_by_key(|p| p.number);
    out
}

pub async fn download(
    url: &str,
    out: &Path,
    bytes: u64,
    private: Option<bool>,
) -> std::result::Result<(), Fault> {
    let client = client_for(private, [url])?;
    let mut attempt = 0;
    loop {
        let before = std::fs::metadata(out).map(|m| m.len()).unwrap_or(0);
        match fetch(&client, url, out, bytes).await {
            Ok(()) => return Ok(()),
            Err(fault) => {
                let now = std::fs::metadata(out).map(|m| m.len()).unwrap_or(0);
                if now > before {
                    attempt = 0;
                }
                if !fault.passing() || attempt + 1 >= TRIES {
                    return Err(fault);
                }
                tokio::time::sleep(pause(attempt)).await;
                attempt += 1;
            }
        }
    }
}

async fn fetch(
    client: &reqwest::Client,
    url: &str,
    out: &Path,
    bytes: u64,
) -> std::result::Result<(), Fault> {
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .await?;
    let mut have = file.metadata().await?.len();
    if have > bytes {
        file.set_len(0).await?;
        have = 0;
    }
    if have == bytes && bytes > 0 {
        return Ok(());
    }
    let mut request = client.get(url);
    if have > 0 {
        request = request.header(reqwest::header::RANGE, format!("bytes={have}-"));
    }
    let slow = || Fault::plain("timeout", "the download stopped moving");
    let response = tokio::time::timeout(STALL, request.send())
        .await
        .map_err(|_| slow())?
        .map_err(Fault::request)?;
    if !response.status().is_success() {
        return Err(refused(response).await);
    }
    if have > 0 && response.status().as_u16() != 206 {
        file.set_len(0).await?;
        have = 0;
    }
    let mut body = response.bytes_stream();
    while let Some(chunk) = tokio::time::timeout(STALL, body.next())
        .await
        .map_err(|_| slow())?
    {
        let chunk = chunk.map_err(Fault::request)?;
        have += chunk.len() as u64;
        if have > bytes {
            return Err(Fault::plain(
                "file",
                "storage sent more than the backup holds",
            ));
        }
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    if have < bytes {
        return Err(Fault::plain("network", "the download ended early"));
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
pub struct Probe {
    pub put: String,
    pub get: String,
    pub delete: String,
    #[serde(default)]
    pub private: Option<bool>,
}

pub async fn probe(links: Probe) -> Value {
    let mut steps = Vec::new();
    let note = Uuid::new_v4().to_string();
    let all = [&links.put, &links.get, &links.delete].map(String::as_str);
    let client = match client_for(links.private, all) {
        Ok(c) => c,
        Err(fault) => {
            return json!({"now": crate::crash::now(), "steps": [{"step": "write", "ok": false, "fault": fault}]});
        }
    };
    let limit = Duration::from_secs(20);
    for (step, request) in [
        (
            "write",
            client
                .put(&links.put)
                .header(
                    "content-md5",
                    base64_of(&hex::encode(md5::compute(&note).0)),
                )
                .body(note.clone()),
        ),
        ("read", client.get(&links.get)),
        ("delete", client.delete(&links.delete)),
    ] {
        let mut date = None;
        let done = match request.timeout(limit).send().await {
            Ok(r) => {
                date = r
                    .headers()
                    .get(reqwest::header::DATE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if !r.status().is_success() {
                    Err(refused(r).await)
                } else if step == "read" {
                    match r.text().await {
                        Ok(text) if text == note => Ok(()),
                        Ok(_) => Err(Fault {
                            kind: "http",
                            code: "WrongContent".into(),
                            message: "storage gave back something else".into(),
                            ..Fault::default()
                        }),
                        Err(e) => Err(Fault::request(e)),
                    }
                } else {
                    Ok(())
                }
            }
            Err(e) => Err(Fault::request(e)),
        };
        let failed = done.is_err();
        steps.push(json!({"step": step, "ok": !failed, "fault": done.err(), "date": date}));
        if failed && step == "write" {
            break;
        }
    }
    json!({"now": crate::crash::now(), "steps": steps})
}

struct Slot {
    total: u64,
    meter: Meter,
    outcome: Option<(Instant, Outcome)>,
    abort: Option<AbortHandle>,
}

#[derive(Clone)]
pub struct Uploads {
    all: Arc<Mutex<HashMap<(Uuid, String), Slot>>>,
    gate: Arc<Semaphore>,
}

impl Default for Uploads {
    fn default() -> Self {
        Uploads {
            all: Default::default(),
            gate: Arc::new(Semaphore::new(UPLOADS_AT_ONCE)),
        }
    }
}

fn view(slot: &Slot) -> Value {
    let sent = slot.meter.read().min(slot.total);
    match &slot.outcome {
        None => json!({"state": "running", "bytes": slot.total, "sent": sent}),
        Some((_, o)) => json!({
            "state": if o.fault.is_some() { "failed" } else { "done" },
            "bytes": slot.total,
            "sent": sent,
            "md5": o.md5,
            "parts": o.parts,
            "fault": o.fault,
        }),
    }
}

impl Uploads {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(Uuid, String), Slot>> {
        self.all.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn start<F>(
        &self,
        server: Uuid,
        id: &str,
        total: u64,
        work: impl FnOnce(Meter) -> F,
    ) -> Value
    where
        F: Future<Output = Outcome> + Send + 'static,
    {
        let key = (server, id.to_string());
        let mut all = self.lock();
        all.retain(|_, s| s.outcome.as_ref().is_none_or(|(at, _)| at.elapsed() < KEEP));
        if let Some(slot) = all.get(&key).filter(|s| s.outcome.is_none()) {
            return view(slot);
        }
        let meter = Meter::default();
        let job = work(meter.clone());
        let mut slot = Slot {
            total,
            meter,
            outcome: None,
            abort: None,
        };
        let shown = view(&slot);
        let (me, mine) = (self.clone(), key.clone());
        let handle = tokio::spawn(async move {
            let outcome = match me.gate.acquire().await {
                Ok(_permit) => std::panic::AssertUnwindSafe(job)
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|_| Outcome {
                        fault: Some(Fault::plain("file", "the upload stopped unexpectedly")),
                        ..Outcome::default()
                    }),
                Err(e) => Outcome {
                    fault: Some(Fault::plain("file", e.to_string())),
                    ..Outcome::default()
                },
            };
            if let Some(slot) = me.lock().get_mut(&mine) {
                slot.outcome = Some((Instant::now(), outcome));
            }
        });
        slot.abort = Some(handle.abort_handle());
        all.insert(key, slot);
        shown
    }

    pub fn get(&self, server: Uuid, id: &str) -> Option<Value> {
        self.lock().get(&(server, id.to_string())).map(view)
    }

    pub fn running(&self) -> bool {
        self.lock().values().any(|s| s.outcome.is_none())
    }

    pub fn cancel(&self, server: Uuid, id: &str) {
        if let Some(slot) = self.lock().remove(&(server, id.to_string()))
            && let Some(abort) = slot.abort
        {
            abort.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::Router;
    use axum::extract::{Path as Route, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, put};

    type Seen = Arc<Mutex<HashMap<u32, (u32, usize)>>>;

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        base
    }

    async fn part(
        State(seen): State<Seen>,
        Route(number): Route<u32>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> (StatusCode, HeaderMap, String) {
        let tries = {
            let mut all = seen.lock().unwrap();
            let entry = all.entry(number).or_default();
            *entry = (entry.0 + 1, body.len());
            entry.0
        };
        let md5 = hex::encode(md5::compute(&body).0);
        assert_eq!(headers["content-md5"], base64_of(&md5));
        let mut out = HeaderMap::new();
        if number == 2 && tries == 1 {
            return (StatusCode::SERVICE_UNAVAILABLE, out, String::new());
        }
        if number == 9 {
            let xml = "<Error><Code>AccessDenied</Code><Message>no</Message></Error>";
            return (StatusCode::FORBIDDEN, out, xml.into());
        }
        out.insert("etag", format!("\"{md5}\"").parse().unwrap());
        (StatusCode::OK, out, String::new())
    }

    fn parts(base: &str, numbers: impl IntoIterator<Item = u32>) -> Vec<Part> {
        numbers
            .into_iter()
            .map(|number| Part {
                number,
                url: format!("{base}/{number}"),
            })
            .collect()
    }

    #[test]
    fn digests_cover_the_whole_file_and_each_part() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a");
        std::fs::write(&file, vec![7u8; 2500]).unwrap();
        let d = digest(&file, 1000).unwrap();
        assert_eq!(d.bytes, 2500);
        assert_eq!(d.sha256, crate::pack::sha256(&file).unwrap());
        assert_eq!(d.parts.len(), 3);
        assert_eq!(d.parts[0], d.parts[1]);
        assert_eq!(d.parts[2], hex::encode(md5::compute([7u8; 500]).0));
        std::fs::write(&file, b"").unwrap();
        assert_eq!(digest(&file, 1000).unwrap().parts.len(), 1);
    }

    #[tokio::test]
    async fn parts_are_retried_and_refusals_stop_at_once() {
        let seen = Seen::default();
        let base = serve(
            Router::new()
                .route("/{number}", put(part))
                .with_state(Arc::clone(&seen)),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a");
        std::fs::write(&file, vec![1u8; 9500]).unwrap();
        let sha = crate::pack::sha256(&file).unwrap();
        let meter = Meter::default();
        let out = send_parts(
            file.clone(),
            sha.clone(),
            1000,
            parts(&base, [2, 3, 10]),
            Some(true),
            meter.clone(),
        )
        .await;
        assert_eq!(out.fault, None);
        assert_eq!(
            out.parts.iter().map(|p| p.number).collect::<Vec<_>>(),
            [2, 3, 10]
        );
        assert_eq!(out.parts[0].etag, format!("\"{}\"", out.md5[1]));
        assert_eq!(meter.read(), 9500);
        assert_eq!(seen.lock().unwrap()[&2], (2, 1000));
        assert_eq!(seen.lock().unwrap()[&10], (1, 500));

        let out = send_parts(
            file.clone(),
            sha,
            1000,
            parts(&base, [9]),
            None,
            Meter::default(),
        )
        .await;
        let fault = out.fault.unwrap();
        assert_eq!(
            (fault.status, fault.code.as_str()),
            (Some(403), "AccessDenied")
        );
        assert_eq!(seen.lock().unwrap()[&9].0, 1);

        let out = send_parts(file, "0".repeat(64), 1000, vec![], None, Meter::default()).await;
        assert_eq!(out.fault.unwrap().code, "Damaged");
    }

    #[tokio::test]
    async fn downloads_carry_on_where_they_were_cut() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/x?sig=hidden", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut asked = Vec::new();
            for answer in [
                "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n01234",
                "HTTP/1.1 206 Partial Content\r\ncontent-length: 5\r\n\r\n56789",
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap();
                asked.push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                socket.write_all(answer.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
            asked
        });
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("got");
        download(&url, &out, 10, None).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"0123456789");
        let asked = server.await.unwrap();
        assert!(!asked[0].contains("range:"));
        assert!(asked[1].contains("range: bytes=5-"));
    }

    #[tokio::test]
    async fn faults_never_carry_the_link() {
        let fault = Fault::request(
            client(None)
                .unwrap()
                .get("http://127.0.0.1:1/x?X-Amz-Signature=hidden")
                .send()
                .await
                .unwrap_err(),
        );
        assert_eq!(fault.kind, "refused");
        assert!(!format!("{fault} {fault:?}").contains("hidden"));
        let parsed = Fault::answer(
            400,
            "<Error><Code>AuthorizationHeaderMalformed</Code><Message>wrong</Message><Region>eu-west-1</Region></Error>",
            "",
        );
        assert_eq!(parsed.region, "eu-west-1");
        assert!(!parsed.passing());
    }

    #[tokio::test]
    async fn a_probe_writes_reads_and_deletes() {
        let kept: Arc<Mutex<String>> = Default::default();
        let (a, b) = (Arc::clone(&kept), Arc::clone(&kept));
        let base = serve(
            Router::new()
                .route(
                    "/x",
                    put(move |body: String| async move {
                        *a.lock().unwrap() = body;
                    })
                    .get(move || async move { b.lock().unwrap().clone() })
                    .delete(|| async { StatusCode::FORBIDDEN }),
                )
                .route("/other", get(|| async { "other" })),
        )
        .await;
        let link = format!("{base}/x");
        let report = probe(Probe {
            put: link.clone(),
            get: link.clone(),
            delete: link.clone(),
            private: Some(true),
        })
        .await;
        let ok: Vec<bool> = report["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["ok"].as_bool().unwrap())
            .collect();
        assert_eq!(ok, [true, true, false]);
        let report = probe(Probe {
            put: link.clone(),
            get: format!("{base}/other"),
            delete: link,
            private: None,
        })
        .await;
        assert_eq!(report["steps"][1]["fault"]["code"], "WrongContent");
    }

    #[tokio::test]
    async fn storage_that_is_not_marked_private_is_never_reached_on_a_private_address() {
        let hits = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&hits);
        let base = serve(Router::new().fallback(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            async { "note" }
        }))
        .await;
        let port = base.rsplit(':').next().unwrap().to_string();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a");
        std::fs::write(&file, b"backup").unwrap();
        for host in [
            "127.0.0.1",
            "2130706433",
            "0x7f.1",
            "[::ffff:127.0.0.1]",
            "localhost",
            "169.254.169.254",
            "10.0.0.8",
            "[fd00::8]",
        ] {
            let link = format!("http://{host}:{port}/x");
            let got = dir.path().join("got");
            let fault = download(&link, &got, 4, Some(false)).await.unwrap_err();
            assert_eq!(fault.kind, PRIVATE, "{host}: {fault:?}");
            assert!(!fault.passing());
            let parts = vec![Part {
                number: 1,
                url: link.clone(),
            }];
            let sent = send_parts(
                file.clone(),
                String::new(),
                1000,
                parts,
                Some(false),
                Meter::default(),
            )
            .await;
            assert_eq!(sent.fault.unwrap().kind, PRIVATE, "{host}");
            let report = probe(Probe {
                put: link.clone(),
                get: link.clone(),
                delete: link,
                private: Some(false),
            })
            .await;
            assert_eq!(report["steps"][0]["fault"]["kind"], PRIVATE, "{host}");
        }
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        for (name, private) in [("marked", Some(true)), ("older-panel", None)] {
            let got = dir.path().join(name);
            download(&format!("{base}/x"), &got, 4, private)
                .await
                .unwrap();
            assert_eq!(std::fs::read(got).unwrap(), b"note");
        }
    }

    #[test]
    fn an_older_panel_does_not_say_whether_storage_is_private() {
        let old = json!({"put": "a", "get": "b", "delete": "c"});
        assert_eq!(serde_json::from_value::<Probe>(old).unwrap().private, None);
        let new = json!({"put": "a", "get": "b", "delete": "c", "private": false});
        let new = serde_json::from_value::<Probe>(new).unwrap();
        assert_eq!(new.private, Some(false));
    }

    #[tokio::test]
    async fn uploads_can_be_followed_and_cancelled() {
        let uploads = Uploads::default();
        let server = Uuid::new_v4();
        uploads.start(server, "a", 10, |meter| async move {
            meter.add(10);
            Outcome::default()
        });
        for _ in 0..100 {
            if uploads.get(server, "a").unwrap()["state"] != "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(uploads.get(server, "a").unwrap()["state"], "done");
        uploads.start(server, "b", 10, |_| async { panic!("boom") });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(uploads.get(server, "b").unwrap()["state"], "failed");
        uploads.start(server, "c", 10, |_| std::future::pending());
        assert_eq!(uploads.get(server, "c").unwrap()["state"], "running");
        uploads.cancel(server, "c");
        assert!(uploads.get(server, "c").is_none());
    }
}
