use std::net::SocketAddr;
use std::path::Path;

use axum::Extension;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::door::Door;
use super::queue::{Limits, Queue};
use super::*;

const OLD: &str = "the-key-from-the-pairing-0123456789";
const NEW: &str = "the-key-the-panel-made-later-0123456789";
const CONF: &str = "# paired\nPANEL_URL=http://203.0.113.9\nNODE_UUID=x\n";
const REMOTE: Peer = Peer {
    address: SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7)),
        40_000,
    ),
    tls: false,
};

struct Lab {
    dir: tempfile::TempDir,
    channel: Channel,
    address: SocketAddr,
    fingerprint: String,
    pem: String,
}

fn channel(dir: &Path, conf: Option<&str>) -> Channel {
    let files = Files {
        key: Some(dir.join("games.token")),
        conf: Some(dir.join("node.conf")),
    };
    if let Some(conf) = conf {
        std::fs::write(dir.join("node.conf"), conf).unwrap();
    }
    std::fs::write(dir.join("games.token"), OLD).unwrap();
    Channel::open(OLD, files).unwrap()
}

impl Lab {
    async fn start(conf: &str, seen_as: Option<Peer>) -> Self {
        Lab::with(conf, seen_as, Queue::default()).await
    }

    async fn with(conf: &str, seen_as: Option<Peer>, queue: Queue) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let channel = channel(dir.path(), Some(conf));
        let own = Identity::open(dir.path()).unwrap();
        let (fingerprint, pem) = (own.fingerprint.clone(), own.pem.clone());
        let tls = Some(Arc::clone(&own.config));
        channel.show(own);
        let api = crate::transfer::tests::api_with(dir.path(), None, channel.clone());
        let mut router = crate::api::router(api);
        if let Some(peer) = seen_as {
            router = router.layer(Extension(ConnectInfo(peer)));
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let door = Door::with(listener, tls, queue).unwrap();
        let app = router.into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { axum::serve(door, app).await });
        Lab {
            dir,
            channel,
            address,
            fingerprint,
            pem,
        }
    }

    fn url(&self, scheme: &str, path: &str) -> String {
        format!("{scheme}://{}{path}", self.address)
    }

    async fn plain(&self, path: &str, key: &str) -> u16 {
        let asked = reqwest::Client::new()
            .get(self.url("http", path))
            .bearer_auth(key)
            .send();
        asked.await.unwrap().status().as_u16()
    }

    async fn tls(&self, path: &str, key: &str) -> reqwest::Result<u16> {
        let client = pin::client(Some(&self.fingerprint)).unwrap();
        let asked = client.get(self.url("https", path)).bearer_auth(key).send();
        Ok(asked.await?.status().as_u16())
    }

    async fn give(&self, scheme: &str, key: &str, body: Value) -> (u16, Value) {
        let pin = (scheme == "https").then_some(self.fingerprint.as_str());
        let reply = pin::client(pin)
            .unwrap()
            .post(self.url(scheme, "/api/system/secure"))
            .bearer_auth(key)
            .body(body.to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        let status = reply.status().as_u16();
        let text = reply.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or_default())
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(name)).unwrap()
    }
}

#[test]
fn marks_change_only_their_own_line() {
    let text = "# note\nPANEL_URL=https://a.example\nNODE_UUID=1\n";
    assert!(!flag(text, ONLY));
    let on = with_flag(text, ONLY, true);
    assert!(flag(&on, ONLY) && !flag(&on, PASSWORDS));
    assert_eq!(on, format!("{text}ENCRYPTED_ONLY=yes\n"));
    assert_eq!(with_flag(&on, ONLY, true), on);
    assert_eq!(with_flag(&on, ONLY, false), text);
    assert!(!flag("ENCRYPTED_ONLY=no\n", ONLY));
    assert!(!flag("#ENCRYPTED_ONLY=yes\n", ONLY));
}

#[test]
fn a_new_key_is_kept_and_the_choice_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let first = channel(dir.path(), Some(CONF));
    assert!(!first.only());
    for bad in ["", "short", &"a b".repeat(20), &"x".repeat(300)] {
        assert!(first.close(Some(bad)).is_err());
    }
    assert!(!first.only());
    assert_eq!(first.key(), OLD);
    assert!(first.close(Some(NEW)).unwrap());
    let kept = std::fs::read_to_string(dir.path().join("games.token")).unwrap();
    assert_eq!((first.key().as_str(), kept.as_str()), (NEW, NEW));
    let files = Files {
        key: None,
        conf: Some(dir.path().join("node.conf")),
    };
    let again = Channel::open(&kept, files).unwrap();
    assert!(again.only());
    assert!(!again.close(Some(OLD)).unwrap());
    assert_eq!(again.key(), NEW);
}

#[test]
fn a_node_without_a_pairing_stays_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let alone = channel(dir.path(), None);
    assert!(alone.close(Some(NEW)).is_err());
    assert!(!alone.only());
    assert_eq!(alone.key(), OLD);
    assert!(Channel::from("x").allow_passwords(true).is_err());
}

#[tokio::test]
async fn an_older_panel_goes_on_over_http_on_the_same_port() {
    let lab = Lab::start(CONF, Some(REMOTE)).await;
    assert_eq!(lab.plain("/api/servers", OLD).await, 200);
    assert_eq!(lab.plain("/api/servers", "wrong").await, 401);
}

#[tokio::test]
async fn once_closed_nobody_gets_in_without_encryption() {
    let conf = format!("{CONF}ENCRYPTED_ONLY=yes\n");
    let far = Lab::start(&conf, Some(REMOTE)).await;
    for path in ["/api/servers", "/api/system", "/download/file?token=x"] {
        assert_eq!(far.plain(path, OLD).await, 403, "{path}");
    }
    let path = format!("{IDENTITY}?nonce={}", "ab".repeat(32));
    assert_eq!(far.plain(&path, "").await, 200);
    assert_eq!(far.plain("/api/identity/../servers", OLD).await, 403);
    assert_ne!(far.plain(FROM_WINGS, "").await, 403);
    let near = Lab::start(&conf, None).await;
    assert_eq!(near.plain("/api/servers", OLD).await, 200);
    assert_eq!(near.tls("/api/servers", OLD).await.unwrap(), 200);
    assert_eq!(near.tls("/api/servers", "wrong").await.unwrap(), 401);
}

#[tokio::test]
async fn a_different_certificate_ends_the_call_before_the_key_is_sent() {
    let lab = Lab::start(CONF, None).await;
    let stranger = pin::client(Some(&"ab".repeat(32))).unwrap();
    let asked = stranger.get(lab.url("https", "/api/servers"));
    assert!(asked.bearer_auth(OLD).send().await.is_err());
    let ordinary = reqwest::Client::new().get(lab.url("https", "/api/servers"));
    assert!(ordinary.send().await.is_err());
    let pinned = pin::client(Some(&lab.fingerprint)).unwrap();
    assert!(
        pinned
            .get(lab.url("http", "/api/servers"))
            .send()
            .await
            .is_err()
    );
    for bad in ["", "AB", &"AB".repeat(32), &"zz".repeat(32)] {
        assert!(pin::client(Some(bad)).is_err());
    }
}

#[tokio::test]
async fn the_node_proves_its_certificate_with_its_key() {
    let lab = Lab::start(CONF, Some(REMOTE)).await;
    let nonce = "ab".repeat(32);
    let url = lab.url("http", &format!("{IDENTITY}?nonce={nonce}"));
    let text = reqwest::get(url).await.unwrap().text().await.unwrap();
    let said: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(said["certificate"], json!(lab.pem));
    assert_eq!(said.get("vouch"), None);
    let proof = said["proof"].as_str().unwrap();
    assert_eq!(proof, sign::identity(OLD, &nonce, &lab.fingerprint));
    assert_ne!(proof, sign::identity(NEW, &nonce, &lab.fingerprint));
    assert_ne!(
        proof,
        sign::identity(OLD, &"cd".repeat(32), &lab.fingerprint)
    );
    assert!(!text.contains(OLD));
    assert_eq!(lab.plain("/api/identity?nonce=abc", "").await, 400);
}

#[tokio::test]
async fn a_renewed_certificate_comes_with_its_signature() {
    let lab = Lab::start(CONF, Some(REMOTE)).await;
    let renewed = Identity::renew(lab.dir.path()).unwrap();
    let again = channel(lab.dir.path(), None);
    again.show(Identity::open(lab.dir.path()).unwrap());
    let api = crate::transfer::tests::api_with(lab.dir.path(), None, again);
    let asked = Query(Asked {
        nonce: "ab".repeat(32),
    });
    let reply = identity(State(api), asked).await;
    let body = axum::body::to_bytes(reply.into_body(), 65_536).await;
    let said: Value = serde_json::from_slice(&body.unwrap()).unwrap();
    let vouch = renewed.vouch.unwrap();
    assert_eq!(vouch.was, lab.fingerprint);
    assert_eq!(
        said["vouch"],
        json!({"was": vouch.was, "signature": vouch.signature})
    );
}

#[tokio::test]
async fn the_panel_is_told_where_the_key_lives() {
    let lab = Lab::start(CONF, None).await;
    let url = lab.url("http", "/api/system");
    let reply = reqwest::Client::new().get(url).bearer_auth(OLD).send();
    let text = reply.await.unwrap().text().await.unwrap();
    let said: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(said["key_from"], "file");
    assert_eq!(Channel::from(OLD).key_from(), "environment");
}

#[tokio::test]
async fn the_panel_gives_a_new_key_over_tls_and_the_old_one_stops() {
    let lab = Lab::start(CONF, None).await;
    let (status, said) = lab.give("https", OLD, json!({"key": NEW})).await;
    assert_eq!((status, said), (200, json!({"rotated": true})));
    assert_eq!(lab.tls("/api/servers", OLD).await.unwrap(), 401);
    assert_eq!(lab.tls("/api/servers", NEW).await.unwrap(), 200);
    assert!(lab.channel.only());
    assert_eq!(lab.file("games.token"), NEW);
    assert!(lab.file("node.conf").contains("ENCRYPTED_ONLY=yes"));
    assert!(
        lab.file("node.conf")
            .contains("PANEL_URL=http://203.0.113.9")
    );
}

#[tokio::test]
async fn a_new_key_is_not_taken_over_http_or_with_the_wrong_key() {
    let far = Lab::start(CONF, Some(REMOTE)).await;
    let (status, _) = far.give("http", OLD, json!({"key": NEW})).await;
    assert_eq!(status, 409);
    assert_eq!(far.channel.key(), OLD);
    assert!(!far.channel.only());
    let near = Lab::start(CONF, None).await;
    let (status, _) = near.give("https", "wrong", json!({"key": NEW})).await;
    assert_eq!(status, 401);
    let (status, _) = near.give("https", OLD, json!({"key": "short"})).await;
    assert_eq!(status, 400);
    assert_eq!(near.channel.key(), OLD);
}

const LONG: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

async fn rest(mut line: TcpStream) -> String {
    let mut got = Vec::new();
    let _ = line.read_to_end(&mut got).await;
    String::from_utf8_lossy(&got).into_owned()
}

async fn until(what: impl Fn() -> bool) {
    while !what() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn idle_and_half_said_connections_never_keep_the_panel_out() {
    let queue = Queue::new(Limits {
        each: 4,
        all: 4,
        patience: LONG,
    });
    let lab = Lab::with(CONF, None, queue.clone()).await;
    let mut lines = Vec::new();
    for said in [
        "",
        "G",
        "GET /api/servers HTTP/1.1\r\nhost: a\r\n",
        "\r\n\r\n",
    ] {
        for _ in 0..3 {
            let mut line = TcpStream::connect(lab.address).await.unwrap();
            line.write_all(said.as_bytes()).await.unwrap();
            lines.push(line);
        }
    }
    until(|| queue.waiting() == 4).await;
    assert_eq!(lab.tls("/api/servers", OLD).await.unwrap(), 200);
    assert_eq!(lab.plain("/api/servers", OLD).await, 200);
    let oldest = lines.remove(0);
    assert_eq!(rest(oldest).await, "");
}

#[tokio::test]
async fn a_head_that_never_ends_is_cut_off() {
    let queue = Queue::new(Limits {
        patience: std::time::Duration::from_millis(50),
        ..Limits::default()
    });
    let lab = Lab::with(CONF, None, queue.clone()).await;
    for said in ["", "G", "GET / HTTP/1.1\r\nhost: a\r\n", "\u{16}\u{3}"] {
        let mut line = TcpStream::connect(lab.address).await.unwrap();
        line.write_all(said.as_bytes()).await.unwrap();
        assert!(!rest(line).await.contains("200 OK"));
    }
    until(|| queue.waiting() == 0).await;
}

#[tokio::test]
async fn a_call_under_way_no_longer_waits_and_strangers_are_not_kept() {
    let queue = Queue::new(Limits {
        each: 1,
        all: 1,
        patience: LONG,
    });
    let lab = Lab::with(CONF, None, queue.clone()).await;
    let ask = |path: &str, key: &str| {
        format!("GET {path} HTTP/1.1\r\nhost: a\r\nauthorization: Bearer {key}\r\n\r\n")
    };
    let mut panel = TcpStream::connect(lab.address).await.unwrap();
    let mut buf = [0u8; 4096];
    for _ in 0..2 {
        panel
            .write_all(ask("/api/servers", OLD).as_bytes())
            .await
            .unwrap();
        let n = panel.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200 OK"));
        assert_eq!(queue.waiting(), 0);
        let stranger = TcpStream::connect(lab.address).await.unwrap();
        until(|| queue.waiting() == 1).await;
        drop(stranger);
        until(|| queue.waiting() == 0).await;
    }
    let identity = format!("{IDENTITY}?nonce={}", "ab".repeat(32));
    for (path, key) in [
        ("/api/servers", "wrong"),
        (identity.as_str(), ""),
        ("/no", ""),
    ] {
        let mut line = TcpStream::connect(lab.address).await.unwrap();
        line.write_all(ask(path, key).as_bytes()).await.unwrap();
        let said = rest(line).await.to_ascii_lowercase();
        assert!(said.contains("connection: close"), "{path}: {said}");
    }
}
