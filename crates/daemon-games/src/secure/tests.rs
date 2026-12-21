use std::net::SocketAddr;
use std::path::Path;

use axum::Extension;

use super::door::Door;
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
        let door = Door::new(listener, tls).unwrap();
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
