use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

use super::*;

const TOKEN: &str = "imp2_a-token-from-the-panel";
const THEIRS: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Right,
    Forged,
    Replayed,
    Unknown,
    Spent,
}

#[derive(Default)]
struct Heard(Vec<(String, String, Vec<u8>)>);

type Shared = Arc<(Way, Mutex<Heard>)>;

async fn answer(
    State(shared): State<Shared>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let who = headers["authorization"].to_str().unwrap().to_string();
    let heard = (uri.path().to_string(), who, body.to_vec());
    shared.1.lock().unwrap().0.push(heard);
    let asked: Value = serde_json::from_slice(&body).unwrap();
    let nonce = asked["nonce"].as_str().unwrap();
    let bytes =
        serde_json::to_vec(&json!({"nodeUuid": Uuid::from_u128(7), "nonce": THEIRS})).unwrap();
    let (status, mac) = match shared.0 {
        Way::Right => (201, sign::paired(TOKEN, nonce, &bytes)),
        Way::Forged => (201, sign::paired("imp2_another", nonce, &bytes)),
        Way::Replayed => (201, sign::paired(TOKEN, &"ab".repeat(32), &bytes)),
        Way::Unknown => (404, String::new()),
        Way::Spent => (401, String::new()),
    };
    (
        StatusCode::from_u16(status).unwrap(),
        [(MAC_HEADER, mac)],
        bytes,
    )
        .into_response()
}

async fn panel(way: Way) -> (String, Shared) {
    let shared: Shared = Arc::new((way, Mutex::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .fallback(answer)
        .with_state(Arc::clone(&shared));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, shared)
}

fn machine() -> Machine {
    Machine {
        address: "2001:db8::7".into(),
        port: 8080,
        name: "node1".into(),
        ..Machine::default()
    }
}

#[tokio::test]
async fn both_sides_work_out_the_key_without_sending_it() {
    let (url, shared) = panel(Way::Right).await;
    let paired = pair(&url, TOKEN, &machine(), "PEM", None).await.unwrap();
    let heard = shared.1.lock().unwrap();
    let (path, who, body) = &heard.0[0];
    assert_eq!(path, "/api/daemon/pair");
    assert_eq!(*who, sign::pairing(TOKEN, body));
    let asked: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(asked["apiUrl"], "https://[2001:db8::7]:8080");
    assert_eq!(asked["certificate"], "PEM");
    let ours = asked["nonce"].as_str().unwrap();
    assert_eq!(paired.key, sign::node_key(TOKEN, ours, THEIRS));
    assert_eq!(paired.node, Uuid::from_u128(7));
    let sent = format!("{who}{}", String::from_utf8_lossy(body));
    assert!(!sent.contains(TOKEN) && !sent.contains(&paired.key));
}

#[tokio::test]
async fn nothing_but_the_right_panel_can_finish_a_pairing() {
    for way in [Way::Forged, Way::Replayed, Way::Unknown, Way::Spent] {
        let (url, shared) = panel(way).await;
        assert!(pair(&url, TOKEN, &machine(), "PEM", None).await.is_err());
        let heard = shared.1.lock().unwrap();
        assert_eq!(heard.0.len(), 1);
        assert!(!heard.0[0].1.contains(TOKEN));
    }
}

#[tokio::test]
async fn a_token_of_an_older_panel_is_never_sent_from_here() {
    let (url, shared) = panel(Way::Right).await;
    assert!(
        pair(&url, "an-older-token", &machine(), "PEM", None)
            .await
            .is_err()
    );
    assert!(shared.1.lock().unwrap().0.is_empty());
}

#[test]
fn the_pairing_file_starts_closed_and_knows_a_panel_next_door() {
    let paired = Paired {
        node: Uuid::from_u128(7),
        key: "k".into(),
    };
    let far = node_conf(&paired, "http://203.0.113.9/", None, "198.51.100.7");
    assert!(super::super::flag(&far, ONLY));
    assert!(far.contains("PANEL_URL=http://203.0.113.9\n"));
    assert!(!far.contains("PANEL_LOCAL_URL"));
    let near = node_conf(
        &paired,
        "http://127.0.0.1:3080",
        Some("https://panel.example.com"),
        "198.51.100.7",
    );
    let read = crate::report::panel::read_pairing(&near).unwrap();
    assert_eq!(read.url, "https://panel.example.com");
    assert_eq!(read.local.as_deref(), Some("http://127.0.0.1:3080"));
}
