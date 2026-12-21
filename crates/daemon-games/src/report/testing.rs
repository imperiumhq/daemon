use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use uuid::Uuid;

use super::panel::{Pairing, Panel};
use crate::secure::Channel;
use crate::secure::sign::{self, MAC_HEADER};

#[derive(Default)]
struct Board {
    usual: u16,
    at: HashMap<String, u16>,
    replies: HashMap<String, Value>,
    asked: Vec<String>,
    taken: Vec<(String, Value)>,
    keys: Vec<String>,
    once: HashMap<String, (u16, Value)>,
    signs_with: Option<String>,
}

type Shared = Arc<Mutex<Board>>;

pub struct FakePanel {
    board: Shared,
    address: SocketAddr,
}

async fn answer(
    State(board): State<Shared>,
    uri: Uri,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let mut board = board.lock().unwrap();
    board.asked.push(path.clone());
    if let Some(key) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        board.keys.push(key.to_string());
    }
    let once = board.once.remove(&path);
    let code = match &once {
        Some((code, _)) => *code,
        None => board.at.get(&path).copied().unwrap_or(board.usual),
    };
    if (200..300).contains(&code) {
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        board.taken.push((path.clone(), body));
    }
    let usual = || {
        let kept = board.replies.get(&path).cloned();
        kept.unwrap_or_else(|| json!({}))
    };
    let reply = once.map_or_else(usual, |(_, reply)| reply);
    let bytes = serde_json::to_vec(&reply).unwrap();
    let nonce = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split('.').nth(2))
        .unwrap_or_default();
    let mac = match &board.signs_with {
        Some(key) => sign::answer(key, nonce, code, &bytes),
        None => String::new(),
    };
    let status = StatusCode::from_u16(code).unwrap();
    (status, [(MAC_HEADER, mac)], bytes).into_response()
}

impl FakePanel {
    pub async fn start() -> Self {
        let board = Shared::default();
        board.lock().unwrap().usual = 200;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .fallback(answer)
            .with_state(Arc::clone(&board));
        tokio::spawn(async move { axum::serve(listener, app).await });
        FakePanel { board, address }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn client(&self) -> Panel {
        self.client_with("secret".into())
    }

    pub fn client_with(&self, channel: Channel) -> Panel {
        let pairing = Pairing {
            url: self.url(),
            node: Uuid::from_u128(7),
            local: None,
        };
        Panel::new(&pairing, channel, None).unwrap()
    }

    pub fn signs_with(&self, key: &str) {
        self.board.lock().unwrap().signs_with = Some(key.to_string());
    }

    pub fn answer_once(&self, path: &str, status: u16, body: Value) {
        let mut board = self.board.lock().unwrap();
        board.once.insert(path.to_string(), (status, body));
    }

    pub fn answer(&self, status: u16) {
        self.board.lock().unwrap().usual = status;
    }

    pub fn answer_at(&self, path: &str, status: u16) {
        self.board
            .lock()
            .unwrap()
            .at
            .insert(path.to_string(), status);
    }

    pub fn reply(&self, path: &str, body: Value) {
        self.board
            .lock()
            .unwrap()
            .replies
            .insert(path.to_string(), body);
    }

    pub fn asked(&self, path: &str) -> usize {
        let board = self.board.lock().unwrap();
        board.asked.iter().filter(|p| *p == path).count()
    }

    pub fn taken(&self, path: &str) -> Vec<Value> {
        let board = self.board.lock().unwrap();
        board
            .taken
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, body)| body.clone())
            .collect()
    }

    pub fn keys(&self) -> Vec<String> {
        self.board.lock().unwrap().keys.clone()
    }
}
