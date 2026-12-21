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

#[derive(Default)]
struct Board {
    usual: u16,
    at: HashMap<String, u16>,
    replies: HashMap<String, Value>,
    asked: Vec<String>,
    taken: Vec<(String, Value)>,
    keys: Vec<String>,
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
    let code = board.at.get(&path).copied().unwrap_or(board.usual);
    if (200..300).contains(&code) {
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        board.taken.push((path.clone(), body));
    }
    let reply = board
        .replies
        .get(&path)
        .cloned()
        .unwrap_or_else(|| json!({}));
    let status = StatusCode::from_u16(code).unwrap();
    (status, axum::Json(reply)).into_response()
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

    pub fn client(&self) -> Panel {
        let pairing = Pairing {
            url: format!("http://{}", self.address),
            node: Uuid::from_u128(7),
        };
        Panel::new(&pairing, "secret", None).unwrap()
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
