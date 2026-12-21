use std::sync::Arc;

use axum::Router;
use serde_json::{Map, Value};

use crate::api::Api;

pub const FEATURES: &[&str] = &[];

pub async fn system(api: &Api) -> Map<String, Value> {
    let mut shown = Map::new();
    shown.insert("sftp".into(), api.sftp.facts());
    shown
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
}
