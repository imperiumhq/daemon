use std::sync::Arc;

use axum::Router;
use serde_json::{Map, Value};

use crate::api::Api;

pub const FEATURES: &[&str] = &[];

pub async fn system(_api: &Api) -> Map<String, Value> {
    Map::new()
}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
}
