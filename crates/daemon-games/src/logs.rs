use std::sync::Arc;

use axum::Router;

use crate::api::Api;

pub const FEATURES: &[&str] = &[];

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
}
