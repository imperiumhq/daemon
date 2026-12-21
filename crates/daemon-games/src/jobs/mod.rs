use std::sync::Arc;

use axum::Router;

use crate::api::Api;

pub const FEATURES: &[&str] = &["schedule-delete-files"];

#[derive(Default)]
pub struct Jobs {}

pub fn routes() -> Router<Arc<Api>> {
    Router::new()
}
