use crate::{
    auth::TenantContext,
    models::{default_catalog, CatalogProduct},
    AppState,
};
use axum::{extract::State, Extension, Json};

pub async fn get_catalog(
    State(_state): State<AppState>,
    Extension(_tenant): Extension<TenantContext>,
) -> Json<Vec<CatalogProduct>> {
    Json(default_catalog())
}

pub async fn public_catalog() -> Json<Vec<CatalogProduct>> {
    Json(default_catalog())
}
