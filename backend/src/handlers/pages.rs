use axum::{
    extract::Path,
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
};

pub async fn login_page() -> Html<&'static str> {
    Html(frontend::login_page())
}

pub async fn incidents_page_handler() -> Html<&'static str> {
    Html(frontend::incidents_page())
}

pub async fn incident_detail_handler() -> Html<&'static str> {
    Html(frontend::incident_detail_page())
}

pub async fn customer_portal_page() -> Html<&'static str> {
    Html(frontend::customer_portal_page())
}

pub async fn commercial_page() -> Html<&'static str> {
    Html(frontend::commercial_page())
}

pub async fn static_asset(Path(name): Path<String>) -> Response {
    match frontend::static_asset(&name) {
        Some((content_type, body)) => (
            [
                (header::CONTENT_TYPE, content_type),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            body,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

pub async fn service_worker() -> Response {
    match frontend::static_asset("sw.js") {
        Some((content_type, body)) => {
            ([(header::CONTENT_TYPE, content_type)], body).into_response()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
