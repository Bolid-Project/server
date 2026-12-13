use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bolid_server::{Config, app};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn send(request: Request<Body>) -> axum::response::Response {
    app(&Config::default()).oneshot(request).await.unwrap()
}

#[tokio::test]
async fn get_root_returns_turtle_storage_description() {
    let response = send(Request::get("/").body(Body::empty()).unwrap()).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/turtle; charset=utf-8"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = std::str::from_utf8(&body).unwrap();
    assert!(body.contains("<http://localhost:3000/> a ldp:BasicContainer"));
}

#[tokio::test]
async fn head_root_returns_200_without_body() {
    let response = send(Request::head("/").body(Body::empty()).unwrap()).await;

    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(body.is_empty());
}

#[tokio::test]
async fn cors_preflight_mirrors_origin() {
    let response = send(
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/")
            .header(header::ORIGIN, "https://app.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "PUT")
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert!(response.status().is_success());
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example"
    );
}

#[tokio::test]
async fn unknown_path_is_404() {
    let response = send(Request::get("/nope").body(Body::empty()).unwrap()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
