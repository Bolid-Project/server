//! Bolid, a Solid pod server.
//!
//! Phase 0 only provides the HTTP skeleton: configuration, logging, CORS and a
//! root resource. Solid features arrive in later phases.

pub mod config;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::trace::TraceLayer;

pub use config::Config;

/// Shared state handed to request handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    pub base_url: String,
}

/// Builds the HTTP application.
pub fn app(config: &Config) -> Router {
    let state = AppState {
        base_url: config.server.base_url.clone(),
    };
    Router::new()
        .route("/", get(root))
        .with_state(state)
        .layer(cors())
        .layer(TraceLayer::new_for_http())
}

/// Solid apps run in browsers on other origins, so CORS is open from the start.
/// Credentials are carried in `Authorization`/`DPoP` headers, not cookies.
fn cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::mirror_request())
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers(Any)
}

/// The storage root. For now this is an empty container description so that
/// clients and test harnesses get a well-formed answer.
async fn root(axum::extract::State(state): axum::extract::State<AppState>) -> Response {
    let body = format!(
        "@prefix ldp: <http://www.w3.org/ns/ldp#> .\n\
         @prefix pim: <http://www.w3.org/ns/pim/space#> .\n\n\
         <{}> a ldp:BasicContainer, ldp:Container, ldp:Resource, pim:Storage .\n",
        state.base_url
    );
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/turtle; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

/// Initialises the global `tracing` subscriber from the configuration.
pub fn init_tracing(config: &config::LogConfig) -> anyhow::Result<()> {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_new(&config.filter)?;
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match config.format {
        config::LogFormat::Pretty => builder.try_init(),
        config::LogFormat::Json => builder.json().try_init(),
    }
    .map_err(|e| anyhow::anyhow!(e))
}
