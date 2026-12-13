//! Bolid, a Solid pod server.
//!
//! It serves LDP resources from the filesystem, with RDF content negotiation
//! and PATCH, and authenticates Solid-OIDC clients. There is no access
//! control yet: anyone who can reach the server can read and write
//! everything.

mod auth;
pub mod config;
mod cors;
mod ldp;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use bolid_auth::{Authenticator, HttpFetch, Settings};
use bolid_storage::FsStore;
use tower_http::trace::TraceLayer;

pub use bolid_auth::{Agent, Credentials};
pub use config::Config;

/// Shared state handed to request handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    pub base_url: String,
    pub store: Arc<FsStore>,
    /// Reads share it; writes hold it exclusively for their whole request, so
    /// precondition checks, name choice and the write happen atomically and
    /// readers never see a half-published version.
    pub lock: Arc<tokio::sync::RwLock<()>>,
    /// Verifies Solid-OIDC credentials; caches issuer keys and WebID issuers.
    pub auth: Arc<Authenticator>,
}

/// Builds the HTTP application on top of an opened store, authenticating
/// clients against identity providers over HTTPS.
pub fn app(config: &Config, store: Arc<FsStore>) -> Router {
    let fetch = HttpFetch::new().expect("the TLS backend is available");
    let auth = Authenticator::new(Arc::new(fetch), Settings::default());
    app_with_auth(config, store, Arc::new(auth))
}

/// Like [`app`], with a given authenticator (tests use a fake provider).
pub fn app_with_auth(config: &Config, store: Arc<FsStore>, auth: Arc<Authenticator>) -> Router {
    let state = AppState {
        base_url: config.server.base_url.clone(),
        store,
        lock: Arc::default(),
        auth,
    };
    Router::new()
        .fallback(ldp::handle)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::layer,
        ))
        .with_state(state)
        .layer(DefaultBodyLimit::max(config.server.max_body_size))
        .layer(axum::middleware::from_fn(cors::layer))
        .layer(TraceLayer::new_for_http())
}

/// Opens the store configured in `config`.
pub async fn open_store(config: &Config) -> anyhow::Result<Arc<FsStore>> {
    let store = FsStore::open(&config.storage.root).await.map_err(|e| {
        anyhow::anyhow!(
            "cannot open storage at {}: {e}",
            config.storage.root.display()
        )
    })?;
    Ok(Arc::new(store))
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
