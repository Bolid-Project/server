//! Bolid, a Solid pod server.
//!
//! Phase 1 serves plain LDP resources from the filesystem. There is no
//! authentication or access control yet: anyone who can reach the server can
//! read and write everything.

pub mod config;
mod cors;
mod ldp;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use bolid_storage::FsStore;
use tower_http::trace::TraceLayer;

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
}

/// Builds the HTTP application on top of an opened store.
pub fn app(config: &Config, store: Arc<FsStore>) -> Router {
    let state = AppState {
        base_url: config.server.base_url.clone(),
        store,
        lock: Arc::default(),
    };
    Router::new()
        .fallback(ldp::handle)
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
