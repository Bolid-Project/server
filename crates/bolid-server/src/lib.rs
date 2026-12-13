//! Bolid, a Solid pod server.
//!
//! It serves LDP resources from the filesystem, with RDF content negotiation
//! and PATCH, authenticates Solid-OIDC clients and authorizes every request
//! with Web Access Control.

mod auth;
mod changes;
pub mod config;
mod cors;
mod ldp;
#[cfg(feature = "notifications")]
mod notify;
mod wac;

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
    /// Web Access Control settings.
    pub wac: Arc<bolid_wac::Settings>,
    /// The notification hub: channels and the event bus.
    #[cfg(feature = "notifications")]
    pub notifications: Arc<bolid_notifications::Notifications>,
    #[cfg(feature = "notifications")]
    pub notifications_config: config::NotificationsConfig,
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
    let wac = Arc::new(bolid_wac::Settings {
        strict_origin: config.access.strict_origin,
    });
    let state = AppState {
        base_url: config.server.base_url.clone(),
        #[cfg(feature = "notifications")]
        notifications: notify::hub(
            &config.server.base_url,
            store.clone(),
            wac.clone(),
            &config.notifications,
        ),
        #[cfg(feature = "notifications")]
        notifications_config: config.notifications.clone(),
        store,
        lock: Arc::default(),
        auth,
        wac,
    };
    let router = Router::new();
    #[cfg(feature = "notifications")]
    let router = router.merge(notify::routes());
    router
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

/// Prepares a store for serving: writes the root ACL for the configured
/// owner if the pod has none.
pub async fn bootstrap(config: &Config, store: &FsStore) -> anyhow::Result<()> {
    wac::bootstrap(store, config.access.owner.as_deref()).await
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
