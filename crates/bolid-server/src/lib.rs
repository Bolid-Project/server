//! Bolid, a Solid pod server.
//!
//! It serves LDP resources from the filesystem, with RDF content negotiation
//! and PATCH, authenticates Solid-OIDC (and, with the `httpsig` feature,
//! HttpSig) clients and authorizes every request with Web Access Control or
//! (with the `acp` feature) Access Control Policy.

mod access;
mod auth;
mod changes;
pub mod config;
mod cors;
mod ldp;
#[cfg(feature = "notifications")]
mod notify;
mod profile;
#[cfg(feature = "shapetrees")]
mod shapetrees;
mod wac;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use bolid_auth::{Authenticator, Fetch, HttpFetch, Settings};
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
    /// The authorization system (WAC or ACP).
    pub access: Arc<access::Authorizer>,
    /// Verifies HttpSig credentials.
    #[cfg(feature = "httpsig")]
    pub httpsig: Arc<bolid_httpsig::HttpSig>,
    /// The notification hub: channels and the event bus.
    #[cfg(feature = "notifications")]
    pub notifications: Arc<bolid_notifications::Notifications>,
    #[cfg(feature = "notifications")]
    pub notifications_config: config::NotificationsConfig,
    /// Loads remote shape trees and schemas.
    #[cfg(feature = "shapetrees")]
    pub(crate) shapetrees: Arc<shapetrees::ShapeTrees>,
}

/// Builds the HTTP application on top of an opened store, authenticating
/// clients against identity providers over HTTPS.
pub fn app(config: &Config, store: Arc<FsStore>) -> Router {
    let fetch = HttpFetch::new().expect("the TLS backend is available");
    app_with_fetch(config, store, Arc::new(fetch))
}

/// Like [`app`], fetching identity documents (issuer metadata and keys,
/// WebID profiles, HttpSig keys) through `fetch` (tests serve fixtures).
pub fn app_with_fetch(config: &Config, store: Arc<FsStore>, fetch: Arc<dyn Fetch>) -> Router {
    let auth = Arc::new(Authenticator::new(fetch.clone(), Settings::default()));
    #[cfg(feature = "shapetrees")]
    let shapetrees = Arc::new(shapetrees::ShapeTrees::new(fetch.clone()));
    #[cfg(not(feature = "httpsig"))]
    let _ = fetch;
    let access = Arc::new(access::Authorizer::new(&config.access));
    let state = AppState {
        #[cfg(feature = "httpsig")]
        httpsig: Arc::new(bolid_httpsig::HttpSig::new(
            fetch,
            bolid_httpsig::Settings::default(),
        )),
        base_url: config.server.base_url.clone(),
        #[cfg(feature = "notifications")]
        notifications: notify::hub(
            &config.server.base_url,
            store.clone(),
            access.clone(),
            &config.notifications,
        ),
        #[cfg(feature = "notifications")]
        notifications_config: config.notifications.clone(),
        #[cfg(feature = "shapetrees")]
        shapetrees,
        store,
        lock: Arc::default(),
        auth,
        access,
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

/// Prepares a store for serving: writes the root ACL (or ACR) for the
/// configured owner if the pod has none and, when the owner's WebID is on
/// this pod, the owner's profile and Type Indexes if they are missing.
pub async fn bootstrap(config: &Config, store: &FsStore) -> anyhow::Result<()> {
    let access = access::Authorizer::new(&config.access);
    wac::bootstrap(store, &access, config.access.owner.as_deref()).await?;
    if let Some(webid) = &config.access.owner {
        let owner = profile::Owner {
            webid,
            issuer: config.access.owner_issuer.as_deref(),
        };
        profile::bootstrap(store, &access, &config.server.base_url, &owner).await?;
    }
    Ok(())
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
