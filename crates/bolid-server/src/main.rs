use anyhow::Context;
use bolid_server::{Config, app, config::Cli, init_tracing, open_store};
use clap::Parser;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli)?;
    init_tracing(&config.log)?;

    let store = open_store(&config).await?;
    tracing::warn!(
        "access control is not implemented yet: anyone who can reach this server can read and write every resource"
    );

    let listener = TcpListener::bind(config.server.bind)
        .await
        .with_context(|| format!("cannot listen on {}", config.server.bind))?;
    tracing::info!(
        bind = %config.server.bind,
        base_url = %config.server.base_url,
        storage = %config.storage.root.display(),
        "bolid listening"
    );

    axum::serve(listener, app(&config, store))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("bolid stopped");
    Ok(())
}

/// Resolves on Ctrl-C, or SIGTERM on Unix (sent by Docker and systemd).
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
