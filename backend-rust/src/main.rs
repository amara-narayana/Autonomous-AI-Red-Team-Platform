//! Binary entry point: CLI, logging, store construction, graceful serve.

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use redteam_backend::config::{Config, StoreKind};
use redteam_backend::{build_router, AppState};

#[derive(Parser)]
#[command(
    name = "redteam-backend",
    version,
    about = "Autonomous AI Red Team Platform API (Rust)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP server (default).
    Serve,
    /// Apply PostgreSQL migrations and exit (requires STORE=postgres + DATABASE_URL).
    Migrate,
    /// Print the effective non-secret configuration and exit.
    CheckConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env().map_err(|e| anyhow::anyhow!(e))?;

    match cli.command.unwrap_or(Command::Serve) {
        Command::CheckConfig => {
            println!("{config:?}");
            Ok(())
        }
        Command::Migrate => {
            if config.store_kind != StoreKind::Postgres {
                anyhow::bail!("migrate requires STORE=postgres with DATABASE_URL set");
            }
            let url = config.database_url.as_deref().expect("validated above");
            redteam_backend::store_pg::PgStore::migrate_only(url).await?;
            tracing::info!("migrations applied");
            Ok(())
        }
        Command::Serve => serve(config).await,
    }
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let store = match config.store_kind {
        StoreKind::Postgres => {
            let url = config.database_url.as_deref().expect("validated in config");
            redteam_backend::store_pg::PgStore::connect(url, config.migrate_on_boot).await?
        }
        StoreKind::Memory => {
            tracing::warn!(
                "STORE=memory: in-memory store active (local development/tests only; data is lost on restart)"
            );
            redteam_backend::store::memory_store()
        }
    };

    let state = AppState::new(store, config.clone());
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!(
        bind = %config.bind_addr,
        store = config.store_kind.as_str(),
        env = %config.app_env,
        version = env!("CARGO_PKG_VERSION"),
        "redteam-backend listening"
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl-C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received Ctrl-C, shutting down"),
        _ = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}
