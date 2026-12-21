//! Environment-based configuration.
//!
//! Secrets come from the environment only and are never logged. In `prod` the
//! server refuses to start with a missing/short/known-placeholder JWT secret,
//! with the in-memory store, or with open registration enabled. In `dev` a
//! missing secret falls back to an ephemeral per-boot secret (tokens are then
//! invalidated by a restart) with a loud warning - never a predictable default.

use std::fmt;
use std::net::SocketAddr;

use rand::RngCore;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreKind {
    Postgres,
    /// In-memory store for local development and automated tests only.
    /// Data does not survive a restart and is never shared between processes.
    Memory,
}

impl StoreKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            StoreKind::Postgres => "postgres",
            StoreKind::Memory => "memory",
        }
    }
}

/// Wrapper whose Debug output never reveals the secret.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[derive(Clone)]
pub struct Config {
    pub app_env: String,
    pub bind_addr: SocketAddr,
    pub store_kind: StoreKind,
    pub database_url: Option<String>,
    pub jwt_secret: Secret,
    pub token_ttl_minutes: i64,
    /// When false (default), public registration only works while zero users
    /// exist (first-admin bootstrap); afterwards an admin provisions users.
    pub allow_open_registration: bool,
    pub cors_origins: Vec<String>,
    pub migrate_on_boot: bool,
    /// Path to the Nmap executable. Never a shell command.
    pub nmap_path: String,
    /// Maximum number of scans that may run at the same time.
    pub max_concurrent_scans: usize,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("app_env", &self.app_env)
            .field("bind_addr", &self.bind_addr)
            .field("store_kind", &self.store_kind.as_str())
            .field(
                "database_url",
                &self.database_url.as_deref().map(redact_url_password),
            )
            .field("jwt_secret", &self.jwt_secret)
            .field("token_ttl_minutes", &self.token_ttl_minutes)
            .field("allow_open_registration", &self.allow_open_registration)
            .field("cors_origins", &self.cors_origins)
            .field("migrate_on_boot", &self.migrate_on_boot)
            .field("nmap_path", &self.nmap_path)
            .field("max_concurrent_scans", &self.max_concurrent_scans)
            .finish()
    }
}

/// Replace the password in a postgres:// URL with `<redacted>` for safe logging.
pub fn redact_url_password(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        if let Some(at) = rest.rfind('@') {
            let userinfo = &rest[..at];
            if let Some(colon) = userinfo.find(':') {
                let mut out = String::with_capacity(url.len());
                out.push_str(&url[..scheme_end + 3 + colon + 1]);
                out.push_str("<redacted>");
                out.push_str(&rest[at..]);
                return out;
            }
        }
    }
    url.to_string()
}

const PLACEHOLDER_SECRETS: &[&str] = &[
    "your-secret-key-change-in-production",
    "change-me",
    "secret",
    "password",
];

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let app_env = env_or("APP_ENV", "dev").to_lowercase();
        if !matches!(app_env.as_str(), "dev" | "prod" | "test") {
            return Err(format!(
                "APP_ENV must be one of dev|prod|test, got {app_env:?}"
            ));
        }
        let is_prod = app_env == "prod";

        let bind_addr: SocketAddr = env_or("BIND_ADDR", "127.0.0.1:8080")
            .parse()
            .map_err(|e| format!("BIND_ADDR is not a valid socket address: {e}"))?;
        if is_prod && !bind_addr.ip().is_loopback() {
            // Binding beyond loopback is a deliberate deployment decision (put a
            // TLS-terminating reverse proxy in front). Refuse silent 0.0.0.0 in prod.
            return Err(format!(
                "BIND_ADDR {bind_addr} is not loopback; in prod bind to loopback behind a reverse proxy or run with APP_ENV=dev explicitly"
            ));
        }

        let database_url = std::env::var("DATABASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        if let Some(url) = &database_url {
            if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
                return Err("DATABASE_URL must start with postgres:// or postgresql://".to_string());
            }
        }

        let store_kind = match env_or("STORE", "").to_lowercase().as_str() {
            "memory" => StoreKind::Memory,
            "postgres" => StoreKind::Postgres,
            "" => {
                if database_url.is_some() {
                    StoreKind::Postgres
                } else if is_prod {
                    return Err("STORE=postgres and DATABASE_URL are required in prod".to_string());
                } else {
                    StoreKind::Memory
                }
            }
            other => return Err(format!("STORE must be postgres|memory, got {other:?}")),
        };
        if is_prod && store_kind == StoreKind::Memory {
            return Err("the in-memory store must not be used in prod".to_string());
        }
        if store_kind == StoreKind::Postgres && database_url.is_none() {
            return Err("DATABASE_URL is required when STORE=postgres".to_string());
        }

        let allow_open_registration = parse_bool("ALLOW_OPEN_REGISTRATION", false)?;
        if is_prod && allow_open_registration {
            return Err(
                "ALLOW_OPEN_REGISTRATION=true is forbidden in prod; an admin must provision users"
                    .to_string(),
            );
        }

        let jwt_secret = match std::env::var("JWT_SECRET").ok().filter(|s| !s.is_empty()) {
            Some(s) if s.len() >= 32 && !PLACEHOLDER_SECRETS.contains(&s.as_str()) => s,
            Some(_) if is_prod => {
                return Err(
                    "JWT_SECRET must be at least 32 characters and not a known placeholder in prod"
                        .to_string(),
                )
            }
            _ => {
                if is_prod {
                    return Err("JWT_SECRET (>= 32 chars) is required in prod".to_string());
                }
                tracing::warn!(
                    "JWT_SECRET not set/too short: generating an ephemeral per-boot secret (dev only; tokens die on restart)"
                );
                random_secret_hex(32)
            }
        };

        let token_ttl_minutes: i64 = env_or("TOKEN_TTL_MINUTES", "30")
            .parse()
            .map_err(|_| "TOKEN_TTL_MINUTES must be an integer".to_string())?;
        if !(5..=1440).contains(&token_ttl_minutes) {
            return Err("TOKEN_TTL_MINUTES must be between 5 and 1440".to_string());
        }

        let cors_origins: Vec<String> = env_or(
            "CORS_ORIGINS",
            "http://localhost:5173,http://localhost:3000",
        )
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
        if cors_origins.iter().any(|o| o == "*") {
            return Err("CORS_ORIGINS must list explicit origins; '*' is forbidden".to_string());
        }

        let nmap_path = env_or("NMAP_PATH", "/usr/bin/nmap");
        if !std::path::Path::new(&nmap_path).is_absolute()
            || nmap_path.chars().any(|c| c.is_control() || c == '\0')
        {
            return Err(
                "NMAP_PATH must be an absolute path without control characters".to_string(),
            );
        }
        let max_concurrent_scans: usize = env_or("MAX_CONCURRENT_SCANS", "1")
            .parse()
            .map_err(|_| "MAX_CONCURRENT_SCANS must be an integer".to_string())?;
        if !(1..=4).contains(&max_concurrent_scans) {
            return Err("MAX_CONCURRENT_SCANS must be between 1 and 4".to_string());
        }

        Ok(Config {
            app_env,
            bind_addr,
            store_kind,
            database_url,
            jwt_secret: Secret(jwt_secret),
            token_ttl_minutes,
            allow_open_registration,
            cors_origins,
            migrate_on_boot: parse_bool("MIGRATE_ON_BOOT", true)?,
            nmap_path,
            max_concurrent_scans,
        })
    }

    /// Fixed, obviously-non-production configuration for automated tests.
    pub fn for_test_memory() -> Config {
        Config {
            app_env: "test".to_string(),
            bind_addr: "127.0.0.1:0".parse().expect("valid test bind addr"),
            store_kind: StoreKind::Memory,
            database_url: None,
            jwt_secret: Secret("test-secret-do-not-use-in-production-0123456789".to_string()),
            token_ttl_minutes: 30,
            allow_open_registration: true,
            cors_origins: vec!["http://localhost:5173".to_string()],
            migrate_on_boot: false,
            nmap_path: "/usr/bin/nmap".to_string(),
            max_concurrent_scans: 1,
        }
    }

    pub fn is_prod(&self) -> bool {
        self.app_env == "prod"
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn parse_bool(key: &str, default: bool) -> Result<bool, String> {
    match std::env::var(key) {
        Err(_) => Ok(default),
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(format!("{key} must be true or false, got {v:?}")),
        },
    }
}

fn random_secret_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_password_in_url() {
        assert_eq!(
            redact_url_password("postgres://user:s3cr3t@127.0.0.1:5432/db"),
            "postgres://user:<redacted>@127.0.0.1:5432/db"
        );
        assert_eq!(
            redact_url_password("postgres://user@127.0.0.1/db"),
            "postgres://user@127.0.0.1/db"
        );
    }
}
