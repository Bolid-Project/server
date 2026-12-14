//! Server configuration: defaults, overridden by a TOML file, overridden by
//! command-line flags or `BOLID_*` environment variables.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::{Parser, ValueEnum};
use serde::Deserialize;

/// Bolid, a Solid pod server.
#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    /// Path to a TOML configuration file.
    #[arg(short, long, env = "BOLID_CONFIG")]
    pub config: Option<PathBuf>,

    /// Address and port to listen on, e.g. 127.0.0.1:3000.
    #[arg(long, env = "BOLID_BIND")]
    pub bind: Option<SocketAddr>,

    /// Public base URL of the server, e.g. https://pod.example/.
    #[arg(long, env = "BOLID_BASE_URL")]
    pub base_url: Option<String>,

    /// Directory where resources are stored.
    #[arg(long, env = "BOLID_STORAGE_ROOT")]
    pub storage_root: Option<PathBuf>,

    /// WebID of the pod owner. On startup, if the pod has no root ACL, one is
    /// written that gives this agent Read, Write and Control on everything.
    #[arg(long, env = "BOLID_OWNER")]
    pub owner: Option<String>,

    /// Solid-OIDC issuer the owner signs in with. Written as
    /// `solid:oidcIssuer` in the owner's profile when the server creates it.
    #[arg(long, env = "BOLID_OWNER_ISSUER")]
    pub owner_issuer: Option<String>,

    /// Authorization system: Web Access Control or Access Control Policy.
    #[arg(long, env = "BOLID_ACCESS_SYSTEM", value_enum)]
    pub access_system: Option<AccessSystem>,

    /// Log filter in `tracing` env-filter syntax, e.g. `info,bolid_server=debug`.
    #[arg(long, env = "BOLID_LOG")]
    pub log: Option<String>,

    /// Log output format.
    #[arg(long, env = "BOLID_LOG_FORMAT", value_enum)]
    pub log_format: Option<LogFormat>,
}

/// Which authorization system protects the pod. A pod uses one: its
/// `.acl` auxiliary resources are WAC ACLs or ACP Access Control Resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AccessSystem {
    /// Web Access Control.
    #[default]
    Wac,
    /// Access Control Policy (needs the `acp` feature).
    Acp,
}

/// How log lines are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines.
    #[default]
    Pretty,
    /// One JSON object per line.
    Json,
}

/// Fully resolved configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub access: AccessConfig,
    pub notifications: NotificationsConfig,
    pub log: LogConfig,
}

/// Solid Notifications and Solid-PREP (with the `notifications` feature).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationsConfig {
    /// Longest life of a notification channel, in seconds.
    pub max_channel_lifetime: u64,
    /// How long a Solid-PREP response stays open, in seconds.
    pub prep_lifetime: u64,
    /// Let webhook and LDN channels deliver to `http:` URLs (default: only
    /// `https:`). For tests and private networks.
    pub allow_http_send_to: bool,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            max_channel_lifetime: 24 * 3600,
            prep_lifetime: 3600,
            allow_http_send_to: false,
        }
    }
}

/// Access control (Web Access Control or Access Control Policy).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    /// WebID that gets Read, Write and Control on the whole pod when the
    /// root ACL is created at startup. Ignored once a root ACL exists. With
    /// ACP it is also the agent `acp:OwnerAgent` matches.
    pub owner: Option<String>,
    /// Solid-OIDC issuer of the owner. When the owner's WebID is on this
    /// pod and its profile document is missing at startup, the server
    /// writes the profile, preferences and Type Indexes, with this issuer
    /// as `solid:oidcIssuer`.
    pub owner_issuer: Option<String>,
    /// The authorization system.
    pub system: AccessSystem,
    /// Apply WAC's Web Origin Authorization: requests from a browser
    /// `Origin` other than the server's own only get the modes that ACLs
    /// grant to that origin (`acl:origin`) or to everyone.
    pub strict_origin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Address and port to listen on.
    pub bind: SocketAddr,
    /// Public base URL. Always ends with `/` once loaded.
    pub base_url: String,
    /// Largest request body accepted, in bytes.
    pub max_body_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// Directory holding the pod's resources. Created if missing.
    pub root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub filter: String,
    pub format: LogFormat,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 3000)),
            base_url: "http://localhost:3000/".to_owned(),
            max_body_size: 100 * 1024 * 1024,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("data"),
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            filter: "info".to_owned(),
            format: LogFormat::Pretty,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid config file {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("base URL {0:?} must start with http:// or https://")]
    BaseUrlScheme(String),
    #[error("base URL {0:?} must not have a path, query or fragment yet")]
    BaseUrlPath(String),
    #[error("access control system {0:?} needs bolid built with the `{0}` feature")]
    MissingFeature(&'static str),
}

impl Config {
    /// Builds the configuration from the command line, reading the config file it names.
    pub fn load(cli: &Cli) -> Result<Self, ConfigError> {
        let mut config = match &cli.config {
            Some(path) => Self::from_file(path)?,
            None => Self::default(),
        };
        if let Some(bind) = cli.bind {
            config.server.bind = bind;
        }
        if let Some(base_url) = &cli.base_url {
            config.server.base_url.clone_from(base_url);
        }
        if let Some(root) = &cli.storage_root {
            config.storage.root.clone_from(root);
        }
        if let Some(owner) = &cli.owner {
            config.access.owner = Some(owner.clone());
        }
        if let Some(issuer) = &cli.owner_issuer {
            config.access.owner_issuer = Some(issuer.clone());
        }
        if let Some(system) = cli.access_system {
            config.access.system = system;
        }
        if let Some(filter) = &cli.log {
            config.log.filter.clone_from(filter);
        }
        if let Some(format) = cli.log_format {
            config.log.format = format;
        }
        config.normalize()?;
        Ok(config)
    }

    /// Parses a TOML string. Missing fields take their default values.
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })
    }

    fn normalize(&mut self) -> Result<(), ConfigError> {
        let url = &mut self.server.base_url;
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(ConfigError::BaseUrlScheme(url.clone()));
        }
        if !url.ends_with('/') {
            url.push('/');
        }
        // Pods served under a sub-path need path rewriting; not supported yet.
        let after_scheme = url.split_once("://").map_or("", |(_, rest)| rest);
        let authority = after_scheme.strip_suffix('/').unwrap_or(after_scheme);
        if authority.is_empty() || authority.contains(['/', '?', '#']) {
            return Err(ConfigError::BaseUrlPath(url.clone()));
        }
        if self.access.system == AccessSystem::Acp && !cfg!(feature = "acp") {
            return Err(ConfigError::MissingFeature("acp"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Cli {
        Cli::parse_from(std::iter::once("bolid").chain(args.iter().copied()))
    }

    #[test]
    fn defaults_apply_without_file_or_flags() {
        let config = Config::load(&cli(&[])).unwrap();
        assert_eq!(config, Config::default());
    }

    #[test]
    fn toml_fills_missing_fields_with_defaults() {
        let config = Config::from_toml("[server]\nbind = \"0.0.0.0:8080\"\n").unwrap();
        assert_eq!(config.server.bind.port(), 8080);
        assert_eq!(config.server.base_url, ServerConfig::default().base_url);
        assert_eq!(config.log, LogConfig::default());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(Config::from_toml("[server]\nbnid = \"0.0.0.0:8080\"\n").is_err());
    }

    #[test]
    fn flags_override_defaults_and_base_url_gets_trailing_slash() {
        let config = Config::load(&cli(&[
            "--bind",
            "0.0.0.0:4000",
            "--base-url",
            "https://pod.example",
            "--log-format",
            "json",
        ]))
        .unwrap();
        assert_eq!(config.server.bind.port(), 4000);
        assert_eq!(config.server.base_url, "https://pod.example/");
        assert_eq!(config.log.format, LogFormat::Json);
    }

    #[test]
    fn base_url_with_path_is_rejected() {
        let err = Config::load(&cli(&["--base-url", "https://pod.example/alice/"])).unwrap_err();
        assert!(matches!(err, ConfigError::BaseUrlPath(_)));
    }

    #[test]
    fn base_url_with_extra_slashes_is_rejected() {
        let err = Config::load(&cli(&["--base-url", "https://pod.example//"])).unwrap_err();
        assert!(matches!(err, ConfigError::BaseUrlPath(_)));
    }

    #[test]
    fn storage_root_flag_overrides_default() {
        let config = Config::load(&cli(&["--storage-root", "/srv/pod"])).unwrap();
        assert_eq!(config.storage.root, PathBuf::from("/srv/pod"));
    }

    #[test]
    fn notification_settings_have_defaults() {
        let config = Config::from_toml("[notifications]\nprep_lifetime = 60\n").unwrap();
        assert_eq!(config.notifications.prep_lifetime, 60);
        assert_eq!(config.notifications.max_channel_lifetime, 86_400);
        assert!(!config.notifications.allow_http_send_to);
    }

    #[test]
    fn owner_comes_from_file_or_flag() {
        let config = Config::from_toml(
            "[access]\nowner = \"https://a.example/#me\"\nstrict_origin = true\n",
        )
        .unwrap();
        assert_eq!(
            config.access.owner.as_deref(),
            Some("https://a.example/#me")
        );
        assert!(config.access.strict_origin);
        let config = Config::load(&cli(&[
            "--owner",
            "https://b.example/#me",
            "--owner-issuer",
            "https://idp.example/",
        ]))
        .unwrap();
        assert_eq!(
            config.access.owner.as_deref(),
            Some("https://b.example/#me")
        );
        assert_eq!(
            config.access.owner_issuer.as_deref(),
            Some("https://idp.example/")
        );
        assert!(!config.access.strict_origin);
    }

    #[test]
    fn access_system_comes_from_file_or_flag() {
        assert_eq!(Config::default().access.system, AccessSystem::Wac);
        let config = Config::from_toml("[access]\nsystem = \"acp\"\n").unwrap();
        assert_eq!(config.access.system, AccessSystem::Acp);
        let loaded = Config::load(&cli(&["--access-system", "acp"]));
        if cfg!(feature = "acp") {
            assert_eq!(loaded.unwrap().access.system, AccessSystem::Acp);
        } else {
            assert!(matches!(loaded, Err(ConfigError::MissingFeature("acp"))));
        }
    }

    #[test]
    fn base_url_must_be_http() {
        let err = Config::load(&cli(&["--base-url", "ftp://pod.example/"])).unwrap_err();
        assert!(matches!(err, ConfigError::BaseUrlScheme(_)));
    }
}
