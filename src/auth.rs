//! Client configuration and credential resolution for ValKey / gNode.
//!
//! Credentials are never exposed in [`fmt::Debug`] or [`ClientConfig::redacted_url`].

use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::error::{GNodeError, Result};

/// Default ValKey host (`127.0.0.1`).
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Default ValKey port in Geodineum constellations (`47445`).
pub const DEFAULT_PORT: u16 = 47445;
/// Default source node identifier when `GNODE_NODE_ID` is unset.
pub const DEFAULT_NODE_ID: &str = "local";
/// Default command response poll timeout (5 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Native TLS (`rediss://`) configuration for ValKey connections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsConfig {
    /// Enable TLS (`rediss://`).
    pub enabled: bool,
    /// Optional path to a PEM CA certificate bundle (`VALKEY_TLS_CA_FILE`).
    pub ca_file: Option<String>,
    /// Optional path to a client PEM certificate (`VALKEY_TLS_CERT_FILE`).
    pub cert_file: Option<String>,
    /// Optional path to a client PEM private key (`VALKEY_TLS_KEY_FILE`).
    pub key_file: Option<String>,
    /// Local-dev opt-in to skip TLS certificate verification (`#insecure`).
    pub insecure: bool,
}

impl TlsConfig {
    /// Create a disabled TLS configuration.
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Create an enabled TLS configuration using system trust roots.
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Configure a custom CA bundle PEM file path (also enables TLS).
    pub fn with_ca_file(mut self, path: impl Into<String>) -> Self {
        let p = path.into();
        self.ca_file = if p.trim().is_empty() { None } else { Some(p) };
        if self.ca_file.is_some() {
            self.enabled = true;
        }
        self
    }

    /// Configure a client certificate/key PEM pair (also enables TLS).
    pub fn with_client_cert_pair(
        mut self,
        cert_file: impl Into<String>,
        key_file: impl Into<String>,
    ) -> Self {
        let c = cert_file.into();
        let k = key_file.into();
        self.cert_file = if c.trim().is_empty() { None } else { Some(c) };
        self.key_file = if k.trim().is_empty() { None } else { Some(k) };
        if self.cert_file.is_some() || self.key_file.is_some() {
            self.enabled = true;
        }
        self
    }

    /// Opt in to skipping server certificate verification (`#insecure`, local dev only).
    pub fn with_insecure(mut self, insecure: bool) -> Self {
        self.insecure = insecure;
        self
    }

    /// Validate any configured CA and client certificate/key PEM files.
    pub fn validate(&self) -> Result<()> {
        if let Some(ref ca_path) = self.ca_file {
            validate_pem_file(ca_path, "VALKEY_TLS_CA_FILE", "CERTIFICATE-----")?;
        }

        match (&self.cert_file, &self.key_file) {
            (Some(cert_path), Some(key_path)) => {
                validate_pem_file(cert_path, "VALKEY_TLS_CERT_FILE", "CERTIFICATE-----")?;
                validate_pem_file(key_path, "VALKEY_TLS_KEY_FILE", "PRIVATE KEY-----")?;
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(GNodeError::Config(
                    "VALKEY_TLS_CERT_FILE and VALKEY_TLS_KEY_FILE must both be set when configuring client TLS certificates"
                        .to_string(),
                ));
            }
            (None, None) => {}
        }

        Ok(())
    }

    /// Validate TLS files and configure `SSL_CERT_FILE` when a custom CA file is set.
    pub fn apply_env(&self) -> Result<()> {
        self.validate()?;
        if self.enabled {
            if let Some(ref ca_path) = self.ca_file {
                std::env::set_var("SSL_CERT_FILE", ca_path);
            }
        }
        Ok(())
    }
}

fn validate_pem_file(path: &str, label: &str, expected_marker: &str) -> Result<()> {
    let contents = std::fs::read_to_string(path).map_err(|e| {
        GNodeError::Config(format!("{label} ('{path}') could not be read: {e}"))
    })?;
    if !contents.contains("-----BEGIN ") || !contents.contains(expected_marker) {
        return Err(GNodeError::Config(format!(
            "{label} ('{path}') does not contain a valid PEM header ({expected_marker})"
        )));
    }
    Ok(())
}

/// Connection and identity configuration for a gNode client.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Calling site / service identifier (used as stream hash tag and `ss`).
    pub site: String,
    /// DTAP environment (`production`, `staging`, `acceptance`, `testing`, ...).
    pub env: String,
    /// Source node identifier stamped into `sn`.
    pub node_id: String,
    /// ValKey host or IP address.
    pub host: String,
    /// ValKey TCP port.
    pub port: u16,
    /// Optional ACL username (defaults to `gnode_client_<site>`).
    pub username: Option<String>,
    /// Secret password (kept private and redacted in `Debug` / `redacted_url`).
    password: Option<String>,
    /// Whether to use TLS (`rediss://`). Synchronized with [`Self::tls`].
    pub use_tls: bool,
    /// Detailed native TLS configuration (`VALKEY_TLS_*`).
    pub tls: TlsConfig,
    /// Default timeout for `send_command` response polling.
    pub default_timeout: Duration,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("site", &self.site)
            .field("env", &self.env)
            .field("node_id", &self.node_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("use_tls", &self.effective_tls())
            .field("tls", &self.tls)
            .field("default_timeout", &self.default_timeout)
            .finish()
    }
}

impl ClientConfig {
    /// Create a baseline configuration for `(site, env)` using Geodineum defaults
    /// (`127.0.0.1:47445`, user `gnode_client_<site>`, no password).
    pub fn for_site(site: impl Into<String>, env: impl Into<String>) -> Self {
        let site = site.into();
        let env = env.into();
        let default_user = format!("gnode_client_{site}");
        Self {
            site,
            env,
            node_id: DEFAULT_NODE_ID.to_string(),
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            username: Some(default_user),
            password: None,
            use_tls: false,
            tls: TlsConfig::disabled(),
            default_timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Resolve configuration from standard Geodineum environment variables and
    /// credential files:
    ///
    /// - `VALKEY_HOST` (default `127.0.0.1`)
    /// - `VALKEY_PORT` (default `47445`)
    /// - `VALKEY_USER` (default `gnode_client_<site>`)
    /// - `VALKEY_TLS` (`1`/`true`/`yes` enables `rediss://`)
    /// - `VALKEY_TLS_CA_FILE` (custom PEM CA bundle; sets `SSL_CERT_FILE` on connect)
    /// - `VALKEY_TLS_CERT_FILE` & `VALKEY_TLS_KEY_FILE` (client PEM cert/key pair)
    /// - `VALKEY_TLS_INSECURE` (`1`/`true`/`yes` appends `#insecure` for local dev only)
    /// - `GNODE_NODE_ID` (default `"local"`)
    /// - Password lookup order:
    ///   1. `VALKEY_PASSWORD`
    ///   2. `VALKEY_PASSWORD_FILE`
    ///   3. `GNODE_REDIS_AUTH`
    ///   4. `GNODE_REDIS_AUTH_FILE`
    ///   5. `/etc/geodineum/credentials/valkey_client_<site>.password`
    ///   6. `/etc/geodineum/credentials/valkey.password`
    pub fn from_env(site: impl Into<String>, env: impl Into<String>) -> Self {
        Self::from_env_with(
            site.into(),
            env.into(),
            |k| std::env::var(k).ok(),
            |p| std::fs::read_to_string(p).ok(),
        )
    }

    /// Deterministic constructor accepting custom env & file resolvers (for unit testing).
    pub(crate) fn from_env_with<E, F>(
        site: String,
        env: String,
        env_var: E,
        read_file: F,
    ) -> Self
    where
        E: Fn(&str) -> Option<String>,
        F: Fn(&Path) -> Option<String>,
    {
        let mut cfg = Self::for_site(site.clone(), env);

        if let Some(host) = non_empty(env_var("VALKEY_HOST")) {
            cfg.host = host;
        }
        if let Some(port_str) = non_empty(env_var("VALKEY_PORT")) {
            if let Ok(port) = port_str.parse::<u16>() {
                cfg.port = port;
            }
        }
        if let Some(user) = non_empty(env_var("VALKEY_USER")) {
            cfg.username = Some(user);
        }
        if let Some(node) = non_empty(env_var("GNODE_NODE_ID")) {
            cfg.node_id = node;
        }
        if let Some(tls) = non_empty(env_var("VALKEY_TLS")) {
            let enabled = is_truthy(&tls);
            cfg.use_tls = enabled;
            cfg.tls.enabled = enabled;
        }
        if let Some(ca_file) = non_empty(env_var("VALKEY_TLS_CA_FILE")) {
            cfg.tls.ca_file = Some(ca_file);
        }
        if let Some(cert_file) = non_empty(env_var("VALKEY_TLS_CERT_FILE")) {
            cfg.tls.cert_file = Some(cert_file);
        }
        if let Some(key_file) = non_empty(env_var("VALKEY_TLS_KEY_FILE")) {
            cfg.tls.key_file = Some(key_file);
        }
        if let Some(insecure) = non_empty(env_var("VALKEY_TLS_INSECURE")) {
            cfg.tls.insecure = is_truthy(&insecure);
        }

        cfg.password = resolve_password(&site, &env_var, &read_file);
        cfg
    }

    /// Override the ValKey host.
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Override the ValKey port.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Override the ACL username.
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        let u = username.into();
        self.username = if u.is_empty() { None } else { Some(u) };
        self
    }

    /// Clear username and password (useful for local unauthenticated ValKey instances).
    pub fn with_no_auth(mut self) -> Self {
        self.username = None;
        self.password = None;
        self
    }

    /// Set the ValKey password.
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        let p = password.into();
        self.password = if p.is_empty() { None } else { Some(p) };
        self
    }

    /// Override the source node identifier (`sn`).
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = node_id.into();
        self
    }

    /// Enable or disable TLS (`rediss://`).
    pub fn with_tls(mut self, use_tls: bool) -> Self {
        self.use_tls = use_tls;
        self.tls.enabled = use_tls;
        self
    }

    /// Configure full native TLS settings (`VALKEY_TLS_*`).
    pub fn with_tls_config(mut self, tls: TlsConfig) -> Self {
        self.use_tls = tls.enabled;
        self.tls = tls;
        self
    }

    /// Override the default polling timeout for `send_command`.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    /// Returns `true` if TLS is enabled via either [`Self::use_tls`] or [`Self::tls`].
    pub fn effective_tls(&self) -> bool {
        self.use_tls || self.tls.enabled
    }

    /// Validate TLS configuration and apply `SSL_CERT_FILE` if configured.
    pub fn prepare_tls(&self) -> Result<()> {
        if self.effective_tls()
            || self.tls.ca_file.is_some()
            || self.tls.cert_file.is_some()
            || self.tls.key_file.is_some()
        {
            let mut effective = self.tls.clone();
            effective.enabled = self.effective_tls();
            effective.apply_env()?;
        }
        Ok(())
    }

    /// Returns `true` if a password is configured.
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// Build the connection URL for `redis::Client::open`.
    ///
    /// Passwords and usernames are URL-encoded so special characters (`@`, `:`,
    /// `/`, `#`, `%`) never corrupt the URL authority.
    pub fn redis_url(&self) -> String {
        let use_tls = self.effective_tls();
        let scheme = if use_tls { "rediss" } else { "redis" };
        let suffix = if use_tls && self.tls.insecure {
            "#insecure"
        } else {
            ""
        };
        match (&self.username, &self.password) {
            (Some(user), Some(pass)) if !user.is_empty() => format!(
                "{scheme}://{}:{}@{}:{}{suffix}",
                urlencoding::encode(user),
                urlencoding::encode(pass),
                self.host,
                self.port
            ),
            (_, Some(pass)) => format!(
                "{scheme}://:{}@{}:{}{suffix}",
                urlencoding::encode(pass),
                self.host,
                self.port
            ),
            _ => format!("{scheme}://{}:{}{suffix}", self.host, self.port),
        }
    }

    /// Build a log-safe connection URL with the password replaced by `***`.
    pub fn redacted_url(&self) -> String {
        let use_tls = self.effective_tls();
        let scheme = if use_tls { "rediss" } else { "redis" };
        let suffix = if use_tls && self.tls.insecure {
            "#insecure"
        } else {
            ""
        };
        match (&self.username, &self.password) {
            (Some(user), Some(_)) if !user.is_empty() => {
                format!("{scheme}://{user}:***@{}:{}{suffix}", self.host, self.port)
            }
            (_, Some(_)) => format!("{scheme}://:***@{}:{}{suffix}", self.host, self.port),
            _ => format!("{scheme}://{}:{}{suffix}", self.host, self.port),
        }
    }
}

fn is_truthy(val: &str) -> bool {
    matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn non_empty(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn resolve_password<E, F>(site: &str, env_var: &E, read_file: &F) -> Option<String>
where
    E: Fn(&str) -> Option<String>,
    F: Fn(&Path) -> Option<String>,
{
    // 1. VALKEY_PASSWORD
    if let Some(pw) = non_empty(env_var("VALKEY_PASSWORD")) {
        return Some(pw);
    }
    // 2. VALKEY_PASSWORD_FILE
    if let Some(path) = non_empty(env_var("VALKEY_PASSWORD_FILE")) {
        if let Some(pw) = non_empty(read_file(Path::new(&path))) {
            return Some(pw);
        }
    }
    // 3. GNODE_REDIS_AUTH
    if let Some(pw) = non_empty(env_var("GNODE_REDIS_AUTH")) {
        return Some(pw);
    }
    // 4. GNODE_REDIS_AUTH_FILE
    if let Some(path) = non_empty(env_var("GNODE_REDIS_AUTH_FILE")) {
        if let Some(pw) = non_empty(read_file(Path::new(&path))) {
            return Some(pw);
        }
    }
    // 5. /etc/geodineum/credentials/valkey_client_<site>.password
    let site_cred = format!("/etc/geodineum/credentials/valkey_client_{site}.password");
    if let Some(pw) = non_empty(read_file(Path::new(&site_cred))) {
        return Some(pw);
    }
    // 6. /etc/geodineum/credentials/valkey.password
    non_empty(read_file(Path::new(
        "/etc/geodineum/credentials/valkey.password",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn debug_and_redacted_url_never_leak_password() {
        let secret = "p@ss:w/rd#99!";
        let cfg = ClientConfig::for_site("acme", "production").with_password(secret);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("***"));

        let redacted = cfg.redacted_url();
        assert!(!redacted.contains(secret));
        assert_eq!(
            redacted,
            "redis://gnode_client_acme:***@127.0.0.1:47445"
        );

        let raw = cfg.redis_url();
        assert!(raw.starts_with("redis://gnode_client_acme:"));
        assert!(raw.ends_with("@127.0.0.1:47445"));
        assert!(raw.contains("%40") && raw.contains("%3A") && raw.contains("%23"));
    }

    #[test]
    fn password_resolution_follows_exact_precedence() {
        let mut envs: HashMap<&str, String> = HashMap::new();
        let mut files: HashMap<String, String> = HashMap::new();
        files.insert(
            "/etc/geodineum/credentials/valkey.password".into(),
            "global-pw\n".into(),
        );

        let load = |e: &HashMap<&str, String>, f: &HashMap<String, String>| {
            ClientConfig::from_env_with(
                "demo".into(),
                "staging".into(),
                |k| e.get(k).cloned(),
                |p| f.get(p.to_str().unwrap_or("")).cloned(),
            )
        };

        // 6. fallback global file
        let c = load(&envs, &files);
        assert!(c.redis_url().contains("global-pw"));

        // 5. site credential file beats global file
        files.insert(
            "/etc/geodineum/credentials/valkey_client_demo.password".into(),
            "site-pw\n".into(),
        );
        let c = load(&envs, &files);
        assert!(c.redis_url().contains("site-pw"));

        // 4. GNODE_REDIS_AUTH_FILE beats site file
        files.insert("/tmp/gnode.pw".into(), "gnode-file-pw\n".into());
        envs.insert("GNODE_REDIS_AUTH_FILE", "/tmp/gnode.pw".into());
        let c = load(&envs, &files);
        assert!(c.redis_url().contains("gnode-file-pw"));

        // 3. GNODE_REDIS_AUTH beats GNODE_REDIS_AUTH_FILE
        envs.insert("GNODE_REDIS_AUTH", "gnode-env-pw".into());
        let c = load(&envs, &files);
        assert!(c.redis_url().contains("gnode-env-pw"));

        // 2. VALKEY_PASSWORD_FILE beats GNODE_REDIS_AUTH
        files.insert("/tmp/valkey.pw".into(), "valkey-file-pw\n".into());
        envs.insert("VALKEY_PASSWORD_FILE", "/tmp/valkey.pw".into());
        let c = load(&envs, &files);
        assert!(c.redis_url().contains("valkey-file-pw"));

        // 1. VALKEY_PASSWORD beats everything
        envs.insert("VALKEY_PASSWORD", "valkey-env-pw".into());
        let c = load(&envs, &files);
        assert!(c.redis_url().contains("valkey-env-pw"));
    }

    #[test]
    fn env_overrides_host_port_user_tls_and_node() {
        let mut envs: HashMap<&str, String> = HashMap::new();
        envs.insert("VALKEY_HOST", "10.0.0.5".into());
        envs.insert("VALKEY_PORT", "6380".into());
        envs.insert("VALKEY_USER", "custom_user".into());
        envs.insert("VALKEY_TLS", "true".into());
        envs.insert("GNODE_NODE_ID", "node-eu-1".into());

        let c = ClientConfig::from_env_with(
            "site1".into(),
            "production".into(),
            |k| envs.get(k).cloned(),
            |_| None,
        );
        assert_eq!(c.host, "10.0.0.5");
        assert_eq!(c.port, 6380);
        assert_eq!(c.username.as_deref(), Some("custom_user"));
        assert!(c.use_tls);
        assert!(c.tls.enabled);
        assert_eq!(c.node_id, "node-eu-1");
        assert_eq!(c.redacted_url(), "rediss://10.0.0.5:6380");
    }

    #[test]
    fn tls_rediss_url_insecure_opt_in_and_redaction() {
        let secret = "tLs!S3cr3t@99#";
        let mut envs: HashMap<&str, String> = HashMap::new();
        envs.insert("VALKEY_HOST", "valkey.internal".into());
        envs.insert("VALKEY_PORT", "6380".into());
        envs.insert("VALKEY_TLS", "1".into());
        envs.insert("VALKEY_TLS_INSECURE", "true".into());
        envs.insert("VALKEY_PASSWORD", secret.into());

        let cfg = ClientConfig::from_env_with(
            "acme".into(),
            "staging".into(),
            |k| envs.get(k).cloned(),
            |_| None,
        );
        assert!(cfg.effective_tls());
        assert!(cfg.tls.insecure);

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("***"));

        let redacted = cfg.redacted_url();
        assert!(!redacted.contains(secret));
        assert_eq!(
            redacted,
            "rediss://gnode_client_acme:***@valkey.internal:6380#insecure"
        );

        let raw = cfg.redis_url();
        assert!(raw.starts_with("rediss://gnode_client_acme:"));
        assert!(raw.ends_with("@valkey.internal:6380#insecure"));
        // Verify redis::Client parses the native-TLS URL cleanly
        assert!(redis::Client::open(raw).is_ok());

        // When TLS is disabled, #insecure must NOT be appended
        let plain = ClientConfig::for_site("acme", "testing")
            .with_password(secret)
            .with_tls_config(TlsConfig::disabled().with_insecure(true));
        assert_eq!(
            plain.redacted_url(),
            "redis://gnode_client_acme:***@127.0.0.1:47445"
        );
        assert!(!plain.redis_url().ends_with("#insecure"));
    }

    #[test]
    fn tls_config_validates_ca_and_client_cert_pem_files() {
        let dir = std::env::temp_dir().join(format!(
            "gnode_client_tls_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let good_ca = dir.join("ca.pem");
        let bad_ca = dir.join("bad_ca.pem");
        let good_cert = dir.join("client.crt");
        let good_key = dir.join("client.key");
        let bad_key = dir.join("bad.key");
        let missing = dir.join("does_not_exist.pem");

        std::fs::write(
            &good_ca,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(&bad_ca, "not a pem certificate").unwrap();
        std::fs::write(
            &good_cert,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &good_key,
            "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        std::fs::write(&bad_key, "-----BEGIN PUBLIC KEY-----\nMIIB\n").unwrap();

        // Missing CA file fails
        let err = TlsConfig::enabled()
            .with_ca_file(missing.to_string_lossy())
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("VALKEY_TLS_CA_FILE"));

        // Non-PEM CA file fails
        let err = TlsConfig::enabled()
            .with_ca_file(bad_ca.to_string_lossy())
            .validate()
            .unwrap_err();
        assert!(err.to_string().contains("PEM"));

        // Valid CA file succeeds
        assert!(TlsConfig::enabled()
            .with_ca_file(good_ca.to_string_lossy())
            .validate()
            .is_ok());

        // Cert without key fails
        let mut partial = TlsConfig::enabled();
        partial.cert_file = Some(good_cert.to_string_lossy().into_owned());
        assert!(partial.validate().is_err());

        // Invalid key PEM fails
        assert!(TlsConfig::enabled()
            .with_client_cert_pair(good_cert.to_string_lossy(), bad_key.to_string_lossy())
            .validate()
            .is_err());

        // Valid CA + client cert/key pair succeeds
        assert!(TlsConfig::enabled()
            .with_ca_file(good_ca.to_string_lossy())
            .with_client_cert_pair(good_cert.to_string_lossy(), good_key.to_string_lossy())
            .validate()
            .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
