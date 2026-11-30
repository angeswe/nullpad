use base64::{engine::general_purpose, Engine as _};
use std::env;
use std::net::SocketAddr;

#[derive(Clone)]
pub struct Config {
    // Admin identity
    pub admin_pubkey: String,
    pub admin_alias: String,

    // Valkey
    pub valkey_url: String,

    // Server
    pub bind_addr: SocketAddr,
    /// Origin browsers load the site from, e.g. `https://paste.example`. Bound into
    /// every signed login message, so a signature made for another site fails here.
    pub public_origin: String,

    // Limits
    pub max_upload_bytes: usize,
    /// Largest blob an anonymous (unauthenticated) upload may send.
    pub anon_max_bytes: usize,
    /// Anonymous pastes one IP may attempt per day.
    pub anon_max_pastes_per_ip_per_day: u32,
    /// How many paste bodies can be streamed at once. A paste GET or PIN
    /// attempt that finds no free slot gets 503.
    pub max_concurrent_blob_reads: usize,
    /// Seconds a socket write may stay blocked before the connection is
    /// dropped. Frees the blob read slot held by a client that stops reading.
    pub write_timeout_secs: u64,

    // TTLs (in seconds)
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub invite_ttl_secs: u64,
    pub user_idle_ttl_secs: u64,
    pub user_active_ttl_secs: u64,
    pub session_ttl_secs: u64,
    pub challenge_ttl_secs: u64,

    // Rate limiting
    pub rate_limit_paste_per_min: u32,
    pub rate_limit_auth_per_min: u32,
    pub rate_limit_pin_attempt: u32,
    pub pin_max_failures: u32,
    pub pin_max_failures_per_ip: u32,

    // Proxy
    pub trusted_proxy_count: usize,

    // Session management
    pub max_sessions_per_user: usize,

    // Per-user paste limit
    pub max_pastes_per_user: usize,

    // Paste storage
    pub paste_storage_path: std::path::PathBuf,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("admin_pubkey", &"[REDACTED]")
            .field("admin_alias", &self.admin_alias)
            .field("valkey_url", &"[REDACTED]")
            .field("bind_addr", &self.bind_addr)
            .field("public_origin", &self.public_origin)
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("anon_max_bytes", &self.anon_max_bytes)
            .field(
                "anon_max_pastes_per_ip_per_day",
                &self.anon_max_pastes_per_ip_per_day,
            )
            .field("max_concurrent_blob_reads", &self.max_concurrent_blob_reads)
            .field("write_timeout_secs", &self.write_timeout_secs)
            .field("default_ttl_secs", &self.default_ttl_secs)
            .field("max_ttl_secs", &self.max_ttl_secs)
            .field("invite_ttl_secs", &self.invite_ttl_secs)
            .field("user_idle_ttl_secs", &self.user_idle_ttl_secs)
            .field("user_active_ttl_secs", &self.user_active_ttl_secs)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("challenge_ttl_secs", &self.challenge_ttl_secs)
            .field("rate_limit_paste_per_min", &self.rate_limit_paste_per_min)
            .field("rate_limit_auth_per_min", &self.rate_limit_auth_per_min)
            .field("rate_limit_pin_attempt", &self.rate_limit_pin_attempt)
            .field("pin_max_failures", &self.pin_max_failures)
            .field("pin_max_failures_per_ip", &self.pin_max_failures_per_ip)
            .field("trusted_proxy_count", &self.trusted_proxy_count)
            .field("max_sessions_per_user", &self.max_sessions_per_user)
            .field("max_pastes_per_user", &self.max_pastes_per_user)
            .field("paste_storage_path", &self.paste_storage_path)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Missing required environment variable: {0}")]
    MissingVar(String),

    #[error("Invalid value for {0}: {1}")]
    InvalidValue(String, String),

    #[error("Failed to parse {0}: {1}")]
    ParseError(String, String),
}

impl Config {
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self, ConfigError> {
        // Attempt to load .env file, but don't fail if it doesn't exist
        // (env vars may be set directly in production)
        let _ = dotenvy::dotenv();

        // Admin identity - ADMIN_PUBKEY is required
        let admin_pubkey = env::var("ADMIN_PUBKEY")
            .map_err(|_| ConfigError::MissingVar("ADMIN_PUBKEY".to_string()))?;

        if admin_pubkey.is_empty() {
            return Err(ConfigError::InvalidValue(
                "ADMIN_PUBKEY".to_string(),
                "cannot be empty".to_string(),
            ));
        }

        // Validate ADMIN_PUBKEY is valid base64 and decodes to 32 bytes (Ed25519 public key)
        let pubkey_bytes = general_purpose::STANDARD
            .decode(&admin_pubkey)
            .map_err(|e| {
                ConfigError::InvalidValue(
                    "ADMIN_PUBKEY".to_string(),
                    format!("invalid base64: {}", e),
                )
            })?;
        if pubkey_bytes.len() != 32 {
            return Err(ConfigError::InvalidValue(
                "ADMIN_PUBKEY".to_string(),
                format!(
                    "expected 32 bytes (Ed25519 public key), got {}",
                    pubkey_bytes.len()
                ),
            ));
        }
        crate::auth::verify::parse_pubkey(&admin_pubkey).map_err(|_| {
            ConfigError::InvalidValue(
                "ADMIN_PUBKEY".to_string(),
                "not a valid Ed25519 public key, or a weak (small-order) key".to_string(),
            )
        })?;

        let admin_alias = env::var("ADMIN_ALIAS").unwrap_or_else(|_| "admin".to_string());

        // Validate ADMIN_ALIAS: same rules as user aliases (2-64 chars, alphanumeric + hyphen + underscore)
        if admin_alias.len() < 2 || admin_alias.len() > 64 {
            return Err(ConfigError::InvalidValue(
                "ADMIN_ALIAS".to_string(),
                "must be 2-64 characters".to_string(),
            ));
        }
        if !admin_alias
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ConfigError::InvalidValue(
                "ADMIN_ALIAS".to_string(),
                "may only contain alphanumeric characters, hyphens, and underscores".to_string(),
            ));
        }

        // Valkey — required to prevent silent unauthenticated connections
        let valkey_url = env::var("VALKEY_URL")
            .map_err(|_| ConfigError::MissingVar("VALKEY_URL".to_string()))?;

        // Server
        let bind_addr_str = env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".to_string());
        let bind_addr = bind_addr_str
            .parse::<SocketAddr>()
            .map_err(|e| ConfigError::ParseError("BIND_ADDR".to_string(), e.to_string()))?;
        let public_origin = env::var("PUBLIC_ORIGIN")
            .map_err(|_| ConfigError::MissingVar("PUBLIC_ORIGIN".to_string()))?;
        if !is_bare_origin(&public_origin) {
            return Err(ConfigError::InvalidValue(
                "PUBLIC_ORIGIN".to_string(),
                "must be http:// or https:// followed by the lowercase host and an optional non-default port, with no path or trailing slash, exactly as window.location.origin shows it".to_string(),
            ));
        }

        // Limits
        let max_upload_bytes = parse_env_or_default("MAX_UPLOAD_BYTES", 52_428_800)?;
        // The 256 KiB padding bucket plus 28 bytes of AES-GCM IV and tag.
        let anon_max_bytes = parse_env_or_default("ANON_MAX_BYTES", 262_172)?;
        if anon_max_bytes > max_upload_bytes {
            return Err(ConfigError::InvalidValue(
                "ANON_MAX_BYTES".to_string(),
                format!("must be <= MAX_UPLOAD_BYTES ({})", max_upload_bytes),
            ));
        }
        let anon_max_pastes_per_ip_per_day =
            parse_env_or_default("ANON_MAX_PASTES_PER_IP_PER_DAY", 100)?;
        let max_concurrent_blob_reads = parse_env_or_default("MAX_CONCURRENT_BLOB_READS", 32)?;
        if max_concurrent_blob_reads == 0 {
            return Err(ConfigError::InvalidValue(
                "MAX_CONCURRENT_BLOB_READS".to_string(),
                "must be at least 1".to_string(),
            ));
        }
        let write_timeout_secs = parse_env_or_default("WRITE_TIMEOUT_SECS", 60)?;
        if write_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue(
                "WRITE_TIMEOUT_SECS".to_string(),
                "must be at least 1".to_string(),
            ));
        }

        // TTLs
        let default_ttl_secs = parse_env_or_default("DEFAULT_TTL_SECS", 86_400)?;
        let max_ttl_secs = parse_env_or_default("MAX_TTL_SECS", 604_800)?;
        let invite_ttl_secs = parse_env_or_default("INVITE_TTL_SECS", 43_200)?;
        let user_idle_ttl_secs = parse_env_or_default("USER_IDLE_TTL_SECS", 172_800)?;
        let user_active_ttl_secs = parse_env_or_default("USER_ACTIVE_TTL_SECS", 86_400)?;
        let session_ttl_secs = parse_env_or_default("SESSION_TTL_SECS", 900)?;
        let challenge_ttl_secs = parse_env_or_default("CHALLENGE_TTL_SECS", 30)?;

        // Rate limiting
        let rate_limit_paste_per_min = parse_env_or_default("RATE_LIMIT_PASTE_PER_MIN", 10)?;
        let rate_limit_auth_per_min = parse_env_or_default("RATE_LIMIT_AUTH_PER_MIN", 5)?;
        let rate_limit_pin_attempt = parse_env_or_default("RATE_LIMIT_PIN_ATTEMPT", 5)?;
        let pin_max_failures = parse_env_or_default("PIN_MAX_FAILURES", 30)?;
        if pin_max_failures == 0 {
            return Err(ConfigError::InvalidValue(
                "PIN_MAX_FAILURES".to_string(),
                "must be at least 1".to_string(),
            ));
        }
        let pin_max_failures_per_ip = parse_env_or_default("PIN_MAX_FAILURES_PER_IP", 5)?;
        if pin_max_failures_per_ip == 0 {
            return Err(ConfigError::InvalidValue(
                "PIN_MAX_FAILURES_PER_IP".to_string(),
                "must be at least 1".to_string(),
            ));
        }

        // Proxy configuration
        let trusted_proxy_count = parse_env_or_default("TRUSTED_PROXY_COUNT", 0)?;

        // Session management
        let max_sessions_per_user = parse_env_or_default("MAX_SESSIONS_PER_USER", 5)?;

        // Per-user paste limit (0 = unlimited)
        let max_pastes_per_user = parse_env_or_default("MAX_PASTES_PER_USER", 50)?;

        // Validate TTL ranges
        if default_ttl_secs < 60 {
            return Err(ConfigError::InvalidValue(
                "DEFAULT_TTL_SECS".to_string(),
                "must be at least 60 seconds".to_string(),
            ));
        }
        if max_ttl_secs < default_ttl_secs {
            return Err(ConfigError::InvalidValue(
                "MAX_TTL_SECS".to_string(),
                format!("must be >= DEFAULT_TTL_SECS ({})", default_ttl_secs),
            ));
        }

        // Paste storage
        let paste_storage_path = env::var("PASTE_STORAGE_PATH")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from("/data/pastes"));

        Ok(Config {
            admin_pubkey,
            admin_alias,
            valkey_url,
            bind_addr,
            public_origin,
            max_upload_bytes,
            anon_max_bytes,
            anon_max_pastes_per_ip_per_day,
            max_concurrent_blob_reads,
            write_timeout_secs,
            default_ttl_secs,
            max_ttl_secs,
            invite_ttl_secs,
            user_idle_ttl_secs,
            user_active_ttl_secs,
            session_ttl_secs,
            challenge_ttl_secs,
            rate_limit_paste_per_min,
            rate_limit_auth_per_min,
            rate_limit_pin_attempt,
            pin_max_failures,
            pin_max_failures_per_ip,
            trusted_proxy_count,
            max_sessions_per_user,
            max_pastes_per_user,
            paste_storage_path,
        })
    }
}

/// Accepts only the form a browser reports as `window.location.origin`:
/// lowercase host, and a port only when it is not the scheme's default.
fn is_bare_origin(value: &str) -> bool {
    let (authority, default_port) = if let Some(rest) = value.strip_prefix("https://") {
        (rest, 443)
    } else if let Some(rest) = value.strip_prefix("http://") {
        (rest, 80)
    } else {
        return false;
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let port_ok = port.is_none_or(|p| {
        p.parse::<u16>()
            .is_ok_and(|n| n != default_port && n.to_string() == p)
    });
    !host.is_empty()
        && port_ok
        && !host.contains(['/', '?', '#', '@'])
        && !host.chars().any(char::is_whitespace)
        && !host.chars().any(|c| c.is_ascii_uppercase())
}

/// Helper function to parse environment variable with a default value
fn parse_env_or_default<T>(key: &str, default: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env::var(key) {
        Ok(val) => val
            .parse::<T>()
            .map_err(|e| ConfigError::ParseError(key.to_string(), format!("{}: {}", e, val))),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Use a mutex to ensure tests run serially since they modify global env vars.
    // unwrap_or_else handles poison from prior panics.
    static TEST_MUTEX: Mutex<()> = Mutex::new(());

    fn lock_test() -> std::sync::MutexGuard<'static, ()> {
        TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn clear_test_env() {
        env::remove_var("ADMIN_PUBKEY");
        env::remove_var("ADMIN_ALIAS");
        env::remove_var("VALKEY_URL");
        env::remove_var("BIND_ADDR");
        env::remove_var("MAX_UPLOAD_BYTES");
        env::remove_var("DEFAULT_TTL_SECS");
        env::remove_var("MAX_TTL_SECS");
        env::remove_var("INVITE_TTL_SECS");
        env::remove_var("USER_IDLE_TTL_SECS");
        env::remove_var("USER_ACTIVE_TTL_SECS");
        env::remove_var("SESSION_TTL_SECS");
        env::remove_var("CHALLENGE_TTL_SECS");
        env::remove_var("RATE_LIMIT_PASTE_PER_MIN");
        env::remove_var("RATE_LIMIT_AUTH_PER_MIN");
        env::remove_var("RATE_LIMIT_PIN_ATTEMPT");
        env::remove_var("PIN_MAX_FAILURES");
        env::remove_var("PIN_MAX_FAILURES_PER_IP");
        env::remove_var("TRUSTED_PROXY_COUNT");
        env::remove_var("MAX_SESSIONS_PER_USER");
        env::remove_var("MAX_PASTES_PER_USER");
        env::remove_var("PASTE_STORAGE_PATH");
        env::remove_var("MAX_CONCURRENT_BLOB_READS");
        env::remove_var("WRITE_TIMEOUT_SECS");
        env::remove_var("ANON_MAX_BYTES");
        env::remove_var("ANON_MAX_PASTES_PER_IP_PER_DAY");
        env::set_var("PUBLIC_ORIGIN", "https://paste.example");
    }

    #[test]
    fn test_parse_env_or_default() {
        let _guard = lock_test();

        env::set_var("TEST_U64", "12345");
        let result: Result<u64, ConfigError> = parse_env_or_default("TEST_U64", 100);
        assert_eq!(result.unwrap(), 12345);

        env::remove_var("TEST_U64");
        let result: Result<u64, ConfigError> = parse_env_or_default("TEST_U64", 100);
        assert_eq!(result.unwrap(), 100);
    }

    // Ed25519 base point: a valid, non-weak public key
    const TEST_PUBKEY_B64: &str = "WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY=";

    #[test]
    fn test_invalid_socket_addr() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("BIND_ADDR", "invalid_address");

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ConfigError::ParseError(_, _)));

        clear_test_env();
    }

    #[test]
    fn test_missing_admin_pubkey() {
        let _guard = lock_test();
        clear_test_env();

        // Set ADMIN_PUBKEY to empty to prevent dotenvy from reloading
        // a valid key from .env (dotenvy doesn't override existing vars).
        // This triggers the "cannot be empty" check in from_env().
        env::set_var("ADMIN_PUBKEY", "");

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_PUBKEY"
        ));

        clear_test_env();
    }

    #[test]
    fn test_empty_admin_pubkey() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", "");

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_PUBKEY"
        ));

        clear_test_env();
    }

    #[test]
    fn test_invalid_admin_pubkey_base64() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", "not-valid-base64!!!");

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_PUBKEY"
        ));

        clear_test_env();
    }

    #[test]
    fn test_weak_admin_pubkey_rejected() {
        let _guard = lock_test();
        let order8_point = "xxdqcD1N2E+6PAt2DRBnDyogU/osOczGTsf9d5KsA3o=";
        for weak in ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", order8_point] {
            clear_test_env();
            env::set_var("ADMIN_PUBKEY", weak);

            let result = Config::from_env();
            assert!(matches!(
                result,
                Err(ConfigError::InvalidValue(ref s, _)) if s == "ADMIN_PUBKEY"
            ));
        }

        clear_test_env();
    }

    #[test]
    fn test_invalid_admin_pubkey_length() {
        let _guard = lock_test();
        clear_test_env();

        // Valid base64 but only 16 bytes (not 32)
        env::set_var("ADMIN_PUBKEY", "AAAAAAAAAAAAAAAAAAAAAA==");

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_PUBKEY"
        ));

        clear_test_env();
    }

    #[test]
    fn test_invalid_admin_alias_too_short() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("ADMIN_ALIAS", "a"); // Only 1 character

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_ALIAS"
        ));

        clear_test_env();
    }

    #[test]
    fn test_invalid_admin_alias_too_long() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        // 65 characters (exceeds 64 max)
        env::set_var("ADMIN_ALIAS", "a".repeat(65));

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_ALIAS"
        ));

        clear_test_env();
    }

    #[test]
    fn test_invalid_admin_alias_special_chars() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("ADMIN_ALIAS", "admin@example"); // Contains '@'

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_ALIAS"
        ));

        clear_test_env();
    }

    #[test]
    fn test_invalid_admin_alias_spaces() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("ADMIN_ALIAS", "admin user"); // Contains space

        let result = Config::from_env();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            ConfigError::InvalidValue(ref s, _) if s == "ADMIN_ALIAS"
        ));

        clear_test_env();
    }

    #[test]
    fn test_valid_admin_alias_with_hyphens_underscores() {
        let _guard = lock_test();
        clear_test_env();

        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("ADMIN_ALIAS", "admin_user-123");

        let config = Config::from_env().unwrap();
        assert_eq!(config.admin_alias, "admin_user-123");

        clear_test_env();
    }

    #[test]
    fn test_valid_admin_alias_edge_lengths() {
        let _guard = lock_test();
        clear_test_env();

        // Test minimum length (2 chars)
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("ADMIN_ALIAS", "ab");

        let config = Config::from_env().unwrap();
        assert_eq!(config.admin_alias, "ab");

        // Test maximum length (64 chars)
        env::set_var("ADMIN_ALIAS", "a".repeat(64));
        let config = Config::from_env().unwrap();
        assert_eq!(config.admin_alias.len(), 64);

        clear_test_env();
    }

    #[test]
    fn test_config_defaults() {
        let _guard = lock_test();
        clear_test_env();

        // Set required vars + override any .env values to ensure predictable defaults.
        // dotenvy::dotenv() won't override existing env vars, so pre-setting them
        // prevents .env from leaking non-default values into the test.
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("BIND_ADDR", "0.0.0.0:3000");
        env::set_var("RATE_LIMIT_PASTE_PER_MIN", "10");
        env::set_var("RATE_LIMIT_AUTH_PER_MIN", "5");
        env::set_var("RATE_LIMIT_PIN_ATTEMPT", "5");
        env::set_var("MAX_SESSIONS_PER_USER", "5");
        env::set_var("MAX_PASTES_PER_USER", "50");

        let config = Config::from_env().unwrap();

        assert_eq!(config.admin_pubkey, TEST_PUBKEY_B64);
        assert_eq!(config.admin_alias, "admin");
        assert_eq!(config.valkey_url, "redis://127.0.0.1:6379");
        assert_eq!(config.bind_addr.to_string(), "0.0.0.0:3000");
        assert_eq!(config.max_upload_bytes, 52_428_800);
        assert_eq!(config.default_ttl_secs, 86_400);
        assert_eq!(config.max_ttl_secs, 604_800);
        assert_eq!(config.invite_ttl_secs, 43_200);
        assert_eq!(config.user_idle_ttl_secs, 172_800);
        assert_eq!(config.user_active_ttl_secs, 86_400);
        assert_eq!(config.session_ttl_secs, 900);
        assert_eq!(config.challenge_ttl_secs, 30);
        assert_eq!(config.rate_limit_paste_per_min, 10);
        assert_eq!(config.rate_limit_auth_per_min, 5);
        assert_eq!(config.rate_limit_pin_attempt, 5);
        assert_eq!(config.pin_max_failures, 30);
        assert_eq!(config.pin_max_failures_per_ip, 5);
        assert_eq!(config.max_sessions_per_user, 5);
        assert_eq!(config.max_pastes_per_user, 50);
        assert_eq!(config.anon_max_bytes, 262_172);
        assert_eq!(config.anon_max_pastes_per_ip_per_day, 100);
        assert_eq!(
            config.paste_storage_path,
            std::path::PathBuf::from("/data/pastes")
        );
        clear_test_env();
    }

    #[test]
    fn max_concurrent_blob_reads_default_and_zero_rejected() {
        let _guard = lock_test();
        clear_test_env();
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");

        let config = Config::from_env().unwrap();
        assert_eq!(config.max_concurrent_blob_reads, 32);

        env::set_var("MAX_CONCURRENT_BLOB_READS", "0");
        let err = Config::from_env().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue(ref s, _) if s == "MAX_CONCURRENT_BLOB_READS"),
            "expected InvalidValue for MAX_CONCURRENT_BLOB_READS, got {:?}",
            err
        );
        clear_test_env();
    }

    #[test]
    fn write_timeout_secs_default_and_zero_rejected() {
        let _guard = lock_test();
        clear_test_env();
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");

        let config = Config::from_env().unwrap();
        assert_eq!(config.write_timeout_secs, 60);

        env::set_var("WRITE_TIMEOUT_SECS", "0");
        let err = Config::from_env().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue(ref s, _) if s == "WRITE_TIMEOUT_SECS"),
            "expected InvalidValue for WRITE_TIMEOUT_SECS, got {:?}",
            err
        );
        clear_test_env();
    }

    #[test]
    fn test_pin_max_failures_zero_rejected() {
        let _guard = lock_test();
        clear_test_env();
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("PIN_MAX_FAILURES", "0");
        let err = Config::from_env().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue(ref s, _) if s == "PIN_MAX_FAILURES"),
            "expected InvalidValue for PIN_MAX_FAILURES, got {:?}",
            err
        );
        clear_test_env();
    }

    #[test]
    fn test_pin_max_failures_per_ip_zero_rejected() {
        let _guard = lock_test();
        clear_test_env();
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("PIN_MAX_FAILURES_PER_IP", "0");
        let err = Config::from_env().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue(ref s, _) if s == "PIN_MAX_FAILURES_PER_IP"),
            "expected InvalidValue for PIN_MAX_FAILURES_PER_IP, got {:?}",
            err
        );
        clear_test_env();
    }

    #[test]
    fn anon_limits_reject_invalid_values() {
        let _guard = lock_test();
        for key in ["ANON_MAX_BYTES", "ANON_MAX_PASTES_PER_IP_PER_DAY"] {
            clear_test_env();
            env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
            env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
            env::set_var(key, "not-a-number");
            let err = Config::from_env().unwrap_err();
            assert!(
                matches!(err, ConfigError::ParseError(ref s, _) if s == key),
                "expected ParseError for {}, got {:?}",
                key,
                err
            );
        }
        clear_test_env();
    }

    #[test]
    fn anon_max_bytes_above_max_upload_bytes_rejected() {
        let _guard = lock_test();
        clear_test_env();
        env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
        env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
        env::set_var("MAX_UPLOAD_BYTES", "1000");
        env::set_var("ANON_MAX_BYTES", "1001");
        let err = Config::from_env().unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue(ref s, _) if s == "ANON_MAX_BYTES"),
            "expected InvalidValue for ANON_MAX_BYTES, got {:?}",
            err
        );
        env::set_var("ANON_MAX_BYTES", "1000");
        assert!(Config::from_env().is_ok());
        clear_test_env();
    }

    #[test]
    fn public_origin_accepts_bare_origin() {
        let _guard = lock_test();
        for origin in [
            "https://paste.example",
            "http://localhost:3000",
            "https://192.168.1.10:3016",
            "http://[::1]:3000",
        ] {
            clear_test_env();
            env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
            env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
            env::set_var("PUBLIC_ORIGIN", origin);
            assert_eq!(Config::from_env().unwrap().public_origin, origin);
        }
        clear_test_env();
    }

    #[test]
    fn public_origin_rejects_non_origin_values() {
        let _guard = lock_test();
        for origin in [
            "",
            "paste.example",
            "ftp://paste.example",
            "https://",
            "https://paste.example/",
            "https://paste.example/login",
            "https://paste.example?x",
            "https://user@paste.example",
            "https://paste.example:443",
            "http://x:80",
            "https://Paste.Example",
            "https://paste.example:abc",
            "https://paste.example:",
            "https://paste.example:03000",
            "https://paste.example:70000",
            "https://:3000",
        ] {
            clear_test_env();
            env::set_var("ADMIN_PUBKEY", TEST_PUBKEY_B64);
            env::set_var("VALKEY_URL", "redis://127.0.0.1:6379");
            env::set_var("PUBLIC_ORIGIN", origin);
            let err = Config::from_env().unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue(ref s, _) if s == "PUBLIC_ORIGIN"),
                "expected InvalidValue for PUBLIC_ORIGIN={:?}, got {:?}",
                origin,
                err
            );
        }
        clear_test_env();
    }
}
