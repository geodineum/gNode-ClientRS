//! Typed error definitions for `gnode-client`.
//!
//! Error messages and `Debug` representations strictly redact credential URLs
//! so passwords can never leak into logs, traces, or panic output.

use thiserror::Error;

/// Crate-wide result alias.
pub type Result<T> = std::result::Result<T, GNodeError>;

/// Errors returned by [`crate::GNodeClient`], async client, and helper modules.
#[derive(Debug, Error)]
pub enum GNodeError {
    /// Invalid or incomplete client configuration.
    #[error("configuration error: {0}")]
    Config(String),

    /// Filesystem or local I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// ValKey / Redis transport or protocol error (with any embedded URL credentials redacted).
    #[error("ValKey error: {0}")]
    Redis(String),

    /// JSON serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Attempted to execute an `FCALL` / `FCALL_RO` function outside the gNode allowlist.
    #[error("FCALL function '{function}' rejected by client allowlist")]
    DisallowedFcall {
        /// The rejected function name.
        function: String,
    },

    /// The gNode daemon returned a structured error response for a command.
    #[error("gNode command '{command}' (request {request_id}) failed: {message}")]
    CommandError {
        /// Command name that failed.
        command: String,
        /// Request correlation identifier.
        request_id: String,
        /// Daemon-reported error message.
        message: String,
    },

    /// Timed out waiting for a daemon reply on `{site}:res:{req_id}`.
    #[error("timed out after {timeout_ms}ms waiting for '{command}' reply (request {request_id})")]
    Timeout {
        /// Command name that timed out.
        command: String,
        /// Request correlation identifier.
        request_id: String,
        /// Elapsed timeout in milliseconds.
        timeout_ms: u64,
    },

    /// The wire response could not be parsed according to the gNode contract.
    #[error("invalid response payload: {0}")]
    InvalidResponse(String),

    /// Cryptographic key, signature, or KEM error.
    #[error("cryptographic error: {0}")]
    Crypto(String),
}

impl From<redis::RedisError> for GNodeError {
    fn from(err: redis::RedisError) -> Self {
        GNodeError::Redis(redact_credentials(&err.to_string()))
    }
}

/// Scrubs any `redis://user:password@` or `rediss://user:password@` credential
/// segments from error strings before storing or formatting them.
pub(crate) fn redact_credentials(input: &str) -> String {
    let mut out = input.to_string();
    for scheme in ["rediss://", "redis://"] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(scheme) {
            let start = search_from + rel + scheme.len();
            let rest = &out[start..];
            // Find end of authority segment (first '/', '#', '?', whitespace, or end of string)
            let auth_end = rest
                .find(|c: char| c == '/' || c == '#' || c == '?' || c.is_whitespace())
                .unwrap_or(rest.len());
            let authority = &rest[..auth_end];
            if let Some(at_pos) = authority.rfind('@') {
                let userinfo = &authority[..at_pos];
                let replacement = match userinfo.split_once(':') {
                    Some((user, _)) if !user.is_empty() => format!("{user}:***"),
                    _ => "***".to_string(),
                };
                out.replace_range(start..start + at_pos, &replacement);
                search_from = start + replacement.len() + 1;
            } else {
                search_from = start + auth_end;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_redis_url_passwords_in_errors() {
        let leaked = "failed to connect to redis://gnode_client_site:SuperSecret123!@127.0.0.1:47445/0";
        let scrubbed = redact_credentials(leaked);
        assert!(!scrubbed.contains("SuperSecret123!"));
        assert!(scrubbed.contains("redis://gnode_client_site:***@127.0.0.1:47445/0"));

        let tls_leaked = "rediss://:OnlyPass@valkey.internal:6379#insecure";
        let tls_scrubbed = redact_credentials(tls_leaked);
        assert!(!tls_scrubbed.contains("OnlyPass"));
        assert!(tls_scrubbed.contains("rediss://***@valkey.internal:6379#insecure"));
    }
}
