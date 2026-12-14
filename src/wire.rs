//! Canonical RESP3 wire envelopes and client-side `FCALL` allowlist enforcement.
//!
//! Field names strictly follow `gNode/daemon/src/utils.rs::field_names` and
//! `gNode/CONTRACT.scn.md` (emitting canonical short forms `t`, `id`, `c`, `p`,
//! `ss`, `sn`, `ts`, `_rt`, `_rr`, `pz`).

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::{GNodeError, Result};

/// Canonical command envelope written via `XADD` to `{site}:gnode:unified:{env}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEnvelope {
    /// Wire message type — always `"c"` for commands.
    pub t: String,
    /// Unique request correlation ID (UUIDv4).
    pub id: String,
    /// Command name.
    pub c: String,
    /// JSON-serialized parameter object.
    pub p: String,
    /// Source site / service ID.
    pub ss: String,
    /// Source node ID.
    pub sn: String,
    /// Unix epoch timestamp in milliseconds.
    pub ts: i64,
    /// Optional inter-service relay target (`_rt`).
    #[serde(rename = "_rt", default, skip_serializing_if = "Option::is_none")]
    pub relay_target: Option<String>,
    /// Optional relay reply-to stream (`_rr`).
    #[serde(rename = "_rr", default, skip_serializing_if = "Option::is_none")]
    pub relay_reply_to: Option<String>,
    /// Optional persistence mark (`pz`: `1` = keep, `0` = never keep).
    #[serde(rename = "pz", default, skip_serializing_if = "Option::is_none")]
    pub persist: Option<u8>,
}

impl CommandEnvelope {
    /// Construct a new command envelope with a fresh UUIDv4 `id` and current
    /// epoch-millisecond timestamp.
    ///
    /// If `params` is a JSON object (or `Null`), `_request_id` is stamped inside
    /// `p` unless already set, matching both gNode's `response_key::resolve` and
    /// `gSchedule/src/mesh.rs`.
    pub fn new(
        cmd: impl Into<String>,
        params: Value,
        source_site: impl Into<String>,
        source_node: impl Into<String>,
    ) -> Self {
        let id = Uuid::new_v4().to_string();
        let ts = now_epoch_ms();
        Self::with_id_and_ts(id, cmd, params, source_site, source_node, ts)
    }

    /// Construct a command envelope with an explicit `id` and `ts` (useful for
    /// deterministic tests or caller-supplied correlation IDs).
    pub fn with_id_and_ts(
        id: impl Into<String>,
        cmd: impl Into<String>,
        params: Value,
        source_site: impl Into<String>,
        source_node: impl Into<String>,
        ts: i64,
    ) -> Self {
        let id = id.into();
        let mut obj = match params {
            Value::Object(m) => m,
            Value::Null => serde_json::Map::new(),
            other => {
                let mut m = serde_json::Map::new();
                m.insert("value".to_string(), other);
                m
            }
        };
        let has_req_id = obj
            .get("_request_id")
            .and_then(Value::as_str)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if !has_req_id {
            obj.insert("_request_id".to_string(), Value::String(id.clone()));
        }

        Self {
            t: "c".to_string(),
            id,
            c: cmd.into(),
            p: Value::Object(obj).to_string(),
            ss: source_site.into(),
            sn: source_node.into(),
            ts,
            relay_target: None,
            relay_reply_to: None,
            persist: None,
        }
    }

    /// Set the inter-service relay target (`_rt`).
    pub fn with_relay_target(mut self, target: impl Into<String>) -> Self {
        self.relay_target = Some(target.into());
        self
    }

    /// Set the relay reply-to stream (`_rr`).
    pub fn with_relay_reply_to(mut self, reply_to: impl Into<String>) -> Self {
        self.relay_reply_to = Some(reply_to.into());
        self
    }

    /// Set the persistence mark (`pz`: `true` -> `1`, `false` -> `0`).
    pub fn with_persist(mut self, persist: bool) -> Self {
        self.persist = Some(u8::from(persist));
        self
    }

    /// Render the canonical `(field, value)` pairs for `XADD`.
    pub fn to_xadd_fields(&self) -> Vec<(&'static str, String)> {
        let mut fields = Vec::with_capacity(10);
        fields.push(("t", self.t.clone()));
        fields.push(("id", self.id.clone()));
        fields.push(("c", self.c.clone()));
        fields.push(("p", self.p.clone()));
        fields.push(("ss", self.ss.clone()));
        fields.push(("sn", self.sn.clone()));
        fields.push(("ts", self.ts.to_string()));
        if let Some(ref rt) = self.relay_target {
            fields.push(("_rt", rt.clone()));
        }
        if let Some(ref rr) = self.relay_reply_to {
            fields.push(("_rr", rr.clone()));
        }
        if let Some(pz) = self.persist {
            fields.push(("pz", pz.to_string()));
        }
        fields
    }
}

/// Canonical response payload written by gNode to `{site}:res:{req_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Request correlation identifier.
    #[serde(default, alias = "ri", alias = "request_id")]
    pub id: String,
    /// Status string (`"ok"` | `"error"`).
    #[serde(default, alias = "st", alias = "s")]
    pub status: String,
    /// Result payload (`Value::Null` on error or empty result).
    #[serde(default, alias = "r")]
    pub result: Value,
    /// Optional error message when `status != "ok"`.
    #[serde(default, alias = "e")]
    pub error: Option<String>,
    /// Daemon response timestamp (seconds as `f64`, per `response_key.rs`).
    #[serde(default, alias = "ts")]
    pub timestamp: Option<f64>,
}

impl ResponseEnvelope {
    /// Parse a raw JSON string fetched from `{site}:res:{req_id}`.
    pub fn from_json(raw: &str) -> Result<Self> {
        serde_json::from_str::<Self>(raw)
            .map_err(|e| GNodeError::InvalidResponse(format!("malformed response JSON: {e}")))
    }

    /// Returns `true` when the daemon reported `status == "ok"` (or `"success"`).
    pub fn is_ok(&self) -> bool {
        matches!(self.status.as_str(), "ok" | "success")
    }

    /// Convert the envelope into its `result` value, or return
    /// [`GNodeError::CommandError`] if the daemon reported a failure.
    pub fn into_result(self, command: &str) -> Result<Value> {
        if self.is_ok() {
            Ok(self.result)
        } else {
            let msg = self
                .error
                .unwrap_or_else(|| format!("command failed with status '{}'", self.status));
            Err(GNodeError::CommandError {
                command: command.to_string(),
                request_id: self.id,
                message: msg,
            })
        }
    }
}

/// Client-side allowlist for `FCALL` and `FCALL_RO` function names.
///
/// Enforces the exact contract pattern:
/// `^(GNODE|GCUBE|COMMS|GC|GCORE_MGR_(CONFIG|SECRETS))_[A-Z0-9_]+$`
/// strictly BEFORE any wire I/O occurs.
pub struct FcallAllowlist;

impl FcallAllowlist {
    /// Canonical regex pattern from `gNode/CONTRACT.scn.md`.
    pub const PATTERN: &'static str =
        "^(GNODE|GCUBE|COMMS|GC|GCORE_MGR_(CONFIG|SECRETS))_[A-Z0-9_]+$";

    const ALLOWED_PREFIXES: &'static [&'static str] = &[
        "GNODE_",
        "GCUBE_",
        "COMMS_",
        "GC_",
        "GCORE_MGR_CONFIG_",
        "GCORE_MGR_SECRETS_",
    ];

    /// Returns `true` iff `func` satisfies [`Self::PATTERN`].
    pub fn is_allowed(func: &str) -> bool {
        for prefix in Self::ALLOWED_PREFIXES {
            if let Some(rest) = func.strip_prefix(prefix) {
                return !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            }
        }
        false
    }

    /// Validate `func` against the allowlist, returning
    /// [`GNodeError::DisallowedFcall`] on violation.
    pub fn validate(func: &str) -> Result<()> {
        if Self::is_allowed(func) {
            Ok(())
        } else {
            Err(GNodeError::DisallowedFcall {
                function: func.to_string(),
            })
        }
    }
}

/// Current Unix epoch time in milliseconds.
pub(crate) fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn command_envelope_emits_canonical_fields() {
        let env = CommandEnvelope::with_id_and_ts(
            "req-123",
            "ping",
            json!({"echo": "hi"}),
            "acme",
            "node-1",
            1_700_000_000_000,
        )
        .with_relay_target("gflow")
        .with_relay_reply_to("{acme}:gnode:unified:production")
        .with_persist(true);

        let fields = env.to_xadd_fields();
        let find = |k: &str| fields.iter().find(|(fk, _)| *fk == k).map(|(_, v)| v.as_str());

        assert_eq!(find("t"), Some("c"));
        assert_eq!(find("id"), Some("req-123"));
        assert_eq!(find("c"), Some("ping"));
        assert_eq!(find("ss"), Some("acme"));
        assert_eq!(find("sn"), Some("node-1"));
        assert_eq!(find("ts"), Some("1700000000000"));
        assert_eq!(find("_rt"), Some("gflow"));
        assert_eq!(find("_rr"), Some("{acme}:gnode:unified:production"));
        assert_eq!(find("pz"), Some("1"));

        let parsed_p: Value = serde_json::from_str(find("p").unwrap()).unwrap();
        assert_eq!(parsed_p["echo"], "hi");
        assert_eq!(parsed_p["_request_id"], "req-123");
    }

    #[test]
    fn response_envelope_parses_canonical_and_error() {
        let ok_raw = r#"{"error":null,"id":"9fa6ab80","result":{"pong":true},"status":"ok","timestamp":1785445120.63}"#;
        let ok_env = ResponseEnvelope::from_json(ok_raw).unwrap();
        assert!(ok_env.is_ok());
        assert_eq!(ok_env.id, "9fa6ab80");
        assert_eq!(ok_env.timestamp, Some(1785445120.63));
        assert_eq!(ok_env.into_result("ping").unwrap(), json!({"pong": true}));

        let err_raw = r#"{"id":"bad-1","status":"error","result":null,"error":"unknown command"}"#;
        let err_env = ResponseEnvelope::from_json(err_raw).unwrap();
        assert!(!err_env.is_ok());
        let err = err_env.into_result("bogus").unwrap_err();
        assert!(matches!(err, GNodeError::CommandError { .. }));
    }

    #[test]
    fn fcall_allowlist_accepts_valid_and_rejects_invalid() {
        let allowed = [
            "GNODE_TOPO_GEN",
            "GNODE_SCHEMA_GET",
            "GCUBE_FACE_GET",
            "COMMS_QUEUE_STATS",
            "GC_CACHE_SET_V2",
            "GCORE_MGR_CONFIG_GET",
            "GCORE_MGR_SECRETS_ROTATE_1",
        ];
        for f in allowed {
            assert!(FcallAllowlist::is_allowed(f), "should allow {f}");
            assert!(FcallAllowlist::validate(f).is_ok());
        }

        let rejected = [
            "",
            "GNODE_",
            "gnode_topo_gen",
            "GNODE_TOPO-GEN",
            "GNODE_TOPO GEN",
            "FLUSHALL",
            "EVAL_ARBITRARY",
            "GCORE_MGR_OTHER_GET",
            "GCORE_MGR_CONFIG_",
            "GCORE_MGR_SECRETS_",
            "MY_GNODE_FN",
            "GNODE_TOPO\nEVIL",
        ];
        for f in rejected {
            assert!(!FcallAllowlist::is_allowed(f), "should reject {f}");
            assert!(matches!(
                FcallAllowlist::validate(f),
                Err(GNodeError::DisallowedFcall { .. })
            ));
        }
    }
}
