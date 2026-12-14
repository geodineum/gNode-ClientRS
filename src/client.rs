//! Synchronous ([`GNodeClient`]) and asynchronous ([`AsyncGNodeClient`]) clients
//! for the gNode ValKey wire protocol.
//!
//! Both clients expose the exact same ergonomic API surface:
//! - Unified command stream dispatch (`XADD` + bounded backoff polling of `{site}:res:{id}`)
//! - Inter-service relay (`_rt`)
//! - Client-allowlisted `FCALL` and `FCALL_RO`
//! - COMMS queue (`{site}:gnode:comms:{env}`) and health (`{site}:gnode:health`) writers
//! - Typed service registration, Horon discovery (`geometric_discover`,
//!   `stratified_discover`, `pareto_discover`), and custom topology commands

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::auth::ClientConfig;
use crate::error::{GNodeError, Result};
use crate::keys;
use crate::pq::{ALG_MLKEM768, ML_KEM_768_EK_LEN};
use crate::receipt::parse_pubkey_entry;
use crate::topology::{
    CustomDiscoverQuery, CustomEntityUpsert, CustomTopologySpec, DiscoverQuery, ServiceDeclaration,
    StratifiedQuerySpec,
};
use crate::wire::{now_epoch_ms, CommandEnvelope, FcallAllowlist, ResponseEnvelope};

/// Initial backoff interval when polling `{site}:res:{id}` (2 ms).
const POLL_INITIAL_MS: u64 = 2;
/// Maximum backoff interval when polling `{site}:res:{id}` (25 ms).
const POLL_MAX_MS: u64 = 25;

// ─────────────────────────────────────────────────────────────────────────────
// Synchronous client
// ─────────────────────────────────────────────────────────────────────────────

/// Synchronous gNode client backed by a single [`redis::Connection`].
pub struct GNodeClient {
    config: ClientConfig,
    client: redis::Client,
    conn: redis::Connection,
}

impl std::fmt::Debug for GNodeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GNodeClient")
            .field("config", &self.config)
            .finish()
    }
}

impl GNodeClient {
    /// Open a synchronous connection to ValKey using `config`.
    pub fn connect(config: ClientConfig) -> Result<Self> {
        config.prepare_tls()?;
        let client = redis::Client::open(config.redis_url())?;
        let conn = client.get_connection()?;
        Ok(Self {
            config,
            client,
            conn,
        })
    }

    /// Access the active client configuration (password is redacted in `Debug`).
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Replace the underlying TCP connection with a fresh connection to ValKey.
    pub fn reconnect(&mut self) -> Result<()> {
        self.conn = self.client.get_connection()?;
        Ok(())
    }

    /// Issue a ValKey `PING` healthcheck.
    pub fn ping(&mut self) -> Result<String> {
        let pong: String = redis::cmd("PING").query(&mut self.conn)?;
        Ok(pong)
    }

    /// Send a command on `{site}:gnode:unified:{env}` and poll `{site}:res:{id}`
    /// using [`ClientConfig::default_timeout`].
    pub fn send_command(&mut self, cmd: &str, params: Value) -> Result<ResponseEnvelope> {
        self.send_command_with_timeout(cmd, params, self.config.default_timeout)
    }

    /// Send a command on `{site}:gnode:unified:{env}` and poll `{site}:res:{id}`
    /// with bounded backoff up to `timeout`.
    pub fn send_command_with_timeout(
        &mut self,
        cmd: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<ResponseEnvelope> {
        let envelope = CommandEnvelope::new(cmd, params, &self.config.site, &self.config.node_id);
        self.dispatch_and_poll(&envelope, timeout)
    }

    /// Relay a command to another service by setting `_rt = target`.
    pub fn relay(&mut self, target: &str, cmd: &str, params: Value) -> Result<ResponseEnvelope> {
        self.relay_with_timeout(target, cmd, params, self.config.default_timeout)
    }

    /// Relay a command to `target` (`_rt`) with an explicit timeout.
    pub fn relay_with_timeout(
        &mut self,
        target: &str,
        cmd: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<ResponseEnvelope> {
        let envelope = CommandEnvelope::new(cmd, params, &self.config.site, &self.config.node_id)
            .with_relay_target(target);
        self.dispatch_and_poll(&envelope, timeout)
    }

    /// Execute an allowlist-validated ValKey `FCALL`.
    ///
    /// Rejects disallowed function names BEFORE any wire I/O occurs.
    pub fn fcall(&mut self, func: &str, keys: &[&str], args: &[&str]) -> Result<Value> {
        FcallAllowlist::validate(func)?;
        let cmd = build_fcall_cmd("FCALL", func, keys, args);
        let raw: redis::Value = cmd.query(&mut self.conn)?;
        Ok(redis_value_to_json(raw))
    }

    /// Execute an allowlist-validated read-only ValKey `FCALL_RO`.
    ///
    /// Rejects disallowed function names BEFORE any wire I/O occurs.
    pub fn fcall_ro(&mut self, func: &str, keys: &[&str], args: &[&str]) -> Result<Value> {
        FcallAllowlist::validate(func)?;
        let cmd = build_fcall_cmd("FCALL_RO", func, keys, args);
        let raw: redis::Value = cmd.query(&mut self.conn)?;
        Ok(redis_value_to_json(raw))
    }

    /// Queue a message onto `{site}:gnode:comms:{env}`, always stamping the
    /// authoritative top-level scalar `environment` field for COMMS DTAP gating.
    pub fn queue_comms(&mut self, payload: Value) -> Result<String> {
        let fields = prepare_comms_fields(payload, &self.config.site, &self.config.env)?;
        let stream = keys::comms_stream(&self.config.site, &self.config.env);
        let cmd = build_xadd_cmd(&stream, &fields);
        let entry_id: String = cmd.query(&mut self.conn)?;
        Ok(entry_id)
    }

    /// Publish health metrics onto `{site}:gnode:health` (no environment suffix).
    pub fn publish_health(&mut self, metrics: Value) -> Result<String> {
        let fields = prepare_health_fields(metrics)?;
        let stream = keys::health_stream(&self.config.site);
        let cmd = build_xadd_cmd(&stream, &fields);
        let entry_id: String = cmd.query(&mut self.conn)?;
        Ok(entry_id)
    }

    /// Register or update a service on the one topology (`registerService`).
    pub fn register_service(&mut self, decl: &ServiceDeclaration) -> Result<ResponseEnvelope> {
        self.send_command("registerService", serde_json::to_value(decl)?)
    }

    /// Deregister a service from the one topology (`deregisterService`).
    pub fn deregister_service(&mut self, service_id: &str) -> Result<ResponseEnvelope> {
        self.send_command("deregisterService", json!({ "service_id": service_id }))
    }

    /// Run one-topology capability/axis discovery (`geometric_discover`).
    pub fn geometric_discover(&mut self, query: &DiscoverQuery) -> Result<ResponseEnvelope> {
        self.send_command("geometric_discover", serde_json::to_value(query)?)
    }

    /// Run two-stage Horon stratified SLA discovery (`stratified_discover`).
    pub fn stratified_discover(&mut self, query: &StratifiedQuerySpec) -> Result<ResponseEnvelope> {
        self.send_command("stratified_discover", serde_json::to_value(query)?)
    }

    /// Compute the exact Horon multi-objective Pareto frontier (`pareto_discover`).
    pub fn pareto_discover(&mut self, query: &StratifiedQuerySpec) -> Result<ResponseEnvelope> {
        self.send_command("pareto_discover", serde_json::to_value(query)?)
    }

    /// Create a named custom topology (`custom_topo_create`).
    pub fn custom_topo_create(&mut self, spec: &CustomTopologySpec) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_create", serde_json::to_value(spec)?)
    }

    /// Upsert an entity in a custom topology (`custom_topo_upsert`).
    pub fn custom_topo_upsert(&mut self, entity: &CustomEntityUpsert) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_upsert", serde_json::to_value(entity)?)
    }

    /// Delete an entity from a custom topology (`custom_topo_delete_entity`).
    pub fn custom_topo_delete_entity(
        &mut self,
        topology: &str,
        entity_id: &str,
    ) -> Result<ResponseEnvelope> {
        self.send_command(
            "custom_topo_delete_entity",
            json!({ "topology": topology, "entity_id": entity_id }),
        )
    }

    /// Query a custom topology (`custom_topo_discover`).
    pub fn custom_topo_discover(
        &mut self,
        query: &CustomDiscoverQuery,
    ) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_discover", serde_json::to_value(query)?)
    }

    /// List registered custom topologies (`custom_topo_list`).
    pub fn custom_topo_list(&mut self) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_list", json!({}))
    }

    /// Drop a custom topology (`custom_topo_drop`).
    pub fn custom_topo_drop(&mut self, topology: &str) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_drop", json!({ "topology": topology }))
    }

    /// Checkpoint a custom topology (`custom_topo_checkpoint`).
    pub fn custom_topo_checkpoint(&mut self, topology: &str) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_checkpoint", json!({ "topology": topology }))
    }

    /// Provision a direct inter-service channel (`channel_open`) carrying an
    /// ML-KEM-768 encapsulation key (`pq_ek_hex`) for post-quantum key exchange.
    pub fn channel_open_pq(
        &mut self,
        target_site: &str,
        mode: &str,
        pq_ek_hex: &str,
        extra_params: Option<Value>,
    ) -> Result<ResponseEnvelope> {
        let params = build_channel_open_pq_params(
            target_site,
            mode,
            &self.config.env,
            pq_ek_hex,
            extra_params,
        )?;
        self.send_command("channel_open", params)
    }

    /// Perform an ML-KEM-768 direct-channel handshake (`pq_handshake`).
    pub fn pq_handshake(
        &mut self,
        channel_id: &str,
        pq_ek_hex: &str,
    ) -> Result<ResponseEnvelope> {
        let params = build_pq_handshake_params(channel_id, pq_ek_hex)?;
        self.send_command("pq_handshake", params)
    }

    /// Resolve a receipt signer's `(alg, pubkey_bytes)` from
    /// `{constellation}:gnode:receipt_pubkeys`.
    pub fn resolve_receipt_pubkey(
        &mut self,
        constellation: &str,
        signer_id: &str,
    ) -> Result<Option<(String, Vec<u8>)>> {
        let key = keys::receipt_pubkeys_hash(constellation);
        let raw: Option<String> = redis::cmd("HGET")
            .arg(&key)
            .arg(signer_id)
            .query(&mut self.conn)?;
        Ok(raw.and_then(|entry| parse_pubkey_entry(&entry)))
    }

    fn dispatch_and_poll(
        &mut self,
        envelope: &CommandEnvelope,
        timeout: Duration,
    ) -> Result<ResponseEnvelope> {
        let stream = keys::unified_stream(&self.config.site, &self.config.env);
        let fields = envelope.to_xadd_fields();
        let mut xadd = redis::cmd("XADD");
        xadd.arg(&stream).arg("*");
        for (k, v) in &fields {
            xadd.arg(*k).arg(v);
        }
        let _entry_id: String = xadd.query(&mut self.conn)?;

        let res_key = keys::response_key(&self.config.site, &envelope.id);
        let deadline = Instant::now() + timeout;
        let mut backoff_ms = POLL_INITIAL_MS;

        loop {
            let raw: Option<String> = redis::cmd("GET").arg(&res_key).query(&mut self.conn)?;
            if let Some(body) = raw {
                return ResponseEnvelope::from_json(&body);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(GNodeError::Timeout {
                    command: envelope.c.clone(),
                    request_id: envelope.id.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            let sleep_dur = Duration::from_millis(backoff_ms).min(remaining);
            std::thread::sleep(sleep_dur);
            backoff_ms = (backoff_ms * 2).min(POLL_MAX_MS);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Asynchronous client
// ─────────────────────────────────────────────────────────────────────────────

/// Asynchronous gNode client backed by a [`redis::aio::MultiplexedConnection`].
#[cfg(feature = "async")]
pub struct AsyncGNodeClient {
    config: ClientConfig,
    client: redis::Client,
    conn: redis::aio::MultiplexedConnection,
}

#[cfg(feature = "async")]
impl std::fmt::Debug for AsyncGNodeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncGNodeClient")
            .field("config", &self.config)
            .finish()
    }
}

#[cfg(feature = "async")]
impl AsyncGNodeClient {
    /// Open an asynchronous multiplexed connection to ValKey using `config`.
    pub async fn connect(config: ClientConfig) -> Result<Self> {
        config.prepare_tls()?;
        let client = redis::Client::open(config.redis_url())?;
        let conn = client.get_multiplexed_async_connection().await?;
        Ok(Self {
            config,
            client,
            conn,
        })
    }

    /// Access the active client configuration (password is redacted in `Debug`).
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Re-establish the multiplexed ValKey connection.
    pub async fn reconnect(&mut self) -> Result<()> {
        self.conn = self.client.get_multiplexed_async_connection().await?;
        Ok(())
    }

    /// Issue an async ValKey `PING` healthcheck.
    pub async fn ping(&mut self) -> Result<String> {
        let pong: String = redis::cmd("PING").query_async(&mut self.conn).await?;
        Ok(pong)
    }

    /// Send a command on `{site}:gnode:unified:{env}` and poll `{site}:res:{id}`
    /// using [`ClientConfig::default_timeout`].
    pub async fn send_command(&mut self, cmd: &str, params: Value) -> Result<ResponseEnvelope> {
        self.send_command_with_timeout(cmd, params, self.config.default_timeout)
            .await
    }

    /// Send a command on `{site}:gnode:unified:{env}` and poll `{site}:res:{id}`
    /// with bounded async backoff up to `timeout`.
    pub async fn send_command_with_timeout(
        &mut self,
        cmd: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<ResponseEnvelope> {
        let envelope = CommandEnvelope::new(cmd, params, &self.config.site, &self.config.node_id);
        self.dispatch_and_poll(&envelope, timeout).await
    }

    /// Relay a command to another service by setting `_rt = target`.
    pub async fn relay(
        &mut self,
        target: &str,
        cmd: &str,
        params: Value,
    ) -> Result<ResponseEnvelope> {
        self.relay_with_timeout(target, cmd, params, self.config.default_timeout)
            .await
    }

    /// Relay a command to `target` (`_rt`) with an explicit timeout.
    pub async fn relay_with_timeout(
        &mut self,
        target: &str,
        cmd: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<ResponseEnvelope> {
        let envelope = CommandEnvelope::new(cmd, params, &self.config.site, &self.config.node_id)
            .with_relay_target(target);
        self.dispatch_and_poll(&envelope, timeout).await
    }

    /// Execute an allowlist-validated ValKey `FCALL`.
    ///
    /// Rejects disallowed function names BEFORE any wire I/O occurs.
    pub async fn fcall(&mut self, func: &str, keys: &[&str], args: &[&str]) -> Result<Value> {
        FcallAllowlist::validate(func)?;
        let cmd = build_fcall_cmd("FCALL", func, keys, args);
        let raw: redis::Value = cmd.query_async(&mut self.conn).await?;
        Ok(redis_value_to_json(raw))
    }

    /// Execute an allowlist-validated read-only ValKey `FCALL_RO`.
    ///
    /// Rejects disallowed function names BEFORE any wire I/O occurs.
    pub async fn fcall_ro(&mut self, func: &str, keys: &[&str], args: &[&str]) -> Result<Value> {
        FcallAllowlist::validate(func)?;
        let cmd = build_fcall_cmd("FCALL_RO", func, keys, args);
        let raw: redis::Value = cmd.query_async(&mut self.conn).await?;
        Ok(redis_value_to_json(raw))
    }

    /// Queue a message onto `{site}:gnode:comms:{env}`, stamping top-level
    /// scalar `environment` for COMMS DTAP gating.
    pub async fn queue_comms(&mut self, payload: Value) -> Result<String> {
        let fields = prepare_comms_fields(payload, &self.config.site, &self.config.env)?;
        let stream = keys::comms_stream(&self.config.site, &self.config.env);
        let cmd = build_xadd_cmd(&stream, &fields);
        let entry_id: String = cmd.query_async(&mut self.conn).await?;
        Ok(entry_id)
    }

    /// Publish health metrics onto `{site}:gnode:health` (no environment suffix).
    pub async fn publish_health(&mut self, metrics: Value) -> Result<String> {
        let fields = prepare_health_fields(metrics)?;
        let stream = keys::health_stream(&self.config.site);
        let cmd = build_xadd_cmd(&stream, &fields);
        let entry_id: String = cmd.query_async(&mut self.conn).await?;
        Ok(entry_id)
    }

    /// Register or update a service on the one topology (`registerService`).
    pub async fn register_service(&mut self, decl: &ServiceDeclaration) -> Result<ResponseEnvelope> {
        self.send_command("registerService", serde_json::to_value(decl)?)
            .await
    }

    /// Deregister a service from the one topology (`deregisterService`).
    pub async fn deregister_service(&mut self, service_id: &str) -> Result<ResponseEnvelope> {
        self.send_command("deregisterService", json!({ "service_id": service_id }))
            .await
    }

    /// Run one-topology capability/axis discovery (`geometric_discover`).
    pub async fn geometric_discover(&mut self, query: &DiscoverQuery) -> Result<ResponseEnvelope> {
        self.send_command("geometric_discover", serde_json::to_value(query)?)
            .await
    }

    /// Run two-stage Horon stratified SLA discovery (`stratified_discover`).
    pub async fn stratified_discover(
        &mut self,
        query: &StratifiedQuerySpec,
    ) -> Result<ResponseEnvelope> {
        self.send_command("stratified_discover", serde_json::to_value(query)?)
            .await
    }

    /// Compute the exact Horon multi-objective Pareto frontier (`pareto_discover`).
    pub async fn pareto_discover(
        &mut self,
        query: &StratifiedQuerySpec,
    ) -> Result<ResponseEnvelope> {
        self.send_command("pareto_discover", serde_json::to_value(query)?)
            .await
    }

    /// Create a named custom topology (`custom_topo_create`).
    pub async fn custom_topo_create(
        &mut self,
        spec: &CustomTopologySpec,
    ) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_create", serde_json::to_value(spec)?)
            .await
    }

    /// Upsert an entity in a custom topology (`custom_topo_upsert`).
    pub async fn custom_topo_upsert(
        &mut self,
        entity: &CustomEntityUpsert,
    ) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_upsert", serde_json::to_value(entity)?)
            .await
    }

    /// Delete an entity from a custom topology (`custom_topo_delete_entity`).
    pub async fn custom_topo_delete_entity(
        &mut self,
        topology: &str,
        entity_id: &str,
    ) -> Result<ResponseEnvelope> {
        self.send_command(
            "custom_topo_delete_entity",
            json!({ "topology": topology, "entity_id": entity_id }),
        )
        .await
    }

    /// Query a custom topology (`custom_topo_discover`).
    pub async fn custom_topo_discover(
        &mut self,
        query: &CustomDiscoverQuery,
    ) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_discover", serde_json::to_value(query)?)
            .await
    }

    /// List registered custom topologies (`custom_topo_list`).
    pub async fn custom_topo_list(&mut self) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_list", json!({})).await
    }

    /// Drop a custom topology (`custom_topo_drop`).
    pub async fn custom_topo_drop(&mut self, topology: &str) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_drop", json!({ "topology": topology }))
            .await
    }

    /// Checkpoint a custom topology (`custom_topo_checkpoint`).
    pub async fn custom_topo_checkpoint(&mut self, topology: &str) -> Result<ResponseEnvelope> {
        self.send_command("custom_topo_checkpoint", json!({ "topology": topology }))
            .await
    }

    /// Provision a direct inter-service channel (`channel_open`) carrying an
    /// ML-KEM-768 encapsulation key (`pq_ek_hex`) for post-quantum key exchange.
    pub async fn channel_open_pq(
        &mut self,
        target_site: &str,
        mode: &str,
        pq_ek_hex: &str,
        extra_params: Option<Value>,
    ) -> Result<ResponseEnvelope> {
        let params = build_channel_open_pq_params(
            target_site,
            mode,
            &self.config.env,
            pq_ek_hex,
            extra_params,
        )?;
        self.send_command("channel_open", params).await
    }

    /// Perform an ML-KEM-768 direct-channel handshake (`pq_handshake`).
    pub async fn pq_handshake(
        &mut self,
        channel_id: &str,
        pq_ek_hex: &str,
    ) -> Result<ResponseEnvelope> {
        let params = build_pq_handshake_params(channel_id, pq_ek_hex)?;
        self.send_command("pq_handshake", params).await
    }

    /// Resolve a receipt signer's `(alg, pubkey_bytes)` from
    /// `{constellation}:gnode:receipt_pubkeys`.
    pub async fn resolve_receipt_pubkey(
        &mut self,
        constellation: &str,
        signer_id: &str,
    ) -> Result<Option<(String, Vec<u8>)>> {
        let key = keys::receipt_pubkeys_hash(constellation);
        let raw: Option<String> = redis::cmd("HGET")
            .arg(&key)
            .arg(signer_id)
            .query_async(&mut self.conn)
            .await?;
        Ok(raw.and_then(|entry| parse_pubkey_entry(&entry)))
    }

    async fn dispatch_and_poll(
        &mut self,
        envelope: &CommandEnvelope,
        timeout: Duration,
    ) -> Result<ResponseEnvelope> {
        let stream = keys::unified_stream(&self.config.site, &self.config.env);
        let fields = envelope.to_xadd_fields();
        let mut xadd = redis::cmd("XADD");
        xadd.arg(&stream).arg("*");
        for (k, v) in &fields {
            xadd.arg(*k).arg(v);
        }
        let _entry_id: String = xadd.query_async(&mut self.conn).await?;

        let res_key = keys::response_key(&self.config.site, &envelope.id);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut backoff_ms = POLL_INITIAL_MS;

        loop {
            let raw: Option<String> = redis::cmd("GET")
                .arg(&res_key)
                .query_async(&mut self.conn)
                .await?;
            if let Some(body) = raw {
                return ResponseEnvelope::from_json(&body);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(GNodeError::Timeout {
                    command: envelope.c.clone(),
                    request_id: envelope.id.clone(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            let sleep_dur = Duration::from_millis(backoff_ms).min(remaining);
            tokio::time::sleep(sleep_dur).await;
            backoff_ms = (backoff_ms * 2).min(POLL_MAX_MS);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

fn validate_pq_ek_hex(pq_ek_hex: &str) -> Result<()> {
    let bytes = hex::decode(pq_ek_hex)
        .map_err(|e| GNodeError::Crypto(format!("invalid ML-KEM-768 pq_ek_hex: {e}")))?;
    if bytes.len() != ML_KEM_768_EK_LEN {
        return Err(GNodeError::Crypto(format!(
            "invalid ML-KEM-768 encapsulation key length: expected {ML_KEM_768_EK_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(())
}

fn build_channel_open_pq_params(
    target_site: &str,
    mode: &str,
    default_env: &str,
    pq_ek_hex: &str,
    extra_params: Option<Value>,
) -> Result<Value> {
    if target_site.trim().is_empty() {
        return Err(GNodeError::Config(
            "channel_open_pq target_site must not be empty".to_string(),
        ));
    }
    if mode != "temporary" && mode != "persistent" {
        return Err(GNodeError::Config(format!(
            "channel_open_pq mode must be 'temporary' or 'persistent', got '{mode}'"
        )));
    }
    validate_pq_ek_hex(pq_ek_hex)?;

    let mut obj = match extra_params {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => {
            return Err(GNodeError::Config(
                "channel_open_pq extra_params must be a JSON object".to_string(),
            ))
        }
    };

    obj.insert("target_site".to_string(), json!(target_site));
    obj.insert("mode".to_string(), json!(mode));
    obj.entry("environment".to_string())
        .or_insert_with(|| json!(default_env));
    obj.insert("pq_kem".to_string(), json!(ALG_MLKEM768));
    obj.insert("pq_ek_hex".to_string(), json!(pq_ek_hex));
    Ok(Value::Object(obj))
}

fn build_pq_handshake_params(channel_id: &str, pq_ek_hex: &str) -> Result<Value> {
    if channel_id.trim().is_empty() {
        return Err(GNodeError::Config(
            "pq_handshake channel_id must not be empty".to_string(),
        ));
    }
    validate_pq_ek_hex(pq_ek_hex)?;
    Ok(json!({
        "channel_id": channel_id,
        "pq_kem": ALG_MLKEM768,
        "pq_ek_hex": pq_ek_hex,
    }))
}

fn build_fcall_cmd(op: &str, func: &str, keys: &[&str], args: &[&str]) -> redis::Cmd {
    let mut cmd = redis::cmd(op);
    cmd.arg(func).arg(keys.len());
    for k in keys {
        cmd.arg(*k);
    }
    for a in args {
        cmd.arg(*a);
    }
    cmd
}

fn build_xadd_cmd(stream: &str, fields: &[(String, String)]) -> redis::Cmd {
    let mut cmd = redis::cmd("XADD");
    cmd.arg(stream).arg("*");
    for (k, v) in fields {
        cmd.arg(k).arg(v);
    }
    cmd
}

fn prepare_comms_fields(payload: Value, site: &str, env: &str) -> Result<Vec<(String, String)>> {
    let mut obj = match payload {
        Value::Object(m) => m,
        _ => {
            return Err(GNodeError::Config(
                "queue_comms payload must be a JSON object".to_string(),
            ))
        }
    };
    // Always stamp authoritative scalar `environment` for COMMS DTAP gating.
    obj.insert("environment".to_string(), Value::String(env.to_string()));
    obj.entry("site_id".to_string())
        .or_insert_with(|| Value::String(site.to_string()));
    Ok(flatten_object_to_xadd_fields(obj))
}

fn prepare_health_fields(metrics: Value) -> Result<Vec<(String, String)>> {
    let mut obj = match metrics {
        Value::Object(m) => m,
        _ => {
            return Err(GNodeError::Config(
                "publish_health metrics must be a JSON object".to_string(),
            ))
        }
    };
    obj.entry("ts".to_string())
        .or_insert_with(|| Value::String(now_epoch_ms().to_string()));
    Ok(flatten_object_to_xadd_fields(obj))
}

fn flatten_object_to_xadd_fields(obj: serde_json::Map<String, Value>) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(obj.len());
    for (k, v) in obj {
        match v {
            Value::Null => {}
            Value::String(s) => out.push((k, s)),
            Value::Bool(b) => out.push((k, b.to_string())),
            Value::Number(n) => out.push((k, n.to_string())),
            other => out.push((k, other.to_string())),
        }
    }
    out
}

fn redis_value_to_json(val: redis::Value) -> Value {
    match val {
        redis::Value::Nil => Value::Null,
        redis::Value::Int(i) => json!(i),
        redis::Value::Double(f) => json!(f),
        redis::Value::Boolean(b) => json!(b),
        redis::Value::Okay => Value::String("OK".to_string()),
        redis::Value::SimpleString(s) => parse_json_or_string(s),
        redis::Value::BulkString(bytes) => match String::from_utf8(bytes) {
            Ok(s) => parse_json_or_string(s),
            Err(e) => Value::String(hex::encode(e.into_bytes())),
        },
        redis::Value::Array(items) | redis::Value::Set(items) => {
            Value::Array(items.into_iter().map(redis_value_to_json).collect())
        }
        redis::Value::Map(pairs) => {
            let mut map = serde_json::Map::with_capacity(pairs.len());
            for (k, v) in pairs {
                let key_str = match redis_value_to_json(k) {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                map.insert(key_str, redis_value_to_json(v));
            }
            Value::Object(map)
        }
        other => Value::String(format!("{other:?}")),
    }
}

fn parse_json_or_string(s: String) -> Value {
    let trimmed = s.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            return parsed;
        }
    }
    Value::String(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comms_stamps_authoritative_environment_and_flattens_nested() {
        let fields = prepare_comms_fields(
            json!({
                "type": "alert",
                "environment": "wrong-env-override",
                "priority": 2,
                "content": { "subject": "Hi", "body": "Test" }
            }),
            "acme",
            "staging",
        )
        .unwrap();

        let map: std::collections::HashMap<String, String> = fields.into_iter().collect();
        assert_eq!(map.get("environment").map(String::as_str), Some("staging"));
        assert_eq!(map.get("site_id").map(String::as_str), Some("acme"));
        assert_eq!(map.get("priority").map(String::as_str), Some("2"));
        let content: Value = serde_json::from_str(map.get("content").unwrap()).unwrap();
        assert_eq!(content["subject"], "Hi");
    }

    #[test]
    fn health_stamps_ts_and_rejects_non_object() {
        let fields = prepare_health_fields(json!({"cpu": 0.42, "ok": true})).unwrap();
        let map: std::collections::HashMap<String, String> = fields.into_iter().collect();
        assert_eq!(map.get("cpu").map(String::as_str), Some("0.42"));
        assert_eq!(map.get("ok").map(String::as_str), Some("true"));
        assert!(map.contains_key("ts"));

        assert!(prepare_health_fields(json!(["not-an-object"])).is_err());
    }

    #[test]
    fn redis_value_json_decoding_handles_pcall_json_strings() {
        let bulk = redis::Value::BulkString(br#"{"ok":true,"count":3}"#.to_vec());
        assert_eq!(redis_value_to_json(bulk), json!({"ok": true, "count": 3}));

        let plain = redis::Value::BulkString(b"hello".to_vec());
        assert_eq!(redis_value_to_json(plain), json!("hello"));
    }

    #[test]
    fn pq_channel_open_and_handshake_param_builders_validate_inputs() {
        let kp = crate::pq::MlKem768Keypair::generate();
        let ek_hex = kp.encapsulation_key_hex();

        let params = build_channel_open_pq_params(
            "site_b",
            "persistent",
            "production",
            &ek_hex,
            Some(json!({"ttl_seconds": 600, "metadata": {"purpose": "sync"}})),
        )
        .unwrap();
        assert_eq!(params["target_site"], "site_b");
        assert_eq!(params["mode"], "persistent");
        assert_eq!(params["environment"], "production");
        assert_eq!(params["pq_kem"], "ml-kem-768");
        assert_eq!(params["pq_ek_hex"], ek_hex);
        assert_eq!(params["ttl_seconds"], 600);
        assert_eq!(params["metadata"]["purpose"], "sync");

        // Invalid mode, empty target, bad key length, non-object extra_params rejected
        assert!(build_channel_open_pq_params("", "temporary", "prod", &ek_hex, None).is_err());
        assert!(build_channel_open_pq_params("site_b", "invalid", "prod", &ek_hex, None).is_err());
        assert!(build_channel_open_pq_params("site_b", "temporary", "prod", "deadbeef", None).is_err());
        assert!(
            build_channel_open_pq_params("site_b", "temporary", "prod", &ek_hex, Some(json!([])))
                .is_err()
        );

        let hs = build_pq_handshake_params("ch_1234", &ek_hex).unwrap();
        assert_eq!(hs["channel_id"], "ch_1234");
        assert_eq!(hs["pq_kem"], "ml-kem-768");
        assert_eq!(hs["pq_ek_hex"], ek_hex);

        assert!(build_pq_handshake_params("", &ek_hex).is_err());
        assert!(build_pq_handshake_params("ch_1234", "not-hex!").is_err());
    }
}
