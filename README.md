# gNode-ClientRS (`gnode-client`)

Lean, modular, strongly-typed Rust client crate for the **gNode** Geodineum service mesh.

## Modules

| Module | Responsibility |
| --- | --- |
| `keys` | Canonical `{tag}` ValKey key builders (`unified_stream`, `placement_stream`, `response_key`, `health_stream`, `comms_stream`, `receipts_stream`, `broadcast_global`, `receipt_pubkeys_hash`) |
| `auth` | `ClientConfig::for_site` / `ClientConfig::from_env` credential resolution with redacted `Debug` and `redacted_url()` |
| `wire` | Canonical RESP3 `CommandEnvelope` (`t=c`), `ResponseEnvelope`, and pre-I/O `FcallAllowlist` |
| `client` | Synchronous `GNodeClient` and asynchronous `AsyncGNodeClient` with identical APIs |
| `topology` | Typed builders for `registerService`, `geometric_discover`, `stratified_discover`, `pareto_discover`, and `custom_topo_*` |
| `receipt` | Byte-exact `Receipt` verification supporting `ed25519`, `ml-dsa-65` (FIPS 204), `hybrid-ed25519-mldsa65`, and `hmac-sha3-256` |
| `pq` | ML-KEM-768 (FIPS 203) encapsulation/decapsulation and domain-separated SHA3-256 session key derivation |

## Quick Start

### Synchronous Client

```rust
use gnode_client::{
    ClientConfig, DiscoverQuery, FilterSpec, GNodeClient, ObjectiveSpec,
    ServiceDeclaration, StratifiedQuerySpec,
};
use serde_json::json;

fn main() -> gnode_client::Result<()> {
    let config = ClientConfig::from_env("my_service", "production");
    let mut client = GNodeClient::connect(config)?;

    // Register a service with placement and REACH labels
    let decl = ServiceDeclaration::new("my_service", "daemon")
        .environment("production")
        .axis_words("protocol", ["gnode_stream"])
        .axis_words("domain", ["inference"])
        .on_node("node-eu-1")
        .holds(["internal"]);
    client.register_service(&decl)?.into_result("registerService")?;

    // One-topology discovery
    let found = client
        .geometric_discover(
            &DiscoverQuery::new()
                .layer("daemon")
                .facet("domain", "inference")
                .limit(5),
        )?
        .into_result("geometric_discover")?;
    println!("geometric_discover: {found}");

    // Horon two-stage stratified SLA discovery
    let ranked = client
        .stratified_discover(
            &StratifiedQuerySpec::new()
                .filter(FilterSpec::eq("region", "eu-central"))
                .objective(ObjectiveSpec::at_least("vram_gb", "80").with_weight("2"))
                .objective(ObjectiveSpec::at_most("latency_ms", "50"))
                .limit(3),
        )?
        .into_result("stratified_discover")?;
    println!("stratified_discover: {ranked}");

    // Inter-service relay (_rt)
    let reply = client.relay("gflow", "ping", json!({}))?;
    println!("relay status: {}", reply.status);

    // Queue a COMMS notification (automatically stamps scalar `environment`)
    client.queue_comms(json!({
        "type": "alert",
        "priority": 2,
        "content": { "subject": "Ready", "body": "Service started" }
    }))?;

    // Publish health metrics to {site}:gnode:health
    client.publish_health(json!({ "by": "self", "ok": true, "lat": 4 }))?;

    Ok(())
}
```

### Asynchronous Client

```rust
use gnode_client::{AsyncGNodeClient, ClientConfig};
use serde_json::json;

async fn run() -> gnode_client::Result<()> {
    let config = ClientConfig::from_env("my_service", "production");
    let mut client = AsyncGNodeClient::connect(config).await?;

    let pong = client.send_command("ping", json!({})).await?;
    println!("ping: {}", pong.into_result("ping")?);

    // Allowlist-gated read-only FCALL_RO
    let gen = client
        .fcall_ro("GNODE_TOPO_GEN", &["{geodineum}:gnode:constellation"], &[])
        .await?;
    println!("topology gen: {gen}");
    Ok(())
}
```

### Verifying Signed Receipts

```rust
use gnode_client::{verify_receipt, Receipt};

fn check(receipt: &Receipt, pubkey: &[u8]) -> bool {
    // Supports ed25519, ml-dsa-65, hybrid-ed25519-mldsa65, and hmac-sha3-256
    verify_receipt(receipt, pubkey)
}
```

### ML-KEM-768 Post-Quantum Session Key Establishment

```rust
use gnode_client::pq::{derive_session_keys, encapsulate, MlKem768Keypair};

let server = MlKem768Keypair::generate();
let enc = encapsulate(&server.encapsulation_key_bytes()).unwrap();
let server_ss = server.decapsulate(&enc.ciphertext).unwrap();

let client_keys = derive_session_keys(&enc.shared_secret, b"site=acme", None);
let server_keys = derive_session_keys(&server_ss, b"site=acme", None);
assert_eq!(client_keys, server_keys);
```

## Credential Resolution Order

`ClientConfig::from_env(site, env)` resolves:
- `VALKEY_HOST` (default `127.0.0.1`)
- `VALKEY_PORT` (default `47445`)
- `VALKEY_USER` (default `gnode_client_<site>`)
- `VALKEY_TLS` (`1` / `true` / `yes` enables `rediss://`)
- `GNODE_NODE_ID` (default `local`)
- Password (first non-empty wins):
  1. `VALKEY_PASSWORD`
  2. `VALKEY_PASSWORD_FILE`
  3. `GNODE_REDIS_AUTH`
  4. `GNODE_REDIS_AUTH_FILE`
  5. `/etc/geodineum/credentials/valkey_client_<site>.password`
  6. `/etc/geodineum/credentials/valkey.password`

## Testing

```bash
cargo test --offline
```
