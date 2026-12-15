//! Live integration tests against a throwaway `valkey-server` process on an
//! ephemeral port (preferring 6397, falling back to an OS-assigned port).
//!
//! Covers both synchronous [`GNodeClient`] and asynchronous [`AsyncGNodeClient`]:
//! - Unified stream `XADD` + bounded backoff polling of `{site}:res:{id}`
//! - Inter-service relay (`_rt`)
//! - Timeout handling
//! - `queue_comms` (`{site}:gnode:comms:{env}` with stamped `environment`)
//! - `publish_health` (`{site}:gnode:health`, no env suffix)
//! - `fcall` / `fcall_ro` with live Lua library + client allowlist rejection
//! - `resolve_receipt_pubkey` + signed `Receipt` verification
//! - Typed topology & custom topology command dispatch

use std::collections::HashMap;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(feature = "async")]
use gnode_client::AsyncGNodeClient;
use gnode_client::keys;
use gnode_client::{
    verify_receipt, ClientConfig, CustomAxisDef, CustomDiscoverQuery, CustomEntityUpsert,
    CustomTopologySpec, DiscoverQuery, FilterSpec, GNodeClient, GNodeError, MlKem768Keypair,
    ObjectiveSpec, Receipt, ServiceDeclaration, StratifiedQuerySpec,
};
use serde_json::{json, Value};

struct ValkeyGuard {
    child: Child,
    port: u16,
}

impl ValkeyGuard {
    fn start() -> Self {
        let port = pick_ephemeral_port();
        let bin = if Command::new("valkey-server")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
        {
            "valkey-server"
        } else {
            "redis-server"
        };

        let child = Command::new(bin)
            .args([
                "--port",
                &port.to_string(),
                "--bind",
                "127.0.0.1",
                "--save",
                "",
                "--appendonly",
                "no",
                "--dir",
                "/tmp",
                "--loglevel",
                "warning",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {bin} on port {port}: {e}"));

        let guard = Self { child, port };
        guard.wait_ready();
        guard
    }

    fn wait_ready(&self) {
        let url = format!("redis://127.0.0.1:{}", self.port);
        let client = redis::Client::open(url).expect("redis client");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(mut conn) = client.get_connection() {
                let pong: redis::RedisResult<String> = redis::cmd("PING").query(&mut conn);
                if pong.as_deref() == Ok("PONG") {
                    return;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("valkey-server on port {} did not become ready", self.port);
    }

    fn raw_conn(&self) -> redis::Connection {
        let client = redis::Client::open(format!("redis://127.0.0.1:{}", self.port)).unwrap();
        client.get_connection().unwrap()
    }
}

impl Drop for ValkeyGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pick_ephemeral_port() -> u16 {
    if let Ok(l) = TcpListener::bind(("127.0.0.1", 6397)) {
        drop(l);
        return 6397;
    }
    let l = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

/// Spawn a lightweight mock gNode daemon thread that reads `{site}:gnode:unified:{env}`
/// and writes echo replies to `{site}:res:{id}` so we can verify exact wire envelopes.
fn spawn_mock_daemon(
    port: u16,
    site: &str,
    env: &str,
) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let stream = keys::unified_stream(site, env);
    let site_owned = site.to_string();

    let handle = thread::spawn(move || {
        let client = redis::Client::open(format!("redis://127.0.0.1:{port}")).unwrap();
        let mut conn = client.get_connection().unwrap();
        let mut last_id = "0-0".to_string();

        while !stop_bg.load(Ordering::Relaxed) {
            let reply: redis::RedisResult<redis::Value> = redis::cmd("XREAD")
                .arg("COUNT")
                .arg(10)
                .arg("BLOCK")
                .arg(50)
                .arg("STREAMS")
                .arg(&stream)
                .arg(&last_id)
                .query(&mut conn);

            let Ok(redis::Value::Array(streams)) = reply else {
                continue;
            };
            for s in streams {
                let redis::Value::Array(parts) = s else {
                    continue;
                };
                if parts.len() != 2 {
                    continue;
                }
                let redis::Value::Array(entries) = &parts[1] else {
                    continue;
                };
                for entry in entries {
                    let redis::Value::Array(ep) = entry else {
                        continue;
                    };
                    if ep.len() != 2 {
                        continue;
                    }
                    let entry_id = match &ep[0] {
                        redis::Value::BulkString(b) => String::from_utf8_lossy(b).to_string(),
                        _ => continue,
                    };
                    last_id = entry_id;

                    let redis::Value::Array(kv) = &ep[1] else {
                        continue;
                    };
                    let mut fields = HashMap::new();
                    for chunk in kv.chunks(2) {
                        if chunk.len() == 2 {
                            if let (redis::Value::BulkString(k), redis::Value::BulkString(v)) =
                                (&chunk[0], &chunk[1])
                            {
                                fields.insert(
                                    String::from_utf8_lossy(k).to_string(),
                                    String::from_utf8_lossy(v).to_string(),
                                );
                            }
                        }
                    }

                    let id = fields.get("id").cloned().unwrap_or_default();
                    let cmd = fields.get("c").cloned().unwrap_or_default();
                    let params: Value = fields
                        .get("p")
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or(Value::Null);

                    // Special command "simulate_timeout" intentionally does not reply
                    if cmd == "simulate_timeout" {
                        continue;
                    }

                    let res_key = keys::response_key(&site_owned, &id);
                    let response = json!({
                        "id": id,
                        "status": "ok",
                        "result": {
                            "echo_cmd": cmd,
                            "echo_params": params,
                            "wire_t": fields.get("t"),
                            "wire_ss": fields.get("ss"),
                            "wire_sn": fields.get("sn"),
                            "wire_rt": fields.get("_rt"),
                        },
                        "error": null,
                        "timestamp": 1700000000.5,
                    });
                    let _: () = redis::cmd("SET")
                        .arg(&res_key)
                        .arg(response.to_string())
                        .arg("EX")
                        .arg(10)
                        .query(&mut conn)
                        .unwrap();
                }
            }
        }
    });

    (stop, handle)
}

fn load_test_lua_library(conn: &mut redis::Connection) {
    let lua = r#"#!lua name=gnode_client_test
redis.register_function{
    function_name = 'GNODE_CLIENT_TEST_ECHO',
    callback = function(keys, args)
        return cjson.encode({ ok = true, key = keys[1] or '', arg = args[1] or '' })
    end,
    flags = { 'no-writes' }
}
redis.register_function{
    function_name = 'EVIL_UNALLOWED_FN',
    callback = function(keys, args)
        return 'should-never-run'
    end,
    flags = { 'no-writes' }
}
"#;
    let _: String = redis::cmd("FUNCTION")
        .arg("LOAD")
        .arg("REPLACE")
        .arg(lua)
        .query(conn)
        .expect("FUNCTION LOAD failed");
}

fn read_single_stream_entry(
    conn: &mut redis::Connection,
    stream: &str,
) -> HashMap<String, String> {
    let raw: redis::Value = redis::cmd("XRANGE")
        .arg(stream)
        .arg("-")
        .arg("+")
        .query(conn)
        .unwrap();
    let redis::Value::Array(entries) = raw else {
        panic!("expected array from XRANGE");
    };
    assert!(!entries.is_empty(), "stream {stream} had no entries");
    let redis::Value::Array(entry) = &entries[entries.len() - 1] else {
        panic!("expected entry array");
    };
    let redis::Value::Array(kv) = &entry[1] else {
        panic!("expected kv array");
    };
    let mut map = HashMap::new();
    for chunk in kv.chunks(2) {
        if let (redis::Value::BulkString(k), redis::Value::BulkString(v)) = (&chunk[0], &chunk[1]) {
            map.insert(
                String::from_utf8_lossy(k).to_string(),
                String::from_utf8_lossy(v).to_string(),
            );
        }
    }
    map
}

#[test]
fn sync_client_end_to_end_against_valkey() {
    let vk = ValkeyGuard::start();
    let mut raw = vk.raw_conn();
    load_test_lua_library(&mut raw);

    let (stop, handle) = spawn_mock_daemon(vk.port, "testsite", "testing");

    let cfg = ClientConfig::for_site("testsite", "testing")
        .with_port(vk.port)
        .with_no_auth()
        .with_node_id("node-test-1")
        .with_timeout(Duration::from_secs(2));
    let mut client = GNodeClient::connect(cfg).expect("connect sync client");

    assert_eq!(client.ping().unwrap(), "PONG");
    client.reconnect().unwrap();
    assert_eq!(client.ping().unwrap(), "PONG");

    // 1. send_command + polling
    let resp = client
        .send_command("ping", json!({"hello": "mesh"}))
        .unwrap()
        .into_result("ping")
        .unwrap();
    assert_eq!(resp["echo_cmd"], "ping");
    assert_eq!(resp["echo_params"]["hello"], "mesh");
    assert_eq!(resp["wire_t"], "c");
    assert_eq!(resp["wire_ss"], "testsite");
    assert_eq!(resp["wire_sn"], "node-test-1");
    assert!(resp["wire_rt"].is_null());

    // 2. relay sets _rt
    let rel = client
        .relay("gflow", "run_step", json!({"step": 1}))
        .unwrap()
        .into_result("run_step")
        .unwrap();
    assert_eq!(rel["echo_cmd"], "run_step");
    assert_eq!(rel["wire_rt"], "gflow");

    // 3. timeout path
    let timeout_err = client
        .send_command_with_timeout("simulate_timeout", json!({}), Duration::from_millis(40))
        .unwrap_err();
    assert!(matches!(timeout_err, GNodeError::Timeout { .. }));

    // 4. queue_comms stamps authoritative environment
    let comms_id = client
        .queue_comms(json!({
            "type": "alert",
            "environment": "forged-prod",
            "content": { "subject": "hi" }
        }))
        .unwrap();
    assert!(!comms_id.is_empty());
    let comms_entry = read_single_stream_entry(&mut raw, &keys::comms_stream("testsite", "testing"));
    assert_eq!(
        comms_entry.get("environment").map(String::as_str),
        Some("testing")
    );
    assert_eq!(
        comms_entry.get("site_id").map(String::as_str),
        Some("testsite")
    );

    // 5. publish_health writes to {site}:gnode:health (no env suffix!)
    let health_id = client
        .publish_health(json!({"by": "self", "ok": true, "lat": 3}))
        .unwrap();
    assert!(!health_id.is_empty());
    let health_entry = read_single_stream_entry(&mut raw, &keys::health_stream("testsite"));
    assert_eq!(health_entry.get("by").map(String::as_str), Some("self"));
    assert!(health_entry.contains_key("ts"));

    // 6. FCALL / FCALL_RO allowlist enforcement + live execution
    let fcall_val = client
        .fcall("GNODE_CLIENT_TEST_ECHO", &["{testsite}:k"], &["arg1"])
        .unwrap();
    assert_eq!(fcall_val["ok"], true);
    assert_eq!(fcall_val["key"], "{testsite}:k");
    assert_eq!(fcall_val["arg"], "arg1");

    let fcall_ro_val = client
        .fcall_ro("GNODE_CLIENT_TEST_ECHO", &["{testsite}:k2"], &["ro"])
        .unwrap();
    assert_eq!(fcall_ro_val["arg"], "ro");

    assert!(matches!(
        client.fcall("EVIL_UNALLOWED_FN", &[], &[]),
        Err(GNodeError::DisallowedFcall { .. })
    ));
    assert!(matches!(
        client.fcall_ro("EVIL_UNALLOWED_FN", &[], &[]),
        Err(GNodeError::DisallowedFcall { .. })
    ));

    // 7. Typed service / Horon / custom topology wrappers
    let reg = client
        .register_service(
            &ServiceDeclaration::new("my_svc", "daemon")
                .environment("testing")
                .axis_words("domain", ["workflow"])
                .on_node("node-test-1"),
        )
        .unwrap()
        .into_result("registerService")
        .unwrap();
    assert_eq!(reg["echo_cmd"], "registerService");
    assert_eq!(reg["echo_params"]["id"], "my_svc");

    let dereg = client
        .deregister_service("my_svc")
        .unwrap()
        .into_result("deregisterService")
        .unwrap();
    assert_eq!(dereg["echo_cmd"], "deregisterService");
    assert_eq!(dereg["echo_params"]["service_id"], "my_svc");

    let geo = client
        .geometric_discover(&DiscoverQuery::new().layer("daemon").facet("domain", "workflow"))
        .unwrap()
        .into_result("geometric_discover")
        .unwrap();
    assert_eq!(geo["echo_cmd"], "geometric_discover");

    let strat = client
        .stratified_discover(
            &StratifiedQuerySpec::new()
                .filter(FilterSpec::eq("region", "eu"))
                .objective(ObjectiveSpec::at_most("latency_ms", "20")),
        )
        .unwrap()
        .into_result("stratified_discover")
        .unwrap();
    assert_eq!(strat["echo_cmd"], "stratified_discover");

    let pareto = client
        .pareto_discover(
            &StratifiedQuerySpec::new().objective(ObjectiveSpec::at_most("cost_per_unit", "0.01")),
        )
        .unwrap()
        .into_result("pareto_discover")
        .unwrap();
    assert_eq!(pareto["echo_cmd"], "pareto_discover");

    assert_eq!(
        client
            .custom_topo_create(
                &CustomTopologySpec::new("fleet").axis(CustomAxisDef::new("vram_gb"))
            )
            .unwrap()
            .into_result("custom_topo_create")
            .unwrap()["echo_cmd"],
        "custom_topo_create"
    );
    assert_eq!(
        client
            .custom_topo_upsert(&CustomEntityUpsert::new("fleet", "gpu-1").axis("vram_gb", "80"))
            .unwrap()
            .into_result("custom_topo_upsert")
            .unwrap()["echo_cmd"],
        "custom_topo_upsert"
    );
    assert_eq!(
        client
            .custom_topo_discover(&CustomDiscoverQuery::new("fleet").mode("stratified"))
            .unwrap()
            .into_result("custom_topo_discover")
            .unwrap()["echo_cmd"],
        "custom_topo_discover"
    );
    assert_eq!(
        client
            .custom_topo_list()
            .unwrap()
            .into_result("custom_topo_list")
            .unwrap()["echo_cmd"],
        "custom_topo_list"
    );
    assert_eq!(
        client
            .custom_topo_checkpoint("fleet")
            .unwrap()
            .into_result("custom_topo_checkpoint")
            .unwrap()["echo_cmd"],
        "custom_topo_checkpoint"
    );
    assert_eq!(
        client
            .custom_topo_delete_entity("fleet", "gpu-1")
            .unwrap()
            .into_result("custom_topo_delete_entity")
            .unwrap()["echo_cmd"],
        "custom_topo_delete_entity"
    );
    assert_eq!(
        client
            .custom_topo_drop("fleet")
            .unwrap()
            .into_result("custom_topo_drop")
            .unwrap()["echo_cmd"],
        "custom_topo_drop"
    );

    // 8. Receipt pubkey resolution from ValKey + verification
    let mut receipt = Receipt::for_response(
        "req-pub-1",
        "ping",
        "ok",
        None,
        "testsite",
        "node-test-1",
        1_700_000_000_000,
        "{testsite}:res:req-pub-1",
        r#"{"pong":true}"#,
    );
    let pk = receipt.sign_hybrid_from_seed(&[9u8; 64]).unwrap();
    let _: i64 = redis::cmd("HSET")
        .arg(keys::receipt_pubkeys_hash("geodineum"))
        .arg(&receipt.signer)
        .arg(format!("{}:{}", receipt.alg, hex::encode(&pk)))
        .query(&mut raw)
        .unwrap();
    let (alg, resolved_pk) = client
        .resolve_receipt_pubkey("geodineum", &receipt.signer)
        .unwrap()
        .expect("pubkey should resolve");
    assert_eq!(alg, "hybrid-ed25519-mldsa65");
    assert!(verify_receipt(&receipt, &resolved_pk));

    // 9. Post-quantum direct-channel open & handshake wire dispatch
    let pq_kp = MlKem768Keypair::generate();
    let pq_ek_hex = pq_kp.encapsulation_key_hex();
    let ch_open = client
        .channel_open_pq(
            "peer_site",
            "persistent",
            &pq_ek_hex,
            Some(json!({"ttl_seconds": 300})),
        )
        .unwrap()
        .into_result("channel_open")
        .unwrap();
    assert_eq!(ch_open["echo_cmd"], "channel_open");
    assert_eq!(ch_open["echo_params"]["target_site"], "peer_site");
    assert_eq!(ch_open["echo_params"]["mode"], "persistent");
    assert_eq!(ch_open["echo_params"]["pq_kem"], "ml-kem-768");
    assert_eq!(ch_open["echo_params"]["pq_ek_hex"], pq_ek_hex);

    let ch_hs = client
        .pq_handshake("ch_test_01", &pq_ek_hex)
        .unwrap()
        .into_result("pq_handshake")
        .unwrap();
    assert_eq!(ch_hs["echo_cmd"], "pq_handshake");
    assert_eq!(ch_hs["echo_params"]["channel_id"], "ch_test_01");
    assert_eq!(ch_hs["echo_params"]["pq_ek_hex"], pq_ek_hex);

    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

#[cfg(feature = "async")]
#[tokio::test]
async fn async_client_end_to_end_against_valkey() {
    let vk = ValkeyGuard::start();
    let mut raw = vk.raw_conn();
    load_test_lua_library(&mut raw);

    let (stop, handle) = spawn_mock_daemon(vk.port, "asyncsite", "staging");

    let cfg = ClientConfig::for_site("asyncsite", "staging")
        .with_port(vk.port)
        .with_no_auth()
        .with_node_id("node-async-1")
        .with_timeout(Duration::from_secs(2));
    let mut client = AsyncGNodeClient::connect(cfg)
        .await
        .expect("connect async client");

    assert_eq!(client.ping().await.unwrap(), "PONG");
    client.reconnect().await.unwrap();

    let resp = client
        .send_command("ping", json!({"async": true}))
        .await
        .unwrap()
        .into_result("ping")
        .unwrap();
    assert_eq!(resp["echo_cmd"], "ping");
    assert_eq!(resp["echo_params"]["async"], true);

    let rel = client
        .relay("gflow", "step", json!({}))
        .await
        .unwrap()
        .into_result("step")
        .unwrap();
    assert_eq!(rel["wire_rt"], "gflow");

    let comms_id = client
        .queue_comms(json!({"type": "contact"}))
        .await
        .unwrap();
    assert!(!comms_id.is_empty());
    let comms_entry =
        read_single_stream_entry(&mut raw, &keys::comms_stream("asyncsite", "staging"));
    assert_eq!(
        comms_entry.get("environment").map(String::as_str),
        Some("staging")
    );

    let health_id = client
        .publish_health(json!({"ok": true, "lat": 2}))
        .await
        .unwrap();
    assert!(!health_id.is_empty());

    let fcall = client
        .fcall_ro("GNODE_CLIENT_TEST_ECHO", &["{asyncsite}:k"], &["v"])
        .await
        .unwrap();
    assert_eq!(fcall["ok"], true);

    assert!(matches!(
        client.fcall("BAD_FN", &[], &[]).await,
        Err(GNodeError::DisallowedFcall { .. })
    ));

    let pq_kp = MlKem768Keypair::generate();
    let pq_ek_hex = pq_kp.encapsulation_key_hex();
    let ch_open = client
        .channel_open_pq("peer_async", "temporary", &pq_ek_hex, None)
        .await
        .unwrap()
        .into_result("channel_open")
        .unwrap();
    assert_eq!(ch_open["echo_cmd"], "channel_open");
    assert_eq!(ch_open["echo_params"]["pq_ek_hex"], pq_ek_hex);

    let ch_hs = client
        .pq_handshake("ch_async_01", &pq_ek_hex)
        .await
        .unwrap()
        .into_result("pq_handshake")
        .unwrap();
    assert_eq!(ch_hs["echo_cmd"], "pq_handshake");
    assert_eq!(ch_hs["echo_params"]["channel_id"], "ch_async_01");

    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}
