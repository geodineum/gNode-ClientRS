//! Canonical hash-tagged ValKey key builders for the gNode wire protocol.
//!
//! All keys wrap their tenant/constellation scope in `{...}` cluster hash tags
//! matching `gNode/CONTRACT.scn.md`.

/// Unified command stream key: `{site}:gnode:unified:{env}`.
#[inline]
pub fn unified_stream(site: &str, env: &str) -> String {
    format!("{{{site}}}:gnode:unified:{env}")
}

/// Service placement stream key: `{service}:gnode:unified:{env}:{node}`.
#[inline]
pub fn placement_stream(service: &str, env: &str, node: &str) -> String {
    format!("{{{service}}}:gnode:unified:{env}:{node}")
}

/// Ephemeral response polling key: `{site}:res:{req_id}`.
#[inline]
pub fn response_key(site: &str, req_id: &str) -> String {
    format!("{{{site}}}:res:{req_id}")
}

/// Site health stream key (intentionally no environment suffix): `{site}:gnode:health`.
#[inline]
pub fn health_stream(site: &str) -> String {
    format!("{{{site}}}:gnode:health")
}

/// COMMS notification stream key: `{site}:gnode:comms:{env}`.
#[inline]
pub fn comms_stream(site: &str, env: &str) -> String {
    format!("{{{site}}}:gnode:comms:{env}")
}

/// Durable signed receipt stream key: `{site}:gnode:receipts:{env}`.
#[inline]
pub fn receipts_stream(site: &str, env: &str) -> String {
    format!("{{{site}}}:gnode:receipts:{env}")
}

/// Constellation-wide global broadcast stream key: `{constellation}:gnode:broadcast:global`.
#[inline]
pub fn broadcast_global(constellation: &str) -> String {
    format!("{{{constellation}}}:gnode:broadcast:global")
}

/// Constellation receipt public-key registry hash: `{constellation}:gnode:receipt_pubkeys`.
#[inline]
pub fn receipt_pubkeys_hash(constellation: &str) -> String {
    format!("{{{constellation}}}:gnode:receipt_pubkeys")
}

/// Service heartbeat key in a constellation family:
/// `{constellation}:gnode:heartbeat:{env}:{service}:{node}`.
#[inline]
pub fn heartbeat_key(constellation: &str, env: &str, service: &str, node: &str) -> String {
    format!("{{{constellation}}}:gnode:heartbeat:{env}:{service}:{node}")
}

/// Service event stream key: `{site}:gnode:events:{env}`.
#[inline]
pub fn events_stream(site: &str, env: &str) -> String {
    format!("{{{site}}}:gnode:events:{env}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_keys_match_contract() {
        assert_eq!(
            unified_stream("nierto_com", "production"),
            "{nierto_com}:gnode:unified:production"
        );
        assert_eq!(
            placement_stream("gflow", "staging", "node-alpha"),
            "{gflow}:gnode:unified:staging:node-alpha"
        );
        assert_eq!(
            response_key("nierto_com", "req-42"),
            "{nierto_com}:res:req-42"
        );
        assert_eq!(health_stream("nierto_com"), "{nierto_com}:gnode:health");
        assert_eq!(
            comms_stream("nierto_com", "production"),
            "{nierto_com}:gnode:comms:production"
        );
        assert_eq!(
            receipts_stream("nierto_com", "production"),
            "{nierto_com}:gnode:receipts:production"
        );
        assert_eq!(
            broadcast_global("geodineum"),
            "{geodineum}:gnode:broadcast:global"
        );
        assert_eq!(
            receipt_pubkeys_hash("geodineum"),
            "{geodineum}:gnode:receipt_pubkeys"
        );
        assert_eq!(
            heartbeat_key("geodineum", "production", "gschedule", "aesir"),
            "{geodineum}:gnode:heartbeat:production:gschedule:aesir"
        );
        assert_eq!(
            events_stream("gflow", "production"),
            "{gflow}:gnode:events:production"
        );
    }
}
