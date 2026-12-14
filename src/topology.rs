//! Strongly-typed topology, service registration, Horon discovery, and custom
//! topology request structures.
//!
//! Field names match `gNode/daemon/src/integration/handlers/one_topology.rs`
//! and `gNode/daemon/src/horon_mesh.rs`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Service / entity declaration sent to `registerService`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceDeclaration {
    /// Entity identifier (for a site, its site ID).
    pub id: String,
    /// Shape word (`site`, `app`, `daemon`, `component`, `node`) or numeric key (`3.1`, `3.2`, `3.3`, ...).
    pub shape: String,
    /// DTAP environment (`production`, `staging`, `acceptance`, `testing`, `global`).
    pub environment: String,
    /// Declared axes: axis name → word, list of words (multi-valued colours), or fraction in `[0, 1]`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub axes: BTreeMap<String, Value>,
    /// Arbitrary entity metadata object.
    #[serde(default = "default_json_object")]
    pub metadata: Value,
    /// Host node name to create a `4.2` placement alongside the entity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    /// Ring capacity weight for the placement (`0` = standby, default `1`).
    pub capacity_weight: u32,
    /// Component heartbeat name when it differs from `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<String>,
    /// REACH labels held by this entity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<String>,
    /// REACH labels required of callers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    /// Explicit peer entity IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Optional target constellation (must be served by the daemon).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constellation: Option<String>,
    /// When `true`, replaces stored axes/colours instead of refusing omissions.
    #[serde(default, skip_serializing_if = "is_false")]
    pub replace: bool,
}

impl ServiceDeclaration {
    /// Start a new service declaration with sensible defaults (`environment = "production"`,
    /// `capacity_weight = 1`, `replace = false`).
    pub fn new(id: impl Into<String>, shape: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            shape: shape.into(),
            environment: "production".to_string(),
            axes: BTreeMap::new(),
            metadata: default_json_object(),
            on: None,
            capacity_weight: 1,
            heartbeat: None,
            holds: Vec::new(),
            requires: Vec::new(),
            peers: Vec::new(),
            constellation: None,
            replace: false,
        }
    }

    /// Set the DTAP environment.
    pub fn environment(mut self, env: impl Into<String>) -> Self {
        self.environment = env.into();
        self
    }

    /// Declare a single-word axis value.
    pub fn axis_word(mut self, axis: impl Into<String>, word: impl Into<String>) -> Self {
        self.axes.insert(axis.into(), Value::String(word.into()));
        self
    }

    /// Declare a multi-valued colour axis.
    pub fn axis_words<I, S>(mut self, axis: impl Into<String>, words: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let arr: Vec<Value> = words.into_iter().map(|w| Value::String(w.into())).collect();
        self.axes.insert(axis.into(), Value::Array(arr));
        self
    }

    /// Declare a continuous fraction axis value in `[0.0, 1.0]`.
    pub fn axis_fraction(mut self, axis: impl Into<String>, fraction: f64) -> Self {
        self.axes.insert(axis.into(), json!(fraction));
        self
    }

    /// Set entity metadata JSON.
    pub fn metadata(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }

    /// Place this service on `node` (creates a `4.2` placement).
    pub fn on_node(mut self, node: impl Into<String>) -> Self {
        self.on = Some(node.into());
        self
    }

    /// Set placement ring capacity weight (`0` = standby).
    pub fn capacity_weight(mut self, weight: u32) -> Self {
        self.capacity_weight = weight;
        self
    }

    /// Override the heartbeat component name.
    pub fn heartbeat(mut self, heartbeat: impl Into<String>) -> Self {
        self.heartbeat = Some(heartbeat.into());
        self
    }

    /// Set REACH labels held by this entity.
    pub fn holds<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.holds = labels.into_iter().map(Into::into).collect();
        self
    }

    /// Set REACH labels required of callers.
    pub fn requires<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.requires = labels.into_iter().map(Into::into).collect();
        self
    }

    /// Set explicit peer entity IDs.
    pub fn peers<I, S>(mut self, peers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.peers = peers.into_iter().map(Into::into).collect();
        self
    }

    /// Target a specific constellation served by the daemon.
    pub fn constellation(mut self, constellation: impl Into<String>) -> Self {
        self.constellation = Some(constellation.into());
        self
    }

    /// Allow replacing previously stored axes/colours.
    pub fn replace(mut self, replace: bool) -> Self {
        self.replace = replace;
        self
    }
}

/// One-topology capability and axis-range query sent to `geometric_discover`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoverQuery {
    /// Shape word (`site`, `app`, `daemon`, `component`, `node`) or layer key (`"3"` = every service).
    pub layer: String,
    /// Colour facet filters: axis → word or list of words (any-of).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facets: BTreeMap<String, Value>,
    /// Ordered axis closed intervals: axis → `[lo, hi]` (vocabulary words or fractions).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub axes: BTreeMap<String, Value>,
    /// Axes or colours the entity must NOT declare.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub absent: Vec<String>,
    /// Maximum results (`0` = unlimited, default `10`).
    pub limit: usize,
}

impl Default for DiscoverQuery {
    fn default() -> Self {
        Self::new()
    }
}

impl DiscoverQuery {
    /// Create a default query over layer `"3"` (all services) with `limit = 10`.
    pub fn new() -> Self {
        Self {
            layer: "3".to_string(),
            facets: BTreeMap::new(),
            axes: BTreeMap::new(),
            absent: Vec::new(),
            limit: 10,
        }
    }

    /// Restrict to a specific shape or layer key.
    pub fn layer(mut self, layer: impl Into<String>) -> Self {
        self.layer = layer.into();
        self
    }

    /// Require a single colour word on `axis`.
    pub fn facet(mut self, axis: impl Into<String>, word: impl Into<String>) -> Self {
        self.facets.insert(axis.into(), Value::String(word.into()));
        self
    }

    /// Require any of `words` on `axis`.
    pub fn facet_any<I, S>(mut self, axis: impl Into<String>, words: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let arr: Vec<Value> = words.into_iter().map(|w| Value::String(w.into())).collect();
        self.facets.insert(axis.into(), Value::Array(arr));
        self
    }

    /// Constrain an ordered axis to `[lo, hi]` using vocabulary words.
    pub fn axis_word_range(
        mut self,
        axis: impl Into<String>,
        lo: impl Into<String>,
        hi: impl Into<String>,
    ) -> Self {
        self.axes
            .insert(axis.into(), json!([lo.into(), hi.into()]));
        self
    }

    /// Constrain an ordered axis to `[lo, hi]` using unit-interval fractions.
    pub fn axis_fraction_range(mut self, axis: impl Into<String>, lo: f64, hi: f64) -> Self {
        self.axes.insert(axis.into(), json!([lo, hi]));
        self
    }

    /// Require that `axis` is absent on matching entities.
    pub fn absent(mut self, axis: impl Into<String>) -> Self {
        self.absent.push(axis.into());
        self
    }

    /// Set the result limit (`0` = unlimited).
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
}

/// Stage-1 categorical metadata predicate for `stratified_discover`,
/// `pareto_discover`, and `custom_topo_discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterSpec {
    /// Metadata key to filter on (e.g. `"region"`, `"tee"`, `"domain"`).
    pub key: String,
    /// Comparison operator (`"eq"`, `"not_eq"`, `"in"`, `"prefix"`, `"present"`).
    pub op: String,
    /// Scalar operand for `"eq"`, `"not_eq"`, and `"prefix"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Set operand for `"in"` / `"one_of"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

impl FilterSpec {
    /// Exact equality predicate (`key == value`).
    pub fn eq(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            op: "eq".to_string(),
            value: Some(value.into()),
            values: Vec::new(),
        }
    }

    /// Inequality predicate (`key != value`).
    pub fn not_eq(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            op: "not_eq".to_string(),
            value: Some(value.into()),
            values: Vec::new(),
        }
    }

    /// Set membership predicate (`key in values`).
    pub fn one_of<I, S>(key: impl Into<String>, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            key: key.into(),
            op: "in".to_string(),
            value: None,
            values: values.into_iter().map(Into::into).collect(),
        }
    }

    /// Prefix predicate (`key.starts_with(prefix)`).
    pub fn prefix(key: impl Into<String>, prefix: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            op: "prefix".to_string(),
            value: Some(prefix.into()),
            values: Vec::new(),
        }
    }

    /// Key existence predicate.
    pub fn present(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            op: "present".to_string(),
            value: None,
            values: Vec::new(),
        }
    }
}

/// Stage-2 Q64.64 continuous SLA objective for `stratified_discover`,
/// `pareto_discover`, and `custom_topo_discover`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObjectiveSpec {
    /// Axis name (e.g. `"latency_ms"`, `"vram_gb"`, `"cost_per_unit"`, `"health"`, `"load"`).
    pub axis: String,
    /// Asymmetric direction (`"at_least"`, `"at_most"`, `"exact"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Target value as exact decimal string (recommended for zero float drift) or number.
    pub target: Value,
    /// Optional relative objective weight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<Value>,
    /// Optional hard cap rejecting candidates beyond the threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_cap: Option<Value>,
}

impl ObjectiveSpec {
    /// Objective requiring `value >= target`.
    pub fn at_least(axis: impl Into<String>, target: impl Into<Value>) -> Self {
        Self {
            axis: axis.into(),
            direction: Some("at_least".to_string()),
            target: target.into(),
            weight: None,
            hard_cap: None,
        }
    }

    /// Objective requiring `value <= target`.
    pub fn at_most(axis: impl Into<String>, target: impl Into<Value>) -> Self {
        Self {
            axis: axis.into(),
            direction: Some("at_most".to_string()),
            target: target.into(),
            weight: None,
            hard_cap: None,
        }
    }

    /// Objective targeting an exact value (`value == target`).
    pub fn exact(axis: impl Into<String>, target: impl Into<Value>) -> Self {
        Self {
            axis: axis.into(),
            direction: Some("exact".to_string()),
            target: target.into(),
            weight: None,
            hard_cap: None,
        }
    }

    /// Attach a relative weight (string decimal or number).
    pub fn with_weight(mut self, weight: impl Into<Value>) -> Self {
        self.weight = Some(weight.into());
        self
    }

    /// Attach a hard SLA cap (string decimal or number).
    pub fn with_hard_cap(mut self, cap: impl Into<Value>) -> Self {
        self.hard_cap = Some(cap.into());
        self
    }
}

/// Query payload for `stratified_discover` and `pareto_discover`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StratifiedQuerySpec {
    /// Optional shape filter (e.g. `"3.3"` or `"daemon"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<String>,
    /// Optional DTAP environment filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Stage-1 categorical filters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<FilterSpec>,
    /// Stage-2 Q64.64 continuous objectives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objectives: Vec<ObjectiveSpec>,
    /// Shortfall aggregation norm (`"l1"`, `"l2"`, `"chebyshev"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub norm: Option<String>,
    /// Whether to prefer surplus headroom when shortfall ties at zero.
    #[serde(default = "default_true")]
    pub prefer_headroom: bool,
    /// Optional maximum number of candidates to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl Default for StratifiedQuerySpec {
    fn default() -> Self {
        Self::new()
    }
}

impl StratifiedQuerySpec {
    /// Create an empty stratified/Pareto query (`prefer_headroom = true`).
    pub fn new() -> Self {
        Self {
            shape: None,
            environment: None,
            filters: Vec::new(),
            objectives: Vec::new(),
            norm: None,
            prefer_headroom: true,
            limit: None,
        }
    }

    /// Restrict to a specific shape.
    pub fn shape(mut self, shape: impl Into<String>) -> Self {
        self.shape = Some(shape.into());
        self
    }

    /// Restrict to a specific environment.
    pub fn environment(mut self, env: impl Into<String>) -> Self {
        self.environment = Some(env.into());
        self
    }

    /// Append a Stage-1 categorical filter.
    pub fn filter(mut self, filter: FilterSpec) -> Self {
        self.filters.push(filter);
        self
    }

    /// Append a Stage-2 continuous objective.
    pub fn objective(mut self, objective: ObjectiveSpec) -> Self {
        self.objectives.push(objective);
        self
    }

    /// Set the aggregation norm (`"l1"`, `"l2"`, `"chebyshev"`).
    pub fn norm(mut self, norm: impl Into<String>) -> Self {
        self.norm = Some(norm.into());
        self
    }

    /// Configure headroom tie-breaking.
    pub fn prefer_headroom(mut self, prefer: bool) -> Self {
        self.prefer_headroom = prefer;
        self
    }

    /// Cap the number of returned candidates.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }
}

/// Axis definition inside a [`CustomTopologySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomAxisDef {
    /// Axis name (e.g. `"latency_ms"`, `"score"`, `"cost"`).
    pub name: String,
    /// Optional default direction (`"at_least"`, `"at_most"`, `"exact"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl CustomAxisDef {
    /// Create a named custom axis definition.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            direction: None,
            description: None,
        }
    }

    /// Set the default direction (`"at_least"`, `"at_most"`, `"exact"`).
    pub fn direction(mut self, direction: impl Into<String>) -> Self {
        self.direction = Some(direction.into());
        self
    }

    /// Attach a description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Specification sent to `custom_topo_create`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomTopologySpec {
    /// Unique custom topology name (scoped to caller/constellation).
    pub name: String,
    /// Ordered list of continuous axes in this topology.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub axes: Vec<CustomAxisDef>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional arbitrary topology metadata.
    #[serde(default = "default_json_object")]
    pub metadata: Value,
}

impl CustomTopologySpec {
    /// Create a new custom topology specification.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            axes: Vec::new(),
            description: None,
            metadata: default_json_object(),
        }
    }

    /// Add an axis definition.
    pub fn axis(mut self, axis: CustomAxisDef) -> Self {
        self.axes.push(axis);
        self
    }

    /// Set a description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Set topology metadata.
    pub fn metadata(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }
}

/// Entity upsert payload sent to `custom_topo_upsert`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomEntityUpsert {
    /// Target custom topology name.
    pub topology: String,
    /// Entity identifier within the custom topology.
    pub entity_id: String,
    /// Axis coordinates keyed by axis name (exact decimal string or number).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub axes: BTreeMap<String, Value>,
    /// Categorical metadata labels for Stage-1 filtering.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    /// Optional structured payload stored alongside the entity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

impl CustomEntityUpsert {
    /// Create a new entity upsert targeting `topology`.
    pub fn new(topology: impl Into<String>, entity_id: impl Into<String>) -> Self {
        Self {
            topology: topology.into(),
            entity_id: entity_id.into(),
            axes: BTreeMap::new(),
            metadata: BTreeMap::new(),
            payload: None,
        }
    }

    /// Set an axis coordinate.
    pub fn axis(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.axes.insert(name.into(), value.into());
        self
    }

    /// Set a categorical metadata key/value pair.
    pub fn meta(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Attach an optional structured payload.
    pub fn payload(mut self, payload: Value) -> Self {
        self.payload = Some(payload);
        self
    }
}

/// Discovery query payload sent to `custom_topo_discover`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomDiscoverQuery {
    /// Target custom topology name.
    pub topology: String,
    /// Discovery mode (`"stratified"` | `"pareto"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Stage-1 categorical metadata filters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<FilterSpec>,
    /// Stage-2 Q64.64 continuous objectives.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objectives: Vec<ObjectiveSpec>,
    /// Optional shortfall aggregation norm (`"l1"`, `"l2"`, `"chebyshev"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub norm: Option<String>,
    /// Optional headroom tie-breaking flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_headroom: Option<bool>,
    /// Optional maximum number of returned entities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl CustomDiscoverQuery {
    /// Create a discovery query targeting `topology`.
    pub fn new(topology: impl Into<String>) -> Self {
        Self {
            topology: topology.into(),
            mode: None,
            filters: Vec::new(),
            objectives: Vec::new(),
            norm: None,
            prefer_headroom: None,
            limit: None,
        }
    }

    /// Set discovery mode (`"stratified"` or `"pareto"`).
    pub fn mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    /// Add a Stage-1 filter.
    pub fn filter(mut self, filter: FilterSpec) -> Self {
        self.filters.push(filter);
        self
    }

    /// Add a Stage-2 objective.
    pub fn objective(mut self, objective: ObjectiveSpec) -> Self {
        self.objectives.push(objective);
        self
    }

    /// Set the aggregation norm.
    pub fn norm(mut self, norm: impl Into<String>) -> Self {
        self.norm = Some(norm.into());
        self
    }

    /// Set headroom tie-breaking.
    pub fn prefer_headroom(mut self, prefer: bool) -> Self {
        self.prefer_headroom = Some(prefer);
        self
    }

    /// Cap the result count.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }
}

fn default_json_object() -> Value {
    json!({})
}

fn default_true() -> bool {
    true
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_declaration_serializes_for_register_service() {
        let decl = ServiceDeclaration::new("gflow", "daemon")
            .environment("production")
            .axis_words("protocol", ["gnode_stream"])
            .axis_words("domain", ["workflow"])
            .axis_fraction("uptime", 0.999)
            .on_node("node-alpha")
            .capacity_weight(4)
            .holds(["internal"])
            .requires(["trusted"])
            .replace(true);

        let v = serde_json::to_value(&decl).unwrap();
        assert_eq!(v["id"], "gflow");
        assert_eq!(v["shape"], "daemon");
        assert_eq!(v["on"], "node-alpha");
        assert_eq!(v["capacity_weight"], 4);
        assert_eq!(v["axes"]["protocol"], json!(["gnode_stream"]));
        assert_eq!(v["holds"], json!(["internal"]));
        assert_eq!(v["replace"], true);
    }

    #[test]
    fn discover_and_stratified_builders_serialize_cleanly() {
        let dq = DiscoverQuery::new()
            .layer("daemon")
            .facet("domain", "workflow")
            .axis_word_range("contract_version", "v2", "v5")
            .absent("deprecated")
            .limit(5);
        let dv = serde_json::to_value(&dq).unwrap();
        assert_eq!(dv["layer"], "daemon");
        assert_eq!(dv["facets"]["domain"], "workflow");
        assert_eq!(dv["axes"]["contract_version"], json!(["v2", "v5"]));
        assert_eq!(dv["absent"], json!(["deprecated"]));
        assert_eq!(dv["limit"], 5);

        let sq = StratifiedQuerySpec::new()
            .shape("3.3")
            .filter(FilterSpec::eq("region", "eu-central"))
            .filter(FilterSpec::one_of("tee", ["tdx", "sev"]))
            .objective(ObjectiveSpec::at_least("vram_gb", "80").with_weight("2"))
            .objective(ObjectiveSpec::at_most("latency_ms", "50").with_hard_cap("100"))
            .norm("l1")
            .limit(3);
        let sv = serde_json::to_value(&sq).unwrap();
        assert_eq!(sv["filters"].as_array().unwrap().len(), 2);
        assert_eq!(sv["objectives"][0]["direction"], "at_least");
        assert_eq!(sv["objectives"][0]["weight"], "2");
        assert_eq!(sv["objectives"][1]["hard_cap"], "100");
        assert_eq!(sv["norm"], "l1");
        assert_eq!(sv["limit"], 3);
    }

    #[test]
    fn custom_topology_builders_serialize_cleanly() {
        let spec = CustomTopologySpec::new("gpu_fleet")
            .axis(CustomAxisDef::new("vram_gb").direction("at_least"))
            .axis(CustomAxisDef::new("latency_ms").direction("at_most"))
            .description("Inference fleet");
        let sv = serde_json::to_value(&spec).unwrap();
        assert_eq!(sv["name"], "gpu_fleet");
        assert_eq!(sv["axes"].as_array().unwrap().len(), 2);

        let upsert = CustomEntityUpsert::new("gpu_fleet", "gpu-eu-1")
            .axis("vram_gb", "80")
            .axis("latency_ms", "12.5")
            .meta("region", "eu-central");
        let uv = serde_json::to_value(&upsert).unwrap();
        assert_eq!(uv["topology"], "gpu_fleet");
        assert_eq!(uv["entity_id"], "gpu-eu-1");
        assert_eq!(uv["axes"]["vram_gb"], "80");
        assert_eq!(uv["metadata"]["region"], "eu-central");

        let query = CustomDiscoverQuery::new("gpu_fleet")
            .mode("pareto")
            .filter(FilterSpec::eq("region", "eu-central"))
            .objective(ObjectiveSpec::at_most("latency_ms", "20"))
            .limit(5);
        let qv = serde_json::to_value(&query).unwrap();
        assert_eq!(qv["topology"], "gpu_fleet");
        assert_eq!(qv["mode"], "pareto");
        assert_eq!(qv["limit"], 5);
    }
}
