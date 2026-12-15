//! Lean, modular, strongly-typed Rust client for the **gNode** Geodineum service mesh.
//!
//! # Architecture
//! - [`keys`]: Canonical hash-tagged ValKey key builders (`{site}:gnode:unified:{env}`, `{site}:res:{req_id}`, `{site}:gnode:health`, ...).
//! - [`auth`]: [`ClientConfig`] with Geodineum env/file credential resolution and redacted `Debug` / URL formatting.
//! - [`wire`]: Canonical RESP3 [`CommandEnvelope`], [`ResponseEnvelope`], and pre-I/O [`FcallAllowlist`].
//! - [`client`]: Synchronous [`GNodeClient`] and asynchronous [`AsyncGNodeClient`] with identical method surfaces.
//! - [`topology`]: Typed service declaration, one-topology discovery, Horon stratified/Pareto, and custom topology builders.
//! - [`receipt`]: Byte-exact [`Receipt`] canonicalization and strict PQ verification (`hybrid-ed25519-mldsa65`, `ml-dsa-65`, `hmac-sha3-256`; standalone `ed25519` retired).
//! - [`pq`]: FIPS 203 ML-KEM-768 encapsulation/decapsulation and SHA3-256 session key derivation.
//!
//! # Quick Start
//! ```no_run
//! use gnode_client::{ClientConfig, DiscoverQuery, GNodeClient};
//!
//! let config = ClientConfig::from_env("my_service", "production");
//! let mut client = GNodeClient::connect(config)?;
//!
//! let resp = client.geometric_discover(
//!     &DiscoverQuery::new()
//!         .layer("daemon")
//!         .facet("domain", "workflow")
//!         .limit(5),
//! )?;
//! println!("matches: {}", resp.into_result("geometric_discover")?);
//! # Ok::<(), gnode_client::GNodeError>(())
//! ```

pub mod auth;
pub mod client;
pub mod error;
pub mod keys;
pub mod pq;
pub mod receipt;
pub mod topology;
pub mod wire;

pub use auth::{ClientConfig, TlsConfig};
#[cfg(feature = "async")]
pub use client::AsyncGNodeClient;
pub use client::GNodeClient;
pub use error::{GNodeError, Result};
pub use pq::{
    derive_session_key, derive_session_keys, direct_channel_aad, encapsulate, open_channel_payload,
    open_envelope, seal_channel_payload, seal_envelope, EncapsulationOutput, MlKem768Keypair,
    PqChannelFrame, PqSealedEnvelope, SessionKeys,
};
pub use receipt::{
    body_hash, hybrid_pubkey_from_seed, parse_pubkey_entry, signer_id, verify_receipt,
    verify_receipt_strict, Receipt,
};
pub use topology::{
    CustomAxisDef, CustomDiscoverQuery, CustomEntityUpsert, CustomTopologySpec, DiscoverQuery,
    FilterSpec, ObjectiveSpec, ServiceDeclaration, StratifiedQuerySpec,
};
pub use wire::{CommandEnvelope, FcallAllowlist, ResponseEnvelope};
