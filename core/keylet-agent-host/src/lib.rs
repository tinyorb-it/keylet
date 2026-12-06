//! The app side of the Agent Bridge (ADR 0009, v1 as accepted 2026-12-06; strict mode of ADR
//! 0012 §6). Sans-IO and platform-free: the Mac app drives it through `keylet-ffi`, the Windows
//! and Linux app and the tests drive it directly.
//!
//! - [`broker::Broker`]: grants, approvals, rate limits, the fill path and the audit log.
//! - [`origin`]: exact https origins.
//! - [`text`]: untrusted-text rules for the prompt, masked usernames, the honest promise.
//! - [`records`]: the local-only `agents` and `agent_audit` records (CRYPTO §5.7).
//! - [`strict`]: automation switches on the browser's command line (strict mode).
//!
//! Wire protocol with `keylet-agent` (a u32 big-endian length, then JSON, at most 64 KiB): see
//! `docs/AGENTS.md` and ADR 0009 "Build notes".

#![deny(unsafe_code)]

pub mod broker;
pub mod origin;
pub mod records;
pub mod strict;
pub mod text;
pub mod vault;

pub use broker::{
    AccessPrompt, Broker, ConnId, ConnInfo, ConsentPrompt, Decision, Effect, FillOrder,
    FillRefusal, GrantInfo, PeerInfo, Scope, Ticket,
};
pub use records::{AgentRecord, AuditAction, AuditEntry, ClientKind};
pub use vault::{AgentVault, FillKind, FillSecret, LoginMeta, VaultFault};

/// Largest frame either side accepts.
pub const MAX_FRAME: usize = 64 * 1024;

#[cfg(test)]
mod tests;
