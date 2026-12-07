//! The app side of the browser-extension channel on Windows and Linux (ADR 0006, ADR 0007 section 4).
//!
//! A Rust port of the Mac app's `ExtensionBridgeCore`, `ExtensionStore` and `ExtensionSocketServer`.
//! The wire format is the same JSON. The app plugs its vault in through [`BridgeVault`] and its
//! windows through [`BridgeUi`], so this crate is tested without Tauri.
//!
//! - [`BridgeCore`]: pairing, sessions and the request ops. Sans-IO.
//! - [`server::start`]: the local socket (`interprocess`) in front of it.
//! - [`address::default_name`]: the socket address, shared with `keylet-nm`.

#![deny(unsafe_code)]

pub mod address;
pub mod core;
pub mod origin;
pub mod prefs;
pub mod ranking;
pub mod server;
pub mod store;
pub mod usage;
pub mod vault;

pub use address::{SocketName, agent_name, default_name};
pub use core::{
    AgentHandler, AgentRelease, AgentTarget, BridgeCore, BrowserSite, ConnId, ConnSink, format_sas,
};
pub use origin::ExtensionOrigin;
pub use prefs::{ExtensionPreferences, blocked_sites};
pub use ranking::{SiteRow, SiteSections};
pub use server::{ServerConfig, ServerHandle, StartError, start};
pub use store::{ExtStore, PairedBrowser};
pub use usage::UsageStore;
pub use vault::{
    BridgeError, BridgeUi, BridgeVault, CopyField, ItemSummary, LoginInput, LoginRecord,
    PasskeyAssertion, PasskeyCaller, PasskeyCandidate, PasskeyCreateInput, PasskeyRegistration,
    SiteCandidate, TotpCode, VaultResult,
};

#[cfg(test)]
mod tests;
