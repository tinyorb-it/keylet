//! Published protocol versions and capabilities (ADR 0013 §4.7 rule 3, review fix B3).
//!
//! Each device authors a `device_caps` op (kind 0x1C) about itself: `{0: protocol u16,
//! 1: [suite], 2: [alg]}`. It is a signed op in the log, so every replica derives the same
//! table from the same records, and it is never compacted. Per device, ops are taken in seq
//! order and the latest wins, except that a lower protocol than one already taken is ignored
//! (monotone). An op counts only under the strict registry rule: its author is trusted with the
//! DPK the op was verified against and its seq is within `cut_all` (so a removed device's caps
//! past its cutoff are void). A device that published nothing is treated as protocol 1 with
//! suite 0x01 and Ed25519 only.
//!
//! What a writer uses comes from this table and nothing else: never from a mailbox segment, a
//! control message, a Hello or any other message an attacker could edit.

use crate::{
    op::{Op, OpBody},
    registry::Registry,
};
use keylet_crypto::{DeviceId, ED25519_PK_LEN, SUPPORTED_SIG_ALGS, SUPPORTED_SUITES};
use std::collections::BTreeMap;

/// The protocol version this build publishes. 1 is every build from before `device_caps`;
/// 2 reads `device_caps`, op v2 with an Ed25519 block, and device records with
/// algorithm-tagged keys; 3 is this build: it reads the clean cutover's invites, geneses and
/// q-segments (ADR 0013 step 3e: "Upgrade vault protection" is offered once every active device
/// publishes 3).
pub const PROTOCOL: u16 = 3;
/// The lowest protocol that takes part in the clean cutover (ADR 0013 CU1 "caps ≥ 3").
pub const CUTOVER_PROTOCOL: u16 = 3;
/// The protocol assumed for a device that has published no `device_caps`.
pub const UNPUBLISHED_PROTOCOL: u16 = 1;

/// One device's published capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCaps {
    /// Published protocol version.
    pub protocol: u16,
    /// Suites it can open.
    pub suites: Vec<u8>,
    /// Signature algorithms it can verify.
    pub algs: Vec<u8>,
    /// Seq of the `device_caps` op this came from.
    pub seq: u64,
}

/// What this build publishes: `(protocol, suites, algs)`.
pub fn own() -> (u16, Vec<u8>, Vec<u8>) {
    (
        PROTOCOL,
        SUPPORTED_SUITES.to_vec(),
        SUPPORTED_SIG_ALGS.to_vec(),
    )
}

/// Something an app may need to know a device supports before relying on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// Receives "Lock all devices" control segments (ADR 0008). Every build that publishes
    /// caps does; an older one may also, which ADR 0008's own confirmation tracks.
    LockAll,
    /// Applies `history_purge` (0x17, ADR 0010 C/D).
    HistoryPurge,
    /// Shows the ADR 0011 item types and collections.
    ItemTypes,
    /// Keeps algorithm-tagged keys and newer keys in device records (body keys 7 and up).
    RecordKeys,
    /// Reads op v2 with a hybrid signature (protocol 3, Phase 3).
    HybridOps,
    /// Reads clean-cutover invites and q-segments (protocol 3, ADR 0013 CU1).
    CleanCutover,
    /// Opens this suite byte.
    Suite(u8),
    /// Verifies this signature algorithm.
    SigAlg(u8),
}

impl Capability {
    /// True if a device with these published caps (`None` = published nothing) supports it.
    pub fn supported_by(self, caps: Option<&DeviceCaps>) -> bool {
        let protocol = caps.map_or(UNPUBLISHED_PROTOCOL, |c| c.protocol);
        match self {
            Self::LockAll | Self::HistoryPurge | Self::ItemTypes | Self::RecordKeys => {
                protocol >= 2
            }
            Self::HybridOps => protocol >= crate::op::OP_V2_MIN_PROTOCOL,
            Self::CleanCutover => protocol >= CUTOVER_PROTOCOL,
            Self::Suite(s) => caps.map_or(s == 0x01, |c| c.suites.contains(&s)),
            Self::SigAlg(a) => caps.map_or(a == 0x01, |c| c.algs.contains(&a)),
        }
    }
}

/// Derives the caps table from every held op (with the DPK each was verified against and its
/// seq) under `registry`. Order-free: ops are sorted by `(author, seq)` here.
pub fn derive<'a>(
    registry: &Registry,
    ops: impl IntoIterator<Item = (&'a Op, &'a [u8; ED25519_PK_LEN])>,
) -> BTreeMap<DeviceId, DeviceCaps> {
    let mut list: Vec<(&Op, &[u8; ED25519_PK_LEN])> = ops
        .into_iter()
        .filter(|(o, _)| matches!(o.body, OpBody::DeviceCaps { .. }))
        .collect();
    list.sort_by_key(|(o, _)| (o.device_id, o.seq));
    let mut out: BTreeMap<DeviceId, DeviceCaps> = BTreeMap::new();
    for (op, dpk) in list {
        let OpBody::DeviceCaps {
            protocol,
            suites,
            algs,
            ..
        } = &op.body
        else {
            continue;
        };
        if !registry.accepts_strict(&op.device_id, dpk, op.seq) {
            continue;
        }
        if out
            .get(&op.device_id)
            .is_some_and(|c| c.protocol > *protocol)
        {
            continue; // monotone: a lower version than one already published is ignored
        }
        out.insert(
            op.device_id,
            DeviceCaps {
                protocol: *protocol,
                suites: suites.clone(),
                algs: algs.clone(),
                seq: op.seq,
            },
        );
    }
    out
}

/// The newest suite this build and every listed reader can open (0x01 if none is shared).
pub fn common_suite(readers: &[Option<&DeviceCaps>]) -> u8 {
    SUPPORTED_SUITES
        .iter()
        .rev()
        .copied()
        .find(|s| {
            readers
                .iter()
                .all(|c| Capability::Suite(*s).supported_by(*c))
        })
        .unwrap_or(0x01)
}

/// The signature algorithms every listed reader can verify.
pub fn common_algs(readers: &[Option<&DeviceCaps>]) -> Vec<u8> {
    (0u8..=255)
        .filter(|a| {
            readers
                .iter()
                .all(|c| Capability::SigAlg(*a).supported_by(*c))
        })
        .collect()
}
