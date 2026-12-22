//! Abstract records and ops. Signatures are modelled by who could have made them:
//! an Ed25519 record signature (`RSig::Ed`) or a genesis-key admin signature (`Ed01` under
//! `K0`) can be made by the quantum forger for anyone; an ML-DSA half (`RSig::Hyb(pq)`) only
//! by the holder of `pq`; an SLH-DSA admin signature (`Slh03`) only by a holder of that key.

use std::collections::{BTreeMap, BTreeSet};

pub type Dev = u8;
pub type Seq = u32;
pub type Key = u32;
pub type Pq = u32;
pub type Pw = u32;
pub type Vv = BTreeMap<Dev, Seq>;

pub const G: Dev = 0;
pub const K0: Key = 0;
/// The forger's own device id (never legitimately added).
pub const F: Dev = 9;
/// The real ML-DSA key of device d.
pub const fn real_pq(d: Dev) -> Pq {
    100 + d as Pq
}
/// A forger-made ML-DSA key claimed for device d.
pub const fn forged_pq(d: Dev) -> Pq {
    200 + d as Pq
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum AdmAlg {
    Ed01,
    Slh03,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct Adm {
    pub key: Key,
    pub alg: AdmAlg,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum RSig {
    /// 0x01: Ed25519 only.
    Ed,
    /// 0x02: Ed25519 + ML-DSA-65 under this ML-DSA key.
    Hyb(Pq),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Op {
    Item,
    Bind { pq: Pq },
    Caps { vv: Vv, accepted: Key },
    Add { target: Dev, pq: Option<Pq>, adm: Adm },
    Remove { target: Dev, cutoff: Seq, adm: Adm },
    PwChange { pw: Pw, recipients: BTreeSet<Dev>, adm: Adm },
    /// `carry`: M3's list of carried ops (by content; Ed25519-only ones embedded).
    /// `pins`: M7's `H(DPK_pq)` per device, written by the first rotate.
    Rotate { new: Key, pw: Pw, recipients: BTreeSet<Dev>, vv: Vv, carry: Vec<Rec>, pins: BTreeMap<Dev, Pq>, adm: Adm },
    PqRequired { key: Key, cut: BTreeMap<Dev, Seq>, adm: Adm },
    Wipe { target: Dev, adm: Adm },
}

impl Op {
    pub fn adm(&self) -> Option<&Adm> {
        match self {
            Op::Add { adm, .. }
            | Op::Remove { adm, .. }
            | Op::PwChange { adm, .. }
            | Op::Rotate { adm, .. }
            | Op::PqRequired { adm, .. }
            | Op::Wipe { adm, .. } => Some(adm),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Op::Item => "item",
            Op::Bind { .. } => "bind",
            Op::Caps { .. } => "caps",
            Op::Add { .. } => "add",
            Op::Remove { .. } => "remove",
            Op::PwChange { .. } => "pw_change",
            Op::Rotate { .. } => "rotate",
            Op::PqRequired { .. } => "pq_required",
            Op::Wipe { .. } => "wipe",
        }
    }
}

/// (author, seq, uid): the op's identity. `uid` stands for the op bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct OpId(pub Dev, pub Seq, pub u64);

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rec {
    pub author: Dev,
    pub seq: Seq,
    pub hlc: u64,
    pub sig: RSig,
    pub op: Op,
    /// Op-bytes identity: two records with one uid carry the same op (maybe re-signed).
    pub uid: u64,
    /// Ground truth for the properties; never read by the rules.
    pub forged: bool,
    /// Ground truth: the step at which it was made.
    pub t: u32,
}

impl Rec {
    pub fn id(&self) -> OpId {
        OpId(self.author, self.seq, self.uid)
    }
}
