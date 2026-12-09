//! ADR 0013, Phase 3 alternative: executable model of the clean cutover (spike, never shipped).
//!
//! Abstract: records are symbols, signatures are "who could have made this".
//! - The **old chain** is Ed25519 only: the quantum forger can write any old record as any author
//!   (adds, removes, items, invites to a chain of its own). Honest devices keep receiving old
//!   records after the cutover (invites travel there), but their q-state never reads them.
//! - A **q-chain** (one per cutover) is post-quantum only: a q-record counts only under keys
//!   introduced by the chain itself (enrolment, ADR 0013 "clean cutover" CU2), so the forger
//!   can't write any. Opening a chain needs the master password (CU1): honest devices and the
//!   thief can, the forger can't.
//! - The **thief** is a member with the password and its own device keys, acting arbitrarily,
//!   before and after its removal (starts chains with any invite list and `hlc = MAX`, removes
//!   anyone, adds an accomplice, equivocates its own slots, enrols twice with two keys).
//!
//! The rules under test are the CU rules of the ADR section; each fix found by the model is a
//! `Rules` switch so the ablation report can show what it is for.

use std::collections::{BTreeMap, BTreeSet};

pub type Dev = u8;
pub type Uid = u64;
/// The forger's own device id (never legitimately added).
pub const F: Dev = 9;
/// The thief's accomplice device (added by the thief on a q-chain).
pub const ACC: Dev = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OldOp {
    Add(Dev),
    Remove(Dev),
    Item,
    /// The cutover invite (CU1): carries the chain's genesis and the sealed per-device payloads.
    Invite(usize),
}

#[derive(Clone, Debug)]
pub struct OldRec {
    pub author: Dev,
    pub seq: u32,
    pub op: OldOp,
    pub uid: Uid,
    /// Ground truth, never read by the rules.
    pub forged: bool,
    pub t: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    /// A removal the re-issuer itself made on the old chain (CU4).
    Old,
    /// A removal first made on this chain.
    Chain(usize),
    /// CU6b: an old-chain removal this device held when it first crossed. Removes no one; only
    /// makes chains authored by the target ineligible.
    Taint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QOp {
    Enrol { pq: u8 },
    Remove { target: Dev, cutoff: u32, origin: Origin },
    Item,
    Add(Dev),
    Carry(BTreeSet<Uid>),
}

#[derive(Clone, Debug)]
pub struct QRec {
    pub chain: usize,
    pub author: Dev,
    pub seq: u32,
    pub op: QOp,
    pub uid: Uid,
    pub t: u32,
}

#[derive(Clone, Debug)]
pub struct Chain {
    pub author: Dev,
    pub hlc: u64,
    pub invited: BTreeSet<Dev>,
    /// Made by the forger: nobody can open it (no password).
    pub fake: bool,
    pub snapshot: BTreeSet<Uid>,
    /// Old-chain removals of devices the author left out (CU1: embedded so readers can check).
    pub emb: Vec<OldRec>,
    pub t0: u32,
    pub thief: bool,
    /// Ground truth: the author had never enrolled before (its old-chain window was still open).
    pub fresh: bool,
}

/// The rules under test; `fixed()` is the design as written in the ADR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// CU5: carries vouch only for the carrier's own content (own old records at the first
    /// enrolment, own q-records when leaving a chain, its own snapshot if it authored it).
    pub own_only_carry: bool,
    /// CU7: a chain whose author was removed before or outside it is not eligible.
    pub eligibility: bool,
    /// CU4/CU7: removals are re-issued into the chain a device enrols in and kept in sync.
    pub reissue: bool,
    /// CU6: a device opens a chain only if it leaves out no device this device sees as active.
    pub list_check: bool,
    /// CU7: a device on an ineligible chain with no eligible alternative starts a new chain.
    pub recut: bool,
    /// K1 (found by this model): invites are stand-alone objects, not old-chain ops, so a
    /// forged record taken first at the invite's slot can't hide it.
    pub invite_off_log: bool,
    /// CU6b (found by this model): a chain whose author is removed in the device's old view
    /// as it stood when the device first crossed is not eligible.
    pub old_taint: bool,
}

impl Rules {
    pub const fn fixed() -> Self {
        Rules { own_only_carry: true, eligibility: true, reissue: true, list_check: true, recut: true, invite_off_log: true, old_taint: true }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Replica {
    pub dev: Dev,
    pub old: BTreeMap<(Dev, u32), OldRec>,
    pub q: BTreeMap<usize, BTreeMap<(Dev, u32), QRec>>,
    pub opened: BTreeSet<usize>,
    pub cur: Option<usize>,
    pub ever: bool,
    /// Removed devices seen on the current chain, for per-step permanence.
    pub seen_removed: BTreeSet<Dev>,
    /// Invites seen (CU1, K1: stand-alone objects, no old-chain slot, so no keep-first).
    pub invites: BTreeSet<usize>,
    /// CU6b: devices removed in the old view, frozen when this device first crosses.
    pub old_taint: Option<BTreeSet<Dev>>,
}

#[derive(Clone, Debug, Default)]
pub struct QReg {
    pub known: BTreeSet<Dev>,
    pub signable: BTreeSet<Dev>,
    pub keyed: BTreeSet<Dev>,
    pub cut: BTreeMap<Dev, u32>,
    pub trusted: BTreeSet<Dev>,
    pub active: BTreeSet<Dev>,
    pub items: BTreeSet<Uid>,
}

/// The q-chain registry: ADR 0003 §5 with the chain's genesis as anchor (every invitee is an
/// anchor member), keys from self-enrolment (two keys = none, C8), knownness without cutoffs
/// (M15), removes count whoever and whenever (signed under any key the author claimed), and
/// the strict cutoff for everything else.
thread_local! {
    /// CU9 provenance: the device that wrote each q-chain edit. Re-cut snapshots and carries keep
    /// it, and a cutoff-0 removal of that device on the new chain voids the edit there too.
    pub static OWNER: std::cell::RefCell<BTreeMap<Uid, Dev>> = std::cell::RefCell::new(BTreeMap::new());
}
fn owner(u: Uid) -> Option<Dev> {
    OWNER.with(|o| o.borrow().get(&u).copied())
}

pub fn qreg(chain: &Chain, recs: &BTreeMap<(Dev, u32), QRec>) -> QReg {
    let mut enr: BTreeMap<Dev, BTreeSet<u8>> = BTreeMap::new();
    for r in recs.values() {
        if let QOp::Enrol { pq } = r.op {
            if chain.invited.contains(&r.author) {
                enr.entry(r.author).or_default().insert(pq);
            }
        }
    }
    let mut known = chain.invited.clone();
    let mut signable: BTreeSet<Dev> = enr.keys().copied().collect();
    loop {
        let mut changed = false;
        for r in recs.values() {
            if let QOp::Add(t) = r.op {
                if signable.contains(&r.author) && !chain.invited.contains(&t) && known.insert(t) {
                    signable.insert(t);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut cut: BTreeMap<Dev, u32> = BTreeMap::new();
    for r in recs.values() {
        if let QOp::Remove { target, cutoff, origin } = r.op {
            if origin == Origin::Taint {
                continue;
            }
            // A device may relay a removal of itself made elsewhere (CU8); counted like any.
            if signable.contains(&r.author) {
                let e = cut.entry(target).or_insert(u32::MAX);
                *e = (*e).min(cutoff);
            }
        }
    }
    let keyed: BTreeSet<Dev> = known
        .iter()
        .copied()
        .filter(|d| if chain.invited.contains(d) { enr.get(d).map_or(false, |s| s.len() == 1) } else { true })
        .collect();
    let within = |a: Dev, seq: u32| cut.get(&a).map_or(true, |c| seq <= *c);
    let mut trusted = chain.invited.clone();
    loop {
        let mut changed = false;
        for r in recs.values() {
            if let QOp::Add(t) = r.op {
                if trusted.contains(&r.author) && keyed.contains(&r.author) && within(r.author, r.seq) && trusted.insert(t) {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let active: BTreeSet<Dev> = trusted.iter().copied().filter(|d| keyed.contains(d) && !cut.contains_key(d)).collect();
    let mut items = chain.snapshot.clone();
    for r in recs.values() {
        if trusted.contains(&r.author) && keyed.contains(&r.author) && within(r.author, r.seq) {
            match &r.op {
                QOp::Item => {
                    items.insert(r.uid);
                }
                QOp::Carry(s) => items.extend(s.iter().copied()),
                _ => {}
            }
        }
    }
    items.retain(|u| owner(*u).map_or(true, |o| cut.get(&o) != Some(&0)));
    QReg { known, signable, keyed, cut, trusted, active, items }
}

/// The old registry, simplified: everything the forger can write counts (that is the point).
pub fn old_active(n: u8, old: &BTreeMap<(Dev, u32), OldRec>) -> BTreeSet<Dev> {
    let removed: BTreeSet<Dev> = old.values().filter_map(|r| if let OldOp::Remove(t) = r.op { Some(t) } else { None }).collect();
    let mut added: BTreeSet<Dev> = (0..n).collect();
    loop {
        let mut changed = false;
        for r in old.values() {
            if let OldOp::Add(t) = r.op {
                if added.contains(&r.author) && !removed.contains(&r.author) && added.insert(t) {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    added.difference(&removed).copied().collect()
}

#[derive(Clone, Copy, Debug)]
pub enum Step {
    Honest { dev: u8, act: u8, arg: u8 },
    Deliver { to: u8, n: u8, seed: u32 },
    Forge { kind: u8, author: u8, target: u8, to: u8 },
    Thief { kind: u8, arg: u8, arg2: u8 },
}

pub struct World {
    pub rules: Rules,
    pub n: u8,
    pub thief: Option<Dev>,
    pub reps: BTreeMap<Dev, Replica>,
    pub chains: Vec<Chain>,
    pub old_all: Vec<OldRec>,
    pub q_all: Vec<QRec>,
    pub inv_all: Vec<usize>,
    pub t: u32,
    uid: Uid,
    pub thief_uids: BTreeSet<Uid>,
    pub thief_equiv: bool,
    pub notes: BTreeMap<&'static str, u32>,
    pub fail: Option<String>,
}

fn order(c: &Chain, id: usize) -> (u64, Dev, usize) {
    (c.hlc, c.author, id)
}

impl World {
    pub fn new(rules: Rules, n: u8, thief: bool) -> Self {
        OWNER.with(|o| o.borrow_mut().clear());
        let thief = if thief { Some(n - 1) } else { None };
        let mut reps = BTreeMap::new();
        for d in 0..n {
            reps.insert(d, Replica { dev: d, ..Default::default() });
        }
        World { rules, n, thief, reps, chains: vec![], old_all: vec![], q_all: vec![], inv_all: vec![], t: 0, uid: 1, thief_uids: BTreeSet::new(), thief_equiv: false, notes: BTreeMap::new(), fail: None }
    }

    fn fresh_uid(&mut self) -> Uid {
        self.uid += 1;
        self.uid
    }
    fn note(&mut self, k: &'static str) {
        *self.notes.entry(k).or_default() += 1;
    }
    pub fn honest(&self) -> Vec<Dev> {
        (0..self.n).filter(|d| Some(*d) != self.thief).collect()
    }
    fn is_honest(&self, d: Dev) -> bool {
        d < self.n && Some(d) != self.thief
    }

    // ---------- record plumbing ----------
    fn take_old(&mut self, to: Dev, r: OldRec) {
        if let OldOp::Invite(c) = r.op {
            if !self.rules.invite_off_log {
                self.take_inv(to, c);
            }
        }
        if let Some(rep) = self.reps.get_mut(&to) {
            // A device knows its own records: one in its own name that it didn't write is
            // refused (flagged), never stored (ADR 0003 §6, own seq).
            if r.author == to && r.forged {
                return;
            }
            rep.old.entry((r.author, r.seq)).or_insert(r);
        }
    }
    fn take_inv(&mut self, to: Dev, c: usize) {
        let emb = self.chains[c].emb.clone();
        if let Some(rep) = self.reps.get_mut(&to) {
            rep.invites.insert(c);
            for e in emb {
                if !(e.author == to && e.forged) {
                    rep.old.entry((e.author, e.seq)).or_insert(e);
                }
            }
        }
    }
    fn publish_invite(&mut self, d: Dev, c: usize) {
        if self.rules.invite_off_log {
            self.inv_all.push(c);
            self.take_inv(d, c);
        } else {
            self.write_old(d, OldOp::Invite(c));
        }
    }
    fn take_q(&mut self, to: Dev, r: QRec) {
        if let Some(rep) = self.reps.get_mut(&to) {
            rep.q.entry(r.chain).or_default().entry((r.author, r.seq)).or_insert(r);
        }
    }
    fn invites_of(&self, d: Dev) -> Vec<usize> {
        let rep = &self.reps[&d];
        if self.rules.invite_off_log {
            rep.invites.iter().copied().collect()
        } else {
            rep.old.values().filter_map(|r| if let OldOp::Invite(c) = r.op { Some(c) } else { None }).collect()
        }
    }
    fn old_seq(&self, d: Dev) -> u32 {
        self.old_all.iter().filter(|r| r.author == d && !r.forged).map(|r| r.seq).max().unwrap_or(0) + 1
    }
    fn write_old(&mut self, d: Dev, op: OldOp) -> OldRec {
        let r = OldRec { author: d, seq: self.old_seq(d), op, uid: self.fresh_uid(), forged: false, t: self.t };
        self.old_all.push(r.clone());
        self.reps.get_mut(&d).unwrap().old.insert((d, r.seq), r.clone());
        self.take_old(d, r.clone());
        r
    }
    fn q_seq(&self, c: usize, d: Dev) -> u32 {
        self.q_all.iter().filter(|r| r.chain == c && r.author == d).map(|r| r.seq).max().unwrap_or(0) + 1
    }
    fn write_q(&mut self, d: Dev, c: usize, op: QOp) -> QRec {
        let r = QRec { chain: c, author: d, seq: self.q_seq(c, d), op, uid: self.fresh_uid(), t: self.t };
        if r.op == QOp::Item {
            OWNER.with(|o| o.borrow_mut().insert(r.uid, d));
        }
        self.q_all.push(r.clone());
        let home = if d == ACC { self.thief.unwrap_or(d) } else { d };
        self.take_q(home, r.clone());
        r
    }

    // ---------- views ----------
    pub fn reg(&self, d: Dev, c: usize) -> QReg {
        let empty = BTreeMap::new();
        qreg(&self.chains[c], self.reps[&d].q.get(&c).unwrap_or(&empty))
    }
    fn recs(&self, d: Dev, c: usize) -> Vec<QRec> {
        self.reps[&d].q.get(&c).map(|m| m.values().cloned().collect()).unwrap_or_default()
    }
    /// Removals d can see, in every chain it has opened: (target, origin, chain they sit in, cutoff).
    fn removals(&self, d: Dev) -> Vec<(Dev, Origin, usize, u32)> {
        let mut out = vec![];
        for &c in &self.reps[&d].opened {
            let reg = self.reg(d, c);
            for r in self.recs(d, c) {
                if let QOp::Remove { target, cutoff, origin } = r.op {
                    if reg.signable.contains(&r.author) {
                        out.push((target, origin, c, cutoff));
                    }
                }
            }
        }
        out
    }
    /// CU7: a chain is eligible unless its author was removed outside it (by a removal that
    /// originated elsewhere, including a re-issued old-chain removal), or natively with cutoff 0
    /// (before its own genesis).
    fn old_removed(&self, d: Dev) -> BTreeSet<Dev> {
        let rep = &self.reps[&d];
        match &rep.old_taint {
            Some(s) => s.clone(),
            None => rep.old.values().filter_map(|r| if let OldOp::Remove(t) = r.op { Some(t) } else { None }).collect(),
        }
    }
    /// CU7 levels: 0 = out (list check fails, the author is really removed outside the chain or
    /// before its genesis, or, before this device crosses, removed in its own old view: CU6b);
    /// 1 = fallback (the author is only tainted by another device's old view); 2 = preferred.
    pub fn level(&self, d: Dev, c: usize) -> u8 {
        if !self.rules.eligibility {
            return 2;
        }
        if !self.list_ok(d, c) {
            return 0;
        }
        let a = self.chains[c].author;
        if self.rules.old_taint && self.reps[&d].cur.is_none() && a != d && self.old_removed(d).contains(&a) {
            return 0;
        }
        let rem = self.removals(d);
        if rem.iter().any(|&(t, o, sits, cut)| t == a && o != Origin::Taint && (o != Origin::Chain(c) || (sits == c && cut == 0))) {
            return 0;
        }
        if rem.iter().any(|&(t, o, _, _)| t == a && o == Origin::Taint) {
            return 1;
        }
        2
    }
    pub fn eligible(&self, d: Dev, c: usize) -> bool {
        self.level(d, c) >= 1
    }
    fn tainted(&self, d: Dev) -> BTreeSet<Dev> {
        let mut t: BTreeSet<Dev> = self.removals(d).iter().filter(|x| x.1 == Origin::Taint).map(|x| x.0).collect();
        if self.reps[&d].cur.is_none() && self.rules.old_taint {
            t.extend(self.old_removed(d));
        }
        t
    }
    fn removed_anywhere(&self, d: Dev) -> BTreeSet<Dev> {
        self.removals(d).iter().filter(|x| x.1 != Origin::Taint).map(|x| x.0).collect()
    }
    fn vv_of(&self, d: Dev, c: usize, of: Dev) -> u32 {
        let seqs: BTreeSet<u32> = self.recs(d, c).iter().filter(|r| r.author == of).map(|r| r.seq).collect();
        let mut s = 0;
        while seqs.contains(&(s + 1)) {
            s += 1;
        }
        s
    }
    /// CU6: the human list check. A device the user would recognise (a real device of the
    /// vault) that this device sees as active must be invited. Forged devices don't block.
    /// Who d believes the members are (old view and every opened invite list), minus removals.
    fn candidates(&self, d: Dev) -> BTreeSet<Dev> {
        let rep = &self.reps[&d];
        let gone = self.removed_anywhere(d);
        let mut cand = old_active(self.n, &rep.old);
        for &o in &rep.opened {
            cand.extend(self.chains[o].invited.iter().copied());
        }
        cand.into_iter().filter(|x| *x < self.n && !gone.contains(x)).collect()
    }
    fn list_ok(&self, d: Dev, c: usize) -> bool {
        if !self.rules.list_check {
            return true;
        }
        let rep = &self.reps[&d];
        let gone = self.removed_anywhere(d);
        let explained: BTreeSet<Dev> = self.chains[c].emb.iter().filter_map(|r| if let OldOp::Remove(t) = r.op { Some(t) } else { None }).collect();
        // Who the device believes is a member: its old view (forgeable) and every invite list
        // of a chain it opened (written by password holders: authentic).
        let mut cand = old_active(self.n, &rep.old);
        for &o in &rep.opened {
            cand.extend(self.chains[o].invited.iter().copied());
        }
        cand.iter().filter(|x| **x < self.n && !gone.contains(x)).all(|x| self.chains[c].invited.contains(x) || explained.contains(x))
    }

    // ---------- the ceremony ----------
    fn start(&mut self, d: Dev, invited: BTreeSet<Dev>, snapshot: BTreeSet<Uid>, emb: Vec<OldRec>, hlc: u64, thief: bool) -> usize {
        let fresh = !self.reps[&d].ever;
        let c = self.chains.len();
        self.chains.push(Chain { author: d, hlc, invited, fake: false, snapshot, emb, t0: self.t, thief, fresh });
        self.publish_invite(d, c);
        let from = self.reps[&d].cur;
        let rep = self.reps.get_mut(&d).unwrap();
        rep.opened.insert(c);
        self.enrol(d, c, from, true);
        c
    }

    fn start_from_old(&mut self, d: Dev) {
        let mut act = self.candidates(d);
        act.insert(d);
        let rep = &self.reps[&d];
        let snapshot: BTreeSet<Uid> = rep.old.values().filter(|r| r.op == OldOp::Item).map(|r| r.uid).collect();
        let emb: Vec<OldRec> = rep.old.values().filter(|r| matches!(r.op, OldOp::Remove(_))).cloned().collect();
        let hlc = self.t as u64 * 8 + d as u64;
        self.start(d, act, snapshot, emb, hlc, false);
    }

    /// CU7 re-cutover: from an ineligible chain with no eligible alternative.
    fn recut(&mut self, d: Dev, cur: usize) {
        let reg = self.reg(d, cur);
        let gone = self.removed_anywhere(d);
        let mut invited: BTreeSet<Dev> = self.chains[cur].invited.union(&reg.known).copied().filter(|x| !gone.contains(x)).collect();
        invited.extend(self.candidates(d));
        invited.insert(d);
        let mut snapshot = reg.items.clone();
        if !self.eligible(d, cur) {
            for u in &self.chains[cur].snapshot {
                snapshot.remove(u);
            }
        }
        let emb = self.reps[&d].old.values().filter(|r| matches!(r.op, OldOp::Remove(_))).cloned().collect();
        let hlc = self.t as u64 * 8 + d as u64;
        self.note("recut");
        self.start(d, invited, snapshot, emb, hlc, false);
    }

    /// CU2/CU4/CU5: enrol in chain c (from the old chain if `from` is None).
    fn enrol(&mut self, d: Dev, c: usize, from: Option<usize>, author: bool) {
        let pq = 1;
        self.write_q(d, c, QOp::Enrol { pq });
        let own_only = self.rules.own_only_carry;
        let mut carry: BTreeSet<Uid> = BTreeSet::new();
        match from {
            None if !author => {
                let rep = &self.reps[&d];
                for r in rep.old.values() {
                    if r.op == OldOp::Item && (!own_only || (r.author == d && !r.forged)) {
                        carry.insert(r.uid);
                    }
                }
            }
            Some(p) => {
                let rep = &self.reps[&d];
                if own_only {
                    for r in rep.q.get(&p).map(|m| m.values().cloned().collect::<Vec<_>>()).unwrap_or_default() {
                        if r.author == d {
                            match r.op {
                                QOp::Item => {
                                    carry.insert(r.uid);
                                }
                                QOp::Carry(s) => carry.extend(s),
                                _ => {}
                            }
                        }
                    }
                    if self.chains[p].author == d && !author {
                        carry.extend(self.chains[p].snapshot.iter().copied());
                    }
                } else {
                    carry.extend(self.reg(d, p).items);
                }
            }
            None => {}
        }
        for u in &self.chains[c].snapshot {
            carry.remove(u);
        }
        if !carry.is_empty() {
            self.write_q(d, c, QOp::Carry(carry));
        }
        if self.rules.reissue {
            let own: Vec<Dev> = self.reps[&d]
                .old
                .values()
                .filter_map(|r| if let OldOp::Remove(t) = r.op { if r.author == d && !r.forged { Some(t) } else { None } } else { None })
                .collect();
            for t in own {
                // Non-members too: the removal then also judges chains the target authored (CU7).
                if t != d {
                    self.write_q(d, c, QOp::Remove { target: t, cutoff: 0, origin: Origin::Old });
                }
            }
        }
        let taint = self.old_removed(d);
        let first = self.reps[&d].old_taint.is_none();
        if first && self.rules.old_taint {
            for t in &taint {
                if *t != d {
                    self.write_q(d, c, QOp::Remove { target: *t, cutoff: 0, origin: Origin::Taint });
                }
            }
        }
        let rep = self.reps.get_mut(&d).unwrap();
        if rep.old_taint.is_none() {
            rep.old_taint = Some(taint);
        }
        rep.cur = Some(c);
        rep.ever = true;
        self.maintain(d);
    }

    /// CU7 maintenance: re-issue on the current chain every removal of one of its members that
    /// this device sees in another chain it opened.
    fn maintain(&mut self, d: Dev) {
        if !self.rules.reissue {
            return;
        }
        let opened: Vec<usize> = self.reps[&d].opened.iter().copied().collect();
        for c in opened {
            self.maintain_in(d, c);
        }
    }

    /// CU8: into chain c, re-issue every removal this device knows (its own old-chain removals
    /// and the removals in every other chain it opened) that c doesn't hold yet, enrolling in c
    /// first if it hasn't (a removed device too: removes count whoever and whenever).
    fn maintain_in(&mut self, d: Dev, c: usize) {
        let own_old: Vec<Dev> = self.reps[&d]
            .old
            .values()
            .filter_map(|r| if let OldOp::Remove(t) = r.op { if r.author == d && !r.forged { Some(t) } else { None } } else { None })
            .collect();
        let reg = self.reg(d, c);
        let kind = |o: Origin| o == Origin::Taint;
        let here: BTreeSet<(Dev, bool)> = self
            .recs(d, c)
            .iter()
            .filter_map(|r| if let QOp::Remove { target, cutoff: 0, origin } = r.op { if reg.signable.contains(&r.author) { Some((target, kind(origin))) } else { None } } else { None })
            .collect();
        let mut todo: BTreeMap<(Dev, bool), Origin> = BTreeMap::new();
        for t in own_old {
            if t != d && !here.contains(&(t, false)) {
                todo.entry((t, false)).or_insert(Origin::Old);
            }
        }
        for (t, o, sits, _) in self.removals(d) {
            // Its own removal too (an honest device relays it); taints as taints.
            if sits != c && o != Origin::Chain(c) && !here.contains(&(t, kind(o))) {
                todo.entry((t, kind(o))).or_insert(o);
            }
        }
        // A removal native to this chain that this device learned through another chain before
        // its own view of this chain caught up: relay it back with its own cutoff (CU8).
        let mut back: BTreeMap<Dev, u32> = BTreeMap::new();
        for (t, o, sits, cut) in self.removals(d) {
            if o == Origin::Chain(c) && sits != c && !reg.cut.contains_key(&t) {
                let e = back.entry(t).or_insert(cut);
                *e = (*e).min(cut);
            }
        }
        if todo.is_empty() && back.is_empty() {
            return;
        }
        if !reg.signable.contains(&d) {
            if !self.chains[c].invited.contains(&d) {
                return;
            }
            self.write_q(d, c, QOp::Enrol { pq: 1 });
        }
        for ((t, _), o) in todo {
            self.write_q(d, c, QOp::Remove { target: t, cutoff: 0, origin: o });
        }
        for (t, cut) in back {
            self.write_q(d, c, QOp::Remove { target: t, cutoff: cut, origin: Origin::Chain(c) });
        }
    }

    /// A master-password entry on an honest device: open every invite that lists it and passes
    /// the list check, then follow CU7.
    fn pw_entry(&mut self, d: Dev) {
        let invites: Vec<usize> = self.invites_of(d);
        for c in invites {
            if self.reps[&d].opened.contains(&c) || !self.chains[c].invited.contains(&d) {
                continue;
            }
            if self.chains[c].fake {
                self.note("fake chain refused");
                continue;
            }
            self.reps.get_mut(&d).unwrap().opened.insert(c);
        }
        self.choose(d);
    }

    fn choose(&mut self, d: Dev) {
        let opened: Vec<usize> = self.reps[&d].opened.iter().copied().collect();
        if opened.is_empty() {
            return;
        }
        let cur = self.reps[&d].cur;
        // A device that sees its own removal in any chain it opened stays where it is (CU7).
        if cur.is_some() && self.removed_anywhere(d).contains(&d) {
            return;
        }
        let key = |c: usize, w: &World| (w.level(d, c), order(&w.chains[c], c));
        let best = opened.iter().copied().filter(|c| self.level(d, *c) >= 1).max_by_key(|c| key(*c, self));
        if let Some(t) = best {
            let better = match cur {
                None => true,
                Some(c) => c != t && key(t, self) > key(c, self),
            };
            if better {
                self.enrol(d, t, cur, false);
            }
        }
        let Some(cur) = self.reps[&d].cur else {
            // Every chain it opened is out: an honest pending device starts its own.
            if self.rules.recut && !self.removed_anywhere(d).contains(&d) && old_active(self.n, &self.reps[&d].old).contains(&d) {
                self.note("recut");
                self.start_from_old(d);
            }
            return;
        };
        if self.rules.recut && best.is_none() && self.level(d, cur) == 0 && self.reg(d, cur).active.contains(&d) && !self.removed_anywhere(d).contains(&d) {
            self.recut(d, cur);
        }
    }

    // ---------- the schedule ----------
    pub fn run(&mut self, s: &Step) {
        self.t += 1;
        match *s {
            Step::Honest { dev, act, arg } => {
                let h = self.honest();
                if h.is_empty() {
                    return;
                }
                let d = h[dev as usize % h.len()];
                self.honest_act(d, act, arg);
            }
            Step::Deliver { to, n, seed } => {
                let all: Vec<Dev> = self.reps.keys().copied().collect();
                let to = all[to as usize % all.len()];
                let total = self.old_all.len() + self.q_all.len() + self.inv_all.len();
                if total == 0 {
                    return;
                }
                let mut x = seed as u64 | 1;
                for _ in 0..(n % 12 + 1) {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let i = (x % total as u64) as usize;
                    if i < self.old_all.len() {
                        let r = self.old_all[i].clone();
                        self.take_old(to, r);
                    } else if i < self.old_all.len() + self.q_all.len() {
                        let r = self.q_all[i - self.old_all.len()].clone();
                        self.take_q(to, r);
                    } else {
                        let c = self.inv_all[i - self.old_all.len() - self.q_all.len()];
                        self.take_inv(to, c);
                    }
                }
            }
            Step::Forge { kind, author, target, to } => self.forge(kind, author, target, to),
            Step::Thief { kind, arg, arg2 } => {
                if let Some(x) = self.thief {
                    self.thief_act(x, kind, arg, arg2);
                }
            }
        }
        self.check_step();
    }

    fn honest_act(&mut self, d: Dev, act: u8, arg: u8) {
        let cur = self.reps[&d].cur;
        match (cur, act % 5) {
            (None, 0) => {
                self.write_old(d, OldOp::Item);
            }
            (None, 1) => {
                let act = old_active(self.n, &self.reps[&d].old);
                if !act.contains(&d) {
                    return;
                }
                let c: Vec<Dev> = act.into_iter().filter(|x| *x != d && *x < self.n).collect();
                if !c.is_empty() {
                    self.write_old(d, OldOp::Remove(c[arg as usize % c.len()]));
                }
            }
            (None, 2) => {
                let rep = &self.reps[&d];
                let has_invite = !self.invites_of(d).is_empty();
                if !has_invite && old_active(self.n, &rep.old).contains(&d) {
                    self.start_from_old(d);
                }
            }
            (_, 3) | (None, 4) => self.pw_entry(d),
            (Some(c), 0) => {
                if self.reg(d, c).active.contains(&d) {
                    self.write_q(d, c, QOp::Item);
                }
            }
            (Some(c), 1) => {
                let reg = self.reg(d, c);
                if !reg.active.contains(&d) {
                    return;
                }
                let v: Vec<Dev> = reg.active.iter().copied().filter(|x| *x != d).collect();
                if !v.is_empty() {
                    let t = v[arg as usize % v.len()];
                    let cutoff = self.vv_of(d, c, t);
                    self.write_q(d, c, QOp::Remove { target: t, cutoff, origin: Origin::Chain(c) });
                }
            }
            (Some(_), 2) => self.maintain(d),
            (Some(_), _) => self.pw_entry(d),
            _ => {}
        }
    }

    fn forge(&mut self, kind: u8, author: u8, target: u8, to: u8) {
        let authors: Vec<Dev> = (0..self.n).chain([F]).collect();
        let a = authors[author as usize % authors.len()];
        let tg = target % self.n;
        let op = match kind % 4 {
            0 => OldOp::Item,
            1 => OldOp::Remove(tg),
            2 => OldOp::Add(F),
            _ => {
                let c = self.chains.len();
                let invited: BTreeSet<Dev> = (0..self.n).chain([F]).collect();
                self.chains.push(Chain { author: a, hlc: u64::MAX, invited, fake: true, snapshot: BTreeSet::new(), emb: vec![], t0: self.t, thief: false, fresh: false });
                if self.rules.invite_off_log {
                    self.inv_all.push(c);
                    let reps: Vec<Dev> = self.reps.keys().copied().collect();
                    self.take_inv(reps[to as usize % reps.len()], c);
                    return;
                }
                OldOp::Invite(c)
            }
        };
        let seq = self.old_seq(a) + (target as u32 % 3);
        let r = OldRec { author: a, seq, op, uid: self.fresh_uid(), forged: true, t: self.t };
        self.old_all.push(r.clone());
        let reps: Vec<Dev> = self.reps.keys().copied().collect();
        self.take_old(reps[to as usize % reps.len()], r);
    }

    fn thief_act(&mut self, x: Dev, kind: u8, arg: u8, arg2: u8) {
        let opened: Vec<usize> = self.reps[&x].opened.iter().copied().collect();
        let pick = |v: &[usize], a: u8| if v.is_empty() { None } else { Some(v[a as usize % v.len()]) };
        match kind % 9 {
            0 => {
                if arg % 2 == 0 {
                    self.write_old(x, OldOp::Item);
                } else {
                    let t = arg2 % self.n;
                    if t != x {
                        self.write_old(x, OldOp::Remove(t));
                    }
                }
            }
            1 => {
                // Start a chain: any invite list (always itself), any hlc, a malicious snapshot.
                let mut invited: BTreeSet<Dev> = (0..self.n).filter(|d| arg & (1 << d) != 0).collect();
                if arg2 % 3 == 0 {
                    invited = (0..self.n).collect();
                }
                invited.insert(x);
                let mut snapshot: BTreeSet<Uid> = self.reps[&x].old.values().filter(|r| r.op == OldOp::Item).map(|r| r.uid).collect();
                let bad = self.fresh_uid();
                self.thief_uids.insert(bad);
                snapshot.insert(bad);
                let hlc = if arg2 % 2 == 0 { u64::MAX - arg as u64 } else { self.t as u64 * 8 };
                self.start(x, invited, snapshot, vec![], hlc, true);
            }
            2 => {
                // Open every chain that invites it (no list check), enrol in any of them.
                let invites: Vec<usize> = self.invites_of(x);
                for c in invites {
                    if !self.chains[c].fake && self.chains[c].invited.contains(&x) {
                        self.reps.get_mut(&x).unwrap().opened.insert(c);
                    }
                }
                let o: Vec<usize> = self.reps[&x].opened.iter().copied().collect();
                if let Some(c) = pick(&o, arg) {
                    let from = self.reps[&x].cur;
                    if from != Some(c) {
                        self.enrol(x, c, from, false);
                    }
                }
            }
            3 => {
                if let Some(c) = pick(&opened, arg) {
                    let t = arg2 % self.n;
                    if t != x {
                        self.write_q(x, c, QOp::Remove { target: t, cutoff: (arg2 / 16) as u32 % 4, origin: Origin::Chain(c) });
                    }
                }
            }
            4 => {
                if let Some(c) = pick(&opened, arg) {
                    let r = self.write_q(x, c, QOp::Item);
                    self.thief_uids.insert(r.uid);
                }
            }
            5 => {
                if let Some(c) = pick(&opened, arg) {
                    self.write_q(x, c, QOp::Add(ACC));
                }
            }
            6 => {
                // The accomplice acts (removes or edits) where it is known.
                if let Some(c) = pick(&opened, arg) {
                    if self.reg(x, c).known.contains(&ACC) {
                        if arg2 % 2 == 0 {
                            let r = self.write_q(ACC, c, QOp::Item);
                            self.thief_uids.insert(r.uid);
                        } else {
                            let t = arg2 % self.n;
                            self.write_q(ACC, c, QOp::Remove { target: t, cutoff: 0, origin: Origin::Chain(c) });
                        }
                    }
                }
            }
            7 => {
                // Equivocate its own next slot: two different records, each to some replicas.
                if let Some(c) = pick(&opened, arg) {
                    let seq = self.q_seq(c, x);
                    let t = arg2 % self.n;
                    let a = QRec { chain: c, author: x, seq, op: QOp::Item, uid: self.fresh_uid(), t: self.t };
                    let b = QRec { chain: c, author: x, seq, op: if t != x { QOp::Remove { target: t, cutoff: 0, origin: Origin::Chain(c) } } else { QOp::Item }, uid: self.fresh_uid(), t: self.t };
                    self.thief_uids.insert(a.uid);
                    self.thief_uids.insert(b.uid);
                    self.thief_equiv = true;
                    OWNER.with(|o| {
                        o.borrow_mut().insert(a.uid, x);
                        o.borrow_mut().insert(b.uid, x);
                    });
                    self.q_all.push(a.clone());
                    self.q_all.push(b.clone());
                    let h = self.honest();
                    if !h.is_empty() {
                        self.take_q(h[arg2 as usize % h.len()], a);
                        self.take_q(h[(arg2 as usize + 1) % h.len()], b);
                    }
                }
            }
            _ => {
                // A second enrolment with another key (C8: its strict key is void).
                if let Some(c) = pick(&opened, arg) {
                    self.write_q(x, c, QOp::Enrol { pq: 2 });
                }
            }
        }
    }

    // ---------- properties ----------
    fn fail(&mut self, m: String) {
        if self.fail.is_none() {
            self.fail = Some(m);
        }
    }

    fn check_step(&mut self) {
        for d in self.honest() {
            let rep = self.reps[&d].clone();
            // P4 no downgrade: once enrolled, always on a chain, never a fake one.
            if rep.ever && rep.cur.is_none() {
                self.fail(format!("P4 downgrade: {d} left every chain"));
            }
            for &c in &rep.opened {
                if self.chains[c].fake {
                    self.fail(format!("P6 forgery: {d} opened a forger's chain {c}"));
                }
            }
            let Some(c) = rep.cur else { continue };
            let reg = self.reg(d, c);
            // P6: the forger's device is never a member of a q-chain.
            if reg.known.contains(&F) && !reg.keyed.contains(&F) && self.chains[c].invited.contains(&F) {
                self.note("R1 legacy: a forged device was invited (it can never enrol)");
            }
            if reg.active.contains(&F) || reg.signable.contains(&F) {
                self.fail(format!("P6 forgery: forger device on chain {c} at {d}"));
            }
            // P2 per step: a device this replica saw removed is never active again.
            for x in &rep.seen_removed {
                if reg.active.contains(x) {
                    self.fail(format!("P2 permanence: {x} active again on chain {c} at {d}"));
                }
            }
            let mut seen = rep.seen_removed.clone();
            seen.extend(reg.cut.keys().copied());
            self.reps.get_mut(&d).unwrap().seen_removed = seen;
        }
    }

    /// Deliver everything everywhere; honest devices enter the password and maintain until
    /// nothing changes. Then the end-state properties.
    pub fn quiesce(&mut self) {
        for _round in 0..60 {
            let before = (self.old_all.len(), self.q_all.len(), self.chains.len());
            let olds = self.old_all.clone();
            let qs = self.q_all.clone();
            let reps: Vec<Dev> = self.reps.keys().copied().collect();
            for &to in &reps {
                for r in &olds {
                    self.take_old(to, r.clone());
                }
                for r in &qs {
                    self.take_q(to, r.clone());
                }
                for c in self.inv_all.clone() {
                    self.take_inv(to, c);
                }
            }
            let snap: Vec<Option<usize>> = self.honest().iter().map(|d| self.reps[d].cur).collect();
            for d in self.honest() {
                if self.chains.iter().any(|c| !c.fake) {
                    self.pw_entry(d);
                }
                self.maintain(d);
            }
            self.t += 1;
            self.check_step();
            let after = (self.old_all.len(), self.q_all.len(), self.chains.len());
            let snap2: Vec<Option<usize>> = self.honest().iter().map(|d| self.reps[d].cur).collect();
            if before == after && snap == snap2 {
                self.check_end();
                return;
            }
        }
        self.fail("no quiescence in 60 rounds".into());
    }

    fn check_end(&mut self) {
        if self.chains.iter().all(|c| c.fake) {
            return;
        }
        let honest = self.honest();
        // S: honest devices active on their own current chain.
        // Removed devices may stop converging (ADR 0003 §6): only devices no honest removal targets.
        // A device that sees its own removal (by the thief: the insider's ADR 0003 power) too.
        for d in &honest {
            if !self.removed_by_honest(*d) && self.removed_anywhere(*d).contains(d) {
                self.note("insider: honest device removed by the thief");
            }
        }
        let s: Vec<Dev> = honest.iter().copied().filter(|d| !self.removed_by_honest(*d) && !self.removed_anywhere(*d).contains(d) && self.reps[d].cur.map_or(false, |c| self.reg(*d, c).active.contains(d))).collect();
        // P1 convergence. The main chain is the highest-ordered chain any of S is on; a device
        // of S on another chain must have been left out of the main one (not invited), and
        // only a forgery before the cutover (R1) or the thief may have caused that.
        if let Some(&first) = s.first() {
            // Prefer chains eligible for the devices on them (an ineligible one is a dead end).
            let main = s
                .iter()
                .map(|d| (self.level(*d, self.reps[d].cur.unwrap()), self.reps[d].cur.unwrap()))
                .max_by_key(|(e, c)| (*e, order(&self.chains[*c], *c)))
                .unwrap()
                .1;
            let on_main: Vec<Dev> = s.iter().copied().filter(|d| self.reps[d].cur == Some(main)).collect();
            for &d in &s {
                if self.reps[&d].cur == Some(main) {
                    continue;
                }
                let main_dev = s.iter().copied().find(|x| self.reps[x].cur == Some(main)).unwrap();
                if self.reg(main_dev, main).cut.contains_key(&d) {
                    // Removed on the main chain by a member: only the thief can have done it
                    // (honest removals were filtered out of S): the insider's ADR 0003 power.
                    self.note("insider: honest device removed by the thief");
                    continue;
                }
                if self.chains[main].invited.contains(&d) {
                    let ma = self.chains[main].author;
                    if self.old_all.iter().any(|r| r.forged && r.op == OldOp::Remove(ma)) {
                        self.note("R1 legacy: a forgery before it crossed made a device refuse the main chain");
                        continue;
                    }
                    if self.thief_equiv {
                        self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                        return;
                    }
                    self.fail(format!("P1 convergence: {d} invited to main chain {main} but on {:?}", self.reps[&d].cur));
                    return;
                }
                if self.removed_by_honest(d) {
                    // A removed device may stop converging (ADR 0003 §6); it never rejoins.
                    self.note("removed device left on an old chain");
                } else if self.old_all.iter().any(|r| r.forged && r.op == OldOp::Remove(d)) {
                    self.note("R1 legacy: honest device left out by a forgery before the cutover");
                } else if self.thief.is_some() {
                    self.note("insider: honest device left out by the thief");
                } else if self.thief_equiv {
                    self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                    return;
                } else {
                    self.fail(format!("P1 convergence: {d} left out of main chain {main} for no reason"));
                    return;
                }
            }
            let _ = first;
            let r0 = self.reg(on_main[0], main);
            for &d in &on_main[1..] {
                let r = self.reg(d, main);
                if r.active != r0.active || r.items != r0.items {
                    if self.thief_equiv {
                        self.note("divergence under thief equivocation (ADR 0003 trust limit)");
                    } else {
                        self.fail(format!("P1 convergence on {main}: {} {:?} vs {d} {:?}", on_main[0], r0.active, r.active));
                    }
                    return;
                }
            }
        }
        // Liveness notes: honest devices left out.
        for &d in &honest {
            if !s.contains(&d) {
                let removed_by_honest = self.removed_by_honest(d);
                if !removed_by_honest {
                    let forged_out = self.old_all.iter().any(|r| r.forged && matches!(r.op, OldOp::Remove(_)));
                    let thief_out = self.thief.is_some();
                    if forged_out {
                        self.note("R1 legacy: honest device left out by a forgery before the cutover");
                    } else if thief_out {
                        self.note("insider: honest device removed or left out by the thief");
                    } else {
                        self.fail(format!("P5 liveness: honest {d} not active at the end, not removed by anyone"));
                    }
                }
            }
        }
        let main_dev = s.iter().copied().max_by_key(|d| { let c = self.reps[d].cur.unwrap(); (self.level(*d, c), order(&self.chains[c], c)) });
        let Some(first) = main_dev else {
            if honest.iter().any(|d| self.reps[d].ever && !self.removed_by_honest(*d)) && self.thief.is_none() && !self.old_all.iter().any(|r| r.forged) {
                self.fail("P5 holder: no active honest device on any chain".into());
            }
            return;
        };
        let c = self.reps[&first].cur.unwrap();
        let reg = self.reg(first, c);
        // P5: the final chain is eligible (or the note says why not).
        let author_removed = { let a = self.chains[c].author; self.removals(first).iter().any(|&(t, o, sits, cut)| t == a && o != Origin::Taint && (o != Origin::Chain(c) || (sits == c && cut == 0))) };
        if self.level(first, c) == 0 && !author_removed {
            self.note("R1 legacy: final chain's author tainted by an old removal (forged or real) held before a device crossed");
        } else if self.level(first, c) == 0 {
            let stuck_by_thief = self.thief.map_or(false, |x| s.iter().all(|d| self.q_all.iter().any(|r| (r.author == x || r.author == ACC) && matches!(r.op, QOp::Remove { target, .. } if target == *d))));
            if stuck_by_thief {
                self.note("insider DoS: the removed thief removed every honest re-cutter (O6)");
            } else {
                self.fail(format!("P5/P2: final chain {c} is not eligible (author removed) and nobody re-cut"));
            }
        }
        // P2 permanence at the end: every honest removal is in force on the final chain.
        let mut honest_targets: Vec<(Dev, &'static str)> = vec![];
        for r in &self.q_all {
            if let QOp::Remove { target, origin, .. } = r.op {
                // Native honest removals only (a relay repeats someone else's).
                if self.is_honest(r.author) && r.author != target && origin == Origin::Chain(r.chain) {
                    honest_targets.push((target, "q"));
                }
            }
        }
        for r in self.old_all.clone() {
            if let OldOp::Remove(t) = r.op {
                if !r.forged && self.is_honest(r.author) {
                    let left_out = self.reps[&r.author].ever && !self.chains[c].invited.contains(&r.author);
                    let forged_out = self.old_all.iter().any(|x| x.forged && x.op == OldOp::Remove(r.author));
                    if left_out && self.removed_by_honest(r.author) {
                        if reg.active.contains(&t) {
                            self.note("R12'': old late removal by a device itself removed before the final chain began is lost");
                        }
                    } else if left_out && forged_out {
                        if reg.active.contains(&t) {
                            self.note("R1 legacy: old removal lost because a forgery left its author out of the final chain");
                        }
                    } else if self.reps[&r.author].ever {
                        honest_targets.push((t, "old"));
                    } else if reg.active.contains(&t) {
                        self.note("R12': old removal by a device that never crossed is lost");
                    }
                }
            }
        }
        for (t, kind) in honest_targets {
            if reg.active.contains(&t) {
                self.fail(format!("P2 permanence: {t} removed by an honest {kind} removal but active on final chain {c}"));
            }
        }
        // P3: no device removed in the author's view at the start holds the chain's key.
        let holders: BTreeSet<Dev> = self.reps.iter().filter(|(_, r)| r.opened.contains(&c)).map(|(d, _)| *d).collect();
        for h in &holders {
            if !self.chains[c].invited.contains(h) {
                self.fail(format!("P3: {h} holds chain {c}'s key without an invite"));
            }
            if reg.cut.contains_key(h) {
                self.note("removed device holds the final chain's key (ADR 0003 limit, O6)");
            }
        }
        if let Some(x) = self.thief {
            if let Some(cut) = reg.cut.get(&x) {
                // No admin op by the removed thief past its cutoff counts: its adds.
                for r in self.recs(first, c) {
                    if r.author == x && matches!(r.op, QOp::Add(_)) && r.seq > *cut && reg.trusted.contains(&ACC) {
                        let other = self.recs(first, c).iter().any(|o| o.author == x && matches!(o.op, QOp::Add(ACC)) && o.seq <= *cut);
                        if !other {
                            self.fail(format!("P3: removed thief's add past its cutoff counts on {c}"));
                        }
                    }
                }
            }
        }
        // P6 forgery: a forged old record in the final state came in only through the snapshot
        // of a chain whose author's old-chain window was still open when it started.
        let forged: BTreeSet<Uid> = self.old_all.iter().filter(|r| r.forged && r.op == OldOp::Item).map(|r| r.uid).collect();
        for u in reg.items.intersection(&forged) {
            let thief_vouched = self.chains.iter().any(|ch| ch.thief && ch.snapshot.contains(u))
                || self.q_all.iter().any(|r| Some(r.author) == self.thief && matches!(&r.op, QOp::Carry(s) if s.contains(u)));
            if thief_vouched {
                self.note("insider: the thief vouched for a forged edit (same as writing it)");
            } else if self.chains.iter().any(|ch| ch.fresh && ch.snapshot.contains(u)) {
                self.note("R1 legacy: forged edit taken into a snapshot before its author's cutover");
            } else {
                self.fail(format!("P6 forgery: forged old edit {u} counts on final chain {c}"));
            }
        }
        // Removed-thief content: a thief edit counts only if the thief wasn't cut before it.
        let thief_cut = self.thief.and_then(|x| reg.cut.get(&x).copied());
        if thief_cut == Some(0) {
            for u in reg.items.intersection(&self.thief_uids.clone()) {
                let in_own_snapshot = self.chains[c].snapshot.contains(u);
                // An old-chain edit is judged by old-chain cuts when a snapshot takes it; a q cut
                // of 0 means "removed before this chain", not "void its old-chain past".
                let old_edit = self.old_all.iter().any(|r| r.uid == *u);
                if old_edit {
                    self.note("old-chain edit by the thief, written before its old removal, kept by a snapshot");
                } else if !in_own_snapshot {
                    self.fail(format!("P2/P6: content {u} of the thief (cut 0) counts on final chain {c}"));
                }
            }
        }
    }

    fn removed_by_honest(&self, d: Dev) -> bool {
        self.q_all.iter().any(|r| self.is_honest(r.author) && r.author != d && matches!(r.op, QOp::Remove { target, origin, .. } if target == d && origin == Origin::Chain(r.chain)))
            || self.old_all.iter().any(|r| !r.forged && self.is_honest(r.author) && r.op == OldOp::Remove(d))
    }

    pub fn dump(&self) -> String {
        let mut s = String::new();
        for (i, c) in self.chains.iter().enumerate() {
            s += &format!("chain {i}: author {} hlc {} invited {:?} fake {} thief {} fresh {}\n", c.author, c.hlc, c.invited, c.fake, c.thief, c.fresh);
        }
        for (d, r) in &self.reps {
            let reg = r.cur.map(|c| self.reg(*d, c));
            s += &format!(
                "dev {d}: cur {:?} opened {:?} active {:?} cut {:?}\n",
                r.cur,
                r.opened,
                reg.as_ref().map(|g| g.active.clone()),
                reg.as_ref().map(|g| g.cut.clone())
            );
        }
        for r in &self.old_all {
            if !matches!(r.op, OldOp::Item) {
                s += &format!("  old {:?} by {} seq {} forged {} t {}\n", r.op, r.author, r.seq, r.forged, r.t);
            }
        }
        for r in &self.q_all {
            if !matches!(r.op, QOp::Item) {
                s += &format!("  q c{} {:?} by {} seq {} t {}\n", r.chain, r.op, r.author, r.seq, r.t);
            }
        }
        s
    }
}

// ---------- the case generator and runner (shared by the tests) ----------

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn u8(&mut self) -> u8 {
        self.next() as u8
    }
}

#[derive(Clone, Debug)]
pub struct Case {
    pub n: u8,
    pub thief: bool,
    pub steps: Vec<Step>,
}

pub fn gen_case(rng: &mut Rng) -> Case {
    let n = 2 + (rng.next() % 4) as u8;
    let thief = rng.next() % 2 == 0;
    let len = 10 + (rng.next() % 50) as usize;
    let mut steps = vec![];
    for _ in 0..len {
        let w = rng.next() % 20;
        let s = if w < 8 {
            Step::Honest { dev: rng.u8(), act: rng.u8(), arg: rng.u8() }
        } else if w < 14 {
            Step::Deliver { to: rng.u8(), n: rng.u8(), seed: rng.next() as u32 }
        } else if w < 17 {
            Step::Forge { kind: rng.u8(), author: rng.u8(), target: rng.u8(), to: rng.u8() }
        } else {
            Step::Thief { kind: rng.u8(), arg: rng.u8(), arg2: rng.u8() }
        };
        steps.push(s);
    }
    Case { n, thief, steps }
}

pub fn run_case(rules: Rules, c: &Case) -> World {
    let mut w = World::new(rules, c.n, c.thief);
    for s in &c.steps {
        w.run(s);
        if w.fail.is_some() {
            return w;
        }
    }
    w.quiesce();
    w
}

/// Delete steps one at a time while the case still fails.
pub fn minimise(rules: Rules, mut c: Case) -> Case {
    loop {
        let mut shrunk = false;
        let mut i = 0;
        while i < c.steps.len() {
            let mut t = c.clone();
            t.steps.remove(i);
            if run_case(rules, &t).fail.is_some() {
                c = t;
                shrunk = true;
            } else {
                i += 1;
            }
        }
        if !shrunk {
            return c;
        }
    }
}

#[derive(Default, Debug)]
pub struct Stats {
    pub cases: u64,
    pub any_chain: u64,
    pub concurrent_honest: u64,
    pub thief_chain: u64,
    pub recut: u64,
    pub forged: u64,
    pub moved: u64,
    pub notes: BTreeMap<&'static str, u64>,
}

pub fn tally(st: &mut Stats, w: &World) {
    st.cases += 1;
    let real: Vec<&Chain> = w.chains.iter().filter(|c| !c.fake).collect();
    if !real.is_empty() {
        st.any_chain += 1;
    }
    if real.iter().filter(|c| !c.thief && c.fresh).count() >= 2 {
        st.concurrent_honest += 1;
    }
    if real.iter().any(|c| c.thief) {
        st.thief_chain += 1;
    }
    if w.notes.contains_key("recut") {
        st.recut += 1;
    }
    if w.old_all.iter().any(|r| r.forged) {
        st.forged += 1;
    }
    if w.honest().iter().any(|d| w.reps[d].opened.len() >= 2) {
        st.moved += 1;
    }
    for (k, v) in &w.notes {
        if *k != "recut" && *v > 0 {
            *st.notes.entry(k).or_default() += 1;
        }
    }
}
