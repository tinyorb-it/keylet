//! Replicas, honest devices, a removed-insider and a quantum forger, driven by a schedule.
//! After every step the per-replica properties are checked; `quiesce` delivers everything
//! everywhere, runs maintenance at a password unlock until nothing new is written, and
//! checks the end-state properties.

use crate::registry::{Reg, Rules, adm_ok, registry};
use crate::types::*;
use std::collections::{BTreeMap, BTreeSet};

/// Log-layer and behaviour switches (the registry ones live in `Rules`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    pub rules: Rules,
    /// M5: at one slot, a valid `HSig` record replaces an Ed25519-only one (no flag).
    pub m5_hsig_wins_slot: bool,
    /// M6: re-rotate at a password unlock when an active device doesn't hold the tip key.
    pub m6_rerotate_missing: bool,
    /// M7: the first rotate names every device's `H(DPK_pq)`; the gate refuses a device
    /// with a failed or conflicting `HSig` record (evidence of a second key).
    pub m7_pin_pq: bool,
    /// M11: a device applies the family's tip whenever it changes, even below an op it
    /// applied earlier that has since stopped counting (O5 extended: such a change reverts).
    pub m11_follow_tip: bool,
    /// M14: for the taint rule, the holders of the tip key include devices added under it
    /// (they got it in the Welcome), not only the rotate's author and recipients.
    pub m14_taint_joiners: bool,
    /// M16: an equivocation where either version is a bind is kept as evidence (and
    /// forwarded); C8 counts it as a second claim, so the device has no `DPK_pq`.
    pub m16_bind_equivocation: bool,
    /// M17: two valid `HSig` records at one slot, either an admin op: the slot is void on
    /// every replica that sees both (only the author can make them; evidence is forwarded).
    pub m17_void_hsig_equivocation: bool,
    /// Compaction (ADR 0003 §6): a device folds causally stable item ops into its base and
    /// drops their records. Item ops only; device and admin ops are never compacted.
    pub compaction: bool,
    /// M20: compaction never folds an author's first `HSig` record (the base keeps `f_X`).
    pub m20_keep_f: bool,
    /// C9: the wipe path (log + pending device ops) uses the Phase 3 registry and, once
    /// `pq_required` applies, only `HSig` pending records (plus C7 where `f_X` is known).
    /// Off: every pending record is taken as it comes (the Phase 2 path).
    pub c9_wipe_rules: bool,
    /// Final re-check: the cutoff the insider writes for every device in its own switch
    /// (10 000 = generous, the first model's value; 0 = strand everyone it can).
    pub insider_switch_cut: Seq,
    /// Final re-check: the forger may also write a genesis-key add of an *existing* device
    /// carrying a forger-made `DPK_pq` (forge kind 1 with an odd slot).
    pub forge_readd: bool,
    /// Final re-check: the forger keeps the SLH-DSA keys its forged (never-counting) rotates
    /// introduce and signs admin ops with them (forge kind 1, slot & 2: an add of an existing
    /// device with a forger `DPK_pq`), and signs `HSig` records as any device whose `DPK_pq` a
    /// replica believes is the forger's (forge kind 8, odd slot: a remove).
    pub forge_own_key: bool,
}

impl Cfg {
    pub const fn as_written() -> Self {
        Cfg { rules: Rules::as_written(), m5_hsig_wins_slot: false, m6_rerotate_missing: false, m7_pin_pq: false, m11_follow_tip: false, m14_taint_joiners: false, m16_bind_equivocation: false, m17_void_hsig_equivocation: false, compaction: true, m20_keep_f: false, c9_wipe_rules: false, insider_switch_cut: 10_000, forge_readd: false, forge_own_key: false }
    }
    pub const fn fixed() -> Self {
        Cfg { rules: Rules::fixed(), m5_hsig_wins_slot: true, m6_rerotate_missing: true, m7_pin_pq: true, m11_follow_tip: true, m14_taint_joiners: true, m16_bind_equivocation: false, m17_void_hsig_equivocation: true, compaction: true, m20_keep_f: true, c9_wipe_rules: true, insider_switch_cut: 10_000, forge_readd: false, forge_own_key: false }
    }
}

#[derive(Clone, Debug)]
pub struct Replica {
    pub dev: Dev,
    pub slots: BTreeMap<(Dev, Seq), Rec>,
    pub pending: Vec<Rec>,
    pub flagged: BTreeSet<Dev>,
    /// Devices whose `HSig` record failed under the held `DPK_pq` (M7 evidence).
    pub evidence: BTreeSet<Dev>,
    pub reg: Reg,
    /// M16 evidence: the other version of an equivocated bind slot.
    pub bind_evidence: Vec<Rec>,
    /// M17: slots voided by an author's own HSig equivocation of an admin op.
    pub void_slots: BTreeSet<(Dev, Seq)>,
    /// Compacted item slots: held (they count in the VV) but no longer in the log.
    pub folded: BTreeSet<(Dev, Seq)>,
    pub contested: BTreeSet<(Dev, Seq)>,
    pub marker: Option<(u32, u64, Dev, Seq)>,
    pub pw: Pw,
    pub keys: BTreeSet<Key>,
    pub hsig: bool,
    pub skew: i64,
    /// Devices seen removed, with the removes (Ed25519-only?, author) that showed it.
    pub seen_removed: BTreeMap<Dev, BTreeSet<(bool, Dev)>>,
    pub seen_pq_on: bool,
    pub m17: bool,
    /// The first rotate this replica once counted (final re-check: the forgery property must
    /// keep holding if a later forgery voids that rotate).
    pub seen_first: Option<OpId>,
    /// Authors seen equivocating (two versions of one slot), as opposed to `flagged`, which
    /// also holds this device itself when a forged record in its own name arrives.
    pub equivocated: BTreeSet<Dev>,
}

impl Replica {
    fn new(dev: Dev, skew: i64) -> Self {
        Replica {
            dev,
            slots: BTreeMap::new(),
            pending: Vec::new(),
            flagged: BTreeSet::new(),
            evidence: BTreeSet::new(),
            reg: Reg::default(),
            bind_evidence: Vec::new(),
            void_slots: BTreeSet::new(),
            folded: BTreeSet::new(),
            contested: BTreeSet::new(),
            marker: None,
            pw: 0,
            keys: BTreeSet::from([K0]),
            hsig: false,
            skew,
            seen_removed: BTreeMap::new(),
            seen_pq_on: false,
            m17: false,
            seen_first: None,
            equivocated: BTreeSet::new(),
        }
    }
    pub fn log(&self) -> Vec<&Rec> {
        self.slots
            .values()
            .filter(|r| !self.void_slots.contains(&(r.author, r.seq)))
            .filter(|r| !self.folded.contains(&(r.author, r.seq)))
            .filter(|r| !(r.sig == RSig::Ed && matches!(r.op, Op::Remove { .. }) && self.contested.contains(&(r.author, r.seq))))
            .chain(self.bind_evidence.iter()).collect()
    }
    fn note_equivocation(&mut self, m16: bool, held: &Rec, new: &Rec) {
        self.flagged.insert(new.author);
        self.equivocated.insert(new.author);
        if held.sig == RSig::Ed && new.sig == RSig::Ed {
            // M10's guard: an Ed25519-only remove at a contested slot never counts (one version
            // may be a forgery a lagging replica took first, R8).
            self.contested.insert((new.author, new.seq));
        }
        if self.m17 && self.hsig_valid(held) && self.hsig_valid(new) && (held.op.adm().is_some() || new.op.adm().is_some()) {
            self.void_slots.insert((new.author, new.seq));
            // A switch only turns on: every version of an equivocated pq_required still counts.
            for r in [held, new] {
                if matches!(r.op, Op::PqRequired { .. }) && !self.bind_evidence.iter().any(|e| e.uid == r.uid) {
                    self.bind_evidence.push(r.clone());
                }
            }
        }
        if m16 && (matches!(held.op, Op::Bind { .. }) || matches!(new.op, Op::Bind { .. })) {
            for r in [held, new] {
                if matches!(r.op, Op::Bind { .. }) && !self.bind_evidence.iter().any(|e| e.uid == r.uid) && self.slots.get(&(r.author, r.seq)).is_none_or(|h| h.uid != r.uid) {
                    self.bind_evidence.push(r.clone());
                }
            }
        }
    }
    fn next_seq(&self, d: Dev) -> Seq {
        self.slots.range((d, 0)..=(d, Seq::MAX)).next_back().map_or(1, |((_, s), _)| s + 1)
    }
    fn vv(&self) -> Vv {
        let mut v = Vv::new();
        for (d, s) in self.slots.keys() {
            let next = v.get(d).copied().unwrap_or(0);
            if *s == next + 1 {
                v.insert(*d, *s);
            }
        }
        v
    }
    fn hsig_valid(&self, r: &Rec) -> bool {
        matches!(r.sig, RSig::Hyb(pq) if self.reg.dpk_pq.get(&r.author).copied().flatten() == Some(pq))
    }
    fn first_hsig(&self, d: Dev) -> Option<Seq> {
        self.slots.range((d, 0)..=(d, Seq::MAX)).filter(|(k, _)| !self.folded.contains(k)).find(|(_, r)| self.hsig_valid(r)).map(|((_, s), _)| *s)
    }
    fn caps_of(&self, d: Dev) -> Option<(Vv, Key)> {
        self.slots
            .range((d, 0)..=(d, Seq::MAX))
            .rev()
            .filter(|(_, r)| self.hsig_valid(r))
            .find_map(|(_, r)| if let Op::Caps { vv, accepted } = &r.op { Some((vv.clone(), *accepted)) } else { None })
    }
    fn find(&self, id: OpId) -> Option<Rec> {
        if let Some(r) = self.slots.get(&(id.0, id.1)).filter(|r| r.uid == id.2) {
            return Some(r.clone());
        }
        for r in self.slots.values() {
            if let Op::Rotate { carry, .. } = &r.op {
                if let Some(c) = carry.iter().find(|c| c.id() == id) {
                    return Some(c.clone());
                }
            }
        }
        None
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub forged: u32,
    pub insider_ops: u32,
    pub removals: u32,
    pub rotates: u32,
    pub first_rotates: u32,
    pub switches: u32,
    pub pw_changes: u32,
    pub joins: u32,
    pub folded: u32,
    pub forged_wipes: u32,
}

pub struct World {
    pub cfg: Cfg,
    pub reps: BTreeMap<Dev, Replica>,
    pub pool: Vec<Rec>,
    pub now: u64,
    uid: u64,
    next_key: Key,
    next_pw: Pw,
    pub step: u32,
    pub insider: Dev,
    /// Forged ops the author of each first rotate counted when it rotated (accepted R1 damage).
    pub damage: BTreeMap<u64, BTreeSet<OpId>>,
    pub violations: Vec<String>,
    /// Divergences in histories with equivocation (ADR 0003's trust limit, R8): reported only.
    pub notes: Vec<String>,
    pub stats: Stats,
    /// Keys held by the insider's own extra device (8) and the forger: never "honest".
    pub insider_keys: BTreeSet<Key>,
    /// SLH-DSA keys the forger introduced with its own forged rotates.
    pub forger_keys: Vec<Key>,
}

pub const HOUR: i64 = 3_600_000;

#[derive(Clone, Debug)]
pub enum Step {
    /// act: 0 item, 1 upgrade/caps, 2 remove, 3 password change, 4 first rotate, 5 add,
    /// 6 pq switch, 7 password unlock (maintenance).
    Honest { dev: u8, act: u8, arg: u8 },
    Deliver { to: u8, n: u8, seed: u32 },
    Forge { kind: u8, victim: u8, target: u8, to: u8, slot: u8 },
    Insider { kind: u8, arg: u8, big_hlc: bool },
    Tick { mins: u16 },
}

impl World {
    /// `n` devices (2..=4) paired before the upgrade; device 1 is the insider.
    pub fn new(cfg: Cfg, n: u8, skews: &[i64]) -> Self {
        let mut w = World {
            cfg,
            reps: BTreeMap::new(),
            pool: Vec::new(),
            now: 1_000_000_000,
            uid: 0,
            next_key: 1,
            next_pw: 1,
            step: 0,
            insider: 1,
            damage: BTreeMap::new(),
            violations: Vec::new(),
            notes: Vec::new(),
            stats: Stats::default(),
            insider_keys: BTreeSet::new(),
            forger_keys: Vec::new(),
        };
        for d in 0..n {
            let mut r = Replica::new(d, skews.get(d as usize).copied().unwrap_or(0));
            r.m17 = cfg.m17_void_hsig_equivocation;
            w.reps.insert(d, r);
        }
        // Genesis adds the others (era 0, Ed25519 records, genesis-key admin signatures).
        for d in 1..n {
            let r = w.make(G, Op::Add { target: d, pq: None, adm: Adm { key: K0, alg: AdmAlg::Ed01 } }, RSig::Ed, false, None);
            for rep in w.reps.values_mut() {
                rep.slots.insert((r.author, r.seq), r.clone());
            }
            w.pool.push(r);
        }
        let devs: Vec<Dev> = w.reps.keys().copied().collect();
        for d in devs {
            w.refresh(d);
        }
        w
    }

    fn fresh(&mut self) -> u64 {
        self.uid += 1;
        self.uid
    }

    /// Makes a record authored by `author` at its next seq in `author`'s replica (or `seq`).
    fn make(&mut self, author: Dev, op: Op, sig: RSig, forged: bool, seq: Option<Seq>) -> Rec {
        let uid = self.fresh();
        let (seq, hlc) = match self.reps.get(&author) {
            Some(rep) => {
                let held = rep.slots.values().map(|r| r.hlc).max().unwrap_or(0);
                (seq.unwrap_or_else(|| rep.next_seq(author)), ((self.now as i64 + rep.skew) as u64).max(held + 1))
            }
            None => (seq.unwrap_or(1), self.now),
        };
        Rec { author, seq, hlc, sig, op, uid, forged, t: self.step }
    }

    /// An honest (or insider) device writes a record into its own log and the pool.
    fn author(&mut self, d: Dev, op: Op) -> Rec {
        let sig = if self.reps[&d].hsig { RSig::Hyb(real_pq(d)) } else { RSig::Ed };
        let r = self.make(d, op, sig, false, None);
        let rep = self.reps.get_mut(&d).unwrap();
        rep.slots.insert((d, r.seq), r.clone());
        self.pool.push(r.clone());
        self.refresh(d);
        r
    }

    fn refresh(&mut self, d: Dev) {
        let rules = self.cfg.rules;
        let rep = self.reps.get_mut(&d).unwrap();
        rep.reg = registry(&rep.log(), rules);
        // Apply the password family: the deepest/highest counting op that lists this device.
        let mut best = None;
        for (ord, id) in rep.reg.family.iter().rev() {
            let Some(r) = rep.find(*id) else { continue };
            let lists = r.author == d
                || match &r.op {
                    Op::Rotate { recipients, .. } | Op::PwChange { recipients, .. } => recipients.contains(&d),
                    _ => false,
                };
            if lists {
                best = Some((*ord, r));
                break;
            }
        }
        if let Some((ord, r)) = best {
            let follow = self.cfg.m11_follow_tip;
            if rep.marker.is_none_or(|m| ord > m || (follow && ord != m)) {
                rep.marker = Some(ord);
                match &r.op {
                    Op::Rotate { new, pw, .. } => {
                        rep.keys.insert(*new);
                        rep.pw = *pw;
                    }
                    Op::PwChange { pw, .. } => rep.pw = *pw,
                    _ => {}
                }
            }
        }
    }

    /// The log layer: keep-first per slot, apply in seq order, C7 ratchet, switch drop.
    fn receive(&mut self, to: Dev, rec: Rec) {
        let m5 = self.cfg.m5_hsig_wins_slot;
        let m16 = self.cfg.m16_bind_equivocation;
        {
            let rep = self.reps.get_mut(&to).unwrap();
            if rec.author == to {
                // Own records come from the own store only; another one in our name is a forgery.
                if let Some(h) = rep.slots.get(&(to, rec.seq)).cloned() {
                    if h.uid != rec.uid {
                        rep.note_equivocation(false, &h, &rec);
                        let rules = self.cfg.rules;
                        rep.reg = registry(&rep.log(), rules);
                    }
                } else {
                    rep.flagged.insert(to);
                }
                return;
            }
            if rep.folded.contains(&(rec.author, rec.seq)) {
                // Compacted counts as held (seq ≤ VV): nothing to compare, nothing to keep.
                return;
            }
            if rec.sig == RSig::Ed && rep.reg.pq_on && rep.slots.contains_key(&(rec.author, rec.seq)) {
                // §4.4 "Late records": after the switch an Ed25519-only record from sync is
                // dropped without flagging (at a held slot, too: no equivocation evidence).
                return;
            }
            if let Some(held) = rep.slots.get(&(rec.author, rec.seq)) {
                if held.uid == rec.uid && held.sig == rec.sig {
                    return;
                }
                let upgrade = m5 && held.sig == RSig::Ed && rep.hsig_valid(&rec);
                if upgrade {
                    rep.slots.insert((rec.author, rec.seq), rec.clone());
                    // C7 again: Ed25519-only records above the new HSig record are void.
                    let above: Vec<(Dev, Seq)> = rep
                        .slots
                        .range((rec.author, rec.seq + 1)..=(rec.author, Seq::MAX))
                        .filter(|(_, r)| r.sig == RSig::Ed)
                        .map(|(k, _)| *k)
                        .collect();
                    for k in above {
                        rep.slots.remove(&k);
                    }
                    // The upgrade can establish keys (an add's `DPK_pq`): re-derive before the
                    // pending records waiting on them are re-checked.
                    let rules = self.cfg.rules;
                    rep.reg = registry(&rep.log(), rules);
                } else if held.uid != rec.uid {
                    if matches!(rec.sig, RSig::Hyb(_)) && !rep.hsig_valid(&rec) {
                        rep.evidence.insert(rec.author);
                    }
                    let held = held.clone();
                    rep.note_equivocation(m16, &held, &rec);
                    let rules = self.cfg.rules;
                    rep.reg = registry(&rep.log(), rules);
                    return;
                } else {
                    return;
                }
            } else if !rep.pending.iter().any(|p| p.uid == rec.uid && p.sig == rec.sig && p.author == rec.author) {
                rep.pending.push(rec);
            }
        }
        self.drain(to);
    }

    fn drain(&mut self, to: Dev) {
        let m16 = self.cfg.m16_bind_equivocation;
        loop {
            let mut progressed = false;
            let rep = self.reps.get_mut(&to).unwrap();
            let mut i = 0;
            while i < rep.pending.len() {
                let r = rep.pending[i].clone();
                let next = rep.next_seq(r.author);
                if rep.slots.contains_key(&(r.author, r.seq)) {
                    // Slot filled meanwhile: equivocation (or a copy).
                    rep.pending.remove(i);
                    if r.sig == RSig::Ed && rep.reg.pq_on {
                        continue; // "Late records": dropped without flagging after the switch
                    }
                    let held = rep.slots[&(r.author, r.seq)].clone();
                    if held.uid != r.uid {
                        if matches!(r.sig, RSig::Hyb(_)) && !rep.hsig_valid(&r) {
                            rep.evidence.insert(r.author);
                        }
                        rep.note_equivocation(m16, &held, &r);
                        progressed = true;
                    }
                    continue;
                }
                if r.seq != next {
                    i += 1;
                    continue;
                }
                // ADR 0003 §6: a record whose author's key isn't known yet waits in pending
                // (re-checked when the key arrives); only a failure under a known key drops it.
                if matches!(r.sig, RSig::Hyb(_)) && !rep.reg.dpk_pq.contains_key(&r.author) {
                    i += 1;
                    continue;
                }
                rep.pending.remove(i);
                let ok = match r.sig {
                    RSig::Hyb(_) => {
                        let v = rep.hsig_valid(&r);
                        if !v && rep.reg.dpk_pq.contains_key(&r.author) {
                            rep.evidence.insert(r.author);
                        }
                        v
                    }
                    RSig::Ed => {
                        let ratchet = rep.first_hsig(r.author).is_some_and(|f| f < r.seq);
                        let switched = rep.reg.pq_on && r.seq > rep.reg.s.get(&r.author).copied().unwrap_or(0);
                        !ratchet && !switched
                    }
                };
                if ok {
                    rep.slots.insert((r.author, r.seq), r);
                    progressed = true;
                    break;
                }
            }
            if progressed {
                self.refresh(to);
            } else {
                return;
            }
        }
    }

    pub fn deliver(&mut self, to: Dev, idxs: &[usize]) {
        for &i in idxs {
            if let Some(r) = self.pool.get(i).cloned() {
                self.receive(to, r);
            }
        }
    }

    fn honest(&self) -> Vec<Dev> {
        self.reps.keys().copied().filter(|d| *d != self.insider).collect()
    }

    fn holds_tip(&self, d: Dev) -> bool {
        let rep = &self.reps[&d];
        rep.keys.contains(&rep.reg.tip_key())
    }

    fn carry(&self, d: Dev) -> Vec<Rec> {
        let rep = &self.reps[&d];
        rep.reg.tip.counted.iter().filter_map(|id| rep.find(*id)).collect()
    }

    fn rotate(&mut self, d: Dev, pw: Pw, recipients: BTreeSet<Dev>) -> Rec {
        let key = self.reps[&d].reg.tip_key();
        let alg = if key == K0 { AdmAlg::Ed01 } else { AdmAlg::Slh03 };
        let new = self.next_key;
        self.next_key += 1;
        let vv = self.reps[&d].vv();
        let carry = self.carry(d);
        self.stats.rotates += 1;
        if key == K0 {
            let dmg: BTreeSet<OpId> = self.reps[&d].reg.tip.counted.iter().copied().filter(|id| self.is_forged(*id)).collect();
            self.damage.insert(self.uid + 1, dmg);
        }
        let pins: BTreeMap<Dev, Pq> = if key == K0 && self.cfg.rules.m7_pin_pq {
            self.reps[&d].reg.dpk_pq.iter().filter_map(|(x, p)| p.map(|p| (*x, p))).collect()
        } else {
            BTreeMap::new()
        };
        self.author(d, Op::Rotate { new, pw, recipients, vv, carry, pins, adm: Adm { key, alg } })
    }

    /// C3 (+ C6): the gate for the first rotate and, with "accepted", for the switch.
    fn gate(&self, d: Dev, need_accepted: Option<Key>) -> bool {
        let rep = &self.reps[&d];
        let active = rep.reg.active();
        for a in &active {
            if self.cfg.m7_pin_pq && (rep.evidence.contains(a) || rep.flagged.contains(a)) {
                return false;
            }
            let Some((vv, acc)) = rep.caps_of(*a) else { return false };
            if need_accepted.is_some_and(|k| k != acc) {
                return false;
            }
            for x in rep.reg.tip.trusted.iter().chain(rep.reg.tip.removed.iter()) {
                if let Some(f) = rep.first_hsig(*x) {
                    if vv.get(x).copied().unwrap_or(0) < f - 1 {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub fn run(&mut self, s: &Step) {
        self.step += 1;
        self.now += 1000;
        match *s {
            Step::Tick { mins } => self.now += mins as u64 * 60_000,
            Step::Honest { dev, act, arg } => {
                let hs: Vec<Dev> = self.reps.keys().copied().collect();
                let d = hs[dev as usize % hs.len()];
                self.honest_act(d, act % 8, arg);
            }
            Step::Deliver { to, n, seed } => {
                let all: Vec<Dev> = self.reps.keys().copied().collect();
                let r = all[to as usize % all.len()];
                let len = self.pool.len();
                let mut x = seed as usize | 1;
                let mut idxs = Vec::new();
                for _ in 0..(n as usize % 12 + 1) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    idxs.push((x >> 33) % len);
                }
                self.deliver(r, &idxs);
            }
            Step::Forge { kind, victim, target, to, slot } => self.forge(kind, victim, target, to, slot),
            Step::Insider { kind, arg, big_hlc } => self.insider_act(kind, arg, big_hlc),
        }
        self.check_step();
    }

    fn honest_act(&mut self, d: Dev, act: u8, arg: u8) {
        let reg = self.reps[&d].reg.clone();
        let active = reg.active().contains(&d);
        let first_done = !reg.chain.is_empty();
        let others: Vec<Dev> = reg.tip.trusted.iter().copied().filter(|x| *x != d).collect();
        match act {
            0 if active => {
                self.author(d, Op::Item);
                self.compact(d);
            }
            1 if active => {
                if !self.reps[&d].hsig {
                    if reg.dpk_pq.get(&d).copied().flatten() != Some(real_pq(d)) {
                        if self.reps[&d].slots.values().any(|r| r.author == d && matches!(r.op, Op::Bind { .. })) {
                            return; // bound but voided (C8): "pair this device again"
                        }
                        self.author(d, Op::Bind { pq: real_pq(d) });
                        if self.reps[&d].reg.dpk_pq.get(&d).copied().flatten() != Some(real_pq(d)) {
                            return;
                        }
                    }
                    self.reps.get_mut(&d).unwrap().hsig = true;
                    if arg & 1 != 0 {
                        // The first HSig record can be an item edit (f_X is then compactable).
                        self.author(d, Op::Item);
                    }
                }
                let rep = &self.reps[&d];
                let caps = Op::Caps { vv: rep.vv(), accepted: if self.holds_tip(d) { rep.reg.tip_key() } else { K0 } };
                self.author(d, caps);
            }
            // O8's remedy: a bound device that doesn't hold the tip key (a thief seized the
            // chain) still removes, under the genesis key in an `HSig` record (M1 counts it).
            2 if active && !self.holds_tip(d) && first_done && self.reps[&d].hsig && !others.is_empty() => {
                let target = others[arg as usize % others.len()];
                if reg.tip.removed.contains(&target) {
                    return;
                }
                let cutoff = self.reps[&d].vv().get(&target).copied().unwrap_or(0);
                self.stats.removals += 1;
                self.author(d, Op::Remove { target, cutoff, adm: Adm { key: K0, alg: AdmAlg::Ed01 } });
            }
            2 if active && self.holds_tip(d) && !others.is_empty() => {
                let target = others[arg as usize % others.len()];
                if reg.tip.removed.contains(&target) {
                    return;
                }
                let key = reg.tip_key();
                let alg = if key == K0 { AdmAlg::Ed01 } else { AdmAlg::Slh03 };
                let cutoff = self.reps[&d].vv().get(&target).copied().unwrap_or(0);
                self.stats.removals += 1;
                let adm = Adm { key, alg };
                self.author(d, Op::Remove { target, cutoff, adm });
                if arg & 0x40 != 0 {
                    self.author(d, Op::Wipe { target, adm });
                }
                if first_done && self.reps[&d].hsig {
                    let recips: BTreeSet<Dev> = self.reps[&d].reg.active().into_iter().filter(|x| *x != d).collect();
                    let pw = self.reps[&d].pw;
                    self.rotate(d, pw, recips);
                }
            }
            3 if active && self.holds_tip(d) => {
                let pw = self.next_pw;
                self.next_pw += 1;
                let recips: BTreeSet<Dev> = reg.active().into_iter().filter(|x| *x != d).collect();
                self.stats.pw_changes += 1;
                if first_done {
                    if self.reps[&d].hsig {
                        self.rotate(d, pw, recips);
                    }
                } else {
                    self.author(d, Op::PwChange { pw, recipients: recips, adm: Adm { key: K0, alg: AdmAlg::Ed01 } });
                }
            }
            4 if active && !first_done && self.reps[&d].hsig && self.gate(d, None) => {
                let recips: BTreeSet<Dev> = reg.active().into_iter().filter(|x| *x != d).collect();
                let pw = self.reps[&d].pw;
                self.stats.first_rotates += 1;
                self.rotate(d, pw, recips);
            }
            5 if active && self.holds_tip(d) => {
                let new = (5..8).find(|x| !self.reps.contains_key(x) && !reg.tip.trusted.contains(x));
                let Some(new) = new else { return };
                let key = reg.tip_key();
                let alg = if key == K0 { AdmAlg::Ed01 } else { AdmAlg::Slh03 };
                if key != K0 && !self.reps[&d].hsig {
                    return;
                }
                self.author(d, Op::Add { target: new, pq: Some(real_pq(new)), adm: Adm { key, alg } });
                // The joiner bootstraps from the sponsor's export and Welcome.
                let mut j = self.reps[&d].clone();
                j.dev = new;
                j.pending.clear();
                j.hsig = true;
                j.skew = ((arg as i64 % 49) - 24) * HOUR;
                j.keys = BTreeSet::from([key]);
                j.seen_removed = BTreeMap::new();
                j.seen_pq_on = false;
                self.reps.insert(new, j);
                self.stats.joins += 1;
                self.refresh(new);
            }
            6 if active && first_done && self.holds_tip(d) && self.reps[&d].hsig && self.gate(d, Some(reg.tip_key())) => {
                let rep = &self.reps[&d];
                let mut cut = BTreeMap::new();
                for x in reg.tip.trusted.iter().chain(reg.tip.removed.iter()) {
                    let s = match rep.first_hsig(*x) {
                        Some(f) => f - 1,
                        None => reg.active().iter().filter_map(|a| rep.caps_of(*a).map(|(vv, _)| vv.get(x).copied().unwrap_or(0))).min().unwrap_or(0),
                    };
                    cut.insert(*x, s);
                }
                let key = reg.tip_key();
                self.stats.switches += 1;
                self.author(d, Op::PqRequired { key, cut, adm: Adm { key, alg: AdmAlg::Slh03 } });
            }
            7 => {
                self.maintain(d);
            }
            _ => {}
        }
    }

    /// At a password unlock: taint re-rotation (S7) and, with M6, re-rotation for an active
    /// device that doesn't hold the tip key.
    fn maintain(&mut self, d: Dev) -> bool {
        self.compact(d);
        self.refresh(d);
        let reg = self.reps[&d].reg.clone();
        if reg.chain.is_empty() || !reg.active().contains(&d) || !self.holds_tip(d) || !self.reps[&d].hsig {
            return false;
        }
        let tip = self.reps[&d].find(*reg.chain.last().unwrap()).unwrap();
        let Op::Rotate { recipients, .. } = &tip.op else { return false };
        let mut holders: BTreeSet<Dev> = recipients.iter().copied().chain([tip.author]).collect();
        if self.cfg.m14_taint_joiners {
            let tk = reg.tip_key();
            for r in self.reps[&d].slots.values() {
                if let Op::Add { target, adm, .. } = &r.op {
                    if adm.key == tk && reg.tip.counted.contains(&r.id()) {
                        holders.insert(*target);
                    }
                }
            }
        }
        let tainted = holders.iter().any(|h| reg.tip.removed.contains(h) || !reg.tip.trusted.contains(h));
        let missing = self.cfg.m6_rerotate_missing && reg.active().iter().any(|a| !holders.contains(a));
        if tainted || missing {
            let recips: BTreeSet<Dev> = reg.active().into_iter().filter(|x| *x != d).collect();
            let pw = self.reps[&d].pw;
            self.rotate(d, pw, recips);
            return true;
        }
        false
    }

    /// ADR 0003 §6 compaction at `d`: fold item ops stable for every trusted Y ≠ d (Y acked
    /// them in its `HSig` caps and we hold Y's ops up to its own ack, or Y is removed and we
    /// hold Y's ops up to `cut_all(Y)`).
    fn compact(&mut self, d: Dev) {
        if !self.cfg.compaction {
            return;
        }
        let keep_f = self.cfg.m20_keep_f;
        let rep = &self.reps[&d];
        let reg = &rep.reg;
        let vv = rep.vv();
        let mut acks: Vec<Option<Vv>> = Vec::new();
        for y in reg.tip.trusted.iter().filter(|y| **y != d) {
            if reg.tip.removed.contains(y) {
                let c = reg.tip.cut_all.get(y).copied().unwrap_or(0);
                if vv.get(y).copied().unwrap_or(0) < c {
                    return;
                }
                acks.push(None);
            } else {
                let Some((ack, _)) = rep.caps_of(*y) else { return };
                if vv.get(y).copied().unwrap_or(0) < ack.get(y).copied().unwrap_or(0) {
                    return;
                }
                acks.push(Some(ack));
            }
        }
        let fold: Vec<(Dev, Seq)> = rep
            .slots
            .iter()
            .filter(|(k, r)| matches!(r.op, Op::Item) && !rep.folded.contains(k) && vv.get(&k.0).is_some_and(|s| k.1 <= *s))
            .filter(|(k, _)| acks.iter().all(|a| a.as_ref().is_none_or(|a| a.get(&k.0).is_some_and(|s| k.1 <= *s))))
            .filter(|(k, _)| !(keep_f && rep.first_hsig(k.0) == Some(k.1)))
            .map(|(k, _)| *k)
            .collect();
        if fold.is_empty() {
            return;
        }
        self.stats.folded += fold.len() as u32;
        self.reps.get_mut(&d).unwrap().folded.extend(fold);
        self.refresh(d);
    }

    /// C9: the wipe path at `d`: the registry over the log plus pending device ops (out of
    /// seq order). Returns the counting wipe of `d`, if any.
    pub fn wipe_path(&self, d: Dev) -> Option<Rec> {
        let rep = &self.reps[&d];
        let c9 = self.cfg.c9_wipe_rules;
        let mut log = rep.log();
        for r in &rep.pending {
            if r.op.adm().is_none() || rep.slots.contains_key(&(r.author, r.seq)) || rep.folded.contains(&(r.author, r.seq)) {
                continue;
            }
            let ok = if !c9 {
                true
            } else {
                match r.sig {
                    RSig::Hyb(_) => rep.hsig_valid(r),
                    RSig::Ed => {
                        let switched = rep.reg.pq_on && r.seq > rep.reg.s.get(&r.author).copied().unwrap_or(0);
                        let ratchet = rep.first_hsig(r.author).is_some_and(|f| f < r.seq);
                        !switched && !ratchet
                    }
                }
            };
            if ok {
                log.push(r);
            }
        }
        if !c9 {
            // Phase 2's path reads only the genesis APK: no rotates, so era 0 decides.
            log.retain(|r| !matches!(r.op, Op::Rotate { .. }));
        }
        let reg = registry(&log, self.cfg.rules);
        let after_first = !rep.reg.chain.is_empty() || !reg.chain.is_empty();
        if !reg.tip.removed.contains(&d) {
            return None;
        }
        log.iter()
            .find(|r| matches!(r.op, Op::Wipe { target, .. } if target == d) && reg.tip.counted.contains(&r.id()))
            .map(|r| (*r).clone())
            .map(|mut r| {
                // Report whether this path ran past the switch (for the property).
                r.t = u32::from(reg.pq_on || rep.reg.pq_on) | if after_first { 2 } else { 0 };
                r
            })
    }

    /// R8 check: replica `d`'s registry with every slot it took from a forger first (a real
    /// record exists at that slot) replaced by the real record. `None` if no such slot.
    fn healed(&self, d: Dev) -> Option<Reg> {
        let rep = &self.reps[&d];
        let mut log: Vec<&Rec> = Vec::new();
        let mut healed = false;
        for r in rep.log() {
            if r.forged && r.sig == RSig::Ed {
                if let Some(real) = self.pool.iter().find(|q| q.author == r.author && q.seq == r.seq && !q.forged) {
                    log.push(real);
                    healed = true;
                    continue;
                }
            }
            log.push(r);
        }
        healed.then(|| registry(&log, self.cfg.rules))
    }

    fn is_forged(&self, id: OpId) -> bool {
        // A stripped copy (same op bytes, Ed25519-only signature) carries a real op.
        self.pool.iter().any(|r| r.id() == id && r.forged) && !self.pool.iter().any(|r| r.id() == id && !r.forged)
    }

    fn inject(&mut self, r: Rec, to: u8) {
        self.stats.forged += 1;
        self.pool.push(r.clone());
        let all: Vec<Dev> = self.reps.keys().copied().collect();
        let to = all[to as usize % all.len()];
        self.receive(to, r);
    }

    fn forge(&mut self, kind: u8, victim: u8, target: u8, to: u8, slot: u8) {
        let all: Vec<Dev> = self.reps.keys().copied().collect();
        let v = all[victim as usize % all.len()];
        let tg = all[target as usize % all.len()];
        // Slot: an existing seq of the victim (equivocation) or one ahead of everyone.
        let top = self.reps.values().map(|r| r.next_seq(v)).max().unwrap_or(1);
        let seq = if slot % 3 == 0 { top } else { 1 + slot as Seq % top };
        let k0 = Adm { key: K0, alg: AdmAlg::Ed01 };
        let op = match kind % 10 {
            0 => Op::Remove { target: tg, cutoff: 0, adm: k0 },
            1 if self.cfg.forge_own_key && slot & 2 == 2 && !self.forger_keys.is_empty() => {
                let fk = self.forger_keys[slot as usize % self.forger_keys.len()];
                Op::Add { target: tg, pq: Some(forged_pq(tg)), adm: Adm { key: fk, alg: AdmAlg::Slh03 } }
            }
            1 if self.cfg.forge_readd && slot & 1 == 1 => Op::Add { target: tg, pq: Some(forged_pq(tg)), adm: k0 },
            1 => Op::Add { target: F, pq: Some(forged_pq(F)), adm: k0 },
            2 => Op::Bind { pq: forged_pq(v) },
            3 => {
                let new = self.next_key;
                self.next_key += 1;
                if self.cfg.forge_own_key {
                    self.forger_keys.push(new);
                }
                let rec: BTreeSet<Dev> = all.iter().copied().collect();
                Op::Rotate { new, pw: 999, recipients: rec, vv: Vv::new(), carry: vec![], pins: BTreeMap::new(), adm: k0 }
            }
            4 => {
                // C1: an Ed25519-only admin signature under a rotated key's Ed25519 half.
                let key = self.reps[&v].reg.tip_key().max(1);
                Op::Remove { target: tg, cutoff: 0, adm: Adm { key, alg: AdmAlg::Ed01 } }
            }
            5 => {
                // Strip: re-sign a real HSig record as Ed25519-only (same op bytes).
                let cands: Vec<Rec> = self.pool.iter().filter(|r| !r.forged && matches!(r.sig, RSig::Hyb(_))).cloned().collect();
                if cands.is_empty() {
                    return;
                }
                let mut r = cands[slot as usize % cands.len()].clone();
                r.sig = RSig::Ed;
                r.forged = true;
                r.t = self.step;
                return self.inject(r, to);
            }
            6 => {
                let rec: BTreeSet<Dev> = all.iter().copied().collect();
                Op::PwChange { pw: 999, recipients: rec, adm: k0 }
            }
            7 => {
                let mut vv = Vv::new();
                for d in &all {
                    vv.insert(*d, 1000);
                }
                Op::Caps { vv, accepted: K0 }
            }
            9 => {
                // C9: a forged remove + wipe of the target, Ed25519-only, ahead of a gap in the
                // victim's seqs, sent to the target only (its wipe path reads pending records).
                let gap = top + 1 + (slot as Seq % 3);
                self.stats.forged_wipes += 1;
                for (i, op) in [Op::Remove { target: tg, cutoff: 0, adm: k0 }, Op::Wipe { target: tg, adm: k0 }].into_iter().enumerate() {
                    let r = Rec { author: v, seq: gap + i as Seq, hlc: self.now, sig: RSig::Ed, op, uid: self.fresh(), forged: true, t: self.step };
                    self.stats.forged += 1;
                    self.pool.push(r.clone());
                    self.receive(tg, r);
                }
                return;
            }
            _ if self.cfg.forge_own_key && slot & 1 == 1 => {
                // HSig as the victim, under a forger-made ML-DSA key (valid only where a
                // replica took that key for the victim).
                let r = Rec { author: v, seq: top, hlc: self.now, sig: RSig::Hyb(forged_pq(v)), op: Op::Remove { target: tg, cutoff: 0, adm: k0 }, uid: self.fresh(), forged: true, t: self.step };
                return self.inject(r, to);
            }
            _ => {
                // The forger's own device F, signing HSig with its own key.
                let r = Rec {
                    author: F,
                    seq: 1 + slot as Seq % 4,
                    hlc: u64::MAX / 2,
                    sig: RSig::Hyb(forged_pq(F)),
                    op: Op::Remove { target: tg, cutoff: 0, adm: k0 },
                    uid: self.fresh(),
                    forged: true,
                    t: self.step,
                };
                return self.inject(r, to);
            }
        };
        let hlc = if kind % 10 == 3 { u64::MAX / 2 } else { self.now };
        let r = Rec { author: v, seq, hlc, sig: RSig::Ed, op, uid: self.fresh(), forged: true, t: self.step };
        self.inject(r, to);
    }

    /// Device 1 knows the password and holds ξ and every admin key it was ever given.
    /// It acts arbitrarily (a thief with the password while active, an ex-member once removed).
    fn insider_act(&mut self, kind: u8, arg: u8, big_hlc: bool) {
        let i = self.insider;
        if !self.reps.contains_key(&i) {
            return;
        }
        self.stats.insider_ops += 1;
        let keys: Vec<Key> = self.reps[&i].keys.iter().copied().collect();
        let key = keys[arg as usize % keys.len()];
        let adm = Adm { key, alg: if key == K0 { AdmAlg::Ed01 } else { AdmAlg::Slh03 } };
        let devs: Vec<Dev> = self.reps.keys().copied().filter(|d| *d != i).collect();
        let tg = devs[arg as usize % devs.len()];
        let op = match kind % 6 {
            0 => Op::Remove { target: tg, cutoff: arg as Seq % 3, adm },
            1 => {
                let new = self.next_key;
                self.next_key += 1;
                self.insider_keys.insert(new);
                Op::Rotate { new, pw: 777, recipients: BTreeSet::from([i]), vv: self.reps[&i].vv(), carry: self.carry(i), pins: self.reps[&i].reg.dpk_pq.iter().filter_map(|(x, p)| p.map(|p| (*x, p))).collect(), adm }
            }
            2 => Op::Add { target: 8, pq: Some(real_pq(8)), adm },
            3 => {
                let c = self.cfg.insider_switch_cut;
                let cut: BTreeMap<Dev, Seq> = self.reps.keys().map(|d| (*d, c)).collect();
                Op::PqRequired { key, cut, adm }
            }
            4 => Op::PwChange { pw: 777, recipients: devs.iter().copied().collect(), adm },
            _ => Op::Wipe { target: tg, adm },
        };
        if let Op::Rotate { adm, .. } = &op {
            if adm.key == K0 {
                let dmg: BTreeSet<OpId> = self.reps[&i].reg.tip.counted.iter().copied().filter(|id| self.is_forged(*id)).collect();
                self.damage.insert(self.uid + 1, dmg.clone());
                self.damage.insert(self.uid + 2, dmg);
            }
        }
        let r = self.author(i, op);
        if big_hlc {
            // Re-issue at a far-future HLC by equivocating its own slot (the insider may).
            let mut r2 = r.clone();
            r2.hlc = u64::MAX / 4;
            r2.uid = self.fresh();
            self.pool.push(r2.clone());
            let to = devs[(arg as usize / 2) % devs.len()];
            self.receive(to, r2);
        }
        if let Op::Rotate { new, .. } = r.op {
            self.reps.get_mut(&i).unwrap().keys.insert(new);
        }
    }

    // ---------------------------------------------------------------- properties

    fn check_step(&mut self) {
        let honest = self.honest();
        let mut v = Vec::new();
        let mut r1_notes: Vec<String> = Vec::new();
        for d in honest {
            let rep = self.reps.get(&d).unwrap();
            let active = rep.reg.active();
            let healed = self.healed(d);
            for (x, by) in &rep.seen_removed {
                if active.contains(x) {
                    let msg = format!("PERMANENCE: device {x} removed earlier is active again on replica {d}");
                    // R12 (widened): every remove that showed it is by an author with no
                    // `DPK_pq` now (never bound, or a key the first rotator never saw, from an
                    // Ed25519-only add or bind; M19 keeps every active device's key, so such an
                    // author is not active): once the first rotate counts, its records are
                    // indistinguishable from a forger's.
                    let r12 = !rep.reg.chain.is_empty() && by.iter().all(|(_, a)| rep.reg.dpk_pq.get(a).copied().flatten().is_none());
                    if r12 {
                        r1_notes.push(format!("R12-{msg}"));
                    } else if healed.as_ref().is_some_and(|h| !h.active().contains(x)) {
                        // A forgery this lagging replica took first at a real slot (R8); it
                        // goes when the real record arrives.
                        r1_notes.push(format!("R8-{msg}"));
                    } else if rep.reg.chain.is_empty() {
                        // Before any first rotate a quantum forger can do anything (R1).
                        r1_notes.push(format!("R1-{msg}"));
                    } else {
                        v.push(msg);
                    }
                }
            }
            // Removals backed by at least one real counting remove that a forger couldn't have
            // made: not an Ed25519-only record of an author that never wrote HSig (R12).
            let pool = &self.pool;
            let real: Vec<(Dev, (bool, Dev))> = rep
                .reg
                .tip
                .counted
                .iter()
                .filter_map(|id| rep.find(*id))
                .filter(|r| !r.forged)
                .filter(|r| r.sig != RSig::Ed || pool.iter().any(|q| q.author == r.author && !q.forged && matches!(q.sig, RSig::Hyb(_))))
                .filter_map(|r| if let Op::Remove { target, .. } = r.op { Some((target, (r.sig == RSig::Ed, r.author))) } else { None })
                .collect();
            let rep = self.reps.get_mut(&d).unwrap();
            for (x, by) in real {
                rep.seen_removed.entry(x).or_default().insert(by);
            }
            if rep.seen_pq_on && !rep.reg.pq_on {
                v.push(format!("DOWNGRADE: pq_required stopped counting on replica {d}"));
            }
            rep.seen_pq_on |= rep.reg.pq_on;
            if rep.seen_first.is_none() {
                rep.seen_first = rep.reg.chain.first().copied();
            }
        }
        let (r14, rest): (Vec<String>, Vec<String>) = self.check_forgery().into_iter().partition(|s| s.starts_with("R14"));
        r1_notes.extend(r14);
        v.extend(rest);
        v.extend(self.check_wipe());
        for n in r1_notes {
            if !self.notes.contains(&n) {
                self.notes.push(n);
            }
        }
        // ADR 0003's trust limit: a member equivocating its own admin ops can make replicas
        // disagree on removes; recorded as notes, not failures.
        let insider_equivocated = self.reps.values().any(|r| r.equivocated.contains(&self.insider));
        if insider_equivocated {
            let (perm, rest): (Vec<String>, Vec<String>) = v.into_iter().partition(|s| s.starts_with("PERMANENCE"));
            for p in perm {
                if !self.notes.contains(&p) {
                    self.notes.push(p);
                }
            }
            v = rest;
        }
        for s in v {
            if !self.violations.contains(&s) {
                self.violations.push(s);
            }
        }
    }

    /// C9 / P3-18: once the switch applies at `d` (or after the first rotate on its wipe path),
    /// a forged wipe never makes honest `d` wipe itself, nor does a forged remove alone.
    fn check_wipe(&self) -> Vec<String> {
        let mut v = Vec::new();
        for d in self.honest() {
            let Some(w) = self.wipe_path(d) else { continue };
            let after_first = w.t & 2 != 0;
            if !after_first {
                continue; // R1: before any first rotate the forger can do anything
            }
            let id = w.id();
            let first = self.reps[&d].reg.chain.first().copied();
            let dmg = first.and_then(|f| self.damage.get(&f.2).cloned()).unwrap_or_default();
            if self.is_forged(id) && !dmg.contains(&id) {
                v.push(format!("WIPE: forged wipe {id:?} makes device {d} wipe itself (switch={})", w.t & 1));
            }
        }
        v
    }

    /// Once a replica counts a first rotate, the forged ops it counts are only the ones that
    /// rotate's author counted (accepted R1 damage); no device carries a forger's ML-DSA key.
    fn check_forgery(&self) -> Vec<String> {
        let mut v = Vec::new();
        for d in self.honest() {
            let rep = &self.reps[&d];
            let Some(first) = rep.reg.chain.first().or(rep.seen_first.as_ref()) else { continue };
            if rep.reg.chain.is_empty() {
                // The first rotate this replica counted no longer counts. If it doesn't count
                // with every forged record taken out either, a member did it (R14, a note);
                // otherwise a forgery did, and every forged op it now counts is checked.
                let clean: Vec<&Rec> = rep.log().into_iter().filter(|r| !r.forged).collect();
                if registry(&clean, self.cfg.rules).chain.is_empty() {
                    v.push(format!("R14: replica {d} is back in era 0 (no first rotate counts) by members' ops alone"));
                    continue;
                }
            }
            let dmg = self.damage.get(&first.2).cloned().unwrap_or_default();
            let healed = self.healed(d);
            let pins: BTreeMap<Dev, Pq> = rep.find(*first).and_then(|r| if let Op::Rotate { pins, .. } = r.op { Some(pins) } else { None }).unwrap_or_default();
            for id in &rep.reg.tip.counted {
                // R11: an HSig record under a forger key the first rotate pinned for a silent device.
                let r11 = rep.find(*id).is_some_and(|r| matches!(r.sig, RSig::Hyb(p) if p >= 200 && pins.get(&r.author) == Some(&p)));
                if self.is_forged(*id) && !dmg.contains(id) && !r11 && !healed.as_ref().is_some_and(|h| !h.tip.counted.contains(id)) {
                    let name = rep.find(*id).map(|r| r.op.name()).unwrap_or("?");
                    v.push(format!("FORGERY: forged {name} {id:?} counts on replica {d} after the first rotate"));
                }
            }
            for (x, pq) in &rep.reg.dpk_pq {
                // A device that never bound itself (silent through the first rotate) can lose
                // its PQ identity to a forger who bound first: residual R11, reported below.
                let bound_itself = self.pool.iter().any(|r| r.author == *x && !r.forged && matches!(r.op, Op::Bind { .. }));
                // With M7 the first rotate's pin is authoritative; a pin written from a poisoned
                // view is R11 too. A replica disagreeing with the pin is the failure.
                let pin = rep.find(*first).and_then(|r| if let Op::Rotate { pins, .. } = r.op { pins.get(x).copied() } else { None });
                let pinned_forged = self.cfg.rules.m7_pin_pq && pin.is_some_and(|p| p >= 200);
                if *x != F && pq.is_some_and(|p| p >= 200) && bound_itself && !pinned_forged {
                    v.push(format!("FORGERY: replica {d} holds the forger's ML-DSA key for device {x} after the first rotate"));
                }
            }
        }
        v
    }

    /// Deliver everything everywhere (twice, shuffled), run maintenance until quiet, check.
    pub fn quiesce(&mut self, seed: u64) {
        let mut x = seed | 1;
        for _round in 0..8 {
            let before = self.pool.len();
            for _pass in 0..3 {
                let reps: Vec<Dev> = self.reps.keys().copied().collect();
                for r in reps {
                    let mut idx: Vec<usize> = (0..self.pool.len()).chain(0..self.pool.len()).collect();
                    for i in (1..idx.len()).rev() {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        idx.swap(i, (x % (i as u64 + 1)) as usize);
                    }
                    self.deliver(r, &idx);
                }
            }
            let all: Vec<Dev> = self.reps.keys().copied().collect();
            for d in all {
                self.maintain(d);
            }
            self.check_step();
            if self.pool.len() == before {
                break;
            }
        }
        self.check_end();
    }

    fn check_end(&mut self) {
        let honest = self.honest();
        let mut v = Vec::new();
        // Convergence over honest replicas.
        let digests: BTreeMap<Dev, String> = honest.iter().map(|d| (*d, self.reps[d].reg.digest())).collect();
        let first = digests.values().next().cloned().unwrap_or_default();
        let equivocation = self.reps.values().any(|r| !r.equivocated.is_empty());
        // R13: the insider turned the switch on early (gate-skipping first rotate + switch, M4
        // counts it); a never-updated device's own Ed25519-only records above its `s_X` then
        // count only on itself (stranded until updated or removed). M21 would stop this but
        // lets the same member turn the switch off again (rejected).
        // Widened: with only the insider's switch (no gate met), a replica that gets it before
        // another device's Ed25519-only bind drops that bind for good; replicas then disagree on
        // that device's key. An honest switch is written only once everyone holds those records.
        let insider_switch = self.pool.iter().any(|r| r.author == self.insider && matches!(r.op, Op::PqRequired { .. }));
        let honest_switch = self.pool.iter().any(|r| r.author != self.insider && !r.forged && matches!(r.op, Op::PqRequired { .. }));
        let stranded = insider_switch && !honest_switch;
        // A device refuses records in its own name it didn't write (and must alert: R11, or R1
        // before the first rotate). Its peer view takes the ones its peers hold.
        let peer_view = |d: Dev| -> String {
            let rep = &self.reps[&d];
            let mut log = rep.log();
            for y in honest.iter().filter(|y| **y != d) {
                for ((a, sq), r) in &self.reps[y].slots {
                    if *a == d && r.forged && rep.slots.get(&(*a, *sq)).is_none_or(|h| h.uid != r.uid) && !log.iter().any(|q| q.uid == r.uid) {
                        log.push(r);
                    }
                }
            }
            registry(&log, self.cfg.rules).digest()
        };
        let own_name = honest.len() > 1 && {
            let pv: BTreeSet<String> = honest.iter().map(|d| peer_view(*d)).collect();
            pv.len() == 1
        };
        for (d, g) in &digests {
            if *g != first {
                let msg = format!("CONVERGENCE: replica {d} differs:\n  {g}\n  vs {first}");
                let no_first = self.reps.values().all(|r| r.reg.chain.is_empty() && r.seen_first.is_none());
                if equivocation {
                    self.notes.push(msg);
                } else if no_first && self.pool.iter().any(|r| r.forged) {
                    // R1: no first rotate has ever counted anywhere; the forger can do anything.
                    self.notes.push(format!("R1-{msg}"));
                } else if own_name {
                    self.notes.push(format!("OWN-NAME-{msg}"));
                } else if stranded {
                    self.notes.push(format!("R13-{msg}"));
                } else {
                    v.push(msg);
                }
                break;
            }
        }
        // Order-free: the pure function ignores input order and duplicates.
        if let Some(d) = honest.first() {
            let mut log: Vec<&Rec> = self.reps[d].log();
            log.reverse();
            let mut dup = log.clone();
            dup.extend(log.iter().copied());
            if registry(&dup, self.cfg.rules).digest() != self.reps[d].reg.digest() {
                v.push("ORDER: the registry depends on input order".into());
            }
        }
        let diverged = digests.values().any(|g| *g != first);
        for d in honest.iter().filter(|_| !diverged) {
            let rep = &self.reps[d];
            let reg = &rep.reg;
            if reg.chain.is_empty() {
                continue;
            }
            let tip = reg.tip_key();
            let active = reg.active();
            // No honest device left active: the vault is dead (ADR 0003's accepted DoS limit).
            if !active.iter().any(|a| self.reps.contains_key(a) && *a != self.insider) {
                continue;
            }
            // Device 8 is the insider's own extra device: it holds a key the insider made, or
            // one it was added under (the Welcome carries it).
            let added_under = self.pool.iter().any(|r| matches!(r.op, Op::Add { target: 8, adm, .. } if adm.key == tip));
            let holder = |x: &Dev| self.reps.get(x).is_some_and(|r| r.keys.contains(&tip)) || (*x == 8 && (self.insider_keys.contains(&tip) || added_under));
            // O8: the only active holders are the insider and its own device; the owner sees
            // "Admin key held only by <device>" and removes them (M1 + M8).
            let o8 = active.iter().any(holder) && active.iter().filter(|a| holder(a)).all(|a| *a == 8 || *a == self.insider);
            if !active.is_empty() && !active.iter().any(holder) {
                v.push(format!("HOLDER: no active device holds the tip key {tip} (replica {d})"));
            }
            // A rotate by the insider (a member with the password) may wrap for itself only:
            // a member's power; the owner's remedy is removing it (M1 + M8).
            let insider_chain = reg.chain.iter().any(|id| id.0 == self.insider);
            for a in active.iter().filter(|_| !insider_chain && !o8) {
                if let Some(ra) = self.reps.get(a) {
                    if *a != self.insider && reg.dpk_pq.get(a).copied().flatten().is_some() && !ra.keys.contains(&tip) {
                        v.push(format!("HOLDER: active device {a} lacks the tip key {tip} (replica {d})"));
                    }
                }
            }
            for x in &reg.tip.removed {
                if holder(x) && self.reps.get(x).is_some() {
                    let msg = format!("REMOVED-KEY: removed device {x} holds the tip key {tip} (replica {d})");
                    if o8 || (*x == self.insider && self.insider_keys.contains(&tip)) {
                        // O8: the insider made this key for itself and its own device 8 (added
                        // under it) still holds it; the remedy is removing every holder.
                        self.notes.push(format!("O8-{msg}"));
                    } else {
                        v.push(msg);
                    }
                }
            }
        }
        // R13, measured directly: an honest device's own record that another honest replica,
        // with the switch on and the device active, neither holds nor folded at quiescence.
        for x in &honest {
            for ((a, sq), r) in &self.reps[x].slots {
                if *a != *x || r.forged {
                    continue;
                }
                for y in honest.iter().filter(|y| *y != x) {
                    let ry = &self.reps[y];
                    if ry.reg.pq_on && ry.reg.active().contains(x) && !ry.slots.contains_key(&(*a, *sq)) && !ry.folded.contains(&(*a, *sq)) {
                        let tag = if stranded { "R13S" } else { "STRAND-OTHER" };
                        let n = format!("{tag}: {} of device {x} seq {sq} missing on replica {y}", r.op.name());
                        if !self.notes.contains(&n) {
                            self.notes.push(n);
                        }
                    }
                }
            }
        }
        for d in &honest {
            let reg = &self.reps[d].reg;
            if !reg.chain.is_empty() && reg.dpk_pq.iter().any(|(x, p)| *x != F && p.is_some_and(|p| p >= 200)) {
                self.notes.push(format!("R11: a silent device's PQ identity is the forger's on replica {d}"));
            }
        }
        for s in v {
            if !self.violations.contains(&s) {
                self.violations.push(s);
            }
        }
    }
}

/// `adm_ok` re-exported for tests.
pub fn admin_policy_ok(a: &Adm) -> bool {
    adm_ok(a)
}

impl World {
    /// A readable dump of every replica (for counterexamples).
    pub fn dump(&self) -> String {
        let mut out = String::new();
        for r in &self.pool {
            out += &format!(
                "  rec {}#{} hlc={} {:?} {} forged={} t={} {:?}\n",
                r.author, r.seq, r.hlc, r.sig, r.op.name(), r.forged, r.t,
                match &r.op {
                    Op::Remove { target, cutoff, adm } => format!("target={target} cutoff={cutoff} {adm:?}"),
                    Op::Rotate { new, pw, recipients, adm, .. } => format!("new={new} pw={pw} to={recipients:?} {adm:?}"),
                    Op::Add { target, adm, .. } => format!("target={target} {adm:?}"),
                    Op::PwChange { pw, adm, .. } => format!("pw={pw} {adm:?}"),
                    Op::PqRequired { adm, .. } => format!("{adm:?}"),
                    _ => String::new(),
                }
            );
        }
        for (d, r) in &self.reps {
            out += &format!(
                "replica {d}: keys={:?} pw={} chain={:?} {}\n",
                r.keys, r.pw, r.reg.chain, r.reg.digest()
            );
        }
        out
    }
}
