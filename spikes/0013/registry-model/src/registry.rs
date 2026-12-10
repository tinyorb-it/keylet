//! The registry as a pure function of a replica's log (ADR 0013 §4.4 with C1–C9),
//! with each model fix behind a flag so a test can show the counterexample with the
//! fix off and the property holding with it on.

use crate::types::*;
use std::collections::{BTreeMap, BTreeSet};

/// Which rules are in force. `as_written()` is §4.4 after the re-check (C1–C10);
/// `fixed()` adds the registry model fixes (M1–M4, M7–M10, M12, M13, M18, M19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// M1: a remove in an `HSig` record (or carried) counts whoever and whenever, under the
    /// genesis key or any rotated key; C4 step 3's "seq ≤ cut_U(author)" is dropped for removes.
    pub m1_removes_whoever: bool,
    /// M2: every non-remove admin op of an era, carried and current-key ones included, is
    /// judged against the era's final `cut_all` (C4 step 4), not against `cut_U` alone.
    pub m2_final_judgement: bool,
    /// M3: a rotate carries era n−1's ops by content (`carry` list of (author, seq, op hash),
    /// with the Ed25519-only records embedded), not by version vector slots.
    pub m3_carry_by_content: bool,
    /// M4: `pq_required` stays on once it counted: it is judged whoever/whenever (like a
    /// remove), and its cutoffs are capped at `f_X − 1` for bound devices.
    pub m4_switch_whoever: bool,
    /// M8: a rotate extends the chain only while one of its holders (author, recipients,
    /// devices added under its key) is active in its era; otherwise the chain ends before it.
    pub m8_live_holder: bool,
    /// M9: a device whose counting add carries `DPK_pq` signs `HSig` from seq 1, so every
    /// Ed25519-only record in its name is void (C7's ratchet from seq 0).
    pub m9_ratchet_from_add: bool,
    /// M10: a genesis-key remove in an Ed25519-only record below its author's first `HSig`
    /// record (`seq < f_X`) keeps counting in every era (written before the author could sign
    /// `HSig`; held by every active device once the first rotate's gate was met).
    pub m10_pre_f_removes: bool,
    /// M12: `DPK_pq` claims (adds and binds) are judged like the DPK itself: by the adds
    /// chain from the genesis without cutoffs, not by the key-op rule. Removes need `HSig`
    /// (C2/C4) and `HSig` needs `DPK_pq`, so cutoffs here make the registry circular.
    pub m12_pq_without_cutoffs: bool,
    /// M13: readers check the log-visible part of C3: a first rotate counts only if every
    /// device active in era 0 has a `DPK_pq`.
    pub m13_reader_gate: bool,
    /// M7: the first rotate pins every device's `DPK_pq` as its author saw it; from then on
    /// the pin wins over the claims a replica holds (a forged bind it took first, say).
    pub m7_pin_pq: bool,
    /// M18: after the pin, an `HSig` add counts as a `DPK_pq` claim if its author's key is
    /// itself pinned **or established by such an add** (transitively), not only if pinned.
    pub m18_pin_transitive: bool,
    /// M19: the pin must be self-consistent. A first rotate whose pin, once applied, leaves
    /// it not the chain's first rotate (M13 fails on the pinned keys: an active device is left
    /// without a `DPK_pq`) is void as a first rotate, and its pin never applies.
    pub m19_pin_consistent: bool,
    /// M21 (tried and **rejected**, off in `fixed()`): readers check the log-visible part of C3
    /// for the switch too: `pq_required` counts only while every device active in era 0 has a
    /// `DPK_pq`. It stops a member stranding a never-updated device (R13), but the same member
    /// can then turn the switch off by equivocating its own removes (a downgrade).
    pub m21_switch_gate: bool,
    /// R13 alternative (final re-check, 2026-12-08): in `pq_required`'s cap, a device that is
    /// not removed and has no known `HSig` record takes the switch's own cutoff instead of 0.
    pub r13_switch_cut_unbound: bool,
    /// M22 (final re-check): after the pin, an add gives a `DPK_pq` claim only from an `HSig`
    /// record whose author's ML-DSA key is already claimed (M18's chain); "an add signed by a
    /// rotated key" alone is dropped. A forger can introduce an SLH-DSA key of its own with a
    /// forged first rotate that never counts (C2), so "rotated" proves nothing.
    pub m22_pin_claims_need_hsig: bool,
    /// M22 (second half): every era from 1 on is judged under the pin of its own chain's first
    /// rotate. Each candidate first rotate (a genesis-key rotate) is tried with its pin applied
    /// (it must count, and pass M13, under that pin: M19), and the longest chain wins as in C5.
    /// Pre-pin claims (anything the forger could write before the first rotate, R1) never judge
    /// a rotated era, so they can't void the first rotate that would have pinned them away.
    pub m22_pin_first: bool,
    /// M23 (final re-check): a candidate first rotate is judged in **its own view of era 0**:
    /// the genesis-key ops it carries (by content, M3), plus genesis-key ops in valid `HSig`
    /// records under its pin, plus M10's pre-upgrade removes. A genesis-key op in an Ed25519-only
    /// record that the first rotate didn't carry never counts once that rotate does, not even for
    /// judging the rotate itself (else a forger voids the first rotate with one forged remove of
    /// its author "by" a device that never upgraded). And M9 takes only adds in valid `HSig`
    /// records (else a forged genesis-key re-add of an existing device deletes its records).
    pub m23_first_rotate_view: bool,
    /// C8 as written (final re-check; the model had drifted from the text): an add of the
    /// genesis never claims a `DPK_pq` (the anchor fixed its DPK), and an add **without**
    /// `DPK_pq` is a claim of "none", so a later add carrying one disagrees and voids it (C8)
    /// instead of installing it. M9 then covers only a device every add of which carries the
    /// same key. Without this a forged genesis-key re-add of an existing device installs the
    /// forger's `DPK_pq` over the device's own bind (S2: the add wins).
    pub c8_as_written: bool,
}
// M15 (known never shrinks) rides on m1_removes_whoever: it is what "whoever" needs.

impl Rules {
    pub const fn as_written() -> Self {
        Rules { m1_removes_whoever: false, m2_final_judgement: false, m3_carry_by_content: false, m4_switch_whoever: false, m8_live_holder: false, m9_ratchet_from_add: false, m10_pre_f_removes: false, m12_pq_without_cutoffs: false, m13_reader_gate: false, m7_pin_pq: false, m18_pin_transitive: false, m19_pin_consistent: false, m21_switch_gate: false, r13_switch_cut_unbound: false, m22_pin_claims_need_hsig: false, m22_pin_first: false, m23_first_rotate_view: false, c8_as_written: false }
    }
    pub const fn fixed() -> Self {
        Rules { m1_removes_whoever: true, m2_final_judgement: true, m3_carry_by_content: true, m4_switch_whoever: true, m8_live_holder: true, m9_ratchet_from_add: true, m10_pre_f_removes: true, m12_pq_without_cutoffs: true, m13_reader_gate: true, m7_pin_pq: true, m18_pin_transitive: true, m19_pin_consistent: true, m21_switch_gate: false, r13_switch_cut_unbound: false, m22_pin_claims_need_hsig: true, m22_pin_first: true, m23_first_rotate_view: true, c8_as_written: true }
    }
}

/// C1: the admin-signature policy is keyed by the signing key.
pub fn adm_ok(a: &Adm) -> bool {
    match a.alg {
        AdmAlg::Ed01 => a.key == K0,
        AdmAlg::Slh03 => a.key != K0,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EraOut {
    pub key: Key,
    pub depth: u32,
    /// Admin ops that count in this era, by (author, seq, uid).
    pub counted: BTreeSet<OpId>,
    pub removed: BTreeSet<Dev>,
    pub cut_all: BTreeMap<Dev, Seq>,
    pub trusted: BTreeSet<Dev>,
    pub known: BTreeSet<Dev>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reg {
    pub tip: EraOut,
    /// Rotates of the winning chain, in order (their op ids).
    pub chain: Vec<OpId>,
    /// Keys introduced by counting rotates, any branch.
    pub rot_keys: BTreeSet<Key>,
    pub dpk_pq: BTreeMap<Dev, Option<Pq>>,
    pub pq_on: bool,
    pub s: BTreeMap<Dev, Seq>,
    /// The password family's tip: (order, op id). Order = (depth, hlc, author, seq).
    pub family: Vec<(FamOrder, OpId)>,
}

impl Reg {
    pub fn active(&self) -> BTreeSet<Dev> {
        self.tip.trusted.difference(&self.tip.removed).copied().collect()
    }
    pub fn tip_key(&self) -> Key {
        self.tip.key
    }
    /// A comparable digest for convergence checks.
    pub fn digest(&self) -> String {
        format!(
            "key={} depth={} active={:?} removed={:?} cut_all={:?} pq={:?} on={} s={:?} fam={:?}",
            self.tip.key,
            self.tip.depth,
            self.active(),
            self.tip.removed,
            self.tip.cut_all,
            self.dpk_pq,
            self.pq_on,
            self.s,
            self.family.last()
        )
    }
}

pub type FamOrder = (u32, u64, Dev, Seq);

struct Ctx<'a> {
    rules: Rules,
    recs: Vec<&'a Rec>,
    dpk_pq: BTreeMap<Dev, Option<Pq>>,
    /// depth of each key introduced by a well-formed rotate (tree by signing key).
    depth: BTreeMap<Key, u32>,
    /// M19: first rotates whose pin is inconsistent (never first).
    excluded: BTreeSet<OpId>,
    /// M22: while trying one candidate first rotate, the only child allowed at depth 0.
    only_first: Option<OpId>,
    /// M23: the candidate first rotate whose view of era 0 is being judged.
    first_view: Option<&'a Rec>,
}

impl<'a> Ctx<'a> {
    fn first_hsig(&self, d: Dev) -> Option<Seq> {
        self.recs.iter().filter(|r| r.author == d && self.hsig_ok(r)).map(|r| r.seq).min()
    }
    fn hsig_ok(&self, r: &Rec) -> bool {
        match r.sig {
            RSig::Ed => false,
            RSig::Hyb(pq) => self.dpk_pq.get(&r.author).copied().flatten() == Some(pq),
        }
    }
}

/// ADR 0003 §5 step 2: the single pass over adds in (hlc, device, seq) order.
fn admit(adds: &[&Rec], limit: &dyn Fn(Dev) -> Option<Seq>) -> BTreeSet<Dev> {
    admit_from(BTreeSet::from([G]), adds, limit)
}

fn admit_from(mut m: BTreeSet<Dev>, adds: &[&Rec], limit: &dyn Fn(Dev) -> Option<Seq>) -> BTreeSet<Dev> {
    m.insert(G);
    let mut v: Vec<&&Rec> = adds.iter().collect();
    v.sort_by_key(|r| (r.hlc, r.author, r.seq));
    // A fixpoint over the sorted pass (an add whose author is admitted later in the order
    // doesn't count, exactly as the single pass of ADR 0003).
    for r in v {
        if let Op::Add { target, .. } = &r.op {
            if m.contains(&r.author) && limit(r.author).is_none_or(|c| r.seq <= c) {
                m.insert(*target);
            }
        }
    }
    m
}

fn cut_map(removes: &[&Rec]) -> (BTreeSet<Dev>, BTreeMap<Dev, Seq>) {
    let mut removed = BTreeSet::new();
    let mut cut = BTreeMap::new();
    for r in removes {
        if let Op::Remove { target, cutoff, .. } = &r.op {
            removed.insert(*target);
            let c = cut.entry(*target).or_insert(*cutoff);
            *c = (*c).min(*cutoff);
        }
    }
    (removed, cut)
}

fn key_op_ok(r: &Rec, trusted: &BTreeSet<Dev>, cut_all: &BTreeMap<Dev, Seq>) -> bool {
    trusted.contains(&r.author) && cut_all.get(&r.author).is_none_or(|c| r.seq <= *c)
}

/// Era n. `k`: its key; `rot`: the rotate that introduced it (None for era 0);
/// `prev`: era n−1.
fn era(cx: &Ctx, k: Key, depth: u32, rot: Option<&Rec>, prev: Option<&EraOut>) -> EraOut {
    let rules = cx.rules;
    let mut admin: Vec<&Rec> = cx.recs.iter().copied().filter(|r| r.op.adm().is_some_and(adm_ok)).collect();
    // Knownness (whose records verify) comes from every add, cutoffs and M23's view aside (M15).
    let known_adds: Vec<&Rec> = admin.iter().copied().filter(|r| matches!(r.op, Op::Add { .. })).collect();
    if let (0, Some(r1)) = (depth, cx.first_view) {
        // M23: era 0 as the first rotate saw it, plus what only members could have added since.
        if let Op::Rotate { carry, .. } = &r1.op {
            let carried: BTreeSet<OpId> = carry.iter().map(|c| c.id()).collect();
            admin.retain(|r| {
                r.id() == r1.id()
                    || carried.contains(&r.id())
                    || cx.hsig_ok(r)
                    || (rules.m10_pre_f_removes
                        && matches!(r.op, Op::Remove { .. })
                        && r.op.adm().unwrap().key == K0
                        && cx.first_hsig(r.author).is_some_and(|f| r.seq < f))
            });
            for c in carry {
                if !admin.iter().any(|r| r.id() == c.id()) && c.op.adm().is_some_and(adm_ok) {
                    admin.push(c);
                }
            }
        }
    }
    // Step 1: base set U_n.
    let carried: BTreeSet<OpId> = match (rot, prev) {
        (Some(rot), Some(prev)) => {
            if let Op::Rotate { vv, carry, .. } = &rot.op {
                if rules.m3_carry_by_content {
                    carry.iter().map(|c| c.id()).filter(|id| prev.counted.contains(id)).collect()
                } else {
                    prev.counted.iter().filter(|id| vv.get(&id.0).is_some_and(|s| id.1 <= *s)).copied().collect()
                }
            } else {
                BTreeSet::new()
            }
        }
        _ => BTreeSet::new(),
    };
    // With M3, an op carried by content but held here in another form (or not at all) is
    // taken from the rotate itself (the embedded records).
    let mut embedded: Vec<&Rec> = Vec::new();
    if rules.m3_carry_by_content {
        if let Some(Rec { op: Op::Rotate { carry, .. }, .. }) = rot {
            for c in carry {
                if carried.contains(&c.id()) && !admin.iter().any(|r| r.id() == c.id()) {
                    embedded.push(c);
                }
            }
        }
    }
    let in_u = |r: &Rec| r.op.adm().unwrap().key == k || carried.contains(&r.id());
    let u: Vec<&Rec> = admin.iter().copied().chain(embedded.iter().copied()).filter(|r| in_u(r)).collect();
    // Step 2: ADR 0003 §5 on U_n alone.
    // "Whoever" still means a device whose record verifies: known by the adds chain (no cutoffs).
    let all_known = admit(&admin.iter().copied().chain(embedded.iter().copied()).chain(known_adds.iter().copied()).filter(|r| matches!(r.op, Op::Add { .. })).collect::<Vec<_>>(), &|_| None);
    let u_removes: Vec<&Rec> = u.iter().copied().filter(|r| matches!(r.op, Op::Remove { .. }) && all_known.contains(&r.author)).collect();
    let (u_removed, cut_u) = cut_map(&u_removes);
    let u_adds: Vec<&Rec> = u.iter().copied().filter(|r| matches!(r.op, Op::Add { .. })).collect();
    let trusted_u = admit(&u_adds, &|d| cut_u.get(&d).copied());
    let _ = u_removed;
    // Step 3: other-key ops (depth ≤ n, not K_n, not carried) need an HSig record.
    let other: Vec<&Rec> = admin
        .iter()
        .copied()
        .filter(|r| !in_u(r))
        .filter(|r| {
            let kk = r.op.adm().unwrap().key;
            // M1: removes under any key of the rotate tree; other ops only up to this depth.
            let any_depth = (rules.m1_removes_whoever && matches!(r.op, Op::Remove { .. }))
                || (rules.m4_switch_whoever && matches!(r.op, Op::PqRequired { .. }));
            kk == K0 || cx.depth.get(&kk).is_some_and(|d| any_depth || *d <= depth)
        })
        .filter(|r| {
            cx.hsig_ok(r)
                || (rules.m10_pre_f_removes
                    && matches!(r.op, Op::Remove { .. })
                    && r.op.adm().unwrap().key == K0
                    && cx.first_hsig(r.author).is_some_and(|f| r.seq < f))
        })
        .collect();
    // "Known" for M1's whoever-removes: every add of U_n plus every other-key add in an HSig
    // record, with no cutoff (so it doesn't depend on the removes it gates).
    let known_u = if rules.m1_removes_whoever {
        let hsig_adds = admin.iter().copied().filter(|r| matches!(r.op, Op::Add { .. }) && !in_u(r) && cx.hsig_ok(r));
        let all: Vec<&Rec> = u_adds.iter().copied().chain(hsig_adds).collect();
        // M15: known never shrinks along the chain (cutoffs restrict trust, not knownness).
        let start = prev.map(|p| p.known.clone()).unwrap_or_default();
        let mut k = admit_from(start, &all, &|_| None);
        // Era 0: every genesis-key add is in U_0, cutoffs ignored.
        k.extend(admit(&all, &|_| None));
        if depth == 0 {
            k.extend(admit(&known_adds, &|_| None));
        }
        k
    } else {
        admit(&u_adds, &|_| None)
    };
    let mut removes = u_removes.clone();
    for r in &other {
        if let Op::Remove { .. } = r.op {
            let ok = if rules.m1_removes_whoever {
                known_u.contains(&r.author)
            } else {
                trusted_u.contains(&r.author) && cut_u.get(&r.author).is_none_or(|c| r.seq <= *c)
            };
            if ok {
                removes.push(r);
            }
        }
    }
    // Step 4: final removal set; everything else by the key-op rule against it.
    let (removed, cut_all) = cut_map(&removes);
    let other_adds: Vec<&Rec> = other.iter().copied().filter(|r| matches!(r.op, Op::Add { .. })).collect();
    let all_adds: Vec<&Rec> = u_adds.iter().copied().chain(other_adds.iter().copied()).collect();
    let trusted = if rules.m2_final_judgement {
        admit(&all_adds, &|d| cut_all.get(&d).copied())
    } else {
        // As written: U_n adds keep their step-2 verdict; other-key adds join against cut_all.
        let mut t = trusted_u.clone();
        let mut v = other_adds.clone();
        v.sort_by_key(|r| (r.hlc, r.author, r.seq));
        for r in v {
            if let Op::Add { target, .. } = &r.op {
                if key_op_ok(r, &t, &cut_all) {
                    t.insert(*target);
                }
            }
        }
        t
    };
    let mut counted: BTreeSet<OpId> = removes.iter().map(|r| r.id()).collect();
    let add_counts = |r: &Rec, t: &BTreeSet<Dev>| {
        if let Op::Add { target, .. } = &r.op { t.contains(target) && key_op_ok(r, t, &cut_all) } else { false }
    };
    for r in u.iter().chain(other.iter()) {
        let is_u = in_u(r);
        let c2_ok = !matches!(r.op, Op::Rotate { .. } | Op::PqRequired { .. }) || cx.hsig_ok(r);
        let ok = match &r.op {
            Op::Remove { .. } => continue,
            Op::Add { .. } => {
                if is_u && !rules.m2_final_judgement { trusted_u.contains(&r.author) && cut_u.get(&r.author).is_none_or(|c| r.seq <= *c) } else { add_counts(r, &trusted) }
            }
            Op::PqRequired { .. } if rules.m4_switch_whoever => c2_ok && known_u.contains(&r.author),
            _ => {
                c2_ok
                    && if is_u && !rules.m2_final_judgement {
                        key_op_ok(r, &trusted_u, &cut_u)
                    } else {
                        key_op_ok(r, &trusted, &cut_all)
                    }
            }
        };
        if ok {
            counted.insert(r.id());
        }
    }
    EraOut { key: k, depth, counted, removed, cut_all, trusted, known: known_u }
}

/// C8 / S2: one `DPK_pq` per device, from the counting claims of era 0 (plus adds signed by
/// rotated keys, which only key holders can make).
fn dpk_pq_of(recs: &[&Rec], era0: &EraOut, m12: bool, c8: bool) -> BTreeMap<Dev, Option<Pq>> {
    let all_adds: Vec<&Rec> = recs.iter().copied().filter(|r| matches!(&r.op, Op::Add { adm, .. } if adm_ok(adm))).collect();
    let known = admit(&all_adds, &|_| None);
    let mut add_claims: BTreeMap<Dev, BTreeSet<Option<Pq>>> = BTreeMap::new();
    let mut bind_claims: BTreeMap<Dev, BTreeSet<Pq>> = BTreeMap::new();
    for r in recs {
        match &r.op {
            Op::Add { target, pq, adm }
                if (pq.is_some() || c8)
                    && !(c8 && *target == G)
                    && adm_ok(adm)
                    && if m12 { known.contains(&r.author) } else { adm.key != K0 || era0.counted.contains(&r.id()) } =>
            {
                add_claims.entry(*target).or_default().insert(*pq);
            }
            Op::Bind { pq } if if m12 { known.contains(&r.author) } else { key_op_ok(r, &era0.trusted, &era0.cut_all) } => {
                bind_claims.entry(r.author).or_default().insert(*pq);
            }
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    let devs: BTreeSet<Dev> = add_claims.keys().chain(bind_claims.keys()).copied().collect();
    for d in devs {
        let key = match add_claims.get(&d) {
            // Every add says "no key": the key comes from the device's own bind.
            Some(a) if a.len() == 1 && a.contains(&None) => match bind_claims.get(&d) {
                Some(b) if b.len() == 1 => b.iter().next().copied(),
                Some(_) => None,
                None => continue,
            },
            Some(a) => if a.len() == 1 { *a.iter().next().unwrap() } else { None },
            None => {
                let b = &bind_claims[&d];
                if b.len() == 1 { b.iter().next().copied() } else { None }
            }
        };
        out.insert(d, key);
    }
    out
}

/// M9 under C8 as written: devices every add of which carries one and the same `DPK_pq`.
fn born_with_pq(recs: &[&Rec], hsig_only: &dyn Fn(&Rec) -> bool) -> BTreeSet<Dev> {
    let mut by: BTreeMap<Dev, BTreeSet<Option<Pq>>> = BTreeMap::new();
    for r in recs {
        if let Op::Add { target, pq, adm } = &r.op {
            if adm_ok(adm) && *target != G && (pq.is_none() || hsig_only(r)) {
                by.entry(*target).or_default().insert(*pq);
            }
        }
    }
    by.into_iter().filter(|(_, s)| s.len() == 1 && !s.contains(&None)).map(|(d, _)| d).collect()
}

/// M7 with M18 (and M22's first half): the `DPK_pq` map under a first rotate's pins.
fn pin_claims(recs: &[&Rec], pins: &BTreeMap<Dev, Pq>, rules: Rules) -> BTreeMap<Dev, Option<Pq>> {
    let mut claims: BTreeMap<Dev, BTreeSet<Pq>> = pins.iter().map(|(d, p)| (*d, BTreeSet::from([*p]))).collect();
    let mut grew = true;
    while grew {
        grew = false;
        for r in recs {
            if let Op::Add { target, pq: Some(pq), adm } = &r.op {
                let hsig_by_pinned = match r.sig {
                    RSig::Hyb(p) if rules.m18_pin_transitive => claims.get(&r.author).is_some_and(|c| c.contains(&p)),
                    RSig::Hyb(p) => pins.get(&r.author) == Some(&p),
                    RSig::Ed => false,
                };
                let rotated = adm.key != K0 && !rules.m22_pin_claims_need_hsig;
                if (rotated || hsig_by_pinned) && adm_ok(adm) && !pins.contains_key(target) && !(rules.c8_as_written && *target == G) {
                    grew |= claims.entry(*target).or_default().insert(*pq);
                }
            }
        }
    }
    claims.into_iter().map(|(d, c)| (d, if c.len() == 1 { c.into_iter().next() } else { None })).collect()
}

pub fn registry(log: &[&Rec], rules: Rules) -> Reg {
    // Deduplicate by op id (a log never holds two records for one slot; inputs may).
    let mut seen = BTreeSet::new();
    let recs: Vec<&Rec> = log.iter().copied().filter(|r| seen.insert((r.id(), r.sig))).collect();
    let mut cx = Ctx { rules, recs, dpk_pq: BTreeMap::new(), depth: BTreeMap::from([(K0, 0)]), excluded: BTreeSet::new(), only_first: None, first_view: None };
    // The rotate tree by signing key (well-formed rotates only; counting is decided per era).
    let mut changed = true;
    while changed {
        changed = false;
        for r in &cx.recs {
            if let Op::Rotate { new, adm, .. } = &r.op {
                if adm_ok(adm) && !cx.depth.contains_key(new) {
                    if let Some(d) = cx.depth.get(&adm.key).copied() {
                        cx.depth.insert(*new, d + 1);
                        changed = true;
                    }
                }
            }
        }
    }
    // Era 0 needs no HSig: it is ADR 0003 over genesis-key ops.
    let era0 = era(&cx, K0, 0, None, None);
    cx.dpk_pq = dpk_pq_of(&cx.recs, &era0, rules.m12_pq_without_cutoffs, rules.c8_as_written);
    if rules.m9_ratchet_from_add {
        let m23 = rules.m23_first_rotate_view;
        let strict: Option<BTreeSet<Dev>> = rules.c8_as_written.then(|| born_with_pq(&cx.recs, &|r| !m23 || cx.hsig_ok(r)));
        let from_add: BTreeSet<Dev> = cx
            .recs
            .iter()
            .filter_map(|r| match &r.op {
                Op::Add { target, pq: Some(_), adm } if adm_ok(adm) && (!m23 || cx.hsig_ok(r)) => Some(*target),
                _ => None,
            })
            .filter(|d| strict.as_ref().is_none_or(|s| s.contains(d)))
            .collect();
        cx.recs.retain(|r| !(r.sig == RSig::Ed && from_add.contains(&r.author)));
        let era0 = era(&cx, K0, 0, None, None);
        cx.dpk_pq = dpk_pq_of(&cx.recs, &era0, rules.m12_pq_without_cutoffs, rules.c8_as_written);
    }
    // Again with the keys known: only C2's rotates and switches need them, and those don't
    // feed era 0's adds, removes or binds, so the keys are unchanged.
    let era0 = era(&cx, K0, 0, None, None);
    // C5: longest chain of counting rotates; ties by the tip's (hlc, author, seq).
    let mut rot_keys = BTreeSet::new();
    let (mut chain, mut tip) = best(&cx, era0.clone(), None, &mut rot_keys, 0);
    let pre_pin = cx.dpk_pq.clone();
    if rules.m7_pin_pq && rules.m22_pin_first {
        // M22: every candidate first rotate is judged under its own pin.
        let cands: Vec<&Rec> = cx.recs.iter().copied().filter(|r| matches!(&r.op, Op::Rotate { adm, .. } if adm.key == K0 && adm_ok(adm))).collect();
        let mut win: Option<((usize, u64, Dev, Seq), Vec<OpId>, EraOut, BTreeMap<Dev, Option<Pq>>)> = None;
        rot_keys.clear();
        for r1 in cands {
            let Op::Rotate { pins, .. } = &r1.op else { unreachable!() };
            cx.dpk_pq = pin_claims(&cx.recs, pins, rules);
            cx.first_view = rules.m23_first_rotate_view.then_some(r1);
            let e0 = era(&cx, K0, 0, None, None);
            cx.only_first = Some(r1.id());
            let (ch, tp) = best(&cx, e0, None, &mut rot_keys, 0);
            cx.only_first = None;
            cx.first_view = None;
            if ch.first() != Some(&r1.id()) {
                continue;
            }
            let last = cx.recs.iter().find(|r| r.id() == *ch.last().unwrap()).unwrap();
            let rank = (ch.len(), last.hlc, last.author, last.seq);
            if win.as_ref().is_none_or(|w| rank > w.0) {
                win = Some((rank, ch, tp, cx.dpk_pq.clone()));
            }
        }
        match win {
            Some((_, ch, tp, keys)) => {
                chain = ch;
                tip = tp;
                cx.dpk_pq = keys;
            }
            None => {
                chain = Vec::new();
                tip = era0.clone();
                cx.dpk_pq = pre_pin.clone();
            }
        }
    }
    while rules.m7_pin_pq && !rules.m22_pin_first {
        let r1 = chain.first().and_then(|id| cx.recs.iter().find(|r| r.id() == *id).copied());
        let Some(r1) = r1 else { break };
        if let Rec { op: Op::Rotate { pins, .. }, .. } = r1 {
            // After the pin: a device's key is its pin, or the key in an add signed by a
            // rotated key (unforgeable); any later bind is void.
            // Claims per device: the pin, then adds signed by a rotated key, then `HSig` adds
            // whose ML-DSA key is one this map already holds for the author (M18: transitively,
            // so a joiner added by a joiner the first rotator hadn't seen is covered). Monotone
            // fixpoint over claim sets, so the result is order-free; one claim → the key.
            let mut claims: BTreeMap<Dev, BTreeSet<Pq>> = pins.iter().map(|(d, p)| (*d, BTreeSet::from([*p]))).collect();
            let mut grew = true;
            while grew {
                grew = false;
                for r in &cx.recs {
                    if let Op::Add { target, pq: Some(pq), adm } = &r.op {
                        let hsig_by_pinned = match r.sig {
                            RSig::Hyb(p) if rules.m18_pin_transitive => claims.get(&r.author).is_some_and(|c| c.contains(&p)),
                            RSig::Hyb(p) => pins.get(&r.author) == Some(&p),
                            RSig::Ed => false,
                        };
                        let rotated = adm.key != K0 && !rules.m22_pin_claims_need_hsig;
                        if (rotated || hsig_by_pinned) && adm_ok(adm) && !pins.contains_key(target) && !(rules.c8_as_written && *target == G) {
                            grew |= claims.entry(*target).or_default().insert(*pq);
                        }
                    }
                }
            }
            let pinned: BTreeMap<Dev, Option<Pq>> =
                claims.into_iter().map(|(d, c)| (d, if c.len() == 1 { c.into_iter().next() } else { None })).collect();
            if pinned == cx.dpk_pq {
                break;
            }
            cx.dpk_pq = pinned;
            let era0 = era(&cx, K0, 0, None, None);
            rot_keys.clear();
            (chain, tip) = best(&cx, era0, None, &mut rot_keys, 0);
            if !rules.m19_pin_consistent || chain.first() == Some(&r1.id()) {
                break;
            }
            // M19: the pin unseats its own rotate; that rotate is never first, and its pin
            // never applies. Back to the claims, and try the next candidate.
            cx.excluded.insert(r1.id());
            cx.dpk_pq = pre_pin.clone();
            let era0 = era(&cx, K0, 0, None, None);
            rot_keys.clear();
            (chain, tip) = best(&cx, era0, None, &mut rot_keys, 0);
        }
    }
    // pq_required (C5): signed by any key a counting rotate introduced, counted in the tip era.
    let mut pq_on = false;
    let mut s: BTreeMap<Dev, Seq> = BTreeMap::new();
    let switch_gate = !rules.m21_switch_gate || {
        let e0 = era(&cx, K0, 0, None, None);
        e0.trusted.iter().filter(|d| !e0.removed.contains(d)).all(|d| cx.dpk_pq.get(d).copied().flatten().is_some())
    };
    let first_hsig = |d: Dev| cx.first_hsig(d);
    let all_adds: Vec<&Rec> = cx.recs.iter().copied().filter(|r| matches!(&r.op, Op::Add { adm, .. } if adm_ok(adm))).collect();
    let ever_known = admit(&all_adds, &|_| None);
    for r in &cx.recs {
        if let Op::PqRequired { adm, cut, .. } = &r.op {
            let counts = if rules.m4_switch_whoever {
                // Monotone in the log: no cutoff, no chain position, no counting rotate needed.
                switch_gate && adm_ok(adm) && adm.key != K0 && cx.hsig_ok(r) && ever_known.contains(&r.author)
            } else {
                rot_keys.contains(&adm.key) && tip.counted.contains(&r.id())
            };
            if counts {
                pq_on = true;
                for (d, v) in cut {
                    let v = if rules.m4_switch_whoever {
                        match first_hsig(*d) {
                            Some(f) => (*v).min(f - 1),
                            None if rules.r13_switch_cut_unbound && !tip.removed.contains(d) => *v,
                            None => (*v).min(tip.cut_all.get(d).copied().unwrap_or(0)),
                        }
                    } else {
                        *v
                    };
                    let e = s.entry(*d).or_insert(v);
                    *e = (*e).max(v);
                }
            }
        }
    }
    // Password family: counting pw changes (depth 0) and the chain's rotates.
    let mut family: Vec<(FamOrder, OpId)> = Vec::new();
    for r in &cx.recs {
        match &r.op {
            Op::PwChange { .. } if tip.counted.contains(&r.id()) || (chain.is_empty() && era0.counted.contains(&r.id())) => {
                family.push(((0, r.hlc, r.author, r.seq), r.id()))
            }
            _ => {}
        }
    }
    for (i, id) in chain.iter().enumerate() {
        let r = cx.recs.iter().find(|r| r.id() == *id).unwrap();
        family.push(((i as u32 + 1, r.hlc, r.author, r.seq), *id));
    }
    family.sort();
    Reg { tip, chain, rot_keys, dpk_pq: cx.dpk_pq.clone(), pq_on, s, family }
}

/// Depth-first search for the longest chain. Returns (rotates on the chain, tip era).
fn best(cx: &Ctx, cur: EraOut, _rot: Option<&Rec>, rot_keys: &mut BTreeSet<Key>, guard: u32) -> (Vec<OpId>, EraOut) {
    let mut best_chain: Vec<OpId> = Vec::new();
    let mut best_tip = cur.clone();
    let mut best_rank: Option<(usize, u64, Dev, Seq)> = None;
    if guard > 16 {
        return (best_chain, best_tip);
    }
    let children: Vec<&Rec> = cx
        .recs
        .iter()
        .copied()
        .filter(|r| matches!(&r.op, Op::Rotate { adm, .. } if adm.key == cur.key && adm_ok(adm)) && cur.counted.contains(&r.id()))
        .filter(|r| cur.depth != 0 || !cx.excluded.contains(&r.id()))
        .filter(|r| cur.depth != 0 || cx.only_first.is_none_or(|f| f == r.id()))
        .collect();
    if cx.rules.m13_reader_gate && cur.depth == 0 {
        let all_bound = cur.trusted.iter().filter(|d| !cur.removed.contains(d)).all(|d| cx.dpk_pq.get(d).copied().flatten().is_some());
        if !all_bound {
            return (best_chain, best_tip);
        }
    }
    for c in children {
        let Op::Rotate { new, .. } = &c.op else { unreachable!() };
        rot_keys.insert(*new);
        let next = era(cx, *new, cur.depth + 1, Some(c), Some(&cur));
        if cx.rules.m8_live_holder {
            let Op::Rotate { recipients, .. } = &c.op else { unreachable!() };
            let mut holders: BTreeSet<Dev> = recipients.iter().copied().chain([c.author]).collect();
            for r in &cx.recs {
                if let Op::Add { target, adm, .. } = &r.op {
                    if adm.key == *new && next.counted.contains(&r.id()) {
                        holders.insert(*target);
                    }
                }
            }
            if !holders.iter().any(|h| next.trusted.contains(h) && !next.removed.contains(h)) {
                continue;
            }
        }
        let (mut sub, tip) = best(cx, next, Some(c), rot_keys, guard + 1);
        sub.insert(0, c.id());
        // Rank: length, then the tip rotate's (hlc, author, seq).
        let last = cx.recs.iter().find(|r| r.id() == *sub.last().unwrap()).unwrap();
        let rank = (sub.len(), last.hlc, last.author, last.seq);
        if best_rank.is_none_or(|b| rank > b) {
            best_rank = Some(rank);
            best_chain = sub;
            best_tip = tip;
        }
    }
    (best_chain, best_tip)
}
