//! Items as a state-based CRDT (ADR 0003 §4): per-field registers holding the top
//! `HISTORY_CAP + 1` writes, plus a purge tombstone.

use crate::{Error, codec, hlc::Hlc};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, ItemId};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// Replaced values kept per history field (the register holds this many plus the winner).
pub const HISTORY_CAP: usize = 32;
/// Fields below this id are metadata and keep only their winner.
pub const HISTORY_FIELD_MIN: u64 = 16;
/// Field id of the item type; an item is visible only when it is set.
pub const FIELD_TYPE: u64 = 0;
/// Version tag of the item array encoding.
pub const ITEM_ENCODING_VERSION: u64 = 2;

/// Id of the hidden vault-settings item (ADR 0010 B). One per vault, the same on every device,
/// so concurrent first writes land in the same registers.
pub const SETTINGS_ITEM_ID: ItemId = *b"keylet:settings\0";
/// Item type (field 0) of the settings item, reserved by ADR 0011. Apps show only types they
/// know, so clients that predate it never show it; they store and forward it like any item.
pub const SETTINGS_ITEM_TYPE: i128 = 65;
/// Settings field "save account history" (`true`/`false`; missing = on). Its id is ≥ 16, so the
/// register keeps the newest 33 toggles: that timeline is what [`HistoryPolicy`] reads.
pub const SETTING_ACCOUNT_HISTORY: u64 = 16;

/// A field value. Values are secrets: zeroized on drop and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Value);

impl SecretValue {
    /// Wraps a value.
    pub fn new(v: Value) -> Self {
        Self(v)
    }

    /// The wrapped value.
    pub fn get(&self) -> &Value {
        &self.0
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// One write to one field. Its id `(hlc, device)` is unique and totally ordered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    /// HLC of the op that carried the write.
    pub hlc: Hlc,
    /// Author device.
    pub device: DeviceId,
    /// The value (`Null` clears the field).
    pub value: SecretValue,
}

impl Write {
    /// Builds a write.
    pub fn new(hlc: Hlc, device: DeviceId, value: Value) -> Self {
        Self {
            hlc,
            device,
            value: SecretValue::new(value),
        }
    }

    /// The write id `(hlc, device)`.
    pub fn id(&self) -> WriteId {
        (self.hlc, self.device)
    }

    fn same_id(&self, o: &Write) -> bool {
        self.hlc == o.hlc && self.device == o.device
    }
}

/// Total order used for ranking: write id first; only a (malicious) id collision reaches the
/// value tiebreak, which keeps merge deterministic even then.
fn rank(a: &Write, b: &Write) -> Ordering {
    (a.hlc, a.device)
        .cmp(&(b.hlc, b.device))
        .then_with(|| keylet_cbor::encode(a.value.get()).cmp(&keylet_cbor::encode(b.value.get())))
}

fn cap_for(field: u64) -> usize {
    if field >= HISTORY_FIELD_MIN {
        HISTORY_CAP + 1
    } else {
        1
    }
}

/// A write id `(hlc, device)`: unique and totally ordered (ADR 0003 §4).
pub type WriteId = (Hlc, DeviceId);

/// The write id that stands for "every write with this HLC or lower" (ADR 0010 C): the highest
/// device id at that HLC.
pub fn hlc_floor(hlc: Hlc) -> WriteId {
    (hlc, [0xff; 16])
}

/// What the purge ops that count have removed (ADR 0010 C and D), as monotone floors: each
/// map only grows, and two floor sets combine by taking the max per key, so the combination
/// is commutative, associative and idempotent.
///
/// - `all` and `items` are C floors: [`Rule`] drops the replaced writes already replaced at
///   the floor.
/// - `fields` are D floors: they drop every replaced write of that one field at or below the
///   named write id.
///
/// Only history fields (id ≥ 16) of items other than the settings item are ever in scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Floors {
    all: Option<WriteId>,
    items: BTreeMap<ItemId, WriteId>,
    fields: BTreeMap<(ItemId, u64), WriteId>,
}

impl Floors {
    /// No floors: nothing is purged.
    pub fn none() -> Self {
        Self::default()
    }

    /// True if no purge is in effect.
    pub fn is_empty(&self) -> bool {
        self.all.is_none() && self.items.is_empty() && self.fields.is_empty()
    }

    /// Raises the floor over every item to `hlc` (never lowers it).
    pub fn raise_all(&mut self, hlc: Hlc) {
        let f = hlc_floor(hlc);
        self.all = Some(self.all.map_or(f, |a| a.max(f)));
    }

    /// Raises the floor of one item to `hlc`.
    pub fn raise_item(&mut self, item: ItemId, hlc: Hlc) {
        let f = hlc_floor(hlc);
        let e = self.items.entry(item).or_insert(f);
        *e = (*e).max(f);
    }

    /// Raises the floor of one field to the write id `id`.
    pub fn raise_field(&mut self, item: ItemId, field: u64, id: WriteId) {
        let e = self.fields.entry((item, field)).or_insert(id);
        *e = (*e).max(id);
    }

    /// The highest floor HLC of any C floor (0 if none); a quick bound for "could this write
    /// be affected".
    pub fn max_hlc(&self) -> Hlc {
        self.all
            .iter()
            .chain(self.items.values())
            .chain(self.fields.values())
            .map(|f| f.0)
            .max()
            .unwrap_or_default()
    }

    /// The C floor and the D floor of one register.
    fn of(&self, item: &ItemId, field: u64) -> (Option<WriteId>, Option<WriteId>) {
        let c = match (self.all, self.items.get(item)) {
            (Some(a), Some(i)) => Some(a.max(*i)),
            (a, i) => a.or(i.copied()),
        };
        (c, self.fields.get(&(*item, field)).copied())
    }
}

/// Which replaced writes may stay in history (ADR 0010 B).
///
/// Built from the toggle timeline in the settings item: a write may stay as history only if
/// "save account history" was on at the write's own id `(hlc, device)`, that is, the toggle
/// with the greatest id below it says on (no toggle = on). The rule looks at nothing but the
/// write and the timeline, so for a fixed timeline register merge stays commutative,
/// associative and idempotent, and rebuilding from base and log in any order gives the same
/// registers. The winner is never filtered, so current values are unaffected. Writes of the
/// settings item itself and metadata fields are never filtered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryPolicy {
    /// `(hlc, device, on)`, newest first. Empty keeps everything.
    toggles: Vec<(Hlc, DeviceId, bool)>,
    /// What purges removed (ADR 0010 C/D). Empty removes nothing.
    floors: Floors,
}

impl HistoryPolicy {
    /// Keeps every replaced write (no toggle known): the behaviour before ADR 0010.
    pub fn keep_all() -> Self {
        Self::default()
    }

    /// The policy the settings item describes. `None`, a purged item or a value that is not a
    /// bool (a newer client's form) counts as on: unknown never deletes.
    pub fn from_settings(settings: Option<&ItemState>) -> Self {
        let toggles = settings
            .and_then(|s| s.field(SETTING_ACCOUNT_HISTORY))
            .map(|r| {
                r.writes()
                    .iter()
                    .map(|w| (w.hlc, w.device, *w.value.get() != Value::Bool(false)))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            toggles,
            floors: Floors::none(),
        }
    }

    /// This timeline plus the floors of the purges in effect.
    pub fn with_floors(mut self, floors: Floors) -> Self {
        self.floors = floors;
        self
    }

    /// The purge floors.
    pub fn floors(&self) -> &Floors {
        &self.floors
    }

    /// True if both policies have the same toggle timeline (floors aside).
    pub fn same_timeline(&self, other: &Self) -> bool {
        self.toggles == other.toggles
    }

    /// The current setting: on unless the newest toggle is off.
    pub fn is_on(&self) -> bool {
        self.toggles.first().is_none_or(|t| t.2)
    }

    /// True if `w` may stay in history once replaced.
    pub fn keeps(&self, w: &Write) -> bool {
        self.toggles
            .iter()
            .find(|(h, d, _)| (*h, *d) < (w.hlc, w.device))
            .is_none_or(|t| t.2)
    }
}

/// How one register is cut (ADR 0010 B and C/D): the toggle timeline plus the floors in scope.
///
/// For the set `S` of writes of the register, with `w0` its winner (the greatest id):
/// - `m` is the greatest id at or below the C floor among the writes the timeline keeps;
/// - a write other than `w0` is dropped if the timeline does not keep it, if its id is below
///   `m`, or if its id is at or below the D floor;
/// - then the newest `cap` writes of what is left stay.
///
/// Everything here depends only on `S`, the timeline and the floors, and every drop is a
/// down-set, so it commutes with the cap and the result of merging does not depend on order,
/// grouping or repetition.
#[derive(Clone, Copy)]
struct Rule<'a> {
    policy: &'a HistoryPolicy,
    floor_c: Option<WriteId>,
    floor_d: Option<WriteId>,
}

impl Rule<'_> {
    /// `m` over writes sorted newest first.
    fn m(&self, sorted: &[Write]) -> Option<WriteId> {
        let f = self.floor_c?;
        sorted
            .iter()
            .find(|w| w.id() <= f && self.policy.keeps(w))
            .map(Write::id)
    }

    fn drops(&self, w: &Write, m: Option<WriteId>) -> bool {
        !self.policy.keeps(w)
            || m.is_some_and(|m| w.id() < m)
            || self.floor_d.is_some_and(|d| w.id() <= d)
    }
}

/// The retained writes of one field, winner first, then history newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Register {
    writes: Vec<Write>,
}

impl Register {
    /// The current value's write.
    pub fn winner(&self) -> Option<&Write> {
        self.writes.first()
    }

    /// Replaced writes, newest first.
    pub fn history(&self) -> &[Write] {
        self.writes.get(1..).unwrap_or(&[])
    }

    /// Winner followed by history.
    pub fn writes(&self) -> &[Write] {
        &self.writes
    }

    /// Top `cap` of the union, where a write other than the winner counts only if `keep`
    /// allows it (filter first, then cap, so a filtered write never pushes out a kept one).
    fn absorb<'a>(
        &mut self,
        incoming: impl IntoIterator<Item = &'a Write>,
        cap: usize,
        rule: Option<Rule<'_>>,
    ) {
        let mut all = std::mem::take(&mut self.writes);
        all.extend(incoming.into_iter().cloned());
        all.sort_by(|a, b| rank(b, a));
        all.dedup_by(|cur, prev| cur.same_id(prev));
        let m = rule.and_then(|r| r.m(&all));
        let mut out = Vec::with_capacity(cap.min(all.len()));
        for w in all {
            if out.len() == cap {
                break;
            }
            if out.is_empty() || rule.is_none_or(|r| !r.drops(&w, m)) {
                out.push(w);
            }
        }
        self.writes = out;
    }

    /// Applies `rule` to the writes already held (no cap change: only drops). Returns true if
    /// anything was dropped.
    fn normalize(&mut self, rule: Rule<'_>) -> bool {
        let m = rule.m(&self.writes);
        let before = self.writes.len();
        let mut first = true;
        self.writes
            .retain(|w| std::mem::take(&mut first) || !rule.drops(w, m));
        self.writes.len() != before
    }
}

/// An item: field registers plus a purge flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemState {
    item_id: ItemId,
    purged: bool,
    fields: BTreeMap<u64, Register>,
}

impl ItemState {
    /// An empty item.
    pub fn new(item_id: ItemId) -> Self {
        Self {
            item_id,
            purged: false,
            fields: BTreeMap::new(),
        }
    }

    /// The item id.
    pub fn item_id(&self) -> &ItemId {
        &self.item_id
    }

    /// True once purged (tombstone: no fields, later writes ignored).
    pub fn is_purged(&self) -> bool {
        self.purged
    }

    /// The register of `field`.
    pub fn field(&self, field: u64) -> Option<&Register> {
        self.fields.get(&field)
    }

    /// All registers in field order.
    pub fn fields(&self) -> impl Iterator<Item = (u64, &Register)> {
        self.fields.iter().map(|(k, v)| (*k, v))
    }

    /// The registers whose ids are `min` or more, in field order (for ADR 0011's membership
    /// range, which sits at the top of the id space).
    pub fn fields_from(&self, min: u64) -> impl Iterator<Item = (u64, &Register)> {
        self.fields.range(min..).map(|(k, v)| (*k, v))
    }

    /// Current (winning) value of `field`, `None` if never written; a cleared field is `Null`.
    pub fn value(&self, field: u64) -> Option<&Value> {
        self.fields.get(&field)?.winner().map(|w| w.value.get())
    }

    /// Applies one write (merging a one-write delta), keeping all history. Ignored once
    /// purged.
    pub fn put(&mut self, field: u64, write: Write) {
        self.put_with(field, write, &HistoryPolicy::keep_all());
    }

    /// [`ItemState::put`] under a history policy (ADR 0010 B).
    pub fn put_with(&mut self, field: u64, write: Write, policy: &HistoryPolicy) {
        if self.purged {
            return;
        }
        let rule = self.rule(field, policy);
        self.fields
            .entry(field)
            .or_default()
            .absorb([&write], cap_for(field), rule);
    }

    /// Whether `policy` applies to `field` of this item: history fields of items other than
    /// the settings item.
    fn filtered(&self, field: u64) -> bool {
        field >= HISTORY_FIELD_MIN && self.item_id != SETTINGS_ITEM_ID
    }

    /// The rule that cuts `field` under `policy`; `None` outside the policy's scope.
    fn rule<'a>(&self, field: u64, policy: &'a HistoryPolicy) -> Option<Rule<'a>> {
        self.filtered(field).then(|| {
            let (floor_c, floor_d) = policy.floors.of(&self.item_id, field);
            Rule {
                policy,
                floor_c,
                floor_d,
            }
        })
    }

    /// Applies `policy` to every register already held, not only the ones a new write
    /// touches (ADR 0010 C: a purge must reach registers no op names). Returns true if
    /// anything was dropped. A policy without floors changes nothing here: the timeline only
    /// filters writes as they come in.
    pub fn normalize(&mut self, policy: &HistoryPolicy) -> bool {
        if self.purged || policy.floors.is_empty() {
            return false;
        }
        let mut changed = false;
        let fields: Vec<u64> = self.fields.keys().copied().collect();
        for f in fields {
            if let Some(rule) = self.rule(f, policy)
                && let Some(reg) = self.fields.get_mut(&f)
            {
                changed |= reg.normalize(rule);
            }
        }
        changed
    }

    /// Purge: drops every field and ignores later writes.
    pub fn purge(&mut self) {
        self.purged = true;
        self.fields.clear();
    }

    /// State merge: commutative, associative, idempotent. `other` must be the same item.
    /// Keeps all history.
    pub fn merge(&mut self, other: &ItemState) {
        self.merge_with(other, &HistoryPolicy::keep_all());
    }

    /// [`ItemState::merge`] under a history policy; for a fixed policy it is still
    /// commutative, associative and idempotent.
    pub fn merge_with(&mut self, other: &ItemState, policy: &HistoryPolicy) {
        if other.purged {
            self.purge();
        }
        if self.purged {
            return;
        }
        for (f, reg) in &other.fields {
            let rule = self.rule(*f, policy);
            self.fields
                .entry(*f)
                .or_default()
                .absorb(&reg.writes, cap_for(*f), rule);
        }
    }

    /// Shown only when the type field has a non-null winner and the item is not purged.
    pub fn visible(&self) -> bool {
        !self.purged && self.value(FIELD_TYPE).is_some_and(|v| *v != Value::Null)
    }

    /// The ADR §4 array form. The result contains secrets; zeroize it.
    pub fn to_value(&self) -> Value {
        let fields = self
            .fields
            .iter()
            .map(|(f, reg)| {
                let writes = reg
                    .writes
                    .iter()
                    .map(|w| {
                        Value::Array(vec![
                            codec::int_value(w.hlc.0),
                            Value::Bytes(w.device.to_vec()),
                            w.value.get().clone(),
                        ])
                    })
                    .collect();
                (codec::int_value(*f), Value::Array(writes))
            })
            .collect();
        Value::Array(vec![
            codec::int_value(ITEM_ENCODING_VERSION),
            Value::Bytes(self.item_id.to_vec()),
            Value::Bool(self.purged),
            Value::Map(fields),
        ])
    }

    /// Deterministic encoding of [`ItemState::to_value`].
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = self.to_value();
        let out = keylet_cbor::encode(&v);
        v.zeroize();
        Zeroizing::new(out)
    }

    /// Strict decode: version 2, registers sorted newest first within the cap, purged items
    /// empty.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = Zeroizing::new(keylet_cbor::decode(bytes)?);
        Self::from_value(&v)
    }

    /// Strict decode from a value.
    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let a = codec::items(v)?;
        if a.len() != 4 || codec::int(&a[0])? != ITEM_ENCODING_VERSION {
            return Err(Error::Malformed("item"));
        }
        let item_id = codec::array::<16>(&a[1])?;
        let purged = codec::boolean(&a[2])?;
        let mut fields = BTreeMap::new();
        let mut prev: Option<u64> = None;
        for (k, regv) in codec::pairs(&a[3])? {
            let f = codec::int(k)?;
            if prev.is_some_and(|p| p >= f) {
                return Err(Error::Malformed("field order"));
            }
            prev = Some(f);
            let ws = codec::items(regv)?;
            if ws.is_empty() || ws.len() > cap_for(f) {
                return Err(Error::Malformed("register size"));
            }
            let mut writes: Vec<Write> = Vec::with_capacity(ws.len());
            for w in ws {
                let t = codec::items(w)?;
                if t.len() != 3 {
                    return Err(Error::Malformed("write"));
                }
                let nw = Write::new(
                    Hlc(codec::int(&t[0])?),
                    codec::array::<16>(&t[1])?,
                    t[2].clone(),
                );
                if writes
                    .last()
                    .is_some_and(|l| rank(l, &nw) != Ordering::Greater)
                {
                    return Err(Error::Malformed("write order"));
                }
                writes.push(nw);
            }
            fields.insert(f, Register { writes });
        }
        if purged && !fields.is_empty() {
            return Err(Error::Malformed("purged item with fields"));
        }
        Ok(Self {
            item_id,
            purged,
            fields,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: DeviceId = [1; 16];
    const D2: DeviceId = [2; 16];

    fn w(ms: u64, d: DeviceId, n: i128) -> Write {
        Write::new(Hlc::from_ms(ms), d, Value::Int(n))
    }

    fn item() -> ItemState {
        ItemState::new([9; 16])
    }

    #[test]
    fn winner_is_highest_hlc_ties_go_to_greater_device() {
        let mut s = item();
        s.put(16, w(5, D1, 1));
        s.put(16, w(7, D1, 2));
        s.put(16, w(7, D2, 3));
        s.put(16, w(6, D2, 4));
        let r = s.field(16).unwrap();
        assert_eq!(*r.winner().unwrap().value.get(), Value::Int(3));
        let hist: Vec<_> = r.history().iter().map(|x| x.value.get().clone()).collect();
        assert_eq!(hist, vec![Value::Int(2), Value::Int(4), Value::Int(1)]);
    }

    #[test]
    fn history_is_capped() {
        let mut s = item();
        for i in 0..100u64 {
            s.put(18, w(i + 1, D1, i128::from(i)));
        }
        let r = s.field(18).unwrap();
        assert_eq!(r.writes().len(), HISTORY_CAP + 1);
        assert_eq!(*r.winner().unwrap().value.get(), Value::Int(99));
        assert_eq!(*r.writes().last().unwrap().value.get(), Value::Int(67));
    }

    #[test]
    fn low_fields_keep_only_the_winner() {
        let mut s = item();
        for i in 0..5u64 {
            s.put(2, w(i + 1, D1, i128::from(i)));
        }
        assert_eq!(s.field(2).unwrap().writes().len(), 1);
        assert!(s.field(2).unwrap().history().is_empty());
        let mut t = item();
        t.put(15, w(1, D1, 1));
        t.merge(&s);
        t.put(15, w(0, D2, 0));
        assert_eq!(t.field(15).unwrap().writes().len(), 1);
    }

    #[test]
    fn put_is_idempotent_and_dedupes() {
        let mut s = item();
        s.put(16, w(1, D1, 1));
        s.put(16, w(1, D1, 1));
        assert_eq!(s.field(16).unwrap().writes().len(), 1);
    }

    #[test]
    fn purge_wins_over_earlier_concurrent_and_later_writes() {
        let mut a = item();
        a.put(0, w(1, D1, 0));
        a.put(18, w(2, D1, 5));
        let mut b = item();
        b.purge();
        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba);
        assert!(ab.is_purged());
        assert!(ab.fields().next().is_none());
        ab.put(0, w(99, D2, 0));
        assert!(ab.fields().next().is_none());
        assert!(!ab.visible());
    }

    #[test]
    fn visibility_needs_non_null_type_field() {
        let mut s = item();
        s.put(16, w(1, D1, 1));
        assert!(!s.visible());
        s.put(0, w(2, D1, 0));
        assert!(s.visible());
        s.put(0, Write::new(Hlc::from_ms(3), D1, Value::Null));
        assert!(!s.visible());
    }

    #[test]
    fn merge_laws() {
        let mk = |seed: u64| {
            let mut s = item();
            for i in 0..40u64 {
                let ms = (seed * 31 + i * 7) % 50 + 1;
                s.put(
                    16 + (i % 3),
                    w(ms, if i % 2 == 0 { D1 } else { D2 }, i128::from(i + seed)),
                );
            }
            s
        };
        let (a, b, c) = (mk(1), mk(2), mk(3));
        let m = |x: &ItemState, y: &ItemState| {
            let mut z = x.clone();
            z.merge(y);
            z
        };
        assert_eq!(m(&a, &b), m(&b, &a));
        assert_eq!(m(&m(&a, &b), &c), m(&a, &m(&b, &c)));
        assert_eq!(m(&a, &a), a);
    }

    #[test]
    fn encoding_round_trip_and_strictness() {
        let mut s = item();
        s.put(0, w(1, D1, 0));
        s.put(18, w(2, D1, 1));
        s.put(18, w(3, D2, 2));
        s.put(
            1u64 << 33,
            Write::new(Hlc::from_ms(4), D1, Value::Text("x".into())),
        );
        let bytes = s.encode();
        assert_eq!(ItemState::decode(&bytes).unwrap(), s);
        let mut p = item();
        p.purge();
        assert_eq!(ItemState::decode(&p.encode()).unwrap(), p);
        // A flat Milestone A style map is not an item.
        let flat =
            keylet_cbor::encode(&Value::Map(vec![(Value::Int(16), Value::Text("t".into()))]));
        assert!(ItemState::decode(&flat).is_err());
        // Wrong version, wrong order, over-cap, purged with fields.
        let v = |x: Value| keylet_cbor::encode(&x);
        let reg = |ws: Vec<(u64, u8)>| {
            Value::Array(
                ws.into_iter()
                    .map(|(h, d)| {
                        Value::Array(vec![
                            Value::Int(i128::from(h)),
                            Value::Bytes(vec![d; 16]),
                            Value::Null,
                        ])
                    })
                    .collect(),
            )
        };
        let item_with = |ver: i128, purged: bool, f: u64, r: Value| {
            v(Value::Array(vec![
                Value::Int(ver),
                Value::Bytes(vec![9; 16]),
                Value::Bool(purged),
                Value::Map(vec![(Value::Int(i128::from(f)), r)]),
            ]))
        };
        assert!(ItemState::decode(&item_with(2, false, 16, reg(vec![(5, 1), (3, 1)]))).is_ok());
        assert!(ItemState::decode(&item_with(3, false, 16, reg(vec![(5, 1)]))).is_err());
        assert!(ItemState::decode(&item_with(2, false, 16, reg(vec![(3, 1), (5, 1)]))).is_err());
        assert!(ItemState::decode(&item_with(2, false, 16, reg(vec![(3, 1), (3, 1)]))).is_err());
        assert!(ItemState::decode(&item_with(2, false, 16, reg(vec![]))).is_err());
        assert!(ItemState::decode(&item_with(2, false, 5, reg(vec![(5, 1), (3, 1)]))).is_err());
        assert!(ItemState::decode(&item_with(2, true, 16, reg(vec![(5, 1)]))).is_err());
        let over: Vec<(u64, u8)> = (0..34).rev().map(|h| (h + 1, 1)).collect();
        assert!(ItemState::decode(&item_with(2, false, 16, reg(over))).is_err());
        assert!(ItemState::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    fn settings_with(toggles: &[(u64, bool)]) -> ItemState {
        let mut s = ItemState::new(SETTINGS_ITEM_ID);
        s.put(FIELD_TYPE, w(1, D1, SETTINGS_ITEM_TYPE));
        for (ms, on) in toggles {
            s.put(
                SETTING_ACCOUNT_HISTORY,
                Write::new(Hlc::from_ms(*ms), D1, Value::Bool(*on)),
            );
        }
        s
    }

    #[test]
    fn policy_reads_the_toggle_timeline() {
        let none = HistoryPolicy::from_settings(None);
        assert!(none.is_on() && none.keeps(&w(5, D1, 0)));
        let p = HistoryPolicy::from_settings(Some(&settings_with(&[(10, false), (20, true)])));
        assert!(p.is_on());
        assert!(p.keeps(&w(5, D1, 0)), "before any toggle: on");
        assert!(!p.keeps(&w(15, D1, 0)), "inside the off window");
        assert!(p.keeps(&w(25, D1, 0)), "after it was turned back on");
        // Same HLC as the toggle: ordered by device id, like every write.
        let off = HistoryPolicy::from_settings(Some(&settings_with(&[(10, false)])));
        assert!(!off.is_on());
        assert!(!off.keeps(&w(10, D2, 0)));
        assert!(
            off.keeps(&w(10, D1, 0)),
            "the toggle's own id is not below itself"
        );
        // A value this version does not know counts as on.
        let mut odd = settings_with(&[(10, false)]);
        odd.put(
            SETTING_ACCOUNT_HISTORY,
            Write::new(Hlc::from_ms(12), D1, Value::Int(2)),
        );
        let p = HistoryPolicy::from_settings(Some(&odd));
        assert!(p.is_on() && p.keeps(&w(15, D1, 0)));
    }

    #[test]
    fn off_keeps_no_new_history_and_leaves_earlier_history() {
        let off = HistoryPolicy::from_settings(Some(&settings_with(&[(10, false)])));
        let mut s = item();
        for ms in [1, 2, 3] {
            s.put_with(18, w(ms, D1, i128::from(ms)), &off);
        }
        // Written while on: all kept, same as before.
        assert_eq!(s.field(18).unwrap().writes().len(), 3);
        for ms in [11, 12, 13] {
            s.put_with(18, w(ms, D1, i128::from(ms)), &off);
        }
        let vals: Vec<_> = s
            .field(18)
            .unwrap()
            .writes()
            .iter()
            .map(|x| x.value.get().clone())
            .collect();
        // Winner 13; 11 and 12 (written while off) are not kept; 3, 2, 1 stay.
        assert_eq!(
            vals,
            vec![Value::Int(13), Value::Int(3), Value::Int(2), Value::Int(1)]
        );
        // A late write from before the switch still lands in history; one from inside the
        // window does not.
        s.put_with(18, w(4, D2, 4), &off);
        s.put_with(18, w(9, D2, 9), &off);
        s.put_with(18, w(12, D2, 99), &off);
        let vals: Vec<_> = s
            .field(18)
            .unwrap()
            .writes()
            .iter()
            .map(|x| x.value.get().clone())
            .collect();
        assert_eq!(vals[..3], [Value::Int(13), Value::Int(9), Value::Int(4)]);
        assert_eq!(vals.len(), 6);
        // Metadata and the settings item itself are never filtered.
        let mut st = settings_with(&[(10, false), (11, true), (12, false)]);
        st.put_with(
            SETTING_ACCOUNT_HISTORY,
            Write::new(Hlc::from_ms(13), D1, Value::Bool(true)),
            &off,
        );
        assert_eq!(st.field(SETTING_ACCOUNT_HISTORY).unwrap().writes().len(), 4);
    }

    #[test]
    fn restore_with_history_off_writes_the_old_value_and_keeps_nothing_new() {
        let off = HistoryPolicy::from_settings(Some(&settings_with(&[(10, false)])));
        let mut s = item();
        s.put_with(18, w(1, D1, 1), &off);
        s.put_with(18, w(2, D1, 2), &off);
        s.put_with(18, w(11, D1, 3), &off);
        // Restore 1 (an ordinary write of the old value).
        s.put_with(18, w(12, D1, 1), &off);
        let r = s.field(18).unwrap();
        assert_eq!(*r.winner().unwrap().value.get(), Value::Int(1));
        let hist: Vec<_> = r.history().iter().map(|x| x.value.get().clone()).collect();
        assert_eq!(
            hist,
            vec![Value::Int(2), Value::Int(1)],
            "3 was written while off"
        );
    }

    #[test]
    fn filter_comes_before_the_cap() {
        let off = HistoryPolicy::from_settings(Some(&settings_with(&[(100, false)])));
        let mut s = item();
        for ms in 1..=5u64 {
            s.put_with(18, w(ms, D1, 0), &off);
        }
        for ms in 101..=200u64 {
            s.put_with(18, w(ms, D1, 0), &off);
        }
        // 100 writes while off push nothing out: the winner plus the five from before.
        assert_eq!(s.field(18).unwrap().writes().len(), 6);
    }

    #[test]
    fn merge_laws_hold_under_a_policy() {
        let p = HistoryPolicy::from_settings(Some(&settings_with(&[
            (12, false),
            (30, true),
            (40, false),
        ])));
        let mk = |seed: u64| {
            let mut s = item();
            for i in 0..40u64 {
                let ms = (seed * 31 + i * 7) % 50 + 1;
                s.put_with(
                    16 + (i % 3),
                    w(ms, if i % 2 == 0 { D1 } else { D2 }, i128::from(i + seed)),
                    &p,
                );
            }
            s
        };
        let (a, b, c) = (mk(1), mk(2), mk(3));
        let m = |x: &ItemState, y: &ItemState| {
            let mut z = x.clone();
            z.merge_with(y, &p);
            z
        };
        assert_eq!(m(&a, &b), m(&b, &a));
        assert_eq!(m(&m(&a, &b), &c), m(&a, &m(&b, &c)));
        assert_eq!(m(&a, &a), a);
        // Merging unfiltered states under the policy equals filtering as you go (no register
        // reaches the cap here).
        let raw = |seed: u64| {
            let mut s = item();
            for i in 0..40u64 {
                let ms = (seed * 31 + i * 7) % 50 + 1;
                s.put(
                    16 + (i % 3),
                    w(ms, if i % 2 == 0 { D1 } else { D2 }, i128::from(i + seed)),
                );
            }
            s
        };
        let mut all = item();
        all.merge_with(&raw(1), &p);
        all.merge_with(&raw(2), &p);
        all.merge_with(&raw(3), &p);
        assert_eq!(all, m(&m(&a, &b), &c));
    }

    // ---- ADR 0010 C/D: purge floors -----------------------------------------------------

    fn vals(s: &ItemState, f: u64) -> Vec<i128> {
        s.field(f)
            .map(|r| {
                r.writes()
                    .iter()
                    .map(|w| match w.value.get() {
                        Value::Int(i) => *i,
                        _ => -1,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn floors_all(ms: u64) -> Floors {
        let mut f = Floors::none();
        f.raise_all(Hlc::from_ms(ms));
        f
    }

    fn policy_with(f: Floors) -> HistoryPolicy {
        HistoryPolicy::keep_all().with_floors(f)
    }

    #[test]
    fn a_floor_drops_what_was_already_replaced_and_keeps_the_value_current_at_it() {
        let p = policy_with(floors_all(4));
        let mut s = item();
        for ms in 1..=5u64 {
            s.put_with(18, w(ms, D1, i128::from(ms)), &p);
        }
        // Winner 5; 4 was current at the floor and stays; 1 to 3 were already replaced.
        assert_eq!(vals(&s, 18), vec![5, 4]);
        // Regression (review fix 1): the value current at the purge stays as history after a
        // later edit, so a rejected password change can still be undone.
        let p = policy_with(floors_all(10));
        let mut t = item();
        t.put_with(18, w(1, D1, 1), &p);
        t.put_with(18, w(20, D1, 2), &p);
        assert_eq!(vals(&t, 18), vec![2, 1]);
        let mut u = item();
        for ms in 1..=3u64 {
            u.put_with(18, w(ms, D1, i128::from(ms)), &p);
        }
        assert_eq!(vals(&u, 18), vec![3], "the winner at the floor stays alone");
        u.put_with(18, w(20, D1, 4), &p);
        assert_eq!(vals(&u, 18), vec![4, 3]);
    }

    #[test]
    fn a_late_write_below_the_floor_does_not_come_back_but_one_above_it_stays() {
        let p = policy_with(floors_all(10));
        let mut s = item();
        s.put_with(18, w(5, D1, 5), &p);
        s.put_with(18, w(30, D1, 30), &p);
        // An offline device's write from before the floor: below m = the write at 5.
        s.put_with(18, w(3, D2, 3), &p);
        s.put_with(18, w(20, D2, 20), &p);
        assert_eq!(vals(&s, 18), vec![30, 20, 5]);
    }

    #[test]
    fn a_field_floor_drops_the_named_value_and_older_but_never_the_winner() {
        let mut f = Floors::none();
        f.raise_field(*item().item_id(), 18, (Hlc::from_ms(3), D1));
        let p = policy_with(f);
        let mut s = item();
        for ms in 1..=6u64 {
            s.put_with(18, w(ms, D1, i128::from(ms)), &p);
        }
        // 1 to 3 go (the chosen write and older); 4 and 5 stay.
        assert_eq!(vals(&s, 18), vec![6, 5, 4]);
        // Another field of the same item is untouched.
        s.put_with(19, w(1, D1, 1), &p);
        s.put_with(19, w(2, D1, 2), &p);
        assert_eq!(vals(&s, 19), vec![2, 1]);
        // The winner is never dropped, even at or below the floor.
        let mut only = item();
        only.put_with(18, w(2, D1, 2), &p);
        assert_eq!(vals(&only, 18), vec![2]);
        let mut high = Floors::none();
        high.raise_field(*item().item_id(), 18, (Hlc::from_ms(900), D2));
        high.raise_all(Hlc::from_ms(900));
        let p = policy_with(high);
        let mut t = item();
        for ms in 1..=4u64 {
            t.put_with(18, w(ms, D1, i128::from(ms)), &p);
        }
        assert_eq!(vals(&t, 18), vec![4]);
    }

    #[test]
    fn item_floors_name_their_items() {
        let mut f = Floors::none();
        f.raise_item([1; 16], Hlc::from_ms(100));
        let p = policy_with(f);
        for (id, want) in [([1u8; 16], vec![3i128]), ([2u8; 16], vec![3, 2, 1])] {
            let mut s = ItemState::new(id);
            for ms in 1..=3u64 {
                s.put_with(18, w(ms, D1, i128::from(ms)), &p);
            }
            assert_eq!(vals(&s, 18), want);
        }
    }

    #[test]
    fn the_settings_item_and_metadata_fields_are_out_of_scope() {
        let p = policy_with(floors_all(1_000));
        let mut st = settings_with(&[(10, false), (11, true), (12, false)]);
        st.put_with(
            SETTING_ACCOUNT_HISTORY,
            Write::new(Hlc::from_ms(13), D1, Value::Bool(true)),
            &p,
        );
        assert_eq!(st.field(SETTING_ACCOUNT_HISTORY).unwrap().writes().len(), 4);
        assert!(!st.clone().normalize(&p));
        let mut s = item();
        for ms in 1..=3u64 {
            s.put_with(5, w(ms, D1, i128::from(ms)), &p);
            s.put_with(0, w(ms, D1, i128::from(ms)), &p);
        }
        assert_eq!(vals(&s, 5), vec![3]);
        assert_eq!(vals(&s, 0), vec![3]);
    }

    #[test]
    fn normalize_reaches_registers_no_write_touches() {
        let mut s = item();
        for ms in 1..=5u64 {
            s.put(18, w(ms, D1, i128::from(ms)));
            s.put(19, w(ms, D1, i128::from(ms)));
        }
        let p = policy_with(floors_all(3));
        assert!(s.normalize(&p));
        assert_eq!(vals(&s, 18), vec![5, 4, 3]);
        assert_eq!(vals(&s, 19), vec![5, 4, 3]);
        assert!(!s.normalize(&p), "idempotent");
        assert!(!s.normalize(&HistoryPolicy::keep_all()));
    }

    #[test]
    fn a_purged_item_is_left_alone() {
        let mut s = item();
        s.purge();
        assert!(!s.normalize(&policy_with(floors_all(5))));
    }

    #[test]
    fn floors_only_grow() {
        let mut f = Floors::none();
        assert!(f.is_empty());
        f.raise_all(Hlc::from_ms(5));
        f.raise_all(Hlc::from_ms(3));
        f.raise_item([1; 16], Hlc::from_ms(7));
        f.raise_item([1; 16], Hlc::from_ms(2));
        f.raise_field([1; 16], 18, (Hlc::from_ms(9), D2));
        f.raise_field([1; 16], 18, (Hlc::from_ms(9), D1));
        assert_eq!(f.max_hlc(), Hlc::from_ms(9));
        assert!(!f.is_empty());
    }

    mod laws {
        use super::*;
        use proptest::prelude::*;

        fn arb_writes() -> impl Strategy<Value = Vec<(u64, u8, u8)>> {
            prop::collection::vec((1..70u64, 0..3u8, 0..255u8), 0..130)
        }

        fn dev(d: u8) -> DeviceId {
            [d + 1; 16]
        }

        fn build(ws: &[(u64, u8, u8)], p: &HistoryPolicy) -> ItemState {
            let mut s = item();
            for (ms, d, v) in ws {
                s.put_with(18, w(*ms, dev(*d), i128::from(*v)), p);
            }
            s
        }

        fn arb_policy() -> impl Strategy<Value = HistoryPolicy> {
            (
                prop::collection::vec((1..70u64, any::<bool>()), 0..4),
                prop::option::of(0..70u64),
                prop::option::of((0..70u64, 0..3u8)),
            )
                .prop_map(|(toggles, all, field)| {
                    let st = settings_with(&toggles);
                    let mut f = Floors::none();
                    if let Some(ms) = all {
                        f.raise_all(Hlc::from_ms(ms));
                    }
                    if let Some((ms, d)) = field {
                        f.raise_field(*item().item_id(), 18, (Hlc::from_ms(ms), dev(d)));
                    }
                    HistoryPolicy::from_settings(Some(&st)).with_floors(f)
                })
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// Merge is commutative, associative and idempotent under any timeline and floors,
            /// and splitting the writes between devices (each applying the rule and the cap on
            /// its own) gives the same register as one device that saw everything: the floor,
            /// the filter and the cap commute.
            #[test]
            fn merge_laws_and_split_equivalence(
                p in arb_policy(),
                a in arb_writes(), b in arb_writes(), c in arb_writes(),
            ) {
                let (sa, sb, sc) = (build(&a, &p), build(&b, &p), build(&c, &p));
                let m = |x: &ItemState, y: &ItemState| {
                    let mut z = x.clone();
                    z.merge_with(y, &p);
                    z
                };
                prop_assert_eq!(m(&sa, &sb), m(&sb, &sa));
                prop_assert_eq!(m(&m(&sa, &sb), &sc), m(&sa, &m(&sb, &sc)));
                prop_assert_eq!(m(&sa, &sa), sa.clone());
                let all: Vec<_> = a.iter().chain(&b).chain(&c).copied().collect();
                prop_assert_eq!(build(&all, &p), m(&m(&sa, &sb), &sc));
            }

            /// The winner never depends on the policy, and the base can be normalized after
            /// the fact: filtering by the timeline only, then applying the floors, equals
            /// applying both at once.
            #[test]
            fn winner_is_exempt_and_normalize_equals_filtering_as_you_go(
                p in arb_policy(), a in arb_writes(),
            ) {
                let s = build(&a, &p);
                let raw = build(&a, &HistoryPolicy::keep_all());
                prop_assert_eq!(
                    s.field(18).and_then(|r| r.winner().cloned()),
                    raw.field(18).and_then(|r| r.winner().cloned())
                );
                // Apply the timeline as the app does (at write time), then the floors.
                let only_timeline = p.clone().with_floors(Floors::none());
                let mut t = build(&a, &only_timeline);
                t.normalize(&p);
                prop_assert_eq!(t, s);
            }
        }
    }

    #[test]
    fn debug_never_prints_values() {
        let mut s = item();
        s.put(
            18,
            Write::new(Hlc::from_ms(1), D1, Value::Text("hunter2".into())),
        );
        assert!(!format!("{s:?}").contains("hunter2"));
    }
}
