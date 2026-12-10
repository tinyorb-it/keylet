//! The PLAN 3.1 done-check (ADR 0003 §7): three devices, random edits, partitions, lossy and
//! reordered delivery, clock skew, compaction and removal; then heal and assert convergence,
//! agreement with an independent reference fold, no data loss and order independence.

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, DeviceKeys, ItemId, VaultId, VaultKey};
use keylet_sync::op::{OpBody, open_record};
use keylet_sync::{DeviceRecord, Engine, Error, Export, HISTORY_CAP, Hlc, VersionVector};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const TWO_DAYS: i64 = 2 * 24 * 3600 * 1000;
/// G, B, C, the two passive observers, and two "ghost" devices that are only ever added to
/// (and removed from) the registry.
const IDS: [DeviceId; 7] = [
    [1; 16], [2; 16], [3; 16], [4; 16], [5; 16], [6; 16], [7; 16],
];
/// Indices into `IDS` that `Remove` can target: B, C and the two ghosts.
const TARGETS: [usize; 4] = [1, 2, 5, 6];

fn keys(n: u8) -> DeviceKeys {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    DeviceKeys::from_secret_bytes(&b)
}

fn vk() -> VaultKey {
    VaultKey::from_bytes([9; 32])
}

fn record_for(n: u8) -> DeviceRecord {
    let k = keys(n);
    DeviceRecord {
        device_id: IDS[usize::from(n) - 1],
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    }
}

fn join(n: u8, export: &Export, now: u64) -> Engine {
    Engine::join(
        V,
        common::anchor(IDS[0], keys(1).dpk()),
        keys(n),
        vk(),
        1,
        export,
        now,
    )
    .unwrap()
}

// ---- actions -------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Field {
    Title,
    Username,
    Password,
    Urls,
    Notes,
    Totp,
    Custom(u8),
    Favorite,
    Trashed,
}

impl Field {
    fn id(self) -> u64 {
        match self {
            Field::Title => 16,
            Field::Username => 17,
            Field::Password => 18,
            Field::Urls => 19,
            Field::Notes => 20,
            Field::Totp => 21,
            Field::Custom(i) => (1 << 32) + 0x1_0000_0000 * u64::from(i) + 0x9e37,
            Field::Favorite => 1,
            Field::Trashed => 2,
        }
    }

    fn value(self, n: u64) -> Value {
        match self {
            Field::Title | Field::Username | Field::Password | Field::Notes | Field::Totp => {
                Value::Text(format!("v{n}"))
            }
            Field::Urls => Value::Array(vec![Value::Text(format!("https://e{n}.test"))]),
            Field::Custom(_) => Value::Bytes(n.to_be_bytes().to_vec()),
            Field::Favorite => Value::Bool(n.is_multiple_of(2)),
            Field::Trashed => Value::Int(i128::from(n)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Mode {
    Full,
    Truncated(u8),
    Shuffled(u64),
    /// An arbitrary (non-prefix) subset, shuffled: gaps and unknown devices.
    Subset(u64),
}

#[derive(Debug, Clone)]
enum Act {
    Create {
        dev: u8,
    },
    Edit {
        dev: u8,
        pick: u8,
        field: Field,
    },
    Clear {
        dev: u8,
        pick: u8,
        field: Field,
    },
    Trash {
        dev: u8,
        pick: u8,
    },
    Restore {
        dev: u8,
        pick: u8,
    },
    Purge {
        dev: u8,
        pick: u8,
    },
    Burst {
        dev: u8,
        pick: u8,
        n: u8,
    },
    Sync {
        from: u8,
        to: u8,
        mode: Mode,
    },
    Partition(u8),
    Heal,
    Compact {
        dev: u8,
    },
    /// Everyone syncs with everyone (within partitions), acks flow, then everyone compacts.
    Gossip,
    Remove {
        by: u8,
        target: u8,
        lost: bool,
    },
    AddGhost {
        by: u8,
        which: u8,
    },
    /// Persist the device's delta to its model disk, then replace the engine by one restored
    /// from that disk.
    Restart {
        dev: u8,
    },
}

fn field() -> impl Strategy<Value = Field> {
    prop_oneof![
        Just(Field::Title),
        Just(Field::Username),
        Just(Field::Password),
        Just(Field::Urls),
        Just(Field::Notes),
        Just(Field::Totp),
        (0u8..3).prop_map(Field::Custom),
        Just(Field::Favorite),
        Just(Field::Trashed),
    ]
}

fn mode() -> impl Strategy<Value = Mode> {
    prop_oneof![
        3 => Just(Mode::Full),
        1 => (0u8..6).prop_map(Mode::Truncated),
        2 => any::<u64>().prop_map(Mode::Shuffled),
        3 => any::<u64>().prop_map(Mode::Subset),
    ]
}

fn act(devices: bool) -> impl Strategy<Value = Act> {
    let dev = 0u8..3;
    let pick = 0u8..8;
    let device_op: BoxedStrategy<Act> = if devices {
        prop_oneof![
            (0u8..3, 0u8..4, any::<bool>()).prop_map(|(by, target, lost)| Act::Remove {
                by,
                target,
                lost
            }),
            (0u8..3, 0u8..2).prop_map(|(by, which)| Act::AddGhost { by, which }),
        ]
        .boxed()
    } else {
        Just(Act::Heal).boxed()
    };
    prop_oneof![
        8 => dev.clone().prop_map(|dev| Act::Create { dev }),
        10 => (dev.clone(), pick.clone(), field()).prop_map(|(dev, pick, field)| Act::Edit { dev, pick, field }),
        2 => (dev.clone(), pick.clone(), field()).prop_map(|(dev, pick, field)| Act::Clear { dev, pick, field }),
        2 => (dev.clone(), pick.clone()).prop_map(|(dev, pick)| Act::Trash { dev, pick }),
        1 => (dev.clone(), pick.clone()).prop_map(|(dev, pick)| Act::Restore { dev, pick }),
        2 => (dev.clone(), pick.clone()).prop_map(|(dev, pick)| Act::Purge { dev, pick }),
        1 => (dev.clone(), pick.clone(), 30u8..42).prop_map(|(dev, pick, n)| Act::Burst { dev, pick, n }),
        14 => (dev.clone(), dev.clone(), mode()).prop_map(|(from, to, mode)| Act::Sync { from, to, mode }),
        1 => (0u8..8).prop_map(Act::Partition),
        1 => Just(Act::Heal),
        5 => dev.clone().prop_map(|dev| Act::Compact { dev }),
        4 => Just(Act::Gossip),
        2 => dev.prop_map(|dev| Act::Restart { dev }),
        if devices { 3 } else { 1 } => device_op,
    ]
}

fn skew() -> impl Strategy<Value = [i64; 3]> {
    let one = prop_oneof![
        3 => Just(0i64),
        1 => Just(1_500i64),
        1 => Just(-4_000i64),
        1 => Just(TWO_DAYS),
    ];
    [one.clone(), one.clone(), one]
}

// ---- harness -------------------------------------------------------------------------

struct WriteRec {
    item: ItemId,
    field: u64,
    hlc: Hlc,
    dev: usize,
    seq: u64,
    value: Value,
}

struct Harness {
    e: Vec<Engine>,
    skew: [i64; 3],
    tick: u64,
    group: [u8; 3],
    records: Vec<Vec<u8>>,
    writes: Vec<WriteRec>,
    purges: Vec<(ItemId, usize, u64)>,
    creates: Vec<(ItemId, usize, u64)>,
    /// Every device op ever authored, decoded by the harness itself.
    dev_ops: Vec<keylet_sync::Op>,
    /// Final item cutoffs and removed devices from the harness's own model (`replay_model`).
    cuts: BTreeMap<DeviceId, u64>,
    removed: BTreeSet<DeviceId>,
    counter: u64,
    setup: Export,
    disks: Vec<Disk>,
}

fn decode(rec: &[u8]) -> keylet_sync::Op {
    let olk = keylet_crypto::Olk::derive(&vk(), &V, 1);
    let o = open_record(&olk, &V, 1, rec).unwrap();
    o.decode_op(&V).unwrap()
}

fn shuffle<T>(v: &mut [T], mut seed: u64) {
    seed |= 1;
    for i in (1..v.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        v.swap(i, (seed % (i as u64 + 1)) as usize);
    }
}

impl Harness {
    fn new(skew: [i64; 3]) -> Self {
        let mut g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        let mut records = g.records_missing_from(&VersionVector::new());
        for n in 2..=5u8 {
            records.push(
                g.add_device(record_for(n), &admin(), T0 + u64::from(n))
                    .unwrap(),
            );
        }
        let setup = g.export();
        for n in [4usize, 5] {
            records.push(
                g.remove_device(IDS[n - 1], false, &admin(), T0 + 10)
                    .unwrap(),
            );
        }
        let e = vec![g, join(2, &setup, T0 + 6), join(3, &setup, T0 + 6)];
        let dev_ops = records.iter().map(|r| decode(r)).collect();
        Self {
            e,
            skew,
            tick: 0,
            group: [0; 3],
            records,
            writes: vec![],
            purges: vec![],
            creates: vec![],
            dev_ops,
            cuts: BTreeMap::new(),
            removed: BTreeSet::new(),
            counter: 0,
            setup,
            disks: (0..3).map(|_| Disk::default()).collect(),
        }
    }

    fn note_device_op(&mut self, rec: &[u8]) {
        self.dev_ops.push(decode(rec));
    }

    /// An independent, naive model of ADR 0003 §5 (it never touches `Registry`). Returns the
    /// item cutoff `cut` of every device that has one, and every removed device.
    fn replay_model(&self) -> (BTreeMap<DeviceId, u64>, BTreeSet<DeviceId>) {
        let apk = admin().public();
        let signed = |o: &keylet_sync::Op, sig: &Option<[u8; 64]>| {
            sig.as_ref()
                .is_some_and(|s| keylet_crypto::verify_admin(&apk, &o.admin_message().unwrap(), s))
        };
        let mut adds: Vec<(&keylet_sync::Op, DeviceId)> = Vec::new();
        let mut removes: Vec<(&keylet_sync::Op, DeviceId, u64)> = Vec::new();
        for o in &self.dev_ops {
            match &o.body {
                OpBody::DeviceAdd { record, admin_sig } => {
                    let genesis_self = o.device_id == IDS[0] && o.seq == 1;
                    if genesis_self || signed(o, admin_sig) {
                        adds.push((o, record.device_id));
                    }
                }
                OpBody::DeviceRemove {
                    device_id,
                    cutoff,
                    admin_sig,
                    ..
                } if signed(o, admin_sig) => removes.push((o, *device_id, *cutoff)),
                _ => {}
            }
        }
        adds.sort_by_key(|(o, _)| (o.hlc, o.device_id, o.seq));
        // cut_all: the minimum cutoff over every signed remove.
        let mut cut_all: BTreeMap<DeviceId, u64> = BTreeMap::new();
        for (_, target, cutoff) in &removes {
            let e = cut_all.entry(*target).or_insert(*cutoff);
            *e = (*e).min(*cutoff);
        }
        let admitted = |limit: &BTreeMap<DeviceId, u64>| {
            let mut set: BTreeSet<DeviceId> = BTreeSet::from([IDS[0]]);
            for (o, target) in &adds {
                if set.contains(&o.device_id) && limit.get(&o.device_id).is_none_or(|c| o.seq <= *c)
                {
                    set.insert(*target);
                }
            }
            set
        };
        let trusted = admitted(&cut_all);
        // cut: the minimum cutoff over the removes whose author is trusted and within cut_all.
        let mut cuts: BTreeMap<DeviceId, u64> = BTreeMap::new();
        for (o, target, cutoff) in &removes {
            let is_in = trusted.contains(&o.device_id)
                && cut_all.get(&o.device_id).is_none_or(|c| o.seq <= *c);
            if is_in {
                let e = cuts.entry(*target).or_insert(*cutoff);
                *e = (*e).min(*cutoff);
            }
        }
        (cuts, cut_all.into_keys().collect())
    }

    fn now(&self, dev: usize) -> u64 {
        (T0 as i64 + 1_000 + (self.tick * 10) as i64 + self.skew[dev]) as u64
    }

    fn pick_item(
        &self,
        dev: usize,
        pick: u8,
        want: impl Fn(&keylet_sync::ItemState) -> bool,
    ) -> Option<ItemId> {
        let ids: Vec<ItemId> = self.e[dev]
            .visible_items()
            .into_iter()
            .filter(|i| want(i))
            .map(|i| *i.item_id())
            .collect();
        (!ids.is_empty()).then(|| ids[usize::from(pick) % ids.len()])
    }

    fn put(&mut self, dev: usize, item: ItemId, writes: Vec<(u64, Value)>, create: bool) {
        let now = self.now(dev);
        match self.e[dev].put(item, writes.clone(), now) {
            Ok(rec) => {
                self.records.push(rec);
                let hlc = self.e[dev].last_hlc();
                let seq = self.e[dev].version_vector().get(&IDS[dev]);
                for (field, value) in writes {
                    self.writes.push(WriteRec {
                        item,
                        field,
                        hlc,
                        dev,
                        seq,
                        value,
                    });
                }
                if create {
                    self.creates.push((item, dev, seq));
                }
            }
            Err(Error::NotActive) => {}
            Err(e) => panic!("put failed: {e}"),
        }
    }

    fn next(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn sync(&mut self, from: usize, to: usize, mode: Mode) {
        if from == to || self.group[from] != self.group[to] {
            return;
        }
        let mut recs = self.e[from].records_missing_from(self.e[to].version_vector());
        match mode {
            Mode::Full => {}
            Mode::Truncated(n) => recs.truncate(usize::from(n)),
            Mode::Subset(seed) => {
                let mut x = seed | 1;
                recs.retain(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x % 5 < 2
                });
                shuffle(&mut recs, seed);
            }
            Mode::Shuffled(seed) => {
                let dup: Vec<_> = recs.iter().step_by(3).cloned().collect();
                recs.extend(dup);
                shuffle(&mut recs, seed);
            }
        }
        let now = self.now(to);
        self.e[to].receive(&recs, now);
        let (vf, vt) = (
            self.e[from].version_vector().clone(),
            self.e[to].version_vector().clone(),
        );
        self.e[from].record_ack(IDS[to], &vt);
        self.e[to].record_ack(IDS[from], &vf);
    }

    fn run(&mut self, a: &Act) {
        self.tick += 1;
        match *a {
            Act::Create { dev } => {
                let dev = usize::from(dev);
                let n = self.next();
                let item = {
                    let mut id = [0u8; 16];
                    id[..8].copy_from_slice(&n.to_be_bytes());
                    id[8] = dev as u8;
                    id
                };
                let w = vec![
                    (0, Value::Int(0)),
                    (3, Value::Int(i128::from(n))),
                    (16, Field::Title.value(n)),
                    (18, Field::Password.value(n + 1000)),
                ];
                self.put(dev, item, w, true);
            }
            Act::Edit { dev, pick, field } => {
                let dev = usize::from(dev);
                if let Some(item) = self.pick_item(dev, pick, |_| true) {
                    let n = self.next();
                    self.put(dev, item, vec![(field.id(), field.value(n))], false);
                }
            }
            Act::Clear { dev, pick, field } => {
                let dev = usize::from(dev);
                if let Some(item) = self.pick_item(dev, pick, |_| true) {
                    self.put(dev, item, vec![(field.id(), Value::Null)], false);
                }
            }
            Act::Trash { dev, pick } => {
                let dev = usize::from(dev);
                if let Some(item) = self.pick_item(dev, pick, |_| true) {
                    let n = self.next();
                    self.put(
                        dev,
                        item,
                        vec![(2, Field::Trashed.value(n)), (4, Value::Int(i128::from(n)))],
                        false,
                    );
                }
            }
            Act::Restore { dev, pick } => {
                let dev = usize::from(dev);
                if let Some(item) = self.pick_item(dev, pick, |_| true) {
                    self.put(dev, item, vec![(2, Value::Null)], false);
                }
            }
            Act::Purge { dev, pick } => {
                let dev = usize::from(dev);
                let trashed =
                    |i: &keylet_sync::ItemState| matches!(i.value(2), Some(v) if *v != Value::Null);
                if let Some(item) = self.pick_item(dev, pick, trashed) {
                    let now = self.now(dev);
                    match self.e[dev].purge(item, now) {
                        Ok(rec) => {
                            self.records.push(rec);
                            let seq = self.e[dev].version_vector().get(&IDS[dev]);
                            self.purges.push((item, dev, seq));
                        }
                        Err(Error::NotActive) => {}
                        Err(e) => panic!("purge failed: {e}"),
                    }
                }
            }
            Act::Burst { dev, pick, n } => {
                let dev = usize::from(dev);
                if let Some(item) = self.pick_item(dev, pick, |_| true) {
                    for _ in 0..n {
                        let c = self.next();
                        self.put(dev, item, vec![(18, Field::Password.value(c))], false);
                    }
                }
            }
            Act::Sync { from, to, mode } => self.sync(usize::from(from), usize::from(to), mode),
            Act::Partition(mask) => {
                self.group = [mask & 1, (mask >> 1) & 1, (mask >> 2) & 1];
            }
            Act::Heal => self.group = [0; 3],
            Act::Compact { dev } => {
                self.e[usize::from(dev)].compact();
            }
            Act::Gossip => {
                for _ in 0..2 {
                    for from in 0..3 {
                        for to in 0..3 {
                            self.sync(from, to, Mode::Full);
                        }
                    }
                }
                for dev in 0..3 {
                    self.e[dev].compact();
                }
            }
            Act::AddGhost { by, which } => {
                let by = usize::from(by);
                let now = self.now(by);
                let rec = record_for(6 + which);
                match self.e[by].add_device(rec, &admin(), now) {
                    Ok(rec) => {
                        self.note_device_op(&rec);
                        self.records.push(rec);
                    }
                    Err(Error::AlreadyKnown | Error::NotActive) => {}
                    Err(e) => panic!("add failed: {e}"),
                }
            }
            Act::Restart { dev } => {
                let dev = usize::from(dev);
                let now = self.now(dev);
                self.disks[dev].save(&mut self.e[dev]);
                assert!(self.e[dev].delta().is_empty_change());
                let r = self.disks[dev].restore_input(&self.e[dev]);
                let restored = Engine::restore(r, keys(dev as u8 + 1), vk(), now)
                    .expect("restore from our own saved state");
                assert_eq!(restored.version_vector(), self.e[dev].version_vector());
                assert_eq!(*restored.state_bytes(), *self.e[dev].state_bytes());
                assert_eq!(restored.last_hlc(), self.e[dev].last_hlc());
                assert_eq!(restored.pending_len(), self.e[dev].pending_len());
                assert_eq!(restored.log_len(), self.e[dev].log_len());
                self.e[dev] = restored;
            }
            Act::Remove { by, target, lost } => {
                let by = usize::from(by);
                let target = IDS[TARGETS[usize::from(target)]];
                let now = self.now(by);
                match self.e[by].remove_device(target, lost, &admin(), now) {
                    Ok(rec) => {
                        self.note_device_op(&rec);
                        self.records.push(rec);
                    }
                    Err(Error::UnknownDevice | Error::NotActive | Error::SelfRemoval) => {}
                    Err(e) => panic!("remove failed: {e}"),
                }
            }
        }
    }

    /// Devices that must converge: those never removed (a removed device is ignored by
    /// compaction and may lack folded ops by design). G is never a target, so never empty.
    fn members(&self) -> Vec<usize> {
        (0..3)
            .filter(|&i| !self.removed.contains(&IDS[i]))
            .collect()
    }

    fn heal_and_quiesce(&mut self) {
        self.group = [0; 3];
        let mut last: Option<Vec<VersionVector>> = None;
        for _ in 0..12 {
            for from in 0..3 {
                for to in 0..3 {
                    self.sync(from, to, Mode::Full);
                }
            }
            let now: Vec<VersionVector> =
                self.e.iter().map(|e| e.version_vector().clone()).collect();
            let m = self.members();
            let settled = last.as_ref() == Some(&now)
                && m.iter().all(|&i| now[i] == now[m[0]])
                && m.iter().all(|&i| self.e[i].pending_len() == 0);
            if settled {
                return;
            }
            last = Some(now);
        }
        panic!("did not quiesce");
    }

    /// Whether the op `(dev, seq)` counts: the author was never cut off before `seq`.
    fn valid(&self, dev: usize, seq: u64) -> bool {
        self.cuts.get(&IDS[dev]).is_none_or(|c| seq <= *c)
    }
}

// ---- independent reference fold ----------------------------------------------------------

type RefWrite = (u64, DeviceId, Value);

#[derive(Default)]
struct RefItem {
    purged: bool,
    fields: BTreeMap<u64, Vec<RefWrite>>,
}

/// Naive fold of every valid op: collect, sort, truncate. Shares no code with `state.rs`.
fn reference(h: &Harness) -> BTreeMap<ItemId, RefItem> {
    let mut out: BTreeMap<ItemId, RefItem> = BTreeMap::new();
    for w in h.writes.iter().filter(|w| h.valid(w.dev, w.seq)) {
        out.entry(w.item)
            .or_default()
            .fields
            .entry(w.field)
            .or_default()
            .push((w.hlc.0, IDS[w.dev], w.value.clone()));
    }
    for (item, dev, seq) in &h.purges {
        if h.valid(*dev, *seq) {
            out.entry(*item).or_default().purged = true;
        }
    }
    for it in out.values_mut() {
        if it.purged {
            it.fields.clear();
        }
        for (f, ws) in &mut it.fields {
            ws.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
            ws.truncate(if *f >= 16 { 33 } else { 1 });
        }
    }
    out
}

fn engine_view(e: &Engine) -> BTreeMap<ItemId, (bool, BTreeMap<u64, Vec<RefWrite>>)> {
    e.items()
        .map(|it| {
            let fields = it
                .fields()
                .map(|(f, r)| {
                    let ws = r
                        .writes()
                        .iter()
                        .map(|w| (w.hlc.0, w.device, w.value.get().clone()))
                        .collect();
                    (f, ws)
                })
                .collect();
            (*it.item_id(), (it.is_purged(), fields))
        })
        .collect()
}

fn check_all(h: &mut Harness) {
    (h.cuts, h.removed) = h.replay_model();
    h.heal_and_quiesce();

    // 1. convergence
    let state0 = h.e[0].state_bytes();
    for &i in &h.members()[1..] {
        assert_eq!(*h.e[i].state_bytes(), *state0, "byte-identical state");
        assert_eq!(h.e[i].version_vector(), h.e[0].version_vector());
    }

    // 2. reference model
    let reference = reference(h);
    let got = engine_view(&h.e[0]);
    let want: BTreeMap<_, _> = reference
        .iter()
        .map(|(id, it)| (*id, (it.purged, it.fields.clone())))
        .collect();
    assert_eq!(got, want, "engine differs from the reference fold");

    // 3. no data loss (harness-side log of every write made)
    let purged: BTreeSet<ItemId> = h
        .purges
        .iter()
        .filter(|(_, d, s)| h.valid(*d, *s))
        .map(|(i, _, _)| *i)
        .collect();
    let valid_writes: Vec<&WriteRec> = h.writes.iter().filter(|w| h.valid(w.dev, w.seq)).collect();
    for w in &valid_writes {
        if purged.contains(&w.item) {
            continue;
        }
        let it = h.e[0]
            .item(&w.item)
            .expect("item with a valid write exists");
        let reg = it.field(w.field).expect("field exists");
        let present = reg
            .writes()
            .iter()
            .any(|x| x.hlc == w.hlc && x.device == IDS[w.dev] && *x.value.get() == w.value);
        let newer = valid_writes
            .iter()
            .filter(|o| {
                o.item == w.item && o.field == w.field && (o.hlc, IDS[o.dev]) > (w.hlc, IDS[w.dev])
            })
            .count();
        let allowed_loss = if w.field >= 16 {
            newer >= HISTORY_CAP
        } else {
            newer >= 1
        };
        assert!(
            present || allowed_loss,
            "write lost: field {} with {newer} newer",
            w.field
        );
    }
    for (item, dev, seq) in &h.creates {
        if h.valid(*dev, *seq) && !purged.contains(item) {
            for &i in &h.members() {
                assert!(
                    h.e[i].item(item).is_some_and(|i| i.visible()),
                    "created item missing or hidden"
                );
            }
        }
    }

    // 5. removal: ops past a device's final cutoff are absent, and every member agrees on it
    let dev_of = |d: &DeviceId| IDS.iter().position(|x| x == d).unwrap();
    let seq_of: BTreeMap<(u64, usize), u64> =
        h.writes.iter().map(|w| ((w.hlc.0, w.dev), w.seq)).collect();
    for &m in &h.members() {
        for it in h.e[m].items() {
            for (_, r) in it.fields() {
                for w in r.writes() {
                    let d = dev_of(&w.device);
                    assert!(
                        h.valid(d, seq_of[&(w.hlc.0, d)]),
                        "op past the cutoff has effect"
                    );
                }
            }
        }
        for (id, cut) in &h.cuts {
            assert_eq!(h.e[m].registry().cut(id), Some(*cut), "cutoff agreement");
        }
    }

    // 4. order independence: two fresh joiners, all records, two shuffled orders with dups.
    for (n, seed) in [(4u8, 0x1234_5678_9abc_def1u64), (5, 0x0fed_cba9_8765_4321)] {
        let mut o = join(n, &h.setup, T0 + 500);
        let mut recs = h.records.clone();
        let dup: Vec<_> = recs.iter().step_by(4).cloned().collect();
        recs.extend(dup);
        shuffle(&mut recs, seed ^ h.records.len() as u64);
        let (a, b) = recs.split_at(recs.len() / 3);
        o.receive(a, T0 + 600);
        o.receive(b, T0 + 600);
        assert_eq!(
            o.version_vector(),
            h.e[0].version_vector(),
            "observer {n} vv"
        );
        assert_eq!(*o.state_bytes(), *state0, "observer {n} state");
        assert_eq!(o.pending_len(), 0);
    }
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 96,
        max_shrink_iters: 400,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn converges_without_removal(skew in skew(), acts in prop::collection::vec(act(false), 25..70)) {
        let mut h = Harness::new(skew);
        for a in &acts {
            h.run(a);
        }
        check_all(&mut h);
    }

    #[test]
    fn converges_with_removal_of_c(skew in skew(), acts in prop::collection::vec(act(true), 25..70)) {
        let mut h = Harness::new(skew);
        for a in &acts {
            h.run(a);
        }
        check_all(&mut h);
    }
}

#[test]
fn removal_is_exercised_by_a_fixed_scenario() {
    let mut h = Harness::new([0, 0, TWO_DAYS]);
    for a in [
        Act::Create { dev: 2 },
        Act::Sync {
            from: 2,
            to: 0,
            mode: Mode::Full,
        },
        Act::Edit {
            dev: 2,
            pick: 0,
            field: Field::Password,
        },
        Act::Remove {
            by: 0,
            target: 1,
            lost: false,
        },
        Act::Edit {
            dev: 2,
            pick: 0,
            field: Field::Title,
        },
        Act::Create { dev: 2 },
        Act::Sync {
            from: 0,
            to: 1,
            mode: Mode::Full,
        },
        Act::Sync {
            from: 2,
            to: 1,
            mode: Mode::Full,
        },
        Act::Compact { dev: 0 },
    ] {
        h.run(&a);
    }
    check_all(&mut h);
    assert_eq!(h.cuts.get(&IDS[2]), Some(&1));
    assert_eq!(h.e[0].visible_items().len(), 1);
}
