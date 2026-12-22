//! "Save account history" (ADR 0010 B): a vault-wide toggle in the settings item.
//!
//! Three devices edit a few fields, toggle the setting concurrently, sync partially and in any
//! order, compact and restart; then heal. Checked against an independent reference fold:
//! - the setting and every current value converge on every device;
//! - every upgraded device holds exactly `f_P(all writes)`: the winner, plus the replaced writes
//!   the final toggle timeline `P` keeps, newest first, capped; so with history off no new
//!   writes are kept as history, and nothing kept before is lost;
//! - a device that predates the setting keeps working: it keeps every replaced write, holds
//!   the settings item like any item, and its records and export round-trip through upgraded
//!   devices unchanged.

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, DeviceKeys, ItemId, VaultId, VaultKey};
use keylet_sync::{
    DeviceRecord, Engine, Export, HistoryPolicy, ItemState, SETTING_ACCOUNT_HISTORY,
    SETTINGS_ITEM_ID, SETTINGS_ITEM_TYPE, VersionVector, Write,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 4] = [[1; 16], [2; 16], [3; 16], [4; 16]];
const FIELDS: [u64; 3] = [17, 18, 20];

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

fn anchor() -> keylet_sync::Anchor {
    common::anchor(IDS[0], keys(1).dpk())
}

fn join(n: u8, export: &Export, now: u64) -> Engine {
    Engine::join(V, anchor(), keys(n), vk(), 1, export, now).unwrap()
}

fn item(n: u8) -> ItemId {
    [0xA0 + n; 16]
}

#[derive(Debug, Clone)]
enum Act {
    Put { dev: usize, item: u8, field: usize },
    Toggle { dev: usize, on: bool },
    Sync { from: usize, to: usize, keep: u8 },
    Compact(usize),
    Restart(usize),
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        6 => (0..3usize, 0..2u8, 0..3usize).prop_map(|(dev, item, field)| Act::Put { dev, item, field }),
        2 => (0..3usize, any::<bool>()).prop_map(|(dev, on)| Act::Toggle { dev, on }),
        5 => (0..3usize, 0..3usize, 1..8u8).prop_map(|(from, to, keep)| Act::Sync { from, to, keep }),
        1 => (0..3usize).prop_map(Act::Compact),
        1 => (0..3usize).prop_map(Act::Restart),
    ]
}

struct Harness {
    e: Vec<Engine>,
    disks: Vec<Disk>,
    /// Which devices behave like a build from before the setting.
    legacy: [bool; 3],
    tick: u64,
    counter: i128,
    /// Every item write authored: (item, field) → writes.
    writes: BTreeMap<(ItemId, u64), Vec<Write>>,
    /// Every settings write authored.
    toggles: Vec<Write>,
    /// Records authored by each device.
    authored: Vec<Vec<Vec<u8>>>,
}

impl Harness {
    fn new(legacy: [bool; 3]) -> Self {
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
        for n in 2..=3u8 {
            g.add_device(record_for(n), &admin(), T0 + u64::from(n))
                .unwrap();
        }
        let setup = g.export();
        let mut e = vec![g, join(2, &setup, T0 + 6), join(3, &setup, T0 + 6)];
        for (i, l) in legacy.iter().enumerate() {
            if *l {
                e[i].emulate_pre_history_setting();
            }
        }
        let mut h = Self {
            e,
            disks: (0..3).map(|_| Disk::default()).collect(),
            legacy,
            tick: 10,
            counter: 0,
            writes: BTreeMap::new(),
            toggles: vec![],
            authored: vec![vec![]; 3],
        };
        for i in 0..3 {
            h.save(i);
        }
        h
    }

    fn now(&mut self) -> u64 {
        self.tick += 1;
        T0 + self.tick * 10
    }

    fn save(&mut self, i: usize) {
        self.disks[i].save(&mut self.e[i]);
    }

    fn note(&mut self, dev: usize, rec: Vec<u8>, item: ItemId, writes: &[(u64, Value)]) {
        let olk = keylet_crypto::Olk::derive(&vk(), &V, 1);
        let hlc = keylet_sync::open_record(&olk, &V, 1, &rec)
            .unwrap()
            .decode_op(&V)
            .unwrap()
            .hlc;
        for (f, v) in writes {
            let w = Write::new(hlc, IDS[dev], v.clone());
            if item == SETTINGS_ITEM_ID && *f == SETTING_ACCOUNT_HISTORY {
                self.toggles.push(w);
            } else if item != SETTINGS_ITEM_ID {
                self.writes.entry((item, *f)).or_default().push(w);
            }
        }
        self.authored[dev].push(rec);
    }

    fn run(&mut self, a: &Act) {
        match *a {
            Act::Put {
                dev,
                item: n,
                field,
            } => {
                let now = self.now();
                self.counter += 1;
                let ws = vec![(FIELDS[field], Value::Int(self.counter))];
                let rec = self.e[dev].put(item(n), ws.clone(), now).unwrap();
                self.note(dev, rec, item(n), &ws);
                self.save(dev);
            }
            Act::Toggle { dev, on } => {
                // A build from before the setting has no switch to flip.
                if self.legacy[dev] {
                    return;
                }
                let now = self.now();
                let ws = vec![
                    (0, Value::Int(SETTINGS_ITEM_TYPE)),
                    (SETTING_ACCOUNT_HISTORY, Value::Bool(on)),
                ];
                let rec = self.e[dev].put(SETTINGS_ITEM_ID, ws.clone(), now).unwrap();
                self.note(dev, rec, SETTINGS_ITEM_ID, &ws);
                self.save(dev);
            }
            Act::Sync { from, to, keep } => self.sync(from, to, Some(usize::from(keep))),
            Act::Compact(i) => {
                self.e[i].compact();
                self.save(i);
            }
            Act::Restart(i) => self.restart(i),
        }
    }

    fn sync(&mut self, from: usize, to: usize, keep: Option<usize>) {
        if from == to {
            return;
        }
        let mut recs = self.e[from].records_missing_from(self.e[to].version_vector());
        if let Some(k) = keep {
            recs.truncate(k);
        }
        let now = self.now();
        self.e[to].receive(&recs, now);
        let (vf, vt) = (
            self.e[from].version_vector().clone(),
            self.e[to].version_vector().clone(),
        );
        self.e[from].record_ack(IDS[to], &vt);
        self.e[to].record_ack(IDS[from], &vf);
        self.save(from);
        self.save(to);
    }

    /// Restores device `i` from its disk; the result must equal the running engine.
    fn restart(&mut self, i: usize) {
        self.save(i);
        let now = self.now();
        let input = self.disks[i].restore_input(&self.e[i]);
        let mut r = Engine::restore(input, keys(u8::try_from(i).unwrap() + 1), vk(), now).unwrap();
        if self.legacy[i] {
            r.emulate_pre_history_setting();
        }
        assert_eq!(
            *r.state_bytes(),
            *self.e[i].state_bytes(),
            "device {i} after restart"
        );
        self.e[i] = r;
    }

    fn heal(&mut self) {
        for _ in 0..3 {
            for (a, b) in [(0, 1), (1, 2), (0, 2)] {
                self.sync(a, b, None);
                self.sync(b, a, None);
            }
        }
    }

    /// The final toggle timeline, from every settings write authored.
    fn policy(&self) -> HistoryPolicy {
        HistoryPolicy::from_settings(Some(&self.reference_settings()))
    }

    fn reference_settings(&self) -> ItemState {
        let mut s = ItemState::new(SETTINGS_ITEM_ID);
        if let Some(first) = self.toggles.first() {
            s.put(
                0,
                Write::new(first.hlc, first.device, Value::Int(SETTINGS_ITEM_TYPE)),
            );
        }
        for w in &self.toggles {
            s.put(SETTING_ACCOUNT_HISTORY, w.clone());
        }
        s
    }

    /// Every write of `(item, field)` folded under `policy`, independent of the engine.
    fn reference(&self, item: ItemId, field: u64, policy: &HistoryPolicy) -> Vec<Write> {
        let mut s = ItemState::new(item);
        for w in self.writes.get(&(item, field)).into_iter().flatten() {
            s.put_with(field, w.clone(), policy);
        }
        s.field(field)
            .map(|r| r.writes().to_vec())
            .unwrap_or_default()
    }

    fn check(&mut self) {
        self.heal();
        let p = self.policy();
        let settings = self.reference_settings();
        for (i, e) in self.e.iter().enumerate() {
            // The setting converges, and every device keeps the whole toggle timeline.
            let held = e.item(&SETTINGS_ITEM_ID);
            if self.toggles.is_empty() {
                assert!(held.is_none(), "device {i}: no settings item");
            } else {
                assert_eq!(
                    held.unwrap().field(SETTING_ACCOUNT_HISTORY),
                    settings.field(SETTING_ACCOUNT_HISTORY),
                    "device {i}: settings register"
                );
            }
            let mine = if self.legacy[i] {
                HistoryPolicy::keep_all()
            } else {
                p.clone()
            };
            if !self.legacy[i] {
                assert_eq!(e.history_policy(), p, "device {i}: policy");
            }
            for (item, field) in self.writes.keys() {
                let got = e
                    .item(item)
                    .and_then(|s| s.field(*field))
                    .map(|r| r.writes().to_vec())
                    .unwrap_or_default();
                let want = self.reference(*item, *field, &mine);
                assert_eq!(
                    got, want,
                    "device {i} (legacy {}): register",
                    self.legacy[i]
                );
                // With the policy applied, no replaced write from an off window survives.
                if !self.legacy[i] {
                    assert!(got.iter().skip(1).all(|w| p.keeps(w)));
                }
            }
        }
        // Current values agree everywhere, old build or not.
        for (item, field) in self.writes.keys() {
            let winners: BTreeSet<_> = self
                .e
                .iter()
                .map(|e| {
                    e.item(item)
                        .and_then(|s| s.field(*field))
                        .and_then(|r| r.winner().cloned())
                        .map(|w| (w.hlc, w.device))
                })
                .collect();
            assert_eq!(winners.len(), 1, "winner of {field}");
        }
        // Upgraded devices are byte-identical, and so are restarts.
        let up: Vec<usize> = (0..3).filter(|i| !self.legacy[*i]).collect();
        for w in up.windows(2) {
            let (a, b) = (w[0], w[1]);
            assert_eq!(
                *self.e[a].state_bytes(),
                *self.e[b].state_bytes(),
                "devices {a} and {b}"
            );
        }
        for i in 0..3 {
            self.restart(i);
        }
    }
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        max_shrink_iters: 400,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Concurrent toggles, partial sync, compaction and restarts: the setting and every
    /// register converge to the reference fold under the final timeline.
    #[test]
    fn converges_under_concurrent_toggles(acts in prop::collection::vec(act(), 20..80)) {
        let mut h = Harness::new([false; 3]);
        for a in &acts {
            h.run(a);
        }
        h.check();
    }

    /// Device C predates the setting: it keeps every replaced write and works on; its records
    /// reach the others byte for byte, and a device joining from its export gets the same
    /// filtered state as the upgraded devices.
    #[test]
    fn a_device_that_predates_the_setting_round_trips(acts in prop::collection::vec(act(), 20..80)) {
        let mut h = Harness::new([false, false, true]);
        for a in &acts {
            if !matches!(a, Act::Compact(_)) {
                h.run(a);
            }
        }
        h.check();
        for i in 0..2 {
            let held: BTreeSet<Vec<u8>> = h.e[i]
                .records_missing_from(&VersionVector::new())
                .into_iter()
                .collect();
            for rec in &h.authored[2] {
                prop_assert!(held.contains(rec), "device {} lacks a record of the old device", i);
            }
        }
        // A fourth device is added and joins from the old device's export.
        let now = h.now();
        h.e[0].add_device(record_for(4), &admin(), now).unwrap();
        h.heal();
        let now = h.now();
        let late = Engine::join(V, anchor(), keys(4), vk(), 1, &h.e[2].export(), now).unwrap();
        prop_assert_eq!(&*late.state_bytes(), &*h.e[0].state_bytes());
    }
}

/// The plain story, deterministic: off on A, synced; then new values on A and B add no history;
/// history from before stays; back on resumes recording.
#[test]
fn off_on_one_device_stops_new_history_on_every_upgraded_device() {
    let mut h = Harness::new([false; 3]);
    let put = |h: &mut Harness, dev: usize| {
        h.run(&Act::Put {
            dev,
            item: 0,
            field: 1,
        });
    };
    put(&mut h, 0);
    put(&mut h, 0);
    h.heal();
    h.run(&Act::Toggle { dev: 0, on: false });
    h.heal();
    for dev in [1, 2, 0, 1] {
        put(&mut h, dev);
        h.heal();
    }
    for e in &h.e {
        let r = e.item(&item(0)).unwrap().field(18).unwrap();
        // Winner + the two values from before the switch.
        assert_eq!(r.writes().len(), 3);
        assert_eq!(*r.history()[0].value.get(), Value::Int(2));
        assert_eq!(*r.history()[1].value.get(), Value::Int(1));
    }
    h.check();
}

/// Compaction folds ops into the base under the timeline; the base then holds no value
/// written while history was off, and a restart reads the same state.
#[test]
fn compaction_folds_under_the_timeline() {
    let mut h = Harness::new([false; 3]);
    let put = |h: &mut Harness, dev: usize| {
        h.run(&Act::Put {
            dev,
            item: 1,
            field: 0,
        });
    };
    put(&mut h, 1);
    h.run(&Act::Toggle { dev: 2, on: false });
    put(&mut h, 0);
    put(&mut h, 1);
    put(&mut h, 2);
    h.heal();
    let before = h.e[0].log_len();
    assert!(h.e[0].compact() > 0);
    assert!(h.e[0].log_len() < before);
    let base: Vec<_> = h.e[0]
        .base_items()
        .find(|s| *s.item_id() == item(1))
        .unwrap()
        .field(17)
        .unwrap()
        .writes()
        .iter()
        .map(|w| w.value.get().clone())
        .collect();
    // Winner 4; 2 and 3 were written while off; 1 is from before.
    assert_eq!(base, vec![Value::Int(4), Value::Int(1)]);
    h.save(0);
    h.check();
}
