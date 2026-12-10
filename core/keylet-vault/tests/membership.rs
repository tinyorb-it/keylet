//! Collection membership converges like any other register (ADR 0011 §5.2): three devices make
//! random adds and removes, deliver records out of order and only in part, acknowledge (which
//! lets compaction drop history) and restart; once everything is delivered every device must
//! show exactly the memberships an independent reference model says, which is: per (item,
//! collection) the write with the greatest (HLC, device id) wins.

use keylet_cbor::Value;
use keylet_crypto::{KdfParams, random_bytes};
use keylet_sync::{DeviceRecord, Hlc};
use keylet_vault::fields::membership_field;
use keylet_vault::{
    Collection, DeviceKeys, ItemData, LockedVault, Login, Sponsored, UnlockedVault, Vault, Welcome,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

const PW: &str = "correct horse battery staple";
const DEVICES: usize = 3;
const ITEMS: usize = 3;
const COLLS: usize = 3;

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn record(k: &DeviceKeys) -> DeviceRecord {
    DeviceRecord {
        device_id: random_bytes().unwrap(),
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: Default::default(),
    }
}

fn join(dir: &std::path::Path, name: &str, s: &Sponsored, k: DeviceKeys) -> UnlockedVault {
    let w = Welcome::decode(&s.welcome).unwrap();
    Vault::join_with_params(
        &dir.join(name),
        &w,
        PW,
        KdfParams::INSECURE_TEST,
        k,
        &s.export.wire,
    )
    .unwrap()
}

struct Net {
    _dir: tempfile::TempDir,
    paths: Vec<PathBuf>,
    devices: Vec<Option<UnlockedVault>>,
    items: Vec<[u8; 16]>,
    colls: Vec<[u8; 16]>,
}

impl Net {
    fn dev(&mut self, i: usize) -> &mut UnlockedVault {
        self.devices[i].as_mut().unwrap()
    }

    /// Delivers the first `part` of `from`'s records the peer lacks (`None` = all).
    fn sync(&mut self, from: usize, to: usize, part: Option<usize>) {
        if from == to {
            return;
        }
        let vv = self.dev(to).version_vector().clone();
        let mut recs = self.dev(from).records_missing_from(&vv);
        if let Some(n) = part {
            recs.truncate(n);
        }
        self.dev(to).receive(&recs).unwrap();
    }

    fn heal(&mut self) {
        for _ in 0..3 {
            for a in 0..DEVICES {
                for b in 0..DEVICES {
                    self.sync(a, b, None);
                }
            }
        }
    }

    fn restart(&mut self, i: usize) {
        let v = self.devices[i].take().unwrap();
        let _locked: LockedVault = v.lock();
        let v = LockedVault::open(&self.paths[i])
            .unwrap()
            .unlock(PW, keys(u8::try_from(i).unwrap() + 1))
            .unwrap();
        self.devices[i] = Some(v);
    }
}

fn net() -> Net {
    let dir = tempfile::tempdir().unwrap();
    let p0 = dir.path().join("d0.db");
    let mut a = Vault::create_with_params(&p0, PW, KdfParams::INSECURE_TEST, keys(1), None)
        .unwrap()
        .vault;
    let items: Vec<[u8; 16]> = (0..ITEMS)
        .map(|i| a.add(Login::new(&format!("item {i}"), "u", "p")).unwrap())
        .collect();
    let colls: Vec<[u8; 16]> = (0..COLLS)
        .map(|i| {
            a.create_collection(Collection::new(&format!("c{i}")))
                .unwrap()
        })
        .collect();
    let mut devices = vec![Some(a)];
    let mut paths = vec![p0];
    for i in 1..DEVICES {
        let s = devices[0]
            .as_mut()
            .unwrap()
            .sponsor(PW, record(&keys(u8::try_from(i).unwrap() + 1)))
            .unwrap();
        let name = format!("d{i}.db");
        devices.push(Some(join(
            dir.path(),
            &name,
            &s,
            keys(u8::try_from(i).unwrap() + 1),
        )));
        paths.push(dir.path().join(name));
    }
    let mut n = Net {
        _dir: dir,
        paths,
        devices,
        items,
        colls,
    };
    n.heal();
    n
}

#[derive(Debug, Clone)]
enum Op {
    Set {
        dev: usize,
        item: usize,
        coll: usize,
        on: bool,
    },
    Sync {
        from: usize,
        to: usize,
        part: usize,
    },
    Ack {
        from: usize,
        to: usize,
    },
    Restart {
        dev: usize,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0..DEVICES, 0..ITEMS, 0..COLLS, any::<bool>())
            .prop_map(|(dev, item, coll, on)| Op::Set { dev, item, coll, on }),
        4 => (0..DEVICES, 0..DEVICES, 0usize..6)
            .prop_map(|(from, to, part)| Op::Sync { from, to, part }),
        1 => (0..DEVICES, 0..DEVICES).prop_map(|(from, to)| Op::Ack { from, to }),
        1 => (0..DEVICES).prop_map(|dev| Op::Restart { dev }),
    ]
}

/// What the reference model remembers of one write.
type Stamp = (Hlc, [u8; 16], bool);

fn run(ops: &[Op]) {
    let mut n = net();
    // The reference: every membership write ever made, by (item, collection).
    let mut model: BTreeMap<(usize, usize), Vec<Stamp>> = BTreeMap::new();
    for o in ops {
        match *o {
            Op::Set {
                dev,
                item,
                coll,
                on,
            } => {
                let (i, c) = (n.items[item], n.colls[coll]);
                let seq_before = {
                    let v = n.dev(dev);
                    v.version_vector().get(v.engine().device_id())
                };
                let v = n.dev(dev);
                if on {
                    v.add_to_collection(&[i], &c).unwrap();
                } else {
                    v.remove_from_collection(&[i], &c).unwrap();
                }
                let v = n.dev(dev);
                if v.version_vector().get(v.engine().device_id()) > seq_before {
                    let w = v
                        .engine()
                        .item(&i)
                        .and_then(|s| s.field(membership_field(&c)))
                        .and_then(|r| r.winner())
                        .unwrap();
                    assert_eq!(&w.device, v.engine().device_id());
                    model
                        .entry((item, coll))
                        .or_default()
                        .push((w.hlc, w.device, on));
                }
            }
            Op::Sync { from, to, part } => n.sync(from, to, (part > 0).then_some(part)),
            Op::Ack { from, to } => {
                if from != to {
                    let vv = n.dev(from).version_vector().clone();
                    let id = *n.dev(from).engine().device_id();
                    n.dev(to).record_ack(id, &vv).unwrap();
                }
            }
            Op::Restart { dev } => n.restart(dev),
        }
    }
    n.heal();
    for d in 0..DEVICES {
        for (ii, i) in n.items.clone().iter().enumerate() {
            let got = n.dev(d).collections_of(i);
            for (ci, c) in n.colls.clone().iter().enumerate() {
                let want = model
                    .get(&(ii, ci))
                    .and_then(|w| w.iter().max_by_key(|(h, dv, _)| (*h, *dv)))
                    .is_some_and(|(_, _, on)| *on);
                assert_eq!(
                    got.contains(c),
                    want,
                    "device {d} item {ii} collection {ci}: ops {ops:?}"
                );
            }
        }
    }
    // Every device is in the same state and a restart changes nothing.
    let states: Vec<_> = (0..DEVICES)
        .map(|d| n.dev(d).engine().state_bytes())
        .collect();
    assert!(states.windows(2).all(|w| w[0] == w[1]));
    for d in 0..DEVICES {
        let before: Vec<_> = n
            .items
            .clone()
            .iter()
            .map(|i| n.dev(d).collections_of(i))
            .collect();
        n.restart(d);
        let after: Vec<_> = n
            .items
            .clone()
            .iter()
            .map(|i| n.dev(d).collections_of(i))
            .collect();
        assert_eq!(before, after);
    }
    // Items are untouched by membership edits.
    for d in 0..DEVICES {
        for i in n.items.clone() {
            assert!(matches!(n.dev(d).get(&i).unwrap().data, ItemData::Login(_)));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn memberships_converge_to_the_reference_model(ops in proptest::collection::vec(op(), 1..40)) {
        run(&ops);
    }
}

#[test]
fn concurrent_add_and_remove_resolve_by_hlc_then_device() {
    let mut n = net();
    let (i, c) = (n.items[0], n.colls[0]);
    n.dev(0).add_to_collection(&[i], &c).unwrap();
    n.heal();
    // A removes while B removes and re-adds, unseen by each other.
    n.dev(0).remove_from_collection(&[i], &c).unwrap();
    n.dev(1).remove_from_collection(&[i], &c).unwrap();
    n.dev(1).add_to_collection(&[i], &c).unwrap();
    n.heal();
    let shown: Vec<bool> = (0..DEVICES)
        .map(|d| n.dev(d).collections_of(&i).contains(&c))
        .collect();
    assert!(shown.windows(2).all(|w| w[0] == w[1]), "{shown:?}");
}
