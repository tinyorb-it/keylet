//! The sealed export: round trip, wire properties and rejections (ADR 0003 §11).

mod common;

use common::{Disk, admin};
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, DeviceId, DeviceKeys, ItemId, Kind, Olk, VaultId, VaultKey, aad, padding, seal,
};
use keylet_sync::{Anchor, DeviceRecord, Engine, Error, Export, KeyRing, SNAPSHOT_SIG_LABEL};
use sha2::{Digest, Sha256};

const V: VaultId = [7; 16];
const T0: u64 = 1_700_000_000_000;
const IDS: [DeviceId; 4] = [[1; 16], [2; 16], [3; 16], [4; 16]];

fn secret(n: u8) -> [u8; 96] {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    b
}

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&secret(n))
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

fn item(n: u8) -> ItemId {
    [n; 16]
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn put(e: &mut Engine, id: u8, title: &str, now: u64) -> Vec<u8> {
    e.put(item(id), vec![(0, Value::Int(0)), (16, text(title))], now)
        .unwrap()
}

fn sync(a: &mut Engine, b: &mut Engine, now: u64) {
    let ra = a.records_missing_from(b.version_vector());
    let rb = b.records_missing_from(a.version_vector());
    b.receive(&ra, now);
    a.receive(&rb, now);
}

/// G with items (history, a purge, a trashed-style field, some compacted), B's record added.
fn sponsor() -> Engine {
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
    put(&mut g, 1, "alpha", T0 + 1);
    put(&mut g, 1, "alpha 2", T0 + 2);
    put(&mut g, 2, "beta", T0 + 3);
    put(&mut g, 3, "gamma", T0 + 4);
    g.put(item(2), vec![(5, Value::Bool(true))], T0 + 5)
        .unwrap();
    g.put(item(2), vec![(5, Value::Null)], T0 + 6).unwrap();
    g.purge(item(3), T0 + 7).unwrap();
    assert!(g.compact() > 0);
    put(&mut g, 4, "delta", T0 + 8);
    put(&mut g, 1, "alpha 3", T0 + 9);
    g.add_device(record_for(2), &admin(), T0 + 10).unwrap();
    g
}

fn join(g: &Engine, wire: &[u8]) -> Result<Engine, Error> {
    Engine::join_sealed(V, g.anchor(), keys(2), vk(), 1, wire, T0 + 100)
}

// ---- crafting wires by hand ---------------------------------------------------------

struct Craft {
    vault: VaultId,
    epoch: u32,
    author: DeviceId,
    outer_author: DeviceId,
    sid: [u8; 16],
    anchor: Anchor,
    export: Export,
    signer: DeviceKeys,
}

impl Craft {
    fn of(g: &Engine, author: DeviceId, signer: DeviceKeys) -> Self {
        Self {
            vault: V,
            epoch: 1,
            author,
            outer_author: author,
            sid: [5; 16],
            anchor: g.anchor(),
            export: g.export(),
            signer,
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut items: Vec<_> = self.export.base_items.iter().collect();
        items.sort_by_key(|i| *i.item_id());
        let mut m = vec![
            (Value::Int(0), Value::Int(1)),
            (Value::Int(1), Value::Bytes(self.vault.to_vec())),
            (Value::Int(2), Value::Int(self.epoch.into())),
            (Value::Int(3), Value::Bytes(self.author.to_vec())),
            (Value::Int(4), Value::Bytes(self.sid.to_vec())),
            (Value::Int(5), Value::Int(0)),
            (Value::Int(6), Value::Bytes(self.anchor.genesis_id.to_vec())),
            (
                Value::Int(7),
                Value::Bytes(self.anchor.genesis_dpk.to_vec()),
            ),
            (Value::Int(8), self.export.base_vv.to_value()),
            (
                Value::Int(9),
                Value::Array(items.into_iter().map(|i| i.to_value()).collect()),
            ),
            (
                Value::Int(10),
                Value::Array(
                    self.export
                        .records
                        .iter()
                        .map(|r| Value::Bytes(r.clone()))
                        .collect(),
                ),
            ),
            (Value::Int(11), self.export.ring.to_value()),
        ];
        if let Some(apk) = self.anchor.admin_pk {
            m.push((Value::Int(12), Value::Bytes(apk.to_vec())));
        }
        keylet_cbor::encode(&Value::Map(m))
    }

    fn seal_body(&self, body: &[u8]) -> Vec<u8> {
        let mut msg = SNAPSHOT_SIG_LABEL.to_vec();
        msg.extend_from_slice(&Sha256::digest(body));
        let mut signed = body.to_vec();
        signed.extend_from_slice(&self.signer.sign(&msg));
        let padded = padding::pad(&signed, 256);
        let env = seal(
            Kind::Snapshot,
            &Olk::derive(&vk(), &V, 1),
            self.epoch,
            &padded,
            &aad::snapshot(&self.vault, &self.outer_author, &self.sid),
        )
        .unwrap();
        [&self.outer_author[..], &self.sid[..], &env].concat()
    }

    fn wire(&self) -> Vec<u8> {
        self.seal_body(&self.body())
    }
}

// ---- tests --------------------------------------------------------------------------

#[test]
fn crafted_wire_matches_the_real_one_in_shape() {
    // Sanity for the helper: an honest crafted wire is accepted.
    let g = sponsor();
    let wire = Craft::of(&g, IDS[0], keys(1)).wire();
    assert!(join(&g, &wire).is_ok());
}

#[test]
fn round_trip_and_convergence() {
    let mut g = sponsor();
    let sealed = g.seal_export().unwrap();
    let mut b = join(&g, &sealed.wire).unwrap();
    assert_eq!(*b.state_bytes(), *g.state_bytes());
    assert_eq!(b.device_id(), &IDS[1]);
    assert!(b.can_author());

    put(&mut b, 5, "from b", T0 + 200);
    put(&mut g, 6, "from g", T0 + 201);
    b.put(item(1), vec![(16, text("b edit"))], T0 + 202)
        .unwrap();
    sync(&mut g, &mut b, T0 + 300);
    assert_eq!(*b.state_bytes(), *g.state_bytes());
    assert!(g.item(&item(5)).is_some() && b.item(&item(6)).is_some());
    assert_eq!(b.version_vector(), g.version_vector());
}

#[test]
fn sha_ids_and_freshness() {
    let g = sponsor();
    let a = g.seal_export().unwrap();
    let b = g.seal_export().unwrap();
    assert_eq!(a.sha256, <[u8; 32]>::from(Sha256::digest(&a.wire)));
    assert_ne!(a.snapshot_id, b.snapshot_id);
    assert_ne!(a.snapshot_id, [0; 16]);
    assert_ne!(a.wire, b.wire);
    assert_eq!(&a.wire[16..32], &a.snapshot_id);
    assert_eq!(&a.wire[..16], g.device_id());
    let dbg = format!("{a:?}");
    assert!(dbg.contains("wire_len"));
}

#[test]
fn every_sampled_byte_flip_is_rejected() {
    let g = sponsor();
    let wire = g.seal_export().unwrap().wire;
    let mut positions: Vec<usize> = (0..80.min(wire.len())).collect();
    positions.extend((80..wire.len()).step_by(37));
    positions.push(wire.len() - 1);
    assert!(positions.len() > 30);
    for p in positions {
        let mut w = wire.clone();
        w[p] ^= 0x01;
        assert!(join(&g, &w).is_err(), "flip at {p} accepted");
    }
}

#[test]
fn truncation_is_rejected() {
    let g = sponsor();
    let wire = g.seal_export().unwrap().wire;
    for len in [
        0,
        1,
        15,
        16,
        31,
        32,
        33,
        40,
        60,
        100,
        wire.len() / 2,
        wire.len() - 1,
    ] {
        assert!(join(&g, &wire[..len]).is_err(), "len {len} accepted");
    }
    let mut longer = wire.clone();
    longer.push(0);
    assert!(join(&g, &longer).is_err());
}

#[test]
fn wrong_olk_epoch_vault_genesis_are_rejected() {
    let g = sponsor();
    let wire = g.seal_export().unwrap().wire;
    let a = g.anchor();
    let j = |vault, anchor, o: VaultKey, epoch| {
        Engine::join_sealed(vault, anchor, keys(2), o, epoch, &wire, T0)
    };
    assert!(j(V, a, vk(), 1).is_ok());
    assert!(j(V, a, VaultKey::from_bytes([8; 32]), 1).is_err());
    assert!(j(V, a, vk(), 2).is_err());
    assert!(j([6; 16], a, vk(), 1).is_err());
    // The envelope opens, but the body's genesis differs from the expected anchor.
    let wrong_id = Anchor {
        genesis_id: [9; 16],
        ..a
    };
    let wrong_dpk = Anchor {
        genesis_dpk: keys(3).dpk(),
        ..a
    };
    assert!(j(V, wrong_id, vk(), 1).is_err());
    assert!(j(V, wrong_dpk, vk(), 1).is_err());
}

#[test]
fn the_admin_key_in_the_export_must_equal_the_callers_anchor() {
    let g = sponsor();
    let wire = g.seal_export().unwrap().wire;
    let a = g.anchor();
    assert!(a.admin_pk.is_some());
    let j = |anchor| Engine::join_sealed(V, anchor, keys(2), vk(), 1, &wire, T0);
    assert!(j(a).is_ok());
    let other = Anchor {
        admin_pk: Some(AdminKey::from_bytes([8; 32]).public()),
        ..a
    };
    assert_eq!(j(other).err(), Some(Error::Malformed("export admin key")));
    let none = Anchor {
        admin_pk: None,
        ..a
    };
    assert_eq!(j(none).err(), Some(Error::Malformed("export admin key")));
    // An export without the key does not join under an anchor that has one.
    let mut c = Craft::of(&g, IDS[0], keys(1));
    c.anchor.admin_pk = None;
    assert_eq!(
        join(&g, &c.wire()).err(),
        Some(Error::Malformed("export admin key"))
    );
    // Both absent passes the check; with no admin key B's add has no effect, so B isn't in.
    assert_eq!(
        Engine::join_sealed(V, none, keys(2), vk(), 1, &c.wire(), T0).err(),
        Some(Error::NotAdded)
    );
}

#[test]
fn the_export_carries_the_anchor() {
    let g = sponsor();
    assert_eq!(g.export().anchor, g.anchor());
    let j = join(&g, &g.seal_export().unwrap().wire).unwrap();
    assert_eq!(j.anchor(), g.anchor());
    assert_eq!(j.admin_pk(), Some(admin().public()));
}

#[test]
fn zero_snapshot_id_is_rejected() {
    let g = sponsor();
    let mut c = Craft::of(&g, IDS[0], keys(1));
    c.sid = [0; 16];
    assert_eq!(
        join(&g, &c.wire()).err(),
        Some(Error::Malformed("export snapshot id"))
    );
}

#[test]
fn outer_author_must_match_body_author() {
    let g = sponsor();
    let mut c = Craft::of(&g, IDS[0], keys(1));
    c.outer_author = IDS[1]; // B's id on the outside, G inside
    assert!(join(&g, &c.wire()).is_err());
}

#[test]
fn body_fields_must_match_the_outer_values() {
    let g = sponsor();
    let mut c = Craft::of(&g, IDS[0], keys(1));
    c.vault = [6; 16]; // body says another vault, AAD uses the same: still must fail
    assert!(join(&g, &c.wire()).is_err());
}

#[test]
fn signed_by_a_non_member_is_rejected() {
    let g = sponsor();
    let stranger = || keys(9);
    // Claims to be G, signed by someone else.
    assert!(join(&g, &Craft::of(&g, IDS[0], stranger()).wire()).is_err());
    // Claims an author that is not in the registry at all.
    assert!(join(&g, &Craft::of(&g, IDS[3], stranger()).wire()).is_err());
}

#[test]
fn removed_author_is_rejected() {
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
    g.add_device(record_for(2), &admin(), T0 + 1).unwrap();
    g.add_device(record_for(3), &admin(), T0 + 2).unwrap();
    put(&mut g, 1, "x", T0 + 3);
    // C keeps OLK and a valid-looking export; G then removes C.
    let before = Craft::of(&g, IDS[2], keys(3)).wire();
    assert!(join(&g, &before).is_ok());
    g.remove_device(IDS[2], false, &admin(), T0 + 4).unwrap();
    let after = Craft::of(&g, IDS[2], keys(3)).wire();
    assert!(join(&g, &after).is_err());
    // G's own export of the same state is fine.
    assert!(join(&g, &g.seal_export().unwrap().wire).is_ok());
}

#[test]
fn non_canonical_body_is_rejected() {
    let g = sponsor();
    let c = Craft::of(&g, IDS[0], keys(1));
    let body = c.body();
    assert_eq!(body[0], 0xAD);
    let mut nc = vec![0xB8, 0x0D];
    nc.extend_from_slice(&body[1..]);
    assert!(join(&g, &c.seal_body(&nc)).is_err());
    let mut trailing = body.clone();
    trailing.push(0);
    assert!(join(&g, &c.seal_body(&trailing)).is_err());
    // Unsorted items.
    let mut c2 = Craft::of(&g, IDS[0], keys(1));
    c2.export.base_items.reverse();
    let mut v = keylet_cbor::decode(&c2.body()).unwrap();
    if let Value::Map(m) = &mut v
        && let Value::Array(a) = &mut m[9].1
    {
        a.reverse();
    }
    assert!(join(&g, &c2.seal_body(&keylet_cbor::encode(&v))).is_err());
}

#[test]
fn seal_export_needs_matching_keys() {
    let mut g = sponsor();
    let mut disk = Disk::default();
    disk.save(&mut g);
    let wrong = Engine::restore(disk.restore_input(&g), keys(9), vk(), T0 + 50).unwrap();
    assert!(!wrong.can_author());
    assert_eq!(wrong.seal_export().err(), Some(Error::KeyMismatch));
    let right = Engine::restore(disk.restore_input(&g), keys(1), vk(), T0 + 50).unwrap();
    assert!(right.seal_export().is_ok());
}

// ---- key ring (ADR 0003 §12) ------------------------------------------------------------------

#[test]
fn export_round_trips_its_ring() {
    let g = sponsor();
    let mut disk = Disk::default();
    let mut g = g;
    disk.save(&mut g);
    let mut r = disk.restore_input(&g);
    let mut ring = KeyRing::new(V);
    ring.insert(1, vk()).unwrap();
    ring.insert(2, VaultKey::from_bytes([10; 32])).unwrap();
    r.state.ring = Some(ring.clone());
    let g = Engine::restore(r, keys(1), vk(), T0 + 50).unwrap();
    assert_eq!(g.key_ring(), &ring);
    let wire = g.seal_export().unwrap().wire;
    let j = join(&g, &wire).unwrap();
    assert_eq!(j.key_ring(), &ring);
    assert_eq!(j.write_key(), g.write_key());
    assert_eq!(g.export().ring, ring);
}

#[test]
fn join_rejects_an_export_ring_without_the_welcome_key() {
    let g = sponsor();
    let mut ex = g.export();
    let mut other = KeyRing::new(V);
    other.insert(1, VaultKey::from_bytes([8; 32])).unwrap();
    ex.ring = other;
    assert_eq!(
        Engine::join(V, g.anchor(), keys(2), vk(), 1, &ex, T0 + 100).err(),
        Some(Error::Malformed("export ring"))
    );
    // The right key at the wrong epoch does not count either.
    let mut ring = KeyRing::new(V);
    ring.insert(2, vk()).unwrap();
    ex.ring = ring;
    assert!(Engine::join(V, g.anchor(), keys(2), vk(), 1, &ex, T0 + 100).is_err());
}

/// ADR 0013 Phase 4b (review S4): key 13 carries the sponsor's Kit FPK (exactly 15 632 bytes),
/// under the export's signature; anything else at key 13, or a key after it, is refused.
#[test]
fn the_export_carries_the_kit_fpk_at_key_13() {
    use keylet_crypto::FRODO_PK_LEN;
    let g = sponsor();
    let fpk = vec![0x5a; FRODO_PK_LEN];
    let wire = g.seal_export_kit(Some(&fpk)).unwrap().wire;
    let (_, got) =
        Engine::join_sealed_kit(V, g.anchor(), keys(2), vk(), 1, &wire, T0 + 100).unwrap();
    assert_eq!(got, Some(fpk.clone()));
    // The plain join still reads it (and ignores the FPK); an export without one gives None.
    join(&g, &wire).unwrap();
    let plain = g.seal_export().unwrap().wire;
    let (_, none) =
        Engine::join_sealed_kit(V, g.anchor(), keys(2), vk(), 1, &plain, T0 + 100).unwrap();
    assert_eq!(none, None);
    for n in [FRODO_PK_LEN - 1, FRODO_PK_LEN + 1] {
        assert_eq!(
            g.seal_export_kit(Some(&vec![1; n])).err(),
            Some(Error::Malformed("export fpk"))
        );
    }
    // Crafted bodies: wrong length or type at key 13, or an unknown key 14.
    let c = Craft::of(&g, IDS[0], keys(1));
    let with = |extra: Vec<(Value, Value)>| {
        let Value::Map(mut m) = keylet_cbor::decode(&c.body()).unwrap() else {
            panic!()
        };
        m.extend(extra);
        c.seal_body(&keylet_cbor::encode(&Value::Map(m)))
    };
    let k = |n: i128| Value::Int(n);
    assert_eq!(
        join(&g, &with(vec![(k(13), Value::Bytes(fpk.clone()))]))
            .map(|_| ())
            .err(),
        None
    );
    for bad in [
        Value::Bytes(vec![1; FRODO_PK_LEN - 1]),
        Value::Bytes(vec![1; FRODO_PK_LEN + 1]),
        Value::Int(1),
    ] {
        assert_eq!(
            join(&g, &with(vec![(k(13), bad)])).err(),
            Some(Error::Malformed("export fpk"))
        );
    }
    assert_eq!(
        join(&g, &with(vec![(k(14), Value::Int(1))])).err(),
        Some(Error::Malformed("map keys"))
    );
    assert_eq!(
        join(
            &g,
            &with(vec![
                (k(13), Value::Bytes(fpk.clone())),
                (k(14), Value::Int(1))
            ])
        )
        .err(),
        Some(Error::Malformed("map keys"))
    );
    // Without the admin key (12), key 13 alone still parses (the anchor check comes after).
    let mut c2 = Craft::of(&g, IDS[0], keys(1));
    c2.anchor.admin_pk = None;
    let Value::Map(mut m) = keylet_cbor::decode(&c2.body()).unwrap() else {
        panic!()
    };
    m.push((k(13), Value::Bytes(fpk)));
    let none = Anchor {
        admin_pk: None,
        ..g.anchor()
    };
    assert_eq!(
        Engine::join_sealed(
            V,
            none,
            keys(2),
            vk(),
            1,
            &c2.seal_body(&keylet_cbor::encode(&Value::Map(m))),
            T0
        )
        .err(),
        Some(Error::NotAdded)
    );
}
