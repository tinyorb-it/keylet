//! The sealed export: the snapshot wire form a sponsor hands a joiner (ADR 0003 §11).

use crate::engine::{Engine, Export};
use crate::{
    Error, Hlc, codec, registry::Anchor, ring::KeyRing, state::ItemState, vv::VersionVector,
};
use keylet_cbor::Value;
use keylet_crypto::{
    DeviceId, DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, FRODO_PK_LEN, Kind, Olk, VaultId,
    VaultKey, aad, open, padding, random_bytes, seal, verify_strict,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Domain separation for the export signature.
pub const SNAPSHOT_SIG_LABEL: &[u8] = b"keylet/v1/snap-sig";
const BODY_VERSION: u64 = 1;
const PAD_FLOOR: usize = 256;
const PREFIX_LEN: usize = 32;

/// A sealed export and what the Welcome pins about it.
pub struct SealedExport {
    /// `author ‖ snapshot_id ‖ Envelope`.
    pub wire: Vec<u8>,
    /// The random snapshot id (never all zero).
    pub snapshot_id: [u8; 16],
    /// SHA-256 of `wire`.
    pub sha256: [u8; 32],
}

impl core::fmt::Debug for SealedExport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedExport")
            .field("wire_len", &self.wire.len())
            .field("snapshot_id", &self.snapshot_id)
            .field("sha256", &self.sha256)
            .finish()
    }
}

fn sig_message(body: &[u8]) -> Vec<u8> {
    let mut m = SNAPSHOT_SIG_LABEL.to_vec();
    m.extend_from_slice(&Sha256::digest(body));
    m
}

/// Everything the body encodes, borrowed.
struct Body<'a> {
    vault_id: &'a VaultId,
    epoch: u32,
    author: &'a DeviceId,
    snapshot_id: &'a [u8; 16],
    created: Hlc,
    export: &'a Export,
    /// The sponsor's Recovery Kit `FPK` (ADR 0013 Phase 4b, review S4), key 13.
    fpk: Option<&'a [u8]>,
}

impl Body<'_> {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut items: Vec<&ItemState> = self.export.base_items.iter().collect();
        items.sort_by_key(|i| *i.item_id());
        let mut m = vec![
            (Value::Int(0), codec::int_value(BODY_VERSION)),
            (Value::Int(1), Value::Bytes(self.vault_id.to_vec())),
            (Value::Int(2), codec::int_value(u64::from(self.epoch))),
            (Value::Int(3), Value::Bytes(self.author.to_vec())),
            (Value::Int(4), Value::Bytes(self.snapshot_id.to_vec())),
            (Value::Int(5), codec::int_value(self.created.0)),
            (
                Value::Int(6),
                Value::Bytes(self.export.anchor.genesis_id.to_vec()),
            ),
            (
                Value::Int(7),
                Value::Bytes(self.export.anchor.genesis_dpk.to_vec()),
            ),
            (Value::Int(8), self.export.base_vv.to_value()),
            (
                Value::Int(9),
                Value::Array(items.into_iter().map(ItemState::to_value).collect()),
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
        if let Some(apk) = self.export.anchor.admin_pk {
            m.push((Value::Int(12), Value::Bytes(apk.to_vec())));
        }
        if let Some(fpk) = self.fpk {
            m.push((Value::Int(13), Value::Bytes(fpk.to_vec())));
        }
        let mut v = Value::Map(m);
        let out = Zeroizing::new(keylet_cbor::encode(&v));
        v.zeroize();
        out
    }
}

/// Signs `body`, pads, seals and prefixes: the wire form.
fn seal_wire(
    olk: &Olk,
    epoch: u32,
    vault_id: &VaultId,
    author: &DeviceId,
    snapshot_id: &[u8; 16],
    body: &[u8],
    sign: impl FnOnce(&[u8]) -> [u8; ED25519_SIG_LEN],
) -> Result<Vec<u8>, Error> {
    let mut signed = Zeroizing::new(Vec::with_capacity(body.len() + ED25519_SIG_LEN));
    signed.extend_from_slice(body);
    signed.extend_from_slice(&sign(&sig_message(body)));
    let padded = padding::pad(&signed, PAD_FLOOR);
    let env = seal(
        Kind::Snapshot,
        olk,
        epoch,
        &padded,
        &aad::snapshot(vault_id, author, snapshot_id),
    )?;
    let mut wire = Vec::with_capacity(PREFIX_LEN + env.len());
    wire.extend_from_slice(author);
    wire.extend_from_slice(snapshot_id);
    wire.extend_from_slice(&env);
    Ok(wire)
}

impl Engine {
    /// Seals everything a joining device needs into the §11 wire form, signed by this device.
    /// Fails if this device is not active or its keys do not match its registered key.
    pub fn seal_export(&self) -> Result<SealedExport, Error> {
        self.seal_export_kit(None)
    }

    /// [`Self::seal_export`] carrying the sponsor's Recovery Kit `FPK` (ADR 0013 Phase 4b,
    /// review S4): the old chain publishes its Kit nowhere else, so a joiner learns FPK here
    /// (the Welcome pins its SHA-256) and seals its Recovery seals with suite 0x02 from the start.
    /// `fpk` must be exactly [`FRODO_PK_LEN`] bytes.
    pub fn seal_export_kit(&self, fpk: Option<&[u8]>) -> Result<SealedExport, Error> {
        self.require_active()?;
        if fpk.is_some_and(|f| f.len() != FRODO_PK_LEN) {
            return Err(Error::Malformed("export fpk"));
        }
        let mut snapshot_id = random_bytes::<16>()?;
        while snapshot_id == [0; 16] {
            snapshot_id = random_bytes::<16>()?;
        }
        let export = self.export();
        let body = Body {
            vault_id: self.vault_id(),
            epoch: self.epoch(),
            author: self.device_id(),
            snapshot_id: &snapshot_id,
            created: self.last_hlc(),
            export: &export,
            fpk,
        }
        .encode();
        let wire = seal_wire(
            &self.olk(),
            self.epoch(),
            self.vault_id(),
            self.device_id(),
            &snapshot_id,
            &body,
            |m| self.sign(m),
        )?;
        let sha256 = Sha256::digest(&wire).into();
        Ok(SealedExport {
            wire,
            snapshot_id,
            sha256,
        })
    }

    /// Opens a sealed export and joins from it (see [`Engine::join`]). The genesis must equal
    /// the anchor the caller got from the Welcome (the admin key included: both absent, or equal); the author must be an active member of the
    /// joined registry and its signature over the body must verify.
    #[allow(clippy::too_many_arguments)]
    pub fn join_sealed(
        vault_id: VaultId,
        anchor: Anchor,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<Engine, Error> {
        Self::join_sealed_kit(vault_id, anchor, keys, vk, epoch, wire, now_ms).map(|(e, _)| e)
    }

    /// [`Self::join_sealed`] that also returns the export's Recovery Kit `FPK` (key 13; ADR 0013
    /// Phase 4b), exactly [`FRODO_PK_LEN`] bytes when present. It is covered by the sponsor's
    /// signature and by the export hash the Welcome pins; the caller checks it against the
    /// Welcome's `SHA-256(FPK)`.
    #[allow(clippy::too_many_arguments)]
    pub fn join_sealed_kit(
        vault_id: VaultId,
        anchor: Anchor,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<(Engine, Option<Vec<u8>>), Error> {
        if wire.len() < PREFIX_LEN {
            return Err(Error::Malformed("export"));
        }
        let author: DeviceId = wire[..16]
            .try_into()
            .map_err(|_| Error::Malformed("export"))?;
        let snapshot_id: [u8; 16] = wire[16..32]
            .try_into()
            .map_err(|_| Error::Malformed("export"))?;
        if snapshot_id == [0; 16] {
            return Err(Error::Malformed("export snapshot id"));
        }
        let olk = Olk::derive(&vk, &vault_id, epoch);
        let padded = open(
            Kind::Snapshot,
            &olk,
            epoch,
            &wire[PREFIX_LEN..],
            &aad::snapshot(&vault_id, &author, &snapshot_id),
        )?;
        let signed = padding::unpad(&padded, PAD_FLOOR)?;
        let split = signed
            .len()
            .checked_sub(ED25519_SIG_LEN)
            .ok_or(Error::Malformed("export"))?;
        let (body_bytes, sig) = signed.split_at(split);
        let sig: [u8; ED25519_SIG_LEN] = sig.try_into().map_err(|_| Error::Malformed("export"))?;

        let (export, fpk) =
            decode_body(body_bytes, &vault_id, epoch, &author, &snapshot_id, &anchor)?;
        let engine = Engine::join(vault_id, anchor, keys, vk, epoch, &export, now_ms)?;
        let dpk = engine
            .registry()
            .is_active(&author)
            .then(|| engine.registry().dpk(&author))
            .flatten()
            .ok_or(Error::Malformed("export signature"))?;
        verify_strict(&dpk, &sig_message(body_bytes), &sig)
            .map_err(|_| Error::Malformed("export signature"))?;
        Ok((engine, fpk))
    }
}

fn decode_body(
    bytes: &[u8],
    vault_id: &VaultId,
    epoch: u32,
    author: &DeviceId,
    snapshot_id: &[u8; 16],
    anchor: &Anchor,
) -> Result<(Export, Option<Vec<u8>>), Error> {
    let mut v = Zeroizing::new(keylet_cbor::decode(bytes)?);
    if keylet_cbor::encode(&v) != bytes {
        v.zeroize();
        return Err(Error::Malformed("export"));
    }
    // Keys 0..=11 always; 12 (APK) and 13 (FPK, ADR 0013 Phase 4b) each optional, in order,
    // nothing else (canonical CBOR sorts the keys, so the order check is the uniqueness check).
    let pairs = codec::pairs(&v)?;
    let mut f: Vec<&Value> = Vec::with_capacity(12);
    let (mut apk_v, mut fpk_v) = (None, None);
    for (i, (k, x)) in pairs.iter().enumerate() {
        match (i, codec::int(k)?) {
            (i, k) if i < 12 && k == i as u64 => f.push(x),
            (12 | 13, 12) if apk_v.is_none() && fpk_v.is_none() => apk_v = Some(x),
            (12 | 13, 13) if fpk_v.is_none() => fpk_v = Some(x),
            _ => return Err(Error::Malformed("map keys")),
        }
    }
    if f.len() != 12 {
        return Err(Error::Malformed("map size"));
    }
    if codec::int(f[0])? != BODY_VERSION
        || codec::array::<16>(f[1])? != *vault_id
        || codec::int(f[2])? != u64::from(epoch)
        || codec::array::<16>(f[3])? != *author
        || codec::array::<16>(f[4])? != *snapshot_id
    {
        return Err(Error::Malformed("export header"));
    }
    codec::int(f[5])?;
    if codec::array::<16>(f[6])? != anchor.genesis_id
        || codec::array::<ED25519_PK_LEN>(f[7])? != anchor.genesis_dpk
    {
        return Err(Error::Malformed("export genesis"));
    }
    let admin_pk = apk_v.map(codec::array::<ED25519_PK_LEN>).transpose()?;
    let fpk = fpk_v
        .map(|x| match codec::bytes(x) {
            Ok(b) if b.len() == FRODO_PK_LEN => Ok(b.to_vec()),
            _ => Err(Error::Malformed("export fpk")),
        })
        .transpose()?;
    if admin_pk != anchor.admin_pk {
        return Err(Error::Malformed("export admin key"));
    }
    let base_vv = VersionVector::from_value(f[8])?;
    let mut base_items: Vec<ItemState> = Vec::new();
    for it in codec::items(f[9])? {
        let it = ItemState::from_value(it)?;
        if base_items
            .last()
            .is_some_and(|p| p.item_id() >= it.item_id())
        {
            return Err(Error::Malformed("export item order"));
        }
        base_items.push(it);
    }
    let records = codec::items(f[10])?
        .iter()
        .map(|r| codec::bytes(r).map(<[u8]>::to_vec))
        .collect::<Result<Vec<_>, _>>()?;
    let ring = KeyRing::from_value(vault_id, f[11])?;
    Ok((
        Export {
            base_vv,
            base_items,
            records,
            ring,
            anchor: *anchor,
        },
        fpk,
    ))
}
