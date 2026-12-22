//! The §4 envelope: `"TK" ‖ version ‖ kind ‖ suite ‖ u32 epoch ‖ nonce[24] ‖ ct`.

use crate::{AeadKey, DeviceId, Error, ItemId, VaultId};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use zeroize::Zeroizing;

const MAGIC: [u8; 2] = *b"TK";
const VERSION: u8 = 0x01;
const SUITE: u8 = 0x01;
const HEADER_LEN: usize = 9;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Envelope kinds (CRYPTO §4 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Item payload, key `IK`.
    ItemPayload = 0x01,
    /// Wrapped item key, key `KWK`.
    ItemKey = 0x02,
    /// Op-log entry, key `OLK`.
    OpLog = 0x03,
    /// Snapshot, key `OLK`.
    Snapshot = 0x04,
    /// Local password wrap of VK, key `LUK`.
    LocalPasswordWrap = 0x05,
    /// Device metadata, key `MK`.
    DeviceMeta = 0x06,
    /// `.keylet` export, key `EK`.
    Export = 0x07,
    /// Attachment chunk.
    Attachment = 0x08,
    /// Keylet Sync mailbox segment, key `OLK` (ADR 0003 §14).
    MailboxSegment = 0x09,
    /// Admin-key wrap, key `AWK`.
    AdminWrap = 0x0A,
    /// Local-only record (never synced), key `LRK` (CRYPTO §5.7).
    LocalRecord = 0x0B,
    /// Clean-cutover invite wrap of `ASKq ‖ VKq`, key `IWK` (password-derived; ADR 0013 V8).
    QInviteWrap = 0x0C,
}

impl Kind {
    fn from_u8(b: u8) -> Result<Self, Error> {
        Ok(match b {
            0x01 => Self::ItemPayload,
            0x02 => Self::ItemKey,
            0x03 => Self::OpLog,
            0x04 => Self::Snapshot,
            0x05 => Self::LocalPasswordWrap,
            0x06 => Self::DeviceMeta,
            0x07 => Self::Export,
            0x08 => Self::Attachment,
            0x09 => Self::MailboxSegment,
            0x0A => Self::AdminWrap,
            0x0B => Self::LocalRecord,
            0x0C => Self::QInviteWrap,
            other => return Err(Error::UnknownKind(other)),
        })
    }
}

/// Builders for the per-kind `ctx_aad` (CRYPTO §4 table).
pub mod aad {
    use super::{DeviceId, ItemId, VaultId};

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }
    /// Kind 0x01: `"keylet/v1/item" ‖ vault_id ‖ item_id`.
    pub fn item(vault_id: &VaultId, item_id: &ItemId) -> Vec<u8> {
        cat(&[b"keylet/v1/item", vault_id, item_id])
    }
    /// Kind 0x02: `"keylet/v1/ik" ‖ vault_id ‖ item_id`.
    pub fn item_key(vault_id: &VaultId, item_id: &ItemId) -> Vec<u8> {
        cat(&[b"keylet/v1/ik", vault_id, item_id])
    }
    /// Kind 0x03: `"keylet/v1/op" ‖ vault_id ‖ device_id ‖ u64(seq)`.
    pub fn op(vault_id: &VaultId, device_id: &DeviceId, seq: u64) -> Vec<u8> {
        cat(&[b"keylet/v1/op", vault_id, device_id, &seq.to_be_bytes()])
    }
    /// Kind 0x04: `"keylet/v1/snap" ‖ vault_id ‖ device_id ‖ snapshot_id`.
    pub fn snapshot(vault_id: &VaultId, device_id: &DeviceId, snapshot_id: &[u8; 16]) -> Vec<u8> {
        cat(&[b"keylet/v1/snap", vault_id, device_id, snapshot_id])
    }
    /// Kind 0x05: `"keylet/v1/lw-pw" ‖ vault_id ‖ device_id`.
    pub fn local_pw_wrap(vault_id: &VaultId, device_id: &DeviceId) -> Vec<u8> {
        cat(&[b"keylet/v1/lw-pw", vault_id, device_id])
    }
    /// Kind 0x0A: `"keylet/v1/admin-wrap" ‖ vault_id ‖ device_id`.
    pub fn admin_wrap(vault_id: &VaultId, device_id: &DeviceId) -> Vec<u8> {
        cat(&[b"keylet/v1/admin-wrap", vault_id, device_id])
    }
    /// Kind 0x0C and Sealed kind 0x18 (ADR 0013 review fix V8):
    /// `"keylet/v1/q-invite" ‖ chain_id[32] ‖ invitee device_id ‖ DKPK[1216]`.
    pub fn q_invite(chain_id: &[u8; 32], device_id: &DeviceId, dkpk: &[u8]) -> Vec<u8> {
        cat(&[b"keylet/v1/q-invite", chain_id, device_id, dkpk])
    }
    /// Kind 0x0A for the clean cutover's admin key ASKq:
    /// `"keylet/v3/admin-wrap-q" ‖ vault_id ‖ chain_id ‖ device_id`.
    pub fn admin_wrap_q(vault_id: &VaultId, chain_id: &[u8; 32], device_id: &DeviceId) -> Vec<u8> {
        cat(&[b"keylet/v3/admin-wrap-q", vault_id, chain_id, device_id])
    }
    /// Kind 0x0B: `"keylet/v1/local" ‖ vault_id ‖ name`.
    pub fn local_record(vault_id: &VaultId, name: &[u8]) -> Vec<u8> {
        cat(&[b"keylet/v1/local", vault_id, name])
    }
    /// Kind 0x06: `"keylet/v1/meta" ‖ vault_id ‖ device_id`.
    pub fn device_meta(vault_id: &VaultId, device_id: &DeviceId) -> Vec<u8> {
        cat(&[b"keylet/v1/meta", vault_id, device_id])
    }
    /// Kind 0x07: `"keylet/v1/export" ‖ export_id`.
    pub fn export(export_id: &[u8; 16]) -> Vec<u8> {
        cat(&[b"keylet/v1/export", export_id])
    }
    /// Sealed kind 0x10: `"keylet/v1/vk-delivery" ‖ vault_id ‖ recipient ‖ author ‖ u64(seq)`.
    pub fn vk_delivery(
        vault_id: &VaultId,
        recipient: &DeviceId,
        author: &DeviceId,
        seq: u64,
    ) -> Vec<u8> {
        cat(&[
            b"keylet/v1/vk-delivery",
            vault_id,
            recipient,
            author,
            &seq.to_be_bytes(),
        ])
    }
    /// Sealed kind 0x10 on a q-chain (ADR 0013 QK2): `"keylet/v3/q-vk-delivery" ‖ chain_id ‖
    /// recipient ‖ author ‖ u64(seq)`.
    pub fn q_vk_delivery(
        chain_id: &[u8; 32],
        recipient: &DeviceId,
        author: &DeviceId,
        seq: u64,
    ) -> Vec<u8> {
        cat(&[
            b"keylet/v3/q-vk-delivery",
            chain_id,
            recipient,
            author,
            &seq.to_be_bytes(),
        ])
    }
    /// Sealed kind 0x11 on a q-chain (ADR 0013 build note 3e-4, a q `password_change`):
    /// `"keylet/v3/q-pw-delivery" ‖ chain_id ‖ recipient ‖ author ‖ u64(seq)`.
    pub fn q_pw_delivery(
        chain_id: &[u8; 32],
        recipient: &DeviceId,
        author: &DeviceId,
        seq: u64,
    ) -> Vec<u8> {
        cat(&[
            b"keylet/v3/q-pw-delivery",
            chain_id,
            recipient,
            author,
            &seq.to_be_bytes(),
        ])
    }
    /// Kind 0x09: `"keylet/v1/mb-seg" ‖ vault_id ‖ u32(epoch)`.
    pub fn mailbox_segment(vault_id: &VaultId, epoch: u32) -> Vec<u8> {
        cat(&[b"keylet/v1/mb-seg", vault_id, &epoch.to_be_bytes()])
    }
    /// Kind 0x08: `"keylet/v1/att" ‖ vault_id ‖ item_id ‖ att_id ‖ u32(chunk)`.
    pub fn attachment(
        vault_id: &VaultId,
        item_id: &ItemId,
        att_id: &[u8; 16],
        chunk: u32,
    ) -> Vec<u8> {
        cat(&[
            b"keylet/v1/att",
            vault_id,
            item_id,
            att_id,
            &chunk.to_be_bytes(),
        ])
    }
}

fn header(kind: Kind, epoch: u32) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..2].copy_from_slice(&MAGIC);
    h[2] = VERSION;
    h[3] = kind as u8;
    h[4] = SUITE;
    h[5..].copy_from_slice(&epoch.to_be_bytes());
    h
}

fn aad_for(header: &[u8], ctx_aad: &[u8]) -> Vec<u8> {
    [header, ctx_aad].concat()
}

/// Seals `plaintext` into an envelope with a fresh random nonce.
pub fn seal(
    kind: Kind,
    key: &impl AeadKey,
    epoch: u32,
    plaintext: &[u8],
    ctx_aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let nonce = crate::random_bytes::<NONCE_LEN>()?;
    seal_inner(kind, key, epoch, plaintext, ctx_aad, nonce)
}

/// Like [`seal`] but with a caller-chosen nonce. Test vectors only: reusing a nonce breaks AEAD.
#[cfg(any(test, feature = "test-vectors"))]
pub fn seal_with_nonce(
    kind: Kind,
    key: &impl AeadKey,
    epoch: u32,
    plaintext: &[u8],
    ctx_aad: &[u8],
    nonce: [u8; 24],
) -> Result<Vec<u8>, Error> {
    seal_inner(kind, key, epoch, plaintext, ctx_aad, nonce)
}

fn seal_inner(
    kind: Kind,
    key: &impl AeadKey,
    epoch: u32,
    plaintext: &[u8],
    ctx_aad: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, Error> {
    let h = header(kind, epoch);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
    buf.extend_from_slice(plaintext);
    cipher
        .encrypt_in_place(&XNonce::from(nonce), &aad_for(&h, ctx_aad), &mut *buf)
        .map_err(|_| Error::Encrypt)?;
    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + buf.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Parses and checks the 9-byte header, returning `(kind, epoch)`. Does not authenticate.
pub fn peek_header(bytes: &[u8]) -> Result<(Kind, u32), Error> {
    if bytes.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::Truncated);
    }
    if bytes[..2] != MAGIC {
        return Err(Error::BadMagic);
    }
    if bytes[2] != VERSION {
        return Err(Error::UnsupportedVersion(bytes[2]));
    }
    if bytes[4] != SUITE {
        return Err(Error::UnsupportedSuite(bytes[4]));
    }
    let kind = Kind::from_u8(bytes[3])?;
    let epoch = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
    Ok((kind, epoch))
}

/// Opens an envelope, checking kind and epoch before decrypting.
pub fn open(
    expected_kind: Kind,
    key: &impl AeadKey,
    expected_epoch: u32,
    bytes: &[u8],
    ctx_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (kind, epoch) = peek_header(bytes)?;
    if kind != expected_kind {
        return Err(Error::WrongKind);
    }
    if epoch != expected_epoch {
        return Err(Error::WrongEpoch {
            expected: expected_epoch,
            found: epoch,
        });
    }
    let (h, rest) = bytes.split_at(HEADER_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(nonce);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let mut buf = Zeroizing::new(ct.to_vec());
    cipher
        .decrypt_in_place(&XNonce::from(nonce_arr), &aad_for(h, ctx_aad), &mut *buf)
        .map_err(|_| Error::Decrypt)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ItemKey;

    #[test]
    fn xchacha20poly1305_draft_irtf_cfrg_xchacha_a31() {
        let key: Vec<u8> = (0x80..=0x9f).collect();
        let nonce: Vec<u8> = (0x40..=0x57).collect();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expect = hex::decode(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49"
        ))
        .unwrap();
        let cipher = XChaCha20Poly1305::new(key.as_slice().try_into().unwrap());
        let mut buf = pt.to_vec();
        cipher
            .encrypt_in_place(
                &XNonce::from(<[u8; 24]>::try_from(nonce.as_slice()).unwrap()),
                &aad,
                &mut buf,
            )
            .unwrap();
        assert_eq!(buf, expect);
    }

    fn key() -> ItemKey {
        ItemKey::from_bytes([7; 32])
    }

    #[test]
    fn roundtrip_and_layout() {
        let e = seal(Kind::ItemPayload, &key(), 3, b"hello", b"ctx").unwrap();
        assert_eq!(&e[..9], &[b'T', b'K', 1, 1, 1, 0, 0, 0, 3]);
        assert_eq!(e.len(), 9 + 24 + 5 + 16);
        let pt = open(Kind::ItemPayload, &key(), 3, &e, b"ctx").unwrap();
        assert_eq!(&**pt, b"hello");
    }

    #[test]
    fn rejects_wrong_everything() {
        let e = seal(Kind::ItemPayload, &key(), 3, b"hello", b"ctx").unwrap();
        let k = key();
        assert_eq!(
            open(Kind::ItemKey, &k, 3, &e, b"ctx"),
            Err(Error::WrongKind)
        );
        assert_eq!(
            open(Kind::ItemPayload, &k, 4, &e, b"ctx"),
            Err(Error::WrongEpoch {
                expected: 4,
                found: 3
            })
        );
        assert_eq!(
            open(Kind::ItemPayload, &k, 3, &e, b"other"),
            Err(Error::Decrypt)
        );
        let other = ItemKey::from_bytes([8; 32]);
        assert_eq!(
            open(Kind::ItemPayload, &other, 3, &e, b"ctx"),
            Err(Error::Decrypt)
        );
        for (i, want) in [
            (0, Error::BadMagic),
            (2, Error::UnsupportedVersion(9)),
            (4, Error::UnsupportedSuite(9)),
            (3, Error::UnknownKind(0x77)),
        ] {
            let mut bad = e.clone();
            bad[i] = match i {
                0 => b'X',
                3 => 0x77,
                _ => 9,
            };
            assert_eq!(open(Kind::ItemPayload, &k, 3, &bad, b"ctx"), Err(want));
        }
        assert_eq!(
            open(Kind::ItemPayload, &k, 3, &e[..48], b"ctx"),
            Err(Error::Truncated)
        );
        assert_eq!(
            open(Kind::ItemPayload, &k, 3, &[], b"ctx"),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn any_flipped_byte_fails_without_panic() {
        let e = seal(Kind::ItemKey, &key(), 0, b"0123456789", b"c").unwrap();
        for i in 0..e.len() {
            let mut bad = e.clone();
            bad[i] ^= 1;
            assert!(open(Kind::ItemKey, &key(), 0, &bad, b"c").is_err());
        }
        for n in 0..e.len() {
            assert!(open(Kind::ItemKey, &key(), 0, &e[..n], b"c").is_err());
        }
    }

    #[test]
    fn aad_layouts() {
        let (v, d, i) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        assert_eq!(aad::item(&v, &i), [&b"keylet/v1/item"[..], &v, &i].concat());
        assert_eq!(
            aad::op(&v, &d, 5)[aad::op(&v, &d, 5).len() - 8..],
            5u64.to_be_bytes()
        );
        assert_eq!(aad::attachment(&v, &i, &d, 9).len(), 13 + 16 * 3 + 4);
    }

    #[test]
    fn local_record_is_bound_to_vault_and_name() {
        let (v, other_v) = ([1u8; 16], [2u8; 16]);
        let k = crate::Lrk::from_bytes([5; 32]);
        let e = seal(
            Kind::LocalRecord,
            &k,
            2,
            b"secret",
            &aad::local_record(&v, b"generator_history"),
        )
        .unwrap();
        assert_eq!(e[3], 0x0B);
        assert_eq!(peek_header(&e).unwrap(), (Kind::LocalRecord, 2));
        let open_as = |vault: &VaultId, name: &[u8]| {
            open(
                Kind::LocalRecord,
                &k,
                2,
                &e,
                &aad::local_record(vault, name),
            )
        };
        assert_eq!(&**open_as(&v, b"generator_history").unwrap(), b"secret");
        assert_eq!(open_as(&other_v, b"generator_history"), Err(Error::Decrypt));
        assert_eq!(open_as(&v, b"other"), Err(Error::Decrypt));
        // An item payload key must not open a local record, whatever the context.
        assert_eq!(
            open(
                Kind::ItemPayload,
                &k,
                2,
                &e,
                &aad::local_record(&v, b"generator_history")
            ),
            Err(Error::WrongKind)
        );
    }
}
