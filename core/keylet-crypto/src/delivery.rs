//! VK commitments and VK deliveries (ADR 0003 §12).

use crate::{
    Error, SealedKind, VaultId, VaultKey, XWingKeyPair, XWingPublicKey, open_sealed, seal_to,
};
use hmac::{Hmac, Mac, digest::KeyInit};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Most keys one delivery may carry.
pub const MAX_DELIVERY_KEYS: usize = 4096;
const ENTRY_LEN: usize = 4 + 32;

/// `HMAC-SHA256(key = VK, "keylet/v1/vk-commit" ‖ vault_id ‖ u32(epoch))`: names a key without
/// revealing it.
pub fn vk_commit(vk: &VaultKey, vault_id: &VaultId, epoch: u32) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(vk.expose()).expect("hmac key length");
    mac.update(b"keylet/v1/vk-commit");
    mac.update(vault_id);
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// `HMAC-SHA256(key = VKq, "keylet/v3/q-vk-commit" ‖ vault_id ‖ chain_id ‖ u32(epoch))`: names a
/// q-chain key without revealing it (ADR 0013 "New-chain VK rotation on removal", QK1).
pub fn q_vk_commit(vk: &VaultKey, vault_id: &VaultId, chain_id: &[u8; 32], epoch: u32) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(vk.expose()).expect("hmac key length");
    mac.update(b"keylet/v3/q-vk-commit");
    mac.update(vault_id);
    mac.update(chain_id);
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// Seals `(epoch, VK)` entries to a device's DKPK as a `VkDelivery` box. `ctx_aad` comes from
/// [`crate::aad::vk_delivery`].
pub fn seal_vk_delivery(
    pk: &XWingPublicKey,
    entries: &[(u32, &VaultKey)],
    ctx_aad: &[u8],
) -> Result<Vec<u8>, Error> {
    if entries.is_empty() || entries.len() > MAX_DELIVERY_KEYS {
        return Err(Error::Malformed);
    }
    let mut pt = Zeroizing::new(Vec::with_capacity(entries.len() * ENTRY_LEN));
    for (epoch, vk) in entries {
        pt.extend_from_slice(&epoch.to_be_bytes());
        pt.extend_from_slice(vk.expose());
    }
    seal_to(SealedKind::VkDelivery, pk, &pt, ctx_aad)
}

/// Opens a `VkDelivery` box, keeping the entry order.
pub fn open_vk_delivery(
    kp: &XWingKeyPair,
    sealed: &[u8],
    ctx_aad: &[u8],
) -> Result<Vec<(u32, VaultKey)>, Error> {
    let pt = open_sealed(SealedKind::VkDelivery, kp, sealed, ctx_aad)?;
    if pt.is_empty() || pt.len() % ENTRY_LEN != 0 || pt.len() / ENTRY_LEN > MAX_DELIVERY_KEYS {
        return Err(Error::Malformed);
    }
    let (entries, _) = pt.as_chunks::<ENTRY_LEN>();
    Ok(entries
        .iter()
        .map(|c| {
            let epoch = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            let mut k = [0u8; 32];
            k.copy_from_slice(&c[4..]);
            let vk = VaultKey::from_bytes(k);
            zeroize::Zeroize::zeroize(&mut k);
            (epoch, vk)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aad;

    fn kp(b: u8) -> XWingKeyPair {
        XWingKeyPair::from_seed(&[b; 32])
    }
    fn vk(b: u8) -> VaultKey {
        VaultKey::from_bytes([b; 32])
    }
    const V: VaultId = [7; 16];

    #[test]
    fn q_commit_and_delivery_ctx_are_bound_and_separate() {
        let c = [3u8; 32];
        let a = q_vk_commit(&vk(1), &V, &c, 1);
        assert_eq!(a, q_vk_commit(&vk(1), &V, &c, 1));
        assert_ne!(a, q_vk_commit(&vk(1), &V, &c, 2));
        assert_ne!(a, q_vk_commit(&vk(1), &V, &[4; 32], 1));
        assert_ne!(a, q_vk_commit(&vk(2), &V, &c, 1));
        assert_ne!(a, q_vk_commit(&vk(1), &[8; 16], &c, 1));
        assert_ne!(
            a,
            vk_commit(&vk(1), &V, 1),
            "separate from the old chain's commit"
        );
        let ctx = aad::q_vk_delivery(&c, &[1; 16], &[2; 16], 9);
        assert_ne!(ctx, aad::vk_delivery(&V, &[1; 16], &[2; 16], 9));
        let k = kp(1);
        let s = seal_vk_delivery(k.public(), &[(1, &vk(5))], &ctx).unwrap();
        assert_eq!(open_vk_delivery(&k, &s, &ctx).unwrap()[0].0, 1);
        for other in [
            aad::q_vk_delivery(&[4; 32], &[1; 16], &[2; 16], 9),
            aad::q_vk_delivery(&c, &[5; 16], &[2; 16], 9),
            aad::q_vk_delivery(&c, &[1; 16], &[5; 16], 9),
            aad::q_vk_delivery(&c, &[1; 16], &[2; 16], 10),
        ] {
            assert_eq!(
                open_vk_delivery(&k, &s, &other).unwrap_err(),
                Error::Decrypt
            );
        }
    }

    #[test]
    fn roundtrip_one_and_three() {
        let k = kp(1);
        let ctx = aad::vk_delivery(&V, &[1; 16], &[2; 16], 9);
        let (a, b, c) = (vk(1), vk(2), vk(3));
        let s = seal_vk_delivery(k.public(), &[(5, &a)], &ctx).unwrap();
        let o = open_vk_delivery(&k, &s, &ctx).unwrap();
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].0, 5);
        assert_eq!(o[0].1.expose(), a.expose());
        let s = seal_vk_delivery(k.public(), &[(9, &c), (0, &a), (4, &b)], &ctx).unwrap();
        let o = open_vk_delivery(&k, &s, &ctx).unwrap();
        let eps: Vec<u32> = o.iter().map(|e| e.0).collect();
        assert_eq!(eps, [9, 0, 4]);
        assert_eq!(o[0].1.expose(), c.expose());
        assert_eq!(o[2].1.expose(), b.expose());
    }

    #[test]
    fn wrong_recipient_ctx_kind() {
        let k = kp(1);
        let ctx = aad::vk_delivery(&V, &[1; 16], &[2; 16], 9);
        let a = vk(1);
        let s = seal_vk_delivery(k.public(), &[(1, &a)], &ctx).unwrap();
        assert_eq!(
            open_vk_delivery(&kp(2), &s, &ctx).unwrap_err(),
            Error::Decrypt
        );
        let other = aad::vk_delivery(&V, &[1; 16], &[2; 16], 10);
        assert_eq!(
            open_vk_delivery(&k, &s, &other).unwrap_err(),
            Error::Decrypt
        );
        let r = seal_to(SealedKind::RecoveryVk, k.public(), &[0; 36], &ctx).unwrap();
        assert_eq!(
            open_vk_delivery(&k, &r, &ctx).unwrap_err(),
            Error::WrongKind
        );
    }

    #[test]
    fn bad_plaintext_lengths_and_counts() {
        let k = kp(1);
        for n in [0usize, 35, 37, 72 + 1] {
            let s = seal_to(SealedKind::VkDelivery, k.public(), &vec![0u8; n], b"c").unwrap();
            assert_eq!(
                open_vk_delivery(&k, &s, b"c").unwrap_err(),
                Error::Malformed,
                "{n}"
            );
        }
        let big = vec![0u8; (MAX_DELIVERY_KEYS + 1) * 36];
        let s = seal_to(SealedKind::VkDelivery, k.public(), &big, b"c").unwrap();
        assert_eq!(
            open_vk_delivery(&k, &s, b"c").unwrap_err(),
            Error::Malformed
        );
        assert_eq!(
            seal_vk_delivery(k.public(), &[], b"c").unwrap_err(),
            Error::Malformed
        );
        let a = vk(1);
        let many = vec![(0u32, &a); MAX_DELIVERY_KEYS + 1];
        assert_eq!(
            seal_vk_delivery(k.public(), &many, b"c").unwrap_err(),
            Error::Malformed
        );
    }

    #[test]
    fn commit_matches_hmac_and_separates() {
        let a = vk(1);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[1u8; 32]).unwrap();
        mac.update(&[b"keylet/v1/vk-commit".as_slice(), &V, &3u32.to_be_bytes()].concat());
        let expect: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(vk_commit(&a, &V, 3), expect);
        assert_ne!(vk_commit(&a, &V, 4), expect);
        assert_ne!(vk_commit(&a, &[8; 16], 3), expect);
        assert_ne!(vk_commit(&vk(2), &V, 3), expect);
    }
}
