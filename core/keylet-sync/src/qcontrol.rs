//! Control messages on a q-chain's mailbox (ADR 0013 step 3d): `LockAll` and `wiped`, the
//! ADR 0008 §2/§3 messages for devices that have crossed (V4: a crossed device ignores the old
//! chain's). They travel as [`crate::mailbox::QObject::Control`] entries of a v3 segment on the
//! chain's own mailbox.
//!
//! Wire form: `content ‖ HSig 0x02`, where `content` is the canonical CBOR map
//! - LockAll: `{0: 1, 1: vault_id, 2: chain_id, 3: sender, 4: hlc, 5: nonce[16]}`
//! - Wiped:   `{0: 2, 1: vault_id, 2: chain_id, 3: device_id, 4: hlc, 5: [wipe_author, wipe_seq]}`
//!
//! and the block is an 0x02 hybrid signature (Ed25519 under the sender's DPK, ML-DSA-65 under
//! its q-chain key) over `content` under the existing label `keylet/v2/ctl-sig` (no new label:
//! the type sits inside the signed content, and the `chain_id` binds the message to one chain).

use crate::qchain::{ChainId, HSIG_DEVICE_LEN, QSignerKeys};
use crate::{Error, codec, hlc::Hlc};
use keylet_cbor::Value;
use keylet_crypto::agility::{sig_label, sign_device_hybrid, verify_block_pq};
use keylet_crypto::{
    DeviceId, DeviceKeys, DevicePqKey, PolicyState, SigAlg, SigBlock, SigObject, VaultId,
};

/// Largest encoded q control message (content ≈ 120 B plus the 3 374-byte block).
pub const MAX_Q_CONTROL: usize = 4096;

/// What a q control message says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QControl {
    /// Lock every other member of the chain.
    LockAll {
        /// The vault.
        vault_id: VaultId,
        /// The chain.
        chain_id: ChainId,
        /// The device asking.
        sender: DeviceId,
        /// Its HLC when it asked.
        hlc: Hlc,
        /// Random, so two requests never encode alike.
        nonce: [u8; 16],
    },
    /// A removed member reports that it wiped itself.
    Wiped {
        /// The vault.
        vault_id: VaultId,
        /// The chain whose wipe it obeyed.
        chain_id: ChainId,
        /// The device that wiped.
        device_id: DeviceId,
        /// Its HLC when it wiped.
        hlc: Hlc,
        /// `(author, seq)` of the q `device_wipe` it obeyed.
        wipe: (DeviceId, u64),
    },
}

impl QControl {
    /// The device that signs it.
    pub fn signer(&self) -> DeviceId {
        match self {
            Self::LockAll { sender, .. } => *sender,
            Self::Wiped { device_id, .. } => *device_id,
        }
    }

    /// The chain it is bound to.
    pub fn chain_id(&self) -> &ChainId {
        match self {
            Self::LockAll { chain_id, .. } | Self::Wiped { chain_id, .. } => chain_id,
        }
    }

    /// The vault.
    pub fn vault_id(&self) -> &VaultId {
        match self {
            Self::LockAll { vault_id, .. } | Self::Wiped { vault_id, .. } => vault_id,
        }
    }

    /// The sender's HLC.
    pub fn hlc(&self) -> Hlc {
        match self {
            Self::LockAll { hlc, .. } | Self::Wiped { hlc, .. } => *hlc,
        }
    }

    /// Canonical CBOR of the signed content.
    pub fn content(&self) -> Vec<u8> {
        let i = codec::int_value;
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        let (t, last) = match self {
            Self::LockAll { nonce, .. } => (1, b(nonce)),
            Self::Wiped { wipe, .. } => (2, Value::Array(vec![b(&wipe.0), i(wipe.1)])),
        };
        keylet_cbor::encode(&Value::Map(vec![
            (Value::Int(0), i(t)),
            (Value::Int(1), b(self.vault_id())),
            (Value::Int(2), b(self.chain_id())),
            (Value::Int(3), b(&self.signer())),
            (Value::Int(4), i(self.hlc().0)),
            (Value::Int(5), last),
        ]))
    }

    /// Signs it with the sender's device keys and q-chain key: `content ‖ HSig 0x02`.
    pub fn sign(&self, keys: &DeviceKeys, pq: &DevicePqKey) -> Result<Vec<u8>, Error> {
        let mut out = self.content();
        let block = sign_device_hybrid(sig_label::CONTROL, &out, keys, pq)?;
        out.extend_from_slice(&block.to_bytes());
        Ok(out)
    }
}

/// A decoded q control message whose signature is not yet checked.
#[derive(Clone, Debug)]
pub struct SignedQControl {
    /// The message.
    pub msg: QControl,
    content: Vec<u8>,
    block: SigBlock,
}

impl SignedQControl {
    /// Strict decode: canonical content, an 0x02 block, nothing else.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bad = || Error::Malformed("q control");
        if bytes.len() > MAX_Q_CONTROL {
            return Err(bad());
        }
        let at = bytes.len().checked_sub(HSIG_DEVICE_LEN).ok_or_else(bad)?;
        let (content, blk) = bytes.split_at(at);
        let block = SigBlock::parse(blk)?;
        if block.alg() != SigAlg::Ed25519MlDsa65 {
            return Err(bad());
        }
        let v = keylet_cbor::decode(content)?;
        if keylet_cbor::encode(&v) != content {
            return Err(bad());
        }
        let f = codec::exact_map(&v, 6)?;
        let vault_id = codec::array(f[1])?;
        let chain_id = codec::array(f[2])?;
        let signer = codec::array(f[3])?;
        let hlc = Hlc(codec::int(f[4])?);
        let msg = match codec::int(f[0])? {
            1 => QControl::LockAll {
                vault_id,
                chain_id,
                sender: signer,
                hlc,
                nonce: codec::array(f[5])?,
            },
            2 => {
                let [a, s] = codec::items(f[5])? else {
                    return Err(bad());
                };
                QControl::Wiped {
                    vault_id,
                    chain_id,
                    device_id: signer,
                    hlc,
                    wipe: (codec::array(a)?, codec::int(s)?),
                }
            }
            _ => return Err(bad()),
        };
        Ok(Self {
            msg,
            content: content.to_vec(),
            block,
        })
    }

    /// True if `signer`'s q-chain keys signed it (both halves).
    pub fn verify(&self, signer: &QSignerKeys) -> bool {
        verify_block_pq(
            SigObject::Control,
            PolicyState::PqRequired,
            sig_label::CONTROL,
            &self.content,
            &signer.dpk,
            Some(&*signer.mldsa),
            &self.block,
        )
        .is_ok()
    }
}
