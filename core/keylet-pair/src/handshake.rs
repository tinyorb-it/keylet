//! The pairing handshake, pairing protocol v2 (ADR 0003 section 9, ADR 0013 section 4.1), as a
//! sans-IO state machine.
//!
//! Roles: the **scanner** is CPace initiator A, the **displayer** is responder B. Separately, one
//! side is the **sponsor** (already in the vault) and the other the **joiner**; either role can be
//! either. The caller moves bytes (BLE frames, LAN datagrams) between the two machines:
//!
//! ```text
//! A (scanner)                                      B (displayer)
//! Handshake::scanner(..) -> msg1  ------------->  Handshake::displayer(..)
//!                                                  handle(msg1)   -> [msg2]
//! handle(msg2)   -> [msg3]        <-------------
//!                                 ------------->  handle(msg3)   -> [commit]
//! handle(commit) -> [helloA]      <-------------
//!                                 ------------->  handle(helloA) -> [helloB]
//! handle(helloB) -> []            <-------------
//! both: sas() is Some  -> show emoji
//! joiner: send_record(record) -> frame  ----------> sponsor: handle(frame) -> []
//! sponsor (after "They match"): confirm(welcome) -> frame ----> joiner: handle(frame)
//! joiner: confirm_joiner() ("They match"); Paired once it has both
//! ```
//!
//! Wire formats: `msg1 = 0x01 ‖ sid[16] ‖ Ya[32]`, `msg2 = 0x02 ‖ Yb[32] ‖ tagB[32]`,
//! `msg3 = 0x03 ‖ tagA[32]`; every later frame is a raw XChaCha20-Poly1305 channel ciphertext.
//! The displayer's first channel frame is `commit = SHA-256("keylet/v2/pair/hello-commit" ‖ helloB)`,
//! sent before it has seen helloA (review fix B2): the side that speaks last is bound before it
//! sees the other Hello, so a man in the middle who knows the code cannot grind the emoji.
//! The joiner record and the Welcome are Sealed boxes (kinds 0x17 and 0x16) to the peer's X-Wing
//! key from its Hello, inside the channel, so a recorder must break CPace **and** X-Wing.
//!
//! There is no v1 mode. A peer Hello without version 2 (key 6) or without the nonce (key 8)
//! aborts with [`PairError::PeerOutdated`] ("Update Keylet on the other device first"), and no
//! input, flag or field can make this machine send or accept an unsealed Welcome.
//!
//! Any error aborts the machine for good ([`State::Aborted`]): every later input is rejected and
//! all secrets are wiped. A code therefore gets exactly one guess. Operating-mode misuse
//! ([`PairError::NotSponsor`], [`PairError::WrongState`] from [`Handshake::confirm`]) does not abort.

use crate::cpace::{self, CpaceError};
use crate::emoji::{SAS_EMOJI, SasEmoji};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use keylet_cbor::Value;
use keylet_crypto::{
    DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, SealedKind, XWING_PK_LEN, XWingPublicKey,
    open_sealed, seal_to, verify_strict,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The pairing protocol version this crate speaks (Hello key 6). There is no other.
pub const PAIRING_VERSION: u8 = 2;
/// Length of the per-Hello random nonce (Hello key 8).
pub const HELLO_NONCE_LEN: usize = 32;

const CI: &[u8] = b"\x16keylet/v1/pair/scanner\x18keylet/v1/pair/displayer";
const SID_LEN: usize = 16;
const TAG_LEN: usize = 32;
const COMMIT_LEN: usize = 32;
const MSG1_LEN: usize = 1 + SID_LEN + cpace::POINT_LEN;
const MSG2_LEN: usize = 1 + cpace::POINT_LEN + TAG_LEN;
const MSG3_LEN: usize = 1 + TAG_LEN;
const AAD_PREFIX: &[u8] = b"keylet/v1/pair";
const HELLO_DST: &[u8] = b"keylet/v2/pair/hello";
const COMMIT_DST: &[u8] = b"keylet/v2/pair/hello-commit";
const SAS_LABEL: &[u8] = b"keylet/v2/pair/sas";
const WELCOME_AAD: &[u8] = b"keylet/v2/welcome";
const RECORD_AAD: &[u8] = b"keylet/v2/joiner-record";
const MAX_PLATFORM_LEN: usize = 64;

/// Which end of the CPace exchange this machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Reads the code; CPace initiator A.
    Scanner,
    /// Shows the code; CPace responder B.
    Displayer,
}

/// Coarse progress, for the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Key exchange, confirmation or Hello exchange still running.
    InProgress,
    /// Hello exchange done: show [`Handshake::sas`]. The joiner sends its record
    /// ([`Handshake::send_record`]); the sponsor then calls [`Handshake::confirm`]; the joiner
    /// calls [`Handshake::confirm_joiner`] and receives the Welcome, in either order.
    SasReady,
    /// Finished: the sponsor sent the Welcome, or the joiner received it and confirmed the SAS.
    Paired,
    /// Terminal failure.
    Aborted,
}

/// Why the handshake failed or a call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PairError {
    /// The machine already aborted.
    #[error("pairing aborted")]
    Aborted,
    /// A message with the wrong length or type byte.
    #[error("malformed pairing message")]
    Malformed,
    /// A message arrived that this state does not accept.
    #[error("unexpected pairing message")]
    OutOfOrder,
    /// CPace failure (invalid or identity element).
    #[error("key exchange failed: {0}")]
    Cpace(#[from] CpaceError),
    /// Key confirmation failed: wrong code or an active attacker.
    #[error("key confirmation failed")]
    BadConfirmation,
    /// A channel frame did not authenticate (tampered, replayed, reordered).
    #[error("channel decryption failed")]
    Decrypt,
    /// A Hello was malformed (including an invalid X-Wing key).
    #[error("malformed hello")]
    BadHello,
    /// The peer speaks an older pairing protocol (its Hello has no version 2 or no nonce).
    #[error("Update Keylet on the other device first.")]
    PeerOutdated,
    /// The peer speaks a newer pairing protocol than this device.
    #[error("Update Keylet on this device first.")]
    PeerNewer,
    /// The displayer's Hello does not match the commitment it sent before seeing ours.
    #[error("hello does not match its commitment")]
    BadCommit,
    /// A sealed Welcome or joiner record did not open (or could not be sealed).
    #[error("sealed pairing frame failed")]
    Sealed,
    /// Both devices claim the same role (both sponsor or both joiner).
    #[error("both devices claim the same pairing role")]
    RoleMismatch,
    /// A Hello signature did not verify.
    #[error("bad hello signature")]
    BadSignature,
    /// Only the sponsor can send the Welcome.
    #[error("not the sponsor")]
    NotSponsor,
    /// Only the joiner has a joiner confirmation or a record to send.
    #[error("not the joiner")]
    NotJoiner,
    /// The call does not fit the current state (not an abort).
    #[error("wrong state for this call")]
    WrongState,
    /// The OS random number generator failed.
    #[error("random number generator failure")]
    Random,
}

/// The identity a device presents in its Hello:
/// `{0: device_id, 1: DPK, 2: DKPK, 3: NPK, 4: platform, 5: role, 6: version (2), 8: nonce[32]}`
/// (role: 0 = joiner, 1 = sponsor; key 7 is reserved and absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloFields {
    /// Device id (16 bytes).
    pub device_id: [u8; 16],
    /// Ed25519 device signing public key.
    pub dpk: [u8; ED25519_PK_LEN],
    /// X-Wing device key-agreement public key (1216 bytes).
    pub dkpk: Vec<u8>,
    /// Ed25519 network (iroh) public key.
    pub npk: [u8; ED25519_PK_LEN],
    /// Free-text platform label such as `"macOS"` or `"iOS"` (at most 64 bytes).
    pub platform: String,
    /// Whether this device is the sponsor (CBOR field 5). Set by the handshake constructors from
    /// their `sponsor` argument, so callers cannot get it wrong; the peer checks it is the opposite.
    pub sponsor: bool,
    /// The Hello's fresh random nonce (CBOR field 8). The handshake draws a new one for every
    /// Hello it sends; whatever the caller puts here is overwritten.
    pub nonce: [u8; HELLO_NONCE_LEN],
}

/// The authenticated Hello of the other device, available once the exchange completed.
pub type PeerHello = HelloFields;

impl HelloFields {
    /// Fields for `keys` with the given device id and platform label.
    pub fn from_keys(keys: &DeviceKeys, device_id: [u8; 16], platform: &str) -> Self {
        Self {
            device_id,
            dpk: keys.dpk(),
            dkpk: keys.dkpk().as_bytes().to_vec(),
            npk: keys.npk(),
            platform: platform.to_owned(),
            sponsor: false,
            nonce: [0; HELLO_NONCE_LEN],
        }
    }

    fn to_cbor(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(vec![
            (Value::Int(0), Value::Bytes(self.device_id.to_vec())),
            (Value::Int(1), Value::Bytes(self.dpk.to_vec())),
            (Value::Int(2), Value::Bytes(self.dkpk.clone())),
            (Value::Int(3), Value::Bytes(self.npk.to_vec())),
            (Value::Int(4), Value::Text(self.platform.clone())),
            (Value::Int(5), Value::Int(i128::from(self.sponsor))),
            (Value::Int(6), Value::Int(i128::from(PAIRING_VERSION))),
            (Value::Int(8), Value::Bytes(self.nonce.to_vec())),
        ]))
    }

    /// Strict decode. The version is looked at first, so an older peer gets the "update the
    /// other device" answer instead of a generic failure. Nothing about it is optional: a Hello
    /// without key 6 = 2, or without the nonce, is refused.
    fn from_cbor(bytes: &[u8]) -> Result<Self, PairError> {
        let Ok(Value::Map(m)) = keylet_cbor::decode(bytes) else {
            return Err(PairError::BadHello);
        };
        let get = |k: i128| {
            m.iter()
                .find(|(key, _)| *key == Value::Int(k))
                .map(|(_, v)| v)
        };
        match get(6) {
            Some(Value::Int(v)) if *v == i128::from(PAIRING_VERSION) => {}
            Some(Value::Int(v)) if *v > i128::from(PAIRING_VERSION) => {
                return Err(PairError::PeerNewer);
            }
            Some(Value::Int(_)) | None => return Err(PairError::PeerOutdated),
            Some(_) => return Err(PairError::BadHello),
        }
        if get(8).is_none() {
            return Err(PairError::PeerOutdated);
        }
        let [
            (Value::Int(0), Value::Bytes(id)),
            (Value::Int(1), Value::Bytes(dpk)),
            (Value::Int(2), Value::Bytes(dkpk)),
            (Value::Int(3), Value::Bytes(npk)),
            (Value::Int(4), Value::Text(platform)),
            (Value::Int(5), Value::Int(role)),
            (Value::Int(6), Value::Int(_)),
            (Value::Int(8), Value::Bytes(nonce)),
        ] = <[_; 8]>::try_from(m).map_err(|_| PairError::BadHello)?
        else {
            return Err(PairError::BadHello);
        };
        if dkpk.len() != XWING_PK_LEN || platform.len() > MAX_PLATFORM_LEN {
            return Err(PairError::BadHello);
        }
        // P1-4: the X-Wing key must parse, including the FIPS 203 modulus check on its ML-KEM
        // half, before anything is ever sealed to it.
        XWingPublicKey::from_bytes(&dkpk).map_err(|_| PairError::BadHello)?;
        if !(0..=1).contains(&role) {
            return Err(PairError::BadHello);
        }
        Ok(Self {
            device_id: id.try_into().map_err(|_| PairError::BadHello)?,
            dpk: dpk.try_into().map_err(|_| PairError::BadHello)?,
            dkpk,
            npk: npk.try_into().map_err(|_| PairError::BadHello)?,
            platform,
            sponsor: role == 1,
            nonce: nonce.try_into().map_err(|_| PairError::BadHello)?,
        })
    }
}

fn hkdf<const N: usize>(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    // Cannot fail: N is far below the HKDF-SHA256 limit.
    let _ = Hkdf::<Sha256>::new(salt, ikm).expand(info, &mut *out);
    out
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn confirm_tag(k: &[u8; 32], who: u8, t: &[u8; 32]) -> [u8; TAG_LEN] {
    let info: &[u8] = if who == b'A' {
        b"keylet/v1/pair/cA"
    } else {
        b"keylet/v1/pair/cB"
    };
    let ck = hkdf::<32>(k, None, info);
    // HMAC accepts any key length.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*ck).expect("hmac key");
    mac.update(t);
    mac.finalize().into_bytes().into()
}

/// `SHA-256("keylet/v2/pair/hello-commit" ‖ helloB)` over the full Hello bytes, signature included.
pub fn hello_commit(hello_b: &[u8]) -> [u8; COMMIT_LEN] {
    sha256(&[COMMIT_DST, hello_b])
}

/// `T_final = SHA-256(T ‖ SHA-256(helloA) ‖ SHA-256(helloB))`.
pub fn t_final(t: &[u8; 32], hello_a: &[u8], hello_b: &[u8]) -> [u8; 32] {
    sha256(&[t, &sha256(&[hello_a]), &sha256(&[hello_b])])
}

/// The four 6-bit SAS indices: `HKDF(K ‖ T_final, ∅, "keylet/v2/pair/sas", 3)`, split 6/6/6/6.
pub fn sas_indices(k: &[u8; 32], t_final: &[u8; 32]) -> [u8; 4] {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(k);
    ikm.extend_from_slice(t_final);
    let bits = hkdf::<3>(&ikm, None, SAS_LABEL);
    let v = u32::from(bits[0]) << 16 | u32::from(bits[1]) << 8 | u32::from(bits[2]);
    [18, 12, 6, 0].map(|s| ((v >> s) & 63) as u8)
}

/// `ctx_aad` of the sealed Welcome (kind 0x16, review fix B1):
/// `"keylet/v2/welcome" ‖ sponsor device_id ‖ joiner device_id ‖ T_final`.
pub fn welcome_ctx_aad(sponsor_id: &[u8; 16], joiner_id: &[u8; 16], t_final: &[u8; 32]) -> Vec<u8> {
    [WELCOME_AAD, sponsor_id, joiner_id, t_final].concat()
}

/// `ctx_aad` of the sealed joiner record (kind 0x17, review fix B1):
/// `"keylet/v2/joiner-record" ‖ joiner device_id ‖ sponsor device_id ‖ T_final`.
pub fn joiner_record_ctx_aad(
    joiner_id: &[u8; 16],
    sponsor_id: &[u8; 16],
    t_final: &[u8; 32],
) -> Vec<u8> {
    [RECORD_AAD, joiner_id, sponsor_id, t_final].concat()
}

/// Everything derived once CPace and the confirmation tags are settled.
struct Session {
    k: Zeroizing<[u8; 32]>,
    t: [u8; 32],
    k_send: Zeroizing<[u8; 32]>,
    k_recv: Zeroizing<[u8; 32]>,
    n_send: u64,
    n_recv: u64,
}

impl Session {
    fn new(role: Role, k: Zeroizing<[u8; 32]>, t: [u8; 32]) -> Self {
        let k_ab = hkdf::<32>(&*k, None, b"keylet/v1/pair/ab");
        let k_ba = hkdf::<32>(&*k, None, b"keylet/v1/pair/ba");
        let (k_send, k_recv) = match role {
            Role::Scanner => (k_ab, k_ba),
            Role::Displayer => (k_ba, k_ab),
        };
        Self {
            k,
            t,
            k_send,
            k_recv,
            n_send: 0,
            n_recv: 0,
        }
    }

    fn nonce(n: u64) -> XNonce {
        let mut b = [0u8; 24];
        b[16..].copy_from_slice(&n.to_be_bytes());
        XNonce::from(b)
    }

    fn aad(&self) -> Vec<u8> {
        [AAD_PREFIX, &self.t[..]].concat()
    }

    fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>, PairError> {
        let cipher = XChaCha20Poly1305::new((&*self.k_send).into());
        let mut buf = Zeroizing::new(pt.to_vec());
        cipher
            .encrypt_in_place(&Self::nonce(self.n_send), &self.aad(), &mut *buf)
            .map_err(|_| PairError::Decrypt)?;
        self.n_send = self.n_send.checked_add(1).ok_or(PairError::Decrypt)?;
        Ok(buf.to_vec())
    }

    fn open(&mut self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, PairError> {
        let cipher = XChaCha20Poly1305::new((&*self.k_recv).into());
        let mut buf = Zeroizing::new(ct.to_vec());
        cipher
            .decrypt_in_place(&Self::nonce(self.n_recv), &self.aad(), &mut *buf)
            .map_err(|_| PairError::Decrypt)?;
        self.n_recv = self.n_recv.checked_add(1).ok_or(PairError::Decrypt)?;
        Ok(buf)
    }
}

/// `fields_cbor ‖ Ed25519(DSK, "keylet/v2/pair/hello" ‖ T ‖ SHA-256(fields_cbor))`.
fn sign_hello(keys: &DeviceKeys, fields_cbor: Vec<u8>, t: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HELLO_DST.len() + 64);
    msg.extend_from_slice(HELLO_DST);
    msg.extend_from_slice(t);
    msg.extend_from_slice(&sha256(&[&fields_cbor]));
    let mut hello = fields_cbor;
    hello.extend_from_slice(&keys.sign(&msg));
    hello
}

#[cfg(test)]
fn build_hello(keys: &DeviceKeys, fields: &HelloFields, t: &[u8; 32]) -> Vec<u8> {
    sign_hello(keys, fields.to_cbor(), t)
}

enum Phase {
    /// Scanner sent msg1, waits for msg2.
    ScannerAwaitMsg2 {
        ya: Zeroizing<Scalar>,
        sid: [u8; SID_LEN],
        msg1: Vec<u8>,
    },
    /// Displayer waits for msg1 (holds the PRS until it is consumed).
    DisplayerAwaitMsg1 {
        prs: Zeroizing<Vec<u8>>,
    },
    /// Displayer sent msg2, waits for msg3 carrying tagA.
    DisplayerAwaitMsg3 {
        sess: Session,
        tag_a: [u8; TAG_LEN],
    },
    /// Scanner sent msg3, waits for the displayer's Hello commitment.
    ScannerAwaitCommit {
        sess: Session,
    },
    /// Displayer sent its commitment (its Hello is built and fixed), waits for helloA.
    DisplayerAwaitHello {
        sess: Session,
    },
    /// Scanner sent helloA, waits for helloB, which must match `commit`.
    ScannerAwaitHello {
        sess: Session,
        commit: [u8; COMMIT_LEN],
    },
    /// Hello exchange done.
    Ready {
        sess: Session,
        t_final: [u8; 32],
    },
    Paired,
    Aborted,
}

/// The pairing state machine. See the module documentation for the message flow.
pub struct Handshake {
    role: Role,
    sponsor: bool,
    /// Secret blob of the device keys: signs our Hello and opens the sealed frame addressed to us.
    /// Wiped when the machine finishes or aborts.
    keys: Option<Zeroizing<[u8; keylet_crypto::DEVICE_SECRET_LEN]>>,
    fields: HelloFields,
    phase: Phase,
    my_hello: Vec<u8>,
    peer: Option<PeerHello>,
    sas: Option<[u8; 4]>,
    /// Joiner: the record frame went out. Sponsor: the record that came in.
    record_sent: bool,
    joiner_record: Option<Vec<u8>>,
    /// Joiner: Welcome received and authenticated but not yet released (needs `confirmed`).
    held: Option<Zeroizing<Vec<u8>>>,
    /// Joiner: the user tapped "They match".
    confirmed: bool,
    welcome: Option<Zeroizing<Vec<u8>>>,
    /// Tests: replace our Hello's field encoding (to play an old or misbehaving peer).
    #[cfg(test)]
    hello_override: Option<Vec<u8>>,
}

impl core::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handshake")
            .field("role", &self.role)
            .field("sponsor", &self.sponsor)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Handshake {
    fn base(
        role: Role,
        sponsor: bool,
        keys: &DeviceKeys,
        mut fields: HelloFields,
        phase: Phase,
    ) -> Self {
        fields.sponsor = sponsor;
        Self {
            role,
            sponsor,
            keys: Some(keys.secret_bytes()),
            fields,
            phase,
            my_hello: Vec::new(),
            peer: None,
            sas: None,
            record_sent: false,
            joiner_record: None,
            held: None,
            confirmed: false,
            welcome: None,
            #[cfg(test)]
            hello_override: None,
        }
    }

    /// Starts as the scanner (CPace initiator A) and returns `msg1` for the displayer.
    ///
    /// `prs` is the QR secret or the UTF-8 of the normalized 6-word code; `sponsor` says whether
    /// *this* device is the sponsor (the QR flag is "displayer is sponsor", so invert it). The
    /// machine keeps no copy of `prs`; zeroize your own.
    pub fn scanner(
        prs: &[u8],
        sponsor: bool,
        keys: &DeviceKeys,
        fields: HelloFields,
    ) -> Result<(Self, Vec<u8>), PairError> {
        let sid = keylet_crypto::random_bytes::<SID_LEN>().map_err(|_| PairError::Random)?;
        let g = cpace::calculate_generator(prs, CI, &sid);
        let ya = cpace::sample_scalar()?;
        let pt = cpace::scalar_mult(&ya, &g);
        let mut msg1 = Vec::with_capacity(MSG1_LEN);
        msg1.push(0x01);
        msg1.extend_from_slice(&sid);
        msg1.extend_from_slice(&pt);
        let phase = Phase::ScannerAwaitMsg2 {
            ya,
            sid,
            msg1: msg1.clone(),
        };
        Ok((
            Self::base(Role::Scanner, sponsor, keys, fields, phase),
            msg1,
        ))
    }

    /// Starts as the displayer (CPace responder B); feed it `msg1` with [`Handshake::handle`].
    pub fn displayer(prs: &[u8], sponsor: bool, keys: &DeviceKeys, fields: HelloFields) -> Self {
        let phase = Phase::DisplayerAwaitMsg1 {
            prs: Zeroizing::new(prs.to_vec()),
        };
        Self::base(Role::Displayer, sponsor, keys, fields, phase)
    }

    /// This machine's role in the key exchange.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether this device is the sponsor.
    pub fn is_sponsor(&self) -> bool {
        self.sponsor
    }

    /// Coarse progress.
    pub fn state(&self) -> State {
        match self.phase {
            Phase::Aborted => State::Aborted,
            Phase::Paired => State::Paired,
            Phase::Ready { .. } => State::SasReady,
            _ => State::InProgress,
        }
    }

    /// The four SAS emoji, once the Hello exchange is done. Both screens must show the same four.
    pub fn sas(&self) -> Option<[SasEmoji; 4]> {
        self.sas.map(|i| i.map(|x| SAS_EMOJI[x as usize]))
    }

    /// The raw 6-bit SAS indices (for tests and non-emoji renderings).
    pub fn sas_indices(&self) -> Option<[u8; 4]> {
        self.sas
    }

    /// The peer's authenticated Hello, once the Hello exchange is done.
    pub fn peer_hello(&self) -> Option<&PeerHello> {
        self.peer.as_ref()
    }

    /// Sponsor: the joiner's record (opaque to this crate), once its sealed frame arrived and
    /// opened. The caller still checks it against [`Handshake::peer_hello`].
    pub fn joiner_record(&self) -> Option<&[u8]> {
        self.joiner_record.as_deref()
    }

    /// The Welcome plaintext received by the joiner. `None` until the joiner has both received
    /// the Welcome and called [`Handshake::confirm_joiner`] (`State::Paired` only).
    pub fn welcome(&self) -> Option<&[u8]> {
        self.welcome.as_deref().map(Vec::as_slice)
    }

    /// Aborts for an external reason (timeout, user said "They don't match", link lost).
    /// Wipes every secret. Idempotent.
    pub fn abort(&mut self) {
        self.phase = Phase::Aborted;
        self.keys = None;
        self.welcome = None;
        self.held = None;
        self.joiner_record = None;
    }

    /// Feeds one message or frame from the peer; returns the messages to send back, in order.
    /// Any `Err` aborts the machine permanently.
    pub fn handle(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, PairError> {
        if matches!(self.phase, Phase::Aborted) {
            return Err(PairError::Aborted);
        }
        match self.step(input) {
            Ok(out) => Ok(out),
            Err(e) => {
                self.abort();
                Err(e)
            }
        }
    }

    fn peer_dkpk(&self) -> Result<XWingPublicKey, PairError> {
        let peer = self.peer.as_ref().ok_or(PairError::WrongState)?;
        XWingPublicKey::from_bytes(&peer.dkpk).map_err(|_| PairError::BadHello)
    }

    fn device_keys(&self) -> Result<DeviceKeys, PairError> {
        let keys = self.keys.as_ref().ok_or(PairError::WrongState)?;
        Ok(DeviceKeys::from_secret_bytes(keys))
    }

    /// Joiner only, at [`State::SasReady`]: returns the frame carrying `record` (this device's
    /// `DeviceRecord`, opaque here) sealed to the sponsor's X-Wing key (kind 0x17). Once only.
    /// Misuse is refused without aborting.
    pub fn send_record(&mut self, record: &[u8]) -> Result<Vec<u8>, PairError> {
        if matches!(self.phase, Phase::Aborted) {
            return Err(PairError::Aborted);
        }
        if self.sponsor {
            return Err(PairError::NotJoiner);
        }
        if self.record_sent || !matches!(self.phase, Phase::Ready { .. }) {
            return Err(PairError::WrongState);
        }
        let result = self.seal_record(record);
        if result.is_err() {
            self.abort();
        }
        result
    }

    fn seal_record(&mut self, record: &[u8]) -> Result<Vec<u8>, PairError> {
        let pk = self.peer_dkpk()?;
        let peer_id = self.peer.as_ref().ok_or(PairError::WrongState)?.device_id;
        let my_id = self.fields.device_id;
        let Phase::Ready { sess, t_final } = &mut self.phase else {
            return Err(PairError::WrongState);
        };
        let aad = joiner_record_ctx_aad(&my_id, &peer_id, t_final);
        let sealed = seal_to(SealedKind::PairingJoinerRecord, &pk, record, &aad)
            .map_err(|_| PairError::Sealed)?;
        let frame = sess.seal(&sealed)?;
        self.record_sent = true;
        Ok(frame)
    }

    /// Sponsor only: after the user confirmed the emoji match and the joiner's record arrived,
    /// returns the frame carrying `welcome` (opaque to this crate) sealed to the joiner's X-Wing
    /// key (kind 0x16) and finishes. There is no way to send it unsealed. Calling it on the joiner
    /// ([`PairError::NotSponsor`]), before [`State::SasReady`] or before the record
    /// ([`PairError::WrongState`]) is refused without aborting.
    pub fn confirm(&mut self, welcome: &[u8]) -> Result<Vec<u8>, PairError> {
        if matches!(self.phase, Phase::Aborted) {
            return Err(PairError::Aborted);
        }
        if !self.sponsor {
            return Err(PairError::NotSponsor);
        }
        if !matches!(self.phase, Phase::Ready { .. }) || self.joiner_record.is_none() {
            return Err(PairError::WrongState);
        }
        match self.seal_welcome(welcome) {
            Ok(frame) => {
                self.phase = Phase::Paired;
                self.keys = None;
                Ok(frame)
            }
            Err(e) => {
                self.abort();
                Err(e)
            }
        }
    }

    fn seal_welcome(&mut self, welcome: &[u8]) -> Result<Vec<u8>, PairError> {
        let pk = self.peer_dkpk()?;
        let peer_id = self.peer.as_ref().ok_or(PairError::WrongState)?.device_id;
        let my_id = self.fields.device_id;
        let Phase::Ready { sess, t_final } = &mut self.phase else {
            return Err(PairError::WrongState);
        };
        let aad = welcome_ctx_aad(&my_id, &peer_id, t_final);
        let sealed = seal_to(SealedKind::PairingWelcome, &pk, welcome, &aad)
            .map_err(|_| PairError::Sealed)?;
        sess.seal(&sealed)
    }

    /// Joiner only: the user tapped "They match". The joiner reaches [`State::Paired`] only
    /// through this call, whether the Welcome frame arrived before it or arrives after it. To
    /// reject, call [`Handshake::abort`] instead, which wipes any held Welcome.
    pub fn confirm_joiner(&mut self) -> Result<(), PairError> {
        if matches!(self.phase, Phase::Aborted) {
            return Err(PairError::Aborted);
        }
        if self.sponsor {
            return Err(PairError::NotJoiner);
        }
        if !matches!(self.phase, Phase::Ready { .. }) {
            return Err(PairError::WrongState);
        }
        self.confirmed = true;
        if let Some(w) = self.held.take() {
            self.welcome = Some(w);
            self.phase = Phase::Paired;
            self.keys = None;
        }
        Ok(())
    }

    /// Builds our Hello with a fresh nonce and remembers its bytes.
    fn make_hello(&mut self, t: &[u8; 32]) -> Result<Vec<u8>, PairError> {
        self.fields.nonce =
            keylet_crypto::random_bytes::<HELLO_NONCE_LEN>().map_err(|_| PairError::Random)?;
        let fields_cbor = self.fields.to_cbor();
        #[cfg(test)]
        let fields_cbor = self.hello_override.clone().unwrap_or(fields_cbor);
        let hello = sign_hello(&self.device_keys()?, fields_cbor, t);
        self.my_hello = hello.clone();
        Ok(hello)
    }

    fn parse_hello(sess: &Session, hello: &[u8]) -> Result<PeerHello, PairError> {
        if hello.len() <= ED25519_SIG_LEN {
            return Err(PairError::BadHello);
        }
        let (fields_cbor, sig) = hello.split_at(hello.len() - ED25519_SIG_LEN);
        let fields = HelloFields::from_cbor(fields_cbor)?;
        let mut msg = Vec::with_capacity(HELLO_DST.len() + 64);
        msg.extend_from_slice(HELLO_DST);
        msg.extend_from_slice(&sess.t);
        msg.extend_from_slice(&sha256(&[fields_cbor]));
        let sig: [u8; ED25519_SIG_LEN] = sig.try_into().map_err(|_| PairError::BadHello)?;
        verify_strict(&fields.dpk, &msg, &sig).map_err(|_| PairError::BadSignature)?;
        Ok(fields)
    }

    /// Stores the peer Hello, derives `T_final` and the SAS.
    fn finish_hellos(&mut self, sess: Session, peer: PeerHello, peer_bytes: &[u8]) -> Phase {
        let (hello_a, hello_b) = match self.role {
            Role::Scanner => (&self.my_hello[..], peer_bytes),
            Role::Displayer => (peer_bytes, &self.my_hello[..]),
        };
        let t_final = t_final(&sess.t, hello_a, hello_b);
        self.sas = Some(sas_indices(&sess.k, &t_final));
        self.peer = Some(peer);
        Phase::Ready { sess, t_final }
    }

    /// `K` and `T` from the CPace outputs, for either side.
    fn derive(
        sid: &[u8; SID_LEN],
        k_point: &[u8; 32],
        msg1: &[u8],
        ya: &[u8; 32],
        yb: &[u8; 32],
    ) -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let isk = cpace::isk_ir(sid, k_point, ya, yb);
        let k = hkdf::<32>(&*isk, Some(sid), b"keylet/v1/pair/k");
        let t = sha256(&[b"keylet/v1/pair/T", msg1, &[0x02], yb]);
        (k, t)
    }

    fn step(&mut self, input: &[u8]) -> Result<Vec<Vec<u8>>, PairError> {
        let phase = core::mem::replace(&mut self.phase, Phase::Aborted);
        match phase {
            Phase::DisplayerAwaitMsg1 { prs } => {
                if input.len() != MSG1_LEN || input[0] != 0x01 {
                    return Err(PairError::Malformed);
                }
                let sid: [u8; SID_LEN] = input[1..1 + SID_LEN].try_into().expect("len");
                let ya: [u8; 32] = input[1 + SID_LEN..].try_into().expect("len");
                let g = cpace::calculate_generator(&prs, CI, &sid);
                let yb_scalar = cpace::sample_scalar()?;
                let yb = cpace::scalar_mult(&yb_scalar, &g);
                let k_point = cpace::scalar_mult_vfy(&yb_scalar, &ya)?;
                let (k, t) = Self::derive(&sid, &k_point, input, &ya, &yb);
                let tag_b = confirm_tag(&k, b'B', &t);
                let tag_a = confirm_tag(&k, b'A', &t);
                let mut msg2 = Vec::with_capacity(MSG2_LEN);
                msg2.push(0x02);
                msg2.extend_from_slice(&yb);
                msg2.extend_from_slice(&tag_b);
                self.phase = Phase::DisplayerAwaitMsg3 {
                    sess: Session::new(Role::Displayer, k, t),
                    tag_a,
                };
                Ok(vec![msg2])
            }
            Phase::ScannerAwaitMsg2 { ya, sid, msg1 } => {
                if input.len() != MSG2_LEN || input[0] != 0x02 {
                    return Err(PairError::Malformed);
                }
                let yb: [u8; 32] = input[1..33].try_into().expect("len");
                let tag_b: [u8; TAG_LEN] = input[33..].try_into().expect("len");
                let ya_pt = <[u8; 32]>::try_from(&msg1[1 + SID_LEN..]).expect("len");
                let k_point = cpace::scalar_mult_vfy(&ya, &yb)?;
                let (k, t) = Self::derive(&sid, &k_point, &msg1, &ya_pt, &yb);
                if !bool::from(confirm_tag(&k, b'B', &t).ct_eq(&tag_b)) {
                    return Err(PairError::BadConfirmation);
                }
                let mut msg3 = Vec::with_capacity(MSG3_LEN);
                msg3.push(0x03);
                msg3.extend_from_slice(&confirm_tag(&k, b'A', &t));
                self.phase = Phase::ScannerAwaitCommit {
                    sess: Session::new(Role::Scanner, k, t),
                };
                Ok(vec![msg3])
            }
            Phase::DisplayerAwaitMsg3 { mut sess, tag_a } => {
                if input.len() != MSG3_LEN || input[0] != 0x03 {
                    return Err(PairError::Malformed);
                }
                if !bool::from(tag_a.ct_eq(&input[1..])) {
                    return Err(PairError::BadConfirmation);
                }
                // B2: fix helloB (fresh nonce) and commit to it before helloA can arrive.
                let t = sess.t;
                let hello_b = self.make_hello(&t)?;
                let commit = sess.seal(&hello_commit(&hello_b))?;
                self.phase = Phase::DisplayerAwaitHello { sess };
                Ok(vec![commit])
            }
            Phase::ScannerAwaitCommit { mut sess } => {
                let commit = sess.open(input)?;
                let commit: [u8; COMMIT_LEN] =
                    commit[..].try_into().map_err(|_| PairError::Malformed)?;
                let t = sess.t;
                let hello_a = self.make_hello(&t)?;
                let frame = sess.seal(&hello_a)?;
                self.phase = Phase::ScannerAwaitHello { sess, commit };
                Ok(vec![frame])
            }
            Phase::DisplayerAwaitHello { mut sess } => {
                let hello = sess.open(input)?;
                let peer = Self::parse_hello(&sess, &hello)?;
                if peer.sponsor == self.sponsor {
                    return Err(PairError::RoleMismatch);
                }
                let frame = sess.seal(&self.my_hello.clone())?;
                self.phase = self.finish_hellos(sess, peer, &hello);
                Ok(vec![frame])
            }
            Phase::ScannerAwaitHello { mut sess, commit } => {
                let hello = sess.open(input)?;
                // The commitment is checked before anything in the Hello is looked at.
                if !bool::from(hello_commit(&hello).ct_eq(&commit)) {
                    return Err(PairError::BadCommit);
                }
                let peer = Self::parse_hello(&sess, &hello)?;
                if peer.sponsor == self.sponsor {
                    return Err(PairError::RoleMismatch);
                }
                self.phase = self.finish_hellos(sess, peer, &hello);
                Ok(vec![])
            }
            Phase::Ready { mut sess, t_final } if self.sponsor => {
                // Exactly one frame reaches the sponsor after the Hellos: the sealed joiner record.
                if self.joiner_record.is_some() {
                    return Err(PairError::OutOfOrder);
                }
                let sealed = sess.open(input)?;
                let peer_id = self.peer.as_ref().ok_or(PairError::WrongState)?.device_id;
                let aad = joiner_record_ctx_aad(&peer_id, &self.fields.device_id, &t_final);
                let dk = self.device_keys()?;
                let record = open_sealed(
                    SealedKind::PairingJoinerRecord,
                    dk.dkpk_pair(),
                    &sealed,
                    &aad,
                )
                .map_err(|_| PairError::Sealed)?;
                self.joiner_record = Some(record.to_vec());
                self.phase = Phase::Ready { sess, t_final };
                Ok(vec![])
            }
            Phase::Ready { mut sess, t_final } => {
                // The joiner accepts one frame, the sealed Welcome, and only after its record went
                // out. A second frame (even before the user confirmed) is out of order.
                if !self.record_sent || self.held.is_some() {
                    return Err(PairError::OutOfOrder);
                }
                let sealed = sess.open(input)?;
                let peer_id = self.peer.as_ref().ok_or(PairError::WrongState)?.device_id;
                let aad = welcome_ctx_aad(&peer_id, &self.fields.device_id, &t_final);
                let dk = self.device_keys()?;
                let welcome =
                    open_sealed(SealedKind::PairingWelcome, dk.dkpk_pair(), &sealed, &aad)
                        .map_err(|_| PairError::Sealed)?;
                if self.confirmed {
                    self.welcome = Some(welcome);
                    self.phase = Phase::Paired;
                    self.keys = None;
                } else {
                    self.held = Some(welcome);
                    self.phase = Phase::Ready { sess, t_final };
                }
                Ok(vec![])
            }
            // A finished machine receives nothing.
            Phase::Paired | Phase::Aborted => Err(PairError::OutOfOrder),
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Handshake {
    /// Test support only (feature `test-util`): plays a pairing-v1 scanner. On a scanner that has
    /// just sent msg3, returns the Hello frame a v1 build sends at that moment (six fields, no
    /// version or nonce, signed under the v1 label, channel counter 0), so transports can test
    /// that a v2 sponsor refuses old peers.
    #[doc(hidden)]
    pub fn v1_hello_frame_for_tests(&mut self) -> Result<Vec<u8>, PairError> {
        let Phase::ScannerAwaitCommit { sess } = &mut self.phase else {
            return Err(PairError::WrongState);
        };
        let keys = DeviceKeys::from_secret_bytes(self.keys.as_ref().ok_or(PairError::WrongState)?);
        let f = &self.fields;
        let cbor = keylet_cbor::encode(&Value::Map(vec![
            (Value::Int(0), Value::Bytes(f.device_id.to_vec())),
            (Value::Int(1), Value::Bytes(f.dpk.to_vec())),
            (Value::Int(2), Value::Bytes(f.dkpk.clone())),
            (Value::Int(3), Value::Bytes(f.npk.to_vec())),
            (Value::Int(4), Value::Text(f.platform.clone())),
            (Value::Int(5), Value::Int(i128::from(f.sponsor))),
        ]));
        let mut msg = b"keylet/v1/pair/hello".to_vec();
        msg.extend_from_slice(&sess.t);
        msg.extend_from_slice(&sha256(&[&cbor]));
        let mut hello = cbor;
        hello.extend_from_slice(&keys.sign(&msg));
        sess.seal(&hello)
    }
}

#[cfg(test)]
mod tests;
