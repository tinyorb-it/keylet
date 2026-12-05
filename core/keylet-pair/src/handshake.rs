//! The pairing handshake (ADR 0003 section 9) as a sans-IO state machine.
//!
//! Roles: the **scanner** is CPace initiator A, the **displayer** is responder B. Separately, one
//! side is the **sponsor** (already in the vault) and the other the **joiner**; either role can be
//! either. The caller moves bytes (BLE frames, LAN datagrams) between the two machines:
//!
//! ```text
//! A (scanner)                                      B (displayer)
//! Handshake::scanner(..) -> msg1  ------------->  Handshake::displayer(..)
//!                                                  handle(msg1)  -> [msg2]
//! handle(msg2) -> [msg3, helloA]  <-------------
//!                                 ------------->  handle(msg3)  -> []
//!                                 ------------->  handle(helloA) -> [helloB]
//! handle(helloB) -> []            <-------------
//! both: sas() is Some  -> show emoji; user taps "They match" on the sponsor
//! sponsor: confirm(welcome) -> frame  -------------> joiner: handle(frame) -> Paired
//! ```
//!
//! Wire formats: `msg1 = 0x01 ‖ sid[16] ‖ Ya[32]`, `msg2 = 0x02 ‖ Yb[32] ‖ tagB[32]`,
//! `msg3 = 0x03 ‖ tagA[32]`; every later frame is a raw XChaCha20-Poly1305 ciphertext.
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
use keylet_crypto::{DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, XWING_PK_LEN, verify_strict};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CI: &[u8] = b"\x16keylet/v1/pair/scanner\x18keylet/v1/pair/displayer";
const SID_LEN: usize = 16;
const TAG_LEN: usize = 32;
const MSG1_LEN: usize = 1 + SID_LEN + cpace::POINT_LEN;
const MSG2_LEN: usize = 1 + cpace::POINT_LEN + TAG_LEN;
const MSG3_LEN: usize = 1 + TAG_LEN;
const AAD_PREFIX: &[u8] = b"keylet/v1/pair";
const HELLO_DST: &[u8] = b"keylet/v1/pair/hello";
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
    /// Hello exchange done: show [`Handshake::sas`]. The sponsor next calls
    /// [`Handshake::confirm`]; the joiner calls [`Handshake::confirm_joiner`] and receives the
    /// Welcome, in either order.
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
    /// A Hello was malformed.
    #[error("malformed hello")]
    BadHello,
    /// Both devices claim the same role (both sponsor or both joiner).
    #[error("both devices claim the same pairing role")]
    RoleMismatch,
    /// A Hello signature did not verify.
    #[error("bad hello signature")]
    BadSignature,
    /// Only the sponsor can send the Welcome.
    #[error("not the sponsor")]
    NotSponsor,
    /// Only the joiner has a joiner confirmation.
    #[error("not the joiner")]
    NotJoiner,
    /// The call does not fit the current state (not an abort).
    #[error("wrong state for this call")]
    WrongState,
    /// The OS random number generator failed.
    #[error("random number generator failure")]
    Random,
}

/// The identity a device presents in its Hello: `{0: device_id, 1: DPK, 2: DKPK, 3: NPK, 4: platform, 5: role}`
/// (role: 0 = joiner, 1 = sponsor).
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
        ]))
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, PairError> {
        let Ok(Value::Map(m)) = keylet_cbor::decode(bytes) else {
            return Err(PairError::BadHello);
        };
        let [
            (Value::Int(0), Value::Bytes(id)),
            (Value::Int(1), Value::Bytes(dpk)),
            (Value::Int(2), Value::Bytes(dkpk)),
            (Value::Int(3), Value::Bytes(npk)),
            (Value::Int(4), Value::Text(platform)),
            (Value::Int(5), Value::Int(role)),
        ] = <[_; 6]>::try_from(m).map_err(|_| PairError::BadHello)?
        else {
            return Err(PairError::BadHello);
        };
        if dkpk.len() != XWING_PK_LEN || platform.len() > MAX_PLATFORM_LEN {
            return Err(PairError::BadHello);
        }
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

/// `fields_cbor ‖ Ed25519(DSK, "keylet/v1/pair/hello" ‖ T ‖ SHA-256(fields_cbor))`.
fn build_hello(keys: &DeviceKeys, fields: &HelloFields, t: &[u8; 32]) -> Vec<u8> {
    let fields_cbor = fields.to_cbor();
    let mut msg = Vec::with_capacity(HELLO_DST.len() + 64);
    msg.extend_from_slice(HELLO_DST);
    msg.extend_from_slice(t);
    msg.extend_from_slice(&sha256(&[&fields_cbor]));
    let mut hello = fields_cbor;
    hello.extend_from_slice(&keys.sign(&msg));
    hello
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
    /// Tags verified; waiting for the peer's Hello frame.
    AwaitHello {
        sess: Session,
    },
    /// Hello exchange done.
    Ready {
        sess: Session,
    },
    Paired,
    Aborted,
}

/// The pairing state machine. See the module documentation for the message flow.
pub struct Handshake {
    role: Role,
    sponsor: bool,
    /// Secret blob of the signing keys; used to sign our Hello and then wiped.
    keys: Option<Zeroizing<[u8; keylet_crypto::DEVICE_SECRET_LEN]>>,
    fields: HelloFields,
    phase: Phase,
    my_hello: Vec<u8>,
    peer: Option<PeerHello>,
    sas: Option<[u8; 4]>,
    /// Joiner: Welcome received and authenticated but not yet released (needs `confirmed`).
    held: Option<Zeroizing<Vec<u8>>>,
    /// Joiner: the user tapped "They match".
    confirmed: bool,
    welcome: Option<Zeroizing<Vec<u8>>>,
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
            held: None,
            confirmed: false,
            welcome: None,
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

    /// Sponsor only: after the user confirmed the emoji match, returns the frame carrying
    /// `welcome` (opaque to this crate) for the joiner and finishes. Calling it on the joiner
    /// ([`PairError::NotSponsor`]) or before [`State::SasReady`] ([`PairError::WrongState`]) is
    /// refused without aborting.
    pub fn confirm(&mut self, welcome: &[u8]) -> Result<Vec<u8>, PairError> {
        if matches!(self.phase, Phase::Aborted) {
            return Err(PairError::Aborted);
        }
        if !self.sponsor {
            return Err(PairError::NotSponsor);
        }
        let Phase::Ready { sess } = &mut self.phase else {
            return Err(PairError::WrongState);
        };
        match sess.seal(welcome) {
            Ok(frame) => {
                self.phase = Phase::Paired;
                Ok(frame)
            }
            Err(e) => {
                self.abort();
                Err(e)
            }
        }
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
        }
        Ok(())
    }

    fn hello_frame(&mut self, sess: &mut Session) -> Result<Vec<u8>, PairError> {
        let keys = self.keys.take().ok_or(PairError::WrongState)?;
        let dk = DeviceKeys::from_secret_bytes(&keys);
        let hello = build_hello(&dk, &self.fields, &sess.t);
        let frame = sess.seal(&hello)?;
        self.my_hello = hello;
        Ok(frame)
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
    fn finish_hellos(&mut self, sess: &Session, peer: PeerHello, peer_bytes: &[u8]) {
        let (hello_a, hello_b) = match self.role {
            Role::Scanner => (&self.my_hello[..], peer_bytes),
            Role::Displayer => (peer_bytes, &self.my_hello[..]),
        };
        let t_final = sha256(&[&sess.t, &sha256(&[hello_a]), &sha256(&[hello_b])]);
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(&*sess.k);
        ikm.extend_from_slice(&t_final);
        let bits = hkdf::<3>(&ikm, None, b"keylet/v1/pair/sas");
        let v = u32::from(bits[0]) << 16 | u32::from(bits[1]) << 8 | u32::from(bits[2]);
        self.sas = Some([18, 12, 6, 0].map(|s| ((v >> s) & 63) as u8));
        self.peer = Some(peer);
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
                let mut sess = Session::new(Role::Scanner, k, t);
                let hello = self.hello_frame(&mut sess)?;
                self.phase = Phase::AwaitHello { sess };
                Ok(vec![msg3, hello])
            }
            Phase::DisplayerAwaitMsg3 { sess, tag_a } => {
                if input.len() != MSG3_LEN || input[0] != 0x03 {
                    return Err(PairError::Malformed);
                }
                if !bool::from(tag_a.ct_eq(&input[1..])) {
                    return Err(PairError::BadConfirmation);
                }
                self.phase = Phase::AwaitHello { sess };
                Ok(vec![])
            }
            Phase::AwaitHello { mut sess } => {
                let hello = sess.open(input)?;
                let peer = Self::parse_hello(&sess, &hello)?;
                if peer.sponsor == self.sponsor {
                    return Err(PairError::RoleMismatch);
                }
                let mut out = Vec::new();
                if self.role == Role::Displayer {
                    out.push(self.hello_frame(&mut sess)?);
                }
                self.finish_hellos(&sess, peer, &hello);
                self.phase = Phase::Ready { sess };
                Ok(out)
            }
            Phase::Ready { mut sess } if !self.sponsor => {
                // A second frame (even before the user confirmed) is out of order.
                if self.held.is_some() {
                    return Err(PairError::OutOfOrder);
                }
                let welcome = sess.open(input)?;
                if self.confirmed {
                    self.welcome = Some(welcome);
                    self.phase = Phase::Paired;
                } else {
                    self.held = Some(welcome);
                    self.phase = Phase::Ready { sess };
                }
                Ok(vec![])
            }
            // The sponsor never receives after the Hello exchange; neither does a finished machine.
            Phase::Ready { .. } | Phase::Paired | Phase::Aborted => Err(PairError::OutOfOrder),
        }
    }
}

#[cfg(test)]
mod tests;
