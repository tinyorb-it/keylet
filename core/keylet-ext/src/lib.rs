//! The channel between the Keylet browser extension and the Mac app (ADR 0006 sections 2
//! and 3, CRYPTO section 10), with the hybrid v2 handshake of ADR 0013 section 4.2.
//!
//! Sans-IO: this crate turns keys, nonces and byte strings into keys, SAS numbers and sealed
//! frames. Transport, base64url and JSON framing live in the callers.
//!
//! - [`pair_sas`] gives the six-digit number both sides show during pairing.
//! - [`Responder::open_v2`] is the app side of a v2 session handshake (X25519 + ML-KEM-768,
//!   ADR 0013 section 4.2). It returns the app's ephemeral public key, the ML-KEM ciphertext
//!   and the confirmation frame for `open2`, and a [`Session`].
//! - [`Responder::open`] is the classical v1 handshake, accepted for one release cycle only
//!   (see [`V1_ACCEPTED`] and [`version_accepted`]).
//! - [`Session::seal`] (app to extension, counters from 1) and [`Session::open`] (extension
//!   to app, counters from 0) carry the traffic. The receiver tracks the counter itself, so
//!   a replay, gap or reorder fails, and any failure poisons the session for good.

#![forbid(unsafe_code)]

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
use hkdf::Hkdf;
use ml_kem::{EncapsulationKey768, Key, array::Array};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

// Pairing is unchanged by ADR 0013 (pairing records and `pair1` stay v1).
const PAIR_SALT: &[u8] = b"keylet/v1/ext/pair";
const SAS_INFO: &[u8] = b"keylet/v1/ext/sas";

/// The labels of one session protocol version. Every label differs between versions, so a
/// transcript, key or frame of one version never verifies as the other.
struct Labels {
    session: &'static [u8],
    keys: &'static [u8],
    /// 15 bytes, followed by the direction byte.
    aad: &'static [u8; 15],
}

const V1: Labels = Labels {
    session: b"keylet/v1/ext/session",
    keys: b"keylet/v1/ext/keys",
    aad: b"keylet/v1/ext/m",
};

const V2: Labels = Labels {
    session: b"keylet/v2/ext/session",
    keys: b"keylet/v2/ext/keys",
    aad: b"keylet/v2/ext/m",
};

/// Length of `kem_pk` in `open` v2: an ML-KEM-768 encapsulation key (FIPS 203).
pub const KEM_PK_LEN: usize = 1184;
/// Length of `kem_ct` in `open2` v2: an ML-KEM-768 ciphertext (FIPS 203).
pub const KEM_CT_LEN: usize = 1088;

/// Whether the app still accepts the classical `open` v1 (ADR 0013 section 4.2, owner answer
/// Q8: one release cycle after Phase 5 ships, then only v2).
///
/// TODO(ADR 0013 Phase 5, P5-3): set to `false` in the first release after the one that ships
/// Phase 5 (built 2026-12-13), then delete [`Responder::open`] and the v1 labels. The extension
/// never sends v1 after Phase 5, so only extensions that have not updated from the store use it.
pub const V1_ACCEPTED: bool = true;

/// Whether the app accepts an `open` with this `v`. `2` always; `1` while [`V1_ACCEPTED`].
/// Every host (the desktop's `keylet-ext-host`, the Mac app through the FFI) asks this one
/// function, so the window closes everywhere with one change.
pub fn version_accepted(v: i64) -> bool {
    open_accepted_under(V1_ACCEPTED, v, false)
}

/// Whether the app accepts an `open` with this `v` from a paired extension whose pairing is
/// (or is not) pinned to v2 (ADR 0013 Phase 5b): once a pairing has completed a v2 session, v1
/// from it is refused even inside the window. Uses [`V1_ACCEPTED`].
pub fn open_accepted(v: i64, v2_pinned: bool) -> bool {
    open_accepted_under(V1_ACCEPTED, v, v2_pinned)
}

/// The policy with the window as a parameter, so tests cover both states of [`V1_ACCEPTED`].
pub const fn open_accepted_under(v1_window: bool, v: i64, v2_pinned: bool) -> bool {
    v == 2 || (v == 1 && v1_window && !v2_pinned)
}
/// AAD direction byte for extension to app frames.
const DIR_E2A: u8 = 0x01;
/// AAD direction byte for app to extension frames.
const DIR_A2E: u8 = 0x02;

/// Errors from the channel. None carries key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An X25519 exchange gave the all-zero secret: the peer sent a low-order point.
    #[error("low-order public key")]
    LowOrderPoint,
    /// A frame or confirmation failed authentication, or was out of order.
    #[error("authentication failed")]
    Authentication,
    /// An earlier failure closed this session.
    #[error("session is closed")]
    Poisoned,
    /// The system random source failed.
    #[error("random source failed")]
    Random,
    /// `kem_pk` or `kem_ct` has the wrong length, or `kem_pk` fails the FIPS 203 encapsulation
    /// key check.
    #[error("invalid ML-KEM key or ciphertext")]
    Kem,
}

/// An X25519 static key (the app's `a_s`, or the extension's in tests).
#[derive(Clone, ZeroizeOnDrop)]
pub struct StaticKey(StaticSecret);

impl StaticKey {
    /// A fresh random key.
    pub fn generate() -> Result<Self, Error> {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *b).map_err(|_| Error::Random)?;
        Ok(Self::from_bytes(&b))
    }

    /// Wraps 32 secret bytes (clamped by X25519 as usual).
    pub fn from_bytes(b: &[u8; 32]) -> Self {
        Self(StaticSecret::from(*b))
    }

    /// The public key.
    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// The secret bytes, wiped when dropped.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    fn dh(&self, peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let ss = self.0.diffie_hellman(&PublicKey::from(*peer));
        if !ss.was_contributory() {
            return Err(Error::LowOrderPoint);
        }
        Ok(Zeroizing::new(ss.to_bytes()))
    }
}

impl std::fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StaticKey(..)")
    }
}

/// The pairing SAS: a number in `0..1_000_000`, shown as six digits (`123 456`).
///
/// `app` is the app's static key, `ext_pub` the extension's `E_s`, and `n_e`, `n_a` the two
/// pairing nonces. Fails on a low-order `ext_pub`.
pub fn pair_sas(
    app: &StaticKey,
    ext_pub: &[u8; 32],
    n_e: &[u8; 16],
    n_a: &[u8; 16],
) -> Result<u32, Error> {
    let ss = app.dh(ext_pub)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * 3 + 32));
    ikm.extend_from_slice(&*ss);
    ikm.extend_from_slice(ext_pub);
    ikm.extend_from_slice(&app.public());
    ikm.extend_from_slice(n_e);
    ikm.extend_from_slice(n_a);
    let hk = Hkdf::<Sha256>::new(Some(PAIR_SALT), &ikm);
    let mut out = [0u8; 4];
    hk.expand(SAS_INFO, &mut out)
        .expect("4 bytes is a valid length");
    Ok(u32::from_be_bytes(out) % 1_000_000)
}

/// One direction's counter and key.
#[derive(ZeroizeOnDrop)]
struct Half {
    key: [u8; 32],
    #[zeroize(skip)]
    aad: [u8; 16],
    #[zeroize(skip)]
    counter: u64,
}

impl Half {
    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new((&self.key).into())
    }

    fn nonce(&self) -> Nonce<aes_gcm::aes::cipher::consts::U12> {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        n.into()
    }

    fn new(key: &[u8; 32], labels: &Labels, dir: u8) -> Self {
        let mut aad = [0u8; 16];
        aad[..15].copy_from_slice(labels.aad);
        aad[15] = dir;
        Self {
            key: *key,
            aad,
            counter: 0,
        }
    }

    fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self.counter.checked_add(1).ok_or(Error::Poisoned)?;
        let ct = self
            .cipher()
            .encrypt(
                &self.nonce(),
                Payload {
                    msg: pt,
                    aad: &self.aad,
                },
            )
            .map_err(|_| Error::Authentication)?;
        self.counter = next;
        Ok(ct)
    }

    fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self.counter.checked_add(1).ok_or(Error::Poisoned)?;
        let pt = self
            .cipher()
            .decrypt(
                &self.nonce(),
                Payload {
                    msg: ct,
                    aad: &self.aad,
                },
            )
            .map_err(|_| Error::Authentication)?;
        self.counter = next;
        Ok(pt)
    }
}

/// An established session. Dropping it wipes both keys.
#[derive(ZeroizeOnDrop)]
pub struct Session {
    send: Half,
    recv: Half,
    #[zeroize(skip)]
    poisoned: bool,
}

impl Session {
    /// Seals `pt` for the peer. The app's frames use counters 1, 2, ... (0 is the
    /// confirmation). Fails once the session is poisoned.
    pub fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.send.seal(pt).inspect_err(|_| self.poisoned = true)
    }

    /// Opens the peer's next frame (`ct || tag`). The counter is tracked here, never read
    /// from the wire. Any failure poisons the session: this call and every later one fail.
    pub fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.recv.open(ct).inspect_err(|_| self.poisoned = true)
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session(..)")
    }
}

/// The ML-KEM-768 half of a v2 handshake, as it appears on the wire.
struct KemShare<'a> {
    pk: &'a [u8],
    ct: &'a [u8],
}

/// v1: `th = SHA-256("keylet/v1/ext/session" || E_s || A_s || E_e || A_e || n)`.
/// v2: `th = SHA-256("keylet/v2/ext/session" || E_s || A_s || E_e || A_e || n || kem_pk ||
/// kem_ct)` (ADR 0013 section 4.2). Both KEM fields have fixed lengths, so the concatenation
/// is unambiguous.
fn transcript_hash(
    labels: &Labels,
    ext_pub: &[u8; 32],
    app_pub: &[u8; 32],
    eph_ext: &[u8; 32],
    eph_app: &[u8; 32],
    n: &[u8; 16],
    kem: Option<&KemShare<'_>>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(labels.session);
    h.update(ext_pub);
    h.update(app_pub);
    h.update(eph_ext);
    h.update(eph_app);
    h.update(n);
    if let Some(k) = kem {
        h.update(k.pk);
        h.update(k.ct);
    }
    h.finalize().into()
}

/// The key schedule, the same from either side. `ikm` is the three exchanges in ADR order,
/// then (v2) the ML-KEM shared secret. Returns the session with `send`/`recv` set for `side`.
fn schedule(labels: &Labels, ikm: &[&[u8; 32]], th: &[u8; 32], app_side: bool) -> Session {
    let mut buf = Zeroizing::new(Vec::with_capacity(32 * ikm.len()));
    for d in ikm {
        buf.extend_from_slice(*d);
    }
    let hk = Hkdf::<Sha256>::new(Some(th), &buf);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(labels.keys, &mut *okm)
        .expect("64 bytes is a valid length");
    let mut e2a = Zeroizing::new([0u8; 32]);
    let mut a2e = Zeroizing::new([0u8; 32]);
    e2a.copy_from_slice(&okm[..32]);
    a2e.copy_from_slice(&okm[32..]);
    let e2a = Half::new(&e2a, labels, DIR_E2A);
    let a2e = Half::new(&a2e, labels, DIR_A2E);
    let (send, recv) = if app_side { (a2e, e2a) } else { (e2a, a2e) };
    Session {
        send,
        recv,
        poisoned: false,
    }
}

/// Parses and checks `kem_pk`: exact length, then the FIPS 203 section 7.2 modulus check.
fn kem_public(kem_pk: &[u8]) -> Result<EncapsulationKey768, Error> {
    let arr: &Key<EncapsulationKey768> = kem_pk.try_into().map_err(|_| Error::Kem)?;
    EncapsulationKey768::new(arr).map_err(|_| Error::Kem)
}

/// What the app sends back in `open2` for a v2 `open`, with the session.
pub struct OpenedV2 {
    /// The established session (the app's half).
    pub session: Session,
    /// `A_e`, the app's ephemeral X25519 public key.
    pub app_eph: [u8; 32],
    /// `kem_ct`, the ML-KEM-768 ciphertext ([`KEM_CT_LEN`] bytes).
    pub kem_ct: Vec<u8>,
    /// `conf`: a2e counter 0 over the empty plaintext (`ct || tag`).
    pub conf: Vec<u8>,
}

impl std::fmt::Debug for OpenedV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenedV2(..)")
    }
}

/// The app side of the session handshake.
pub struct Responder;

impl Responder {
    /// Handles the extension's `open` v1: `ext_pub` is `E_s`, `eph_pub` is `E_e`, `n` the
    /// session nonce. Returns the session, the app's ephemeral public key `A_e` and the
    /// confirmation (`ct || tag`, counter 0) for `open2`.
    ///
    /// Classical only. Callers must check [`version_accepted`]`(1)` first; this goes away with
    /// [`V1_ACCEPTED`].
    pub fn open(
        app: &StaticKey,
        ext_pub: &[u8; 32],
        eph_pub: &[u8; 32],
        n: &[u8; 16],
    ) -> Result<(Session, [u8; 32], Vec<u8>), Error> {
        Self::open_with(app, &StaticKey::generate()?, ext_pub, eph_pub, n)
    }

    /// As [`Responder::open`] with a caller-chosen `a_e`, for test vectors.
    #[cfg(any(test, feature = "test-util"))]
    pub fn open_with_eph(
        app: &StaticKey,
        app_eph: &StaticKey,
        ext_pub: &[u8; 32],
        eph_pub: &[u8; 32],
        n: &[u8; 16],
    ) -> Result<(Session, [u8; 32], Vec<u8>), Error> {
        Self::open_with(app, app_eph, ext_pub, eph_pub, n)
    }

    fn open_with(
        app: &StaticKey,
        a_e: &StaticKey,
        ext_pub: &[u8; 32],
        eph_pub: &[u8; 32],
        n: &[u8; 16],
    ) -> Result<(Session, [u8; 32], Vec<u8>), Error> {
        let d1 = a_e.dh(eph_pub)?;
        let d2 = app.dh(eph_pub)?;
        let d3 = a_e.dh(ext_pub)?;
        let app_eph_pub = a_e.public();
        let th = transcript_hash(&V1, ext_pub, &app.public(), eph_pub, &app_eph_pub, n, None);
        let mut session = schedule(&V1, &[&d1, &d2, &d3], &th, true);
        let conf = session.send.seal(b"")?;
        Ok((session, app_eph_pub, conf))
    }

    /// Handles the extension's `open` v2 (ADR 0013 section 4.2): as v1, plus `kem_pk`, the
    /// extension's fresh ML-KEM-768 encapsulation key. The app encapsulates to it, and
    /// `ikm = X25519(a_e,E_e) || X25519(a_s,E_e) || X25519(a_e,E_s) || ss_mlkem`, with `th`
    /// covering `kem_pk` and `kem_ct` and every label under `keylet/v2/ext/`.
    ///
    /// Fails with [`Error::Kem`] if `kem_pk` is not [`KEM_PK_LEN`] bytes or fails the FIPS 203
    /// encapsulation key check.
    pub fn open_v2(
        app: &StaticKey,
        ext_pub: &[u8; 32],
        eph_pub: &[u8; 32],
        n: &[u8; 16],
        kem_pk: &[u8],
    ) -> Result<OpenedV2, Error> {
        let mut m = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *m).map_err(|_| Error::Random)?;
        Self::open_v2_with(
            app,
            &StaticKey::generate()?,
            &m,
            ext_pub,
            eph_pub,
            n,
            kem_pk,
        )
    }

    /// As [`Responder::open_v2`] with a caller-chosen `a_e` and ML-KEM randomness `m`, for
    /// test vectors.
    #[cfg(any(test, feature = "test-util"))]
    pub fn open_v2_with_eph(
        app: &StaticKey,
        app_eph: &StaticKey,
        m: &[u8; 32],
        ext_pub: &[u8; 32],
        eph_pub: &[u8; 32],
        n: &[u8; 16],
        kem_pk: &[u8],
    ) -> Result<OpenedV2, Error> {
        Self::open_v2_with(app, app_eph, m, ext_pub, eph_pub, n, kem_pk)
    }

    fn open_v2_with(
        app: &StaticKey,
        a_e: &StaticKey,
        m: &[u8; 32],
        ext_pub: &[u8; 32],
        eph_pub: &[u8; 32],
        n: &[u8; 16],
        kem_pk: &[u8],
    ) -> Result<OpenedV2, Error> {
        // The KEM key is checked before any X25519 work, so a bad one costs nothing.
        let ek = kem_public(kem_pk)?;
        let d1 = a_e.dh(eph_pub)?;
        let d2 = app.dh(eph_pub)?;
        let d3 = a_e.dh(ext_pub)?;
        let (ct, ss) = ek.encapsulate_deterministic(&Array::from(*m));
        let ss = Zeroizing::new(<[u8; 32]>::from(ss));
        let kem_ct: Vec<u8> = ct.to_vec();
        let app_eph = a_e.public();
        let th = transcript_hash(
            &V2,
            ext_pub,
            &app.public(),
            eph_pub,
            &app_eph,
            n,
            Some(&KemShare {
                pk: kem_pk,
                ct: &kem_ct,
            }),
        );
        let mut session = schedule(&V2, &[&d1, &d2, &d3, &ss], &th, true);
        let conf = session.send.seal(b"")?;
        Ok(OpenedV2 {
            session,
            app_eph,
            kem_ct,
            conf,
        })
    }
}

/// The extension side, mirrored for tests (the real one is WebCrypto and
/// `@noble/post-quantum`).
#[cfg(any(test, feature = "test-util"))]
pub struct Initiator;

/// The extension's ephemeral ML-KEM-768 key pair for one v2 handshake (tests only).
#[cfg(any(test, feature = "test-util"))]
pub struct KemKeyPair(ml_kem::DecapsulationKey768);

#[cfg(any(test, feature = "test-util"))]
impl KemKeyPair {
    /// From the 64-byte FIPS 203 seed `d || z`.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        Self(ml_kem::DecapsulationKey768::from_seed(Array::from(*seed)))
    }

    /// A fresh random key pair.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 64]);
        getrandom::fill(&mut *seed).map_err(|_| Error::Random)?;
        Ok(Self::from_seed(&seed))
    }

    /// `kem_pk` ([`KEM_PK_LEN`] bytes).
    pub fn public(&self) -> Vec<u8> {
        use ml_kem::KeyExport;
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    fn decapsulate(&self, kem_ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        use ml_kem::Decapsulate;
        let ct: &ml_kem::ml_kem_768::Ciphertext = kem_ct.try_into().map_err(|_| Error::Kem)?;
        Ok(Zeroizing::new(self.0.decapsulate(ct).into()))
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Initiator {
    /// Computes the extension's v1 session from the app's `open2` (`A_e` and `conf`). `ext`
    /// is the extension static key, `eph` its ephemeral key, `app_pub` the stored `A_s`.
    /// Fails if `conf` does not authenticate (the app does not hold `a_s`).
    pub fn finish(
        ext: &StaticKey,
        eph: &StaticKey,
        app_pub: &[u8; 32],
        app_eph_pub: &[u8; 32],
        n: &[u8; 16],
        conf: &[u8],
    ) -> Result<Session, Error> {
        let d1 = eph.dh(app_eph_pub)?;
        let d2 = eph.dh(app_pub)?;
        let d3 = ext.dh(app_eph_pub)?;
        let th = transcript_hash(
            &V1,
            &ext.public(),
            app_pub,
            &eph.public(),
            app_eph_pub,
            n,
            None,
        );
        let s = schedule(&V1, &[&d1, &d2, &d3], &th, false);
        Self::confirm(s, conf)
    }

    /// The v2 counterpart: `kem` is the key pair whose public half went out as `kem_pk`, and
    /// `kem_ct` the app's ciphertext from `open2`. Fails on a wrong-length `kem_ct`, or if
    /// `conf` does not authenticate under the hybrid keys.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_v2(
        ext: &StaticKey,
        eph: &StaticKey,
        kem: &KemKeyPair,
        app_pub: &[u8; 32],
        app_eph_pub: &[u8; 32],
        n: &[u8; 16],
        kem_ct: &[u8],
        conf: &[u8],
    ) -> Result<Session, Error> {
        let ss = kem.decapsulate(kem_ct)?;
        let d1 = eph.dh(app_eph_pub)?;
        let d2 = eph.dh(app_pub)?;
        let d3 = ext.dh(app_eph_pub)?;
        let kem_pk = kem.public();
        let th = transcript_hash(
            &V2,
            &ext.public(),
            app_pub,
            &eph.public(),
            app_eph_pub,
            n,
            Some(&KemShare {
                pk: &kem_pk,
                ct: kem_ct,
            }),
        );
        let s = schedule(&V2, &[&d1, &d2, &d3, &ss], &th, false);
        Self::confirm(s, conf)
    }

    fn confirm(mut s: Session, conf: &[u8]) -> Result<Session, Error> {
        if !s.open(conf)?.is_empty() {
            return Err(Error::Authentication);
        }
        Ok(s)
    }
}

/// The v1 transcript hash, for the vectors.
#[cfg(any(test, feature = "test-util"))]
pub fn session_th(
    ext_pub: &[u8; 32],
    app_pub: &[u8; 32],
    eph_ext: &[u8; 32],
    eph_app: &[u8; 32],
    n: &[u8; 16],
) -> [u8; 32] {
    transcript_hash(&V1, ext_pub, app_pub, eph_ext, eph_app, n, None)
}

/// The v2 transcript hash, for the vectors.
#[cfg(any(test, feature = "test-util"))]
pub fn session_th_v2(
    ext_pub: &[u8; 32],
    app_pub: &[u8; 32],
    eph_ext: &[u8; 32],
    eph_app: &[u8; 32],
    n: &[u8; 16],
    kem_pk: &[u8],
    kem_ct: &[u8],
) -> [u8; 32] {
    transcript_hash(
        &V2,
        ext_pub,
        app_pub,
        eph_ext,
        eph_app,
        n,
        Some(&KemShare {
            pk: kem_pk,
            ct: kem_ct,
        }),
    )
}

/// Test access to derived keys, for the vectors.
#[cfg(any(test, feature = "test-util"))]
impl Session {
    /// `(send key, receive key)`; wipe after use.
    pub fn keys(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        (Zeroizing::new(self.send.key), Zeroizing::new(self.recv.key))
    }
}

#[cfg(test)]
mod tests;
