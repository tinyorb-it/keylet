//! The channel between the Keylet browser extension and the Mac app (ADR 0006 sections 2
//! and 3, CRYPTO section 10).
//!
//! Sans-IO: this crate turns keys, nonces and byte strings into keys, SAS numbers and sealed
//! frames. Transport, base64url and JSON framing live in the callers.
//!
//! - [`pair_sas`] gives the six-digit number both sides show during pairing.
//! - [`Responder::open`] is the app side of a session handshake. It returns the app's
//!   ephemeral public key and the confirmation frame for `open2`, and a [`Session`].
//! - [`Session::seal`] (app to extension, counters from 1) and [`Session::open`] (extension
//!   to app, counters from 0) carry the traffic. The receiver tracks the counter itself, so
//!   a replay, gap or reorder fails, and any failure poisons the session for good.

#![forbid(unsafe_code)]

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const PAIR_SALT: &[u8] = b"keylet/v1/ext/pair";
const SAS_INFO: &[u8] = b"keylet/v1/ext/sas";
const SESSION_LABEL: &[u8] = b"keylet/v1/ext/session";
const KEYS_INFO: &[u8] = b"keylet/v1/ext/keys";
const AAD_PREFIX: &[u8] = b"keylet/v1/ext/m";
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
    dir: u8,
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

    fn aad(&self) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[..15].copy_from_slice(AAD_PREFIX);
        a[15] = self.dir;
        a
    }

    fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>, Error> {
        let next = self.counter.checked_add(1).ok_or(Error::Poisoned)?;
        let ct = self
            .cipher()
            .encrypt(
                &self.nonce(),
                Payload {
                    msg: pt,
                    aad: &self.aad(),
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
                    aad: &self.aad(),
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

/// `th = SHA-256("keylet/v1/ext/session" || E_s || A_s || E_e || A_e || n)`.
fn transcript_hash(
    ext_pub: &[u8; 32],
    app_pub: &[u8; 32],
    eph_ext: &[u8; 32],
    eph_app: &[u8; 32],
    n: &[u8; 16],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SESSION_LABEL);
    h.update(ext_pub);
    h.update(app_pub);
    h.update(eph_ext);
    h.update(eph_app);
    h.update(n);
    h.finalize().into()
}

/// The key schedule, the same from either side. `dh` are the three exchanges in ADR order.
/// Returns `(k_e2a, k_a2e)`.
fn schedule(dh: [&[u8; 32]; 3], th: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    for d in dh {
        ikm.extend_from_slice(d);
    }
    let hk = Hkdf::<Sha256>::new(Some(th), &ikm);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(KEYS_INFO, &mut *okm)
        .expect("64 bytes is a valid length");
    let mut e2a = Zeroizing::new([0u8; 32]);
    let mut a2e = Zeroizing::new([0u8; 32]);
    e2a.copy_from_slice(&okm[..32]);
    a2e.copy_from_slice(&okm[32..]);
    (e2a, a2e)
}

/// The app side of the session handshake.
pub struct Responder;

impl Responder {
    /// Handles the extension's `open`: `ext_pub` is `E_s`, `eph_pub` is `E_e`, `n` the
    /// session nonce. Returns the session, the app's ephemeral public key `A_e` and the
    /// confirmation (`ct || tag`, counter 0) for `open2`.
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
        let th = transcript_hash(ext_pub, &app.public(), eph_pub, &app_eph_pub, n);
        let (e2a, a2e) = schedule([&d1, &d2, &d3], &th);
        let mut send = Half {
            key: *a2e,
            dir: DIR_A2E,
            counter: 0,
        };
        let recv = Half {
            key: *e2a,
            dir: DIR_E2A,
            counter: 0,
        };
        let conf = send.seal(b"")?;
        Ok((
            Session {
                send,
                recv,
                poisoned: false,
            },
            app_eph_pub,
            conf,
        ))
    }
}

/// The extension side, mirrored for tests (the real one is WebCrypto).
#[cfg(any(test, feature = "test-util"))]
pub struct Initiator;

#[cfg(any(test, feature = "test-util"))]
impl Initiator {
    /// Computes the extension's session from the app's `open2` (`A_e` and `conf`). `ext` is
    /// the extension static key, `eph` its ephemeral key, `app_pub` the stored `A_s`.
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
        let th = transcript_hash(&ext.public(), app_pub, &eph.public(), app_eph_pub, n);
        let (e2a, a2e) = schedule([&d1, &d2, &d3], &th);
        let mut s = Session {
            send: Half {
                key: *e2a,
                dir: DIR_E2A,
                counter: 0,
            },
            recv: Half {
                key: *a2e,
                dir: DIR_A2E,
                counter: 0,
            },
            poisoned: false,
        };
        if !s.open(conf)?.is_empty() {
            return Err(Error::Authentication);
        }
        Ok(s)
    }
}

/// The transcript hash, for the vectors.
#[cfg(any(test, feature = "test-util"))]
pub fn session_th(
    ext_pub: &[u8; 32],
    app_pub: &[u8; 32],
    eph_ext: &[u8; 32],
    eph_app: &[u8; 32],
    n: &[u8; 16],
) -> [u8; 32] {
    transcript_hash(ext_pub, app_pub, eph_ext, eph_app, n)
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
