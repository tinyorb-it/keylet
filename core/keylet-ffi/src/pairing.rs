//! Adding a device over the home network with a QR code or the six-word code (CRYPTO §8.2, §8.7,
//! ADR 0003 §9).
//!
//! This is the transport the desktop app already runs (`web/desktop/src-tauri/src/pair.rs`),
//! exposed to Swift and Kotlin as one polled session object. Nothing about the handshake, the
//! channel or the Welcome changes: the bytes still come from `keylet-pair` and
//! `UnlockedVault::sponsor`. This file only moves them over UDP and TCP.
//!
//! The roles are fixed: the **sponsor** (already in the vault) shows the code and listens; the
//! **joiner** (a new device) types it. The sponsor is the CPace *displayer*, the joiner the
//! *scanner*.
//!
//! - **Codes:** the sponsor offers a QR (`QrPayload`, its 16-byte secret is the CPace password) and
//!   the six words at once. The first PAKE message does not say which one the joiner used, so each
//!   offer has its own TCP listener and its own name in discovery; the wire format is the same for
//!   both. The QR is replaced every [`QR_ROTATE`] and each one is refused [`QR_LIFE`] after it was
//!   made, so a code on screen always has a minute left. The first PAKE message on **any** offer
//!   ends them all: one attempt per session.
//! - **Discovery:** the joiner sends a UDP probe naming `lan_instance_name(code)` (it leaks only
//!   the first word, ADR 0003 §9) to the broadcast address; the sponsor answers with its TCP port.
//!   Pairing v2 (ADR 0013 §4.1) probes with `KEYLETPAIR2` and also `KEYLETPAIR1`; a sponsor answers
//!   each in kind. A joiner that hears only v1 answers for a few rounds stops with "Update Keylet
//!   on the other device first". That answer is a shortcut, never a switch: a v2 answer relaxes
//!   nothing, and the version is enforced again inside the authenticated Hello.
//! - **Channel:** TCP, frames are `u32 BE length || bytes`. Before the emoji check a frame is at
//!   most [`PRE_AUTH_MAX`] bytes.
//! - **Joiner record:** `sponsor` needs the joiner's `DeviceRecord` (KDF class, name), which the
//!   handshake's Hello does not carry. The joiner sends it right after the emoji appear, through
//!   the handshake (`send_record`: sealed to the sponsor's X-Wing key, kind 0x17, inside the
//!   channel), and the sponsor accepts it only if its device id and three public keys equal the
//!   signed Hello that the user is about to confirm.
//! - **Delivery:** after "They match" and the master password (checked by `KeyletVault::sponsor`),
//!   the sponsor sends the Welcome through the handshake (sealed to the joiner's X-Wing key, kind
//!   0x16, inside the channel; there is no unsealed path), then the export (pinned by length and
//!   hash in the Welcome, encrypted under OLK) as one more frame.
//!
//! One wrong code ends the handshake for good (CPace gives one guess), so a failed attempt ends
//! the session and the user starts again with a new code.
//!
//! The platform drives a session by polling [`PairSession::status`]; there are no callbacks.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use keylet_pair::code::{
    CodeError, QR_PREFIX, QrPayload, WordCode, lan_instance_name, lan_instance_name_qr,
};
use keylet_pair::{Handshake, HelloFields, PairError, State};
use keylet_vault::DeviceKeys;
use keylet_vault::keylet_sync::DeviceRecord;
use zeroize::Zeroizing;

use crate::{KeyletError, KeyletVault, SponsorBundle};

/// The UDP port a sponsor answers probes on (the desktop app uses the same one).
pub const DISCOVERY_PORT: u16 = 47831;
/// Probe magic of pairing v1 peers. Still answered, so an old joiner reaches the handshake and the
/// sponsor can tell the user to update it.
const MAGIC_V1: &[u8] = b"KEYLETPAIR1";
/// Probe magic of pairing v2.
const MAGIC_V2: &[u8] = b"KEYLETPAIR2";
/// Probe rounds with only v1 answers before a joiner gives up on an old sponsor.
const OUTDATED_ROUNDS: u32 = 3;
/// Largest frame accepted before the emoji are confirmed. The largest pre-auth frames of pairing
/// v2 (the Hello, the sealed joiner record, the sealed Welcome with an RPK) are under 3 KiB, so
/// the v1 cap still fits them with room to spare (ADR 0013 P1-7; checked in the tests).
const PRE_AUTH_MAX: usize = 8 * 1024;
/// Largest Welcome or export frame (`MAX_EXPORT_LEN` is 256 MiB).
const BULK_MAX: usize = 257 * 1024 * 1024;
/// How long the sponsor waits for a joiner, and the joiner for a sponsor.
const WAIT: Duration = Duration::from_secs(5 * 60);
/// A QR is accepted for this long after it was made (CRYPTO §8.2).
const QR_LIFE: Duration = Duration::from_secs(120);
/// A new QR replaces the one on screen after this long.
const QR_ROTATE: Duration = Duration::from_secs(60);
/// A silent peer ends the joiner's session after this.
const IO_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How long the sponsor gives a peer for each whole frame, however slowly its bytes drip in. A
/// connection whose first frame takes longer is dropped, and the sponsor goes back to accepting.
const SPONSOR_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The UDP responder answers each source address at most once per this.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// How many unfinished first messages a sponsor reads at once for each secret. One more pushes out
/// the oldest: a real device sends its message at once, a stalling one does not.
const MAX_UNREAD: usize = 16;
/// How often a waiting sponsor looks at its connections.
const POLL: Duration = Duration::from_millis(50);

/// Which side of the pairing this device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PairRole {
    /// Already in the vault: shows the code, admits the new device.
    Sponsor,
    /// A new device with no vault yet: types the code.
    Joiner,
}

/// Where a pairing stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PairPhase {
    /// Sponsor: showing the code. Joiner: looking for the sponsor.
    Waiting,
    /// The four emoji are on screen; the user answers.
    Confirm,
    Done,
    Failed,
}

/// A snapshot of a pairing for the UI. Cheap to poll.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairStatus {
    pub role: PairRole,
    pub phase: PairPhase,
    /// The four emoji, once known (empty before that).
    pub sas: Vec<String>,
    /// The other device's platform label, once known.
    pub peer: Option<String>,
    /// Why it failed, in a sentence for a person. Set only when `phase` is `Failed`.
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
enum PairFailure {
    #[error("Couldn't find the other device on this network.")]
    NotFound,
    #[error("The code didn't match, or the connection was lost. Start again with a new code.")]
    Failed,
    #[error("Pairing was cancelled.")]
    Cancelled,
    #[error("Pairing took too long.")]
    Timeout,
    #[error("Update Keylet on the other device first.")]
    PeerOutdated,
    #[error("Update Keylet on this device first.")]
    PeerNewer,
}

/// What the user is told about a handshake failure: an old or new peer gets its own message, any
/// other failure the generic one (it gives an attacker nothing to tell apart).
fn failure(e: PairError) -> PairFailure {
    match e {
        PairError::PeerOutdated => PairFailure::PeerOutdated,
        PairError::PeerNewer => PairFailure::PeerNewer,
        _ => PairFailure::Failed,
    }
}

impl From<PairFailure> for KeyletError {
    fn from(e: PairFailure) -> Self {
        KeyletError::InvalidInput {
            message: e.to_string(),
        }
    }
}

// ------------------------------------------------------------------ framing

fn write_frame(s: &mut impl Write, data: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| std::io::Error::other("frame too large"))?;
    s.write_all(&len.to_be_bytes())?;
    s.write_all(data)?;
    s.flush()
}

fn read_frame(s: &mut impl Read, max: usize) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(std::io::Error::other("frame too large"));
    }
    // Grown as bytes arrive, so a lying length cannot make us allocate up front.
    let mut buf = Vec::new();
    s.take(len as u64).read_to_end(&mut buf)?;
    if buf.len() == len {
        Ok(buf)
    } else {
        Err(std::io::ErrorKind::UnexpectedEof.into())
    }
}

/// Reads from a socket until a fixed moment. A socket's own timeout starts again with every byte,
/// so a peer that drips could hold us for hours.
struct Until<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        // Apple systems refuse a new timeout on a socket the peer has reset, but still return the
        // bytes that had arrived.
        let _ = self.stream.set_read_timeout(Some(left));
        self.stream.read(buf)
    }
}

/// One whole frame before `deadline`. Puts the socket's own read timeout back.
fn read_frame_by(
    stream: &mut TcpStream,
    max: usize,
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let before = stream.read_timeout();
    let frame = read_frame(
        &mut Until {
            stream: &mut *stream,
            deadline,
        },
        max,
    )?;
    if let Ok(before) = before {
        let _ = stream.set_read_timeout(before);
    }
    Ok(frame)
}

// ------------------------------------------------------------------ session

struct Inner {
    hs: Handshake,
    /// A clone of the socket, so calls can write while the thread reads.
    stream: Option<TcpStream>,
    peer: Option<String>,
    sas: Vec<String>,
    /// Sponsor: the QR on screen and when it stops being accepted. Contains its secret.
    qr: Option<(Zeroizing<String>, Instant)>,
    /// Sponsor: the verified joiner record.
    joiner_record: Option<Vec<u8>>,
    /// Joiner: the export (the Welcome is held by the handshake until the user confirms).
    export: Option<Vec<u8>>,
    welcome_in: bool,
    confirmed: bool,
    phase: PairPhase,
    error: Option<String>,
}

struct Session {
    role: PairRole,
    inner: Mutex<Inner>,
    cv: Condvar,
    cancelled: AtomicBool,
}

impl Session {
    fn new(role: PairRole, hs: Handshake) -> Arc<Self> {
        Arc::new(Self {
            role,
            inner: Mutex::new(Inner {
                hs,
                stream: None,
                peer: None,
                sas: Vec::new(),
                qr: None,
                joiner_record: None,
                export: None,
                welcome_in: false,
                confirmed: false,
                phase: PairPhase::Waiting,
                error: None,
            }),
            cv: Condvar::new(),
            cancelled: AtomicBool::new(false),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_phase(&self, phase: PairPhase, error: Option<String>) {
        {
            let mut g = self.lock();
            // A finished session stays finished.
            if matches!(g.phase, PairPhase::Done | PairPhase::Failed) {
                return;
            }
            g.phase = phase;
            g.error = error;
            if phase != PairPhase::Waiting {
                g.qr = None;
            }
            if phase == PairPhase::Failed {
                g.hs.abort();
                g.sas.clear();
                g.joiner_record = None;
                g.export = None;
                if let Some(s) = &g.stream {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            }
        }
        self.cv.notify_all();
    }

    fn fail(&self, e: &PairFailure) {
        self.set_phase(PairPhase::Failed, Some(e.to_string()));
    }

    fn status(&self) -> PairStatus {
        let g = self.lock();
        PairStatus {
            role: self.role,
            phase: g.phase,
            sas: g.sas.clone(),
            peer: g.peer.clone(),
            error: g.error.clone(),
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.fail(&PairFailure::Cancelled);
    }

    /// The text of the QR to show: only for a sponsor that still waits, and only while that QR is
    /// accepted.
    fn qr(&self) -> Option<Zeroizing<String>> {
        if self.role != PairRole::Sponsor || self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let g = self.lock();
        if g.phase != PairPhase::Waiting {
            return None;
        }
        g.qr.as_ref()
            .filter(|(_, expires)| Instant::now() < *expires)
            .map(|(text, _)| text.clone())
    }

    /// Shared by both threads: runs the handshake frames until the emoji are ready. With a `limit`
    /// (the sponsor), each frame must arrive whole within it; without one (the joiner), the
    /// socket's own timeout applies.
    fn run_handshake(
        &self,
        stream: &mut TcpStream,
        first: Option<Vec<u8>>,
        limit: Option<Duration>,
    ) -> Result<(), PairFailure> {
        if let Some(f) = first {
            write_frame(stream, &f).map_err(|_| PairFailure::Failed)?;
        }
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(PairFailure::Cancelled);
            }
            if self.lock().hs.state() == State::SasReady {
                return Ok(());
            }
            let frame = match limit {
                Some(limit) => read_frame_by(stream, PRE_AUTH_MAX, Instant::now() + limit),
                None => read_frame(stream, PRE_AUTH_MAX),
            }
            .map_err(|_| PairFailure::Failed)?;
            let out = self.lock().hs.handle(&frame).map_err(failure)?;
            for f in out {
                write_frame(stream, &f).map_err(|_| PairFailure::Failed)?;
            }
        }
    }

    fn show_sas(&self) {
        {
            let mut g = self.lock();
            // Both roles are still waiting here unless the session ended meanwhile.
            if g.phase != PairPhase::Waiting {
                return;
            }
            g.sas =
                g.hs.sas()
                    .map(|s| s.iter().map(|e| e.emoji.to_owned()).collect())
                    .unwrap_or_default();
            g.peer = g.hs.peer_hello().map(|p| p.platform.clone());
        }
        self.set_phase(PairPhase::Confirm, None);
    }

    /// Sponsor: "They match" and the vault admitted the joiner. Sends the Welcome, then the export.
    fn deliver(&self, welcome: &[u8], export: &[u8]) -> Result<(), PairFailure> {
        let (frame, mut stream) = {
            let mut g = self.lock();
            if g.phase != PairPhase::Confirm {
                return Err(PairFailure::Failed);
            }
            let frame = g.hs.confirm(welcome).map_err(|_| PairFailure::Failed)?;
            let stream = g
                .stream
                .as_ref()
                .and_then(|s| s.try_clone().ok())
                .ok_or(PairFailure::Failed)?;
            (frame, stream)
        };
        let sent = write_frame(&mut stream, &frame).and_then(|()| write_frame(&mut stream, export));
        if sent.is_err() {
            self.fail(&PairFailure::Failed);
            return Err(PairFailure::Failed);
        }
        self.set_phase(PairPhase::Done, None);
        Ok(())
    }

    /// Joiner: "They match". Waits for the Welcome and export, then returns them.
    fn take_artifacts(&self, wait: Duration) -> Result<(Vec<u8>, Vec<u8>), PairFailure> {
        let deadline = Instant::now() + wait;
        let mut g = self.lock();
        if !g.confirmed {
            if g.phase != PairPhase::Confirm {
                return Err(PairFailure::Failed);
            }
            g.hs.confirm_joiner().map_err(|_| PairFailure::Failed)?;
            g.confirmed = true;
        }
        loop {
            if g.phase == PairPhase::Failed {
                return Err(PairFailure::Failed);
            }
            if g.welcome_in && g.export.is_some() {
                let welcome =
                    g.hs.welcome()
                        .map(<[u8]>::to_vec)
                        .ok_or(PairFailure::Failed)?;
                let export = g.export.clone().ok_or(PairFailure::Failed)?;
                return Ok((welcome, export));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(PairFailure::Timeout);
            }
            g = self
                .cv
                .wait_timeout(g, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

// ------------------------------------------------------------------ discovery

/// The names a sponsor answers to, each with the TCP port of its offer.
type Names = Arc<Mutex<Vec<(String, u16)>>>;

fn set_names(names: &Names, list: Vec<(String, u16)>) {
    *names.lock().unwrap_or_else(|e| e.into_inner()) = list;
}

/// Sponsor side: answers probes for the current names with their TCP port, until `stop` is set or
/// the session is cancelled.
fn respond_to_probes(sock: UdpSocket, names: Names, stop: Arc<AtomicBool>, s: Arc<Session>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let mut buf = [0u8; 128];
    let mut last_answer: HashMap<(IpAddr, bool), Instant> = HashMap::new();
    while !stop.load(Ordering::SeqCst) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        // Each probe is answered in its own version's format.
        let answer = {
            let names = names.lock().unwrap_or_else(|e| e.into_inner());
            [MAGIC_V2, MAGIC_V1].iter().find_map(|magic| {
                names.iter().find_map(|(name, port)| {
                    let want = [magic, name.as_bytes()].concat();
                    (buf[..n] == want[..]).then(|| (*magic == MAGIC_V2, want, *port))
                })
            })
        };
        let Some((v2, mut reply, port)) = answer else {
            continue;
        };
        let now = Instant::now();
        if last_answer.len() > 1024 {
            last_answer.retain(|_, t| now.duration_since(*t) < PROBE_INTERVAL);
        }
        let key = (from.ip(), v2);
        if last_answer
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < PROBE_INTERVAL)
        {
            continue;
        }
        last_answer.insert(key, now);
        reply.extend_from_slice(&port.to_be_bytes());
        // Cancel counts from the moment it returns, not from the sponsor thread's next turn. It
        // takes this lock after it sets the flag, so no answer can leave once it is done.
        let _open = s.lock();
        if s.cancelled.load(Ordering::SeqCst) {
            return;
        }
        let _ = sock.send_to(&reply, from);
    }
}

/// Joiner side: asks the `targets` until a v2 sponsor answers; returns its address. Only v1
/// answers for [`OUTDATED_ROUNDS`] rounds means the sponsor needs an update.
fn find_sponsor(
    name: &str,
    targets: &[SocketAddr],
    cancelled: &AtomicBool,
) -> Result<SocketAddr, PairFailure> {
    // One socket per address family; a family that cannot bind is skipped.
    let sock4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok();
    let sock6 = if targets.iter().any(SocketAddr::is_ipv6) {
        UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()
    } else {
        None
    };
    if sock4.is_none() && sock6.is_none() {
        return Err(PairFailure::NotFound);
    }
    let socks: Vec<&UdpSocket> = sock4.iter().chain(sock6.iter()).collect();
    for sock in &socks {
        let _ = sock.set_broadcast(true);
        let _ = sock.set_read_timeout(Some(Duration::from_millis(500 / socks.len() as u64)));
    }
    let probe = [MAGIC_V2, name.as_bytes()].concat();
    let probe_v1 = [MAGIC_V1, name.as_bytes()].concat();
    let deadline = Instant::now() + WAIT;
    let mut buf = [0u8; 128];
    let mut v1_rounds = 0;
    while Instant::now() < deadline {
        if cancelled.load(Ordering::SeqCst) {
            return Err(PairFailure::Cancelled);
        }
        for t in targets {
            let sock = if t.is_ipv6() { &sock6 } else { &sock4 };
            if let Some(sock) = sock {
                let _ = sock.send_to(&probe, t);
                let _ = sock.send_to(&probe_v1, t);
            }
        }
        let mut v1_seen = false;
        // Collect answers for a moment, then probe again.
        let round_end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < round_end {
            if cancelled.load(Ordering::SeqCst) {
                return Err(PairFailure::Cancelled);
            }
            let mut got = None;
            for sock in &socks {
                if let Ok(r) = sock.recv_from(&mut buf) {
                    got = Some(r);
                    break;
                }
            }
            let Some((n, from)) = got else {
                continue;
            };
            if n == probe.len() + 2 && buf[..probe.len()] == probe[..] {
                let port = u16::from_be_bytes([buf[probe.len()], buf[probe.len() + 1]]);
                return Ok(SocketAddr::new(from.ip(), port));
            }
            if n == probe_v1.len() + 2 && buf[..probe_v1.len()] == probe_v1[..] {
                v1_seen = true;
            }
        }
        if v1_seen {
            v1_rounds += 1;
            if v1_rounds >= OUTDATED_ROUNDS {
                return Err(PairFailure::PeerOutdated);
            }
        }
    }
    Err(PairFailure::NotFound)
}

// ------------------------------------------------------------------ start

fn keys_from_blob(blob: &[u8]) -> Option<DeviceKeys> {
    let arr: [u8; keylet_crypto::DEVICE_SECRET_LEN] = blob.try_into().ok()?;
    Some(DeviceKeys::from_secret_bytes(&arr))
}

/// What the sponsor needs to take part.
struct SponsorConfig {
    keys: Zeroizing<Vec<u8>>,
    device_id: [u8; 16],
    platform: String,
    /// UDP port for discovery (`0` = any, for tests).
    discovery_port: u16,
    /// [`QR_ROTATE`] and [`QR_LIFE`]; tests shorten them.
    qr_rotate: Duration,
    qr_life: Duration,
}

/// A new connection whose first frame is still arriving. Read without blocking, so it holds up
/// neither the others nor the next QR.
struct Unread {
    stream: TcpStream,
    /// The frame so far, with its length.
    got: Vec<u8>,
    deadline: Instant,
}

impl Unread {
    /// Takes what has arrived. `Some(true)` once the frame is whole, `None` if the connection
    /// must be dropped: it ended, broke the framing, or ran out of time.
    fn poll(&mut self) -> Option<bool> {
        let mut buf = [0u8; 4096];
        loop {
            // Checked after each read too: it may have ended just as the time did.
            if Instant::now() >= self.deadline {
                return None;
            }
            let want = match self.got.first_chunk::<4>() {
                None => 4,
                Some(len) => {
                    let len = u32::from_be_bytes(*len) as usize;
                    if len > PRE_AUTH_MAX {
                        return None;
                    }
                    4 + len
                }
            };
            // Never past this frame: what follows belongs to the handshake.
            let left = want - self.got.len();
            if left == 0 {
                return Some(true);
            }
            let max = left.min(buf.len());
            match self.stream.read(&mut buf[..max]) {
                Ok(0) => return None,
                Ok(n) => self.got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Some(false),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }
}

/// One secret a joiner may use, with the listener that serves only that secret.
struct Offer {
    prs: Zeroizing<Vec<u8>>,
    name: String,
    listener: TcpListener,
    port: u16,
    /// When a QR stops being accepted. The six words last as long as the session.
    expires: Option<Instant>,
    /// Its connections that have not sent a whole first message, oldest first.
    unread: Vec<Unread>,
}

impl Offer {
    fn new(prs: &[u8], name: String, expires: Option<Instant>) -> Option<Self> {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        listener.set_nonblocking(true).ok()?;
        let port = listener.local_addr().ok()?.port();
        Some(Self {
            prs: Zeroizing::new(prs.to_vec()),
            name,
            listener,
            port,
            expires,
            unread: Vec::new(),
        })
    }

    /// A fresh QR: its text, and the offer behind it.
    fn qr(expires: Instant) -> Option<(Zeroizing<String>, Self)> {
        let qr = QrPayload::generate(true, true).ok()?;
        let name = lan_instance_name_qr(&qr.secret);
        let offer = Self::new(&qr.secret, name, Some(expires))?;
        Some((qr.encode(), offer))
    }

    fn expired(&self) -> bool {
        self.expires.is_some_and(|t| Instant::now() >= t)
    }

    /// Takes one new connection, if there is one. Its first frame must arrive whole within
    /// [`SPONSOR_IO_TIMEOUT`], and before the offer expires or the session times out.
    fn accept(&mut self, session_deadline: Instant) -> bool {
        // An error is nothing waiting, or a connection that died before we took it.
        let Ok((stream, _)) = self.listener.accept() else {
            return false;
        };
        if stream.set_nonblocking(true).is_ok() {
            let limit = (Instant::now() + SPONSOR_IO_TIMEOUT).min(session_deadline);
            if self.unread.len() >= MAX_UNREAD {
                self.unread.remove(0);
            }
            self.unread.push(Unread {
                stream,
                got: Vec::new(),
                deadline: self.expires.map_or(limit, |t| t.min(limit)),
            });
        }
        true
    }

    /// The next connection whose first message is whole, with that message. Drops the ones that
    /// broke the rules.
    fn next_ready(&mut self) -> Option<(TcpStream, Vec<u8>)> {
        let mut i = 0;
        while let Some(u) = self.unread.get_mut(i) {
            match u.poll() {
                Some(false) => i += 1,
                Some(true) => {
                    let u = self.unread.remove(i);
                    return Some((u.stream, u.got[4..].to_vec()));
                }
                None => {
                    self.unread.remove(i);
                }
            }
        }
        None
    }
}

/// Everything a sponsor currently accepts: the words, the QR on screen and the one before it.
struct Offers {
    list: Vec<Offer>,
    names: Names,
    rotate: Duration,
    life: Duration,
    next_qr: Instant,
    /// Ends the thread that answers probes.
    stop: Arc<AtomicBool>,
}

impl Offers {
    /// Drops expired QRs (closing their listeners) and puts a new one on screen when it is due.
    fn refresh(&mut self, s: &Session) {
        let before = self.list.len();
        self.list.retain(|o| !o.expired());
        let mut changed = self.list.len() != before;
        let now = Instant::now();
        if now >= self.next_qr {
            // If one cannot be made, show none rather than one that is about to expire; the
            // words still work, and the next interval tries again.
            self.next_qr = now + self.rotate;
            let expires = now + self.life;
            let fresh = Offer::qr(expires).map(|(text, offer)| {
                self.list.push(offer);
                (text, expires)
            });
            {
                let mut g = s.lock();
                // Not after a cancel that landed since the caller looked.
                if g.phase == PairPhase::Waiting {
                    g.qr = fresh;
                }
            }
            changed = true;
        }
        if changed {
            set_names(
                &self.names,
                self.list.iter().map(|o| (o.name.clone(), o.port)).collect(),
            );
        }
    }
}

impl Drop for Offers {
    /// Whatever ended the wait, no name is answered after it, and the discovery port is let go.
    fn drop(&mut self) {
        set_names(&self.names, Vec::new());
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Makes a fresh displayer-side handshake for one offer's secret.
type MakeHandshake = dyn Fn(&[u8]) -> Option<Handshake>;

/// The discovery socket. A session cancelled just before this one may hold the port for a moment.
fn bind_discovery(port: u16) -> Result<UdpSocket, PairFailure> {
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
            Ok(sock) => return Ok(sock),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < end => {
                std::thread::sleep(POLL);
            }
            Err(_) => return Err(PairFailure::Failed),
        }
    }
}

/// Starts the sponsor: listens and pairs with the first device that knows `code` or the QR.
/// Returns the session and the UDP port in use.
fn start_sponsor(cfg: SponsorConfig, code: &WordCode) -> Result<(Arc<Session>, u16), PairFailure> {
    // Every connection gets a fresh handshake, so one that fails early leaves nothing behind.
    let (blob, device_id, platform) = (cfg.keys.clone(), cfg.device_id, cfg.platform.clone());
    let make_hs = move |prs: &[u8]| -> Option<Handshake> {
        let keys = keys_from_blob(&blob)?;
        let fields = HelloFields::from_keys(&keys, device_id, &platform);
        Some(Handshake::displayer(prs, true, &keys, fields))
    };
    let words = Offer::new(code.prs(), lan_instance_name(code), None).ok_or(PairFailure::Failed)?;
    let udp = bind_discovery(cfg.discovery_port)?;
    let udp_port = udp.local_addr().map_err(|_| PairFailure::Failed)?.port();
    let session = Session::new(
        PairRole::Sponsor,
        make_hs(code.prs()).ok_or(PairFailure::Failed)?,
    );
    let names = Names::default();
    let stop = Arc::new(AtomicBool::new(false));
    let mut offers = Offers {
        list: vec![words],
        names: Arc::clone(&names),
        rotate: cfg.qr_rotate,
        life: cfg.qr_life,
        next_qr: Instant::now(),
        stop: Arc::clone(&stop),
    };
    // Here and not in the thread, so the QR is there as soon as this returns.
    offers.refresh(&session);

    let s = Arc::clone(&session);
    std::thread::spawn(move || respond_to_probes(udp, names, stop, s));
    let s = Arc::clone(&session);
    std::thread::spawn(move || sponsor_thread(&s, offers, &make_hs));
    Ok((session, udp_port))
}

/// The connection that spent the session's one attempt, and the frames to answer it with.
type Contact = (TcpStream, Vec<Vec<u8>>);

/// A whole first (PAKE) message: feeds it to a fresh handshake for this offer's secret.
///
/// `Ok(None)` (not a PAKE message) drops the connection and leaves the session as it was. Once the
/// message is valid the session's one attempt is spent: the QR is gone, the caller closes every
/// offer, and any later failure ends the session. Returns the connection and our reply.
fn first_contact(
    s: &Session,
    stream: TcpStream,
    frame: &[u8],
    prs: &[u8],
    make_hs: &MakeHandshake,
) -> Result<Option<Contact>, PairFailure> {
    // macOS refuses these once the peer has hung up. The message still counts as the one
    // attempt, and reads and writes on such a connection return at once anyway.
    let _ = stream.set_read_timeout(Some(SPONSOR_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SPONSOR_IO_TIMEOUT));
    let ready = stream
        .set_nonblocking(false)
        .and_then(|()| stream.try_clone());
    let Ok(for_cancel) = ready else {
        return Ok(None);
    };
    let Some(mut hs) = make_hs(prs) else {
        return Ok(None);
    };
    let Ok(out) = hs.handle(frame) else {
        return Ok(None);
    };
    {
        let mut g = s.lock();
        if g.phase != PairPhase::Waiting {
            return Err(PairFailure::Cancelled);
        }
        g.hs = hs;
        g.qr = None;
        // So Cancel can close it from here on.
        g.stream = Some(for_cancel);
    }
    Ok(Some((stream, out)))
}

/// Waits for the first valid first message on any offer.
fn wait_for_contact(
    s: &Session,
    offers: &mut Offers,
    make_hs: &MakeHandshake,
) -> Result<Contact, PairFailure> {
    let deadline = Instant::now() + WAIT;
    // Nothing in this loop blocks, so Cancel, expiry and the next QR are never late.
    loop {
        if s.cancelled.load(Ordering::SeqCst) {
            return Err(PairFailure::Cancelled);
        }
        if Instant::now() > deadline {
            return Err(PairFailure::Timeout);
        }
        offers.refresh(s);
        let mut idle = true;
        for offer in &mut offers.list {
            idle &= !offer.accept(deadline);
            while let Some((st, frame)) = offer.next_ready() {
                if let Some(found) = first_contact(s, st, &frame, &offer.prs, make_hs)? {
                    return Ok(found);
                }
            }
        }
        if idle {
            std::thread::sleep(POLL);
        }
    }
}

/// Everything after the one attempt is spent: our reply, the rest of the handshake and the
/// joiner's record.
fn serve_contact(s: &Session, offers: Offers, contact: Contact) -> Result<(), PairFailure> {
    let (mut stream, reply) = contact;
    // One attempt for the words and every QR: nothing else is accepted from here on.
    drop(offers);
    for f in reply {
        write_frame(&mut stream, &f).map_err(|_| PairFailure::Failed)?;
    }
    s.run_handshake(&mut stream, None, Some(SPONSOR_IO_TIMEOUT))?;

    // The joiner's record (sealed to us, kind 0x17), checked against the signed Hello the emoji
    // were derived from.
    let by = Instant::now() + SPONSOR_IO_TIMEOUT;
    let frame = read_frame_by(&mut stream, PRE_AUTH_MAX, by).map_err(|_| PairFailure::Failed)?;
    {
        let mut g = s.lock();
        if g.phase != PairPhase::Waiting {
            return Err(PairFailure::Cancelled);
        }
        g.hs.handle(&frame).map_err(failure)?;
        let record =
            g.hs.joiner_record()
                .map(<[u8]>::to_vec)
                .ok_or(PairFailure::Failed)?;
        let peer = g.hs.peer_hello().cloned().ok_or(PairFailure::Failed)?;
        let rec = DeviceRecord::decode(&record).map_err(|_| PairFailure::Failed)?;
        if rec.device_id != peer.device_id
            || rec.dpk != peer.dpk
            || rec.dkpk != peer.dkpk
            || rec.npk != peer.npk
        {
            return Err(PairFailure::Failed);
        }
        g.joiner_record = Some(record);
    }
    s.show_sas();
    Ok(())
}

fn sponsor_thread(s: &Session, mut offers: Offers, make_hs: &MakeHandshake) {
    let result = match wait_for_contact(s, &mut offers, make_hs) {
        Ok(contact) => serve_contact(s, offers, contact),
        Err(e) => {
            // Ports closed before the session says it is over.
            drop(offers);
            Err(e)
        }
    };
    if let Err(e) = result {
        s.fail(&e);
    }
}

/// What the joiner was given: the CPace password and the name to look for.
struct JoinCode {
    prs: Zeroizing<Vec<u8>>,
    name: String,
}

impl JoinCode {
    /// A scanned QR (`KEYLET1:…`) or six typed words. The error is a sentence for a person.
    fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if !text.starts_with(QR_PREFIX) {
            let code = WordCode::parse(text)
                .map_err(|_| "Check the six words and try again.".to_owned())?;
            return Ok(Self {
                prs: Zeroizing::new(code.prs().to_vec()),
                name: lan_instance_name(&code),
            });
        }
        let qr = QrPayload::decode(text).map_err(|e| match e {
            CodeError::PeerOutdated => PairFailure::PeerOutdated.to_string(),
            CodeError::UnknownFlags => PairFailure::PeerNewer.to_string(),
            _ => "That code didn't scan properly. Try again.".to_owned(),
        })?;
        // The displayer must be the device that has the vault, and reachable over the network.
        if !qr.displayer_is_sponsor() || !qr.lan_fallback() {
            return Err(
                "That code isn't for adding a device. Scan the one under Add device on \
                        your other device."
                    .to_owned(),
            );
        }
        Ok(Self {
            prs: Zeroizing::new(qr.secret.to_vec()),
            name: lan_instance_name_qr(&qr.secret),
        })
    }
}

/// Starts the joiner: finds the sponsor for `code`, runs the handshake and shows the emoji.
fn start_joiner(
    keys: &[u8],
    record: Vec<u8>,
    platform: &str,
    code: JoinCode,
    targets: Vec<SocketAddr>,
) -> Result<Arc<Session>, PairFailure> {
    let dk = keys_from_blob(keys).ok_or(PairFailure::Failed)?;
    let device_id = DeviceRecord::decode(&record)
        .map_err(|_| PairFailure::Failed)?
        .device_id;
    let fields = HelloFields::from_keys(&dk, device_id, platform);
    let (hs, msg1) =
        Handshake::scanner(&code.prs, false, &dk, fields).map_err(|_| PairFailure::Failed)?;
    let session = Session::new(PairRole::Joiner, hs);
    let (s, name) = (Arc::clone(&session), code.name);
    std::thread::spawn(move || {
        if let Err(e) = joiner_thread(&s, &name, &targets, msg1, &record) {
            s.fail(&e);
        }
    });
    Ok(session)
}

fn joiner_thread(
    s: &Arc<Session>,
    name: &str,
    targets: &[SocketAddr],
    msg1: Vec<u8>,
    record: &[u8],
) -> Result<(), PairFailure> {
    let addr = find_sponsor(name, targets, &s.cancelled)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|_| PairFailure::NotFound)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| PairFailure::Failed)?;
    s.lock().stream = stream.try_clone().ok();
    s.run_handshake(&mut stream, Some(msg1), None)?;
    let frame = s.lock().hs.send_record(record).map_err(failure)?;
    write_frame(&mut stream, &frame).map_err(|_| PairFailure::Failed)?;
    s.show_sas();

    // The Welcome arrives after the sponsor's "They match" and password.
    let welcome = read_frame(&mut stream, PRE_AUTH_MAX).map_err(|_| PairFailure::Failed)?;
    s.lock().hs.handle(&welcome).map_err(failure)?;
    s.lock().welcome_in = true;
    let export = read_frame(&mut stream, BULK_MAX).map_err(|_| PairFailure::Failed)?;
    s.lock().export = Some(export);
    s.cv.notify_all();
    Ok(())
}

/// Turns host strings (IPv4 or IPv6 literals) into probe targets; anything else is skipped.
fn host_targets(hosts: &[String]) -> Vec<SocketAddr> {
    hosts
        .iter()
        .filter_map(|h| h.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, DISCOVERY_PORT))
        .collect()
}

/// The addresses the joiner probes: the local broadcast address, and this machine.
fn default_targets() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, DISCOVERY_PORT)),
    ]
}

// ------------------------------------------------------------------ the exported object

/// One pairing, on either side. Poll [`PairSession::status`] for what to show; every other call
/// is a step the user triggered. Dropping the object does not end the pairing: call `cancel`.
#[derive(uniffi::Object)]
pub struct PairSession {
    session: Arc<Session>,
    /// Sponsor: the six words to show.
    code: Option<String>,
}

impl Drop for PairSession {
    fn drop(&mut self) {
        // A UI that lets go of the object (window closed, app quit) must not leave a listener behind.
        self.session.cancel();
    }
}

#[uniffi::export]
impl PairSession {
    /// Sponsor: the six-word code to show (lower case, space separated). `None` for a joiner.
    pub fn code(&self) -> Option<String> {
        self.code.clone()
    }

    /// Sponsor, while it waits: the text to draw as a QR now. It changes about once a minute, so
    /// ask again with every `status()`. `None` for a joiner, once a device has made contact, and
    /// if no QR could be made (the words still work then).
    pub fn qr(&self) -> Option<String> {
        self.session.qr().map(|q| q.to_string())
    }

    pub fn role(&self) -> PairRole {
        self.session.role
    }

    /// The current state. Cheap; poll a few times a second.
    pub fn status(&self) -> PairStatus {
        self.session.status()
    }

    /// Sponsor, once `status().phase` is `Confirm`: the joiner's verified record, to hand to
    /// `KeyletVault::sponsor`. `None` before that.
    pub fn joiner_record(&self) -> Option<Vec<u8>> {
        self.session.lock().joiner_record.clone()
    }

    /// Sponsor: the user said "They match", gave the master password and `KeyletVault::sponsor`
    /// admitted the device. Sends the Welcome, then the export, and ends the session `Done`.
    pub fn deliver(&self, bundle: SponsorBundle) -> Result<(), KeyletError> {
        let welcome = Zeroizing::new(bundle.welcome);
        Ok(self.session.deliver(&welcome, &bundle.export)?)
    }

    /// Joiner: the user said "They match". Waits up to `wait_ms` for the sponsor's Welcome and
    /// export and returns them for `welcome_check_password` and `KeyletVault::join`. Blocks the
    /// calling thread; the platform calls it off the main thread. `Timeout` leaves the pairing
    /// open, so the call can be repeated.
    pub fn take_artifacts(&self, wait_ms: u64) -> Result<SponsorBundle, KeyletError> {
        let (welcome, export) = self
            .session
            .take_artifacts(Duration::from_millis(wait_ms))?;
        Ok(SponsorBundle { welcome, export })
    }

    /// Joiner: the vault was joined. Ends the session `Done`.
    pub fn finish(&self) {
        self.session.set_phase(PairPhase::Done, None);
    }

    /// "They don't match", Cancel, or the window went away. Ends the session `Failed` with the
    /// "cancelled" message and closes the connection. Safe to call twice.
    pub fn cancel(&self) {
        self.session.cancel();
    }
}

/// Sponsor: offers a QR and a six-word code (`qr()` and `code()` on the result) and waits for the new device on
/// this network. `device_keys` are this device's keys (the 96-byte blob the vault was unlocked
/// with); `platform` is the label the other device shows ("macOS"). The vault must be unlocked
/// and able to edit.
#[uniffi::export]
pub fn pair_start_sponsor(
    vault: Arc<KeyletVault>,
    device_keys: Vec<u8>,
    platform: String,
) -> Result<Arc<PairSession>, KeyletError> {
    start_sponsor_on(&vault, device_keys, platform, DISCOVERY_PORT).map(|(s, _)| s)
}

fn start_sponsor_on(
    vault: &KeyletVault,
    device_keys: Vec<u8>,
    platform: String,
    discovery_port: u16,
) -> Result<(Arc<PairSession>, u16), KeyletError> {
    let keys = Zeroizing::new(device_keys);
    if keys_from_blob(&keys).is_none() {
        return Err(KeyletError::InvalidInput {
            message: "malformed device keys".into(),
        });
    }
    if !vault.is_unlocked() {
        return Err(KeyletError::Locked);
    }
    if !vault.can_edit() {
        return Err(KeyletError::ReadOnly);
    }
    let device_id: [u8; 16] = vault
        .devices()?
        .into_iter()
        .find(|d| d.this_device)
        .and_then(|d| d.id.try_into().ok())
        .ok_or(KeyletError::Corrupt)?;
    let code = WordCode::generate().map_err(|_| KeyletError::InvalidInput {
        message: "no random source".into(),
    })?;
    let cfg = SponsorConfig {
        keys,
        device_id,
        platform,
        discovery_port,
        qr_rotate: QR_ROTATE,
        qr_life: QR_LIFE,
    };
    let (session, port) = start_sponsor(cfg, &code).map_err(|_| KeyletError::InvalidInput {
        message: "Couldn't open this network for pairing. Is another pairing already open?".into(),
    })?;
    Ok((
        Arc::new(PairSession {
            session,
            code: Some(code.as_str().to_owned()),
        }),
        port,
    ))
}

/// Joiner (a device with no vault yet): looks for the sponsor that shows `code`, which is either
/// the text of its QR (`KEYLET1:…`) or its six words. `device_keys`
/// and `joiner_record` are the pair `joiner_record(...)` was made from; `platform` is the
/// label the sponsor shows ("macOS").
#[uniffi::export]
pub fn pair_start_joiner(
    code: String,
    device_keys: Vec<u8>,
    joiner_record: Vec<u8>,
    platform: String,
) -> Result<Arc<PairSession>, KeyletError> {
    start_joiner_on(
        code,
        device_keys,
        joiner_record,
        platform,
        default_targets(),
    )
}

/// Like [`pair_start_joiner`], and also probes each of `hosts` (IPv4 or IPv6 literals) directly.
/// For devices that cannot broadcast (iOS without the multicast entitlement) and learn the
/// sponsor's address another way, such as Bonjour. Invalid hosts are skipped.
#[uniffi::export]
pub fn pair_start_joiner_at(
    code: String,
    device_keys: Vec<u8>,
    joiner_record: Vec<u8>,
    platform: String,
    hosts: Vec<String>,
) -> Result<Arc<PairSession>, KeyletError> {
    let mut targets = default_targets();
    targets.extend(host_targets(&hosts));
    start_joiner_on(code, device_keys, joiner_record, platform, targets)
}

fn start_joiner_on(
    code: String,
    device_keys: Vec<u8>,
    joiner_record: Vec<u8>,
    platform: String,
    targets: Vec<SocketAddr>,
) -> Result<Arc<PairSession>, KeyletError> {
    let keys = Zeroizing::new(device_keys);
    let given = Zeroizing::new(code);
    let code = JoinCode::parse(&given).map_err(|message| KeyletError::InvalidInput { message })?;
    let session = start_joiner(&keys, joiner_record, &platform, code, targets).map_err(|_| {
        KeyletError::InvalidInput {
            message: "malformed device keys or record".into(),
        }
    })?;
    Ok(Arc::new(PairSession {
        session,
        code: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceMetaRecord, KdfClass, LoginInput, generate_device_keys, joiner_record, new_vault_id,
        welcome_check_password, welcome_vault_id,
    };

    const PASSWORD: &str = "correct horse";

    fn wait_for(s: &PairSession, want: PairPhase) -> PairStatus {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let st = s.status();
            if st.phase == want || (st.phase == PairPhase::Failed && want != PairPhase::Failed) {
                return st;
            }
            assert!(Instant::now() < end, "timed out in {st:?}, wanted {want:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    struct Sponsor {
        _dir: tempfile::TempDir,
        keys: Vec<u8>,
        vault: Arc<KeyletVault>,
    }

    fn sponsor_vault() -> Sponsor {
        let dir = tempfile::tempdir().unwrap();
        let keys = generate_device_keys().unwrap();
        let vault = KeyletVault::create(
            dir.path().join("a.keyletdb").to_string_lossy().into_owned(),
            PASSWORD.into(),
            KdfClass::Constrained,
            keys.clone(),
            new_vault_id().unwrap(),
            None,
        )
        .unwrap();
        vault
            .add(LoginInput {
                title: "Shared".into(),
                username: "me".into(),
                password: "pw-pw-pw-pw".into(),
                urls: vec![],
                notes: String::new(),
                totp: None,
                favorite: false,
            })
            .unwrap();
        Sponsor {
            _dir: dir,
            keys,
            vault,
        }
    }

    struct Joiner {
        keys: Vec<u8>,
        record: Vec<u8>,
    }

    fn joiner() -> Joiner {
        let keys = generate_device_keys().unwrap();
        let meta = DeviceMetaRecord {
            name: "New Mac".into(),
            platform: "macOS".into(),
            model: "Mac14,2".into(),
        };
        let record = joiner_record(keys.clone(), KdfClass::Constrained, Some(meta)).unwrap();
        Joiner { keys, record }
    }

    fn loopback(port: u16) -> Vec<SocketAddr> {
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    }

    #[test]
    fn two_vaults_pair_over_the_loopback() {
        let a = sponsor_vault();
        let (sponsor, port) =
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0).unwrap();
        let code = sponsor.code().expect("sponsor shows a code");
        assert_eq!(code.split_whitespace().count(), 6);
        assert_eq!(sponsor.role(), PairRole::Sponsor);
        assert_eq!(sponsor.status().phase, PairPhase::Waiting);
        assert!(sponsor.joiner_record().is_none());

        let j = joiner();
        let joining = start_joiner_on(
            code,
            j.keys.clone(),
            j.record.clone(),
            "macOS".into(),
            loopback(port),
        )
        .unwrap();
        assert_eq!(joining.role(), PairRole::Joiner);
        assert!(joining.code().is_none());

        let (s, jn) = (
            wait_for(&sponsor, PairPhase::Confirm),
            wait_for(&joining, PairPhase::Confirm),
        );
        assert_eq!(
            (s.phase, jn.phase),
            (PairPhase::Confirm, PairPhase::Confirm),
            "{s:?} {jn:?}"
        );
        assert_eq!(s.sas.len(), 4);
        assert_eq!(s.sas, jn.sas, "both screens show the same pictures");
        assert_eq!(s.peer.as_deref(), Some("macOS"));
        assert_eq!(
            sponsor.joiner_record().as_deref(),
            Some(j.record.as_slice())
        );

        // The master password is still checked by the vault, and a typo leaves the pairing open.
        assert!(matches!(
            a.vault
                .sponsor("wrong".into(), sponsor.joiner_record().unwrap()),
            Err(KeyletError::WrongPassword)
        ));
        assert_eq!(sponsor.status().phase, PairPhase::Confirm);
        let bundle = a
            .vault
            .sponsor(PASSWORD.into(), sponsor.joiner_record().unwrap())
            .unwrap();
        // P1-7: the sealed record and the sealed Welcome (Sealed overhead 5 + 1120 + 16, channel
        // tag 16) fit the pre-auth cap with room to spare.
        let sealed = |n: usize| n + 5 + keylet_crypto::XWING_ENC_LEN + 16 + 16;
        assert!(
            sealed(j.record.len()) < PRE_AUTH_MAX / 2,
            "{}",
            j.record.len()
        );
        assert!(sealed(bundle.welcome.len()) < PRE_AUTH_MAX / 2);
        sponsor.deliver(bundle).unwrap();
        assert_eq!(sponsor.status().phase, PairPhase::Done);

        let got = joining.take_artifacts(20_000).unwrap();
        assert!(!welcome_check_password(got.welcome.clone(), "wrong".into()).unwrap());
        assert!(welcome_check_password(got.welcome.clone(), PASSWORD.into()).unwrap());
        assert_eq!(welcome_vault_id(got.welcome.clone()).unwrap().len(), 16);

        let dir = tempfile::tempdir().unwrap();
        let b = KeyletVault::join(
            dir.path().join("b.keyletdb").to_string_lossy().into_owned(),
            got.welcome,
            PASSWORD.into(),
            KdfClass::Constrained,
            j.keys,
            got.export,
        )
        .unwrap();
        joining.finish();
        assert_eq!(joining.status().phase, PairPhase::Done);

        assert_eq!(b.list().unwrap().len(), 1, "the vault came across");
        assert_eq!(b.devices().unwrap().len(), 2);
        let on_a = a.vault.devices().unwrap();
        assert_eq!(on_a.len(), 2);
        let added = on_a.iter().find(|d| !d.this_device).unwrap();
        assert_eq!(
            added.meta.as_ref().map(|m| m.name.as_str()),
            Some("New Mac")
        );
        // ADR 0013 B3: both devices published their caps; the apps read them from the FFI.
        let on_b = b.devices().unwrap();
        assert!(on_b.iter().all(|d| d.protocol == Some(3)), "{on_b:?}");
        let ids: Vec<Vec<u8>> = on_b.iter().map(|d| d.id.clone()).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(
            b.devices_supporting(crate::CapabilityRecord::LockAll)
                .unwrap(),
            sorted
        );
        assert!(
            b.devices_lacking(crate::CapabilityRecord::ItemTypes)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            b.devices_lacking(crate::CapabilityRecord::HybridSignatures)
                .unwrap(),
            sorted
        );
    }

    #[test]
    fn a_wrong_code_ends_both_sides_with_no_pictures() {
        let a = sponsor_vault();
        let (sponsor, port) =
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0).unwrap();
        // Same first word (so it is found), different last word (so CPace fails).
        let real = sponsor.code().unwrap();
        let mut words: Vec<&str> = real.split_whitespace().collect();
        let last = words.pop().unwrap();
        words.push(if last == "acid" { "acorn" } else { "acid" });
        let j = joiner();
        let joining = start_joiner_on(
            words.join(" "),
            j.keys,
            j.record,
            "macOS".into(),
            loopback(port),
        )
        .unwrap();
        let jn = wait_for(&joining, PairPhase::Confirm);
        assert_eq!(jn.phase, PairPhase::Failed, "{jn:?}");
        assert!(jn.sas.is_empty());
        assert!(jn.error.is_some());
        let s = wait_for(&sponsor, PairPhase::Confirm);
        assert_eq!(s.phase, PairPhase::Failed, "{s:?}");
        assert!(s.sas.is_empty());
        assert!(sponsor.joiner_record().is_none());
    }

    /// A sponsor with its own QR timing, below the vault (the pictures are as far as it goes).
    fn quick_sponsor(rotate: Duration, life: Duration) -> (PairSession, u16) {
        let code = WordCode::generate().unwrap();
        let cfg = SponsorConfig {
            keys: Zeroizing::new(generate_device_keys().unwrap()),
            device_id: [9; 16],
            platform: "macOS".into(),
            discovery_port: 0,
            qr_rotate: rotate,
            qr_life: life,
        };
        let (session, port) = start_sponsor(cfg, &code).unwrap();
        let code = Some(code.as_str().to_owned());
        (PairSession { session, code }, port)
    }

    fn join(code: String, port: u16) -> Result<Arc<PairSession>, KeyletError> {
        let j = joiner();
        start_joiner_on(code, j.keys, j.record, "iOS".into(), loopback(port))
    }

    #[test]
    fn a_scanned_qr_pairs_and_its_code_goes_away() {
        let a = sponsor_vault();
        let (sponsor, port) =
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0).unwrap();
        let qr = sponsor.qr().expect("a QR is there from the start");
        assert!(qr.starts_with("KEYLET1:"));
        assert_eq!(qr.len(), 39);
        let joining = join(qr, port).unwrap();
        assert!(joining.qr().is_none());
        let (s, j) = (
            wait_for(&sponsor, PairPhase::Confirm),
            wait_for(&joining, PairPhase::Confirm),
        );
        assert_eq!(s.sas.len(), 4, "{s:?} {j:?}");
        assert_eq!(s.sas, j.sas);
        assert!(sponsor.qr().is_none(), "used up");
        let bundle = a
            .vault
            .sponsor(PASSWORD.into(), sponsor.joiner_record().unwrap())
            .unwrap();
        sponsor.deliver(bundle).unwrap();
        let got = joining.take_artifacts(20_000).unwrap();
        assert!(welcome_check_password(got.welcome, PASSWORD.into()).unwrap());
    }

    #[test]
    fn the_qr_rotates_and_the_one_before_still_pairs() {
        let (sponsor, port) = quick_sponsor(Duration::from_secs(2), Duration::from_secs(60));
        let first = sponsor.qr().unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while sponsor.qr().as_ref() == Some(&first) {
            assert!(Instant::now() < end, "never rotated");
            std::thread::sleep(Duration::from_millis(50));
        }
        let joining = join(first, port).unwrap();
        assert_eq!(
            wait_for(&joining, PairPhase::Confirm).phase,
            PairPhase::Confirm
        );
        assert_eq!(
            wait_for(&sponsor, PairPhase::Confirm).phase,
            PairPhase::Confirm
        );
    }

    #[test]
    fn an_expired_qr_reaches_nothing_and_costs_no_attempt() {
        let (sponsor, port) = quick_sponsor(Duration::from_secs(3600), Duration::from_millis(300));
        let old = sponsor.qr().unwrap();
        std::thread::sleep(Duration::from_millis(900));
        let late = join(old, port).unwrap();
        std::thread::sleep(Duration::from_millis(2500));
        assert_eq!(late.status().phase, PairPhase::Waiting);
        assert_eq!(sponsor.status().phase, PairPhase::Waiting);
        late.cancel();
        // The words are untouched by the QR's end.
        let joining = join(sponsor.code().unwrap(), port).unwrap();
        assert_eq!(
            wait_for(&joining, PairPhase::Confirm).phase,
            PairPhase::Confirm
        );
    }

    #[test]
    fn a_failed_guess_at_the_words_also_ends_the_qr() {
        let (sponsor, port) = quick_sponsor(QR_ROTATE, QR_LIFE);
        let qr = sponsor.qr().unwrap();
        let real = sponsor.code().unwrap();
        let (head, last) = real.rsplit_once(' ').unwrap();
        let wrong = if last == "acid" { "acorn" } else { "acid" };
        let guess = join(format!("{head} {wrong}"), port).unwrap();
        assert_eq!(wait_for(&guess, PairPhase::Failed).phase, PairPhase::Failed);
        assert_eq!(
            wait_for(&sponsor, PairPhase::Failed).phase,
            PairPhase::Failed
        );
        assert!(sponsor.qr().is_none());
        let late = join(qr, port).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(late.status().phase, PairPhase::Waiting);
    }

    #[test]
    fn cancel_takes_the_qr_away() {
        let (sponsor, _) = quick_sponsor(Duration::from_millis(50), QR_LIFE);
        assert!(sponsor.qr().is_some());
        sponsor.cancel();
        std::thread::sleep(Duration::from_millis(400));
        assert!(sponsor.qr().is_none());
    }

    #[test]
    fn qr_codes_for_something_else_are_refused_with_a_reason() {
        let text = |sponsor, lan| QrPayload::new([3; 16], sponsor, lan).encode().to_string();
        let message = |code: String| match join(code, 1) {
            Err(KeyletError::InvalidInput { message }) => message,
            other => panic!("{:?}", other.map(|_| ())),
        };
        for wrong in [text(false, true), text(true, false)] {
            assert!(message(wrong).contains("Add device"));
        }
        let mut old = QrPayload::new([3; 16], true, true);
        old.flags &= !keylet_pair::code::FLAG_PAIRING_V2;
        assert!(message(old.encode().to_string()).contains("Update Keylet on the other device"));
        let mut new = QrPayload::new([3; 16], true, true);
        new.flags |= 0x80;
        assert!(message(new.encode().to_string()).contains("Update Keylet on this device"));
        assert!(message("KEYLET1:NOPE".into()).contains("didn't scan"));
        assert!(message("https://example.com".into()).contains("six words"));
    }

    #[test]
    fn cancel_ends_the_session_and_blocks_delivery() {
        let a = sponsor_vault();
        let (sponsor, port) =
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0).unwrap();
        let j = joiner();
        let joining = start_joiner_on(
            sponsor.code().unwrap(),
            j.keys,
            j.record.clone(),
            "macOS".into(),
            loopback(port),
        )
        .unwrap();
        wait_for(&sponsor, PairPhase::Confirm);
        sponsor.cancel();
        sponsor.cancel();
        let st = sponsor.status();
        assert_eq!(st.phase, PairPhase::Failed);
        assert_eq!(st.error.as_deref(), Some("Pairing was cancelled."));
        assert!(st.sas.is_empty());
        let bundle = a.vault.sponsor(PASSWORD.into(), j.record).unwrap();
        assert!(
            sponsor.deliver(bundle).is_err(),
            "nothing is sent after cancel"
        );
        // The other side finds out when the connection closes.
        assert_eq!(wait_for(&joining, PairPhase::Done).phase, PairPhase::Failed);
    }

    #[test]
    fn a_joiner_that_cancels_while_searching_stops() {
        let j = joiner();
        // Nobody answers on this port.
        let joining = start_joiner_on(
            "acid acorn acre acts afar affix".into(),
            j.keys,
            j.record,
            "macOS".into(),
            loopback(9),
        )
        .unwrap();
        assert_eq!(joining.status().phase, PairPhase::Waiting);
        joining.cancel();
        assert_eq!(joining.status().phase, PairPhase::Failed);
    }

    #[test]
    fn bad_input_is_refused_before_anything_starts() {
        let a = sponsor_vault();
        assert!(matches!(
            start_sponsor_on(&a.vault, vec![1; 5], "macOS".into(), 0),
            Err(KeyletError::InvalidInput { .. })
        ));
        a.vault.lock().unwrap();
        assert!(matches!(
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0),
            Err(KeyletError::Locked)
        ));
        let j = joiner();
        assert!(matches!(
            start_joiner_on(
                "one two".into(),
                j.keys.clone(),
                j.record.clone(),
                "macOS".into(),
                loopback(9)
            ),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            start_joiner_on(
                "acid acorn acre acts afar affix".into(),
                j.keys,
                vec![0; 4],
                "macOS".into(),
                loopback(9)
            ),
            Err(KeyletError::InvalidInput { .. })
        ));
    }

    /// Owner answer Q1 / P1-2: a v1 sponsor (it answers only `KEYLETPAIR1` probes) is refused
    /// before connecting, with the update message.
    #[test]
    fn an_old_sponsor_is_refused_with_the_update_message() {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = udp.local_addr().unwrap().port();
        let code = WordCode::generate().unwrap();
        let name = lan_instance_name(&code);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        std::thread::spawn(move || {
            let _ = udp.set_read_timeout(Some(Duration::from_millis(100)));
            let mut buf = [0u8; 128];
            while !stop2.load(Ordering::SeqCst) {
                if let Ok((n, from)) = udp.recv_from(&mut buf) {
                    let want = [MAGIC_V1, name.as_bytes()].concat();
                    if buf[..n] == want[..] {
                        let mut reply = want;
                        reply.extend_from_slice(&1u16.to_be_bytes());
                        let _ = udp.send_to(&reply, from);
                    }
                }
            }
        });
        let j = joiner();
        let joining = start_joiner_on(
            code.as_str().to_owned(),
            j.keys,
            j.record,
            "macOS".into(),
            loopback(port),
        )
        .unwrap();
        let st = wait_for(&joining, PairPhase::Confirm);
        stop.store(true, Ordering::SeqCst);
        assert_eq!(st.phase, PairPhase::Failed);
        assert_eq!(
            st.error.as_deref(),
            Some("Update Keylet on the other device first.")
        );
        assert!(st.sas.is_empty());
    }

    /// Owner answer Q1 / P1-2: a v1 joiner (probes `KEYLETPAIR1`, sends msg3 and its v1 Hello
    /// back to back) reaches the handshake, and the v2 sponsor refuses it with the update
    /// message and shows no emoji.
    #[test]
    fn an_old_joiner_is_refused_by_the_sponsor_with_the_update_message() {
        let a = sponsor_vault();
        let (sponsor, port) =
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0).unwrap();
        let code = WordCode::parse(&sponsor.code().unwrap()).unwrap();

        // Discovery the v1 way.
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let probe = [MAGIC_V1, lan_instance_name(&code).as_bytes()].concat();
        udp.send_to(&probe, (Ipv4Addr::LOCALHOST, port)).unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(n, probe.len() + 2, "a v2 sponsor still answers v1 probes");
        let tcp = u16::from_be_bytes([buf[n - 2], buf[n - 1]]);

        // The handshake the v1 way.
        let j = joiner();
        let dk = keys_from_blob(&j.keys).unwrap();
        let id = DeviceRecord::decode(&j.record).unwrap().device_id;
        let (mut hs, msg1) = Handshake::scanner(
            code.prs(),
            false,
            &dk,
            HelloFields::from_keys(&dk, id, "macOS"),
        )
        .unwrap();
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, tcp)).unwrap();
        write_frame(&mut stream, &msg1).unwrap();
        let msg2 = read_frame(&mut stream, PRE_AUTH_MAX).unwrap();
        let msg3 = hs.handle(&msg2).unwrap().remove(0);
        let hello_v1 = hs.v1_hello_frame_for_tests().unwrap();
        write_frame(&mut stream, &msg3).unwrap();
        write_frame(&mut stream, &hello_v1).unwrap();

        let st = wait_for(&sponsor, PairPhase::Confirm);
        assert_eq!(st.phase, PairPhase::Failed, "{st:?}");
        assert_eq!(
            st.error.as_deref(),
            Some("Update Keylet on the other device first.")
        );
        assert!(st.sas.is_empty());
        assert!(sponsor.joiner_record().is_none());
    }

    #[test]
    fn host_strings_become_probe_targets_and_bad_ones_are_skipped() {
        let t = host_targets(&[
            "192.168.1.20".into(),
            " fe80::1 ".into(),
            "not an address".into(),
            "".into(),
            "example.com".into(),
        ]);
        assert_eq!(
            t,
            vec![
                SocketAddr::from((Ipv4Addr::new(192, 168, 1, 20), DISCOVERY_PORT)),
                SocketAddr::new("fe80::1".parse().unwrap(), DISCOVERY_PORT),
            ]
        );
    }

    #[test]
    fn a_sponsor_is_found_through_a_named_ipv4_host_and_an_ipv6_host() {
        for ip in ["127.0.0.1", "::1"] {
            let addr: IpAddr = ip.parse().unwrap();
            let Ok(sock) = UdpSocket::bind((addr, 0)) else {
                continue; // no IPv6 loopback here
            };
            let port = sock.local_addr().unwrap().port();
            let stop = Arc::new(AtomicBool::new(false));
            let s2 = Arc::clone(&stop);
            let names = Arc::new(Mutex::new(vec![("kl-test".to_owned(), 4242)]));
            let session = idle_session();
            let h = std::thread::spawn(move || respond_to_probes(sock, names, s2, session));
            let found = find_sponsor(
                "kl-test",
                &[SocketAddr::new(addr, port)],
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(found, SocketAddr::new(addr, 4242));
            stop.store(true, Ordering::SeqCst);
            h.join().unwrap();
        }
    }

    // ---------------------------------------------------- the sponsor's connection limits

    const LONG: Duration = Duration::from_secs(600);

    /// A sponsor session with no sockets or threads behind it.
    fn idle_session() -> Arc<Session> {
        let keys = DeviceKeys::generate().unwrap();
        let fields = HelloFields::from_keys(&keys, [1; 16], "macOS");
        Session::new(
            PairRole::Sponsor,
            Handshake::displayer(&[7; 16], true, &keys, fields),
        )
    }

    fn qr_of(s: &PairSession) -> QrPayload {
        QrPayload::decode(&s.qr().expect("a QR is on screen")).unwrap()
    }

    fn words_of(s: &PairSession) -> WordCode {
        WordCode::parse(&s.code().unwrap()).unwrap()
    }

    /// The TCP port the sponsor gives for a name; `None` if it stays silent for longer than its
    /// own answer limit.
    fn port_of(udp: u16, name: &str) -> Option<u16> {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let probe = [MAGIC_V2, name.as_bytes()].concat();
        let mut buf = [0u8; 128];
        let end = Instant::now() + 2 * PROBE_INTERVAL + Duration::from_millis(500);
        while Instant::now() < end {
            sock.send_to(&probe, (Ipv4Addr::LOCALHOST, udp)).unwrap();
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                return Some(u16::from_be_bytes([buf[n - 2], buf[n - 1]]));
            }
        }
        None
    }

    fn port_of_words(udp: u16, s: &PairSession) -> Option<u16> {
        port_of(udp, &lan_instance_name(&words_of(s)))
    }

    fn port_of_qr(udp: u16, qr: &QrPayload) -> Option<u16> {
        port_of(udp, &lan_instance_name_qr(&qr.secret))
    }

    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !f() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_for_next_qr(s: &PairSession, first: &QrPayload) {
        wait_until("the next QR", || {
            s.qr()
                .is_some_and(|t| QrPayload::decode(&t).unwrap().secret != first.secret)
        });
    }

    fn assert_closed(ports: &[u16]) {
        for port in ports {
            assert!(
                TcpStream::connect((Ipv4Addr::LOCALHOST, *port)).is_err(),
                "port {port} is closed"
            );
        }
    }

    /// A joiner's first message for a secret, as a whole frame.
    fn first_message(prs: &[u8]) -> Vec<u8> {
        let keys = DeviceKeys::generate().unwrap();
        let fields = HelloFields::from_keys(&keys, [2; 16], "Android");
        let (_, msg) = Handshake::scanner(prs, false, &keys, fields).unwrap();
        let mut frame = Vec::new();
        write_frame(&mut frame, &msg).unwrap();
        frame
    }

    fn connect(port: u16) -> TcpStream {
        let s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let c = connect(listener.local_addr().unwrap().port());
        (c, listener.accept().unwrap().0)
    }

    /// Sends a first message; returns the open connection if the sponsor answered it.
    fn knock(port: u16, prs: &[u8]) -> Option<TcpStream> {
        let mut s = connect(port);
        s.write_all(&first_message(prs)).unwrap();
        read_frame(&mut s, PRE_AUTH_MAX).ok().map(|_| s)
    }

    /// Whether the other side ends this connection, without a byte, in this time.
    fn closed_within(c: &mut TcpStream, time: Duration) -> bool {
        // Refused on macOS once the reset has arrived; the read then returns at once.
        let _ = c.set_read_timeout(Some(time));
        match c.read(&mut [0u8; 1]) {
            Ok(n) => n == 0,
            Err(e) => !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
        }
    }

    /// Connections stuck inside their first message.
    fn stall(ports: &[u16], each: usize) -> Vec<TcpStream> {
        (0..each)
            .flat_map(|_| ports.iter().copied())
            .map(|port| {
                let mut c = connect(port);
                c.write_all(&[0, 0]).unwrap();
                c
            })
            .collect()
    }

    #[test]
    fn stalled_connections_hold_up_neither_the_next_qr_nor_a_real_device() {
        let (sponsor, udp) = quick_sponsor(Duration::from_secs(3), Duration::from_secs(6));
        let first = qr_of(&sponsor);
        let words = port_of_words(udp, &sponsor).unwrap();
        let scan = port_of_qr(udp, &first).expect("the first QR answers");
        // More than are read at once, on both ports.
        let mut stuck = stall(&[words, scan], 2 * MAX_UNREAD);
        assert!(
            closed_within(&mut stuck[0], Duration::from_secs(2)),
            "the oldest made room"
        );
        wait_for_next_qr(&sponsor, &first);
        std::thread::sleep(Duration::from_secs(4));
        assert_closed(&[scan]);
        let joining = join(sponsor.code().unwrap(), udp).unwrap();
        let (s, j) = (
            wait_for(&sponsor, PairPhase::Confirm),
            wait_for(&joining, PairPhase::Confirm),
        );
        assert_eq!(
            (s.phase, j.phase),
            (PairPhase::Confirm, PairPhase::Confirm),
            "{s:?} {j:?}"
        );
        assert_eq!(s.sas.len(), 4);
        assert_eq!(s.sas, j.sas);
    }

    #[test]
    fn the_seventeenth_unfinished_connection_drops_the_oldest_only() {
        let (sponsor, udp) = quick_sponsor(LONG, LONG);
        let words = port_of_words(udp, &sponsor).unwrap();
        let mut stuck = stall(&[words], MAX_UNREAD + 1);
        assert!(closed_within(&mut stuck[0], Duration::from_secs(2)));
        assert!(!closed_within(&mut stuck[1], Duration::from_millis(300)));
        assert_eq!(sponsor.status().phase, PairPhase::Waiting);
        assert!(knock(words, words_of(&sponsor).prs()).is_some());
    }

    #[test]
    fn a_slow_connection_cannot_outlive_its_qr() {
        let (sponsor, udp) = quick_sponsor(LONG, Duration::from_secs(4));
        let qr = qr_of(&sponsor);
        let mut c = connect(port_of_qr(udp, &qr).unwrap());
        // The right secret, but the last byte comes only after the QR ended.
        let msg = first_message(&qr.secret);
        let (last, start) = msg.split_last().unwrap();
        for b in start.chunks(start.len().div_ceil(20)) {
            let _ = c.write_all(b);
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = c.write_all(&[*last]);
        assert!(read_frame(&mut c, PRE_AUTH_MAX).is_err(), "no answer");
        assert!(sponsor.qr().is_none(), "an ended QR is not shown");
        assert_eq!(sponsor.status().phase, PairPhase::Waiting);
        let words = port_of_words(udp, &sponsor).unwrap();
        assert!(
            knock(words, words_of(&sponsor).prs()).is_some(),
            "the words still work"
        );
    }

    /// Drips a frame into an offer, a byte every 100 ms, and returns how long it was kept.
    fn drip(expires: Option<Instant>, session_deadline: Instant) -> Duration {
        let mut offer = Offer::new(&[7; 16], "x".into(), expires).unwrap();
        let mut c = connect(offer.port);
        let start = Instant::now();
        while !offer.accept(session_deadline) {
            assert!(start.elapsed() < Duration::from_secs(5), "accepted");
            std::thread::sleep(Duration::from_millis(5));
        }
        // A length that is allowed, then a body that never gets there.
        c.write_all(&1000u32.to_be_bytes()).unwrap();
        while !offer.unread.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(30), "dropped");
            assert!(offer.next_ready().is_none());
            let _ = c.write_all(&[0]);
            std::thread::sleep(Duration::from_millis(100));
        }
        start.elapsed()
    }

    #[test]
    fn a_first_message_has_one_time_limit_however_it_drips() {
        let slack = Duration::from_secs(5);
        let far = Instant::now() + LONG;
        let soon = Duration::from_secs(1);
        std::thread::scope(|t| {
            let whole = t.spawn(|| drip(None, far));
            let session = t.spawn(|| drip(Some(far), Instant::now() + soon));
            let qr = t.spawn(|| drip(Some(Instant::now() + soon), far));
            let kept = whole.join().unwrap();
            // The limit starts at accept, a moment after `drip` starts its clock.
            assert!(kept >= SPONSOR_IO_TIMEOUT && kept < SPONSOR_IO_TIMEOUT + slack);
            assert!(session.join().unwrap() < soon + slack);
            assert!(qr.join().unwrap() < soon + slack);
        });
    }

    #[test]
    fn a_later_frame_has_one_time_limit_however_it_drips() {
        let (mut c, mut stream) = tcp_pair();
        let done = AtomicBool::new(false);
        std::thread::scope(|t| {
            t.spawn(|| {
                let _ = c.write_all(&1000u32.to_be_bytes());
                // Long enough to fail the check below, not to hang it.
                for _ in 0..100 {
                    if done.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = c.write_all(&[0]);
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            let start = Instant::now();
            let limit = Duration::from_secs(1);
            let got = read_frame_by(&mut stream, PRE_AUTH_MAX, start + limit);
            let took = start.elapsed();
            done.store(true, Ordering::SeqCst);
            assert!(got.is_err());
            assert!(took < limit + Duration::from_secs(5), "{took:?}");
        });
    }

    #[test]
    fn a_frame_followed_by_a_reset_is_still_read() {
        let (mut c, mut stream) = tcp_pair();
        // Closing with something unread makes the peer send a reset instead of a plain end.
        stream.write_all(b"unread").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        write_frame(&mut c, b"hello").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        drop(c);
        std::thread::sleep(Duration::from_millis(200));
        let by = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            read_frame_by(&mut stream, PRE_AUTH_MAX, by).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn one_use_takes_the_qr_the_words_and_their_ports_away() {
        let (sponsor, udp) = quick_sponsor(LONG, LONG);
        let qr = qr_of(&sponsor);
        let words = port_of_words(udp, &sponsor).unwrap();
        let scan = port_of_qr(udp, &qr).unwrap();
        // Unfinished on the other offer: closed too.
        let mut other = stall(&[scan], 1).remove(0);
        let open = knock(words, words_of(&sponsor).prs()).expect("the words are accepted");
        assert!(sponsor.qr().is_none());
        // Still inside the handshake: nothing answers, and no second guess gets in.
        assert_closed(&[words, scan]);
        assert!(closed_within(&mut other, Duration::from_secs(2)));
        assert_eq!(port_of_words(udp, &sponsor), None);
        assert_eq!(port_of_qr(udp, &qr), None);
        assert_eq!(sponsor.status().phase, PairPhase::Waiting);
        drop(open);
        wait_for(&sponsor, PairPhase::Failed);
        assert!(sponsor.qr().is_none());
    }

    #[test]
    fn a_message_that_is_not_ours_spends_nothing() {
        let (sponsor, udp) = quick_sponsor(LONG, LONG);
        let words = port_of_words(udp, &sponsor).unwrap();
        for bad in [
            &[0, 0, 0, 0][..],
            &[0, 0, 0, 3, 1, 2, 3],
            &[0xff, 0xff, 0xff, 0xff, 1],
        ] {
            let mut c = connect(words);
            c.write_all(bad).unwrap();
            assert!(closed_within(&mut c, Duration::from_secs(2)));
        }
        assert_eq!(sponsor.status().phase, PairPhase::Waiting);
        assert!(sponsor.qr().is_some());
        assert!(knock(words, words_of(&sponsor).prs()).is_some());
    }

    #[test]
    fn a_reply_that_cannot_be_sent_fails_the_session_and_closes_the_ports() {
        let s = idle_session();
        let offer = Offer::new(&[7; 16], "x".into(), None).unwrap();
        let port = offer.port;
        let names = Names::default();
        set_names(&names, vec![("x".into(), port)]);
        let stop = Arc::new(AtomicBool::new(false));
        let offers = Offers {
            list: vec![offer],
            names: Arc::clone(&names),
            rotate: LONG,
            life: LONG,
            next_qr: Instant::now() + LONG,
            stop: Arc::clone(&stop),
        };
        let (_c, stream) = tcp_pair();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let got = serve_contact(&s, offers, (stream, vec![vec![1; 32]]));
        assert!(matches!(got, Err(PairFailure::Failed)));
        assert_closed(&[port]);
        assert!(names.lock().unwrap().is_empty());
        assert!(stop.load(Ordering::SeqCst));
    }

    #[test]
    fn a_first_message_followed_by_a_reset_still_spends_the_attempt() {
        let s = idle_session();
        let (c, mut stream) = tcp_pair();
        // Closing with something unread makes the peer send a reset instead of a plain end.
        stream.write_all(b"unread").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        drop(c);
        std::thread::sleep(Duration::from_millis(200));
        let make_hs = |prs: &[u8]| {
            let keys = DeviceKeys::generate().ok()?;
            let fields = HelloFields::from_keys(&keys, [1; 16], "macOS");
            Some(Handshake::displayer(prs, true, &keys, fields))
        };
        let msg = first_message(&[7; 16]);
        let got = first_contact(&s, stream, &msg[4..], &[7; 16], &make_hs);
        // A contact ends the listening, whatever happens to the connection next.
        assert!(matches!(got, Ok(Some(_))));
    }

    #[test]
    fn an_ended_qr_is_not_shown_even_before_the_next_one() {
        let s = idle_session();
        let expires = Instant::now() + Duration::from_secs(2);
        s.lock().qr = Some((Zeroizing::new("KEYLET1:X".into()), expires));
        assert!(s.qr().is_some());
        std::thread::sleep(expires.saturating_duration_since(Instant::now()));
        assert!(s.qr().is_none());
    }

    #[test]
    fn cancel_during_a_read_ends_everything() {
        let (sponsor, udp) = quick_sponsor(LONG, LONG);
        let qr = qr_of(&sponsor);
        let port = port_of_qr(udp, &qr).unwrap();
        let mut c = stall(&[port], 1).remove(0);
        std::thread::sleep(Duration::from_millis(400));
        sponsor.cancel();
        assert!(sponsor.qr().is_none());
        assert!(closed_within(&mut c, Duration::from_secs(2)));
        assert_eq!(port_of_qr(udp, &qr), None);
        assert_closed(&[port]);
        assert_eq!(sponsor.status().phase, PairPhase::Failed);
    }

    /// Cancel silences the names itself: a probe right after it must not be sent to a port that is
    /// about to close.
    #[test]
    fn no_name_is_answered_once_cancel_returns() {
        for _ in 0..5 {
            let (sponsor, udp) = quick_sponsor(LONG, LONG);
            let qr = qr_of(&sponsor);
            std::thread::sleep(Duration::from_millis(5));
            sponsor.cancel();
            assert_eq!(port_of_qr(udp, &qr), None);
        }
    }

    #[test]
    fn a_new_session_can_follow_a_cancelled_one_at_once() {
        let a = sponsor_vault();
        let (first, port) = start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), 0).unwrap();
        first.cancel();
        let (second, again) =
            start_sponsor_on(&a.vault, a.keys.clone(), "macOS".into(), port).unwrap();
        assert_eq!(again, port);
        assert!(port_of_words(port, &second).is_some());
    }

    #[test]
    fn a_discovery_port_held_for_a_moment_is_waited_for() {
        let first = bind_discovery(0).unwrap();
        let port = first.local_addr().unwrap().port();
        std::thread::scope(|t| {
            t.spawn(|| {
                std::thread::sleep(Duration::from_millis(350));
                drop(first);
            });
            assert!(bind_discovery(port).is_ok());
        });
    }

    #[test]
    fn frames_round_trip_and_refuse_oversize() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        assert_eq!(&buf[..4], &[0, 0, 0, 5]);
        assert_eq!(read_frame(&mut &buf[..], 16).unwrap(), b"hello");
        assert!(read_frame(&mut &buf[..], 3).is_err(), "over the limit");
        // A frame that claims more than arrives is an error, not an allocation.
        let lying = [0xff, 0xff, 0xff, 0xff, 1, 2, 3];
        assert!(read_frame(&mut &lying[..], BULK_MAX).is_err());
        let short = [0, 0, 0, 9, 1, 2];
        assert!(read_frame(&mut &short[..], 64).is_err());
    }
}
