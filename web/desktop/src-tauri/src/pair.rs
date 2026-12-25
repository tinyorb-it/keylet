//! Adding a device with a QR or the 6-word code, over the local network (ADR 0007 section 9; ADR
//! 0003 section 9 for the handshake and the QR rules). Bluetooth pairing waits for step 3.2, so this is the LAN fallback.
//!
//! The roles are fixed: the **sponsor** (already in the vault) shows the code and listens; the
//! **joiner** (a new device) types it. The sponsor is the CPace *displayer*, the joiner the
//! *scanner*.
//!
//! - **QR:** the sponsor also shows a QR, a new one every [`QR_ROTATE`], each accepted for
//!   [`QR_LIFE`]. The words and each live QR have their own name and TCP port. This app only shows
//!   a QR; it cannot scan one.
//! - **Discovery:** the joiner sends a UDP probe naming `lan_instance_name(code)` (it leaks only the
//!   first word, ADR 0003) to the broadcast address; the sponsor answers with its TCP port.
//!   Pairing v2 (ADR 0013 section 4.1) probes with `KEYLETPAIR2` and also `KEYLETPAIR1`; the
//!   sponsor answers each in kind. A joiner that hears only v1 answers for a few rounds stops with
//!   "Update Keylet on the other device first". That answer is a shortcut, never a switch: a v2
//!   answer relaxes nothing, and the version is enforced again inside the authenticated Hello.
//!   An iPhone may not use broadcasts, so the sponsor also advertises over Bonjour and the joiner
//!   sends the same probe to the addresses it finds there ([`crate::mdns`]).
//! - **Channel:** TCP, frames are `u32 BE length || bytes`. Before the emoji check a frame is at
//!   most [`PRE_AUTH_MAX`] bytes.
//! - **Joiner record:** `KeyletVault::sponsor` needs the joiner's `DeviceRecord` (KDF class, name),
//!   which `keylet-pair`'s Hello does not carry. The joiner sends it right after the emoji appear,
//!   through the handshake (`send_record`: sealed to the sponsor's X-Wing key, kind 0x17, inside
//!   the channel), and the sponsor accepts it only if its device id and three public keys equal
//!   the signed Hello that the user is about to confirm. The KDF parameters are validated by the
//!   core, the device name is sanitised by `sponsor`.
//! - **Delivery:** after "They match" and the master password, the sponsor sends the Welcome
//!   through the handshake (sealed to the joiner's X-Wing key, kind 0x16, inside the channel; there
//!   is no unsealed path), then the export (pinned by length and hash in the Welcome) as one more
//!   frame.
//!
//! One wrong code ends the handshake for good (CPace gives one guess), so a failed attempt ends the
//! session and the user starts again with a new code.

use crate::mdns::{Advert, Browse, Net};
use keylet_crypto::DeviceKeys;
use keylet_pair::code::{QrPayload, WordCode, lan_instance_name, lan_instance_name_qr};
use keylet_pair::{Handshake, HelloFields, PairError as HsError, State};
use keylet_sync::op::DeviceRecord;
use qrcodegen::{QrCode, QrCodeEcc};
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const DISCOVERY_PORT: u16 = 47831;
/// Probe magic of pairing v1 peers. Still answered, so an old joiner reaches the handshake and the
/// sponsor can tell the user to update it.
const MAGIC_V1: &[u8] = b"KEYLETPAIR1";
/// Probe magic of pairing v2.
const MAGIC_V2: &[u8] = b"KEYLETPAIR2";
/// Probe rounds with only v1 answers before a joiner gives up on an old sponsor.
const OUTDATED_ROUNDS: u32 = 3;
/// Largest frame accepted before the emoji are confirmed. The largest pre-auth frames of pairing
/// v2 (the Hello, the sealed joiner record, the sealed Welcome with an RPK) are under 3 KiB
/// (ADR 0013 P1-7).
const PRE_AUTH_MAX: usize = 8 * 1024;
/// Largest Welcome or export frame (`MAX_EXPORT_LEN` is 256 MiB).
const BULK_MAX: usize = 257 * 1024 * 1024;
/// How long the sponsor waits for a joiner, and the joiner for a sponsor.
const WAIT: Duration = Duration::from_secs(5 * 60);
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
/// A new QR goes on screen this often.
pub const QR_ROTATE: Duration = Duration::from_secs(60);
/// How long each QR is accepted (CRYPTO.md section 8.2).
pub const QR_LIFE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Sponsor,
    Joiner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Sponsor: showing the code. Joiner: looking for the sponsor.
    Waiting,
    /// The four emoji are on screen; the user answers.
    Confirm,
    Done,
    Failed,
}

/// The `pair-progress` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub role: Role,
    pub phase: Phase,
    /// The four emoji, once known.
    pub sas: Option<Vec<String>>,
    /// The other device's platform label, once known.
    pub peer: Option<String>,
    pub error: Option<String>,
}

pub trait PairHost: Send + Sync {
    fn progress(&self, p: &Progress);
}

#[derive(Debug, thiserror::Error)]
pub enum PairError {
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
/// other failure the generic one.
fn failure(e: HsError) -> PairError {
    match e {
        HsError::PeerOutdated => PairError::PeerOutdated,
        HsError::PeerNewer => PairError::PeerNewer,
        _ => PairError::Failed,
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

// ------------------------------------------------------------------ the QR picture

/// The QR on screen as squares. As secret as the text it encodes: no `Debug`, never logged, never
/// in an event.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QrSquares {
    /// Squares per side.
    pub size: u32,
    /// `size * size` characters, row by row: `1` is dark, `0` is light.
    pub squares: String,
}

/// Draws `text` with the most error correction, so the page can put Keylet's mark in the middle.
pub fn qr_squares(text: &str) -> Option<QrSquares> {
    let code = QrCode::encode_text(text, QrCodeEcc::High).ok()?;
    let n = code.size();
    let squares = (0..n)
        .flat_map(|y| (0..n).map(move |x| (x, y)))
        .map(|(x, y)| if code.get_module(x, y) { '1' } else { '0' })
        .collect();
    Some(QrSquares {
        size: u32::try_from(n).ok()?,
        squares,
    })
}

// ------------------------------------------------------------------ session

struct Inner {
    hs: Handshake,
    /// Sponsor: the QR on screen and when it stops being accepted. Contains its secret.
    qr: Option<(Zeroizing<String>, Instant)>,
    /// A clone of the socket, so commands can write while the thread reads.
    stream: Option<TcpStream>,
    peer: Option<String>,
    sas: Option<Vec<String>>,
    /// Sponsor: the verified joiner record.
    joiner_record: Option<Vec<u8>>,
    /// Joiner: the Welcome (held by the handshake until the user confirms) and the export.
    export: Option<Vec<u8>>,
    welcome_in: bool,
    confirmed: bool,
    phase: Phase,
    error: Option<String>,
}

pub struct Session {
    pub role: Role,
    inner: Mutex<Inner>,
    cv: Condvar,
    cancelled: AtomicBool,
    host: Arc<dyn PairHost>,
    /// Held while an event is made and sent, so events arrive in the order things happened.
    order: Mutex<()>,
    /// Joiner: the new device's keys (saved once the join works).
    joiner_keys: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl Session {
    fn new(role: Role, hs: Handshake, host: Arc<dyn PairHost>) -> Arc<Self> {
        Arc::new(Self {
            role,
            inner: Mutex::new(Inner {
                hs,
                qr: None,
                stream: None,
                peer: None,
                sas: None,
                joiner_record: None,
                export: None,
                welcome_in: false,
                confirmed: false,
                phase: Phase::Waiting,
                error: None,
            }),
            cv: Condvar::new(),
            cancelled: AtomicBool::new(false),
            host,
            order: Mutex::new(()),
            joiner_keys: Mutex::new(None),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self) {
        self.publish_when(|_| true);
    }

    /// Tells the windows to ask for the QR again. Silent once the session has moved on, so this
    /// can never follow the event that ended it.
    fn publish_waiting(&self) {
        self.publish_when(|phase| phase == Phase::Waiting);
    }

    fn publish_when(&self, wanted: impl Fn(Phase) -> bool) {
        let _order = self.order.lock().unwrap_or_else(|e| e.into_inner());
        let g = self.lock();
        if !wanted(g.phase) {
            return;
        }
        let p = Progress {
            role: self.role,
            phase: g.phase,
            sas: g.sas.clone(),
            peer: g.peer.clone(),
            error: g.error.clone(),
        };
        drop(g);
        self.host.progress(&p);
    }

    fn set_phase(&self, phase: Phase, error: Option<String>) {
        {
            let mut g = self.lock();
            // A finished session stays finished.
            if matches!(g.phase, Phase::Done | Phase::Failed) {
                return;
            }
            g.phase = phase;
            g.error = error;
            if phase != Phase::Waiting {
                g.qr = None;
            }
            if matches!(phase, Phase::Failed) {
                g.hs.abort();
                g.sas = None;
                g.joiner_record = None;
                g.export = None;
                if let Some(s) = &g.stream {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            }
        }
        self.cv.notify_all();
        self.publish();
    }

    fn fail(&self, e: &PairError) {
        self.set_phase(Phase::Failed, Some(e.to_string()));
    }

    pub fn phase(&self) -> Phase {
        self.lock().phase
    }

    pub fn is_over(&self) -> bool {
        matches!(self.phase(), Phase::Done | Phase::Failed)
    }

    /// The user said "They don't match", pressed Cancel, or the window went away.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.set_phase(Phase::Failed, Some(PairError::Cancelled.to_string()));
    }

    pub fn done(&self) {
        self.set_phase(Phase::Done, None);
    }

    /// The text of the QR to show: only for a sponsor that still waits, and only while that QR is
    /// accepted.
    pub fn qr(&self) -> Option<Zeroizing<String>> {
        if self.role != Role::Sponsor || self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let g = self.lock();
        if g.phase != Phase::Waiting {
            return None;
        }
        g.qr.as_ref()
            .filter(|(_, expires)| Instant::now() < *expires)
            .map(|(text, _)| text.clone())
    }

    /// Shared by both threads: runs the handshake frames until the emoji are ready. Each frame must
    /// arrive whole within `limit`.
    fn run_handshake(
        &self,
        stream: &mut TcpStream,
        first: Option<Vec<u8>>,
        limit: Duration,
    ) -> Result<(), PairError> {
        if let Some(f) = first {
            write_frame(stream, &f).map_err(|_| PairError::Failed)?;
        }
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(PairError::Cancelled);
            }
            if self.lock().hs.state() == State::SasReady {
                return Ok(());
            }
            let frame = read_frame_by(stream, PRE_AUTH_MAX, Instant::now() + limit)
                .map_err(|_| PairError::Failed)?;
            let out = self.lock().hs.handle(&frame).map_err(failure)?;
            for f in out {
                write_frame(stream, &f).map_err(|_| PairError::Failed)?;
            }
        }
    }

    fn show_sas(&self) {
        {
            let mut g = self.lock();
            if g.phase != Phase::Waiting {
                return;
            }
            g.sas =
                g.hs.sas()
                    .map(|s| s.iter().map(|e| e.emoji.to_owned()).collect());
            g.peer = g.hs.peer_hello().map(|p| p.platform.clone());
        }
        self.set_phase(Phase::Confirm, None);
    }

    // ---------------------------------------------------------- sponsor

    /// The joiner's verified record (sponsor, after the emoji are on screen).
    pub fn joiner_record(&self) -> Option<Vec<u8>> {
        self.lock().joiner_record.clone()
    }

    /// Sponsor: "They match" and the vault admitted the joiner. Sends the Welcome, then the export.
    pub fn deliver(&self, welcome: &[u8], export: &[u8]) -> Result<(), PairError> {
        let (frame, mut stream) = {
            let mut g = self.lock();
            // Only what the user said "They match" to, and only while it is on screen.
            if g.phase != Phase::Confirm {
                return Err(PairError::Failed);
            }
            let frame = g.hs.confirm(welcome).map_err(|_| PairError::Failed)?;
            let stream = g
                .stream
                .as_ref()
                .and_then(|s| s.try_clone().ok())
                .ok_or(PairError::Failed)?;
            (frame, stream)
        };
        let sent = write_frame(&mut stream, &frame).and_then(|()| write_frame(&mut stream, export));
        if sent.is_err() {
            self.fail(&PairError::Failed);
            return Err(PairError::Failed);
        }
        self.done();
        Ok(())
    }

    // ---------------------------------------------------------- joiner

    /// Joiner: "They match". Waits for the Welcome and export, then returns them.
    pub fn take_artifacts(&self, wait: Duration) -> Result<(Vec<u8>, Vec<u8>), PairError> {
        let deadline = Instant::now() + wait;
        let mut g = self.lock();
        if !g.confirmed {
            g.hs.confirm_joiner().map_err(|_| PairError::Failed)?;
            g.confirmed = true;
        }
        loop {
            if g.phase == Phase::Failed {
                return Err(PairError::Failed);
            }
            if g.welcome_in && g.export.is_some() {
                let welcome =
                    g.hs.welcome()
                        .map(<[u8]>::to_vec)
                        .ok_or(PairError::Failed)?;
                let export = g.export.clone().ok_or(PairError::Failed)?;
                return Ok((welcome, export));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(PairError::Timeout);
            }
            g = self
                .cv
                .wait_timeout(g, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// The new device's keys (once).
    pub fn take_joiner_keys(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.joiner_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}

// ------------------------------------------------------------------ discovery

/// The names a sponsor answers, each with its TCP port.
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
    targets: &Targets,
    cancelled: &AtomicBool,
) -> Result<SocketAddr, PairError> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| PairError::NotFound)?;
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let probe = [MAGIC_V2, name.as_bytes()].concat();
    let probe_v1 = [MAGIC_V1, name.as_bytes()].concat();
    let mut browse = targets.mdns.and_then(Browse::start);
    let deadline = Instant::now() + WAIT;
    let mut buf = [0u8; 128];
    let mut v1_rounds = 0;
    while Instant::now() < deadline {
        if cancelled.load(Ordering::SeqCst) {
            return Err(PairError::Cancelled);
        }
        let found = browse.as_mut().map(Browse::hosts).unwrap_or_default();
        let found = found
            .iter()
            .map(|ip| SocketAddr::from((*ip, targets.probe_port)));
        for t in targets.fixed.iter().copied().chain(found) {
            let _ = sock.send_to(&probe, t);
            let _ = sock.send_to(&probe_v1, t);
        }
        let mut v1_seen = false;
        // Collect answers for a moment, then probe again.
        let round_end = Instant::now() + Duration::from_secs(1);
        while Instant::now() < round_end {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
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
                return Err(PairError::PeerOutdated);
            }
        }
    }
    Err(PairError::NotFound)
}

// ------------------------------------------------------------------ start

/// What the sponsor needs to take part.
pub struct SponsorConfig {
    pub keys: Zeroizing<Vec<u8>>,
    pub device_id: [u8; 16],
    pub platform: String,
    /// UDP port for discovery (`0` = any, for tests).
    pub discovery_port: u16,
    /// Where to advertise over Bonjour; `None` = not at all, for tests.
    pub mdns: Option<Net>,
    /// [`QR_ROTATE`] and [`QR_LIFE`]; tests shorten them.
    pub qr_rotate: Duration,
    pub qr_life: Duration,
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
    /// The Bonjour advertisement ends with the offers.
    _advert: Option<Advert>,
}

impl Offers {
    /// Drops expired QRs (closing their listeners) and makes a new one when it is due.
    fn refresh(&mut self, s: &Session) {
        let before = self.list.len();
        self.list.retain(|o| !o.expired());
        let mut changed = self.list.len() != before;
        let now = Instant::now();
        let due = now >= self.next_qr;
        if due {
            // If one cannot be made, show none rather than one that is about to expire: the words
            // still work, and the next turn tries again.
            self.next_qr = now + self.rotate;
            let expires = now + self.life;
            let fresh = Offer::qr(expires).map(|(text, offer)| {
                self.list.push(offer);
                (text, expires)
            });
            let mut g = s.lock();
            // Not after a cancel that landed since the caller looked.
            if g.phase == Phase::Waiting {
                g.qr = fresh;
            }
            changed = true;
        }
        if changed {
            set_names(
                &self.names,
                self.list.iter().map(|o| (o.name.clone(), o.port)).collect(),
            );
        }
        if due {
            s.publish_waiting();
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

pub fn keys_from_blob(blob: &[u8]) -> Option<DeviceKeys> {
    let arr: [u8; keylet_crypto::DEVICE_SECRET_LEN] = blob.try_into().ok()?;
    Some(DeviceKeys::from_secret_bytes(&arr))
}

/// The discovery socket. A session cancelled just before this one may hold the port for a moment.
fn bind_discovery(port: u16) -> Result<UdpSocket, PairError> {
    let end = Instant::now() + Duration::from_secs(1);
    loop {
        match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
            Ok(sock) => return Ok(sock),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < end => {
                std::thread::sleep(POLL);
            }
            Err(_) => return Err(PairError::Failed),
        }
    }
}

/// Starts the sponsor: listens, and pairs with the first device that knows `code` or the QR
/// ([`Session::qr`]). Returns the session and the UDP port in use.
pub fn start_sponsor(
    cfg: SponsorConfig,
    code: &WordCode,
    host: Arc<dyn PairHost>,
) -> Result<(Arc<Session>, u16), PairError> {
    // Every connection gets a fresh handshake, so one that fails early leaves nothing behind.
    let (blob, device_id, platform) = (cfg.keys, cfg.device_id, cfg.platform);
    let make_hs = move |prs: &[u8]| -> Option<Handshake> {
        let keys = keys_from_blob(&blob)?;
        let fields = HelloFields::from_keys(&keys, device_id, &platform);
        Some(Handshake::displayer(prs, true, &keys, fields))
    };
    let hs = make_hs(code.prs()).ok_or(PairError::Failed)?;
    let words = Offer::new(code.prs(), lan_instance_name(code), None).ok_or(PairError::Failed)?;
    let udp = bind_discovery(cfg.discovery_port)?;
    let udp_port = udp.local_addr().map_err(|_| PairError::Failed)?.port();
    let session = Session::new(Role::Sponsor, hs, host);
    let names = Names::default();
    let stop = Arc::new(AtomicBool::new(false));
    let mut offers = Offers {
        list: vec![words],
        names: Arc::clone(&names),
        rotate: cfg.qr_rotate,
        life: cfg.qr_life,
        next_qr: Instant::now(),
        stop: Arc::clone(&stop),
        _advert: cfg.mdns.and_then(|net| Advert::start(net, udp_port)),
    };
    // The first QR, so it is there as soon as the caller asks. Also sends the first event.
    offers.refresh(&session);

    let s = Arc::clone(&session);
    std::thread::spawn(move || respond_to_probes(udp, names, stop, s));
    let s = Arc::clone(&session);
    std::thread::spawn(move || {
        if let Err(e) = sponsor_thread(&s, offers, &make_hs) {
            s.fail(&e);
        }
    });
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
) -> Result<Option<Contact>, PairError> {
    // A system can refuse these once the peer has hung up (macOS does). The message still counts
    // as the one attempt, and reads and writes on such a connection return at once anyway.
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
        if g.phase != Phase::Waiting {
            return Err(PairError::Cancelled);
        }
        g.hs = hs;
        g.qr = None;
        // So Cancel can close it from here on.
        g.stream = Some(for_cancel);
    }
    Ok(Some((stream, out)))
}

fn sponsor_thread(
    s: &Session,
    mut offers: Offers,
    make_hs: &MakeHandshake,
) -> Result<(), PairError> {
    let deadline = Instant::now() + WAIT;
    // Nothing in this loop blocks, so Cancel, expiry and the next QR are never late.
    let contact = 'wait: loop {
        if s.cancelled.load(Ordering::SeqCst) {
            return Err(PairError::Cancelled);
        }
        if Instant::now() > deadline {
            return Err(PairError::Timeout);
        }
        offers.refresh(s);
        let mut idle = true;
        for offer in &mut offers.list {
            idle &= !offer.accept(deadline);
            while let Some((st, frame)) = offer.next_ready() {
                if let Some(found) = first_contact(s, st, &frame, &offer.prs, make_hs)? {
                    break 'wait found;
                }
            }
        }
        if idle {
            std::thread::sleep(POLL);
        }
    };
    serve_contact(s, offers, contact)
}

/// Everything after the one attempt is spent: our reply, the rest of the handshake and the
/// joiner's record.
fn serve_contact(s: &Session, offers: Offers, contact: Contact) -> Result<(), PairError> {
    let (mut stream, reply) = contact;
    // One attempt for the words and every QR: nothing else is accepted from here on.
    drop(offers);
    s.publish_waiting();
    for f in reply {
        write_frame(&mut stream, &f).map_err(|_| PairError::Failed)?;
    }
    s.run_handshake(&mut stream, None, SPONSOR_IO_TIMEOUT)?;

    // The joiner's record (sealed to us, kind 0x17), checked against the signed Hello the emoji
    // were derived from.
    let by = Instant::now() + SPONSOR_IO_TIMEOUT;
    let frame = read_frame_by(&mut stream, PRE_AUTH_MAX, by).map_err(|_| PairError::Failed)?;
    {
        let mut g = s.lock();
        if g.phase != Phase::Waiting {
            return Err(PairError::Cancelled);
        }
        g.hs.handle(&frame).map_err(failure)?;
        let record =
            g.hs.joiner_record()
                .map(<[u8]>::to_vec)
                .ok_or(PairError::Failed)?;
        let peer = g.hs.peer_hello().cloned().ok_or(PairError::Failed)?;
        let rec = DeviceRecord::decode(&record).map_err(|_| PairError::Failed)?;
        if rec.device_id != peer.device_id
            || rec.dpk != peer.dpk
            || rec.dkpk != peer.dkpk
            || rec.npk != peer.npk
        {
            return Err(PairError::Failed);
        }
        g.joiner_record = Some(record);
    }
    s.show_sas();
    Ok(())
}

/// Starts the joiner: finds the sponsor for `code`, runs the handshake and shows the emoji.
pub fn start_joiner(
    keys: Zeroizing<Vec<u8>>,
    record: Vec<u8>,
    platform: &str,
    code: &WordCode,
    targets: Targets,
    host: Arc<dyn PairHost>,
) -> Result<Arc<Session>, PairError> {
    let name = lan_instance_name(code);
    start_joiner_with(keys, record, platform, code.prs(), name, targets, host)
}

/// [`start_joiner`] for any pairing secret and its LAN name. The app only passes the six words;
/// the tests also play a phone that scanned the QR.
pub(crate) fn start_joiner_with(
    keys: Zeroizing<Vec<u8>>,
    record: Vec<u8>,
    platform: &str,
    prs: &[u8],
    name: String,
    targets: Targets,
    host: Arc<dyn PairHost>,
) -> Result<Arc<Session>, PairError> {
    let dk = keys_from_blob(&keys).ok_or(PairError::Failed)?;
    let device_id = DeviceRecord::decode(&record)
        .map_err(|_| PairError::Failed)?
        .device_id;
    let fields = HelloFields::from_keys(&dk, device_id, platform);
    let (hs, msg1) = Handshake::scanner(prs, false, &dk, fields).map_err(|_| PairError::Failed)?;
    let session = Session::new(Role::Joiner, hs, host);
    *session
        .joiner_keys
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(keys);
    session.publish();
    let s = Arc::clone(&session);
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
    targets: &Targets,
    msg1: Vec<u8>,
    record: &[u8],
) -> Result<(), PairError> {
    let addr = find_sponsor(name, targets, &s.cancelled)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|_| PairError::NotFound)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| PairError::Failed)?;
    s.lock().stream = stream.try_clone().ok();
    s.run_handshake(&mut stream, Some(msg1), IO_TIMEOUT)?;
    let frame = s.lock().hs.send_record(record).map_err(failure)?;
    write_frame(&mut stream, &frame).map_err(|_| PairError::Failed)?;
    s.show_sas();

    // The Welcome arrives after the sponsor's "They match" and password.
    let welcome = read_frame(&mut stream, PRE_AUTH_MAX).map_err(|_| PairError::Failed)?;
    s.lock().hs.handle(&welcome).map_err(failure)?;
    s.lock().welcome_in = true;
    let export = read_frame(&mut stream, BULK_MAX).map_err(|_| PairError::Failed)?;
    s.lock().export = Some(export);
    s.cv.notify_all();
    Ok(())
}

/// Where the joiner sends its probes.
pub struct Targets {
    pub fixed: Vec<SocketAddr>,
    /// Where to look for more over Bonjour; `None` = not at all, for tests.
    pub mdns: Option<Net>,
    /// The port probed on those. Never the advertised one: a false advertisement must not choose
    /// what we send packets to.
    pub probe_port: u16,
}

impl Default for Targets {
    /// The local broadcast address, this machine, and what Bonjour finds.
    fn default() -> Self {
        Self {
            fixed: vec![
                SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, DISCOVERY_PORT)),
            ],
            mdns: Some(Net::Lan),
            probe_port: DISCOVERY_PORT,
        }
    }
}

/// Only these addresses.
impl From<Vec<SocketAddr>> for Targets {
    fn from(fixed: Vec<SocketAddr>) -> Self {
        Self {
            fixed,
            mdns: None,
            probe_port: DISCOVERY_PORT,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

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

    /// Reads a QR back from its squares, like a camera would. The middle is painted white first:
    /// the page puts Keylet's key there (`HOLE` in `pairqr.ts`).
    pub(crate) fn scan(qr: &QrSquares) -> String {
        const SCALE: usize = 8;
        const QUIET: usize = 4;
        const HOLE: usize = 9;
        let n = qr.size as usize;
        assert_eq!(qr.squares.len(), n * n);
        let from = (n - HOLE) / 2;
        let hole = from..from + HOLE;
        let side = (n + 2 * QUIET) * SCALE;
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(side, side, |px, py| {
            let (x, y) = (px / SCALE, py / SCALE);
            if x < QUIET || y < QUIET || x >= n + QUIET || y >= n + QUIET {
                return 255;
            }
            let (x, y) = (x - QUIET, y - QUIET);
            let dark = qr.squares.as_bytes()[y * n + x] == b'1';
            if dark && !(hole.contains(&x) && hole.contains(&y)) {
                0
            } else {
                255
            }
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "one QR in the picture");
        grids[0].decode().unwrap().1
    }

    /// Keeps every event as the page would receive it.
    #[derive(Default)]
    struct Log(Mutex<Vec<String>>);
    impl PairHost for Log {
        fn progress(&self, p: &Progress) {
            let text = serde_json::to_string(p).unwrap();
            self.0.lock().unwrap().push(text);
        }
    }

    struct Sponsor {
        session: Arc<Session>,
        udp: u16,
        code: WordCode,
        log: Arc<Log>,
    }

    impl Sponsor {
        fn new(rotate: Duration, life: Duration) -> Self {
            Self::on(0, rotate, life)
        }

        /// `port`: the discovery port, 0 for any free one.
        fn on(port: u16, rotate: Duration, life: Duration) -> Self {
            Self::with(port, None, rotate, life)
        }

        fn with(port: u16, mdns: Option<Net>, rotate: Duration, life: Duration) -> Self {
            let keys = DeviceKeys::generate().unwrap();
            let cfg = SponsorConfig {
                keys: Zeroizing::new(keys.secret_bytes().to_vec()),
                device_id: [1; 16],
                platform: "Windows".into(),
                discovery_port: port,
                mdns,
                qr_rotate: rotate,
                qr_life: life,
            };
            let code = WordCode::generate().unwrap();
            let log = Arc::new(Log::default());
            let (session, udp) = start_sponsor(cfg, &code, log.clone()).unwrap();
            Self {
                session,
                udp,
                code,
                log,
            }
        }

        fn qr(&self) -> QrPayload {
            QrPayload::decode(&self.session.qr().expect("a QR is on screen")).unwrap()
        }

        /// The TCP port the sponsor gives for a name; `None` if it stays silent for longer than
        /// its own answer limit.
        fn port_of(&self, name: &str) -> Option<u16> {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let probe = [MAGIC_V2, name.as_bytes()].concat();
            let mut buf = [0u8; 128];
            let end = Instant::now() + 2 * PROBE_INTERVAL + Duration::from_millis(500);
            while Instant::now() < end {
                sock.send_to(&probe, (Ipv4Addr::LOCALHOST, self.udp))
                    .unwrap();
                if let Ok((n, _)) = sock.recv_from(&mut buf) {
                    return Some(u16::from_be_bytes([buf[n - 2], buf[n - 1]]));
                }
            }
            None
        }

        fn port_of_words(&self) -> Option<u16> {
            self.port_of(&lan_instance_name(&self.code))
        }

        fn port_of_qr(&self, qr: &QrPayload) -> Option<u16> {
            self.port_of(&lan_instance_name_qr(&qr.secret))
        }

        fn wait_until(&self, what: &str, f: impl Fn(&Session) -> bool) {
            let end = Instant::now() + Duration::from_secs(15);
            while !f(&self.session) {
                assert!(Instant::now() < end, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn assert_closed(&self, ports: &[u16]) {
            assert_closed(ports);
        }
    }

    fn assert_closed(ports: &[u16]) {
        for port in ports {
            assert!(
                TcpStream::connect((Ipv4Addr::LOCALHOST, *port)).is_err(),
                "port {port} is closed"
            );
        }
    }

    /// A sponsor session with no sockets or threads behind it.
    fn idle_session() -> Arc<Session> {
        let keys = DeviceKeys::generate().unwrap();
        let fields = HelloFields::from_keys(&keys, [1; 16], "Windows");
        let hs = Handshake::displayer(&[7; 16], true, &keys, fields);
        Session::new(Role::Sponsor, hs, Arc::new(Log::default()))
    }

    impl Drop for Sponsor {
        fn drop(&mut self) {
            self.session.cancel();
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

    const LONG: Duration = Duration::from_secs(600);

    #[test]
    fn the_drawn_qr_scans_with_the_key_over_its_middle() {
        // Every QR is a different picture, so one lucky pattern proves little.
        for _ in 0..25 {
            let payload = QrPayload::generate(true, true).unwrap();
            let text = payload.encode();
            let qr = qr_squares(&text).unwrap();
            assert_eq!(scan(&qr), *text);
            assert_eq!(
                QrPayload::decode(&scan(&qr)).unwrap().secret,
                payload.secret
            );
        }
    }

    #[test]
    fn an_older_qr_works_until_its_time_ends() {
        let s = Sponsor::new(Duration::from_millis(1500), Duration::from_secs(9));
        let first = s.qr();
        assert!(first.displayer_is_sponsor() && first.lan_fallback());
        s.wait_until("the next QR", |x| {
            x.qr()
                .is_some_and(|t| QrPayload::decode(&t).unwrap().secret != first.secret)
        });
        let port = s.port_of_qr(&first).expect("the older QR still answers");
        assert_ne!(
            Some(port),
            s.port_of_words(),
            "each secret has its own port"
        );

        std::thread::sleep(Duration::from_secs(9));
        assert_eq!(s.port_of_qr(&first), None, "no answer once it ended");
        s.assert_closed(&[port]);
        // The words and the QR now on screen go on.
        assert_eq!(s.session.phase(), Phase::Waiting);
        let words = s.port_of_words().unwrap();
        assert!(knock(words, s.code.prs()).is_some());
    }

    #[test]
    fn the_qr_before_the_one_on_screen_is_accepted() {
        let s = Sponsor::new(Duration::from_secs(2), LONG);
        let first = s.qr();
        s.wait_until("the next QR", |x| {
            x.qr()
                .is_some_and(|t| QrPayload::decode(&t).unwrap().secret != first.secret)
        });
        let port = s.port_of_qr(&first).unwrap();
        assert!(knock(port, &first.secret).is_some());
    }

    #[test]
    fn one_use_takes_the_qr_and_the_words_away() {
        let s = Sponsor::new(LONG, LONG);
        let qr = s.qr();
        let (words, scan) = (s.port_of_words().unwrap(), s.port_of_qr(&qr).unwrap());
        let open = knock(words, s.code.prs()).expect("the words are accepted");
        assert!(s.session.qr().is_none());
        // Still inside the handshake: nothing answers, and no second guess gets in.
        assert_eq!(s.port_of_words(), None);
        assert_eq!(s.port_of_qr(&qr), None);
        s.assert_closed(&[words, scan]);
        assert_eq!(s.session.phase(), Phase::Waiting);
        drop(open);
        s.wait_until("the end", Session::is_over);
        assert!(s.session.qr().is_none());
    }

    #[test]
    fn a_wrong_guess_at_the_qr_ends_the_words_too() {
        let s = Sponsor::new(LONG, LONG);
        let qr = s.qr();
        let (words, scan) = (s.port_of_words().unwrap(), s.port_of_qr(&qr).unwrap());
        let keys = DeviceKeys::generate().unwrap();
        let fields = HelloFields::from_keys(&keys, [2; 16], "Android");
        let (mut hs, msg) = Handshake::scanner(&[9; 16], false, &keys, fields).unwrap();
        let mut c = connect(scan);
        write_frame(&mut c, &msg).unwrap();
        let reply = read_frame(&mut c, PRE_AUTH_MAX).unwrap();
        // Our side sees the mismatch; a cheat would send something anyway.
        if let Ok(out) = hs.handle(&reply) {
            for f in out {
                let _ = write_frame(&mut c, &f);
            }
        } else {
            let _ = write_frame(&mut c, &[0; 80]);
        }
        s.wait_until("the failure", |x| x.phase() == Phase::Failed);
        assert!(s.session.qr().is_none());
        assert_eq!(s.port_of_words(), None);
        s.assert_closed(&[words, scan]);
    }

    #[test]
    fn a_slow_connection_cannot_outlive_its_qr() {
        let s = Sponsor::new(LONG, Duration::from_secs(4));
        let qr = s.qr();
        let port = s.port_of_qr(&qr).unwrap();
        let mut c = connect(port);
        // The right secret, but the last byte comes only after the QR ended.
        let msg = first_message(&qr.secret);
        let (last, start) = msg.split_last().unwrap();
        for b in start.chunks(start.len().div_ceil(20)) {
            let _ = c.write_all(b);
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = c.write_all(&[*last]);
        assert!(read_frame(&mut c, PRE_AUTH_MAX).is_err(), "no answer");
        assert!(s.session.qr().is_none(), "an ended QR is not shown");
        assert_eq!(s.session.phase(), Phase::Waiting);
        let words = s.port_of_words().unwrap();
        assert!(knock(words, s.code.prs()).is_some(), "the words still work");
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
            assert!(start.elapsed() < Duration::from_secs(20), "dropped");
            assert!(offer.next_ready().is_none());
            let _ = c.write_all(&[0]);
            std::thread::sleep(Duration::from_millis(100));
        }
        start.elapsed()
    }

    #[test]
    fn a_first_message_has_one_time_limit_however_it_drips() {
        let slack = Duration::from_secs(2);
        let far = Instant::now() + LONG;
        let soon = Duration::from_secs(1);
        std::thread::scope(|t| {
            let whole = t.spawn(|| drip(None, far));
            let session = t.spawn(|| drip(Some(far), Instant::now() + soon));
            let qr = t.spawn(|| drip(Some(Instant::now() + soon), far));
            let kept = whole.join().unwrap();
            assert!(kept >= SPONSOR_IO_TIMEOUT && kept < SPONSOR_IO_TIMEOUT + slack);
            assert!(session.join().unwrap() < soon + slack);
            assert!(qr.join().unwrap() < soon + slack);
        });
    }

    #[test]
    fn a_later_frame_has_one_time_limit_however_it_drips() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut c = connect(listener.local_addr().unwrap().port());
        let (mut stream, _) = listener.accept().unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|t| {
            t.spawn(|| {
                let _ = c.write_all(&1000u32.to_be_bytes());
                // Long enough to fail the check below, not to hang it.
                for _ in 0..60 {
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
            assert!(took < limit + Duration::from_secs(2), "{took:?}");
        });
    }

    #[test]
    fn stalled_connections_hold_up_neither_the_next_qr_nor_a_real_device() {
        let s = Sponsor::new(Duration::from_secs(3), Duration::from_secs(6));
        let first = s.qr();
        let (words, scan) = (
            s.port_of_words().unwrap(),
            s.port_of_qr(&first).expect("the first QR answers"),
        );
        // More than are read at once, on both ports, each stuck inside its first message.
        let mut stuck: Vec<_> = (0..2 * MAX_UNREAD)
            .flat_map(|_| [words, scan])
            .map(|port| {
                let mut c = connect(port);
                c.write_all(&[0, 0]).unwrap();
                c
            })
            .collect();
        assert!(
            closed_within(&mut stuck[0], Duration::from_secs(2)),
            "the oldest made room"
        );
        s.wait_until("the next QR", |x| {
            x.qr()
                .is_some_and(|t| QrPayload::decode(&t).unwrap().secret != first.secret)
        });
        std::thread::sleep(Duration::from_secs(4));
        s.assert_closed(&[scan]);
        let now = s.qr();
        let port = s.port_of_qr(&now).unwrap();
        assert!(knock(port, &now.secret).is_some(), "a real device gets in");
    }

    #[test]
    fn a_message_that_is_not_ours_spends_nothing() {
        let s = Sponsor::new(LONG, LONG);
        let words = s.port_of_words().unwrap();
        for bad in [
            &[0, 0, 0, 0][..],
            &[0, 0, 0, 3, 1, 2, 3],
            &[0xff, 0xff, 0xff, 0xff, 1],
        ] {
            let mut c = connect(words);
            c.write_all(bad).unwrap();
            assert!(closed_within(&mut c, Duration::from_secs(2)));
        }
        assert_eq!(s.session.phase(), Phase::Waiting);
        assert!(s.session.qr().is_some());
        assert!(knock(words, s.code.prs()).is_some());
    }

    // Windows may drop what had arrived when the reset comes, so there is nothing to read there.
    #[cfg(not(windows))]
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
            _advert: None,
        };
        let (_c, stream) = tcp_pair();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let got = serve_contact(&s, offers, (stream, vec![vec![1; 32]]));
        assert!(matches!(got, Err(PairError::Failed)));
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
            let fields = HelloFields::from_keys(&keys, [1; 16], "Windows");
            Some(Handshake::displayer(prs, true, &keys, fields))
        };
        let msg = first_message(&[7; 16]);
        let got = first_contact(&s, stream, &msg[4..], &[7; 16], &make_hs);
        // A contact ends the listening, whatever happens to the connection next.
        assert!(matches!(got, Ok(Some(_))));
    }

    #[test]
    fn a_new_session_can_follow_a_cancelled_one_at_once() {
        let first = Sponsor::new(LONG, LONG);
        first.session.cancel();
        let second = Sponsor::on(first.udp, LONG, LONG);
        assert_eq!(second.udp, first.udp);
        assert!(second.port_of_words().is_some());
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
    fn cancel_during_a_read_ends_everything() {
        let s = Sponsor::new(LONG, LONG);
        let qr = s.qr();
        let port = s.port_of_qr(&qr).unwrap();
        let mut c = connect(port);
        c.write_all(&[0, 0]).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        s.session.cancel();
        assert!(s.session.qr().is_none());
        assert!(closed_within(&mut c, Duration::from_secs(2)));
        assert_eq!(s.port_of_qr(&qr), None);
        s.assert_closed(&[port]);
        assert_eq!(s.session.phase(), Phase::Failed);
    }

    /// Roadmap 1.5: no broadcast at all, like an iPhone.
    #[test]
    fn bonjour_alone_finds_the_sponsor() {
        let net = crate::mdns::tests::test_net();
        let s = Sponsor::with(0, Some(net), LONG, LONG);
        let targets = Targets {
            fixed: Vec::new(),
            mdns: Some(net),
            probe_port: s.udp,
        };
        let name = lan_instance_name(&s.code);
        let addr = find_sponsor(&name, &targets, &AtomicBool::new(false)).unwrap();
        assert!(addr.ip().is_loopback());
        assert!(TcpStream::connect(addr).is_ok());
        s.session.cancel();
    }

    /// What the app itself uses. The other tests bring their own.
    #[test]
    fn the_app_looks_on_the_home_network() {
        let t = Targets::default();
        assert_eq!(t.mdns, Some(Net::Lan));
        assert_eq!(t.probe_port, DISCOVERY_PORT);
        assert_eq!(t.fixed.len(), 2);
    }

    /// Anyone can advertise. The port it names is not where the probe goes, and the pairing next
    /// to it is still found.
    #[test]
    fn a_false_advert_changes_nothing() {
        let net = crate::mdns::tests::test_net();
        let trap = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        trap.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let _lie = Advert::start(net, trap.local_addr().unwrap().port()).unwrap();
        let s = Sponsor::new(LONG, LONG);
        let targets = Targets {
            fixed: Vec::new(),
            mdns: Some(net),
            probe_port: s.udp,
        };
        let name = lan_instance_name(&s.code);
        assert!(find_sponsor(&name, &targets, &AtomicBool::new(false)).is_ok());
        assert!(trap.recv_from(&mut [0; 128]).is_err(), "nothing sent there");
        s.session.cancel();
    }

    #[test]
    fn the_advert_ends_with_the_wait() {
        let net = crate::mdns::tests::test_net();
        let watcher = crate::mdns::tests::Watcher::new(net);
        let s = Sponsor::with(0, Some(net), LONG, LONG);
        assert_eq!(watcher.wait_found().get_port(), s.udp);
        s.session.cancel();
        watcher.wait_gone();
    }

    /// Cancel silences the names itself: a probe right after it must not be sent to a port that is
    /// about to close.
    #[test]
    fn no_name_is_answered_once_cancel_returns() {
        for _ in 0..5 {
            let s = Sponsor::new(LONG, LONG);
            let qr = s.qr();
            std::thread::sleep(Duration::from_millis(5));
            s.session.cancel();
            assert_eq!(s.port_of_qr(&qr), None);
        }
    }

    #[test]
    fn events_say_waiting_again_but_never_carry_the_qr() {
        let s = Sponsor::new(Duration::from_millis(300), LONG);
        let mut seen = Vec::new();
        for _ in 0..6 {
            seen.push(s.session.qr().unwrap());
            std::thread::sleep(Duration::from_millis(300));
        }
        s.session.cancel();
        std::thread::sleep(Duration::from_millis(500));
        let log = s.log.0.lock().unwrap().clone();
        assert!(log.iter().filter(|e| e.contains("waiting")).count() >= 4);
        assert!(
            log.last().unwrap().contains("failed"),
            "nothing after the end"
        );
        for text in seen {
            let body = text.strip_prefix("KEYLET1:").unwrap();
            assert!(
                log.iter()
                    .all(|e| !e.contains("KEYLET1") && !e.contains(body))
            );
        }
        let words = s.code.as_str();
        assert!(log.iter().all(|e| !e.contains(words)));
    }
}
