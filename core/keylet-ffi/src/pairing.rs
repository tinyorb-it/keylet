//! Adding a device over the home network with the six-word code (CRYPTO §8.7, ADR 0003 §9).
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

use keylet_pair::code::{WordCode, lan_instance_name};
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
/// A silent peer ends the joiner's session after this.
const IO_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// The sponsor's reads and writes: a connection that stalls this long is dropped, and the
/// sponsor goes back to accepting others.
const SPONSOR_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The UDP responder answers each source address at most once per this.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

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

// ------------------------------------------------------------------ session

struct Inner {
    hs: Handshake,
    /// A clone of the socket, so calls can write while the thread reads.
    stream: Option<TcpStream>,
    peer: Option<String>,
    sas: Vec<String>,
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

    /// Shared by both threads: runs the handshake frames until the emoji are ready.
    fn run_handshake(
        &self,
        stream: &mut TcpStream,
        first: Option<Vec<u8>>,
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
            let frame = read_frame(stream, PRE_AUTH_MAX).map_err(|_| PairFailure::Failed)?;
            let out = self.lock().hs.handle(&frame).map_err(failure)?;
            for f in out {
                write_frame(stream, &f).map_err(|_| PairFailure::Failed)?;
            }
        }
    }

    fn show_sas(&self) {
        {
            let mut g = self.lock();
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

/// Sponsor side: answers probes for this code with the TCP port, until `stop` is set.
fn respond_to_probes(sock: UdpSocket, name: String, tcp_port: u16, stop: Arc<AtomicBool>) {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let mut buf = [0u8; 128];
    let mut last_answer: HashMap<(IpAddr, bool), Instant> = HashMap::new();
    while !stop.load(Ordering::SeqCst) {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        // Each probe is answered in its own version's format.
        for magic in [MAGIC_V2, MAGIC_V1] {
            let want = [magic, name.as_bytes()].concat();
            if buf[..n] != want[..] {
                continue;
            }
            let now = Instant::now();
            if last_answer.len() > 1024 {
                last_answer.retain(|_, t| now.duration_since(*t) < PROBE_INTERVAL);
            }
            let key = (from.ip(), magic == MAGIC_V2);
            if last_answer
                .get(&key)
                .is_some_and(|t| now.duration_since(*t) < PROBE_INTERVAL)
            {
                continue;
            }
            last_answer.insert(key, now);
            let mut reply = want;
            reply.extend_from_slice(&tcp_port.to_be_bytes());
            let _ = sock.send_to(&reply, from);
        }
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
}

/// Starts the sponsor: listens and pairs with the first device that knows `code`.
/// Returns the session and the UDP port in use.
fn start_sponsor(cfg: SponsorConfig, code: &WordCode) -> Result<(Arc<Session>, u16), PairFailure> {
    // Every connection gets a fresh handshake, so one that fails early leaves nothing behind.
    let prs = Zeroizing::new(code.prs().to_vec());
    let (blob, device_id, platform) = (cfg.keys.clone(), cfg.device_id, cfg.platform.clone());
    let make_hs = move || -> Option<Handshake> {
        let keys = keys_from_blob(&blob)?;
        let fields = HelloFields::from_keys(&keys, device_id, &platform);
        Some(Handshake::displayer(&prs, true, &keys, fields))
    };
    let hs = make_hs().ok_or(PairFailure::Failed)?;
    let listener =
        TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| PairFailure::Failed)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| PairFailure::Failed)?;
    let tcp_port = listener
        .local_addr()
        .map_err(|_| PairFailure::Failed)?
        .port();
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, cfg.discovery_port))
        .map_err(|_| PairFailure::Failed)?;
    let udp_port = udp.local_addr().map_err(|_| PairFailure::Failed)?.port();
    let session = Session::new(PairRole::Sponsor, hs);

    let stop = Arc::new(AtomicBool::new(false));
    {
        let (name, stop) = (lan_instance_name(code), Arc::clone(&stop));
        std::thread::spawn(move || respond_to_probes(udp, name, tcp_port, stop));
    }
    let s = Arc::clone(&session);
    std::thread::spawn(move || {
        let result = sponsor_thread(&s, &listener, &make_hs);
        stop.store(true, Ordering::SeqCst);
        if let Err(e) = result {
            s.fail(&e);
        }
    });
    Ok((session, udp_port))
}

/// A new connection: reads the first (PAKE) frame within [`SPONSOR_IO_TIMEOUT`] and feeds it to a
/// fresh handshake. `None` (bad framing, timeout, a first frame that is not a PAKE message) drops
/// the connection and leaves the session as it was.
fn first_contact(
    s: &Arc<Session>,
    mut stream: TcpStream,
    make_hs: &dyn Fn() -> Option<Handshake>,
) -> Option<TcpStream> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(SPONSOR_IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(SPONSOR_IO_TIMEOUT)).ok()?;
    // So Cancel can close it while we wait.
    s.lock().stream = stream.try_clone().ok();
    let frame = read_frame(&mut stream, PRE_AUTH_MAX).ok()?;
    let mut hs = make_hs()?;
    let out = hs.handle(&frame).ok()?;
    for f in out {
        write_frame(&mut stream, &f).ok()?;
    }
    s.lock().hs = hs;
    Some(stream)
}

fn sponsor_thread(
    s: &Arc<Session>,
    listener: &TcpListener,
    make_hs: &dyn Fn() -> Option<Handshake>,
) -> Result<(), PairFailure> {
    let deadline = Instant::now() + WAIT;
    let mut stream = loop {
        if s.cancelled.load(Ordering::SeqCst) {
            return Err(PairFailure::Cancelled);
        }
        if Instant::now() > deadline {
            return Err(PairFailure::Timeout);
        }
        match listener.accept() {
            Ok((st, _)) => {
                if let Some(st) = first_contact(s, st, make_hs) {
                    break st;
                }
                s.lock().stream = None;
            }
            // Nothing waiting, or a connection that died before we took it: keep listening.
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    s.run_handshake(&mut stream, None)?;

    // The joiner's record (sealed to us, kind 0x17), checked against the signed Hello the emoji
    // were derived from.
    let frame = read_frame(&mut stream, PRE_AUTH_MAX).map_err(|_| PairFailure::Failed)?;
    {
        let mut g = s.lock();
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

/// Starts the joiner: finds the sponsor for `code`, runs the handshake and shows the emoji.
fn start_joiner(
    keys: &[u8],
    record: Vec<u8>,
    platform: &str,
    code: &WordCode,
    targets: Vec<SocketAddr>,
) -> Result<Arc<Session>, PairFailure> {
    let dk = keys_from_blob(keys).ok_or(PairFailure::Failed)?;
    let device_id = DeviceRecord::decode(&record)
        .map_err(|_| PairFailure::Failed)?
        .device_id;
    let fields = HelloFields::from_keys(&dk, device_id, platform);
    let (hs, msg1) =
        Handshake::scanner(code.prs(), false, &dk, fields).map_err(|_| PairFailure::Failed)?;
    let session = Session::new(PairRole::Joiner, hs);
    let (s, name) = (Arc::clone(&session), lan_instance_name(code));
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
    s.run_handshake(&mut stream, Some(msg1))?;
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

/// Sponsor: shows a new six-word code (`code()` on the result) and waits for the new device on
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

/// Joiner (a device with no vault yet): looks for the sponsor that shows `code`. `device_keys`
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
    let code = WordCode::parse(&code).map_err(|_| KeyletError::InvalidInput {
        message: "Check the six words and try again.".into(),
    })?;
    let session = start_joiner(&keys, joiner_record, &platform, &code, targets).map_err(|_| {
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
            let h = std::thread::spawn(move || respond_to_probes(sock, "kl-test".into(), 4242, s2));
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
