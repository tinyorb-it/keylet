//! Adding a device with the 6-word code, over the local network (ADR 0007 section 9; ADR 0003
//! section 9 for the handshake). Bluetooth pairing waits for step 3.2, so this is the LAN fallback.
//!
//! The roles are fixed: the **sponsor** (already in the vault) shows the code and listens; the
//! **joiner** (a new device) types it. The sponsor is the CPace *displayer*, the joiner the
//! *scanner*.
//!
//! - **Discovery:** the joiner sends a UDP probe naming `lan_instance_name(code)` (it leaks only the
//!   first word, ADR 0003) to the broadcast address; the sponsor answers with its TCP port.
//!   Pairing v2 (ADR 0013 section 4.1) probes with `KEYLETPAIR2` and also `KEYLETPAIR1`; the
//!   sponsor answers each in kind. A joiner that hears only v1 answers for a few rounds stops with
//!   "Update Keylet on the other device first". That answer is a shortcut, never a switch: a v2
//!   answer relaxes nothing, and the version is enforced again inside the authenticated Hello.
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

use keylet_crypto::DeviceKeys;
use keylet_pair::code::{WordCode, lan_instance_name};
use keylet_pair::{Handshake, HelloFields, PairError as HsError, State};
use keylet_sync::op::DeviceRecord;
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
/// The sponsor's reads and writes: a connection that stalls this long is dropped, and the
/// sponsor goes back to accepting others.
const SPONSOR_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The UDP responder answers each source address at most once per this.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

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

// ------------------------------------------------------------------ session

struct Inner {
    hs: Handshake,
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
    /// Joiner: the new device's keys (saved once the join works).
    joiner_keys: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl Session {
    fn new(role: Role, hs: Handshake, host: Arc<dyn PairHost>) -> Arc<Self> {
        Arc::new(Self {
            role,
            inner: Mutex::new(Inner {
                hs,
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
            joiner_keys: Mutex::new(None),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self) {
        let g = self.lock();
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
            if matches!(phase, Phase::Failed) {
                g.hs.abort();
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

    /// Shared by both threads: runs the handshake frames until the emoji are ready.
    fn run_handshake(
        &self,
        stream: &mut TcpStream,
        first: Option<Vec<u8>>,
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
            let frame = read_frame(stream, PRE_AUTH_MAX).map_err(|_| PairError::Failed)?;
            let out = self.lock().hs.handle(&frame).map_err(failure)?;
            for f in out {
                write_frame(stream, &f).map_err(|_| PairError::Failed)?;
            }
        }
    }

    fn show_sas(&self) {
        {
            let mut g = self.lock();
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

fn instance(code: &WordCode) -> String {
    lan_instance_name(code)
}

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
) -> Result<SocketAddr, PairError> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| PairError::NotFound)?;
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let probe = [MAGIC_V2, name.as_bytes()].concat();
    let probe_v1 = [MAGIC_V1, name.as_bytes()].concat();
    let deadline = Instant::now() + WAIT;
    let mut buf = [0u8; 128];
    let mut v1_rounds = 0;
    while Instant::now() < deadline {
        if cancelled.load(Ordering::SeqCst) {
            return Err(PairError::Cancelled);
        }
        for t in targets {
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
}

pub fn keys_from_blob(blob: &[u8]) -> Option<DeviceKeys> {
    let arr: [u8; keylet_crypto::DEVICE_SECRET_LEN] = blob.try_into().ok()?;
    Some(DeviceKeys::from_secret_bytes(&arr))
}

/// Starts the sponsor: shows `code`, listens, and pairs with the first device that knows it.
/// Returns the session and the UDP port in use.
pub fn start_sponsor(
    cfg: SponsorConfig,
    code: &WordCode,
    host: Arc<dyn PairHost>,
) -> Result<(Arc<Session>, u16), PairError> {
    // Every connection gets a fresh handshake, so one that fails early leaves nothing behind.
    let prs = Zeroizing::new(code.prs().to_vec());
    let (blob, device_id, platform) = (cfg.keys.clone(), cfg.device_id, cfg.platform.clone());
    let make_hs = move || -> Option<Handshake> {
        let keys = keys_from_blob(&blob)?;
        let fields = HelloFields::from_keys(&keys, device_id, &platform);
        Some(Handshake::displayer(&prs, true, &keys, fields))
    };
    let hs = make_hs().ok_or(PairError::Failed)?;
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|_| PairError::Failed)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| PairError::Failed)?;
    let tcp_port = listener.local_addr().map_err(|_| PairError::Failed)?.port();
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, cfg.discovery_port))
        .map_err(|_| PairError::Failed)?;
    let udp_port = udp.local_addr().map_err(|_| PairError::Failed)?.port();
    let session = Session::new(Role::Sponsor, hs, host);
    session.publish();

    let stop = Arc::new(AtomicBool::new(false));
    {
        let (name, stop) = (instance(code), Arc::clone(&stop));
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
) -> Result<(), PairError> {
    let deadline = Instant::now() + WAIT;
    let mut stream = loop {
        if s.cancelled.load(Ordering::SeqCst) {
            return Err(PairError::Cancelled);
        }
        if Instant::now() > deadline {
            return Err(PairError::Timeout);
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
    let frame = read_frame(&mut stream, PRE_AUTH_MAX).map_err(|_| PairError::Failed)?;
    {
        let mut g = s.lock();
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
    targets: Vec<SocketAddr>,
    host: Arc<dyn PairHost>,
) -> Result<Arc<Session>, PairError> {
    let dk = keys_from_blob(&keys).ok_or(PairError::Failed)?;
    let device_id = DeviceRecord::decode(&record)
        .map_err(|_| PairError::Failed)?
        .device_id;
    let fields = HelloFields::from_keys(&dk, device_id, platform);
    let (hs, msg1) =
        Handshake::scanner(code.prs(), false, &dk, fields).map_err(|_| PairError::Failed)?;
    let session = Session::new(Role::Joiner, hs, host);
    *session
        .joiner_keys
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(keys);
    session.publish();
    let (s, name) = (Arc::clone(&session), instance(code));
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
) -> Result<(), PairError> {
    let addr = find_sponsor(name, targets, &s.cancelled)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|_| PairError::NotFound)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| PairError::Failed)?;
    s.lock().stream = stream.try_clone().ok();
    s.run_handshake(&mut stream, Some(msg1))?;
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

/// The addresses the joiner probes: the local broadcast address, and this machine.
pub fn default_targets() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, DISCOVERY_PORT)),
    ]
}

#[cfg(test)]
mod tests {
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
}
