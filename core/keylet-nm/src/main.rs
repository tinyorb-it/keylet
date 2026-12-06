//! keylet-nm: native-messaging relay between a Chromium extension (stdio, little-endian lengths) and
//! the Keylet app (local socket, big-endian lengths). A dumb relay: it never sees plaintext vault
//! data (ADR 0006). Port of `apple/KeyletNM/main.swift` (ADR 0007 section 4).
//!
//! Host-only messages: `ping` -> `pong`, `launch` -> `launched`; `noapp` when the app is not
//! reachable; `closed` when the app ends the connection. Everything else goes to the app verbatim,
//! except a `host` message, which only this relay may send: on every new connection its first frame
//! is `{"t":"host","v":1,"automation":bool}`, whether the browser that started it runs under
//! automation (ADR 0009 strict mode).

#![deny(unsafe_code)]

use interprocess::local_socket::traits::Stream as _;
use interprocess::local_socket::{RecvHalf, SendHalf, Stream};
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

/// The extension's ID, shared with the extension build.
const EXTENSION_ID: &str = include_str!("../../../web/extension/extension-id.txt");

const MAX_FROM_BROWSER: usize = 64 * 1024;
const MAX_TO_BROWSER: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

fn frame(payload: &[u8], e: Endian) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut out = match e {
        Endian::Little => len.to_le_bytes(),
        Endian::Big => len.to_be_bytes(),
    }
    .to_vec();
    out.extend_from_slice(payload);
    out
}

/// One frame, or `None` on end of stream, an error or a frame over `max`.
fn read_frame(r: &mut impl Read, e: Endian, max: usize) -> Option<Vec<u8>> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).ok()?;
    let len = match e {
        Endian::Little => u32::from_le_bytes(head),
        Endian::Big => u32::from_be_bytes(head),
    } as usize;
    if len > max {
        return None;
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some(body)
}

struct Link {
    send: SendHalf,
    gen_id: u64,
}

#[derive(Default)]
struct Shared {
    link: Option<Link>,
    gen_id: u64,
}

struct Relay {
    shared: Mutex<Shared>,
    out: Mutex<io::Stdout>,
    /// The `host` frame sent first on every connection.
    host_frame: Vec<u8>,
}

/// The first frame on each connection: what this relay knows about its browser.
fn host_frame(automation: bool) -> Vec<u8> {
    format!(r#"{{"t":"host","v":1,"automation":{automation}}}"#).into_bytes()
}

/// The browser's command line: the parent process's, since the browser starts this host directly.
/// `None` when it can't be read.
#[cfg(target_os = "linux")]
fn browser_args() -> Option<Vec<String>> {
    let ppid = std::os::unix::process::parent_id();
    let buf = std::fs::read(format!("/proc/{ppid}/cmdline")).ok()?;
    Some(keylet_agent_host::strict::parse_proc_cmdline(&buf))
}

/// Not yet on Windows (Chrome starts the host through `cmd.exe`, so the browser is the grandparent;
/// left for the Windows Agent Bridge). macOS uses the Swift host, which reads `KERN_PROCARGS2`.
#[cfg(not(target_os = "linux"))]
fn browser_args() -> Option<Vec<String>> {
    None
}

/// Strict mode: the browser runs under automation (a debugging port, `--enable-automation`, …).
fn browser_automated() -> bool {
    browser_args().is_some_and(|a| keylet_agent_host::strict::is_automated(&a))
}

impl Relay {
    fn to_browser(&self, payload: &[u8]) {
        if payload.len() > MAX_TO_BROWSER {
            return;
        }
        let mut o = self.out.lock().unwrap_or_else(|e| e.into_inner());
        if o.write_all(&frame(payload, Endian::Little)).is_ok() {
            let _ = o.flush();
        }
    }

    fn connect() -> Option<Stream> {
        let ns = std::env::var("KEYLET_NM_NAMESPACE").ok();
        let name = keylet_ext_host::default_name(ns.as_deref())
            .ok()?
            .to_name()
            .ok()?;
        Stream::connect(name).ok()
    }

    /// Connects if needed. True when the app is reachable.
    fn ensure_connected(self: &Arc<Self>) -> bool {
        let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        if sh.link.is_some() {
            return true;
        }
        let Some(stream) = Self::connect() else {
            return false;
        };
        let (recv, mut send) = stream.split();
        if send
            .write_all(&frame(&self.host_frame, Endian::Big))
            .is_err()
            || send.flush().is_err()
        {
            return false;
        }
        sh.gen_id += 1;
        let gen_id = sh.gen_id;
        sh.link = Some(Link { send, gen_id });
        let me = Arc::clone(self);
        std::thread::spawn(move || me.pump(recv, gen_id));
        true
    }

    /// socket -> stdout. Messages from the app are forwarded verbatim.
    fn pump(&self, mut recv: RecvHalf, gen_id: u64) {
        while let Some(msg) = read_frame(&mut recv, Endian::Big, MAX_TO_BROWSER) {
            self.to_browser(&msg);
        }
        let current = {
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            let cur = sh.link.as_ref().is_some_and(|l| l.gen_id == gen_id);
            if cur {
                sh.link = None;
            }
            cur
        };
        // The app ended this connection (it locked, quit or restarted): the session is gone, so say
        // so. Without this the extension keeps a dead session and the next app instance silently
        // drops its frames.
        if current {
            self.to_browser(br#"{"t":"closed"}"#);
        }
    }

    fn forward(self: &Arc<Self>, payload: &[u8]) {
        if !self.ensure_connected() {
            return self.to_browser(br#"{"t":"noapp"}"#);
        }
        let failed = {
            let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            match sh.link.as_mut() {
                Some(l) => {
                    let ok = l.send.write_all(&frame(payload, Endian::Big)).is_ok()
                        && l.send.flush().is_ok();
                    if !ok {
                        // Dropping the send half; the pump thread ends when the peer's end is gone.
                        sh.link = None;
                    }
                    !ok
                }
                None => true,
            }
        };
        if failed {
            self.to_browser(br#"{"t":"noapp"}"#);
        }
    }
}

fn message_type(payload: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(payload).ok()?;
    v.get("t")?.as_str().map(str::to_owned)
}

/// Starts the app, detached, from the binary next to this one.
fn launch_app() {
    // A namespaced test run must never launch or activate the installed app.
    if cfg!(debug_assertions) && std::env::var_os("KEYLET_NM_NAMESPACE").is_some() {
        return;
    }
    let Ok(me) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = me.parent() else { return };
    let app = dir.join(if cfg!(windows) {
        "keylet.exe"
    } else {
        "keylet"
    });
    let mut cmd = std::process::Command::new(app);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        cmd.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let _ = cmd.spawn();
}

/// Chrome passes the caller's origin as `argv[1]` (on Windows it may add `--parent-window=...`,
/// which is ignored here).
fn origin_ok(arg: Option<&str>) -> bool {
    arg == Some(&format!("chrome-extension://{}/", EXTENSION_ID.trim()))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if !origin_ok(args.get(1).map(String::as_str)) {
        std::process::exit(1);
    }
    let relay = Arc::new(Relay {
        shared: Mutex::new(Shared::default()),
        out: Mutex::new(io::stdout()),
        host_frame: host_frame(browser_automated()),
    });
    let mut stdin = io::stdin().lock();
    while let Some(msg) = read_frame(&mut stdin, Endian::Little, MAX_FROM_BROWSER) {
        match message_type(&msg).as_deref() {
            Some("ping") => {
                let up = relay.ensure_connected();
                relay.to_browser(format!(r#"{{"t":"pong","app":{up}}}"#).as_bytes());
            }
            Some("launch") => {
                launch_app();
                relay.to_browser(br#"{"t":"launched"}"#);
            }
            // Only this relay speaks for the host.
            Some("host") => {}
            _ => relay.forward(&msg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trips_and_limits() {
        for e in [Endian::Little, Endian::Big] {
            let f = frame(b"{\"t\":\"x\"}", e);
            assert_eq!(
                read_frame(&mut &f[..], e, 64).as_deref(),
                Some(&b"{\"t\":\"x\"}"[..])
            );
            assert!(read_frame(&mut &f[..], e, 3).is_none());
        }
        assert_eq!(frame(b"ab", Endian::Little), [2, 0, 0, 0, b'a', b'b']);
        assert_eq!(frame(b"ab", Endian::Big), [0, 0, 0, 2, b'a', b'b']);
        assert_eq!(
            read_frame(&mut &[0u8, 0, 0, 0][..], Endian::Big, 8),
            Some(vec![])
        );
        assert!(read_frame(&mut &[1u8, 0][..], Endian::Little, 8).is_none());
    }

    #[test]
    fn types_and_origin() {
        assert_eq!(message_type(br#"{"t":"ping"}"#).as_deref(), Some("ping"));
        assert_eq!(message_type(b"nope"), None);
        let ok = format!("chrome-extension://{}/", EXTENSION_ID.trim());
        assert!(origin_ok(Some(&ok)));
        assert!(!origin_ok(Some("chrome-extension://abc/")));
        assert!(!origin_ok(None));
    }

    #[test]
    fn host_frame_is_json() {
        for a in [true, false] {
            let v: serde_json::Value = serde_json::from_slice(&host_frame(a)).unwrap();
            assert_eq!(v, serde_json::json!({"t": "host", "v": 1, "automation": a}));
        }
        // The test process's parent is cargo or a shell, never an automated browser.
        assert!(!browser_automated());
    }
}
