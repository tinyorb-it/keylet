//! The connection to the running Keylet app: the owner-only local socket (`ag.sock` / the
//! `keylet-ag-<SID>` pipe), a u32 big-endian length, then JSON. One reader thread hands replies
//! to the request waiting for them, so a slow `request_access` (the owner deciding) doesn't hold
//! up other calls.

use interprocess::local_socket::traits::Stream as _;
use interprocess::local_socket::{GenericFilePath, Name, RecvHalf, SendHalf, Stream, ToFsName};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Largest frame either side sends.
pub const MAX_FRAME: usize = 64 * 1024;

/// Where to find the app.
#[derive(Debug, Clone)]
pub enum Target {
    /// The platform's default address.
    Default,
    /// A socket file (DEBUG builds only: tests).
    Path(PathBuf),
}

impl Target {
    fn name(&self) -> io::Result<Name<'static>> {
        match self {
            Self::Default => keylet_ext_host::agent_name(None)?.to_name(),
            Self::Path(p) => p.clone().to_fs_name::<GenericFilePath>(),
        }
    }
}

/// Why a request got no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// The app isn't running, or its Agent Bridge is off.
    NoApp,
    /// The connection ended while waiting (the app quit or dropped us).
    Closed,
    /// No answer in time.
    Timeout,
}

struct Live {
    send: SendHalf,
    gen_id: u64,
}

#[derive(Default)]
struct State {
    live: Option<Live>,
    gen_id: u64,
    next_id: u64,
    waiting: HashMap<u64, Sender<Value>>,
    /// The `hello` answer of the current connection.
    hello: Option<Value>,
}

/// A lazily (re)connected link. Grants belong to one connection, so after a reconnect the agent
/// needs new ones; the tool results say so.
pub struct Link {
    target: Target,
    agent_id: String,
    client: Mutex<String>,
    state: Mutex<State>,
}

fn read_frame(r: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).ok()?;
    let len = u32::from_be_bytes(head) as usize;
    if len > 1024 * 1024 {
        return None;
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).ok()?;
    Some(body)
}

fn frame(json: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(json.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(json);
    out
}

impl Link {
    pub fn new(target: Target, agent_id: String) -> Arc<Self> {
        Arc::new(Self {
            target,
            agent_id,
            client: Mutex::new(String::new()),
            state: Mutex::new(State::default()),
        })
    }

    /// The MCP client's self-reported name, sent in `hello` (the app shows it as untrusted text).
    pub fn set_client(&self, name: &str) {
        *self.client.lock().unwrap_or_else(|e| e.into_inner()) = name.chars().take(120).collect();
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Connects and says hello if needed. Returns the hello answer.
    fn ensure(self: &Arc<Self>) -> Result<Value, LinkError> {
        if let Some(h) = self.st().hello.clone() {
            return Ok(h);
        }
        let stream = Stream::connect(self.target.name().map_err(|_| LinkError::NoApp)?)
            .map_err(|_| LinkError::NoApp)?;
        let (recv, send) = stream.split();
        let gen_id = {
            let mut st = self.st();
            st.gen_id += 1;
            st.live = Some(Live {
                send,
                gen_id: st.gen_id,
            });
            st.gen_id
        };
        let me = Arc::clone(self);
        std::thread::spawn(move || me.pump(recv, gen_id));
        let client = self
            .client
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let hello = self.send_raw(
            json!({"op": "hello", "v": 1, "agent": self.agent_id, "client": client}),
            Duration::from_secs(10),
        )?;
        if hello.get("ok") == Some(&Value::Bool(true)) {
            self.st().hello = Some(hello.clone());
        } else {
            self.drop_link(gen_id);
        }
        Ok(hello)
    }

    /// Reads replies until the connection ends, then fails every waiting request.
    fn pump(&self, mut recv: RecvHalf, gen_id: u64) {
        while let Some(f) = read_frame(&mut recv) {
            let Ok(v) = serde_json::from_slice::<Value>(&f) else {
                continue;
            };
            let Some(id) = v.get("id").and_then(Value::as_u64) else {
                continue;
            };
            if let Some(tx) = self.st().waiting.remove(&id) {
                let _ = tx.send(v);
            }
        }
        self.drop_link(gen_id);
    }

    fn drop_link(&self, gen_id: u64) {
        let mut st = self.st();
        if st.live.as_ref().is_some_and(|l| l.gen_id == gen_id) {
            st.live = None;
            st.hello = None;
            // Dropping the senders wakes every waiter with `Closed`.
            st.waiting.clear();
        }
    }

    fn send_raw(&self, mut req: Value, timeout: Duration) -> Result<Value, LinkError> {
        let (tx, rx): (Sender<Value>, Receiver<Value>) = channel();
        {
            let mut st = self.st();
            st.next_id += 1;
            let id = st.next_id;
            req["id"] = json!(id);
            let bytes = frame(&serde_json::to_vec(&req).unwrap_or_default());
            if bytes.len() > MAX_FRAME + 4 {
                return Err(LinkError::Closed);
            }
            let Some(live) = st.live.as_mut() else {
                return Err(LinkError::NoApp);
            };
            if live
                .send
                .write_all(&bytes)
                .and_then(|()| live.send.flush())
                .is_err()
            {
                st.live = None;
                st.hello = None;
                return Err(LinkError::Closed);
            }
            st.waiting.insert(id, tx);
        }
        match rx.recv_timeout(timeout) {
            Ok(v) => Ok(v),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(LinkError::Timeout),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(LinkError::Closed),
        }
    }

    /// One request to the app. `Ok` is the app's JSON answer (`ok` true or false).
    pub fn request(self: &Arc<Self>, req: Value, timeout: Duration) -> Result<Value, LinkError> {
        let hello = self.ensure()?;
        if hello.get("ok") != Some(&Value::Bool(true)) {
            return Ok(hello);
        }
        self.send_raw(req, timeout)
    }
}
