//! The local-socket transport for [`BridgeCore`] (ADR 0006 section 1, ADR 0007 section 4):
//! u32 big-endian length, then JSON.
//!
//! - Unix: a socket file in a 0700 directory, mode 0600, peer uid checked against ours.
//! - Windows: a named pipe with a DACL for the current user only, remote clients rejected, and the
//!   first instance flag (all set by `interprocess` and the descriptor below).

use crate::address::SocketName;
use crate::core::{BridgeCore, ConnId, ConnSink};
use crate::vault::{BridgeUi, BridgeVault};
use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::tokio::prelude::*;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

/// Largest frame the app accepts from a browser.
pub const MAX_INBOUND_FRAME: usize = 64 * 1024;
pub const MAX_CONNECTIONS: usize = 32;
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the socket path is too long")]
    PathTooLong,
    #[error("another copy of the app already owns the socket")]
    AlreadyRunning,
    #[error("the socket could not be created: {0}")]
    Socket(#[from] io::Error),
}

/// Where to listen.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub name: SocketName,
    /// The current user's SID string. Required on Windows (the pipe's DACL); ignored elsewhere.
    pub user_sid: Option<String>,
}

/// A running server. Dropping it does not stop it; call [`ServerHandle::stop`].
pub struct ServerHandle {
    task: tokio::task::JoinHandle<()>,
    name: SocketName,
    close_all: Box<dyn Fn() + Send + Sync>,
}

impl ServerHandle {
    /// Stops accepting, closes every connection and removes the socket file.
    pub fn stop(self) {
        self.task.abort();
        (self.close_all)();
        if let Some(p) = self.name.path() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Starts listening and serving `core`. Must run inside a tokio runtime. Fails (and the app carries
/// on without the bridge) when the path is too long or another copy owns the socket.
pub fn start<V: BridgeVault, U: BridgeUi>(
    core: BridgeCore<V, U>,
    config: ServerConfig,
) -> Result<ServerHandle, StartError> {
    let listener = bind(&config)?;
    let live = Arc::new(AtomicUsize::new(0));
    let c2 = core.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok(stream) = listener.accept().await else {
                // A failed accept (fd exhaustion, say) must not spin.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if !peer_ok(&stream) || live.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                continue;
            }
            live.fetch_add(1, Ordering::SeqCst);
            let core = core.clone();
            let live = live.clone();
            tokio::spawn(async move {
                serve_stream(core, stream).await;
                live.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(ServerHandle {
        task,
        name: config.name,
        close_all: Box::new(move || c2.close_all()),
    })
}

#[cfg(unix)]
/// Binds the owner-only local socket for `config` (also used by the app's Agent Bridge channel).
pub fn bind(
    config: &ServerConfig,
) -> Result<interprocess::local_socket::tokio::Listener, StartError> {
    use std::os::unix::fs::PermissionsExt;
    let Some(path) = config.name.path() else {
        return Err(StartError::Socket(io::Error::other("not a socket path")));
    };
    // `sun_path` holds 104 bytes on macOS and 108 on Linux, including the terminator.
    let max = if cfg!(target_os = "macos") { 103 } else { 107 };
    if path.as_os_str().len() > max {
        return Err(StartError::PathTooLong);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    // A file may be left over from a crash. It is only removed when nobody answers on it.
    if path.exists() {
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(StartError::AlreadyRunning);
        }
        std::fs::remove_file(path)?;
    }
    let listener = ListenerOptions::new()
        .name(config.name.to_name()?)
        .nonblocking(interprocess::local_socket::ListenerNonblockingMode::Neither)
        .create_tokio()?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(windows)]
/// Binds the owner-only named pipe for `config`: a DACL for the current user only (also used by the
/// app's Agent Bridge channel).
pub fn bind(
    config: &ServerConfig,
) -> Result<interprocess::local_socket::tokio::Listener, StartError> {
    use interprocess::os::windows::local_socket::ListenerOptionsExt;
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    let sid = config
        .user_sid
        .as_deref()
        .ok_or_else(|| io::Error::other("the user SID is required on Windows"))?;
    // Protected DACL: generic-all for the current user only. interprocess rejects remote clients
    // and sets FILE_FLAG_FIRST_PIPE_INSTANCE on the first instance by default.
    let sddl = widestring::U16CString::from_str(format!("D:P(A;;GA;;;{sid})"))
        .map_err(|_| io::Error::other("bad SID"))?;
    let sd = SecurityDescriptor::deserialize(&sddl)?;
    ListenerOptions::new()
        .name(config.name.to_name()?)
        .security_descriptor(sd)
        .create_tokio()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AddrInUse || e.kind() == io::ErrorKind::PermissionDenied {
                StartError::AlreadyRunning
            } else {
                StartError::Socket(e)
            }
        })
}

#[cfg(unix)]
/// Whether the connecting peer is this user (unix: the peer uid).
pub fn peer_ok(stream: &interprocess::local_socket::tokio::Stream) -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    #[allow(unsafe_code)]
    let me = unsafe { libc::geteuid() };
    stream.peer_creds().ok().and_then(|c| c.euid()) == Some(me)
}

#[cfg(windows)]
/// Whether the connecting peer is this user (Windows: the pipe's DACL already decided).
pub fn peer_ok(_stream: &interprocess::local_socket::tokio::Stream) -> bool {
    // The pipe's DACL already limits it to this user.
    true
}

enum Out {
    Frame(Vec<u8>),
    Close,
}

struct ChannelSink(mpsc::UnboundedSender<Out>);

impl ConnSink for ChannelSink {
    fn send(&self, json: Vec<u8>) {
        let _ = self.0.send(Out::Frame(json));
    }
    fn close(&self) {
        let _ = self.0.send(Out::Close);
    }
}

/// Reads one frame. `Ok(None)` on a clean end of stream; an error for an oversized frame.
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; 4];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(head) as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(body))
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, json: &[u8]) -> io::Result<()> {
    let n = u32::try_from(json.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut buf = Vec::with_capacity(4 + json.len());
    buf.extend_from_slice(&n.to_be_bytes());
    buf.extend_from_slice(json);
    w.write_all(&buf).await?;
    w.flush().await
}

/// Serves one connection until it ends. Generic over the stream so tests can use an in-memory pipe.
pub async fn serve_stream<V, U, S>(core: BridgeCore<V, U>, stream: S)
where
    V: BridgeVault,
    U: BridgeUi,
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::unbounded_channel::<Out>();
    let closed = Arc::new(Notify::new());
    let id: ConnId = core.connect(Arc::new(ChannelSink(tx)));
    let closed_w = closed.clone();
    let writer = tokio::spawn(async move {
        while let Some(Out::Frame(f)) = rx.recv().await {
            let ok = matches!(
                tokio::time::timeout(SEND_TIMEOUT, write_frame(&mut wr, &f)).await,
                Ok(Ok(()))
            );
            if !ok {
                break;
            }
        }
        let _ = wr.shutdown().await;
        closed_w.notify_one();
    });
    loop {
        tokio::select! {
            () = closed.notified() => break,
            frame = read_frame(&mut rd, MAX_INBOUND_FRAME) => match frame {
                Ok(Some(f)) => core.receive(id, &f).await,
                _ => break,
            },
        }
    }
    core.disconnect(id);
    // Dropping the core's sink ends the writer once its queue is flushed.
    let _ = writer.await;
}
