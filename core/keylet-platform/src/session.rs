//! Lock events: screen lock and sleep (ADR 0007 §6).
//!
//! - Windows: `WTSRegisterSessionNotification` (`WTS_SESSION_LOCK`) and `WM_POWERBROADCAST`
//!   (`PBT_APMSUSPEND`) on a hidden message window.
//! - Linux: logind over D-Bus (`Session.Lock`, `Manager.PrepareForSleep(true)`).
//! - Other systems: never fires.

use crate::Result;
use std::sync::mpsc::{Receiver, Sender};

/// Why the vault should lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    ScreenLock,
    Sleep,
}

/// Dropping the watcher stops it.
pub struct SessionWatcher {
    rx: Receiver<LockReason>,
    _stop: imp::Stop,
}

impl SessionWatcher {
    /// Start watching. Events arrive on [`SessionWatcher::events`].
    pub fn start() -> Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel();
        let stop = imp::start(tx)?;
        Ok(Self { rx, _stop: stop })
    }

    /// Blocking receiver; use `recv_timeout`/`try_recv` or move it to a thread.
    pub fn events(&self) -> &Receiver<LockReason> {
        &self.rx
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::*;
    pub struct Stop(#[allow(dead_code)] Sender<LockReason>);
    pub fn start(tx: Sender<LockReason>) -> Result<Stop> {
        // Keep the sender alive so `recv` blocks forever instead of reporting a closed channel.
        Ok(Stop(tx))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::Error;
    use futures_util::StreamExt;

    pub struct Stop {
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Stop {
        fn drop(&mut self) {
            if let Some(s) = self.stop.take() {
                let _ = s.send(());
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    pub fn start(tx: Sender<LockReason>) -> Result<Stop> {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<()>>();
        let thread = std::thread::Builder::new()
            .name("keylet-session-watch".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => return drop(ready_tx.send(Err(Error::Io(e)))),
                };
                rt.block_on(watch(tx, stop_rx, ready_tx));
            })
            .map_err(Error::Io)?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Stop {
                stop: Some(stop_tx),
                thread: Some(thread),
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::Platform("session watcher exited".into())),
        }
    }

    fn dbus<E: std::fmt::Display>(e: E) -> Error {
        Error::Platform(format!("logind: {e}"))
    }

    async fn watch(
        tx: Sender<LockReason>,
        mut stop: tokio::sync::oneshot::Receiver<()>,
        ready: Sender<Result<()>>,
    ) {
        let setup = async {
            let conn = zbus::Connection::system().await.map_err(dbus)?;
            let mgr = zbus::Proxy::new(
                &conn,
                "org.freedesktop.login1",
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
            )
            .await
            .map_err(dbus)?;
            let sleep = mgr.receive_signal("PrepareForSleep").await.map_err(dbus)?;
            let path: zbus::OwnedObjectPath =
                mgr.call("GetSession", &("auto",)).await.map_err(dbus)?;
            let session = zbus::Proxy::new(
                &conn,
                "org.freedesktop.login1",
                path,
                "org.freedesktop.login1.Session",
            )
            .await
            .map_err(dbus)?;
            let lock = session.receive_signal("Lock").await.map_err(dbus)?;
            Ok::<_, Error>((conn, sleep, lock))
        };
        let (_conn, mut sleep, mut lock) = match setup.await {
            Ok(v) => v,
            Err(e) => return drop(ready.send(Err(e))),
        };
        let _ = ready.send(Ok(()));
        loop {
            tokio::select! {
                _ = &mut stop => return,
                m = sleep.next() => {
                    let Some(m) = m else { return };
                    if m.body().deserialize::<bool>().unwrap_or(false) && tx.send(LockReason::Sleep).is_err() {
                        return;
                    }
                }
                m = lock.next() => {
                    if m.is_none() || tx.send(LockReason::ScreenLock).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    #![allow(unsafe_code)]
    use super::*;
    use crate::Error;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
        GetMessageW, GetWindowLongPtrW, HWND_MESSAGE, MSG, PBT_APMSUSPEND, PostMessageW,
        PostQuitMessage, RegisterClassW, SetWindowLongPtrW, TranslateMessage, WINDOW_EX_STYLE,
        WINDOW_STYLE, WM_CLOSE, WM_DESTROY, WM_POWERBROADCAST, WM_QUIT, WM_WTSSESSION_CHANGE,
        WNDCLASSW, WTS_SESSION_LOCK,
    };
    use windows::core::w;

    pub struct Stop {
        hwnd: isize,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Stop {
        fn drop(&mut self) {
            // SAFETY: WM_CLOSE is posted to our own message window, which stays valid until the
            // thread (joined below) destroys it.
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(self.hwnd as *mut _)),
                    WM_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: GWLP_USERDATA holds the `Sender` boxed in `run`, valid until WM_DESTROY clears it.
        unsafe {
            let tx = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Sender<LockReason>;
            match msg {
                WM_WTSSESSION_CHANGE if wparam.0 as u32 == WTS_SESSION_LOCK => {
                    if let Some(tx) = tx.as_ref() {
                        let _ = tx.send(LockReason::ScreenLock);
                    }
                    LRESULT(0)
                }
                WM_POWERBROADCAST if wparam.0 as u32 == PBT_APMSUSPEND => {
                    if let Some(tx) = tx.as_ref() {
                        let _ = tx.send(LockReason::Sleep);
                    }
                    LRESULT(1)
                }
                WM_CLOSE => {
                    let _ = DestroyWindow(hwnd);
                    LRESULT(0)
                }
                WM_DESTROY => {
                    let _ = WTSUnRegisterSessionNotification(hwnd);
                    PostQuitMessage(0);
                    LRESULT(0)
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    fn run(tx: Sender<LockReason>, ready: Sender<Result<isize>>) {
        let tx = Box::new(tx);
        // SAFETY: a hidden message-only window owned by this thread; `tx` outlives the message
        // loop and is only freed after the window is gone.
        unsafe {
            let hinst = match GetModuleHandleW(None) {
                Ok(h) => h,
                Err(e) => return drop(ready.send(Err(Error::Platform(format!("window: {e}"))))),
            };
            let class = w!("KeyletSessionWatcher");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinst.into(),
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassW(&wc);
            let hwnd = match CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                w!("Keylet"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(hinst.into()),
                None,
            ) {
                Ok(h) => h,
                Err(e) => return drop(ready.send(Err(Error::Platform(format!("window: {e}"))))),
            };
            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                (&*tx as *const Sender<LockReason>) as isize,
            );
            if let Err(e) = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) {
                let _ = DestroyWindow(hwnd);
                return drop(ready.send(Err(Error::Platform(format!("wts: {e}")))));
            }
            let _ = ready.send(Ok(hwnd.0 as isize));
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                if msg.message == WM_QUIT {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        drop(tx);
    }

    pub fn start(tx: Sender<LockReason>) -> Result<Stop> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("keylet-session-watch".into())
            .spawn(move || run(tx, ready_tx))
            .map_err(Error::Io)?;
        match ready_rx.recv() {
            Ok(Ok(hwnd)) => Ok(Stop {
                hwnd,
                thread: Some(thread),
            }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::Platform("session watcher exited".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(not(any(windows, target_os = "linux")))]
    fn never_fires_elsewhere() {
        use super::*;
        let w = SessionWatcher::start().unwrap();
        assert!(w.events().try_recv().is_err());
    }
}
