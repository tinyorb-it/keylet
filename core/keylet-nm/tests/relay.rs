//! Runs the built binary: `ping` with no app, a wrong origin, and (Unix) a relay to a fake app.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

const EXT: &str = include_str!("../../../web/extension/extension-id.txt");

fn origin() -> String {
    format!("chrome-extension://{}/", EXT.trim())
}

fn frame_le(p: &[u8]) -> Vec<u8> {
    let mut v = (p.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(p);
    v
}

fn read_le(r: &mut impl Read) -> Option<Vec<u8>> {
    let mut h = [0u8; 4];
    r.read_exact(&mut h).ok()?;
    let mut b = vec![0u8; u32::from_le_bytes(h) as usize];
    r.read_exact(&mut b).ok()?;
    Some(b)
}

/// A host process with its environment pointed at an empty runtime dir.
fn host(runtime: &std::path::Path, arg: Option<&str>) -> std::process::Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keylet-nm"));
    if let Some(a) = arg {
        cmd.arg(a);
    }
    cmd.env("XDG_RUNTIME_DIR", runtime)
        .env("HOME", runtime)
        .env_remove("KEYLET_NM_NAMESPACE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn ping_without_the_app_says_pong_false() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = host(dir.path(), Some(&origin()));
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdin.write_all(&frame_le(br#"{"t":"ping"}"#)).unwrap();
    assert_eq!(
        read_le(&mut stdout).unwrap(),
        br#"{"t":"pong","app":false}"#
    );
    // Anything else with no app is `noapp`.
    stdin.write_all(&frame_le(br#"{"t":"pair1"}"#)).unwrap();
    assert_eq!(read_le(&mut stdout).unwrap(), br#"{"t":"noapp"}"#);
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn wrong_or_missing_origin_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    for arg in [None, Some("chrome-extension://abc/")] {
        let mut child = host(dir.path(), arg);
        drop(child.stdin.take());
        assert_eq!(child.wait().unwrap().code(), Some(1));
    }
}

#[cfg(unix)]
#[test]
fn relays_to_the_app_and_reports_closed() {
    use std::os::unix::net::UnixListener;
    // Short path: sun_path is only 104 bytes on macOS.
    let dir = tempfile::Builder::new()
        .prefix("kn-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock_dir = dir.path().join("keylet");
    std::fs::create_dir_all(&sock_dir).unwrap();
    let listener = UnixListener::bind(sock_dir.join("kx.sock")).unwrap();

    let mut child = host(dir.path(), Some(&origin()));
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    stdin.write_all(&frame_le(br#"{"t":"ping"}"#)).unwrap();
    assert_eq!(read_le(&mut stdout).unwrap(), br#"{"t":"pong","app":true}"#);
    let (mut app, _) = listener.accept().unwrap();

    let read_be = |app: &mut std::os::unix::net::UnixStream| {
        let mut h = [0u8; 4];
        app.read_exact(&mut h).unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(h) as usize];
        app.read_exact(&mut body).unwrap();
        body
    };
    // The relay's own report comes first (strict mode, ADR 0009); the test's parent isn't an
    // automated browser.
    assert_eq!(
        read_be(&mut app),
        br#"{"t":"host","v":1,"automation":false}"#
    );
    // A `host` message from the browser is dropped, never relayed.
    stdin
        .write_all(&frame_le(br#"{"t":"host","v":1,"automation":false}"#))
        .unwrap();
    // Browser -> app: big-endian length, payload verbatim.
    stdin
        .write_all(&frame_le(br#"{"t":"pair1","v":1}"#))
        .unwrap();
    assert_eq!(read_be(&mut app), br#"{"t":"pair1","v":1}"#);

    // App -> browser: little-endian length.
    let reply = br#"{"t":"pair2"}"#;
    let mut f = (reply.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(reply);
    app.write_all(&f).unwrap();
    assert_eq!(read_le(&mut stdout).unwrap(), reply);

    // The app closes: the browser hears `closed`.
    drop(app);
    assert_eq!(read_le(&mut stdout).unwrap(), br#"{"t":"closed"}"#);
    drop(stdin);
    assert!(child.wait().unwrap().success());
}
