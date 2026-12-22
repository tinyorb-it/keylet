//! Strict mode (ADR 0012 §6, phase 1): the native-messaging host looks at how the browser that
//! launched it was started. A browser started for automation carries one of a few switches; when
//! one is there, every agent fill into that browser needs Touch ID / Hello each time.
//!
//! Signals only take trust away: a missing switch proves nothing (Chrome 144's auto-connect sets
//! none). The Mac host (`apple/KeyletNM`) has a Swift copy of these rules; both read
//! `core/vectors/automation-flags.json`, so they can't drift.

/// Switches that mean the browser is driven by something other than the user: CDP over a port or
/// a pipe, WebDriver's flag, headless, or an unpacked extension loaded from the command line
/// (absent from branded Chrome 137+, so its presence means a non-branded or tampered browser).
pub const AUTOMATION_SWITCHES: [&str; 5] = [
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--enable-automation",
    "--headless",
    "--load-extension",
];

/// True when any argument after the program is one of [`AUTOMATION_SWITCHES`], bare or with
/// `=value`. Switch names are matched exactly (Chromium is case-sensitive); `--` ends switches.
pub fn is_automated<S: AsRef<str>>(args: &[S]) -> bool {
    for a in args.iter().skip(1) {
        let a = a.as_ref();
        if a == "--" {
            break;
        }
        let name = a.split_once('=').map_or(a, |(n, _)| n);
        if AUTOMATION_SWITCHES.contains(&name) {
            return true;
        }
    }
    false
}

/// The arguments in a macOS `KERN_PROCARGS2` buffer: a native-endian `i32` argc, the executable
/// path, NUL padding, then argc NUL-terminated strings (the environment follows and is ignored).
/// `None` when the buffer is malformed.
pub fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok().filter(|&n| n <= 4096)?;
    let mut i = 4;
    // The executable path, then the padding NULs.
    while *buf.get(i)? != 0 {
        i += 1;
    }
    while i < buf.len() && buf[i] == 0 {
        i += 1;
    }
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        let rest = buf.get(i..)?;
        let end = rest.iter().position(|&b| b == 0)?;
        args.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        i += end + 1;
    }
    Some(args)
}

/// The arguments in a Linux `/proc/<pid>/cmdline`: NUL-separated, usually NUL-terminated.
pub fn parse_proc_cmdline(buf: &[u8]) -> Vec<String> {
    let trimmed = buf.strip_suffix(&[0]).unwrap_or(buf);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        let text = include_str!("../../vectors/automation-flags.json");
        serde_json::from_str(text).expect("vectors parse")
    }

    #[test]
    fn shared_vectors() {
        let v = vectors();
        let cases = v["cases"].as_array().expect("cases");
        assert!(cases.len() >= 10);
        for c in cases {
            let args: Vec<String> = c["args"]
                .as_array()
                .expect("args")
                .iter()
                .map(|a| a.as_str().expect("str").to_owned())
                .collect();
            assert_eq!(
                is_automated(&args),
                c["automated"].as_bool().expect("bool"),
                "{args:?}"
            );
        }
    }

    #[test]
    fn procargs2_layout() {
        let mut buf = 3i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/Applications/Chrome.app/Contents/MacOS/Chrome\0\0\0\0");
        buf.extend_from_slice(b"Chrome\0--remote-debugging-port=9222\0--user-data-dir=/tmp/x\0");
        buf.extend_from_slice(b"HOME=/Users/u\0");
        let args = parse_procargs2(&buf).expect("parses");
        assert_eq!(
            args,
            [
                "Chrome",
                "--remote-debugging-port=9222",
                "--user-data-dir=/tmp/x"
            ]
        );
        assert!(is_automated(&args));
        assert_eq!(parse_procargs2(&buf[..3]), None);
        assert_eq!(parse_procargs2(&buf[..30]), None);
        let mut neg = (-1i32).to_ne_bytes().to_vec();
        neg.extend_from_slice(b"x\0");
        assert_eq!(parse_procargs2(&neg), None);
    }

    #[test]
    fn proc_cmdline_layout() {
        let args = parse_proc_cmdline(b"/opt/google/chrome/chrome\0--headless=new\0");
        assert_eq!(args, ["/opt/google/chrome/chrome", "--headless=new"]);
        assert!(is_automated(&args));
        assert!(parse_proc_cmdline(b"").is_empty());
    }
}
