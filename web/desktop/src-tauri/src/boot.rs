//! When this computer last started, for "Require master password after restart" (round 8, #34;
//! ADR 0005 section 8). The boot time is stored each time the master password is typed correctly;
//! quick unlock (Windows Hello, Windows sign-in) is offered only while the stored time still
//! matches the current one.

/// The boot time can move a second or two when the clock is corrected; a real restart moves it by at
/// least the time the PC was off.
pub const TOLERANCE_MS: i64 = 60_000;

/// Unix milliseconds at which this computer started, or `None` when the OS can't say.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn boot_time_ms(now_ms: i64) -> Option<i64> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    // SAFETY: GetTickCount64 takes no arguments and has no preconditions.
    let up = unsafe { GetTickCount64() };
    Some(now_ms - i64::try_from(up).ok()?)
}

#[cfg(all(unix, not(windows)))]
pub fn boot_time_ms(_now_ms: i64) -> Option<i64> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let secs: i64 = stat
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    Some(secs * 1000)
}

#[cfg(not(any(windows, unix)))]
pub fn boot_time_ms(_now_ms: i64) -> Option<i64> {
    None
}

/// Whether the computer has not restarted since `stored`. Fails closed: no stored time (an upgrade
/// from before this setting) or no current time counts as a restart, so the password is asked once.
pub fn same_boot(stored: Option<i64>, current: Option<i64>) -> bool {
    match (stored, current) {
        (Some(a), Some(b)) => (a - b).abs() <= TOLERANCE_MS,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restart_moves_the_boot_time_far_a_clock_fix_does_not() {
        let boot = 1_700_000_000_000;
        assert!(same_boot(Some(boot), Some(boot)));
        assert!(same_boot(Some(boot), Some(boot + 2_000)));
        assert!(same_boot(Some(boot), Some(boot - TOLERANCE_MS)));
        assert!(!same_boot(Some(boot), Some(boot + TOLERANCE_MS + 1)));
        // Off for a minute and a half, then back on.
        assert!(!same_boot(Some(boot), Some(boot + 90_000)));
    }

    #[test]
    fn it_fails_closed() {
        assert!(!same_boot(None, Some(1)));
        assert!(!same_boot(Some(1), None));
        assert!(!same_boot(None, None));
    }

    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn the_boot_time_is_in_the_past_and_stable() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let a = boot_time_ms(now).expect("this OS reports its boot time");
        assert!(a < now);
        let b = boot_time_ms(now + 5_000).unwrap();
        // Five seconds later by the wall clock, and five seconds more uptime: the same boot.
        assert!(same_boot(Some(a), Some(b)));
    }
}
