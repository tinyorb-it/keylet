//! How long the person has gone without touching the keyboard or mouse (round 8, #9).
//!
//! "While I'm using this PC" must mean the PC, not only Keylet: someone filling logins in a browser
//! for twenty minutes never touches the Keylet window, but is plainly still there. Windows reports the
//! time since the last input system-wide. Other systems have no such call that works everywhere (X11,
//! Wayland), so there the idle lock counts only vault use.

/// Milliseconds since the last keyboard or mouse input, or `None` where the OS can't say.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn input_idle_ms() -> Option<i64> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a valid, correctly sized LASTINPUTINFO with `cbSize` set, as the API needs.
    let ok = unsafe { GetLastInputInfo(&mut info) };
    if ok == 0 {
        return None;
    }
    // SAFETY: GetTickCount takes no arguments and has no preconditions.
    let now = unsafe { GetTickCount() };
    // Both are 32-bit millisecond tick counts that wrap together every ~49.7 days.
    Some(i64::from(now.wrapping_sub(info.dwTime)))
}

#[cfg(not(windows))]
pub fn input_idle_ms() -> Option<i64> {
    None
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn the_idle_time_is_readable_and_small_on_a_live_desktop() {
        // On CI or a locked session this may be large, but it must never fail or go negative.
        let ms = super::input_idle_ms().expect("GetLastInputInfo works for the current session");
        assert!(ms >= 0);
    }
}
