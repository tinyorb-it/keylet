//! Windows: the command line of the browser that started this host (ADR 0009 strict mode).
//!
//! Chromium starts a native-messaging host through `cmd.exe /d /c <host> ...` (so a `.bat` host
//! works), which makes the browser the grandparent. Walk up from this process, skipping `cmd.exe`
//! and `conhost.exe`, and read the first other ancestor's command line with
//! `NtQueryInformationProcess(ProcessCommandLineInformation)` (Windows 8.1 and later, needs only
//! `PROCESS_QUERY_LIMITED_INFORMATION`, so it works for any process of the same user).
//!
//! Signals only take trust away: when the chain or the command line can't be read the answer is
//! `None`, which the caller treats as "no switch seen" (a missing switch proves nothing).
#![allow(unsafe_code)]

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// How far up the chain to look for the browser (host, cmd.exe, browser: three is enough).
const MAX_HOPS: usize = 4;

struct Proc {
    pid: u32,
    parent: u32,
    exe: String,
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful call and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn processes() -> Option<Vec<Proc>> {
    // SAFETY: a plain snapshot call; the result is checked before use.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return None;
    }
    let snap = Handle(snap);
    // SAFETY: PROCESSENTRY32W is plain data; dwSize is set before the first call, as required.
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).ok()?;
    let mut out = Vec::new();
    // SAFETY: `snap` is a valid snapshot and `e` a valid, sized entry.
    let mut ok = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
    while ok {
        let len = e
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(e.szExeFile.len());
        out.push(Proc {
            pid: e.th32ProcessID,
            parent: e.th32ParentProcessID,
            exe: String::from_utf16_lossy(&e.szExeFile[..len]).to_lowercase(),
        });
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snap.0, &mut e) } != 0;
    }
    Some(out)
}

/// The pid of the first ancestor of `me` that is not `cmd.exe` or `conhost.exe`.
fn browser_pid(procs: &[Proc], me: u32) -> Option<u32> {
    let find = |pid: u32| procs.iter().find(|p| p.pid == pid);
    let mut pid = find(me)?.parent;
    for _ in 0..MAX_HOPS {
        let p = find(pid)?;
        if p.exe == "cmd.exe" || p.exe == "conhost.exe" {
            pid = p.parent;
            continue;
        }
        return Some(p.pid);
    }
    None
}

/// The full command line of process `pid` as one string.
fn command_line(pid: u32) -> Option<String> {
    // SAFETY: OpenProcess has no preconditions; the handle is checked and closed by `Handle`.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let h = Handle(h);
    let mut need = 0u32;
    // SAFETY: a null buffer of length 0 asks for the size; the status is expected to be a mismatch.
    unsafe {
        NtQueryInformationProcess(
            h.0,
            ProcessCommandLineInformation,
            std::ptr::null_mut(),
            0,
            &mut need,
        );
    }
    if need == 0 || need > 1 << 20 {
        return None;
    }
    // u64 elements keep the buffer 8-byte aligned for the UNICODE_STRING header.
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    let mut got = 0u32;
    // SAFETY: `buf` holds at least `need` bytes.
    let status = unsafe {
        NtQueryInformationProcess(
            h.0,
            ProcessCommandLineInformation,
            buf.as_mut_ptr().cast(),
            need,
            &mut got,
        )
    };
    if status < 0 || (got as usize) < 16 {
        return None;
    }
    // The answer is a UNICODE_STRING { Length: u16, MaximumLength: u16, Buffer: *u16 } whose
    // buffer lies inside `buf`, right after the header.
    let base = buf.as_ptr().cast::<u8>();
    // SAFETY: the first 16 bytes were written by the call (checked above), `Buffer` points inside
    // the same allocation (validated against its bounds before it is read).
    let (len, ptr) = unsafe {
        (
            usize::from(base.cast::<u16>().read()),
            base.add(8).cast::<usize>().read(),
        )
    };
    let start = base as usize;
    let end = start + buf.len() * 8;
    if len % 2 != 0 || ptr < start || ptr + len > end || ptr % 2 != 0 {
        return None;
    }
    // SAFETY: the range [ptr, ptr + len) is inside `buf`, 2-aligned, and was filled by the call.
    let wide = unsafe { std::slice::from_raw_parts(ptr as *const u16, len / 2) };
    Some(String::from_utf16_lossy(wide))
}

/// The browser's arguments (program first), or `None` when they can't be read.
pub fn browser_args() -> Option<Vec<String>> {
    let procs = processes()?;
    // SAFETY: no preconditions.
    let me = unsafe { GetCurrentProcessId() };
    let pid = browser_pid(&procs, me)?;
    command_line(pid).map(|c| crate::split_command_line(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, parent: u32, exe: &str) -> Proc {
        Proc {
            pid,
            parent,
            exe: exe.into(),
        }
    }

    #[test]
    fn the_browser_is_the_first_ancestor_that_is_not_the_shell_shim() {
        let procs = [
            p(1, 0, "explorer.exe"),
            p(10, 1, "chrome.exe"),
            p(20, 10, "cmd.exe"),
            p(21, 20, "conhost.exe"),
            p(30, 20, "keylet-nm.exe"),
        ];
        assert_eq!(browser_pid(&procs, 30), Some(10));
        // Started without cmd.exe: the parent is the browser.
        let direct = [p(10, 1, "chrome.exe"), p(30, 10, "keylet-nm.exe")];
        assert_eq!(browser_pid(&direct, 30), Some(10));
        // A chain that can't be followed gives nothing, never a guess.
        assert_eq!(browser_pid(&[p(30, 99, "keylet-nm.exe")], 30), None);
        assert_eq!(browser_pid(&[], 30), None);
    }

    #[test]
    fn this_process_has_a_readable_command_line() {
        // SAFETY: no preconditions.
        let me = unsafe { GetCurrentProcessId() };
        let line = command_line(me).expect("our own command line");
        let args = crate::split_command_line(&line);
        assert!(!args.is_empty());
        assert!(
            args[0].to_lowercase().contains("keylet_nm")
                || args[0].to_lowercase().contains("keylet-nm")
        );
    }
}
