//! Read-only checks for a single already-running MCP target, before asking for UAC.
use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

use anyhow::{ensure, Result};
use windows::Win32::Foundation::{FILETIME, HANDLE, LUID, WAIT_TIMEOUT};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TokenSessionId, TokenStatistics, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_STATISTICS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

fn logon(process: HANDLE) -> Result<(LUID, u32)> {
    let mut token = HANDLE::default();
    let mut stats = TOKEN_STATISTICS::default();
    let mut session = 0u32;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0;
    // SAFETY: the query-only token is owned once and stays open for all three
    // fixed-size queries. Each destination matches its information class.
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut token)?;
        let _token = OwnedHandle::from_raw_handle(token.0);
        GetTokenInformation(
            token, TokenElevation, Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32, &mut returned,
        )?;
        ensure!(elevation.TokenIsElevated == 0, "elevated processes are not allowed");
        GetTokenInformation(
            token, TokenSessionId, Some((&raw mut session).cast()),
            size_of::<u32>() as u32, &mut returned,
        )?;
        GetTokenInformation(
            token, TokenStatistics, Some((&raw mut stats).cast()),
            size_of::<TOKEN_STATISTICS>() as u32, &mut returned,
        )?;
    }
    Ok((stats.AuthenticationId, session))
}

/// Return the creation FILETIME, not a PID-only authorization. The same value
/// must be present on the process record attached to every retained event.
pub fn creation_time(pid: u32) -> Result<i64> {
    ensure!(pid > 4, "expected a non-system PID");
    let mut created = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: OpenProcess returns an owned handle. The pseudo handle from
    // GetCurrentProcess is borrowed. All FILETIME pointers are distinct.
    unsafe {
        let process = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )?;
        let _process = OwnedHandle::from_raw_handle(process.0);
        ensure!(
            logon(process)? == logon(GetCurrentProcess())?,
            "different logon or session"
        );
        GetProcessTimes(process, &mut created, &mut exit, &mut kernel, &mut user)?;
        // GetProcessTimes leaves exit time undefined for a running process.
        ensure!(WaitForSingleObject(process, 0) == WAIT_TIMEOUT, "target not running");
    }
    let ticks = (i64::from(created.dwHighDateTime) << 32) | i64::from(created.dwLowDateTime);
    ensure!(ticks > 0, "missing target creation time");
    Ok(ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_system_and_checks_own_token() {
        assert!(creation_time(4).is_err());
        let current = creation_time(std::process::id());
        if crate::elevate::is_elevated() {
            assert!(current.is_err());
        } else {
            assert!(current.unwrap() > 0);
        }
    }
}
