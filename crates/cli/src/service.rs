//! Restricted local Windows capture service (`OpenProcMonCapture`).
//!
//! Privilege-separation architecture:
//! - Runs as a local Windows Service (`LocalSystem`) installed once by an
//!   Administrator with `--allowed-sid <USER_SID>`.
//! - Idle by default (no background capture): listens on a single local named
//!   pipe (`\\.\pipe\openprocmon-capture-v1`) with `PIPE_REJECT_REMOTE_CLIENTS`
//!   and an explicit SDDL DACL allowing only `SYSTEM`, `Administrators`, and
//!   the single authorized user SID.
//! - Verifies the connecting client's PID & User SID on every connection.
//! - Accepts only a fixed JSON capture request (no `launch`, no arbitrary
//!   output path, bounded duration/size) and writes `.pml` files strictly inside
//!   `%ProgramData%\OpenProcMon\captures` (read-only for the authorized user so
//!   unprivileged processes cannot plant symlinks/reparse points).
//! - Stops capture immediately on duration/size limit, explicit `Stop`, pipe
//!   disconnect, or `SERVICE_CONTROL_STOP`.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufReader};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, ensure, Context, Result};
use procmon_core as core;
use serde::{Deserialize, Serialize};

use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
    ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PeekNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, OpenProcess, OpenProcessToken, ResetEvent, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub const SERVICE_NAME: &str = "OpenProcMonCapture";
pub const SERVICE_PIPE_PATH: &str = r"\\.\pipe\openprocmon-capture-v1";

pub const MAX_DURATION_SECS: u64 = 600;
pub const MAX_CAPTURE_MB: usize = 512;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RETAINED_PMLS: usize = 50;

// --- Wire protocol ----------------------------------------------------------

/// Client -> Service requests (line-delimited JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceRequest {
    StartCapture {
        #[serde(default)]
        process_names: Vec<String>,
        #[serde(default)]
        pids: Vec<u32>,
        #[serde(default = "default_true")]
        include_children: bool,
        #[serde(default)]
        monitors: Vec<String>,
        #[serde(default)]
        filter: Option<String>,
        duration_seconds: u64,
        max_mb: usize,
    },
    Stop,
}

/// Service -> Client responses (line-delimited JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServiceResponse {
    Started {
        pml_path: String,
    },
    Done {
        events_written: u64,
        stopped_reason: String,
        pml_path: String,
    },
    Error {
        message: String,
    },
}

fn default_true() -> bool {
    true
}

// --- Client side (used by `procmon-cli mcp`) --------------------------------

/// Connected client handle to an active capture inside the Windows service.
pub struct ServiceLink {
    reader: BufReader<File>,
    writer: File,
}

impl ServiceLink {
    /// Signals the service to stop and finalize the active capture.
    pub fn send_stop(&mut self) -> io::Result<()> {
        crate::ipc::write_msg(&mut self.writer, &ServiceRequest::Stop)
    }

    /// Waits for the service's terminal `Done` message (or `Error`).
    pub fn read_done(&mut self) -> Result<Option<(u64, String, String)>> {
        loop {
            match crate::ipc::read_msg::<ServiceResponse, _>(&mut self.reader)? {
                Some(ServiceResponse::Done {
                    events_written,
                    stopped_reason,
                    pml_path,
                }) => return Ok(Some((events_written, stopped_reason, pml_path))),
                Some(ServiceResponse::Error { message }) => bail!("capture service error: {message}"),
                Some(ServiceResponse::Started { .. }) => continue,
                None => return Ok(None),
            }
        }
    }
}

/// Checks whether the local capture service pipe currently exists.
pub fn is_service_available() -> bool {
    let wide = to_wide(SERVICE_PIPE_PATH);
    // `WaitNamedPipeW` returns FALSE with ERROR_FILE_NOT_FOUND if the service
    // is not running; `CreateFileW` with 0 access probes existence without
    // consuming a pipe instance.
    unsafe {
        let h = CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        );
        match h {
            Ok(handle) => {
                let _ = CloseHandle(handle);
                true
            }
            Err(_) => {
                // ERROR_PIPE_BUSY means the service IS running (just busy).
                let err = GetLastError();
                err.0 != ERROR_FILE_NOT_FOUND.0 && err.0 != 0
                    && err.0 == windows::Win32::Foundation::ERROR_PIPE_BUSY.0
            }
        }
    }
}

/// Attempts to start a capture through the local Windows service.
///
/// - Returns `Ok(None)` if the service is not running (`ERROR_FILE_NOT_FOUND`),
///   allowing the caller to fall back to the UAC elevation path.
/// - Returns `Ok(Some((link, pml_path)))` if the service started the capture.
/// - Returns `Err(...)` if the service is running but rejected the request or
///   failed to start capturing.
pub fn try_start_capture(req: &ServiceRequest) -> Result<Option<(ServiceLink, String)>> {
    let wide = to_wide(SERVICE_PIPE_PATH);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    let handle = match handle {
        Ok(h) => h,
        Err(e) => {
            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(anyhow!("connect to capture service pipe: {e}"));
        }
    };

    // SAFETY: `handle` is an owned Win32 file handle to the duplex named pipe.
    let writer = unsafe { File::from_raw_handle(handle.0) };
    let reader_file = writer
        .try_clone()
        .context("duplicate service pipe handle")?;
    let mut link = ServiceLink {
        reader: BufReader::new(reader_file),
        writer,
    };

    crate::ipc::write_msg(&mut link.writer, req)
        .context("send start_capture request to service")?;

    match crate::ipc::read_msg::<ServiceResponse, _>(&mut link.reader)
        .context("read startup response from service")?
    {
        Some(ServiceResponse::Started { pml_path }) => Ok(Some((link, pml_path))),
        Some(ServiceResponse::Error { message }) => {
            bail!("capture service rejected request: {message}")
        }
        other => bail!("unexpected startup response from capture service: {other:?}"),
    }
}

// --- Service side (`procmon-cli service`) -----------------------------------

struct ServiceConfig {
    allowed_sid: String,
    capture_dir: PathBuf,
}

static SERVICE_CONFIG: OnceLock<ServiceConfig> = OnceLock::new();
static SERVICE_STOP: AtomicBool = AtomicBool::new(false);
static STOP_EVENT_RAW: OnceLock<isize> = OnceLock::new();
static STATUS_HANDLE_RAW: OnceLock<isize> = OnceLock::new();

/// Validates a Windows user SID string (e.g., `S-1-5-21-...`) strictly so it
/// can never inject extra clauses into an SDDL security descriptor.
pub fn validate_sid(sid: &str) -> Result<()> {
    ensure!(
        sid.starts_with("S-1-") && sid.len() <= 184,
        "invalid Windows SID format"
    );
    let mut parts = sid.split('-');
    ensure!(parts.next() == Some("S"), "SID must start with S");
    let mut count = 0usize;
    for part in parts {
        ensure!(
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            "SID contains non-numeric subauthority"
        );
        count += 1;
    }
    ensure!(count >= 3, "SID too short");
    Ok(())
}

fn pipe_sddl(allowed_sid: &str) -> String {
    // Protected DACL: SYSTEM full, Builtin Administrators full, Allowed User read/write.
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{allowed_sid})")
}

fn dir_sddl(allowed_sid: &str) -> String {
    // Protected DACL with inheritance: SYSTEM & Admins full control;
    // Allowed User read-only so unprivileged callers can read PMLs but cannot
    // plant symlinks/reparse points in the directory.
    format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;{allowed_sid})")
}

/// Entry point for `procmon-cli service --allowed-sid <SID> [--console]`.
pub fn run_service_command(allowed_sid: String, console: bool) -> Result<()> {
    validate_sid(&allowed_sid)?;
    let capture_dir = default_capture_dir();

    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .context("create service stop event")?;
    let _ = STOP_EVENT_RAW.set(stop_event.0 as isize);
    let _ = SERVICE_CONFIG.set(ServiceConfig {
        allowed_sid,
        capture_dir,
    });

    if console {
        let cfg = SERVICE_CONFIG.get().unwrap();
        return run_server_loop(cfg, stop_event);
    }

    // Register with Windows Service Control Manager.
    let mut name_wide = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_wide.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .context("StartServiceCtrlDispatcherW failed (use --console to run interactively)")?;
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name = HSTRING::from(SERVICE_NAME);
    let Ok(status_handle) =
        RegisterServiceCtrlHandlerExW(&name, Some(service_ctrl_handler), None)
    else {
        return;
    };
    let _ = STATUS_HANDLE_RAW.set(status_handle.0 as isize);

    set_service_status(status_handle, SERVICE_START_PENDING, 0, 3000);

    let Some(cfg) = SERVICE_CONFIG.get() else {
        set_service_status(status_handle, SERVICE_STOPPED, 1, 0);
        return;
    };
    let stop_event = HANDLE(*STOP_EVENT_RAW.get().unwrap() as *mut c_void);

    set_service_status(status_handle, SERVICE_RUNNING, 0, 0);
    let exit_code = match run_server_loop(cfg, stop_event) {
        Ok(()) => 0,
        Err(_) => 1,
    };
    set_service_status(status_handle, SERVICE_STOPPED, exit_code, 0);
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SERVICE_STOP.store(true, Ordering::SeqCst);
            if let Some(&raw) = STATUS_HANDLE_RAW.get() {
                let h = SERVICE_STATUS_HANDLE(raw as *mut c_void);
                set_service_status(h, SERVICE_STOP_PENDING, 0, 5000);
            }
            if let Some(&raw) = STOP_EVENT_RAW.get() {
                let _ = SetEvent(HANDLE(raw as *mut c_void));
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 0,
    }
}

unsafe fn set_service_status(
    handle: SERVICE_STATUS_HANDLE,
    state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    exit_code: u32,
    wait_hint: u32,
) {
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    let _ = SetServiceStatus(handle, &status);
}

fn default_capture_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("OpenProcMon").join("captures")
}

/// Creates `%ProgramData%\OpenProcMon\captures` with a locked-down DACL so the
/// authorized user can read `.pml` files but cannot create symlinks inside it.
fn ensure_secure_capture_dir(dir: &Path, allowed_sid: &str) -> Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir {}", parent.display()))?;
    }
    let sd = SecurityDescriptor::from_sddl(&dir_sddl(allowed_sid))?;
    let sa = sd.as_attributes();
    let wide = to_wide(&dir.to_string_lossy());
    unsafe {
        if let Err(e) = CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&sa)) {
            let code = GetLastError();
            if code != windows::Win32::Foundation::ERROR_ALREADY_EXISTS {
                return Err(anyhow!("CreateDirectoryW {}: {e}", dir.display()));
            }
        }
    }
    prune_old_pmls(dir, MAX_RETAINED_PMLS);
    Ok(())
}

fn prune_old_pmls(dir: &Path, keep: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            if path.extension().and_then(|s| s.to_str()) != Some("pml") {
                return None;
            }
            let modified = e.metadata().ok()?.modified().ok()?;
            Some((modified, path))
        })
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort_by_key(|(t, _)| *t);
    let to_remove = files.len() - keep;
    for (_, path) in files.into_iter().take(to_remove) {
        let _ = std::fs::remove_file(path);
    }
}

fn run_server_loop(cfg: &ServiceConfig, stop_event: HANDLE) -> Result<()> {
    ensure_secure_capture_dir(&cfg.capture_dir, &cfg.allowed_sid)?;

    let sd = SecurityDescriptor::from_sddl(&pipe_sddl(&cfg.allowed_sid))?;
    let sa = sd.as_attributes();
    let pipe_wide = to_wide(SERVICE_PIPE_PATH);

    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_wide.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(&sa),
        )
    };
    if pipe.is_invalid() {
        bail!("CreateNamedPipeW failed: {:?}", unsafe { GetLastError() });
    }
    let _pipe_guard = unsafe { OwnedHandle::from_raw_handle(pipe.0) };

    let io_event =
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.context("create io event")?;
    let _io_event_guard = unsafe { OwnedHandle::from_raw_handle(io_event.0) };

    while !SERVICE_STOP.load(Ordering::SeqCst) {
        if !accept_client(pipe, io_event, stop_event)? {
            break; // service stop requested
        }

        handle_client(pipe, io_event, stop_event, cfg);

        unsafe {
            let _ = FlushFileBuffers(pipe);
            let _ = DisconnectNamedPipe(pipe);
        }
        prune_old_pmls(&cfg.capture_dir, MAX_RETAINED_PMLS);
    }
    Ok(())
}

/// Waits for a client connection on the overlapped named pipe, waking up
/// immediately if `stop_event` is signaled.
fn accept_client(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE) -> Result<bool> {
    unsafe {
        let _ = ResetEvent(io_event);
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        match ConnectNamedPipe(pipe, Some(&mut ov)) {
            Ok(()) => Ok(true),
            Err(_) => {
                let err = GetLastError();
                if err == ERROR_PIPE_CONNECTED {
                    return Ok(true);
                }
                if err != ERROR_IO_PENDING {
                    bail!("ConnectNamedPipe failed: {err:?}");
                }
                let handles = [io_event, stop_event];
                let wait = WaitForMultipleObjects(&handles, false, INFINITE);
                if wait == WAIT_OBJECT_0 {
                    let mut transferred = 0u32;
                    GetOverlappedResult(pipe, &ov, &mut transferred, false)
                        .context("GetOverlappedResult(ConnectNamedPipe)")?;
                    Ok(true)
                } else {
                    let _ = CancelIoEx(pipe, Some(&ov));
                    Ok(false)
                }
            }
        }
    }
}

fn handle_client(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE, cfg: &ServiceConfig) {
    // 1. Verify connecting client's SID.
    if let Err(e) = verify_client_sid(pipe, &cfg.allowed_sid) {
        let _ = send_response(
            pipe,
            io_event,
            &ServiceResponse::Error {
                message: format!("unauthorized client: {e}"),
            },
        );
        return;
    }

    // 2. Read the initial JSON request line.
    let line = match read_line_overlapped(pipe, io_event, stop_event, Duration::from_secs(10)) {
        Ok(Some(l)) => l,
        Ok(None) => return,
        Err(e) => {
            let _ = send_response(
                pipe,
                io_event,
                &ServiceResponse::Error {
                    message: format!("read request failed: {e}"),
                },
            );
            return;
        }
    };

    let req: ServiceRequest = match serde_json::from_str(line.trim_end()) {
        Ok(r) => r,
        Err(e) => {
            let _ = send_response(
                pipe,
                io_event,
                &ServiceResponse::Error {
                    message: format!("invalid request JSON: {e}"),
                },
            );
            return;
        }
    };

    let ServiceRequest::StartCapture {
        process_names,
        pids,
        include_children,
        monitors,
        filter,
        duration_seconds,
        max_mb,
    } = req
    else {
        let _ = send_response(
            pipe,
            io_event,
            &ServiceResponse::Error {
                message: "expected start_capture request".into(),
            },
        );
        return;
    };

    // 3. Validate bounds & filter on the server side.
    if !(1..=MAX_DURATION_SECS).contains(&duration_seconds)
        || !(1..=MAX_CAPTURE_MB).contains(&max_mb)
    {
        let _ = send_response(
            pipe,
            io_event,
            &ServiceResponse::Error {
                message: format!(
                    "expected 1..={MAX_DURATION_SECS} seconds and 1..={MAX_CAPTURE_MB} MiB"
                ),
            },
        );
        return;
    }
    if monitors
        .iter()
        .any(|m| !matches!(m.to_ascii_lowercase().as_str(), "file" | "registry" | "process" | "network" | "proc" | "filesystem" | "reg" | "net"))
    {
        let _ = send_response(
            pipe,
            io_event,
            &ServiceResponse::Error {
                message: "monitors must be drawn from process, file, registry, network".into(),
            },
        );
        return;
    }
    let parsed_filter = match filter.as_deref() {
        Some(s) if !s.trim().is_empty() => match core::parse_filter(s) {
            Ok(expr) => Some(expr),
            Err(e) => {
                let _ = send_response(
                    pipe,
                    io_event,
                    &ServiceResponse::Error {
                        message: format!("invalid filter expression: {e}"),
                    },
                );
                return;
            }
        },
        _ => None,
    };

    // 4. Generate a server-controlled PML path inside the protected directory.
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let out_path = cfg.capture_dir.join(format!("capture-{ts}.pml"));
    let out_str = out_path.to_string_lossy().into_owned();

    let spec = core::TargetSpec {
        process_names,
        pids,
        expected_created: None,
        include_children,
        launch: None, // Never execute arbitrary commands as LocalSystem.
        monitors: core::parse_monitors(&monitors),
        filter: parsed_filter,
    };
    let limits = core::CaptureLimits {
        max_bytes: max_mb * 1024 * 1024,
        duration: Some(Duration::from_secs(duration_seconds)),
    };

    // 5. Start the capture session on demand.
    let session = match core::CaptureSession::start(crate::make_loader(), spec, limits, &out_path) {
        Ok(s) => s,
        Err(e) => {
            let _ = send_response(
                pipe,
                io_event,
                &ServiceResponse::Error {
                    message: crate::loader::describe_error(&e),
                },
            );
            return;
        }
    };

    if send_response(
        pipe,
        io_event,
        &ServiceResponse::Started {
            pml_path: out_str.clone(),
        },
    )
    .is_err()
    {
        let _ = session.stop();
        return;
    }

    // 6. Poll until self-stop, client Stop/disconnect, or SCM stop.
    // Uses PeekNamedPipe so zero background reader threads are leaked.
    while session.is_running() && !SERVICE_STOP.load(Ordering::SeqCst) {
        let mut avail = 0u32;
        let peek = unsafe { PeekNamedPipe(pipe, None, 0, None, Some(&mut avail), None) };
        if peek.is_err() {
            // Client closed pipe or crashed -> stop capture cleanly.
            break;
        }
        if avail > 0 {
            match read_line_overlapped(pipe, io_event, stop_event, Duration::from_secs(2)) {
                Ok(Some(cmd_line)) => {
                    if matches!(
                        serde_json::from_str::<ServiceRequest>(cmd_line.trim_end()),
                        Ok(ServiceRequest::Stop)
                    ) {
                        break;
                    }
                }
                _ => break,
            }
        }
        let wait = unsafe { WaitForSingleObject(stop_event, 50) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
    }

    // 7. Finalize PML and report Done (best-effort if client disconnected).
    match session.stop() {
        Ok(outcome) => {
            let _ = send_response(
                pipe,
                io_event,
                &ServiceResponse::Done {
                    events_written: outcome.events_written as u64,
                    stopped_reason: format!("{:?}", outcome.stopped_reason),
                    pml_path: outcome.pml_path,
                },
            );
        }
        Err(e) => {
            let _ = send_response(
                pipe,
                io_event,
                &ServiceResponse::Error {
                    message: format!("finalize capture: {e}"),
                },
            );
        }
    }
}

fn verify_client_sid(pipe: HANDLE, allowed_sid: &str) -> Result<()> {
    let mut client_pid = 0u32;
    unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }
        .context("GetNamedPipeClientProcessId")?;
    ensure!(client_pid > 4, "invalid client pid");

    let client_sid = process_user_sid(client_pid)?;
    // Allow either the registered user SID or SYSTEM itself.
    ensure!(
        client_sid.eq_ignore_ascii_case(allowed_sid) || client_sid == "S-1-5-18",
        "client SID {client_sid} is not authorized"
    );
    Ok(())
}

fn process_user_sid(pid: u32) -> Result<String> {
    unsafe {
        let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .with_context(|| format!("OpenProcess({pid})"))?;
        let _proc_guard = OwnedHandle::from_raw_handle(proc.0);

        let mut token = HANDLE::default();
        OpenProcessToken(proc, TOKEN_QUERY, &mut token).context("OpenProcessToken")?;
        let _tok_guard = OwnedHandle::from_raw_handle(token.0);

        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        ensure!(needed > 0, "empty TokenUser buffer");

        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .context("GetTokenInformation(TokenUser)")?;

        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_pwstr = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut sid_pwstr)
            .context("ConvertSidToStringSidW")?;
        let result = sid_pwstr.to_string().context("decode SID UTF-16")?;
        let _ = LocalFree(HLOCAL(sid_pwstr.0.cast()));
        Ok(result)
    }
}

fn send_response(pipe: HANDLE, io_event: HANDLE, resp: &ServiceResponse) -> Result<()> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    write_all_overlapped(pipe, io_event, line.as_bytes())
}

fn write_all_overlapped(pipe: HANDLE, io_event: HANDLE, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        unsafe {
            let _ = ResetEvent(io_event);
            let mut ov = OVERLAPPED {
                hEvent: io_event,
                ..Default::default()
            };
            let mut written = 0u32;
            let res = WriteFile(pipe, Some(data), Some(&mut written), Some(&mut ov));
            if let Err(e) = res {
                let code = GetLastError();
                if code == ERROR_IO_PENDING {
                    GetOverlappedResult(pipe, &ov, &mut written, true)
                        .context("GetOverlappedResult(WriteFile)")?;
                } else {
                    return Err(anyhow!("WriteFile failed: {e}"));
                }
            }
            data = &data[written as usize..];
        }
    }
    Ok(())
}

fn read_line_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    timeout: Duration,
) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let timeout_ms = timeout.as_millis().min(u32::MAX as u128) as u32;

    loop {
        unsafe {
            let _ = ResetEvent(io_event);
            let mut ov = OVERLAPPED {
                hEvent: io_event,
                ..Default::default()
            };
            let mut read = 0u32;
            let res = ReadFile(pipe, Some(&mut byte), Some(&mut read), Some(&mut ov));
            if let Err(e) = res {
                let code = GetLastError();
                if code == ERROR_BROKEN_PIPE {
                    return if buf.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(String::from_utf8(buf)?))
                    };
                }
                if code == ERROR_IO_PENDING {
                    let handles = [io_event, stop_event];
                    let wait = WaitForMultipleObjects(&handles, false, timeout_ms);
                    if wait == WAIT_OBJECT_0 {
                        if let Err(oe) = GetOverlappedResult(pipe, &ov, &mut read, false) {
                            let oc = GetLastError();
                            if oc == ERROR_BROKEN_PIPE {
                                return if buf.is_empty() {
                                    Ok(None)
                                } else {
                                    Ok(Some(String::from_utf8(buf)?))
                                };
                            }
                            return Err(anyhow!("GetOverlappedResult(ReadFile): {oe}"));
                        }
                    } else {
                        let _ = CancelIoEx(pipe, Some(&ov));
                        if wait == WAIT_TIMEOUT {
                            bail!("timed out reading from client");
                        }
                        return Ok(None);
                    }
                } else if code != ERROR_MORE_DATA {
                    return Err(anyhow!("ReadFile failed: {e}"));
                }
            }
            if read == 0 {
                return if buf.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(String::from_utf8(buf)?))
                };
            }
            buf.push(byte[0]);
            if byte[0] == b'\n' {
                return Ok(Some(String::from_utf8(buf)?));
            }
            ensure!(buf.len() <= MAX_REQUEST_BYTES, "request line too large");
        }
    }
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let wide = to_wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .with_context(|| format!("invalid SDDL: {sddl}"))?;
        }
        Ok(Self(sd))
    }

    fn as_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0 .0));
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_validation_accepts_valid_and_rejects_sddl_injection() {
        assert!(validate_sid("S-1-5-21-3623811015-3361044348-30300820-1013").is_ok());
        assert!(validate_sid("S-1-5-18").is_ok());
        assert!(validate_sid("S-1-5-21-123)(A;;GA;;;WD").is_err());
        assert!(validate_sid("WD").is_err());
        assert!(validate_sid("").is_err());
    }

    #[test]
    fn sddl_builds_valid_descriptors() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        assert!(SecurityDescriptor::from_sddl(&pipe_sddl(sid)).is_ok());
        assert!(SecurityDescriptor::from_sddl(&dir_sddl(sid)).is_ok());
    }

    #[test]
    fn service_protocol_roundtrips() {
        let req = ServiceRequest::StartCapture {
            process_names: vec!["notepad.exe".into()],
            pids: vec![1234],
            include_children: true,
            monitors: vec!["file".into(), "network".into()],
            filter: Some("Operation == WriteFile".into()),
            duration_seconds: 15,
            max_mb: 64,
        };
        let mut buf = Vec::new();
        crate::ipc::write_msg(&mut buf, &req).unwrap();
        let mut r = io::BufReader::new(&buf[..]);
        let decoded: Option<ServiceRequest> = crate::ipc::read_msg(&mut r).unwrap();
        assert_eq!(decoded, Some(req));
    }
}
