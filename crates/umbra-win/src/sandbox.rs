//! Runs the importer in an isolated Windows process (Etapa B).
//!
//! The importer gets the file to read as bytes on its input and answers on its output; it opens
//! no file itself. It runs:
//! - in an AppContainer that opts out of "ALL APPLICATION PACKAGES" (LPAC) with no
//!   capabilities: no network, no access to the user's files, the registry hives of the user or
//!   other processes;
//! - in a job: one process only, a memory ceiling, no clipboard or other desktop access, killed
//!   with the job;
//! - started suspended, so it runs no instruction before all of the above is in place; any step
//!   Windows refuses stops the import before the importer runs;
//! - under a time limit and an output size limit.

use crate::error::WinError;
use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, SetHandleInformation, ERROR_ACCESS_DENIED, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    EqualSid, FreeSid, GetAce, GetAclInformation, AclSizeInformation, ACCESS_ALLOWED_ACE, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_SHARE_READ};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use zeroize::Zeroizing;

/// The importer's AppContainer: no capability at all.
const IMPORTER: Container = Container {
    name: "UmbraVault.Importer",
    display: "UmbraVault importer",
};

#[derive(Clone, Copy)]
struct Container {
    name: &'static str,
    display: &'static str,
}
/// PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT: the less privileged AppContainer.
const LPAC_OPT_OUT: u32 = 1;
/// PROCESS_CREATION_CHILD_PROCESS_RESTRICTED.
const CHILD_PROCESS_RESTRICTED: u32 = 1;
/// Every JOB_OBJECT_UILIMIT_* flag: clipboard, desktop, global atoms, other windows' handles,
/// system settings, display settings, logoff. (Windows 10 refuses the newer 0x100 bit.)
const UI_LIMIT_ALL: u32 = 0xFF;
/// The most of the error text kept.
const MAX_ERROR_BYTES: usize = 64 * 1024;
/// How the name of a helper program's copy begins (see `PrivateCopy`).
pub const COPY_PREFIX: &str = "umbra-ajutor-";

/// What the isolated process may use.
#[derive(Debug, Clone)]
pub struct SandboxLimits {
    /// Stopped when it runs longer than this.
    pub timeout: Duration,
    /// Memory it may commit.
    pub memory_bytes: usize,
    /// Stopped when its answer grows past this.
    pub max_output_bytes: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            // Argon2 with strong KeePass settings takes seconds; two minutes is generous.
            timeout: Duration::from_secs(120),
            memory_bytes: 1024 * 1024 * 1024,
            max_output_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Runs `umbra-importer.exe` isolated, with the default limits.
pub fn run_sandboxed_importer(
    importer_exe: &Path,
    request_json: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WinError> {
    run_isolated(importer_exe, &[umbra_lang::code()], request_json, &SandboxLimits::default())
}

/// Runs `exe` isolated, gives it `input` and returns what it wrote on its output.
pub fn run_isolated(
    exe: &Path,
    args: &[&str],
    input: &[u8],
    limits: &SandboxLimits,
) -> Result<Zeroizing<Vec<u8>>, WinError> {
    run_in_container(IMPORTER, exe, args, input, limits)
}

fn run_in_container(
    container: Container,
    exe: &Path,
    args: &[&str],
    input: &[u8],
    limits: &SandboxLimits,
) -> Result<Zeroizing<Vec<u8>>, WinError> {
    let sid = AppContainerSid::get(container)?;
    // From the Microsoft Store, the program's files are Windows' own and their rights stay as
    // they are: then a copy runs instead, gone when this function ends.
    let copy;
    let exe = match allow_container_to_run(exe, sid.0) {
        Err(WinError::Win32 { code: ERROR_ACCESS_DENIED, .. }) => {
            copy = PrivateCopy::of(exe, sid.0)?;
            copy.path.as_path()
        }
        other => {
            other?;
            exe
        }
    };

    // Pipes: the child's ends are inheritable, ours are not.
    let (child_in, our_in) = pipe(true)?;
    let (our_out, child_out) = pipe(false)?;
    let (our_err, child_err) = pipe(false)?;

    let job = new_job(limits)?;
    let process = spawn_suspended(
        exe,
        args,
        sid.0,
        [&child_in, &child_out, &child_err],
    )?;
    // Only the child holds its ends now, so our reads end when it exits.
    drop((child_in, child_out, child_err));

    let raw_process = process.process.0;
    if unsafe { AssignProcessToJobObject(job.0, raw_process) } == 0 {
        let code = unsafe { GetLastError() };
        unsafe { TerminateProcess(raw_process, 1) };
        return Err(win("AssignProcessToJobObject", code));
    }
    if unsafe { ResumeThread(process.thread.0) } == u32::MAX {
        let code = unsafe { GetLastError() };
        unsafe { TerminateJobObject(job.0, 1) };
        return Err(win("ResumeThread", code));
    }

    let job_raw = job.0 as isize;
    let kill = move || unsafe {
        TerminateJobObject(job_raw as HANDLE, 1);
    };
    let mut our_in = Some(File::from(our_in.0));
    let mut our_out = File::from(our_out.0);
    let mut our_err = File::from(our_err.0);

    let (output, too_large, error_text, finished) = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = our_in.take() {
                // A child that stops early breaks the pipe; its exit code tells why.
                let _ = stdin.write_all(input);
            }
        });
        let max = limits.max_output_bytes;
        let reader = s.spawn(move || {
            let mut out = Zeroizing::new(Vec::new());
            let mut buf = Zeroizing::new([0u8; 64 * 1024]);
            loop {
                match our_out.read(&mut buf[..]) {
                    Ok(0) | Err(_) => return (out, false),
                    Ok(n) => {
                        if out.len() + n > max {
                            kill();
                            return (out, true);
                        }
                        out.extend_from_slice(&buf[..n]);
                    }
                }
            }
        });
        let errors = s.spawn(move || {
            let mut text = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match our_err.read(&mut buf) {
                    Ok(0) | Err(_) => return text,
                    Ok(n) => {
                        let room = MAX_ERROR_BYTES.saturating_sub(text.len());
                        text.extend_from_slice(&buf[..n.min(room)]);
                    }
                }
            }
        });

        let wait_ms = u32::try_from(limits.timeout.as_millis()).unwrap_or(u32::MAX - 1);
        let finished = unsafe { WaitForSingleObject(raw_process, wait_ms) } == WAIT_OBJECT_0;
        if !finished {
            kill();
            unsafe { WaitForSingleObject(raw_process, 5_000) };
        }
        let _ = writer.join();
        let (output, too_large) = reader.join().unwrap_or_default();
        let error_text = errors.join().unwrap_or_default();
        (output, too_large, error_text, finished)
    });

    if !finished {
        return Err(WinError::SandboxTimeout(limits.timeout.as_secs()));
    }
    if too_large {
        return Err(WinError::SandboxOutputTooLarge);
    }
    let mut code = 0u32;
    if unsafe { GetExitCodeProcess(raw_process, &mut code) } == 0 {
        return Err(win("GetExitCodeProcess", unsafe { GetLastError() }));
    }
    if code != 0 {
        return Err(WinError::SandboxFailed {
            code,
            message: String::from_utf8_lossy(&error_text).trim().to_owned(),
        });
    }
    Ok(output)
}

fn win(api: &'static str, code: u32) -> WinError {
    WinError::Win32 { api, code }
}

/// A raw handle closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// The AppContainer's identity, created once per user and then reused.
struct AppContainerSid(PSID);

impl AppContainerSid {
    fn get(container: Container) -> Result<Self, WinError> {
        let name = wide(container.name);
        let display = wide(container.display);
        let mut sid: PSID = std::ptr::null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr >= 0 {
            return Ok(Self(sid));
        }
        // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS): made on an earlier import.
        if hr as u32 != 0x8007_00B7 {
            return Err(win("CreateAppContainerProfile", hr as u32));
        }
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if hr < 0 {
            return Err(win("DeriveAppContainerSidFromAppContainerName", hr as u32));
        }
        Ok(Self(sid))
    }
}

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeSid(self.0) };
        }
    }
}

/// A copy of a helper program in the user's temporary folder, under a name nobody can guess.
/// While it exists no other program can write or replace it; it is deleted on drop.
struct PrivateCopy {
    path: PathBuf,
    lock: Option<File>,
}

impl PrivateCopy {
    fn of(exe: &Path, sid: PSID) -> Result<Self, WinError> {
        remove_old_copies();
        let program = std::fs::read(exe)?;
        let id = umbra_crypto::random_array::<16>().map_err(|e| std::io::Error::other(e.to_string()))?;
        let path = std::env::temp_dir().join(format!("{COPY_PREFIX}{}.exe", hex::encode(id)));
        let mut file = File::create_new(&path)?;
        let mut copy = Self { path, lock: None };
        file.write_all(&program)?;
        file.sync_all()?;
        drop(file);
        allow_container_to_run(&copy.path, sid)?;
        // From here on it can only be read; what it holds is checked after that.
        let mut lock = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&copy.path)?;
        let mut written = Vec::with_capacity(program.len());
        lock.read_to_end(&mut written)?;
        copy.lock = Some(lock);
        if written != program {
            return Err(win("umbra-importer", ERROR_ACCESS_DENIED));
        }
        Ok(copy)
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        self.lock = None;
        // Windows lets go of a program that just ended after a moment.
        for _ in 0..40 {
            if std::fs::remove_file(&self.path).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Copies that could not be deleted at their time (a crash, an antivirus holding them).
fn remove_old_copies() {
    for entry in std::fs::read_dir(std::env::temp_dir()).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let id = name.strip_prefix(COPY_PREFIX).and_then(|n| n.strip_suffix(".exe"));
        let ours = id.is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let old = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if ours && old.is_some_and(|age| age > Duration::from_secs(60 * 60)) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The AppContainer may read nothing it is not given, not even the program it runs. Grants it
/// read and execute on `exe` alone, once; the grant stays on the file.
fn allow_container_to_run(exe: &Path, sid: PSID) -> Result<(), WinError> {
    let path = wide_path(exe);
    let rights = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(win("GetNamedSecurityInfoW", status));
    }
    let result = (|| {
        if !dacl.is_null() && acl_grants(dacl, sid, rights) {
            return Ok(());
        }
        let access = EXPLICIT_ACCESS_W {
            grfAccessPermissions: rights,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid.cast(),
            },
        };
        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        let status = unsafe { SetEntriesInAclW(1, &access, dacl, &mut new_dacl) };
        if status != 0 {
            return Err(win("SetEntriesInAclW", status));
        }
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new_dacl,
                std::ptr::null(),
            )
        };
        unsafe { LocalFree(new_dacl.cast()) };
        if status != 0 {
            return Err(win("SetNamedSecurityInfoW", status));
        }
        Ok(())
    })();
    unsafe { LocalFree(descriptor) };
    result
}

/// Whether `acl` already lets `sid` use all of `rights`.
fn acl_grants(acl: *mut ACL, sid: PSID, rights: u32) -> bool {
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetAclInformation(
            acl,
            (&raw mut info).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return false;
    }
    for index in 0..info.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 {
            continue;
        }
        let allowed = ace as *const ACCESS_ALLOWED_ACE;
        // ACCESS_ALLOWED_ACE_TYPE is 0.
        unsafe {
            if (*allowed).Header.AceType == 0
                && (*allowed).Mask & rights == rights
                && EqualSid((&raw const (*allowed).SidStart).cast_mut().cast(), sid) != 0
            {
                return true;
            }
        }
    }
    false
}

/// An anonymous pipe as (read end, write end). `child_reads` says which end the child gets;
/// only that end can be inherited.
fn pipe(child_reads: bool) -> Result<(Owned, Owned), WinError> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } == 0 {
        return Err(win("CreatePipe", unsafe { GetLastError() }));
    }
    let (read, write) = unsafe {
        (
            Owned(OwnedHandle::from_raw_handle(read)),
            Owned(OwnedHandle::from_raw_handle(write)),
        )
    };
    let ours = if child_reads { &write } else { &read };
    if unsafe { SetHandleInformation(ours.raw(), HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(win("SetHandleInformation", unsafe { GetLastError() }));
    }
    Ok((read, write))
}

struct Owned(OwnedHandle);

impl Owned {
    fn raw(&self) -> HANDLE {
        use std::os::windows::io::AsRawHandle;
        self.0.as_raw_handle()
    }
}

fn new_job(limits: &SandboxLimits) -> Result<Handle, WinError> {
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(win("CreateJobObjectW", unsafe { GetLastError() }));
    }
    let job = Handle(job);
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    info.BasicLimitInformation.ActiveProcessLimit = 1;
    info.ProcessMemoryLimit = limits.memory_bytes;
    if unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(win("SetInformationJobObject(limits)", unsafe { GetLastError() }));
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: UI_LIMIT_ALL,
    };
    if unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        return Err(win("SetInformationJobObject(UI)", unsafe { GetLastError() }));
    }
    Ok(job)
}

struct Process {
    process: Handle,
    thread: Handle,
}

/// Creates the child suspended, in the AppContainer, inheriting only the three pipe ends.
fn spawn_suspended(
    exe: &Path,
    args: &[&str],
    sid: PSID,
    std_handles: [&Owned; 3],
) -> Result<Process, WinError> {
    let handles: [HANDLE; 3] = std_handles.map(Owned::raw);
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: std::ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let lpac = LPAC_OPT_OUT;
    let child_policy = CHILD_PROCESS_RESTRICTED;

    let mut size = 0usize;
    unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 4, 0, &mut size) };
    let mut list_buf = vec![0u64; size.div_ceil(8).max(1)];
    let list = list_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(list, 4, 0, &mut size) } == 0 {
        return Err(win("InitializeProcThreadAttributeList", unsafe { GetLastError() }));
    }
    struct ListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for ListGuard {
        fn drop(&mut self) {
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _guard = ListGuard(list);

    let attributes: [(u32, *const c_void, usize, &'static str); 4] = [
        (
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&raw const capabilities).cast(),
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            "UpdateProcThreadAttribute(AppContainer)",
        ),
        (
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            (&raw const lpac).cast(),
            std::mem::size_of::<u32>(),
            "UpdateProcThreadAttribute(LPAC)",
        ),
        (
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
            (&raw const child_policy).cast(),
            std::mem::size_of::<u32>(),
            "UpdateProcThreadAttribute(child processes)",
        ),
        (
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            std::mem::size_of_val(&handles),
            "UpdateProcThreadAttribute(handles)",
        ),
    ];
    for (attribute, value, len, api) in attributes {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                attribute as usize,
                value,
                len,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(win(api, unsafe { GetLastError() }));
        }
    }

    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = list;

    let application = wide_path(exe);
    let mut command_line = format!("\"{}\"", exe.display());
    for arg in args {
        command_line.push_str(&format!(" \"{arg}\""));
    }
    let mut command_line = wide(&command_line);
    // A folder the AppContainer may read, instead of whatever folder Umbra runs in.
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let current_dir = wide(&format!(r"{system_root}\System32"));

    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            // No console: Windows would start conhost.exe for it, a second process the job refuses.
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
            std::ptr::null(),
            current_dir.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(win("CreateProcessW", unsafe { GetLastError() }));
    }
    Ok(Process {
        process: Handle(info.hProcess),
        thread: Handle(info.hThread),
    })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_old_copies_of_the_importer_are_removed() {
        let two_hours_ago = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        let id = hex::encode(umbra_crypto::random_array::<16>().unwrap());
        let made = [format!("{COPY_PREFIX}{id}.exe"), format!("{COPY_PREFIX}{}.exe", id.replace(|_| true, "0")), format!("{COPY_PREFIX}altceva.exe")]
            .map(|name| std::env::temp_dir().join(name));
        for (path, old) in made.iter().zip([true, false, true]) {
            let file = File::create(path).unwrap();
            if old {
                file.set_modified(two_hours_ago).unwrap();
            }
        }
        remove_old_copies();
        let left = made.each_ref().map(|p| p.exists());
        for path in &made {
            let _ = std::fs::remove_file(path);
        }
        assert_eq!(left, [false, true, true]);
    }
}
