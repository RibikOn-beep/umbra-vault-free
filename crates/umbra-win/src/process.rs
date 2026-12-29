//! Etapa F / H4: protections of the Umbra process itself, and checks that read back from
//! Windows whether each one is really in force.

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    AddAccessAllowedAce, CreateWellKnownSid, GetLengthSid, GetTokenInformation, InitializeAcl,
    TokenUser, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACL, ACL_REVISION,
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, IsDebuggerPresent,
};
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessMitigationPolicy, OpenProcess,
    OpenProcessToken, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
    ProcessImageLoadPolicy, ProcessSignaturePolicy, SetProcessMitigationPolicy,
    PROCESS_ALL_ACCESS, PROCESS_MITIGATION_POLICY, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, PROCESS_VM_READ,
};

/// Report of Windows process hardening policies applied at startup.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessHardeningStatus {
    pub dynamic_code_blocked: bool,
    pub extension_points_blocked: bool,
    pub unsafe_images_blocked: bool,
}

/// What Windows says is in force for this process, read back with `GetProcessMitigationPolicy`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MitigationStatus {
    /// Arbitrary Code Guard: no new executable memory.
    pub dynamic_code_blocked: bool,
    /// AppInit DLLs, legacy global hooks, Winsock LSPs and legacy IMEs are not loaded.
    pub extension_points_blocked: bool,
    /// Only images signed by Microsoft, the Store or WHQL load.
    pub signed_images_only: bool,
    /// No DLLs from network shares or from low-integrity folders.
    pub unsafe_images_blocked: bool,
}

/// Applies the mitigations that suit a GUI process from the very start: no dynamic code
/// (ACG), no legacy extension points, no DLLs from network shares or low-integrity folders,
/// and system DLLs preferred over same-named files next to the program.
pub fn apply_process_hardening() -> ProcessHardeningStatus {
    // ProhibitDynamicCode
    let mut dynamic: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY = unsafe { std::mem::zeroed() };
    dynamic.Anonymous.Flags = 0x1;
    // DisableExtensionPoints
    let mut extension: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY =
        unsafe { std::mem::zeroed() };
    extension.Anonymous.Flags = 0x1;
    // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
    let mut images: PROCESS_MITIGATION_IMAGE_LOAD_POLICY = unsafe { std::mem::zeroed() };
    images.Anonymous.Flags = 0x7;

    ProcessHardeningStatus {
        dynamic_code_blocked: set_policy(ProcessDynamicCodePolicy, &dynamic),
        extension_points_blocked: set_policy(ProcessExtensionPointDisablePolicy, &extension),
        unsafe_images_blocked: set_policy(ProcessImageLoadPolicy, &images),
    }
}

/// From now on, only DLLs signed by Microsoft, the Microsoft Store or WHQL (the signature
/// graphics and other hardware drivers carry) load into this process. The GUI calls it once
/// its window and graphics driver are up.
pub fn apply_signed_images_only() -> bool {
    let mut policy: PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY = unsafe { std::mem::zeroed() };
    // MicrosoftSignedOnly | MitigationOptIn (also accept Store and WHQL signatures)
    policy.Anonymous.Flags = 0x1 | 0x4;
    set_policy(ProcessSignaturePolicy, &policy)
}

/// Strict Microsoft-signed-only DLL policy, for the command line, which loads no graphics
/// driver.
pub fn enforce_strict_dll_signature_policy() -> bool {
    let mut policy: PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY = unsafe { std::mem::zeroed() };
    policy.Anonymous.Flags = 0x1;
    set_policy(ProcessSignaturePolicy, &policy)
}

fn set_policy<T>(kind: PROCESS_MITIGATION_POLICY, policy: &T) -> bool {
    unsafe {
        SetProcessMitigationPolicy(kind, (policy as *const T).cast(), std::mem::size_of::<T>())
            != 0
    }
}

fn read_flags(kind: PROCESS_MITIGATION_POLICY) -> u32 {
    let mut flags = 0u32;
    let ok = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            kind,
            (&raw mut flags).cast(),
            std::mem::size_of::<u32>(),
        )
    };
    if ok == 0 {
        0
    } else {
        flags
    }
}

/// Reads back from Windows which process mitigations are in force now.
pub fn mitigation_status() -> MitigationStatus {
    MitigationStatus {
        dynamic_code_blocked: read_flags(ProcessDynamicCodePolicy) & 0x1 != 0,
        extension_points_blocked: read_flags(ProcessExtensionPointDisablePolicy) & 0x1 != 0,
        signed_images_only: read_flags(ProcessSignaturePolicy) & 0x1 != 0,
        unsafe_images_blocked: read_flags(ProcessImageLoadPolicy) & 0x3 == 0x3,
    }
}

/// Etapa H4: gives the process an access list of its own. Other programs of the same user may
/// still see it, wait for it and end it, but no longer read or write its memory, start threads
/// in it, copy its handles or debug it. SYSTEM keeps full access. Returns whether Windows
/// accepted the list.
pub fn restrict_process_access() -> bool {
    unsafe {
        // The user this process runs as.
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut user_buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            user_buf.as_mut_ptr().cast(),
            (user_buf.len() * 8) as u32,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return false;
        }
        let user_sid = (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid;

        // SYSTEM (SECURITY_MAX_SID_SIZE is 68 bytes).
        let mut system_buf = [0u64; 9];
        let mut system_len = (system_buf.len() * 8) as u32;
        let system_sid = system_buf.as_mut_ptr() as *mut c_void;
        if CreateWellKnownSid(WinLocalSystemSid, std::ptr::null_mut(), system_sid, &mut system_len)
            == 0
        {
            return false;
        }

        let ace_size = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>();
        let acl_len = std::mem::size_of::<ACL>()
            + 2 * ace_size
            + GetLengthSid(user_sid) as usize
            + GetLengthSid(system_sid) as usize;
        let mut acl_buf = vec![0u64; acl_len.div_ceil(8)];
        let acl = acl_buf.as_mut_ptr() as *mut ACL;
        if InitializeAcl(acl, (acl_buf.len() * 8) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAce(
                acl,
                ACL_REVISION,
                // QUERY_INFORMATION reads no memory; taskkill and Stop-Process need it.
                PROCESS_QUERY_INFORMATION
                    | PROCESS_QUERY_LIMITED_INFORMATION
                    | PROCESS_SYNCHRONIZE
                    | PROCESS_TERMINATE,
                user_sid,
            ) == 0
            || AddAccessAllowedAce(acl, ACL_REVISION, PROCESS_ALL_ACCESS, system_sid) == 0
        {
            return false;
        }
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null(),
        ) == 0
    }
}

/// Checks the access list the way another program of the same user meets it: asks Windows to
/// open this process for reading its memory. True when Windows refuses.
pub fn process_memory_closed() -> bool {
    process_memory_closed_for(unsafe { GetCurrentProcessId() })
}

/// True when this program may not read the memory of process `pid`.
pub fn process_memory_closed_for(pid: u32) -> bool {
    unsafe {
        let handle = OpenProcess(PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            GetLastError() == ERROR_ACCESS_DENIED
        } else {
            CloseHandle(handle);
            false
        }
    }
}

/// Whether a debugger is attached to this process.
pub fn debugger_attached() -> bool {
    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote = 0;
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0
    }
}

/// Undoes [`exclude_from_error_reporting`]. The next start of Umbra excludes itself again.
pub fn back_to_error_reporting() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let path: Vec<u16> = exe.as_os_str().to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-ended wide string.
    unsafe { windows_sys::Win32::System::ErrorReporting::WerRemoveExcludedApplication(path.as_ptr(), 0) == 0 }
}

/// Etapa H3: excludes this program from Windows Error Reporting for the current user, so a
/// crash does not leave a memory dump of the open vault on disk. Returns whether Windows
/// accepted the exclusion.
pub fn exclude_from_error_reporting() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let path: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication(path.as_ptr(), 0) == 0
    }
}

/// If this program crashes, Windows makes no report, so no copy of its memory either. For a
/// program that may not write in the registry, as [`exclude_from_error_reporting`] does.
pub fn no_crash_reports() {
    use windows_sys::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX};
    // SAFETY: no pointers.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
}
