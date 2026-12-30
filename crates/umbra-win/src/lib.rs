#[macro_use]
extern crate umbra_lang;

mod awake;
pub mod browser;
pub mod clipboard;
pub mod error;
pub mod files;
pub mod memory;
pub mod memscan;
pub mod process;
pub mod sandbox;
pub mod secure_desktop;
pub mod session;
pub mod tpm;
pub mod tpm2;
pub mod usb_watchdog;
pub mod window;
pub mod wipe_alloc;

pub use awake::awake;
pub use clipboard::{
    clear_clipboard_if_unchanged, copy_secret_to_clipboard, ctrl_is_down, read_clipboard_text, ClipboardClear,
};
pub use error::WinError;
pub use files::{is_on_network, move_file_no_replace, replace_file_atomically, synced_by};
pub use memory::LockedSecretBuffer;
pub use process::{
    apply_process_hardening, apply_signed_images_only, debugger_attached,
    back_to_error_reporting, enforce_strict_dll_signature_policy, exclude_from_error_reporting, mitigation_status,
    no_crash_reports, process_memory_closed, process_memory_closed_for, restrict_process_access, MitigationStatus,
    ProcessHardeningStatus,
};
pub use secure_desktop::{
    prompt_on_secure_desktop, secure_desktop_unavailable_reason, PromptOutcome, PromptRequest,
    SecretInput,
};
pub use session::{start_session_watcher, SessionEvent, SessionWatcher};
pub use sandbox::{run_isolated, run_sandboxed_importer, SandboxLimits};
pub use browser::{open_folder, open_in_browser, web_address};
pub use tpm::{is_tpm_available, seal_secret_with_tpm, unseal_secret_with_tpm};
pub use tpm2::{is_tpm2_available, DictionaryAttackInfo, HierarchyAuthInfo, Tpm2Sealer};
pub use usb_watchdog::{list_removable_drives, UsbDriveInfo};
pub use wipe_alloc::WipingAllocator;
pub use window::{
    capture_exclusion_active, set_exclude_from_capture,
};
