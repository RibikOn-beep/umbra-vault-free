use thiserror::Error;

#[derive(Debug, Error)]
pub enum WinError {
    #[error("Win32 API '{api}' failed with code {code:#010x}")]
    Win32 { api: &'static str, code: u32 },

    #[error("TPM 2.0 platform provider is unavailable on this machine")]
    TpmUnavailable,

    #[error("TPM operation '{op}' failed with status {status:#010x}")]
    TpmFailed { op: &'static str, status: i32 },

    #[error("Failed to open Windows clipboard")]
    ClipboardBusy,

    #[error("{}", tf!("importatorul nu a terminat în {0} s și a fost oprit", .0))]
    SandboxTimeout(u64),

    #[error("{}", t!("importatorul a trimis un răspuns prea mare și a fost oprit"))]
    SandboxOutputTooLarge,

    #[error("{}", tf!("importatorul s-a oprit cu codul {code:#x}: {message}", code = .code, message = .message))]
    SandboxFailed { code: u32, message: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
