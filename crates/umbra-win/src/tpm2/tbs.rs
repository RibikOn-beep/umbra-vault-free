//! Minimal wrapper over Windows TPM Base Services (tbs.dll). No administrator rights needed.

use std::ffi::c_void;
use windows_sys::Win32::System::TpmBaseServices::{
    Tbsi_Context_Create, Tbsip_Context_Close, Tbsip_Submit_Command, TBS_COMMAND_LOCALITY_ZERO,
    TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS2, TBS_CONTEXT_PARAMS2_0,
    TBS_CONTEXT_VERSION_TWO, TBS_SUCCESS,
};

pub(crate) struct Tbs(*mut c_void);

impl Tbs {
    /// Opens a TBS context that accepts TPM 2.0 commands.
    pub(crate) fn open() -> Result<Self, String> {
        // Bitfield: requestRaw (bit 0), includeTpm12 (bit 1), includeTpm20 (bit 2).
        let params = TBS_CONTEXT_PARAMS2 {
            version: TBS_CONTEXT_VERSION_TWO,
            Anonymous: TBS_CONTEXT_PARAMS2_0 { asUINT32: 1 << 2 },
        };
        let mut handle: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { Tbsi_Context_Create((&raw const params).cast(), &mut handle) };
        if rc != TBS_SUCCESS || handle.is_null() {
            return Err(format!("Tbsi_Context_Create failed: 0x{rc:08X}"));
        }
        Ok(Self(handle))
    }

    /// Sends one marshalled command and returns the raw response.
    pub(crate) fn submit(&self, command: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; 8192];
        let mut out_len = out.len() as u32;
        let rc = unsafe {
            Tbsip_Submit_Command(
                self.0,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                command.as_ptr(),
                command.len() as u32,
                out.as_mut_ptr(),
                &mut out_len,
            )
        };
        if rc != TBS_SUCCESS {
            return Err(format!("Tbsip_Submit_Command failed: 0x{rc:08X}"));
        }
        out.truncate(out_len as usize);
        Ok(out)
    }
}

impl Drop for Tbs {
    fn drop(&mut self) {
        unsafe {
            Tbsip_Context_Close(self.0);
        }
    }
}
