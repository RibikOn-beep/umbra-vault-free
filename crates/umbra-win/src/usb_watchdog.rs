use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};

const DRIVE_REMOVABLE_VAL: u32 = 2;

#[derive(Debug, Clone)]
pub struct UsbDriveInfo {
    pub root_path: String,
    pub label: String,
    pub volume_serial: u32,
}

/// Enumerates connected removable USB drives along with their volume serial numbers
/// for hardware watchdog binding.
pub fn list_removable_drives() -> Vec<UsbDriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();

    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + (i as u8)) as char;
        let root = format!("{letter}:\\");
        let root_w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();

        let dtype = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if dtype != DRIVE_REMOVABLE_VAL {
            continue;
        }

        let mut vol_name = [0u16; 260];
        let mut serial: u32 = 0;
        let ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            ) != 0
        };
        if ok && serial != 0 {
            let len = vol_name.iter().position(|&c| c == 0).unwrap_or(0);
            let label = String::from_utf16_lossy(&vol_name[..len]);
            drives.push(UsbDriveInfo {
                root_path: root,
                label,
                volume_serial: serial,
            });
        }
    }

    drives
}
