//! Puts the Umbra logo (assets/umbra.ico) into umbra.exe as a Windows icon resource, so that
//! Explorer, shortcuts and the taskbar show it. The resource is compiled with windres from
//! llvm-mingw (`WINDRES` overrides the program) and linked into the binaries only.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/umbra.rc");
    println!("cargo:rerun-if-changed=assets/umbra.ico");
    println!("cargo:rerun-if-env-changed=WINDRES");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // Started from a removable drive, Windows keeps the whole program in memory: it can still close
    // properly after the drive is pulled out.
    println!("cargo:rustc-link-arg-bins=-Wl,-Xlink=/swaprun:cd");

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("umbra-icon.o");
    let candidates = match std::env::var("WINDRES") {
        Ok(program) => vec![program],
        Err(_) => vec![
            "x86_64-w64-mingw32-windres".to_string(),
            "llvm-windres".to_string(),
            "windres".to_string(),
        ],
    };

    for program in &candidates {
        let status = Command::new(program)
            .current_dir(manifest.join("assets"))
            .args(["--input", "umbra.rc", "--output-format=coff", "--output"])
            .arg(&out)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", out.display());
                return;
            }
            Ok(s) => panic!("{program} failed on assets/umbra.rc: {s}"),
            Err(_) => continue, // not on PATH: try the next one
        }
    }
    // Without a resource compiler the program still works, only without its icon in Explorer.
    println!("cargo:warning=windres not found: umbra.exe is built without its icon");
}
