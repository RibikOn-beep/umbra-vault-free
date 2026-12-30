//! Etapa B acceptance: the importer's isolation, checked with a real child process.
//!
//! The child is this test program itself: `helper_sandbox_probe` does nothing in a normal run
//! and plays a hostile importer when it finds itself in an AppContainer.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use umbra_win::{run_isolated, SandboxLimits, WinError};

fn in_app_container() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenIsAppContainer, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut value = 0u32;
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&raw mut value).cast(),
            4,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && value != 0
    }
}

/// The hostile importer. Its first input line says what to try.
#[test]
fn helper_sandbox_probe() {
    if !in_app_container() {
        return;
    }
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let text = String::from_utf8_lossy(&input).into_owned();
    let mut lines = text.lines();
    match lines.next().unwrap_or("") {
        "probe" => {
            let sentinel = lines.next().unwrap_or("");
            let port: u16 = lines.next().unwrap_or("0").parse().unwrap_or(0);
            let profile = std::env::var("USERPROFILE").unwrap_or_default();
            let file = std::fs::read(sentinel).is_ok();
            let folder = std::fs::read_dir(&profile).is_ok();
            // In the less privileged AppContainer Windows refuses even to start Winsock, and
            // the standard library panics on it: that too means no network.
            let net = std::panic::catch_unwind(|| {
                TcpStream::connect_timeout(
                    &format!("127.0.0.1:{port}").parse().unwrap(),
                    Duration::from_secs(2),
                )
                .is_ok()
            })
            .unwrap_or(false);
            let child = std::process::Command::new("cmd.exe")
                .args(["/c", "exit"])
                .status()
                .is_ok();
            // The clipboard lives in user32, loaded only here: a program that cannot load it
            // cannot reach the clipboard either.
            let clipboard = unsafe {
                use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
                let name: Vec<u16> = "user32.dll\0".encode_utf16().collect();
                let user32 = LoadLibraryW(name.as_ptr());
                if user32.is_null() {
                    false
                } else {
                    match GetProcAddress(user32, c"OpenClipboard".as_ptr().cast()) {
                        Some(open) => {
                            let open: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32 =
                                std::mem::transmute(open);
                            open(std::ptr::null_mut()) != 0
                        }
                        None => false,
                    }
                }
            };
            println!(
                "PROBE file={file} folder={folder} net={net} child={child} clipboard={clipboard}"
            );
        }
        "echo" => {
            use std::io::Write;
            let rest = &input[input.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1)..];
            std::io::stdout().write_all(b"ECHO:").unwrap();
            std::io::stdout().write_all(rest).unwrap();
        }
        "sleep" => std::thread::sleep(Duration::from_secs(60)),
        "memory" => {
            let block = vec![1u8; 512 * 1024 * 1024];
            println!("ALLOCATED {}", block.len());
        }
        "flood" => {
            let chunk = vec![b'x'; 1024 * 1024];
            for _ in 0..64 {
                use std::io::Write;
                if std::io::stdout().write_all(&chunk).is_err() {
                    break;
                }
            }
        }
        _ => {}
    }
}

fn run_probe(input: &[u8], limits: &SandboxLimits) -> Result<String, WinError> {
    let me = std::env::current_exe().unwrap();
    run_isolated(
        &me,
        &["--exact", "helper_sandbox_probe", "--nocapture", "--test-threads=1", "--quiet"],
        input,
        limits,
    )
    .map(|out| String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn the_importer_sees_no_file_no_network_no_clipboard_and_starts_nothing() {
    let dir = std::env::temp_dir().join(format!("umbra_sbx_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sentinel = dir.join("santinela.txt");
    std::fs::write(&sentinel, b"secret").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // The same actions work for an ordinary program of this user.
    assert!(std::fs::read(&sentinel).is_ok());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());

    let input = format!("probe\n{}\n{port}\n", sentinel.display());
    let out = run_probe(input.as_bytes(), &SandboxLimits::default()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let line = out
        .lines()
        .find(|l| l.starts_with("PROBE "))
        .unwrap_or_else(|| panic!("the probe did not answer: {out}"));
    assert_eq!(
        line,
        "PROBE file=false folder=false net=false child=false clipboard=false",
        "isolation gap"
    );
}

#[test]
fn input_and_output_pass_whole() {
    let mut input = b"echo\n".to_vec();
    let payload: Vec<u8> = (0..5 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    input.extend_from_slice(&payload);
    let me = std::env::current_exe().unwrap();
    let out = run_isolated(
        &me,
        &["--exact", "helper_sandbox_probe", "--nocapture", "--test-threads=1", "--quiet"],
        &input,
        &SandboxLimits::default(),
    )
    .unwrap();
    let start = out.windows(5).position(|w| w == b"ECHO:").expect("no echo") + 5;
    assert_eq!(&out[start..start + payload.len()], &payload[..]);
}

#[test]
fn an_importer_that_hangs_is_stopped_at_the_time_limit() {
    let limits = SandboxLimits {
        timeout: Duration::from_secs(2),
        ..SandboxLimits::default()
    };
    let started = Instant::now();
    let result = run_probe(b"sleep\n", &limits);
    assert!(matches!(result, Err(WinError::SandboxTimeout(2))), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[test]
fn an_importer_that_takes_too_much_memory_is_stopped() {
    let limits = SandboxLimits {
        memory_bytes: 128 * 1024 * 1024,
        ..SandboxLimits::default()
    };
    let result = run_probe(b"memory\n", &limits);
    match result {
        Err(WinError::SandboxFailed { message, .. }) => {
            assert!(message.contains("memory allocation"), "{message}");
        }
        other => panic!("expected a stop, got {other:?}"),
    }
    // The same request goes through when the limit allows it.
    let out = run_probe(b"memory\n", &SandboxLimits::default()).unwrap();
    assert!(out.contains("ALLOCATED 536870912"), "{out}");
}

#[test]
fn an_importer_that_answers_too_much_is_stopped() {
    let limits = SandboxLimits {
        max_output_bytes: 1024 * 1024,
        ..SandboxLimits::default()
    };
    let result = run_probe(b"flood\n", &limits);
    assert!(matches!(result, Err(WinError::SandboxOutputTooLarge)), "{result:?}");
}

/// Installed from the Microsoft Store, the program's files belong to Windows: the user cannot
/// give the importer's AppContainer the right to run them.
#[test]
fn an_importer_whose_rights_cannot_be_changed_still_runs_isolated() {
    let dir = std::env::temp_dir().join(format!("umbra_store_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("importator.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    // S-1-3-4: what the owner may do. Without it here, the owner could change the rights.
    let locked = std::process::Command::new("icacls")
        .arg(&exe)
        .args(["/inheritance:r", "/grant:r", "*S-1-3-4:(RX,D)", "*S-1-5-32-545:(RX)", "/q"])
        .output()
        .unwrap();
    assert!(locked.status.success(), "{locked:?}");
    let left = || {
        let mut names: Vec<_> = std::fs::read_dir(std::env::temp_dir()).unwrap().flatten().map(|e| e.file_name()).collect();
        names.retain(|n| n.to_string_lossy().starts_with(umbra_win::sandbox::COPY_PREFIX));
        names.len()
    };
    let before = left();

    let args = ["--exact", "helper_sandbox_probe", "--nocapture", "--test-threads=1"];
    let result = run_isolated(&exe, &args, b"flood\n", &SandboxLimits { max_output_bytes: 1024 * 1024, ..SandboxLimits::default() });
    let after = left();
    let _ = std::fs::remove_file(&exe);
    let _ = std::fs::remove_dir(&dir);
    // Only the isolated probe floods: outside an AppContainer it ends without a word.
    assert!(matches!(result, Err(WinError::SandboxOutputTooLarge)), "{result:?}");
    assert_eq!(after, before, "the copy is gone");
}
