//! Etapa B: the real `umbra-importer.exe`, run isolated the way Umbra runs it, fed valid files
//! and many broken ones. A broken file must end in an error the importer understood (exit code
//! 4), never in a crash or a panic.

use umbra_sandbox::protocol::{
    ImportRequest, ImportResponse, ImportSource, EXIT_FIREFOX_PASSWORD, EXIT_HANDLED_ERROR,
};
use umbra_win::WinError;

fn importer() -> &'static std::path::Path {
    std::path::Path::new(env!("CARGO_BIN_EXE_umbra-importer"))
}

fn run_raw(bytes: &[u8]) -> Result<ImportResponse, WinError> {
    let out = umbra_win::run_sandboxed_importer(importer(), bytes)?;
    Ok(serde_json::from_slice(&out).expect("the importer answers valid JSON"))
}

fn run(source: ImportSource) -> Result<ImportResponse, WinError> {
    run_raw(&serde_json::to_vec(&ImportRequest { source }).unwrap())
}

const CSV: &[u8] = b"name,url,username,password,note\nexample.com,https://example.com/,ana,Parola1!,\nbank,https://bank.example/,ion,Secret#2,nota\n";
const XML: &[u8] = br#"<KeePassFile><Root><Group><Name>Work</Name><Entry><String><Key>Title</Key><Value>VPN</Value></String><String><Key>UserName</Key><Value>bob</Value></String><String><Key>Password</Key><Value>VpnSecret!</Value></String></Entry></Group></Root></KeePassFile>"#;

#[test]
fn a_csv_and_an_xml_import_through_the_isolated_importer() {
    let csv = run(ImportSource::GenericCsv { data: CSV.to_vec() }).unwrap();
    assert_eq!(csv.entries.len(), 2);
    assert_eq!(csv.entries[1].password, "Secret#2");
    assert!(csv.check().is_ok());

    let xml = run(ImportSource::KeepassXml { data: XML.to_vec() }).unwrap();
    assert_eq!(xml.entries[0].username, "bob");
}

/// The names of the columns are the file's, not words to translate: with Umbra in English the
/// notes of a Chrome export come too.
#[test]
fn the_notes_come_in_both_languages() {
    use std::io::Write;
    let request = serde_json::to_vec(&ImportRequest { source: ImportSource::GenericCsv { data: CSV.to_vec() } }).unwrap();
    for language in ["ro", "en"] {
        let mut child = std::process::Command::new(importer())
            .arg(language)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&request).unwrap();
        let out = child.wait_with_output().unwrap();
        let answer: ImportResponse = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(answer.entries[1].notes, "nota", "{language}");
    }
}

#[test]
fn requests_that_are_not_the_protocol_are_refused() {
    for bad in [
        &b"not json"[..],
        br#"{"source":{"kind":"ChromiumBrowser","browser":"chrome","profile":null}}"#,
        br#"{"source":{"kind":"GenericCsv","path":"C:\\Windows\\win.ini"}}"#,
        b"",
    ] {
        match run_raw(bad) {
            Err(WinError::SandboxFailed { code: 2, .. }) => {}
            other => panic!("expected a refused request, got {other:?}"),
        }
    }
}

/// xorshift: the same broken files on every run, so a failure can be repeated.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();
        match self.below(5) {
            0 => data.truncate(self.below(data.len() + 1)),
            1 => {
                for _ in 0..1 + self.below(8) {
                    let at = self.below(data.len());
                    if let Some(byte) = data.get_mut(at) {
                        *byte = self.next() as u8;
                    }
                }
            }
            2 => {
                let at = self.below(data.len());
                let chunk = data[at..].to_vec();
                data.extend_from_slice(&chunk);
            }
            3 => data = (0..self.below(4096)).map(|_| self.next() as u8).collect(),
            _ => {
                let at = self.below(data.len());
                data.insert(at, [b'"', b',', b'\n', b'<', 0, 0xFF][self.below(6)]);
            }
        }
        data
    }
}

fn understood(result: Result<ImportResponse, WinError>, what: &str) {
    match result {
        Ok(response) => assert!(response.check().is_ok(), "{what}: answer out of bounds"),
        Err(WinError::SandboxFailed { code, .. })
            if code == EXIT_HANDLED_ERROR as u32 || code == EXIT_FIREFOX_PASSWORD as u32 => {}
        Err(other) => panic!("{what}: the importer crashed or hung: {other:?}"),
    }
}

#[test]
fn broken_files_end_in_a_clear_error_never_a_crash() {
    let mut rng = Rng(0x5EED_1234_ABCD_9876);
    for round in 0..40 {
        understood(
            run(ImportSource::GenericCsv { data: rng.mutate(CSV) }),
            &format!("CSV {round}"),
        );
        understood(
            run(ImportSource::KeepassXml { data: rng.mutate(XML) }),
            &format!("XML {round}"),
        );
        let kdbx_header = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x01, 0x00, 0x04, 0x00];
        understood(
            run(ImportSource::KeepassKdbx {
                data: rng.mutate(&kdbx_header),
                password: Some("x".into()),
                keyfile: None,
            }),
            &format!("KDBX {round}"),
        );
        let logins = br#"{"logins":[{"hostname":"https://a.example","encryptedUsername":"MAA=","encryptedPassword":"MAA="}]}"#;
        let mut sqlite = b"SQLite format 3\0".to_vec();
        sqlite.resize(4096, 0);
        understood(
            run(ImportSource::Firefox {
                logins_json: rng.mutate(logins),
                key4_db: rng.mutate(&sqlite),
                primary_password: None,
            }),
            &format!("Firefox {round}"),
        );
    }
}
