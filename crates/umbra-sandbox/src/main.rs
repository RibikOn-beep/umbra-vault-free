//! `umbra-importer.exe`: reads a request on its input, answers on its output. Umbra runs it in an
//! AppContainer (see `umbra_win::sandbox`), so it opens no file: the files come as bytes.

#[macro_use]
extern crate umbra_lang;

mod des;
mod firefox;
mod keepass;

use std::io::{IsTerminal, Read, Write};
use umbra_sandbox::protocol::{
    ImportRequest, ImportSource, EXIT_FIREFOX_PASSWORD, EXIT_HANDLED_ERROR,
    FIREFOX_PASSWORD_NEEDED, FIREFOX_PASSWORD_WRONG, MAX_REQUEST_BYTES,
};
use zeroize::Zeroizing;

/// Freed memory is wiped: the files and what is read from them hold passwords.
#[global_allocator]
static ALLOCATOR: umbra_win::WipingAllocator = umbra_win::WipingAllocator;

fn fail(code: i32, message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(code);
}

fn main() {
    umbra_lang::choose(std::env::args().nth(1).as_deref());
    if std::io::stdin().is_terminal() {
        eprintln!("{}", tf!("Umbra Importer este un serviciu intern folosit de aplicația UmbraVault. Deschide umbra.exe și folosește fila Import."));
        return;
    }
    umbra_win::no_crash_reports();
    let _ = umbra_win::apply_process_hardening();
    let _ = umbra_win::restrict_process_access();

    let mut raw_in = Zeroizing::new(Vec::new());
    if let Err(e) = std::io::stdin()
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut raw_in)
    {
        fail(1, &tf!("cererea nu a putut fi citită: {e}"));
    }
    if raw_in.len() > MAX_REQUEST_BYTES {
        fail(EXIT_HANDLED_ERROR, t!("fișierul de importat e prea mare"));
    }

    let req: ImportRequest = match serde_json::from_slice(&raw_in) {
        Ok(r) => r,
        Err(e) => fail(2, &tf!("cerere de import nevalidă: {e}")),
    };
    drop(raw_in);

    let res = match &req.source {
        ImportSource::KeepassKdbx {
            data,
            password,
            keyfile,
        } => keepass::import_kdbx(data, password.as_deref(), keyfile.as_deref()),
        ImportSource::KeepassXml { data } => keepass::import_keepass_xml(data),
        ImportSource::GenericCsv { data } => keepass::import_csv(data),
        ImportSource::Firefox {
            logins_json,
            key4_db,
            primary_password,
        } => firefox::import_firefox(logins_json, key4_db, primary_password.as_deref()),
    };

    match res {
        Ok(resp) => {
            if let Err(e) = resp.check() {
                fail(EXIT_HANDLED_ERROR, &e);
            }
            let json = Zeroizing::new(serde_json::to_vec(&resp).expect("serialize response"));
            if let Err(e) = std::io::stdout().write_all(&json) {
                fail(3, &tf!("răspunsul nu a putut fi trimis: {e}"));
            }
        }
        Err(err) if err == FIREFOX_PASSWORD_NEEDED || err == FIREFOX_PASSWORD_WRONG => {
            fail(EXIT_FIREFOX_PASSWORD, &err)
        }
        Err(err) => fail(EXIT_HANDLED_ERROR, &err),
    }
}
