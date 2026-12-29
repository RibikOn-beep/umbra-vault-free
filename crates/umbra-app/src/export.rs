//! The open vault's contents outside Umbra, after the password was asked again:
//! KeePass KDBX 4 (encrypted with a password of its own) and Bitwarden CSV (plain text).
//!
//! Every text that holds a secret is wiped when dropped.

use crate::entry_kind::{shown_fields, spec};
use umbra_lang::show;
use umbra_crypto::{EntryKind, TotpAlgorithm, TotpConfig, UnlockedVault, VaultEntrySecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A field of a card, an identity document or a Wi-Fi network ("CVV", "123").
#[derive(Zeroize)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[zeroize(skip)]
    pub secret: bool,
}

/// One entry, as it leaves Umbra.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Item {
    pub folder: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// The 2FA secret as an `otpauth://` address, only when asked for.
    pub totp: Option<String>,
    /// What the entry is ("Card bancar").
    #[zeroize(skip)]
    pub kind: EntryKind,
    pub fields: Vec<Field>,
}

impl Item {
    fn kind_name(&self) -> &'static str {
        spec(self.kind).name
    }
}

/// Every entry of the vault, decrypted, sorted by folder and title.
pub fn collect(vault: &UnlockedVault, with_totp: bool) -> Result<Vec<Item>, String> {
    let mut items = Vec::with_capacity(vault.entries().len());
    for header in vault.entries() {
        let entry = vault
            .read_entry(&header.id)
            .map_err(|e| tf!("Elementul „{}” nu a putut fi citit: {e}", header.title))?;
        items.push(item_from(&entry, with_totp));
    }
    items.sort_by_cached_key(|item| (item.folder.to_lowercase(), item.title.to_lowercase()));
    Ok(items)
}

fn item_from(entry: &VaultEntrySecret, with_totp: bool) -> Item {
    let folder = entry.category.trim();
    Item {
        folder: if folder.is_empty() { t!("Fără dosar").into() } else { show(folder).to_owned() },
        title: entry.title.clone(),
        username: entry.username.clone(),
        password: entry.password.expose().to_owned(),
        url: entry.url.clone(),
        notes: entry.notes.expose().to_owned(),
        kind: entry.kind,
        fields: shown_fields(entry)
            .into_iter()
            .map(|(_, c)| Field { name: show(&c.name).to_owned(), value: c.value.expose().to_owned(), secret: c.is_secret })
            .collect(),
        totp: if with_totp {
            entry.totp.as_ref().map(|t| totp_address(t, &entry.title, &entry.username))
        } else {
            None
        },
    }
}

/// The `otpauth://` address of a code: its secret and how it is made.
pub fn totp_address(code: &TotpConfig, title: &str, username: &str) -> String {
    let algorithm = match code.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };
    let issuer = percent(if code.issuer.trim().is_empty() { title } else { &code.issuer });
    let secret = Zeroizing::new(code.secret_base32.expose().replace(' ', ""));
    format!(
        "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&digits={}&period={}&algorithm={algorithm}",
        percent(username),
        *Zeroizing::new(percent(&secret)),
        code.digits,
        code.period,
    )
}

fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// "Visa (Card bancar)"; an account keeps its title alone.
fn title_with_kind(item: &Item) -> String {
    match item.kind {
        EntryKind::Login => item.title.clone(),
        _ => format!("{} ({})", item.title, item.kind_name()),
    }
}

fn csv_field(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_owned()
    }
}

/// A cell that Excel would run as a formula gets a space before it, which every import (Umbra's
/// too) leaves out. A user name (`+40722…`, `@ana`) only when it could really be one.
fn csv_text(text: &str, username: bool) -> String {
    let formula = text.starts_with(['=', '+', '-', '@', '\t', '\r']) && (!username || text.contains('('));
    csv_field(&Zeroizing::new(if formula { format!(" {text}") } else { text.to_owned() }))
}

/// Export in the Bitwarden CSV layout, which Bitwarden, Proton Pass and others import.
pub fn to_csv(items: &[Item]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::from(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n",
    ));
    for item in items {
        let folder = if item.folder == t!("Fără dosar") { "" } else { item.folder.as_str() };
        // Bitwarden's CSV knows only logins and notes: a card or a document goes as a note,
        // with its fields in "fields" ("name: value", one per line).
        let kind = match item.kind {
            EntryKind::Login | EntryKind::Wifi => "login",
            _ => "note",
        };
        let mut fields = Zeroizing::new(String::new());
        for (i, f) in item.fields.iter().enumerate() {
            if i > 0 {
                fields.push('\n');
            }
            fields.push_str(&f.name);
            fields.push_str(": ");
            fields.push_str(&f.value);
        }
        let line = [
            csv_text(folder, false),
            String::new(),
            kind.into(),
            csv_text(&title_with_kind(item), false),
            csv_text(&item.notes, false),
            csv_text(&fields, false),
            "0".into(),
            csv_text(&item.url, false),
            csv_text(&item.username, true),
            // Exactly as it is, whatever it begins with: a changed password opens nothing.
            csv_field(&item.password),
            csv_field(item.totp.as_deref().unwrap_or("")),
        ];
        let mut joined = Zeroizing::new(line.join(","));
        out.push_str(&joined);
        out.push_str("\r\n");
        joined.zeroize();
        for mut field in line {
            field.zeroize();
        }
    }
    out
}

/// Export as a KeePass KDBX 4 file, encrypted with `password` (AES-256, Argon2id 64 MiB).
/// One group per folder; the 2FA secret, when included, goes in KeePass's "otp" field.
pub fn to_kdbx(items: &[Item], password: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use keepass::config::{DatabaseConfig, KdfConfig};
    use keepass::db::{Entry, Group, Value};
    use keepass::{Database, DatabaseKey};

    let config = DatabaseConfig {
        kdf_config: KdfConfig::Argon2id {
            iterations: 10,
            memory: 64 * 1024 * 1024,
            parallelism: 2,
            version: argon2::Version::Version13,
        },
        ..DatabaseConfig::default()
    };
    let mut db = Database::new(config);
    db.root.name = "Umbra".into();
    for item in items {
        let position = match db.root.groups.iter().position(|g| g.name == item.folder) {
            Some(i) => i,
            None => {
                db.root.groups.push(Group::new(&item.folder));
                db.root.groups.len() - 1
            }
        };
        let mut entry = Entry::new();
        let field = |text: &str| Value::Unprotected(text.to_owned());
        entry.fields.insert("Title".into(), field(&item.title));
        entry.fields.insert("UserName".into(), field(&item.username));
        entry
            .fields
            .insert("Password".into(), Value::Protected(item.password.as_bytes().into()));
        entry.fields.insert("URL".into(), field(&item.url));
        entry
            .fields
            .insert("Notes".into(), Value::Protected(item.notes.as_bytes().into()));
        if let Some(totp) = &item.totp {
            entry.fields.insert("otp".into(), Value::Protected(totp.as_bytes().into()));
        }
        // KeePass keeps fields of its own beside the usual ones.
        for f in &item.fields {
            let value = if f.secret {
                Value::Protected(f.value.as_bytes().into())
            } else {
                Value::Unprotected(f.value.clone())
            };
            entry.fields.insert(f.name.clone(), value);
        }
        if item.kind != EntryKind::Login {
            entry.fields.insert(t!("Tip").into(), field(item.kind_name()));
        }
        db.root.groups[position].entries.push(entry);
    }
    let mut out = Zeroizing::new(Vec::new());
    db.save(&mut *out, DatabaseKey::new().with_password(password))
        .map_err(|e| tf!("Fișierul KeePass nu a putut fi alcătuit: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Item> {
        vec![Item {
            folder: "Bănci".into(),
            title: "Contul <meu> & \"altul\"".into(),
            username: "ana,ro".into(),
            password: "p\"a,s\ns".into(),
            url: "https://exemplu.ro".into(),
            notes: "rând 1\nrând 2".into(),
            totp: Some("otpauth://totp/x:y?secret=ABC".into()),
            kind: EntryKind::Login,
            fields: Vec::new(),
        }]
    }

    #[test]
    fn csv_quotes_commas_quotes_and_line_ends() {
        let csv = to_csv(&sample());
        let line = csv.lines().nth(1).unwrap().to_owned();
        assert!(line.starts_with("Bănci,,login,"));
        assert!(csv.contains("\"ana,ro\""));
        assert!(csv.contains("\"p\"\"a,s\ns\""));
    }

    #[test]
    fn kdbx_opens_again_with_its_password_only() {
        let bytes = to_kdbx(&sample(), "parola-de-test").unwrap();
        let db = keepass::Database::open(
            &mut &bytes[..],
            keepass::DatabaseKey::new().with_password("parola-de-test"),
        )
        .unwrap();
        let group = &db.root.groups[0];
        assert_eq!(group.name, "Bănci");
        assert_eq!(group.entries[0].get_password(), Some("p\"a,s\ns"));
        assert!(keepass::Database::open(
            &mut &bytes[..],
            keepass::DatabaseKey::new().with_password("alta"),
        )
        .is_err());
    }

    #[test]
    fn a_card_keeps_its_fields() {
        let card = vec![Item {
            folder: "Bănci".into(),
            title: "Visa".into(),
            username: "Ana".into(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            totp: None,
            kind: EntryKind::Card,
            fields: vec![
                Field { name: "Număr card".into(), value: "4111 1111".into(), secret: true },
                Field { name: "CVV".into(), value: "123".into(), secret: true },
            ],
        }];
        let csv = to_csv(&card);
        assert!(csv.contains(",note,") && csv.contains("\"Număr card: 4111 1111\nCVV: 123\""));
    }

    #[test]
    fn a_secret_adds_no_parameter_to_the_address_of_its_code() {
        let entry = VaultEntrySecret {
            id: "e".into(),
            title: "Banca".into(),
            username: "ana".into(),
            password: Default::default(),
            url: String::new(),
            category: String::new(),
            notes: Default::default(),
            totp: Some(umbra_crypto::TotpConfig {
                secret_base32: umbra_crypto::SecretString::new("ABC&digits=8#x"),
                issuer: String::new(),
                digits: 6,
                period: 30,
                algorithm: TotpAlgorithm::Sha1,
            }),
            custom_fields: Vec::new(),
            created_at: 0,
            updated_at: 0,
            password_history: Vec::new(),
            kind: EntryKind::Login,
        };
        let item = item_from(&entry, true);
        let address = item.totp.as_deref().unwrap();
        assert!(address.contains("secret=ABC%26digits%3D8%23x&"), "{address}");
        assert_eq!(address.matches("&digits=").count(), 1, "{address}");
    }

    /// SEC-37: a spreadsheet runs a cell that begins like a formula. What may come from others
    /// (names, notes, addresses) gets a space before it; a password is written exactly.
    #[test]
    fn a_csv_cell_is_not_a_formula() {
        let item = |text: &str, username: &str| {
            let mut item = sample().remove(0);
            for field in [&mut item.title, &mut item.url, &mut item.notes, &mut item.folder] {
                *field = text.into();
            }
            item.username = username.into();
            item.password = "=-@+parola".into();
            item
        };
        for start in ["=", "+", "-", "@"] {
            let csv = to_csv(&[item(&format!("{start}CMD()"), &format!("{start}X(1)"))]);
            let row = csv.lines().nth(1).unwrap();
            let cells: Vec<&str> = row.split(',').collect();
            for i in [0, 3, 4, 7, 8] {
                assert!(cells[i].starts_with(&format!(" {start}")), "{i}: {row}");
            }
            assert_eq!(cells[9], "=-@+parola");
        }
        let csv = to_csv(&[item("Site", "+40722000000"), item("Site", "@ana")]);
        assert!(csv.contains(",+40722000000,") && csv.contains(",@ana,"), "a user name was changed: {}", *csv);
    }
}
