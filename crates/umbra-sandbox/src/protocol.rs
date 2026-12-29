//! What Umbra and the importer send each other (Etapa B).
//!
//! Umbra reads the files and sends their bytes; the importer, isolated, opens nothing itself.
//! Both sides refuse anything that does not match these types exactly, and Umbra checks every
//! answer against the limits below before a single entry reaches the vault.

use crate::otp::Totp;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The largest file Umbra sends to the importer.
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// The largest request the importer reads: two files in base64 plus the JSON around them.
pub const MAX_REQUEST_BYTES: usize = 192 * 1024 * 1024;
/// The most entries one import may bring.
pub const MAX_ENTRIES: usize = 100_000;
const MAX_WARNINGS: usize = 50;
const MAX_WARNING_CHARS: usize = 2_000;
const MAX_SHORT_FIELD_CHARS: usize = 4_096;
const MAX_URL_CHARS: usize = 16_384;
const MAX_PASSWORD_CHARS: usize = 65_536;
const MAX_NOTES_CHARS: usize = 1_048_576;
const MAX_FIELDS: usize = 1_000;

/// Exit code of the importer for an error it understood; its message is for the user.
pub const EXIT_HANDLED_ERROR: i32 = 4;
/// Exit code when Firefox's primary password is needed or was wrong.
pub const EXIT_FIREFOX_PASSWORD: i32 = 5;
/// Message with `EXIT_FIREFOX_PASSWORD` when a password was given and is wrong.
pub const FIREFOX_PASSWORD_WRONG: &str = "firefox-primary-password-wrong";
/// Message with `EXIT_FIREFOX_PASSWORD` when no password was given.
pub const FIREFOX_PASSWORD_NEEDED: &str = "firefox-primary-password-needed";

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ImportSource {
    KeepassKdbx {
        #[serde(with = "b64")]
        data: Vec<u8>,
        password: Option<String>,
        #[serde(with = "b64_opt")]
        keyfile: Option<Vec<u8>>,
    },
    KeepassXml {
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    GenericCsv {
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    /// The two files of a Firefox profile.
    Firefox {
        #[serde(with = "b64")]
        logins_json: Vec<u8>,
        #[serde(with = "b64")]
        key4_db: Vec<u8>,
        primary_password: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub source: ImportSource,
}

/// A field the person added to an element.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ImportedField {
    pub name: String,
    pub value: String,
    /// Shown hidden, like a password.
    #[zeroize(skip)]
    pub secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ImportedRecord {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub category: String,
    pub notes: String,
    pub totp: Option<Totp>,
    pub fields: Vec<ImportedField>,
}

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ImportResponse {
    pub entries: Vec<ImportedRecord>,
    pub warnings: Vec<String>,
    /// Something in the file did not come (attached files, rows without data that can be kept):
    /// the file is not to be destroyed.
    #[zeroize(skip)]
    pub left_behind: bool,
}

impl ImportResponse {
    /// Umbra's check of an answer: an importer that a hostile file took over can send anything,
    /// so nothing outside these limits is accepted.
    pub fn check(&self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(tf!(
                "importatorul a trimis {} elemente, peste limita de {MAX_ENTRIES}",
                self.entries.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS
            || self.warnings.iter().any(|w| w.chars().count() > MAX_WARNING_CHARS)
        {
            return Err(t!("importatorul a trimis prea multe avertismente").into());
        }
        for (index, entry) in self.entries.iter().enumerate() {
            let fields: [(&str, &str, usize); 6] = [
                (t!("titlul"), &entry.title, MAX_SHORT_FIELD_CHARS),
                (t!("utilizatorul"), &entry.username, MAX_SHORT_FIELD_CHARS),
                (t!("parola"), &entry.password, MAX_PASSWORD_CHARS),
                (t!("adresa"), &entry.url, MAX_URL_CHARS),
                (t!("categoria"), &entry.category, MAX_SHORT_FIELD_CHARS),
                (t!("notițele"), &entry.notes, MAX_NOTES_CHARS),
            ];
            for (name, value, max) in fields {
                if value.contains('\0') || value.chars().count() > max {
                    return Err(tf!(
                        "elementul {} are {name} nevalid (prea lung sau cu caractere nule)",
                        index + 1
                    ));
                }
            }
            let bad = |f: &ImportedField| {
                f.name.is_empty()
                    || f.name.chars().count() > MAX_SHORT_FIELD_CHARS
                    || f.value.chars().count() > MAX_NOTES_CHARS
                    || f.name.contains('\0')
                    || f.value.contains('\0')
            };
            if entry.fields.len() > MAX_FIELDS || entry.fields.iter().any(bad) {
                return Err(tf!("elementul {} are câmpuri proprii nevalide", index + 1));
            }
            if entry.totp.as_ref().is_some_and(|code| code.check().is_err()) {
                return Err(tf!("elementul {} are un cod 2FA nevalid", index + 1));
            }
        }
        Ok(())
    }
}

/// Bytes as base64 text, so a file costs a third more in JSON instead of four times more.
mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        let text = Zeroizing::new(STANDARD.encode(bytes));
        s.serialize_str(&text)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        STANDARD.decode(text.as_bytes()).map_err(serde::de::Error::custom)
    }
}

mod b64_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => super::b64::serialize(bytes, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        #[derive(Deserialize)]
        struct Wrapped(#[serde(with = "super::b64")] Vec<u8>);
        Ok(Option::<Wrapped>::deserialize(d)?.map(|Wrapped(bytes)| bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ImportedRecord {
        ImportedRecord {
            title: "Bank".into(),
            username: "ana".into(),
            password: "pw".into(),
            url: "https://bank.example".into(),
            category: "Finance".into(),
            notes: String::new(),
            totp: Some(crate::otp::parse("JBSWY3DPEHPK3PXP").unwrap().0),
            fields: vec![ImportedField { name: "PIN".into(), value: "1234".into(), secret: true }],
        }
    }

    #[test]
    fn a_request_round_trips_with_its_bytes() {
        let request = ImportRequest {
            source: ImportSource::KeepassKdbx {
                data: vec![0, 1, 2, 255],
                password: Some("p".into()),
                keyfile: Some(vec![9; 40]),
            },
        };
        let json = serde_json::to_vec(&request).unwrap();
        let back: ImportRequest = serde_json::from_slice(&json).unwrap();
        match &back.source {
            ImportSource::KeepassKdbx { data, keyfile, .. } => {
                assert_eq!(data, &[0, 1, 2, 255]);
                assert_eq!(keyfile.as_deref(), Some(&[9u8; 40][..]));
            }
            _ => panic!("wrong kind"),
        }
        let none = br#"{"source":{"kind":"KeepassKdbx","data":"AA==","password":null,"keyfile":null}}"#;
        assert!(serde_json::from_slice::<ImportRequest>(none).is_ok());
    }

    #[test]
    fn unknown_fields_and_kinds_are_refused() {
        let extra = br#"{"source":{"kind":"GenericCsv","data":"AA==","path":"C:\\x"}}"#;
        assert!(serde_json::from_slice::<ImportRequest>(extra).is_err());
        let old = br#"{"source":{"kind":"ChromiumBrowser","browser":"chrome","profile":null}}"#;
        assert!(serde_json::from_slice::<ImportRequest>(old).is_err());
        let answer = br#"{"entries":[],"warnings":[],"left_behind":false,"extra":1}"#;
        assert!(serde_json::from_slice::<ImportResponse>(answer).is_err());
    }

    #[test]
    fn the_answer_check_refuses_what_is_out_of_bounds() {
        let ok = ImportResponse {
            entries: vec![record()],
            warnings: vec![],
            left_behind: false,
        };
        assert!(ok.check().is_ok());

        let mut long = record();
        long.title = "x".repeat(MAX_SHORT_FIELD_CHARS + 1);
        let bad = ImportResponse { entries: vec![long], warnings: vec![], left_behind: false };
        assert!(bad.check().is_err());

        let mut nul = record();
        nul.username = "a\0b".into();
        assert!(ImportResponse { entries: vec![nul], warnings: vec![], left_behind: false }.check().is_err());

        let mut field = record();
        field.fields[0].name.clear();
        assert!(ImportResponse { entries: vec![field], warnings: vec![], left_behind: false }.check().is_err());

        let spoiled: [fn(&mut Totp); 3] = [|c| c.secret = "not base32!".into(), |c| c.period = 31_536_000, |c| c.digits = 12];
        for spoil in spoiled {
            let mut totp = record();
            spoil(totp.totp.as_mut().unwrap());
            assert!(ImportResponse { entries: vec![totp], warnings: vec![], left_behind: false }.check().is_err());
        }

        let many = ImportResponse {
            entries: vec![record(); MAX_ENTRIES + 1],
            warnings: vec![],
            left_behind: false,
        };
        assert!(many.check().is_err());
    }
}
