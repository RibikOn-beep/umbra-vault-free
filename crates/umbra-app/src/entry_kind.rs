//! The kinds of entries and their fields: what the editor asks for, what the account's box
//! shows and what the exports write. A login uses the entry's own fields; the other kinds keep
//! theirs in `custom_fields`, under the names below.

use std::sync::OnceLock;
use umbra_crypto::{CustomField, EntryKind, VaultEntrySecret};
use umbra_lang::show;

/// One field of a kind, beside the entry's own.
#[derive(Clone, Copy)]
pub struct KindField {
    /// As the vault keeps it: the same in every language.
    pub name: &'static str,
    /// As it is drawn.
    pub label: &'static str,
    /// Hidden until shown, like a password.
    pub secret: bool,
    /// A grey example in the empty field.
    pub hint: &'static str,
    /// Pasted text keeps its lines (a private key).
    pub lines: bool,
}

const fn field(name: &'static str, secret: bool, hint: &'static str) -> KindField {
    KindField { name, label: name, secret, hint, lines: false }
}

/// A secret of several lines, such as a private key: it is pasted whole.
const fn lines_field(name: &'static str, hint: &'static str) -> KindField {
    KindField { name, label: name, secret: true, hint, lines: true }
}

/// What a kind shows.
pub struct KindSpec {
    pub kind: EntryKind,
    /// "Card bancar".
    pub name: &'static str,
    /// A short tag for the table ("Card"); empty for a login.
    pub tag: &'static str,
    /// The label of the entry's `username`, when the kind has one.
    pub user: Option<&'static str>,
    /// The label of the entry's `password`, when the kind has one (its history comes with it).
    pub password: Option<&'static str>,
    /// Address and alias: only accounts on a site.
    pub web: bool,
    /// The label of the notes.
    pub notes: &'static str,
    pub fields: &'static [KindField],
}

const KINDS: [KindSpec; 8] = [
    KindSpec {
        kind: EntryKind::Login,
        name: n!("Cont"),
        tag: "",
        user: Some(n!("Utilizator")),
        password: Some(n!("Parolă")),
        web: true,
        notes: n!("Note"),
        fields: &[],
    },
    KindSpec {
        kind: EntryKind::Note,
        name: n!("Notă secretă"),
        tag: n!("Notă"),
        user: None,
        password: None,
        web: false,
        notes: "Text",
        fields: &[],
    },
    KindSpec {
        kind: EntryKind::Card,
        name: n!("Card bancar"),
        tag: "Card",
        user: Some(n!("Titular")),
        password: None,
        web: false,
        notes: n!("Note"),
        fields: &[
            field(n!("Număr card"), true, "1234 5678 9012 3456"),
            field(n!("Expiră"), false, n!("LL/AA")),
            field("CVV", true, n!("3 cifre de pe spate")),
            field("PIN", true, ""),
            field(n!("Banca"), false, ""),
        ],
    },
    KindSpec {
        kind: EntryKind::Bank,
        name: n!("Cont bancar / IBAN"),
        tag: "IBAN",
        user: Some(n!("Titular")),
        password: None,
        web: false,
        notes: n!("Note"),
        fields: &[
            field("IBAN", false, "RO49 AAAA 1B31 0075 9384 0000"),
            field(n!("Banca"), false, ""),
            field("SWIFT / BIC", false, ""),
            field(n!("Monedă"), false, "RON, EUR"),
        ],
    },
    KindSpec {
        kind: EntryKind::Identity,
        name: n!("Act de identitate"),
        tag: n!("Act"),
        user: Some(n!("Nume complet")),
        password: None,
        web: false,
        notes: n!("Note"),
        fields: &[
            field(n!("Tip act"), false, n!("carte de identitate, pașaport, permis")),
            field(n!("CNP"), true, ""),
            field(n!("Serie și număr"), true, ""),
            field(n!("Emis de"), false, ""),
            field(n!("Data emiterii"), false, n!("ZZ.LL.AAAA")),
            field(n!("Valabil până la"), false, n!("ZZ.LL.AAAA")),
        ],
    },
    KindSpec {
        kind: EntryKind::Wifi,
        name: "Wi-Fi",
        tag: "Wi-Fi",
        user: Some(n!("Nume rețea")),
        password: Some(n!("Parola Wi-Fi")),
        web: false,
        notes: n!("Note"),
        fields: &[field(n!("Securitate"), false, "WPA2, WPA3")],
    },
    KindSpec {
        kind: EntryKind::Server,
        name: "Server (SSH/RDP)",
        tag: "Server",
        user: Some(n!("Utilizator")),
        password: Some(n!("Parolă")),
        web: false,
        notes: n!("Note"),
        fields: &[
            field(n!("Gazdă"), false, n!("192.168.1.10 sau server.exemplu.ro")),
            field("Port", false, n!("22 pentru SSH, 3389 pentru RDP")),
            field("Protocol", false, "SSH, RDP"),
            lines_field(n!("Cheie privată"), n!("se lipește întreagă")),
        ],
    },
    // Not made by hand: the editor offers it only for such entries.
    KindSpec {
        kind: EntryKind::File,
        name: n!("Fișier criptat"),
        tag: n!("Fișier"),
        user: Some(n!("Fișierul")),
        password: Some(n!("Parola fișierului")),
        web: false,
        notes: n!("Note"),
        fields: &[field(FILE_ID_FIELD, false, "")],
    },
];

/// The field of a "Fișier criptat" entry that holds the file's id, in hex.
pub const FILE_ID_FIELD: &str = n!("Cod fișier");

/// The kinds, with their texts in the language in use.
pub fn kinds() -> &'static [KindSpec] {
    static ROMANIAN: [KindSpec; KINDS.len()] = KINDS;
    static ENGLISH: OnceLock<Vec<KindSpec>> = OnceLock::new();
    if !umbra_lang::english() {
        return &ROMANIAN;
    }
    ENGLISH.get_or_init(|| {
        let field = |f: &KindField| KindField { label: show(f.label), hint: show(f.hint), ..*f };
        ROMANIAN
            .iter()
            .map(|s| KindSpec {
                name: show(s.name),
                tag: show(s.tag),
                user: s.user.map(show),
                password: s.password.map(show),
                notes: show(s.notes),
                fields: Vec::leak(s.fields.iter().map(field).collect()),
                ..*s
            })
            .collect()
    })
}

pub fn spec(kind: EntryKind) -> &'static KindSpec {
    let all = kinds();
    all.iter().find(|s| s.kind == kind).unwrap_or(&all[0])
}

/// The entry's extra fields that have a value: the kind's own first, in its order, then any
/// other the entry holds. Each with its position in `custom_fields`.
pub fn shown_fields(entry: &VaultEntrySecret) -> Vec<(usize, &CustomField)> {
    let spec = spec(entry.kind);
    let mut out: Vec<(usize, &CustomField)> = Vec::new();
    for f in spec.fields {
        if let Some((i, c)) = entry.custom_fields.iter().enumerate().find(|(_, c)| c.name == f.name) {
            if !c.value.is_empty() {
                out.push((i, c));
            }
        }
    }
    for (i, c) in entry.custom_fields.iter().enumerate() {
        if !c.value.is_empty() && !spec.fields.iter().any(|f| f.name == c.name) {
            out.push((i, c));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use umbra_crypto::SecretString;

    #[test]
    fn every_kind_has_its_spec_and_unique_field_names() {
        for kind in [
            EntryKind::Login,
            EntryKind::Note,
            EntryKind::Card,
            EntryKind::Identity,
            EntryKind::Wifi,
            EntryKind::File,
            EntryKind::Bank,
            EntryKind::Server,
        ] {
            let s = spec(kind);
            assert_eq!(s.kind, kind);
            for (i, f) in s.fields.iter().enumerate() {
                assert!(s.fields[..i].iter().all(|g| g.name != f.name));
                assert_ne!(Some(f.name), s.user);
            }
        }
    }

    #[test]
    fn fields_show_in_the_kind_order_then_the_others() {
        let cf = |n: &str, v: &str| CustomField { name: n.into(), value: SecretString::new(v), is_secret: false };
        let entry = VaultEntrySecret {
            id: "x".into(),
            title: "t".into(),
            username: String::new(),
            password: SecretString::new(""),
            url: String::new(),
            category: String::new(),
            notes: SecretString::new(""),
            totp: None,
            custom_fields: vec![cf("Altceva", "a"), cf("CVV", "123"), cf("PIN", ""), cf("Număr card", "4111")],
            created_at: 0,
            updated_at: 0,
            password_history: Vec::new(),
            kind: EntryKind::Card,
        };
        let names: Vec<&str> = shown_fields(&entry).iter().map(|(_, c)| c.name.as_str()).collect();
        assert_eq!(names, ["Număr card", "CVV", "Altceva"]);
    }
}
