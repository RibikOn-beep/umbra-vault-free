use keepass::db::{Group, Value};
use keepass::{Database, DatabaseKey};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;
use umbra_sandbox::otp::{from_keepass, Totp, KEEPASS_FIELDS};
use umbra_sandbox::protocol::{ImportResponse, ImportedField, ImportedRecord};

/// The fields every KeePass element has; Umbra has its own places for them.
const USUAL_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

/// The fields the person added, by name. Those of the 2FA code are read apart (`code_of`).
fn own_fields<'a>(all: impl Iterator<Item = (&'a str, &'a str, bool)>) -> Vec<ImportedField> {
    let mut own: Vec<_> = all
        .filter(|(name, value, _)| {
            !name.is_empty() && !value.is_empty() && !USUAL_FIELDS.contains(name) && !KEEPASS_FIELDS.contains(name)
        })
        .map(|(name, value, secret)| ImportedField { name: name.into(), value: value.into(), secret })
        .collect();
    own.sort_by(|a, b| a.name.cmp(&b.name));
    own
}

/// The code of an entry. One that Umbra cannot make stays in the notes as it was written, and
/// the entry's title goes in `left`.
fn code_of(field: impl Fn(&str) -> Option<String>, title: &str, notes: &mut String, left: &mut Vec<String>) -> Option<Totp> {
    if let Ok(code) = from_keepass(&field)? {
        return Some(code);
    }
    if !notes.is_empty() {
        notes.push_str("\n\n");
    }
    notes.push_str(t!("Cod 2FA neimportat:"));
    for name in KEEPASS_FIELDS {
        if let Some(value) = field(name).filter(|v| !v.trim().is_empty()) {
            notes.push_str(&format!("\n{name}: {value}"));
        }
    }
    left.push(title.chars().take(60).collect());
    None
}

fn answer(entries: Vec<ImportedRecord>, mut warnings: Vec<String>, left: Vec<String>) -> ImportResponse {
    const NAMED: usize = 20;
    if !left.is_empty() {
        let more = if left.len() > NAMED { ", …" } else { "" };
        let names = left[..left.len().min(NAMED)].join(", ");
        warnings.push(tf!("Umbra nu poate face codul 2FA de la: {names}{more}. L-a păstrat în notele elementului."));
    }
    ImportResponse { entries, warnings, left_behind: false }
}

/// The answer for a KeePass file: its attached files and the earlier versions of its elements
/// do not come, and the person is told.
fn keepass_answer(entries: Vec<ImportedRecord>, left: Vec<String>, files: usize, with_history: usize) -> ImportResponse {
    let mut warnings = Vec::new();
    if with_history > 0 {
        warnings.push(tf!(
            "la {with_history} elemente, fișierul KeePass are și istoricul parolelor vechi, pe care Umbra nu îl aduce."
        ));
    }
    if files > 0 {
        warnings.push(tf!(
            "fișierul KeePass are și fișiere atașate ({files}), pe care Umbra nu le aduce. Păstrează-l până le scoți din KeePass."
        ));
    }
    let mut answer = answer(entries, warnings, left);
    answer.left_behind = files > 0 || with_history > 0;
    answer
}

/// Folders one in another; nobody has so many, a file made to break the importer does.
const MAX_DEPTH: usize = 64;

fn too_deep() -> String {
    tf!("fișierul are dosare unul în altul pe mai mult de {MAX_DEPTH} de niveluri")
}

pub fn import_kdbx(
    data: &[u8],
    password: Option<&str>,
    keyfile: Option<&[u8]>,
) -> Result<ImportResponse, String> {
    let mut key = DatabaseKey::new();
    if let Some(pw) = password {
        key = key.with_password(pw);
    }
    if let Some(mut keyfile) = keyfile {
        key = key
            .with_keyfile(&mut keyfile)
            .map_err(|e| tf!("fișierul-cheie KeePass nu e valid: {e}"))?;
    }

    let mut reader = data;
    let db = Database::open(&mut reader, key)
        .map_err(|e| tf!("fișierul KeePass nu a putut fi deschis: {e}"))?;
    let (mut entries, mut left) = (Vec::new(), Vec::new());
    collect_group(&db.root, "", 1, &mut entries, &mut left)?;
    Ok(keepass_answer(entries, left, attached_files(&db), with_history(&db.root)))
}

/// How many elements have earlier versions.
fn with_history(group: &Group) -> usize {
    let here = group.entries.iter().filter(|e| e.history.as_ref().is_some_and(|h| !h.get_entries().is_empty()));
    here.count() + group.groups.iter().map(with_history).sum::<usize>()
}

/// The tags of an element come as one of its fields.
fn tags_field(tags: &str) -> Option<ImportedField> {
    let tags: Vec<&str> = tags.split([';', ',']).map(str::trim).filter(|t| !t.is_empty()).collect();
    (!tags.is_empty()).then(|| ImportedField { name: t!("Etichete").into(), value: tags.join(", "), secret: false })
}

/// Newer files keep them in the header, older ones among the general data.
fn attached_files(db: &Database) -> usize {
    db.header_attachments.len() + db.meta.binaries.binaries.len()
}

fn collect_group(
    group: &Group,
    prefix: &str,
    depth: usize,
    out: &mut Vec<ImportedRecord>,
    left: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(too_deep());
    }
    let current_cat = if prefix.is_empty() {
        group.name.clone()
    } else {
        format!("{prefix}/{}", group.name)
    };

    for entry in &group.entries {
        let title = entry.get_title().unwrap_or("Untitled").to_string();
        let username = entry.get_username().unwrap_or("").to_string();
        let password = entry.get_password().unwrap_or("").to_string();
        let url = entry.get_url().unwrap_or("").to_string();
        let mut notes = entry.get("Notes").unwrap_or("").to_string();
        let totp = code_of(|name| entry.get(name).map(str::to_owned), &title, &mut notes, left);

        let mut fields = own_fields(
            entry.fields.iter().filter_map(|(name, value)| Some((name.as_str(), entry.get(name)?, matches!(value, Value::Protected(_))))),
        );
        fields.extend(tags_field(&entry.tags.join(";")));

        out.push(ImportedRecord {
            title,
            username,
            password,
            url,
            category: current_cat.clone(),
            notes,
            totp,
            fields,
        });
    }

    for sub in &group.groups {
        collect_group(sub, &current_cat, depth + 1, out, left)?;
    }
    Ok(())
}

pub fn import_keepass_xml(data: &[u8]) -> Result<ImportResponse, String> {
    let xml_data = std::str::from_utf8(data)
        .map_err(|_| t!("fișierul XML nu e text UTF-8").to_string())?;
    let mut reader = Reader::from_str(xml_data);
    let (mut entries, mut left, mut files) = (Vec::new(), Vec::new(), 0usize);
    let mut group_stack: Vec<String> = Vec::new();
    let mut in_group_name = false;
    let mut in_entry = false;
    let mut in_string = false;
    let mut in_key = false;
    let mut in_value = false;
    let mut in_tags = false;
    let mut cur_tags = String::new();
    let mut with_history = 0usize;
    let mut cur_key = String::new();
    let mut cur_val = String::new();
    let mut cur_secret = false;
    let mut cur_fields: HashMap<String, (String, bool)> = HashMap::new();

    /// Text goes where the element it is in says.
    macro_rules! add {
        ($text:expr) => {{
            let text: &str = $text;
            if in_group_name {
                if let Some(last) = group_stack.last_mut() {
                    last.push_str(text);
                }
            } else if in_key {
                cur_key.push_str(text);
            } else if in_value {
                cur_val.push_str(text);
            } else if in_tags {
                cur_tags.push_str(text);
            }
        }};
    }

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"Group" if group_stack.len() == MAX_DEPTH => return Err(too_deep()),
                b"Group" => group_stack.push("Group".into()),
                b"Name" if !in_entry && !group_stack.is_empty() => {
                    in_group_name = true;
                    if let Some(last) = group_stack.last_mut() {
                        last.clear();
                    }
                }
                b"Entry" => {
                    in_entry = true;
                    cur_fields.clear();
                    cur_tags.clear();
                }
                b"Tags" if in_entry => in_tags = true,
                // The earlier versions of the element, whole elements themselves.
                b"History" if in_entry => {
                    let inside = reader.read_text(e.name()).map_err(|e| format!("XML: {e}"))?;
                    if inside.windows(6).any(|w| w == b"<Entry") {
                        with_history += 1;
                    }
                }
                b"Binary" if in_entry => files += 1,
                b"String" if in_entry => {
                    in_string = true;
                    cur_secret = false;
                    cur_key.clear();
                    cur_val.clear();
                }
                b"Key" if in_string => in_key = true,
                b"Value" if in_string => {
                    in_value = true;
                    cur_secret = e.attributes().with_checks(false).flatten().any(|a| {
                        matches!(a.key.as_ref(), b"ProtectInMemory" | b"Protected") && a.value.eq_ignore_ascii_case(b"true")
                    });
                }
                _ => {}
            },
            Ok(Event::Text(t)) => add!(&t.decode().map_err(|e| format!("XML: {e}"))?),
            Ok(Event::CData(t)) => add!(&t.decode().map_err(|e| format!("XML: {e}"))?),
            // "&amp;" and "&#38;" come apart from the text around them.
            Ok(Event::GeneralRef(r)) => {
                let name = r.decode().map_err(|e| format!("XML: {e}"))?;
                match r.resolve_char_ref().map_err(|e| format!("XML: {e}"))? {
                    Some(c) => add!(&c.to_string()),
                    None => match quick_xml::escape::resolve_predefined_entity(&name) {
                        Some(text) => add!(text),
                        None => return Err(format!("XML: &{name};")),
                    },
                }
            }
            Ok(Event::End(e)) => match e.name().as_ref() {
                b"Group" => {
                    group_stack.pop();
                }
                b"Name" => in_group_name = false,
                b"Key" => in_key = false,
                b"Value" => in_value = false,
                b"Tags" => in_tags = false,
                b"String" => {
                    if in_string && !cur_key.is_empty() {
                        cur_fields.insert(cur_key.clone(), (cur_val.clone(), cur_secret));
                    }
                    in_string = false;
                }
                b"Entry" => {
                    if in_entry {
                        let cat = if group_stack.is_empty() {
                            "Imported".into()
                        } else {
                            group_stack.join("/")
                        };
                        let field = |name: &str| cur_fields.get(name).map(|(value, _)| value.clone());
                        let title = field("Title").unwrap_or_else(|| "Untitled".into());
                        let mut notes = field("Notes").unwrap_or_default();
                        let totp = code_of(field, &title, &mut notes, &mut left);

                        let mut fields = own_fields(cur_fields.iter().map(|(name, (value, secret))| (name.as_str(), value.as_str(), *secret)));
                        fields.extend(tags_field(&cur_tags));
                        entries.push(ImportedRecord {
                            title,
                            username: field("UserName").unwrap_or_default(),
                            password: field("Password").unwrap_or_default(),
                            url: field("URL").unwrap_or_default(),
                            category: cat,
                            notes,
                            totp,
                            fields,
                        });
                    }
                    in_entry = false;
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML: {e}")),
            _ => {}
        }
    }

    Ok(keepass_answer(entries, left, files, with_history))
}

/// Columns that say nothing the person would miss.
const IGNORED_COLUMNS: [&str; 17] = [
    "favorite", "fav", "type", "reprompt", "archived", "icon", "last modified", "created", "modified", "guid",
    "httprealm", "formactionorigin", "timecreated", "timelastused", "timepasswordchanged", "createtime", "modifytime",
];

/// "name: value", one per line, as Bitwarden (and Umbra) write the fields of an element; a line
/// without a name goes on with the value before it.
fn written_fields(text: &str) -> Vec<ImportedField> {
    let mut out: Vec<ImportedField> = Vec::new();
    for line in text.lines() {
        match (line.split_once(": "), out.last_mut()) {
            (Some((name, value)), _) if !name.trim().is_empty() => {
                out.push(ImportedField { name: name.trim().into(), value: value.into(), secret: true });
            }
            (_, Some(last)) => {
                last.value.push('\n');
                last.value.push_str(line);
            }
            _ if line.trim().is_empty() => {}
            _ => out.push(ImportedField { name: "fields".into(), value: line.into(), secret: true }),
        }
    }
    out.retain(|f| !f.value.is_empty());
    out
}

pub fn import_csv(data: &[u8]) -> Result<ImportResponse, String> {
    let delimiter = detect_csv_delimiter(data)?;
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .from_reader(data);

    let written: Vec<String> = rdr
        .headers()
        .map_err(|e| format!("CSV: {e}"))?
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_owned())
        .collect();
    let headers: Vec<String> = written.iter().map(|h| h.to_ascii_lowercase()).collect();

    let col = |names: &[&str]| -> Option<usize> {
        headers.iter().position(|h| names.iter().any(|&n| h == n))
    };

    let idx_title = col(&["title", "name", "account", "site"]);
    let idx_user = col(&["username", "user", "login_username", "login username"]);
    let idx_pass = col(&["password", "pass", "login_password", "login password"]);
    let idx_url = col(&["url", "uri", "login_uri", "website", "origin"]);
    let idx_group = col(&["group", "folder", "category", "grouping"]);
    let idx_notes = col(&["notes", "note", "extra", "comments", "comment"]);
    let idx_totp = col(&["totp", "otp", "login_totp", "otpauth"]);
    let idx_fields = col(&["fields"]);
    let known = [idx_title, idx_user, idx_pass, idx_url, idx_group, idx_notes, idx_totp, idx_fields];
    // Every other column with something in it comes as a field with the column's name.
    let others: Vec<usize> = (0..headers.len())
        .filter(|i| !known.contains(&Some(*i)) && !IGNORED_COLUMNS.contains(&headers[*i].as_str()))
        .collect();
    let is_chrome_export = ["name", "url", "username", "password"]
        .iter()
        .all(|required| headers.iter().any(|header| header == required));

    if idx_pass.is_none() {
        return Err(tf!(
            "fișierul CSV nu are coloana cu parole. Se așteaptă coloane ca name,url,username,password,note; sunt: {}",
            headers.join(",")
        ));
    }

    let (mut entries, mut left) = (Vec::new(), Vec::new());
    let mut skipped = 0usize;
    // Lines with more cells than the header: a comma in a password written without quotes.
    let mut too_long = Vec::new();
    let column = |i: usize| match written.get(i) {
        Some(name) if !name.is_empty() => name.clone(),
        _ => tf!("Coloana {}", i + 1),
    };
    for record in rdr.records() {
        let rec = record.map_err(|e| format!("CSV: {e}"))?;
        let line = rec.position().map_or(0, |p| p.line());
        let get = |i: Option<usize>| -> String {
            i.and_then(|idx| rec.get(idx))
                .unwrap_or("")
                .trim()
                .to_string()
        };

        let url = get(idx_url);
        let mut title = get(idx_title);
        if title.is_empty() {
            title = if !url.is_empty() {
                url.clone()
            } else {
                "Imported Entry".into()
            };
        }

        let username = get(idx_user);
        // Exactly as written: a space may be part of it.
        let password = idx_pass.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        let mut fields = written_fields(idx_fields.and_then(|i| rec.get(i)).unwrap_or(""));
        for i in others.iter().copied().chain(headers.len()..rec.len()) {
            let value = get(Some(i));
            if !value.is_empty() {
                fields.push(ImportedField { name: column(i), value, secret: true });
                if i >= headers.len() && too_long.last() != Some(&line) {
                    too_long.push(line);
                }
            }
        }
        let mut notes = get(idx_notes);
        let totp = code_of(|name| (name == "TOTP").then(|| get(idx_totp)), &title, &mut notes, &mut left);
        if password.is_empty() && username.is_empty() && notes.is_empty() && fields.is_empty() && totp.is_none() {
            skipped += 1;
            continue;
        }

        entries.push(ImportedRecord {
            title,
            username,
            password,
            url,
            fields,
            category: {
                let g = get(idx_group);
                if g.is_empty() {
                    if is_chrome_export {
                        "Chrome Import".into()
                    } else {
                        "CSV Import".into()
                    }
                } else {
                    g
                }
            },
            notes,
            totp,
        });
    }

    let mut warnings = Vec::new();
    if skipped > 0 {
        warnings.push(tf!("{skipped} rânduri fără utilizator, parolă sau note au fost sărite."));
    }
    if !too_long.is_empty() {
        const NAMED: usize = 20;
        let more = if too_long.len() > NAMED { ", …" } else { "" };
        let lines: Vec<String> = too_long.iter().take(NAMED).map(u64::to_string).collect();
        warnings.push(tf!(
            "aceste rânduri din fișier au mai multe coloane decât antetul: {}{more}. Probabil o parolă sau o notă are o virgulă și nu e scrisă între ghilimele: verifică parolele lor. Bucățile în plus sunt la „Coloana …”, în fiecare element.",
            lines.join(", ")
        ));
    }
    let mut answer = answer(entries, warnings, left);
    answer.left_behind = skipped > 0 || !too_long.is_empty();
    Ok(answer)
}

fn detect_csv_delimiter(data: &[u8]) -> Result<u8, String> {
    let header = data.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let delimiter = [b',', b';', b'\t']
        .into_iter()
        .max_by_key(|candidate| header.iter().filter(|&&b| b == *candidate).count())
        .unwrap_or(b',');
    if !header.contains(&delimiter) {
        return Err(t!("fișierul CSV nu are coloane despărțite prin virgulă, punct și virgulă sau tab").into());
    }
    Ok(delimiter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_import_parses_standard_headers() {
        let csv = b"Group,Title,Username,Password,URL,Notes,TOTP\nFinance,MyBank,alice,Str0ng!Pass,https://bank.local,note1,otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP\n";
        let res = import_csv(csv).unwrap();
        assert_eq!(res.entries.len(), 1);
        assert_eq!(res.entries[0].title, "MyBank");
        assert_eq!(
            res.entries[0].totp.as_ref().map(|c| c.secret.as_str()),
            Some("JBSWY3DPEHPK3PXP")
        );
    }

    #[test]
    fn csv_import_reads_a_chrome_export() {
        let csv = b"name,url,username,password,note\nexample.com,https://example.com/,ana,Parola1!,\n";
        let res = import_csv(csv).unwrap();
        assert_eq!(res.entries.len(), 1);
        assert_eq!(res.entries[0].username, "ana");
        assert_eq!(res.entries[0].category, "Chrome Import");
    }

    #[test]
    fn xml_import_parses_keepass_xml() {
        let xml = br#"<KeePassFile><Root><Group><Name>Work</Name><Entry><String><Key>Title</Key><Value>VPN</Value></String><String><Key>UserName</Key><Value>bob</Value></String><String><Key>Password</Key><Value>VpnSecret!</Value></String></Entry></Group></Root></KeePassFile>"#;
        let res = import_keepass_xml(xml).unwrap();
        assert_eq!(res.entries.len(), 1);
        assert_eq!(res.entries[0].category, "Work");
        assert_eq!(res.entries[0].password, "VpnSecret!");
    }

    fn json(result: Result<ImportResponse, String>) -> String {
        serde_json::to_string(&result.unwrap()).unwrap()
    }

    #[test]
    fn a_code_comes_with_all_its_settings() {
        let uri = "otpauth://totp/Bank:ana?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256";
        let csv = format!("Title,Username,Password,URL,TOTP\nBank,ana,p,https://bank.local,{uri}\n");
        let entry = |fields: &str| {
            format!("<KeePassFile><Root><Group><Name>G</Name><Entry><String><Key>Title</Key><Value>Bank</Value></String><String><Key>Password</Key><Value>p</Value></String>{fields}</Entry></Group></Root></KeePassFile>")
        };
        let field = |k: &str, v: &str| format!("<String><Key>{k}</Key><Value>{v}</Value></String>");
        let keepass = [
            field("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP"),
            field("TimeOtp-Length", "8"),
            field("TimeOtp-Period", "60"),
            field("TimeOtp-Algorithm", "HMAC-SHA-256"),
        ]
        .concat();
        let lost: Vec<_> = [
            ("CSV", json(import_csv(csv.as_bytes()))),
            ("XML, otp", json(import_keepass_xml(entry(&field("otp", &uri.replace('&', "&amp;"))).as_bytes()))),
            ("XML, KeePass", json(import_keepass_xml(entry(&keepass).as_bytes()))),
        ]
        .into_iter()
        .filter(|(_, json)| {
            let has = |part: &str| json.contains(part);
            !(has("JBSWY3DPEHPK3PXP") && has("\"digits\":8") && has("\"period\":60") && has("\"algorithm\":\"Sha256\""))
        })
        .collect();
        assert!(lost.is_empty(), "{lost:#?}");
    }

    /// A code Umbra cannot make is not lost: the source file may be destroyed after the import.
    #[test]
    fn a_code_of_another_kind_stays_in_the_notes() {
        let res = import_csv(b"Title,Password,Notes,TOTP\nSteam,p,nota,steam://ABC\nBun,p,,JBSWY3DPEHPK3PXP\n").unwrap();
        assert!(res.check().is_ok());
        assert!(res.entries[0].totp.is_none());
        assert_eq!(res.entries[0].notes, "nota\n\nCod 2FA neimportat:\nTOTP: steam://ABC");
        assert!(res.entries[1].totp.is_some() && res.entries[1].notes.is_empty());
        assert!(res.warnings.len() == 1 && res.warnings[0].contains("Steam"), "{:?}", res.warnings);
    }

    /// What the person added to an element comes too: the source may be destroyed afterwards.
    #[test]
    fn the_fields_of_ones_own_come_too() {
        use keepass::db::{Entry, Value};
        let mut entry = Entry::new();
        entry.fields.insert("Title".into(), Value::Unprotected("Bank".into()));
        entry.fields.insert("Întrebarea".into(), Value::Unprotected("orasul".into()));
        entry.fields.insert("PIN".into(), Value::Protected(b"4821".as_slice().into()));
        let mut group = Group::new("g");
        group.entries.push(entry);
        let mut out = Vec::new();
        collect_group(&group, "", 1, &mut out, &mut Vec::new()).unwrap();
        let kdbx = serde_json::to_string(&out).unwrap();

        let xml = json(import_keepass_xml("<KeePassFile><Root><Group><Name>g</Name><Entry><String><Key>Title</Key><Value>Bank</Value></String><String><Key>Întrebarea</Key><Value>orasul</Value></String><String><Key>PIN</Key><Value ProtectInMemory=\"True\">4821</Value></String></Entry></Group></Root></KeePassFile>".as_bytes()));
        // A card in Bitwarden's layout, as Umbra writes it too: no password, all in "fields".
        let csv = json(import_csv("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,note,Card,,\"Întrebarea: orasul\nPIN: 4821\",0,,,,\n".as_bytes()));
        let lost: Vec<_> = [("KDBX", kdbx), ("XML", xml), ("CSV", csv)]
            .into_iter()
            .filter(|(_, json)| !["Întrebarea", "orasul", "PIN", "4821"].iter().all(|part| json.contains(part)))
            .collect();
        assert!(lost.is_empty(), "{lost:#?}");
    }

    /// KeePass writes the earlier versions of an element inside it: they are not elements, and
    /// the present password is the one that comes.
    #[test]
    fn the_earlier_versions_do_not_take_the_place_of_the_present_one() {
        let strings = |password: &str| {
            format!("<String><Key>Title</Key><Value>Bank</Value></String><String><Key>Password</Key><Value>{password}</Value></String>")
        };
        let xml = format!(
            "<KeePassFile><Root><Group><Name>g</Name><Entry>{}<History><Entry>{}</Entry><Entry>{}</Entry></History></Entry></Group></Root></KeePassFile>",
            strings("acum"), strings("vechi1"), strings("vechi2")
        );
        let got = import_keepass_xml(xml.as_bytes()).unwrap();
        let passwords: Vec<_> = got.entries.iter().map(|e| e.password.as_str()).collect();
        assert_eq!(passwords, ["acum"]);
    }

    /// Attached files do not come: the person is told and the source is not to be destroyed.
    #[test]
    fn attached_files_are_announced() {
        let xml = |file: &str| {
            format!("<KeePassFile><Root><Group><Name>g</Name><Entry><String><Key>Password</Key><Value>p</Value></String>{file}</Entry></Group></Root></KeePassFile>")
        };
        let with = import_keepass_xml(xml("<Binary><Key>act.pdf</Key><Value Ref=\"0\"/></Binary>").as_bytes()).unwrap();
        assert!(with.left_behind && with.warnings.len() == 1, "{:?}", with.warnings);
        assert!(!import_keepass_xml(xml("").as_bytes()).unwrap().left_behind);

        let mut db = Database::new(Default::default());
        assert_eq!(attached_files(&db), 0);
        db.header_attachments.push(keepass::db::HeaderAttachment { flags: 0, content: b"act".to_vec() });
        assert_eq!(attached_files(&db), 1);
    }

    /// UV-04: nothing in the file is dropped without a word.
    #[test]
    fn what_does_not_fit_is_kept_or_told() {
        let fields = |r: &ImportedRecord| r.fields.iter().map(|f| format!("{}={}", f.name, f.value)).collect::<Vec<_>>();
        let csv = import_csv(b"name,url,username,password,\na,https://a.ro,ana,p,ceva\nb,https://b.ro,ana,p,\n").unwrap();
        assert_eq!(fields(&csv.entries[0]), ["Coloana 5=ceva"]);
        assert!(!csv.left_behind && csv.warnings.is_empty() && fields(&csv.entries[1]).is_empty());

        let csv = import_csv(b"name,url,username,password\na,https://a.ro,ana,p\nb,https://b.ro,ana,par,ola\nc,https://c.ro,ana,p,,\n").unwrap();
        assert!(csv.left_behind && csv.warnings.len() == 1, "{:?}", csv.warnings);
        assert!(csv.warnings[0].contains("antetul: 3."), "{:?}", csv.warnings);
        assert_eq!(fields(&csv.entries[1]), ["Coloana 5=ola"]);

        let entry = |inside: &str| {
            let xml = format!("<KeePassFile><Root><Group><Name>A &amp; B</Name><Entry>{inside}</Entry></Group></Root></KeePassFile>");
            import_keepass_xml(xml.as_bytes()).unwrap()
        };
        let password = |value: &str| format!("<String><Key>Password</Key><Value>{value}</Value></String>");
        for (written, read) in [("<![CDATA[a<b&c]]>", "a<b&c"), ("a&lt;b&#38;&#x63;", "a<b&c"), ("x<![CDATA[ y]]>&quot;", "x y\"")] {
            let got = entry(&password(written));
            assert_eq!(got.entries[0].password, read);
            assert_eq!(got.entries[0].category, "A & B");
            assert!(!got.left_behind);
        }
        let got = entry(&format!("{}<Tags>acasa;banca</Tags><History><Entry>{}</Entry></History>", password("p"), password("vechi")));
        assert_eq!(fields(&got.entries[0]), ["Etichete=acasa, banca"]);
        assert!(got.left_behind && got.warnings.len() == 1, "{:?}", got.warnings);
        assert!(!entry(&format!("{}<Tags/><History/>", password("p"))).left_behind);

        let mut group = Group::new("g");
        let mut kept = keepass::db::Entry::new();
        kept.tags = vec!["acasa".into()];
        kept.history = Some(Default::default());
        group.entries.push(kept);
        assert_eq!(with_history(&group), 0);
        let mut out = Vec::new();
        collect_group(&group, "", 1, &mut out, &mut Vec::new()).unwrap();
        assert_eq!(fields(&out[0]), ["Etichete=acasa"]);
        let mut history = keepass::db::History::default();
        history.add_entry(keepass::db::Entry::new());
        group.entries[0].history = Some(history);
        assert_eq!(with_history(&group), 1);
    }

    /// UV-11: an element with very many attributes does not hold the importer.
    #[test]
    fn many_attributes_are_read_quickly() {
        let attributes: String = (0..40_000).map(|i| format!(" a{i}=\"x\"")).collect();
        let xml = format!("<KeePassFile><Root><Group><Name>g</Name><Entry><String><Key>Password</Key><Value{attributes}>p</Value></String></Entry></Group></Root></KeePassFile>");
        let start = std::time::Instant::now();
        assert_eq!(import_keepass_xml(xml.as_bytes()).unwrap().entries[0].password, "p");
        assert!(start.elapsed().as_secs_f32() < 2.0, "{:?}", start.elapsed());
    }

    /// A space at the end of a password is part of it.
    #[test]
    fn a_password_keeps_its_spaces() {
        let xml = "<KeePassFile><Root><Group><Name>g</Name><Entry><String><Key>Password</Key><Value> ab </Value></String></Entry></Group></Root></KeePassFile>";
        assert_eq!(import_keepass_xml(xml.as_bytes()).unwrap().entries[0].password, " ab ");
        assert_eq!(import_csv(b"name,url,username,password\na,https://a.ro,ana,\" ab \"\n").unwrap().entries[0].password, " ab ");
    }

    /// SEC-11: folders one in another without end are refused, not followed.
    #[test]
    fn folders_too_deep_are_refused() {
        let xml = |depth: usize| {
            let entry = "<Entry><String><Key>Password</Key><Value>p</Value></String></Entry>";
            let open = "<Group><Name>g</Name>".repeat(depth);
            format!("<KeePassFile><Root>{open}{entry}{}</Root></KeePassFile>", "</Group>".repeat(depth))
        };
        assert_eq!(import_keepass_xml(xml(60).as_bytes()).unwrap().entries.len(), 1);
        assert!(import_keepass_xml(xml(100).as_bytes()).is_err(), "XML");

        let kdbx = |depth: usize| {
            let mut group = Group::new("g");
            for _ in 1..depth {
                let mut parent = Group::new("g");
                parent.groups.push(group);
                group = parent;
            }
            collect_group(&group, "", 1, &mut Vec::new(), &mut Vec::new())
        };
        assert!(kdbx(64).is_ok());
        assert!(kdbx(65).is_err(), "KDBX");
    }

    /// SEC-11, SEC-23: what was read does not stay in the importer's memory.
    #[test]
    fn an_imported_password_does_not_stay_in_memory() {
        let mut inverse = vec![0u8; 40];
        inverse.iter_mut().zip(std::process::id().to_le_bytes().iter().cycle()).enumerate().for_each(|(i, (b, p))| *b = (i as u8).wrapping_mul(97) ^ p);
        inverse.iter_mut().for_each(|b| *b = !(b'a' + *b % 26));
        let secret: String = inverse.iter().map(|b| char::from(!b)).collect();
        let mut xml = format!("<KeePassFile><Root><Group><Name>g</Name><Entry><String><Key>Password</Key><Value>{secret}</Value></String></Entry></Group></Root></KeePassFile>");
        let mut csv = format!("name,url,username,password\na,https://a.ro,ana,{secret}\n");
        zeroize::Zeroize::zeroize(&mut { secret });
        assert_eq!(import_keepass_xml(xml.as_bytes()).unwrap().entries.len(), 1);
        assert_eq!(import_csv(csv.as_bytes()).unwrap().entries.len(), 1);
        zeroize::Zeroize::zeroize(&mut xml);
        zeroize::Zeroize::zeroize(&mut csv);
        assert_eq!(umbra_win::memscan::count_secret_in_own_memory(&inverse), 0);
    }
}
