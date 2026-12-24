use keepass::db::Group;
use keepass::{Database, DatabaseKey};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;
use umbra_sandbox::protocol::{ImportResponse, ImportedRecord};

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
    let mut entries = Vec::new();
    collect_group(&db.root, "", &mut entries);

    Ok(ImportResponse {
        entries,
        warnings: Vec::new(),
    })
}

fn collect_group(group: &Group, prefix: &str, out: &mut Vec<ImportedRecord>) {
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
        let notes = entry.get("Notes").unwrap_or("").to_string();
        let totp_secret = entry
            .get_raw_otp_value()
            .and_then(extract_totp_secret_from_uri_or_raw);

        out.push(ImportedRecord {
            title,
            username,
            password,
            url,
            category: current_cat.clone(),
            notes,
            totp_secret,
        });
    }

    for sub in &group.groups {
        collect_group(sub, &current_cat, out);
    }
}

pub fn import_keepass_xml(data: &[u8]) -> Result<ImportResponse, String> {
    let xml_data = std::str::from_utf8(data)
        .map_err(|_| t!("fișierul XML nu e text UTF-8").to_string())?;
    let mut reader = Reader::from_str(xml_data);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut group_stack: Vec<String> = Vec::new();
    let mut in_group_name = false;
    let mut in_entry = false;
    let mut in_string = false;
    let mut in_key = false;
    let mut in_value = false;
    let mut cur_key = String::new();
    let mut cur_val = String::new();
    let mut cur_fields: HashMap<String, String> = HashMap::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"Group" => group_stack.push("Group".into()),
                b"Name" if !in_entry => in_group_name = true,
                b"Entry" => {
                    in_entry = true;
                    cur_fields.clear();
                }
                b"String" if in_entry => {
                    in_string = true;
                    cur_key.clear();
                    cur_val.clear();
                }
                b"Key" if in_string => in_key = true,
                b"Value" if in_string => in_value = true,
                _ => {}
            },
            Ok(Event::Text(t)) => {
                let text = t.unescape().map_err(|e| e.to_string())?.into_owned();
                if in_group_name {
                    if let Some(last) = group_stack.last_mut() {
                        *last = text;
                    }
                } else if in_key {
                    cur_key.push_str(&text);
                } else if in_value {
                    cur_val.push_str(&text);
                }
            }
            Ok(Event::End(e)) => match e.name().as_ref() {
                b"Group" => {
                    group_stack.pop();
                }
                b"Name" => in_group_name = false,
                b"Key" => in_key = false,
                b"Value" => in_value = false,
                b"String" => {
                    if in_string && !cur_key.is_empty() {
                        cur_fields.insert(cur_key.clone(), cur_val.clone());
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
                        let totp_secret = cur_fields
                            .get("otp")
                            .or_else(|| cur_fields.get("TOTP"))
                            .and_then(|v| extract_totp_secret_from_uri_or_raw(v));

                        entries.push(ImportedRecord {
                            title: cur_fields
                                .get("Title")
                                .cloned()
                                .unwrap_or_else(|| "Untitled".into()),
                            username: cur_fields.get("UserName").cloned().unwrap_or_default(),
                            password: cur_fields.get("Password").cloned().unwrap_or_default(),
                            url: cur_fields.get("URL").cloned().unwrap_or_default(),
                            category: cat,
                            notes: cur_fields.get("Notes").cloned().unwrap_or_default(),
                            totp_secret,
                        });
                    }
                    in_entry = false;
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML parse error: {e}")),
            _ => {}
        }
    }

    Ok(ImportResponse {
        entries,
        warnings: Vec::new(),
    })
}

pub fn import_csv(data: &[u8]) -> Result<ImportResponse, String> {
    let delimiter = detect_csv_delimiter(data)?;
    let mut rdr = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .from_reader(data);

    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| format!("read csv headers failed: {e}"))?
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();

    let col = |names: &[&str]| -> Option<usize> {
        headers.iter().position(|h| names.iter().any(|&n| h == n))
    };

    let idx_title = col(&["title", "name", "account", "site"]);
    let idx_user = col(&["username", "user", "login_username", "login username"]);
    let idx_pass = col(&["password", "pass", "login_password", "login password"]);
    let idx_url = col(&["url", "uri", "login_uri", "website", "origin"]);
    let idx_group = col(&["group", "folder", "category"]);
    let idx_notes = col(&["notes", t!("note"), "extra", "comments", "comment"]);
    let idx_totp = col(&["totp", "otp", "login_totp"]);
    let is_chrome_export = ["name", "url", "username", "password"]
        .iter()
        .all(|required| headers.iter().any(|header| header == required));

    if idx_pass.is_none() {
        return Err(format!(
            "CSV header is not recognized. Expected Chrome columns such as name,url,username,password,note; found: {}",
            headers.join(",")
        ));
    }

    let mut entries = Vec::new();
    let mut skipped_empty_passwords = 0usize;
    for record in rdr.records() {
        let rec = record.map_err(|e| format!("csv row error: {e}"))?;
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

        let totp_raw = get(idx_totp);
        let totp_secret = if totp_raw.is_empty() {
            None
        } else {
            extract_totp_secret_from_uri_or_raw(&totp_raw)
        };

        let username = get(idx_user);
        let password = get(idx_pass);
        if password.is_empty() {
            skipped_empty_passwords += 1;
            continue;
        }

        entries.push(ImportedRecord {
            title,
            username,
            password,
            url,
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
            notes: get(idx_notes),
            totp_secret,
        });
    }

    let mut warnings = Vec::new();
    if skipped_empty_passwords > 0 {
        warnings.push(format!(
            "Skipped {skipped_empty_passwords} CSV rows with an empty password."
        ));
    }
    if entries.is_empty() {
        warnings.push("No rows with a non-empty password were found in the CSV.".into());
    }
    Ok(ImportResponse { entries, warnings })
}

fn detect_csv_delimiter(data: &[u8]) -> Result<u8, String> {
    let header = data.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let delimiter = [b',', b';', b'\t']
        .into_iter()
        .max_by_key(|candidate| header.iter().filter(|&&b| b == *candidate).count())
        .unwrap_or(b',');
    if !header.contains(&delimiter) {
        return Err("CSV header has no recognized delimiter (comma, semicolon, or tab).".into());
    }
    Ok(delimiter)
}

pub fn extract_totp_secret_from_uri_or_raw(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        if let Some(q_idx) = trimmed.find('?') {
            for param in trimmed[q_idx + 1..].split('&') {
                if let Some((k, v)) = param.split_once('=') {
                    if k.eq_ignore_ascii_case("secret") {
                        return Some(v.trim().to_ascii_uppercase());
                    }
                }
            }
        }
        None
    } else {
        Some(trimmed.replace(' ', "").to_ascii_uppercase())
    }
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
            res.entries[0].totp_secret.as_deref(),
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
}