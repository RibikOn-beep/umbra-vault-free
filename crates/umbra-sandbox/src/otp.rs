//! The one reader of 2FA codes (TOTP), however they come: typed, scanned or in the export of
//! another program. What could not make the right code is refused, never turned into something
//! close to it.

use data_encoding::{BASE32_NOPAD, BASE64, HEXUPPER_PERMISSIVE};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_SECRET_CHARS: usize = 1_024;

/// Every field a KeePass entry may keep its code in.
pub const KEEPASS_FIELDS: [&str; 16] = [
    "otp", "TOTP", "TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base32", "TimeOtp-Secret-Base64",
    "TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm", "TOTP Seed", "TOTP Settings",
    "HmacOtp-Secret", "HmacOtp-Secret-Hex", "HmacOtp-Secret-Base32", "HmacOtp-Secret-Base64", "HmacOtp-Counter",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Algorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Totp {
    /// Base32, capital letters, no spaces and no padding.
    pub secret: String,
    #[zeroize(skip)]
    pub digits: u32,
    /// Seconds.
    #[zeroize(skip)]
    pub period: u64,
    #[zeroize(skip)]
    pub algorithm: Algorithm,
}

impl Totp {
    /// The usual code (6 digits, 30 seconds, SHA-1) of a secret written in any way: in groups,
    /// with small letters, with its padding.
    fn usual(secret: &str) -> Self {
        let tidy = secret.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase());
        let tidy = Zeroizing::new(tidy.collect::<String>());
        Self { secret: tidy.trim_end_matches('=').to_owned(), digits: 6, period: 30, algorithm: Algorithm::Sha1 }
    }

    /// Whether Umbra can make this code.
    pub fn check(&self) -> Result<(), String> {
        let key = BASE32_NOPAD.decode(self.secret.as_bytes()).map(Zeroizing::new);
        if self.secret.len() > MAX_SECRET_CHARS || !key.is_ok_and(|k| !k.is_empty()) {
            return Err(bad_secret());
        }
        if !(6..=8).contains(&self.digits) {
            return Err(tf!("un cod de {} cifre nu e acceptat, doar unul de 6, 7 sau 8", self.digits));
        }
        if !(5..=300).contains(&self.period) {
            return Err(tf!("codul se schimbă la {} secunde; se acceptă între 5 și 300", self.period));
        }
        Ok(())
    }

    fn checked(self) -> Result<Self, String> {
        self.check()?;
        Ok(self)
    }
}

fn bad_secret() -> String {
    t!("secretul nu e scris în Base32 (literele A–Z și cifrele 2–7)").into()
}

fn number<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    text.trim().parse().map_err(|_| tf!("„{text}” nu e un număr bun aici"))
}

/// "SHA256", "HMAC-SHA-256", "sha-256".
fn algorithm(text: &str) -> Result<Algorithm, String> {
    let name: String = text.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect();
    match name.strip_prefix("HMAC").unwrap_or(&name) {
        "SHA1" => Ok(Algorithm::Sha1),
        "SHA256" => Ok(Algorithm::Sha256),
        "SHA512" => Ok(Algorithm::Sha512),
        _ => Err(tf!("algoritmul „{text}” nu e acceptat")),
    }
}

/// Text from an address, with its `%41` escapes read.
fn unescaped(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut rest = text.as_bytes();
    while let Some((&b, after)) = rest.split_first() {
        let escaped = (b == b'%' && after.len() >= 2).then(|| HEXUPPER_PERMISSIVE.decode(&after[..2]).ok()).flatten();
        match escaped {
            Some(byte) => {
                out.push(byte[0]);
                rest = &after[2..];
            }
            None => {
                out.push(b);
                rest = after;
            }
        }
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

fn starts_with(text: &str, start: &str) -> bool {
    text.get(..start.len()).is_some_and(|s| s.eq_ignore_ascii_case(start))
}

/// The code, and who it is for (may be empty), from an `otpauth://totp/` address, from what the
/// KeeOtp plugin of KeePass writes (`key=…&step=30&size=6`) or from the secret alone.
pub fn parse(raw: &str) -> Result<(Totp, String), String> {
    const ADDRESS: &str = "otpauth://totp/";
    let raw = raw.trim();
    let mut issuer = String::new();
    let params = if starts_with(raw, ADDRESS) {
        let rest = &raw[ADDRESS.len()..];
        let (label, params) = rest.split_once('?').unwrap_or((rest, ""));
        let label = unescaped(label);
        issuer = label.split_once(':').map_or(&**label, |(issuer, _)| issuer).trim().to_owned();
        params
    } else if raw.contains("://") {
        return Err(t!("adresa nu e una de cod 2FA (otpauth://totp/)").into());
    } else if raw.contains("key=") {
        raw
    } else {
        return Ok((Totp::usual(raw).checked()?, issuer));
    };

    let mut code = Totp::usual("");
    for (name, value) in params.split('&').filter_map(|p| p.split_once('=')) {
        let value = unescaped(value);
        match name.to_ascii_lowercase().as_str() {
            "secret" | "key" => code.secret = std::mem::take(&mut Totp::usual(&value).secret),
            "issuer" => issuer = value.trim().to_owned(),
            "digits" | "size" => code.digits = number(&value)?,
            "period" | "step" => code.period = number(&value)?,
            "algorithm" | "otphashmode" => code.algorithm = algorithm(&value)?,
            "type" if !value.eq_ignore_ascii_case("totp") => {
                return Err(tf!("codurile de tip „{}” nu sunt acceptate", *value));
            }
            _ => {}
        }
    }
    Ok((code.checked()?, issuer))
}

/// The code of a KeePass entry, from the fields KeePass, KeePassXC and their plugins keep it in.
/// `None` when the entry has none.
pub fn from_keepass(field: impl Fn(&str) -> Option<String>) -> Option<Result<Totp, String>> {
    let field = |name: &str| field(name).map(Zeroizing::new).filter(|v| !v.trim().is_empty());
    if let Some(raw) = field("otp").or_else(|| field("TOTP")) {
        return Some(parse(&raw).map(|(code, _)| code));
    }

    // KeePass 2.47 and later.
    let in_base32 = |key: Option<Vec<u8>>| key.map(Zeroizing::new).map(|key| BASE32_NOPAD.encode(&key));
    let secret = field("TimeOtp-Secret-Base32")
        .map(|s| Some(s.to_string()))
        .or_else(|| field("TimeOtp-Secret-Hex").map(|s| in_base32(HEXUPPER_PERMISSIVE.decode(s.trim().as_bytes()).ok())))
        .or_else(|| field("TimeOtp-Secret-Base64").map(|s| in_base32(BASE64.decode(s.trim().as_bytes()).ok())))
        .or_else(|| field("TimeOtp-Secret").map(|s| in_base32(Some(s.as_bytes().to_vec()))));
    if let Some(secret) = secret {
        return Some((|| {
            let secret = Zeroizing::new(secret.ok_or_else(bad_secret)?);
            let mut code = Totp::usual(&secret);
            if let Some(digits) = field("TimeOtp-Length") {
                code.digits = number(&digits)?;
            }
            if let Some(period) = field("TimeOtp-Period") {
                code.period = number(&period)?;
            }
            if let Some(name) = field("TimeOtp-Algorithm") {
                code.algorithm = algorithm(&name)?;
            }
            code.checked()
        })());
    }

    // Older KeePassXC and the TrayTOTP plugin: "30;6" ("30;S" is Steam's own kind).
    if let Some(seed) = field("TOTP Seed") {
        return Some((|| {
            let mut code = Totp::usual(&seed);
            if let Some(settings) = field("TOTP Settings") {
                let mut parts = settings.split(';');
                code.period = number(parts.next().unwrap_or_default())?;
                if let Some(digits) = parts.next() {
                    code.digits = number(digits)?;
                }
            }
            code.checked()
        })());
    }

    // Codes made by counting (HOTP): Umbra has none.
    let counted = ["HmacOtp-Secret", "HmacOtp-Secret-Hex", "HmacOtp-Secret-Base32", "HmacOtp-Secret-Base64"];
    counted.iter().any(|name| field(name).is_some()).then(|| Err(tf!("codurile de tip „{}” nu sunt acceptate", "hotp")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "JBSWY3DPEHPK3PXP";

    fn code(digits: u32, period: u64, algorithm: Algorithm) -> Totp {
        Totp { secret: SECRET.into(), digits, period, algorithm }
    }

    fn entry(fields: &[(&str, &str)]) -> Option<Result<Totp, String>> {
        from_keepass(|name| fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn a_code_is_read_however_it_is_written() {
        let usual = code(6, 30, Algorithm::Sha1);
        for raw in ["JBSWY3DPEHPK3PXP", " jbsw y3dp-ehpk 3pxp== ", "key=JBSWY3DPEHPK3PXP", "otpauth://totp/?secret=JBSWY3DPEHPK3PXP"] {
            assert_eq!(parse(raw), Ok((usual.clone(), String::new())), "{raw}");
        }
        assert_eq!(
            parse("OTPAUTH://TOTP/Site%3Aana?SECRET=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA512"),
            Ok((code(8, 60, Algorithm::Sha512), "Site".into()))
        );
        assert_eq!(parse("key=JBSWY3DPEHPK3PXP&step=60&size=8&type=Totp").unwrap().0, code(8, 60, Algorithm::Sha1));
        for wrong in [
            "", "===", "parola 0189", "1", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
            "steam://JBSWY3DPEHPK3PXP", "key=JBSWY3DPEHPK3PXP&type=hotp",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_keepass_entry_keeps_its_code_in_many_places() {
        assert_eq!(entry(&[("Title", "x")]), None);
        assert_eq!(
            entry(&[("TimeOtp-Secret-Hex", "48656c6c6f21deadbeef"), ("TimeOtp-Length", "8"), ("TimeOtp-Algorithm", "HMAC-SHA-512")]),
            Some(Ok(code(8, 30, Algorithm::Sha512)))
        );
        assert_eq!(entry(&[("TimeOtp-Secret-Base64", "SGVsbG8h3q2+7w==")]), Some(Ok(code(6, 30, Algorithm::Sha1))));
        assert_eq!(entry(&[("TimeOtp-Secret", "a")]).unwrap().unwrap().secret, "ME");
        assert_eq!(
            entry(&[("TOTP Seed", "jbsw y3dp ehpk 3pxp"), ("TOTP Settings", "60;8")]),
            Some(Ok(code(8, 60, Algorithm::Sha1)))
        );
        for wrong in [
            &[("TOTP Seed", SECRET), ("TOTP Settings", "30;S")][..],
            &[("TimeOtp-Secret-Hex", "xyz")],
            &[("HmacOtp-Secret-Base32", SECRET)],
        ] {
            assert!(entry(wrong).unwrap().is_err(), "{wrong:?}");
        }
    }
}
