//! Printable form of the v2 recovery codes (design document, section 7.1).
//!
//! A code carries 45 bytes: one byte with the format version (high nibble, = 2) and the code
//! number 1–3 (low nibble), the 8-byte set identifier, and the 36-byte Shamir share (32 bytes of
//! R's share plus the 4-byte tag that makes a wrong combination fail).
//!
//! The 360 bits are written as 72 Base32 Crockford symbols (no I, L, O, U), in 18 groups of
//! 4 data symbols followed by 1 check symbol: 90 characters, printed in groups of five.
//!
//! The check symbol of group `g` is `Σ v_i·α^(i+1) + (g+1)·α^5` in GF(32), with α a primitive
//! element. Within a group this detects every single wrong character (including the check
//! symbol itself) and every swap of two neighbouring characters; the group number makes two
//! swapped groups fail too. A typo is reported with the exact group, so the user knows where to
//! look. Whether the code belongs to this vault is decided separately, by its commitment.

use crate::error::CryptoError;
use crate::shamir::RecoveryShare;
use crate::v2::RecoveryCode;
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_VERSION: u8 = 2;
const PAYLOAD_LEN: usize = 45;
const SHARE_LEN: usize = 36;
/// Data symbols per group.
const DATA_PER_GROUP: usize = 4;
/// Groups in a code.
pub const RECOVERY_CODE_GROUPS: usize = 18;
/// Characters per printed group (4 data + 1 check).
pub const RECOVERY_GROUP_LEN: usize = DATA_PER_GROUP + 1;
const DATA_SYMBOLS: usize = RECOVERY_CODE_GROUPS * DATA_PER_GROUP; // 72 = 360 bits / 5

// GF(32) with the primitive polynomial x^5 + x^2 + 1; α = 2.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            acc ^= a;
        }
        b >>= 1;
        a <<= 1;
        if a & 0x20 != 0 {
            a ^= 0b10_0101;
        }
    }
    acc & 0x1F
}

fn alpha_pow(n: usize) -> u8 {
    (0..n).fold(1u8, |acc, _| gf_mul(acc, 2))
}

fn group_check(group: usize, data: &[u8]) -> u8 {
    let mut check = gf_mul((group as u8) + 1, alpha_pow(DATA_PER_GROUP + 1));
    for (i, &v) in data.iter().enumerate() {
        check ^= gf_mul(v, alpha_pow(i + 1));
    }
    check
}

fn symbol_value(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    ALPHABET.iter().position(|&a| a as char == c).map(|p| p as u8)
}

/// Why a typed recovery code could not be read. Group numbers start at 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeReadError {
    /// A character that is not part of the code alphabet, in this group.
    InvalidCharacter { group: usize, character: char },
    /// Too few or too many characters (the count of code characters found).
    WrongLength(usize),
    /// These groups fail their check symbol: a typo is in each of them.
    Typo(Vec<usize>),
    /// Well formed, but not a v2 recovery code (unknown version or code number).
    NotARecoveryCode,
}

impl std::fmt::Display for CodeReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCharacter { group, character } => {
                write!(f, "character '{character}' in group {group} is not used in recovery codes")
            }
            Self::WrongLength(n) => write!(
                f,
                "a recovery code has {} characters, found {n}",
                RECOVERY_CODE_GROUPS * RECOVERY_GROUP_LEN
            ),
            Self::Typo(groups) => {
                let list: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
                write!(f, "typo in group(s) {}", list.join(", "))
            }
            Self::NotARecoveryCode => write!(f, "this is not an UmbraVault v2 recovery code"),
        }
    }
}

impl From<CodeReadError> for CryptoError {
    fn from(error: CodeReadError) -> Self {
        CryptoError::RecoveryCodeUnreadable(error)
    }
}

impl RecoveryCode {
    /// The code number printed on it (1–3).
    pub fn number(&self) -> u8 {
        self.share.index
    }

    /// The 18 printed groups of five characters.
    pub fn printable_groups(&self) -> Result<Vec<Zeroizing<String>>, CryptoError> {
        if !(1..=3).contains(&self.share.index) || self.share.data.len() != SHARE_LEN {
            return Err(CryptoError::InvalidFormat(
                "recovery code with unexpected shape".into(),
            ));
        }
        let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
        payload[0] = (CODE_VERSION << 4) | self.share.index;
        payload[1..9].copy_from_slice(&self.set_id);
        payload[9..].copy_from_slice(&self.share.data);

        let symbols = Zeroizing::new(bytes_to_symbols(&payload[..]));
        let mut groups = Vec::with_capacity(RECOVERY_CODE_GROUPS);
        for g in 0..RECOVERY_CODE_GROUPS {
            let data = &symbols[g * DATA_PER_GROUP..(g + 1) * DATA_PER_GROUP];
            let mut text = Zeroizing::new(String::with_capacity(RECOVERY_GROUP_LEN));
            for &v in data {
                text.push(ALPHABET[v as usize] as char);
            }
            text.push(ALPHABET[group_check(g, data) as usize] as char);
            groups.push(text);
        }
        Ok(groups)
    }

    /// The whole code, groups separated by spaces.
    pub fn to_printable(&self) -> Result<Zeroizing<String>, CryptoError> {
        let groups = self.printable_groups()?;
        let mut out = Zeroizing::new(String::with_capacity(RECOVERY_CODE_GROUPS * 6));
        for (i, g) in groups.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(g);
        }
        Ok(out)
    }

    /// Reads a typed code. Spaces and dashes are ignored, letters may be lower case, and
    /// O, I and L are read as 0, 1 and 1. Only the form is checked here; whether the code
    /// belongs to a vault is decided by `open_with_recovery`.
    pub fn parse(text: &str) -> Result<RecoveryCode, CodeReadError> {
        let mut symbols = Zeroizing::new(Vec::with_capacity(RECOVERY_CODE_GROUPS * RECOVERY_GROUP_LEN));
        for c in text.chars() {
            if c.is_whitespace() || c == '-' {
                continue;
            }
            match symbol_value(c) {
                Some(v) => symbols.push(v),
                None => {
                    return Err(CodeReadError::InvalidCharacter {
                        group: symbols.len() / RECOVERY_GROUP_LEN + 1,
                        character: c,
                    })
                }
            }
        }
        if symbols.len() != RECOVERY_CODE_GROUPS * RECOVERY_GROUP_LEN {
            return Err(CodeReadError::WrongLength(symbols.len()));
        }

        let mut data = Zeroizing::new(Vec::with_capacity(DATA_SYMBOLS));
        let mut typos = Vec::new();
        for g in 0..RECOVERY_CODE_GROUPS {
            let group = &symbols[g * RECOVERY_GROUP_LEN..(g + 1) * RECOVERY_GROUP_LEN];
            let (values, check) = group.split_at(DATA_PER_GROUP);
            if group_check(g, values) != check[0] {
                typos.push(g + 1);
            }
            data.extend_from_slice(values);
        }
        if !typos.is_empty() {
            return Err(CodeReadError::Typo(typos));
        }

        let payload = Zeroizing::new(symbols_to_bytes(&data));
        let (version, number) = (payload[0] >> 4, payload[0] & 0x0F);
        if version != CODE_VERSION || !(1..=3).contains(&number) {
            return Err(CodeReadError::NotARecoveryCode);
        }
        let mut set_id = [0u8; 8];
        set_id.copy_from_slice(&payload[1..9]);
        Ok(RecoveryCode {
            set_id,
            share: RecoveryShare {
                index: number,
                threshold: 2,
                total: 3,
                data: Zeroizing::new(payload[9..].to_vec()),
            },
        })
    }
}

fn bytes_to_symbols(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATA_SYMBOLS);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0x1F) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    debug_assert_eq!(bits, 0, "45 bytes are exactly 72 symbols");
    out
}

fn symbols_to_bytes(symbols: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAYLOAD_LEN);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &v in symbols {
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(number: u8) -> RecoveryCode {
        RecoveryCode {
            set_id: [0x5A; 8],
            share: RecoveryShare {
                index: number,
                threshold: 2,
                total: 3,
                data: Zeroizing::new((0..36).map(|i| (i * 37 + number as usize) as u8).collect()),
            },
        }
    }

    #[test]
    fn printable_code_round_trips() {
        for n in 1..=3 {
            let code = sample(n);
            let text = code.to_printable().unwrap();
            assert_eq!(text.len(), 18 * 5 + 17);
            let back = RecoveryCode::parse(&text).unwrap();
            assert_eq!(back.set_id, code.set_id);
            assert_eq!(back.number(), n);
            assert_eq!(&*back.share.data, &*code.share.data);
            // Lower case, dashes and the look-alike letters are accepted.
            let relaxed = text.to_lowercase().replace(' ', "-").replace('0', "o").replace('1', "l");
            assert!(RecoveryCode::parse(&relaxed).is_ok());
        }
    }

    #[test]
    fn every_single_typo_is_found_in_its_group() {
        let text: Vec<char> = sample(2).to_printable().unwrap().chars().collect();
        for pos in 0..text.len() {
            if text[pos] == ' ' {
                continue;
            }
            let group = text[..pos].iter().filter(|c| **c == ' ').count() + 1;
            for &replacement in ALPHABET.iter() {
                let replacement = replacement as char;
                if replacement == text[pos] {
                    continue;
                }
                let mut changed = text.clone();
                changed[pos] = replacement;
                let typed: String = changed.iter().collect();
                assert_eq!(
                    RecoveryCode::parse(&typed).err(),
                    Some(CodeReadError::Typo(vec![group])),
                    "position {pos}"
                );
            }
        }
    }

    #[test]
    fn swapped_neighbours_and_swapped_groups_are_found() {
        let text: Vec<char> = sample(3).to_printable().unwrap().chars().collect();
        for pos in 0..text.len() - 1 {
            if text[pos] == ' ' || text[pos + 1] == ' ' || text[pos] == text[pos + 1] {
                continue;
            }
            let mut changed = text.clone();
            changed.swap(pos, pos + 1);
            let typed: String = changed.iter().collect();
            assert!(matches!(RecoveryCode::parse(&typed), Err(CodeReadError::Typo(_))));
        }
        let mut groups: Vec<String> = text.iter().collect::<String>().split(' ').map(String::from).collect();
        groups.swap(4, 5);
        assert_eq!(
            RecoveryCode::parse(&groups.join(" ")).err(),
            Some(CodeReadError::Typo(vec![5, 6]))
        );
    }

    #[test]
    fn wrong_length_and_foreign_characters_are_reported() {
        let text = sample(1).to_printable().unwrap();
        assert_eq!(
            RecoveryCode::parse(&text[..text.len() - 1]).err(),
            Some(CodeReadError::WrongLength(89))
        );
        let mut with_u = text.to_string();
        with_u.replace_range(12..13, "U");
        assert!(matches!(
            RecoveryCode::parse(&with_u),
            Err(CodeReadError::InvalidCharacter { group: 3, character: 'U' })
        ));
    }

    #[test]
    fn a_code_with_correct_checks_but_wrong_version_is_not_a_recovery_code() {
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[0] = 0x12; // version 1
        let symbols = bytes_to_symbols(&payload);
        let mut text = String::new();
        for g in 0..RECOVERY_CODE_GROUPS {
            let data = &symbols[g * 4..g * 4 + 4];
            for &v in data {
                text.push(ALPHABET[v as usize] as char);
            }
            text.push(ALPHABET[group_check(g, data) as usize] as char);
        }
        assert_eq!(RecoveryCode::parse(&text).err(), Some(CodeReadError::NotARecoveryCode));
    }
}
