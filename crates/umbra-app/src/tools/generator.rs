use umbra_crypto::random_array;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz"; // omits ambiguous l
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ"; // omits ambiguous I, O
const DIGITS: &[u8] = b"23456789"; // omits 0, 1
const LOWER_ALL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER_ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS_ALL: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?:~";

/// Which characters a generated password may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CharSets {
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leave out the characters that look alike (0/O, 1/l/I).
    pub no_lookalikes: bool,
}

impl CharSets {
    fn sets(&self) -> Vec<&'static [u8]> {
        let mut sets: Vec<&'static [u8]> = Vec::new();
        if self.lower {
            sets.push(if self.no_lookalikes { LOWER } else { LOWER_ALL });
        }
        if self.upper {
            sets.push(if self.no_lookalikes { UPPER } else { UPPER_ALL });
        }
        if self.digits {
            sets.push(if self.no_lookalikes { DIGITS } else { DIGITS_ALL });
        }
        if self.symbols {
            sets.push(SYMBOLS);
        }
        if sets.is_empty() {
            sets.push(LOWER);
            sets.push(DIGITS);
        }
        sets
    }

    /// How many characters a password can draw from.
    pub fn pool_size(&self) -> usize {
        self.sets().iter().map(|s| s.len()).sum()
    }
}

/// Bits of a password drawn uniformly from `sets` (what it is worth to someone guessing).
pub fn password_bits(length: usize, sets: CharSets) -> f64 {
    length.max(8) as f64 * (sets.pool_size() as f64).log2()
}

/// Bits of a passphrase from [`generate_passphrase_with`].
pub fn passphrase_bits(word_count: usize, extras: bool) -> f64 {
    let words = word_count.clamp(4, 12) as f64;
    let mut bits = words * (phrase_words().len() as f64).log2();
    if extras {
        bits += words.log2() + 10f64.log2() + words.log2();
    }
    bits
}

/// A password from the chosen sets: at least one character of each, the rest from all of
/// them, then shuffled.
pub fn generate_password_with(length: usize, sets: CharSets) -> String {
    let sets = sets.sets();
    let pool: Vec<u8> = sets.iter().flat_map(|s| s.iter().copied()).collect();
    let mut chars: Vec<u8> = sets.iter().map(|s| s[random_index_unbiased(s.len())]).collect();
    let target_len = length.max(chars.len()).max(8);
    while chars.len() < target_len {
        chars.push(pool[random_index_unbiased(pool.len())]);
    }
    for i in (1..chars.len()).rev() {
        let j = random_index_unbiased(i + 1);
        chars.swap(i, j);
    }
    String::from_utf8(chars).expect("ASCII pool")
}

/// A passphrase; with `extras`, one word starts with a capital and one ends with a digit
/// (what many sites ask for).
pub fn generate_passphrase_with(word_count: usize, separator: &str, extras: bool) -> String {
    let count = word_count.clamp(4, 12);
    let list = phrase_words();
    let mut words: Vec<String> = (0..count)
        .map(|_| list[random_index_unbiased_large(list.len())].to_string())
        .collect();
    if extras {
        let capital = random_index_unbiased(count);
        let mut first = words[capital].chars();
        if let Some(c) = first.next() {
            words[capital] = c.to_ascii_uppercase().to_string() + first.as_str();
        }
        let digit = random_index_unbiased(count);
        words[digit].push(char::from(b'0' + random_index_unbiased(10) as u8));
    }
    words.join(separator)
}

/// An unbiased index below `max`, for lists longer than 256.
fn random_index_unbiased_large(max: usize) -> usize {
    assert!(max > 0 && max <= u16::MAX as usize);
    let limit = (65_536 / max) * max;
    loop {
        let b = random_array::<2>().unwrap();
        let v = u16::from_le_bytes(b) as usize;
        if v < limit {
            return v % max;
        }
    }
}

use super::{words_en, words_ro};

/// The words a phrase is made of, in the language Umbra is in.
fn phrase_words() -> &'static [&'static str; 8192] {
    if umbra_lang::english() { &words_en::WORDS } else { &words_ro::WORDS }
}

fn random_index_unbiased(max: usize) -> usize {
    assert!(max > 0 && max <= 256);
    let limit = (256 / max) * max;
    loop {
        let b = random_array::<1>().unwrap()[0] as usize;
        if b < limit {
            return b % max;
        }
    }
}

/// Generates a cryptographically random password using rejection sampling (zero modulo bias).
pub fn generate_password(
    length: usize,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_symbols: bool,
) -> String {
    let mut pool = Vec::new();
    let mut required = Vec::new();

    if use_lower {
        pool.extend_from_slice(LOWER);
        required.push(LOWER[random_index_unbiased(LOWER.len())]);
    }
    if use_upper {
        pool.extend_from_slice(UPPER);
        required.push(UPPER[random_index_unbiased(UPPER.len())]);
    }
    if use_digits {
        pool.extend_from_slice(DIGITS);
        required.push(DIGITS[random_index_unbiased(DIGITS.len())]);
    }
    if use_symbols {
        pool.extend_from_slice(SYMBOLS);
        required.push(SYMBOLS[random_index_unbiased(SYMBOLS.len())]);
    }

    if pool.is_empty() {
        pool.extend_from_slice(LOWER);
        pool.extend_from_slice(DIGITS);
    }

    let target_len = length.max(required.len()).max(8);
    let mut chars = Vec::with_capacity(target_len);
    chars.extend_from_slice(&required);
    while chars.len() < target_len {
        chars.push(pool[random_index_unbiased(pool.len())]);
    }

    // Fisher-Yates shuffle
    for i in (1..chars.len()).rev() {
        let j = random_index_unbiased(i + 1);
        chars.swap(i, j);
    }

    String::from_utf8(chars).expect("ASCII pool")
}

/// Generates a random non-guessable username/alias for compartmentalized signups: 80 bits at
/// random, short enough (at most 27 characters) for the sites that limit a user name to 30.
pub fn generate_alias(service_hint: &str) -> String {
    let tag = data_encoding::BASE32_NOPAD.encode(&random_array::<10>().unwrap()).to_ascii_lowercase();
    let hint = service_hint.chars().filter(char::is_ascii_alphanumeric).take(8).collect::<String>().to_ascii_lowercase();
    if hint.is_empty() {
        format!("u_{tag}")
    } else {
        format!("u_{hint}_{tag}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_passphrase_generators() {
        let pw = generate_password(24, true, true, true, true);
        assert_eq!(pw.len(), 24);
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));

        let phrase = generate_passphrase_with(6, "-", false);
        assert_eq!(phrase.split('-').count(), 6);

        let alias = generate_alias("GitHub");
        let tag = alias.strip_prefix("u_github_").unwrap();
        assert!(tag.len() >= 16 && tag.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()), "{alias}");
        assert!(alias.len() <= 30, "many sites take no more: {alias}");
    }

    #[test]
    fn options_are_kept() {
        let sets = CharSets { upper: false, lower: true, digits: true, symbols: false, no_lookalikes: true };
        for _ in 0..50 {
            let pw = generate_password_with(30, sets);
            assert_eq!(pw.len(), 30);
            assert!(pw.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
            assert!(!pw.contains(['l', '0', '1']));
        }
        assert_eq!(sets.pool_size(), 25 + 8);
        let phrase = generate_passphrase_with(6, "-", true);
        assert_eq!(phrase.split('-').count(), 6);
        assert!(phrase.chars().any(|c| c.is_ascii_uppercase()));
        assert!(phrase.chars().any(|c| c.is_ascii_digit()));
        assert_eq!(passphrase_bits(6, false), 78.0);
    }

    /// The strength shown counts on every word being different and easy to type.
    #[test]
    fn the_words_are_distinct_and_plain() {
        for list in [&words_ro::WORDS, &words_en::WORDS] {
            assert!(list.windows(2).all(|w| w[0] < w[1]));
            assert!(list.iter().all(|w| (3..=10).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase())));
        }
    }
}
