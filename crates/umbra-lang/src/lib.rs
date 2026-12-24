//! The language of the texts. They are written in Romanian where they are used; the English of
//! each one stands in `en.txt`, read when the program is built. A text that has none stops the
//! build, so neither language can fall behind.
//!
//! - `t!("…")` a text;
//! - `tf!("… {}", x)` the same as `format!`;
//! - `n!("…")` a text of a constant or a name kept in the vault: it stays Romanian there and is
//!   translated by `show` where it is drawn.

extern crate self as umbra_lang;

pub use umbra_lang_macro::{n, t, tf};

use std::sync::atomic::{AtomicBool, Ordering};

static ENGLISH: AtomicBool = AtomicBool::new(false);

/// The texts marked `n!`, in the order of the Romanian ones.
static NAMES: &[(&str, &str)] = umbra_lang_macro::names!();

#[inline]
pub fn english() -> bool {
    ENGLISH.load(Ordering::Relaxed)
}

pub fn set_english(on: bool) {
    ENGLISH.store(on, Ordering::Relaxed);
}

/// The language of the texts of Windows itself: Romanian, or English for any other.
#[cfg(windows)]
pub fn windows_is_romanian() -> bool {
    const ROMANIAN: u16 = 0x18;
    // SAFETY: takes nothing and only returns the language's number.
    unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == ROMANIAN }
}

#[cfg(not(windows))]
pub fn windows_is_romanian() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
        .is_some_and(|v| v.starts_with("ro"))
}

/// The choice "ro" or "en"; anything else follows Windows.
pub fn choose(choice: Option<&str>) {
    set_english(match choice {
        Some("en") => true,
        Some("ro") => false,
        _ => !windows_is_romanian(),
    });
}

pub fn code() -> &'static str {
    if english() { "en" } else { "ro" }
}

/// A constant's text or a name kept in the vault, as it is drawn. A name given by the user
/// stays as it is.
pub fn show(text: &str) -> &str {
    if !english() {
        return text;
    }
    NAMES.binary_search_by(|(ro, _)| (*ro).cmp(text)).map_or(text, |i| NAMES[i].1)
}

/// Romanian puts "de" between a number and what it counts from 20 on, except 101–119…
pub fn de(n: u64) -> bool {
    !english() && (n % 100 >= 20 || (n > 0 && n % 100 == 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test: the language is the whole program's.
    #[test]
    fn both_languages() {
        let n = 3;
        assert_eq!(t!("Salvează"), "Salvează");
        assert_eq!(tf!("{} minute", n), "3 minute");
        assert_eq!(show("Notă secretă"), "Notă secretă");
        assert!(de(20) && de(100) && de(125) && !de(0) && !de(19) && !de(101));
        choose(Some("en"));
        assert_eq!(t!("Salvează"), "Save");
        assert_eq!(tf!("{} minute", n), "3 minutes");
        assert_eq!(show(n!("Notă secretă")), "Secret note");
        assert_eq!(show("Dosarul meu"), "Dosarul meu");
        assert!(!de(20));
        choose(Some("ro"));
        assert!(!english());
        assert!(NAMES.windows(2).all(|w| w[0].0 < w[1].0));
    }
}
