//! The macros of `umbra-lang`: they look a Romanian text up in `umbra-lang/en.txt` while the
//! program is built.
//!
//! The file holds one pair after another: a line `= the Romanian text`, or `=* …` for a text
//! that is also looked up while the program runs, then a line `> the English one`. `\n` is a new
//! line and `\s` a space at an end of the text.

use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};
use std::collections::BTreeMap;
use std::sync::OnceLock;

struct English {
    text: String,
    /// `=*`: also looked up while the program runs.
    name: bool,
}

fn catalogue() -> &'static BTreeMap<String, English> {
    static ALL: OnceLock<BTreeMap<String, English>> = OnceLock::new();
    ALL.get_or_init(|| read(include_str!("../../umbra-lang/en.txt")).unwrap_or_else(|e| panic!("en.txt: {e}")))
}

/// The pairs of the file. A text without its pair stops the build, also when no program text
/// uses it.
fn read(text: &str) -> Result<BTreeMap<String, English>, String> {
    let mut out = BTreeMap::new();
    let mut waiting: Option<(String, bool)> = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let romanian = line.strip_prefix("=* ").map(|t| (t, true)).or_else(|| line.strip_prefix("= ").map(|t| (t, false)));
        if let Some((text, name)) = romanian {
            if let Some((before, _)) = waiting.replace((plain(text), name)) {
                return Err(format!("no English for {before:?}"));
            }
        } else if let Some(text) = line.strip_prefix("> ") {
            let (ro, name) = waiting.take().ok_or_else(|| format!("no Romanian text before {line:?}"))?;
            if out.insert(ro.clone(), English { text: plain(text), name }).is_some() {
                return Err(format!("{ro:?} is there twice"));
            }
        } else if !line.is_empty() && !line.starts_with('#') {
            return Err(format!("{line:?}"));
        }
    }
    match waiting {
        Some((last, _)) => Err(format!("no English for {last:?}")),
        None => Ok(out),
    }
}

fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('s') => out.push(' '),
                Some(other) => out.push(other),
                None => {}
            },
            c => out.push(c),
        }
    }
    out
}

/// The text of a literal, as the program sees it.
fn value(literal: &str) -> Option<String> {
    if let Some(rest) = literal.strip_prefix('r') {
        let hashes = rest.len() - rest.trim_start_matches('#').len();
        return rest.get(hashes + 1..rest.len() - hashes - 1).map(str::to_owned);
    }
    let inside = literal.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inside.len());
    let mut chars = inside.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            'r' => out.push('\r'),
            '0' => out.push('\0'),
            'u' => {
                let code: String = chars.by_ref().skip(1).take_while(|c| *c != '}').collect();
                out.push(char::from_u32(u32::from_str_radix(&code, 16).ok()?)?);
            }
            // The text goes on on the next line.
            '\n' | '\r' => while chars.next_if(|c| c.is_whitespace()).is_some() {},
            other => out.push(other),
        }
    }
    Some(out)
}

fn error(text: &str, at: Span) -> TokenStream {
    let mut literal = Literal::string(text);
    literal.set_span(at);
    let mut out: Vec<TokenTree> = vec![
        Ident::new("compile_error", at).into(),
        Punct::new('!', Spacing::Alone).into(),
        Group::new(Delimiter::Brace, TokenStream::from(TokenTree::from(literal))).into(),
    ];
    for t in &mut out {
        t.set_span(at);
    }
    out.into_iter().collect()
}

/// The Romanian literal, the English one in its place, and what follows them.
fn both(input: TokenStream) -> Result<(TokenTree, &'static English, TokenStream), TokenStream> {
    let mut rest = input.into_iter();
    let first = rest.next();
    let mut token = first.clone();
    // A text that came through another macro is wrapped once more.
    while let Some(TokenTree::Group(g)) = &token {
        if g.delimiter() != Delimiter::None {
            break;
        }
        token = g.stream().into_iter().next();
    }
    let Some(TokenTree::Literal(literal)) = token else {
        return Err(error("a text is needed here", first.map_or_else(Span::call_site, |t| t.span())));
    };
    let Some(ro) = value(&literal.to_string()) else {
        return Err(error("a text is needed here", literal.span()));
    };
    let Some(en) = catalogue().get(&ro) else {
        return Err(error(&format!("no English in umbra-lang/en.txt for: {ro}"), literal.span()));
    };
    Ok((TokenTree::Literal(literal), en, rest.collect()))
}

fn literal(text: &str, at: Span) -> TokenTree {
    let mut l = Literal::string(text);
    l.set_span(at);
    l.into()
}

/// `if ::umbra_lang::english() { en } else { ro }`
fn choice(en: TokenStream, ro: TokenStream) -> TokenStream {
    let mut out: TokenStream = "if ::umbra_lang::english()".parse().expect("fixed text");
    out.extend([
        TokenTree::from(Group::new(Delimiter::Brace, en)),
        Ident::new("else", Span::call_site()).into(),
        Group::new(Delimiter::Brace, ro).into(),
    ]);
    // Between parentheses, so that a method may follow wherever the text stands.
    TokenStream::from(TokenTree::from(Group::new(Delimiter::Parenthesis, out)))
}

#[proc_macro]
pub fn t(input: TokenStream) -> TokenStream {
    match both(input) {
        Ok((ro, en, _)) => {
            let at = ro.span();
            choice(literal(&en.text, at).into(), ro.into())
        }
        Err(e) => e,
    }
}

#[proc_macro]
pub fn tf(input: TokenStream) -> TokenStream {
    match both(input) {
        Ok((ro, en, rest)) => {
            let format = |text: TokenTree| -> TokenStream {
                let mut inside = TokenStream::from(text);
                inside.extend(rest.clone());
                let mut out: TokenStream = "::std::format!".parse().expect("fixed text");
                out.extend([TokenTree::from(Group::new(Delimiter::Parenthesis, inside))]);
                out
            };
            let at = ro.span();
            choice(format(literal(&en.text, at)), format(ro))
        }
        Err(e) => e,
    }
}

#[proc_macro]
pub fn n(input: TokenStream) -> TokenStream {
    match both(input) {
        Ok((ro, en, _)) if en.name => ro.into(),
        Ok((ro, ..)) => error("this text needs `=*` in umbra-lang/en.txt", ro.span()),
        Err(e) => e,
    }
}

/// The `=*` texts, for `umbra_lang::show`.
#[proc_macro]
pub fn names(_: TokenStream) -> TokenStream {
    let mut pairs = TokenStream::new();
    for (ro, en) in catalogue().iter().filter(|(_, en)| en.name) {
        let comma = || TokenTree::from(Punct::new(',', Spacing::Alone));
        let here = Span::call_site();
        let pair: TokenStream = [literal(ro, here), comma(), literal(&en.text, here)].into_iter().collect();
        pairs.extend([TokenTree::from(Group::new(Delimiter::Parenthesis, pair)), comma()]);
    }
    [TokenTree::from(Punct::new('&', Spacing::Alone)), Group::new(Delimiter::Bracket, pairs).into()].into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn a_text_without_its_pair_is_refused() {
        let trouble = |text: &str| read(text).err().unwrap();
        assert_eq!(trouble("= Prima\n= A doua\n> Second\n"), "no English for \"Prima\"");
        assert_eq!(trouble("= Prima\n> First\n\n= A doua\n"), "no English for \"A doua\"");
        assert!(trouble("> First\n").starts_with("no Romanian"));
        assert!(trouble("= Prima\n> First\n= Prima\n> First\n").ends_with("twice"));
        let good = read("# note\r\n= Prima\r\n> First\r\n\r\n=* A doua\r\n> Second\r\n").unwrap();
        assert_eq!(good.len(), 2);
        assert!(good["A doua"].name && good["Prima"].text == "First");
    }
}
