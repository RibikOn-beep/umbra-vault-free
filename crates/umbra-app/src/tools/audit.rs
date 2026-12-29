

// ---------------------------------------------------------------------------------------------
// The audit window: every account with a password, what is wrong with it, a score.
// ---------------------------------------------------------------------------------------------

/// How strong a password is, from its bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Weak,
    Fair,
    Good,
    Strong,
}

impl Strength {
    pub fn of(bits: f64) -> Self {
        if bits < 40.0 {
            Strength::Weak
        } else if bits < 60.0 {
            Strength::Fair
        } else if bits < 80.0 {
            Strength::Good
        } else {
            Strength::Strong
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Strength::Weak => t!("slabă"),
            Strength::Fair => t!("medie"),
            Strength::Good => t!("bună"),
            Strength::Strong => t!("foarte bună"),
        }
    }
}

/// "20 de ani", "3 ani": Romanian puts "de" after numbers from 20 on (except 101–119…).
fn ro_count(n: u64, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        _ if umbra_lang::de(n) => tf!("{n} de {many}"),
        _ => format!("{n} {many}"),
    }
}

/// How long a very fast computer (10 billion guesses a second) would need, on average, to
/// guess a password of `bits`.
pub fn crack_time_ro(bits: f64) -> String {
    let seconds = 2f64.powf(bits - 1.0) / 1e10;
    let year = 365.25 * 86_400.0;
    if seconds < 1.0 {
        t!("sub o secundă").into()
    } else if seconds < 60.0 {
        t!("câteva secunde").into()
    } else if seconds < 3_600.0 {
        ro_count((seconds / 60.0) as u64, t!("minut"), t!("minute"))
    } else if seconds < 86_400.0 {
        ro_count((seconds / 3_600.0) as u64, t!("oră"), t!("ore"))
    } else if seconds < year {
        ro_count((seconds / 86_400.0) as u64, t!("zi"), t!("zile"))
    } else {
        let years = seconds / year;
        if years < 1_000.0 {
            ro_count(years as u64, t!("an"), t!("ani"))
        } else if years < 1e6 {
            tf!("{} de ani", ro_count((years / 1e3) as u64, t!("mie"), t!("mii")))
        } else if years < 1e9 {
            tf!("{} de ani", ro_count((years / 1e6) as u64, t!("milion"), t!("milioane")))
        } else if years < 1.4e10 {
            tf!("{} de ani", ro_count((years / 1e9) as u64, t!("miliard"), t!("miliarde")))
        } else {
            t!("mai mult decât vârsta Universului").into()
        }
    }
}

/// "acum 7 luni".
pub fn age_ro(days: i64) -> String {
    let days = days.max(0) as u64;
    if days == 0 {
        t!("azi").into()
    } else if days < 30 {
        tf!("acum {}", ro_count(days, t!("zi"), t!("zile")))
    } else if days < 365 {
        tf!("acum {}", ro_count(days / 30, t!("lună"), t!("luni")))
    } else {
        tf!("acum {}", ro_count(days / 365, t!("an"), t!("ani")))
    }
}

/// An address cut at its scheme: "https://a.ro/x" → ("https", "a.ro/x"). A "://" further along
/// ("a.ro/?to=https://b.ro") belongs to a link inside the address, not to the address.
pub fn split_scheme(url: &str) -> (Option<&str>, &str) {
    match url.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            (Some(scheme), rest)
        }
        _ => (None, url),
    }
}

/// The site's name from an address, as a browser reads it: "https://www.alcibiade.ro/x" →
/// "alcibiade.ro". What stands before the last "@" is a user name ("https://bank.ro:443@evil.com"
/// opens evil.com), and "\" counts as "/".
pub fn host_of(url: &str) -> String {
    let url = url.trim().to_lowercase();
    let (scheme, rest) = split_scheme(&url);
    let place = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let place = match place.rsplit_once('@') {
        Some((_, after)) if scheme.is_some() => after,
        _ => place,
    };
    let host = place.split(':').next().unwrap_or("");
    host.strip_prefix("www.").unwrap_or(host).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_for_times_and_ages() {
        assert_eq!(host_of("https://www.alcibiade.ro/login?x=1"), "alcibiade.ro");
        assert_eq!(host_of("www.alcibiade.ro"), "alcibiade.ro");
        assert_eq!(age_ro(0), "azi");
        assert_eq!(age_ro(3), "acum 3 zile");
        assert_eq!(age_ro(25), "acum 25 de zile");
        assert_eq!(age_ro(220), "acum 7 luni");
        assert_eq!(age_ro(800), "acum 2 ani");
        assert_eq!(crack_time_ro(20.0), "sub o secundă");
        assert!(crack_time_ro(128.0).contains("Universului"));
        assert_eq!(Strength::of(30.0).label(), "slabă");
        assert_eq!(Strength::of(90.0).label(), "foarte bună");
    }
}
