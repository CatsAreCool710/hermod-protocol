//! How names are written and compared, with PRECIS (RFC 8264), so that two
//! spellings of one name are one name everywhere: on the server, in
//! addresses, and in the room ids public channels get from their names.
//!
//! * Account names follow the username profiles of RFC 8265: letters and
//!   digits of any script and the usual ASCII punctuation, no spaces. A
//!   name is kept as it was typed (`UsernameCasePreserved`) and compared
//!   in lower case (`UsernameCaseMapped`), both normalized (NFC, wide and
//!   narrow forms made the same).
//! * Channel names follow the nickname profile of RFC 8266: nearly any
//!   text, with spaces. A name is kept with its spaces tidied, and
//!   compared in lower case after compatibility normalization (NFKC).
//! * Two channel names that are not the same can still look the same:
//!   a Cyrillic letter for a Latin one, a capital I for a small l. A
//!   server keeps the skeleton of each public name, as Unicode Technical
//!   Standard #39 defines it, and takes no second name with one it has.

use precis_core::profile::{Profile, Rules, stabilize};
use precis_profiles::{Nickname, UsernameCaseMapped, UsernameCasePreserved};

use crate::MAX_NAME_CHARS;

/// Why `name` cannot be a name, if it holds a sign that addresses keep
/// for themselves: `@` anywhere (`name@domain`), or `#` or `&` in front
/// (`#Name@domain`, `&Name`). Nor is a name `.` or `..`, which mean
/// something else in a link, and no name starts with `-`, which reads
/// as an option on a command line.
fn reserved_sign(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.contains('@') {
        return Err("name cannot contain @".into());
    }
    if name.starts_with('-') {
        return Err("name cannot start with -".into());
    }
    if name.starts_with(crate::CHANNEL_SIGN) {
        return Err("name cannot start with #".into());
    }
    if name.starts_with(crate::LOCAL_CHANNEL_SIGN) {
        return Err("name cannot start with &".into());
    }
    // A link holds the name as a path segment, and `.` and `..` there
    // mean the path itself and the one above: a link to such a name
    // would be read as a link to something else.
    if name == "." || name == ".." {
        return Err("name cannot be . or ..".into());
    }
    Ok(())
}

/// Checks an account name and returns it as it is stored: as typed, in
/// normal form. Names are 1 to [`MAX_NAME_CHARS`] characters.
///
/// The reserved signs are looked for in the name as typed, as stored
/// and as compared: normal form turns a wide or small `@`, `#` or `&`
/// into the sign itself.
pub fn validate_username(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("name is empty".into());
    }
    reserved_sign(name)?;
    let name = UsernameCasePreserved::new()
        .enforce(name)
        .map_err(|_| "name has characters that account names cannot have (such as spaces)")?;
    reserved_sign(&name)?;
    // Whatever is stored must also have a form to compare by.
    match UsernameCaseMapped::new().enforce(name.as_ref()) {
        Ok(key) => reserved_sign(&key)?,
        Err(_) => return Err("name has characters that account names cannot have".into()),
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("name is longer than {MAX_NAME_CHARS} characters"));
    }
    Ok(name.into_owned())
}

/// Checks a channel name and returns it as it is stored: as typed, with
/// spaces at the ends dropped and runs of spaces made one. The reserved
/// signs are looked for as in [`validate_username`].
pub fn validate_channel_name(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("name is empty".into());
    }
    reserved_sign(raw)?;
    let name = Nickname::new()
        .enforce(raw)
        .map_err(|_| "name has characters that channel names cannot have")?;
    reserved_sign(&name)?;
    match channel_compare_form(&name) {
        Some(key) => reserved_sign(&key)?,
        None => return Err("name has characters that channel names cannot have".into()),
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("name is longer than {MAX_NAME_CHARS} characters"));
    }
    Ok(name.into_owned())
}

/// Names no new account or channel is given: they read as the server,
/// its staff or the app itself speaking. [`reserved_name`] compares
/// with them.
pub const RESERVED_NAMES: [&str; 12] = [
    "admin",
    "administrator",
    "owner",
    "moderator",
    "mod",
    "support",
    "staff",
    "system",
    "root",
    "hermod",
    "heimdall",
    "server",
];

/// Whether `name` is one of the [`RESERVED_NAMES`], for an account
/// (`channel` false) or a channel: in any letter case, compared as
/// names of that kind are compared (PRECIS), and also by what it looks
/// like, so that `Adm1n` or `admin` with a Cyrillic `a` is reserved
/// too. A server takes no new account or channel with such a name.
pub fn reserved_name(name: &str, channel: bool) -> bool {
    let (key, skeleton) = if channel {
        (channel_key(name), channel_skeleton(name))
    } else {
        (user_key(name), account_skeleton(name))
    };
    RESERVED_NAMES.iter().any(|reserved| {
        let reserved_skeleton = if channel {
            channel_skeleton(reserved)
        } else {
            account_skeleton(reserved)
        };
        key == *reserved || skeleton == reserved_skeleton
    })
}

/// The key account names are compared by: two names are the same account
/// when their keys are equal. For text that is no valid account name the
/// key is its lower case. Such text is never stored as a name, and a
/// valid name's key may equal it (the Kelvin sign's lower case is a
/// `k`), so it is for comparing only: two spellings taken as one
/// account at worst.
pub fn user_key(name: &str) -> String {
    let name = name.trim();
    match UsernameCaseMapped::new().enforce(name) {
        Ok(key) => key.into_owned(),
        Err(_) => name.to_lowercase(),
    }
}

/// A channel name as RFC 8266 compares nicknames: spaces tidied, lower
/// case, NFKC, repeated until it no longer changes.
fn channel_compare_form(name: &str) -> Option<String> {
    let profile = Nickname::new();
    stabilize(name, |s| {
        let s = profile.prepare(s)?;
        let s = profile.additional_mapping_rule(s)?;
        let s = profile.case_mapping_rule(s)?;
        profile.normalization_rule(s)
    })
    .ok()
    .map(|key| key.into_owned())
}

/// The key channel names are compared by, and that a public channel's room
/// comes from. As [`user_key`], with the channel name rules.
pub fn channel_key(name: &str) -> String {
    channel_compare_form(name).unwrap_or_else(|| name.trim().to_lowercase())
}

/// What a channel's name looks like: its skeleton, by the confusable
/// characters of Unicode Technical Standard #39. Two names with one
/// skeleton can be taken for each other, whatever their scripts and
/// letter case, so a server lets only one of them be a public channel
/// or be on its public list. Names that are the same by
/// [`channel_key`] are the same channel, which this does not decide.
///
/// The skeleton is taken of the name as it is written, so that a
/// capital I counts as the small l it looks like; then without letter
/// case, as names are compared; then once more, for what that brought
/// out. It is for comparing only, and is never shown.
pub fn channel_skeleton(name: &str) -> String {
    let seen: String = unicode_security::skeleton(name.trim()).collect();
    unicode_security::skeleton(&channel_key(&seen)).collect()
}

/// What an account's name looks like, as [`channel_skeleton`] says it
/// for a channel's: two account names with one skeleton can be taken
/// for each other, so a server gives a new account no name whose
/// skeleton one of its accounts has. Names that are the same by
/// [`user_key`] are the same account, which this does not decide.
pub fn account_skeleton(name: &str) -> String {
    let seen: String = unicode_security::skeleton(name.trim()).collect();
    unicode_security::skeleton(&user_key(&seen)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wide or small form of `@`, `#` or `&` becomes the sign itself
    /// when the name is put in normal form. A name is held to the rule
    /// for the reserved signs as it is stored, not only as it was
    /// typed: otherwise `kim\u{ff20}example.net` is stored as an
    /// account named `kim@example.net`, which reads as someone on
    /// another server.
    #[test]
    fn a_reserved_sign_in_a_wide_or_small_form_is_refused_like_the_sign() {
        for at in ['\u{ff20}', '\u{fe6b}'] {
            let name = format!("kim{at}example.net");
            assert!(validate_username(&name).is_err(), "{name:?}");
            assert!(validate_channel_name(&name).is_err(), "{name:?}");
        }
        for sign in ['\u{ff03}', '\u{fe5f}', '\u{ff06}', '\u{fe60}'] {
            let name = format!("{sign}General");
            assert!(validate_username(&name).is_err(), "{name:?}");
            assert!(validate_channel_name(&name).is_err(), "{name:?}");
            let name = format!("  {sign}General");
            assert!(validate_channel_name(&name).is_err(), "{name:?}");
        }
        // A name that is a path's `.` or `..` is refused, alone or
        // with spaces around it; a name that only holds dots is not.
        for name in [".", "..", " . ", " .. "] {
            assert!(validate_username(name).is_err(), "{name:?}");
            assert!(validate_channel_name(name).is_err(), "{name:?}");
        }
        for name in ["...", ".kim", "kim.", "a.b"] {
            assert!(validate_username(name).is_ok(), "{name:?}");
            assert!(validate_channel_name(name).is_ok(), "{name:?}");
        }
        // Whatever is taken comes back unchanged when it is checked
        // again, as servers and apps do with names they are sent.
        for name in ["Kim", "k\u{ff49}m", "a#b", "a&b"] {
            let stored = validate_username(name).unwrap();
            assert_eq!(validate_username(&stored).as_deref(), Ok(stored.as_str()));
        }
        for name in ["Book Club", "Caf\u{e9} \u{ff21}", "a#b", "a & b"] {
            let stored = validate_channel_name(name).unwrap();
            assert_eq!(
                validate_channel_name(&stored).as_deref(),
                Ok(stored.as_str())
            );
        }
    }

    #[test]
    fn names_that_look_alike_have_one_skeleton() {
        let help = channel_skeleton("Help");
        for (other, why) in [
            ("help", "letter case"),
            ("HELP", "letter case"),
            (" Help ", "spaces at the ends"),
            // Cyrillic En, Ie and Er for H, e and p.
            ("\u{41d}\u{435}l\u{440}", "a Cyrillic look-alike"),
            // One Cyrillic letter among Latin ones.
            ("H\u{435}lp", "mixed scripts"),
            ("He\u{4cf}p", "Cyrillic palochka for l"),
            // Greek capital Eta for H.
            ("\u{397}elp", "a Greek capital"),
            ("HeIp", "a capital I for a small l"),
            ("He1p", "the digit one for a small l"),
            ("\u{ff28}\u{ff45}\u{ff4c}\u{ff50}", "wide letters"),
        ] {
            assert_eq!(channel_skeleton(other), help, "{why}: {other}");
        }
        // Names that only share letters do not.
        for other in [
            "Helper",
            "Hello",
            "Yelp",
            "\u{41f}\u{43e}\u{43c}\u{43e}\u{449}\u{44c}",
        ] {
            assert_ne!(channel_skeleton(other), help, "{other}");
        }
        // Two spellings of one name have one skeleton.
        assert_eq!(channel_skeleton("\u{c5}sa"), channel_skeleton("A\u{30a}sa"));
        assert_eq!(
            channel_skeleton("Book  club"),
            channel_skeleton("book club")
        );
        // A zero for the letter O, and r and n for m.
        assert_eq!(channel_skeleton("L0bby"), channel_skeleton("Lobby"));
        assert_eq!(channel_skeleton("Corner"), channel_skeleton("Comer"));
        // Text that is no valid name still has one, and nothing panics.
        assert!(!channel_skeleton("@@\u{0}").is_empty());
        assert_eq!(channel_skeleton(""), "");
    }

    #[test]
    fn account_names_that_look_alike_have_one_skeleton() {
        let kim = account_skeleton("Kim");
        for (other, why) in [
            ("kim", "letter case"),
            ("KiM", "letter case"),
            // Cyrillic Ka for K.
            ("\u{41a}im", "a Cyrillic look-alike"),
            ("Kirn", "r and n for m"),
            ("K\u{456}m", "a Cyrillic i"),
            ("\u{ff2b}\u{ff49}\u{ff4d}", "wide letters"),
        ] {
            assert_eq!(account_skeleton(other), kim, "{why}: {other}");
        }
        for other in ["Kimi", "Tim", "Kam", "Kim2"] {
            assert_ne!(account_skeleton(other), kim, "{other}");
        }
        // A capital I is the small l it looks like, so KIM is not
        // Kim here. The two are one account by `user_key`.
        assert_ne!(account_skeleton("KIM"), kim);
        assert_eq!(account_skeleton("KIM"), account_skeleton("Klm"));
        assert_eq!(account_skeleton("AI"), account_skeleton("Al"));
        assert_eq!(account_skeleton("0laf"), account_skeleton("Olaf"));
        // Text that is no valid name still has one, and nothing panics.
        assert!(!account_skeleton("@@\u{0}").is_empty());
        assert_eq!(account_skeleton(""), "");
    }

    #[test]
    fn a_name_that_starts_with_a_dash_is_refused() {
        for name in ["-kim", " -kim", "\u{ff0d}kim", "--"] {
            assert!(validate_username(name).is_err(), "{name:?}");
            assert!(validate_channel_name(name).is_err(), "{name:?}");
        }
        assert_eq!(
            validate_channel_name("-General").unwrap_err(),
            "name cannot start with -"
        );
        for name in ["kim-lee", "a-"] {
            assert!(validate_username(name).is_ok(), "{name:?}");
            assert!(validate_channel_name(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn reserved_names_are_found_in_any_case_and_spelling() {
        for reserved in RESERVED_NAMES {
            assert!(reserved_name(reserved, false), "{reserved}");
            assert!(reserved_name(reserved, true), "{reserved}");
            let upper = reserved.to_uppercase();
            assert!(reserved_name(&upper, false), "{upper}");
            assert!(reserved_name(&upper, true), "{upper}");
        }
        // Wide letters, a Cyrillic a, a one for an l and a zero for
        // an o.
        for name in ["\u{ff21}dmin", "\u{430}dmin", "Heimda1l", "R00T", " Staff "] {
            assert!(reserved_name(name, false), "{name:?}");
            assert!(reserved_name(name, true), "{name:?}");
        }
        for name in ["Admins", "Kim", "Moderators", "Server room", "rootbeer"] {
            assert!(!reserved_name(name, false), "{name:?}");
            assert!(!reserved_name(name, true), "{name:?}");
        }
    }

    #[test]
    fn account_names() {
        assert_eq!(validate_username("  Kim ").unwrap(), "Kim");
        // The sign of a channel's address is not how a name starts.
        assert!(validate_username("#kim").is_err());
        assert!(validate_username("&kim").is_err());
        assert!(validate_username("k&im").is_ok());
        assert_eq!(
            validate_channel_name("&General").unwrap_err(),
            "name cannot start with &"
        );
        assert!(validate_channel_name("Salt & pepper").is_ok());
        assert!(validate_username("k#im").is_ok());
        assert_eq!(user_key("Kim"), "kim");
        assert_eq!(user_key(" KIM "), "kim");
        // Composed and decomposed spellings are one name.
        let composed = "\u{c5}sa";
        let decomposed = "A\u{30a}sa";
        assert_eq!(validate_username(decomposed).unwrap(), composed);
        assert_eq!(user_key(composed), user_key(decomposed));
        assert_eq!(user_key(composed), "\u{e5}sa");
        // Wide letters are the usual ones.
        assert_eq!(user_key("\u{ff2b}im"), "kim");
        // No spaces, no @, not empty, not too long, no control characters.
        assert!(validate_username("kim lee").is_err());
        assert!(validate_username("kim@example.org").is_err());
        assert!(validate_username("   ").is_err());
        assert!(validate_username(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
        assert!(validate_username("a\u{7}b").is_err());
        assert!(validate_username("kim.lee-2_x").is_ok());
        // Text that is no name still has a key, of its own.
        assert_eq!(user_key("Kim Lee"), "kim lee");
    }

    #[test]
    fn channel_names() {
        assert!(validate_channel_name("#General").is_err());
        assert!(validate_channel_name(" #General").is_err());
        assert_eq!(validate_channel_name("C# club").unwrap(), "C# club");
        assert_eq!(
            validate_channel_name("  Book   club ").unwrap(),
            "Book club"
        );
        assert_eq!(channel_key("Book   Club "), "book club");
        assert_eq!(channel_key("book club"), "book club");
        assert_eq!(channel_key("General"), channel_key(" general "));
        // Compatibility forms are the same channel: a ligature, wide letters.
        assert_eq!(channel_key("o\u{fb03}ce"), "office");
        assert_eq!(channel_key("\u{ff27}eneral"), "general");
        assert_ne!(channel_key("general"), channel_key("generals"));
        assert!(validate_channel_name("a@b").is_err());
        assert!(validate_channel_name(" ").is_err());
        assert!(validate_channel_name("a\u{7}b").is_err());
        assert!(validate_channel_name(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
    }
}
