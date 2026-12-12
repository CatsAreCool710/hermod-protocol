//! How people, channels and servers are written.
//!
//! * A person is `kim@example.org`. Where one is typed, a leading `@` is
//!   taken too (`@kim@example.org`); it is never written back.
//! * A channel is `#General@example.org`: its name, with the server that
//!   hosts it. Where one is typed, a bare `General` or `#General` means
//!   the one on the person's own server.
//! * A whole server, in a ban, is `@example.org`.
//!
//! The sign in front says which is meant, so a channel's address is
//! never taken for a person's.

use crate::split_address;

/// What a channel's address starts with.
pub const CHANNEL_SIGN: char = '#';

/// A channel's address as it is written everywhere:
/// `#General@example.org`.
pub fn channel_address(name: &str, domain: &str) -> String {
    format!("{CHANNEL_SIGN}{}@{}", name.trim(), domain.trim())
}

/// Whether `text` is written as a channel's address is, with the sign
/// in front.
pub fn is_channel_address(text: &str) -> bool {
    text.trim_start().starts_with(CHANNEL_SIGN)
}

/// Splits a channel's whole address, `#Name@domain`, into its name and
/// domain. Nothing else is one: not a bare name, and not `Name@domain`
/// without the sign.
pub fn split_channel(address: &str) -> Option<(&str, &str)> {
    let rest = address.strip_prefix(CHANNEL_SIGN)?;
    match rest.rsplit_once('@') {
        Some((name, domain))
            if !name.is_empty()
                && !domain.is_empty()
                && name.trim() == name
                && domain.trim() == domain =>
        {
            Some((name, domain))
        }
        _ => None,
    }
}

/// Reads a channel where a person typed one: `#General@example.org`, or
/// `#General` or `General` for one on their own server. Gives the name
/// and, if one was typed, the domain; or says what is wrong, in words
/// for the person.
///
/// `General@example.org` without the sign is refused, because that is
/// how a person's address is written.
pub fn typed_channel(typed: &str) -> Result<(&str, Option<&str>), String> {
    let typed = typed.trim();
    if let Some(rest) = typed.strip_prefix(CHANNEL_SIGN) {
        return Ok(match rest.rsplit_once('@') {
            Some((name, domain)) if !domain.trim().is_empty() => (name.trim(), Some(domain.trim())),
            _ => (rest.trim(), None),
        });
    }
    if typed.starts_with('@') {
        return Err(format!(
            "{typed} is not a channel. A channel's address looks like #General@example.org."
        ));
    }
    if typed.contains('@') {
        return Err(format!(
            "A channel's address starts with #. If you mean the channel, type #{typed}."
        ));
    }
    Ok((typed, None))
}

/// Reads a person where one is typed: `kim@example.org`, the same with
/// `@` in front, or `kim` for one on the typist's own server. Gives the
/// name and, if one was typed, the domain; or says what is wrong, in
/// words for the person.
///
/// Only a whole address takes the `@` in front: `@example.org` alone is
/// how a whole server is written, and is left as it is.
pub fn typed_person(typed: &str) -> Result<(&str, Option<&str>), String> {
    let typed = typed.trim();
    if typed.starts_with(CHANNEL_SIGN) {
        return Err(format!(
            "{typed} is a channel, not a person. A person's address looks like kim@example.org."
        ));
    }
    Ok(split_address(without_sign(typed)))
}

/// A person's whole address without the `@` that may be in front.
fn without_sign(typed: &str) -> &str {
    match typed.strip_prefix('@') {
        Some(rest) if rest.contains('@') => rest.trim_start(),
        _ => typed,
    }
}

/// A person's address as typed, without the `@` that may be in front,
/// or what is wrong with it. See [`typed_person`].
pub fn typed_address(typed: &str) -> Result<&str, String> {
    typed_person(typed)?;
    Ok(without_sign(typed.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_channels_address_has_the_sign_its_name_and_its_server() {
        assert_eq!(
            channel_address("General", "example.org"),
            "#General@example.org"
        );
        assert_eq!(
            split_channel("#General@example.org"),
            Some(("General", "example.org"))
        );
        // A name with spaces, and one whose server has a port.
        assert_eq!(
            split_channel("#Book club@example.org:8443"),
            Some(("Book club", "example.org:8443"))
        );
        for not_one in [
            "General@example.org",
            "#General",
            "General",
            "#@example.org",
            "#General@",
            "@example.org",
            "kim@example.org",
            " #General@example.org",
            "#General @example.org",
            "",
        ] {
            assert_eq!(split_channel(not_one), None, "{not_one}");
        }
        assert!(is_channel_address("#General@example.org"));
        assert!(!is_channel_address("kim@example.org"));
    }

    #[test]
    fn a_channel_is_typed_with_the_sign_or_as_a_bare_name() {
        assert_eq!(
            typed_channel(" #General@Example.org "),
            Ok(("General", Some("Example.org")))
        );
        assert_eq!(typed_channel("#General"), Ok(("General", None)));
        assert_eq!(typed_channel("General"), Ok(("General", None)));
        assert_eq!(typed_channel("Book club"), Ok(("Book club", None)));
        // Without the sign it reads as a person's address, so it is
        // refused, and the answer says what to type.
        assert_eq!(
            typed_channel("General@example.org").unwrap_err(),
            "A channel's address starts with #. If you mean the channel, type #General@example.org."
        );
        // A person or a whole server, where a channel is asked for.
        assert_eq!(
            typed_channel("@kim@example.net").unwrap_err(),
            "@kim@example.net is not a channel. A channel's address looks like #General@example.org."
        );
        assert!(typed_channel("@example.net").is_err());
    }

    #[test]
    fn a_person_is_typed_with_or_without_the_sign_in_front() {
        assert_eq!(typed_person("kim"), Ok(("kim", None)));
        assert_eq!(
            typed_person(" kim@example.net "),
            Ok(("kim", Some("example.net")))
        );
        assert_eq!(
            typed_person("@kim@example.net"),
            Ok(("kim", Some("example.net")))
        );
        // A whole server is not a person with a sign in front.
        assert_eq!(typed_person("@example.net"), Ok(("", Some("example.net"))));
        assert_eq!(typed_address("@example.net"), Ok("@example.net"));
        assert_eq!(typed_address(" @kim@example.net "), Ok("kim@example.net"));
        assert_eq!(typed_address("kim"), Ok("kim"));
        // A channel, where a person is asked for.
        let refused = "#General@example.org is a channel, not a person. A person's address looks like kim@example.org.";
        assert_eq!(typed_person("#General@example.org").unwrap_err(), refused);
        assert_eq!(typed_address("#General@example.org").unwrap_err(), refused);
        assert!(typed_person("#General").is_err());
    }
}
