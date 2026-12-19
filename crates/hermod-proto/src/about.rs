//! What a server says about itself, so people can tell what it is before
//! they join: its description, the languages its community uses, where
//! it is run from, how to reach its staff, its own pages, and, when its
//! Owners choose, the servers it blocks and how many people use it.
//!
//! The server publishes [`About`] in its discovery document
//! (`https://DOMAIN/.well-known/hermod`), beside `name`, `signups` and
//! `server` (its software and version), so the apps can show it as text
//! before anyone signs up. None of it is about any one person: the
//! numbers are counts, and the contact is one the Owners chose to give.

use serde::{Deserialize, Serialize};

/// Longest description, in characters.
pub const MAX_DESCRIPTION: usize = 300;
/// Longest location, in characters.
pub const MAX_LOCATION: usize = 120;
/// Most languages a server lists.
pub const MAX_LANGUAGES: usize = 20;
/// Longest reason given for blocking a server, in characters.
pub const MAX_BLOCK_REASON: usize = 200;
/// Longest contact email address, in characters.
pub const MAX_CONTACT_EMAIL: usize = 254;

/// The server information in a discovery document. Every field may be
/// missing; an app shows what is there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    /// A sentence or two about the server, plain text, one paragraph, at
    /// most [`MAX_DESCRIPTION`] characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The languages the community uses, as ISO 639-1 codes such as
    /// `en`, in the Owners' order. [`language_name`] gives their names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<String>,
    /// Where the server is run from, which says whose laws apply, such as
    /// "Run from Germany". Free text, one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// How to reach the server's staff, if the Owners give a way. Without
    /// one, reporting to staff from the apps is the way.
    #[serde(default, skip_serializing_if = "Contact::is_empty")]
    pub contact: Contact,
    /// The addresses of the server's own pages about itself.
    #[serde(default, skip_serializing_if = "Pages::is_empty")]
    pub pages: Pages,
    /// The servers this one refuses to talk to, with a reason where one
    /// was given: present only when the Owners publish the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<Vec<Blocked>>,
    /// How many people use the server: present only when the Owners
    /// publish it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numbers: Option<Numbers>,
}

/// How to reach a server's staff. Both are optional, and none is the
/// default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// An email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The full address of a staff account people can message in the
    /// app, such as `kim@example.org`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

impl Contact {
    pub fn is_empty(&self) -> bool {
        self.email.is_none() && self.account.is_none()
    }
}

/// Addresses of a server's pages about itself, each absent when the
/// server has none (no web pages, or the Owners wrote none).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pages {
    /// The about page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
    /// What the server can and cannot see, made from its settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_see: Option<String>,
    /// The Owners' terms of service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms: Option<String>,
    /// The Owners' privacy policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_policy: Option<String>,
}

impl Pages {
    pub fn is_empty(&self) -> bool {
        self == &Pages::default()
    }
}

/// A server this one blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Counts of the server's own accounts. Never anything about one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Numbers {
    /// Accounts on the server.
    pub accounts: u64,
    /// Accounts that connected in the last 30 days.
    pub active_month: u64,
}

/// One line of plain text: whitespace runs become one space, at most
/// `most` characters, no control characters. Empty means none.
fn one_line(typed: &str, most: usize, what: &str) -> Result<Option<String>, String> {
    let text = typed.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().count() > most {
        return Err(format!("{what} can be at most {most} characters"));
    }
    if text.chars().any(char::is_control) {
        return Err(format!("{what} cannot hold control characters"));
    }
    Ok(Some(text))
}

/// A server's description as typed, made one paragraph: none when empty.
pub fn description(typed: &str) -> Result<Option<String>, String> {
    one_line(typed, MAX_DESCRIPTION, "a server's description")
}

/// Where a server is run from, as typed: none when empty.
pub fn location(typed: &str) -> Result<Option<String>, String> {
    one_line(typed, MAX_LOCATION, "a server's location")
}

/// A reason for blocking a server, as typed: none when empty.
pub fn block_reason(typed: &str) -> Result<Option<String>, String> {
    one_line(typed, MAX_BLOCK_REASON, "a reason")
}

/// The ISO 639-1 code for a language typed as its code (`de`) or its
/// English name (`German`), in any case.
pub fn language(typed: &str) -> Result<String, String> {
    let typed = typed.trim();
    let found = if typed.len() == 2 {
        isolang::Language::from_639_1(&typed.to_ascii_lowercase())
    } else {
        isolang::Language::from_name_lowercase(&typed.to_lowercase())
    };
    found
        .and_then(|l| l.to_639_1())
        .map(str::to_string)
        .ok_or_else(|| {
            format!("{typed} is not a language with a two-letter code, such as en or German")
        })
}

/// The English name of the language with ISO 639-1 code `code`.
pub fn language_name(code: &str) -> Option<&'static str> {
    isolang::Language::from_639_1(code).map(|l| l.to_name())
}

/// A list of languages as typed, separated by commas: their codes, each
/// once, in the order given.
pub fn languages(typed: &str) -> Result<Vec<String>, String> {
    let mut codes: Vec<String> = Vec::new();
    for part in typed.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let code = language(part)?;
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.len() > MAX_LANGUAGES {
        return Err(format!(
            "a server can list at most {MAX_LANGUAGES} languages"
        ));
    }
    Ok(codes)
}

/// A contact email address as typed: one address, `name@domain`, none
/// when empty. Only its form is checked.
pub fn contact_email(typed: &str) -> Result<Option<String>, String> {
    let email = typed.trim();
    if email.is_empty() {
        return Ok(None);
    }
    let fine = email.chars().count() <= MAX_CONTACT_EMAIL
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'));
    if fine {
        Ok(Some(email.to_string()))
    } else {
        Err(format!(
            "{email} is not an email address, such as staff@example.org"
        ))
    }
}

impl About {
    /// Whether every field is one the server could send; if not, which
    /// is not.
    pub fn check(&self) -> Result<(), String> {
        if let Some(d) = &self.description
            && description(d)?.as_ref() != Some(d)
        {
            return Err("a server's description is one paragraph, trimmed".into());
        }
        if let Some(l) = &self.location
            && location(l)?.as_ref() != Some(l)
        {
            return Err("a server's location is one line, trimmed".into());
        }
        if self.languages.len() > MAX_LANGUAGES {
            return Err(format!(
                "a server can list at most {MAX_LANGUAGES} languages"
            ));
        }
        for code in &self.languages {
            if language_name(code).is_none() {
                return Err(format!("{code} is not an ISO 639-1 language code"));
            }
        }
        if let Some(email) = &self.contact.email {
            contact_email(email)?;
        }
        for b in self.blocked.iter().flatten() {
            if let Some(r) = &b.reason
                && block_reason(r)?.as_ref() != Some(r)
            {
                return Err("a reason is one line, trimmed".into());
            }
        }
        Ok(())
    }

    /// The languages by name, in order, such as "English, German".
    pub fn language_names(&self) -> String {
        self.languages
            .iter()
            .map(|code| language_name(code).unwrap_or(code))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> About {
        About {
            description: Some("A server for the Kim family and friends.".into()),
            languages: vec!["en".into(), "de".into()],
            location: Some("Run from Germany".into()),
            contact: Contact {
                email: Some("staff@example.org".into()),
                account: Some("kim@example.org".into()),
            },
            pages: Pages {
                about: Some("https://example.org/about".into()),
                can_see: Some("https://example.org/about/privacy".into()),
                terms: Some("https://example.org/about/terms".into()),
                privacy_policy: None,
            },
            blocked: Some(vec![Blocked {
                domain: "bad.example".into(),
                reason: Some("Spam".into()),
            }]),
            numbers: Some(Numbers {
                accounts: 12,
                active_month: 5,
            }),
        }
    }

    #[test]
    fn about_round_trips_and_leaves_out_what_is_not_there() {
        let about = full();
        let json = serde_json::to_value(&about).unwrap();
        assert_eq!(json["languages"], serde_json::json!(["en", "de"]));
        assert_eq!(json["blocked"][0]["reason"], "Spam");
        assert_eq!(json["numbers"]["active_month"], 5);
        assert!(json["pages"].get("privacy_policy").is_none());
        let back: About = serde_json::from_value(json).unwrap();
        assert_eq!(back, about);
        assert!(back.check().is_ok());

        let empty = serde_json::to_value(About::default()).unwrap();
        assert_eq!(empty, serde_json::json!({}));
        let back: About = serde_json::from_str("{}").unwrap();
        assert_eq!(back, About::default());
    }

    #[test]
    fn about_is_read_from_a_whole_discovery_document() {
        #[derive(Deserialize)]
        struct Doc {
            name: Option<String>,
            #[serde(flatten)]
            about: About,
        }
        let doc: Doc = serde_json::from_value(serde_json::json!({
            "domain": "example.org",
            "name": "Example Talk",
            "description": "Hello",
            "languages": ["en"],
            "signups": "open",
        }))
        .unwrap();
        assert_eq!(doc.name.as_deref(), Some("Example Talk"));
        assert_eq!(doc.about.description.as_deref(), Some("Hello"));
        assert_eq!(doc.about.language_names(), "English");
    }

    #[test]
    fn languages_by_code_or_name() {
        assert_eq!(languages("en, German ,EN").unwrap(), vec!["en", "de"]);
        assert_eq!(language("french").unwrap(), "fr");
        assert!(language("xx").is_err());
        assert!(language("Klingonese").is_err());
        assert_eq!(language_name("es"), Some("Spanish"));
        let many = vec!["en"; MAX_LANGUAGES + 1].join(",");
        assert_eq!(languages(&many).unwrap().len(), 1);
    }

    #[test]
    fn descriptions_and_locations_are_one_trimmed_line() {
        assert_eq!(
            description("  Hello\n there ").unwrap().as_deref(),
            Some("Hello there")
        );
        assert_eq!(description("   ").unwrap(), None);
        assert!(description(&"a".repeat(MAX_DESCRIPTION)).is_ok());
        assert!(description(&"a".repeat(MAX_DESCRIPTION + 1)).is_err());
        assert!(location(&"a".repeat(MAX_LOCATION + 1)).is_err());
        let mut about = full();
        about.description = Some(" untrimmed".into());
        assert!(about.check().is_err());
    }

    #[test]
    fn contact_emails_are_checked_for_form() {
        assert_eq!(
            contact_email(" staff@example.org ").unwrap().as_deref(),
            Some("staff@example.org")
        );
        assert_eq!(contact_email("").unwrap(), None);
        assert!(contact_email("staff").is_err());
        assert!(contact_email("staff@localhost").is_err());
        assert!(contact_email("a b@example.org").is_err());
    }
}
