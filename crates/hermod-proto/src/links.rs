//! Shareable links. The outer host serves a static page. It says nothing
//! about the account or channel named inside the fragment.
use crate::{ChannelLink, ContactLink, InviteLink};
use url::Url;

fn secure(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
}

/// Only these three types have a web representation. Login stays app-only.
fn share(app: String, web: Option<&str>, field: &str) -> String {
    let Some(mut page) = web
        .and_then(|w| Url::parse(w).ok())
        .filter(|u| secure(u) && u.path() == "/" && u.fragment().is_none())
    else {
        return app;
    };
    let inner = app.strip_prefix("hermod://").expect("Hermod link");
    let fragment = match inner.split_once('#') {
        None => inner.to_owned(),
        Some((path, secret)) => {
            let join = if path.contains('?') { '&' } else { '?' };
            format!("{path}{join}{field}={secret}")
        }
    };
    page.set_path("/open");
    page.set_fragment(Some(&fragment));
    page.into()
}

impl InviteLink {
    /// The link to share, using a web page when available.
    pub fn share(&self, web: Option<&str>) -> String {
        share(self.to_string(), web, "")
    }
}
impl ChannelLink {
    /// The link to share. Display still provides the app-only choice.
    pub fn share(&self, web: Option<&str>) -> String {
        share(self.to_string(), web, "k")
    }
}
impl ContactLink {
    /// The link to share, using a web page when available.
    pub fn share(&self, web: Option<&str>) -> String {
        share(self.to_string(), web, "t")
    }
}

/// Recover the app form locally. In particular, never pass an arbitrary
/// fragment through as an app command. Each type still checks its values.
pub(crate) fn read(text: &str) -> Option<Url> {
    let text = text.trim();
    let outer = Url::parse(text).ok()?;
    if outer.scheme() == "hermod" {
        return Some(outer);
    }
    if !secure(&outer) || outer.path() != "/open" || text.contains(['\\', '\r', '\n', '\t']) {
        return None;
    }
    let raw = outer.fragment()?;
    if raw.contains('#') {
        return None;
    }
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    let parts: Vec<_> = path.split('/').collect();
    let allowed: &[&str] = match parts.as_slice() {
        ["invite"] => &["domain", "server", "code"],
        ["contact", _, _] => &["t"],
        ["channel" | "local-channel", _, _] => &["by", "guest", "listen", "k"],
        _ => return None,
    };
    let mut url = Url::parse(&format!("hermod://{path}")).ok()?;
    let mut seen = std::collections::HashSet::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let name = name.as_ref();
        if !allowed.contains(&name)
            || !seen.insert(name.to_owned())
            || value.is_empty()
            || value.contains(char::is_control)
            || value.contains('\u{fffd}')
        {
            return None;
        }
        match name {
            "k" | "t" => {
                if !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                {
                    return None;
                }
                url.set_fragment(Some(&value));
            }
            "by" if crate::typed_address(&value).is_err() || !value.contains('@') => return None,
            _ => {
                url.query_pairs_mut().append_pair(name, &value);
            }
        }
    }
    if (seen.contains("guest") || seen.contains("listen"))
        && !url.fragment().is_some_and(|s| s.contains('.'))
    {
        return None;
    }
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_only_the_fragment_and_keep_app_fallback() {
        let web = Some("https://example.net");
        let invite = InviteLink {
            domain: "example.org".into(),
            server: Some("wss://example.org/ws".into()),
            code: "abcdefghijklmnop".into(),
        };
        let contact = ContactLink {
            domain: "example.org".into(),
            name: "kim".into(),
            ticket: crate::JoinTicket::random(),
        };
        let private = ChannelLink {
            pin: Some(crate::moderation::RosterPin {
                origin: "room".into(),
                index: 7,
                hash: vec![4; 32],
            }),
            ticket: Some(crate::JoinTicket::random()),
            key: Some([1; 32]),
            local: true,
            guest: Some(120),
            listener: true,
            domain: "example.org".into(),
            name: "Book #1 / café & tea".into(),
            maker: Some("kim@example.org".into()),
        };
        assert_eq!(invite.share(web).parse::<InviteLink>().unwrap(), invite);
        assert_eq!(contact.share(web).parse::<ContactLink>().unwrap(), contact);
        assert_eq!(private.share(web).parse::<ChannelLink>().unwrap(), private);
        for text in [invite.share(web), contact.share(web), private.share(web)] {
            let url = Url::parse(&text).unwrap();
            assert_eq!(&url[..url::Position::AfterPath], "https://example.net/open");
            assert!(url.query().is_none());
            assert_eq!(text.matches('#').count(), 1);
        }
        for base in [
            None,
            Some("http://example.net"),
            Some("https://kim@example.net"),
            Some("https://example.org/?query"),
        ] {
            assert!(private.share(base) == private.to_string());
        }
    }

    #[test]
    fn web_address_is_not_the_destination() {
        let link: ChannelLink =
            "https://example.net/open#channel/example.org/Book%20club?by=kim%40example.org"
                .parse()
                .unwrap();
        assert_eq!(link.domain, "example.org");
        assert_eq!(link.name, "Book club");
        assert_eq!(link.maker.as_deref(), Some("kim@example.org"));
    }

    #[test]
    fn reject_ambiguous_or_unsupported_links() {
        for bad in [
            "http://example.net/open#channel/example.org/Test",
            "https://example.net/other#channel/example.org/Test",
            "https://example.net/open?q=x#channel/example.org/Test",
            "https://kim@example.net/open#channel/example.org/Test",
            "https://example.net/open#login?token=x",
            "https://example.net/open#channel/example.org/Test?by=bad",
            "https://example.net/open#channel/example.org/a%0ab",
            "https://example.net/open#channel/example.org/%ff",
            "https://example.net/open#channel/example.org/a?listen=1",
            "https://example.net/open#channel/example.org/a?k=bad",
            "https://example.net/open#channel/example.org/a#extra",
            "https://example.net/open#contact/example.org/kim?t=short",
            "https://example.net/open#invite?domain=example.org&domain=example.net&code=abcdefghijklmnop",
            "https://example.net/open#invite?domain=example.org&code=abcdefghijklmnop&redirect=x",
            "https://example.net/open#login@channel/example.org/Test",
        ] {
            assert!(bad.parse::<InviteLink>().is_err());
            assert!(bad.parse::<ContactLink>().is_err());
            assert!(bad.parse::<ChannelLink>().is_err());
        }
    }
}
