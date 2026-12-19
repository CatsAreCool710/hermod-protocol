//! Ask about exactly one outstanding restart decision. The accepted
//! ticket is existing admission evidence. Neither the lookup nor the
//! delivery authorizes a restart, a grant or succession.
use super::*;
use crate::{
    JoinNote,
    binding::{Binding, CHALLENGE_SECONDS},
    due::{ActionKind, SignedChannelAction},
};

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub enum Review {
    /// The Owner checks the proposed starter before approval.
    #[debug("Approval(<redacted>)")]
    Approval { start: Digest },
    /// Check the accepted starter before requesting the room key.
    #[debug("Starter(<redacted>)")]
    Starter { receipt: Digest },
    /// A current member checks a returning device before either grant.
    #[debug("Recipient(<redacted>)")]
    Recipient { receipt: Digest, request: Digest },
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Scope(<redacted>)")]
pub struct Scope {
    pub channel: Channel,
    pub previous: Group,
    pub frozen: Digest,
    pub attempt: Attempt,
    pub place: Digest,
    pub review: Review,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Lookup(<redacted>)")]
pub struct Lookup {
    pub scope: Scope,
    pub session: Id,
    pub nonce: Id,
    pub issued: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub hpke: [u8; 32],
}
impl Sealed for Lookup {}
impl Statement for Lookup {
    const PURPOSE: &'static str = "review continuing private admission";
}

impl Signed<Lookup> {
    pub fn lookup(&self, b: &Binding, now: i64) -> Option<Lookup> {
        let c = &b.challenge;
        let l = self.open(&b.membership.cert.key)?;
        let s = &l.scope;
        let a = &s.attempt;
        let dest = matches!(s.review, Review::Recipient { .. });
        (l.issued <= now.saturating_add(crate::CLOCK_SKEW_SECONDS)
            && now
                < l.issued
                    .saturating_add(CHALLENGE_SECONDS)
                    .saturating_add(crate::CLOCK_SKEW_SECONDS)
            && now < c.expires
            && l.nonce == c.nonce
            && l.session == c.session
            && c.hub == s.channel.host
            && s.previous.valid()
            && a.group.valid()
            && s.previous.room != a.group.room
            && a.operation == Operation::StartOver
            && a.base == 0
            && s.previous.generation.checked_add(1) == Some(a.group.generation)
            && c.room
                == (if dest {
                    &a.group.room
                } else {
                    &s.previous.room
                })
                .as_str()
            && l.hpke != [0; 32]
            && l.hpke != b.membership_key
            && l.hpke != c.account.identity
            && l.hpke.as_slice() != b.membership.cert.key)
            .then_some(l)
    }
    pub fn info(&self) -> Vec<u8> {
        crate::keys::signed("private admission delivery", &[&self.digest().0])
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Delivery(<redacted>)")]
pub struct Delivery {
    pub request: Digest,
    pub ciphertext: Digest,
}
impl Sealed for Delivery {}
impl Statement for Delivery {
    const PURPOSE: &'static str = "private admission response";
}
impl Delivery {
    pub fn new(request: &Signed<Lookup>, bytes: &[u8]) -> Self {
        Self {
            request: request.digest(),
            ciphertext: Digest::of("sealed continuing admission", &[bytes]),
        }
    }
}

/// Only facts already provided to the host when the account joined.
/// No link secret or new attestation. A later signed keep is checked
/// against the reviewer's independently pinned staff at that action.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Admission(<redacted>)")]
pub struct Invitation {
    pub room: String,
    pub note: JoinNote,
    pub keep: Option<SignedChannelAction>,
}

impl Invitation {
    /// Supply an independently known original room and issuer, including
    /// authority to invite then. Check control continuity and any later
    /// disqualification before using the result.
    pub fn matches(
        &self,
        scope: &Scope,
        expected: &Place,
        origin: &str,
        issuer: &[u8],
        now: i64,
        kept: impl FnOnce(Option<&SignedChannelAction>) -> bool,
    ) -> bool {
        let (Some(ticket), Some(accept)) = (&self.note.ticket, &self.note.accept) else {
            return false;
        };
        let Basis::Invitation { proof } = expected.basis else {
            return false;
        };
        if !expected.authority.private
            || expected.authority.channel != scope.channel
            || expected.authority.revision != scope.attempt.control_revision
            || proof != scope.place
            || self.note.to_bytes().len() > crate::MAX_JOIN_NOTE
            || self.room != origin
            || Basis::invitation(origin, &expected.account, issuer, ticket, accept).as_ref()
                != Some(&expected.basis)
            || (accept.listener && !expected.listener)
        {
            return false;
        }
        match (accept.is_guest(), expected.guest_until) {
            (false, None) => self.keep.is_none(),
            (true, Some(end)) => {
                self.keep.is_none() && end > now && i64::try_from(accept.until()) == Ok(end)
            }
            (true, None) => {
                if let Some(k) = &self.keep
                    && !k.open(&k.action.room).is_some_and(|a| {
                        a.kind == ActionKind::KeepGuest
                            && crate::same_address(&a.account, &expected.account.address)
                            && a.at.saturating_add(crate::GUEST_ACCEPT_SKEW) >= accept.at
                    })
                {
                    return false;
                }
                kept(self.keep.as_ref())
            }
            _ => false,
        }
    }
}
