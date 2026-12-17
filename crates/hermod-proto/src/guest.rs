//! A guest device binds the signed terms to its own accepted group
//! change. The encrypted copy is usable in the destination room even
//! when the invitation was issued before a move.

use crate::{
    GUEST_ACCEPT_SKEW, JoinAccept, JoinNote,
    binding::{Admission, Channel, Operation},
    control::Authority,
    moderation::{ChannelState, SignedRoster, first_link},
    proposed::{Cause, SEALED_JOIN_NOTE},
    record::{Digest, Signed, Statement, private::Sealed},
    restart::{Basis, Head},
    same_address,
};
use serde::{Deserialize, Serialize};

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("GuestLink(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub channel: Channel,
    pub place: Admission,
    pub head: Digest,
    pub terms: Digest,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub sealed: Vec<u8>,
}
impl Sealed for Link {}
impl Statement for Link {
    const PURPOSE: &'static str = "guest admission";
}

impl Link {
    /// A commitment only. The recipient must check all three signatures.
    pub fn terms(note: &JoinNote) -> Option<Digest> {
        let ticket = note.ticket.as_ref()?;
        let accept = note.accept.as_ref()?;
        (accept.is_guest() && ticket.fits(accept)).then(|| {
            Digest::of(
                "guest pass terms",
                &[&ticket.signature, &accept.signature, &accept.proof],
            )
        })
    }
}

impl Signed<Link> {
    /// Check on intake, before pinning this link with the occupied leaf.
    pub fn for_head(&self, signed: &Signed<Head>, h: &Head) -> Option<Link> {
        let link = self.open(&h.actor.device_key)?;
        (signed.open(&h.actor.device_key).as_ref() == Some(h)
            && matches!(
                h.attempt.operation,
                Operation::Join | Operation::Create | Operation::StartOver
            )
            && link.head == signed.digest()
            && link.channel == h.channel
            && link.place == h.actor
            && link.place.group == h.attempt.group
            && link.sealed.len() == SEALED_JOIN_NOTE)
            .then_some(link)
    }
}

/// Independent inputs from verified history at the action. Require the
/// actual admission head, original room and pinned authority. Supply
/// no effective acceptance on a gap, rejoin, renewal, conflicting
/// entitlement or signed keep. A replay uses the action's history.
pub struct History<'a> {
    pub place: &'a Admission,
    pub head: Digest,
    pub room_at_issue: &'a str,
    pub authority: &'a Authority,
    pub roster: &'a SignedRoster,
    /// For a non-staff inviter only, from verified membership and
    /// permission to invite at the original admission.
    pub member_issuer: Option<&'a Admission>,
    pub current: &'a ChannelState,
    pub effective: Option<&'a JoinAccept>,
}

impl History<'_> {
    /// Verify both the admission and its continuing restriction. The
    /// host uses the original records. Members open the sealed copy.
    pub fn matches(&self, signed: &Signed<Link>, note: &JoinNote) -> bool {
        let Some(link) = signed.open(&self.place.device_key) else {
            return false;
        };
        let (Some(ticket), Some(accept), Some(staff)) =
            (&note.ticket, &note.accept, self.roster.read())
        else {
            return false;
        };
        let channel = &self.authority.channel;
        let issuer = staff
            .admins
            .iter()
            .find(|a| same_address(&a.address, &ticket.by))
            .map(|a| a.key.as_slice())
            .or_else(|| {
                self.member_issuer
                    .filter(|a| {
                        a.group.room == self.room_at_issue
                            && same_address(&a.account.address, &ticket.by)
                    })
                    .map(|a| a.account.identity.as_slice())
            });
        let Some(issuer) = issuer else { return false };
        let account = &self.place.account;
        let Some(current) = self.current.admins_at(None, &channel.host, true) else {
            return false;
        };
        let policy = self.current.rules_for(&self.place.group.room, None);
        self.authority.private
            && link.channel == *channel
            && link.place == *self.place
            && link.head == self.head
            && link.sealed.len() == SEALED_JOIN_NOTE
            && Link::terms(note) == Some(link.terms)
            && self.effective == Some(accept)
            && Digest(self.roster.hash()) == self.authority.roster
            && first_link(&staff.origin) == channel.origin_hash
            && crate::control::valid_owners(&staff.admins, &channel.host, true)
            && first_link(&current.roster.origin) == channel.origin_hash
            && current.roster.level_of(&account.address).is_none()
            && (self.current.policy.is_none() || policy.is_some())
            && policy.is_none_or(|p| p.private && !p.keeps(&account.address, accept.at))
            && Basis::invitation(self.room_at_issue, account, issuer, ticket, accept).is_some()
    }
}

impl Cause {
    /// No server timestamp. Only this stronger proof permits checking
    /// past the upper limit on JoinAccept::ended.
    pub fn covers_guest(&self, history: &History<'_>, note: &JoinNote, now: u64) -> bool {
        matches!(self, Self::GuestEnded { admission, authority }
            if authority == history.authority
                && history.matches(admission, note)
                && note.accept.as_ref().is_some_and(|a| a.until() <= now.saturating_add(GUEST_ACCEPT_SKEW)))
    }
}
