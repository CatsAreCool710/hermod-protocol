//! Two signatures that can be shown after a private succession. Neither
//! the designation nor its acceptance goes into a member's proof.
use super::*;

pub mod delivery;
pub mod replay;

/// Only an executed transfer on final closure in good standing. This
/// never authorizes a handoff, a promotion or an appointment on its own.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ConditionalTransfer(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ConditionalTransfer {
    pub from: Assignment,
    pub to: Account,
    pub authority: Authority,
    pub offer: Digest,
    /// Digest of the independently verified non-guest invitation.
    pub place: Digest,
}
impl Sealed for ConditionalTransfer {}
impl Statement for ConditionalTransfer {
    const PURPOSE: &'static str = "private succession on final closure in good standing";
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Countersignature(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Countersignature {
    pub transfer: Digest,
    pub accepted: Authority,
    pub reply: Digest,
}
impl Sealed for Countersignature {}
impl Statement for Countersignature {
    const PURPOSE: &'static str = "accept private succession on final closure in good standing";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Signature {
    Offer { signed: Signed<ConditionalTransfer> },
    Acceptance { signed: Signed<Countersignature> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Joint {
    pub transfer: Signed<ConditionalTransfer>,
    pub acceptance: Signed<Countersignature>,
}

impl ConditionalTransfer {
    /// Supply the actual current assignment and head on submission.
    pub fn for_offer(
        offer: &Signed<OwnerChange>,
        assignment: &Assignment,
        head: &Authority,
        member: CurrentMember<'_>,
        place: Digest,
    ) -> Option<Self> {
        let statement = offer.decision(&assignment.owner, head, assignment)?;
        let Change::SuccessorOffer { candidate } = statement.change else {
            return None;
        };
        (head.private && head.eligible(&candidate, Some(member)) && place.0 != [0; 32]).then(|| {
            Self {
                from: assignment.clone(),
                to: candidate,
                authority: head.clone(),
                offer: offer.digest(),
                place,
            }
        })
    }
}

impl Signed<ConditionalTransfer> {
    pub fn matches_offer(
        &self,
        offer: &Signed<OwnerChange>,
        assignment: &Assignment,
        head: &Authority,
        member: CurrentMember<'_>,
        place: Digest,
    ) -> bool {
        ConditionalTransfer::for_offer(offer, assignment, head, member, place)
            .is_some_and(|expected| self.open(&assignment.owner.identity) == Some(expected))
    }

    /// Check both private records before signing or accepting the
    /// independently replayable receipt. Only the offer must already
    /// exist when the outgoing Owner signs.
    pub fn countersignature(
        &self,
        consent: &Consent,
        assignment: &Assignment,
        accepted: &Authority,
        member: CurrentMember<'_>,
        place: Digest,
    ) -> Option<Countersignature> {
        let candidate = member.account;
        let offered = consent.offer.open(&assignment.owner.identity)?.authority;
        if !self.matches_offer(&consent.offer, assignment, &offered, member, place)
            || offered.revision >= accepted.revision
            || consent.check(assignment, candidate, &offered, accepted, Some(member))
                != Some(Accepted::Successor)
        {
            return None;
        }
        Some(Countersignature {
            transfer: self.digest(),
            accepted: accepted.clone(),
            reply: consent.reply.digest(),
        })
    }
}

impl Joint {
    pub fn matches(
        &self,
        consent: &Consent,
        assignment: &Assignment,
        accepted: &Authority,
        member: CurrentMember<'_>,
        place: Digest,
    ) -> bool {
        self.transfer
            .countersignature(consent, assignment, accepted, member, place)
            .is_some_and(|expected| {
                self.acceptance.open(&member.account.identity) == Some(expected)
            })
    }
}
