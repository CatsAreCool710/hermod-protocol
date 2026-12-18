//! One executed private roster continuation. The reader starts with
//! its own pin. No candidate lists, unexecuted offers or invitation bytes.
use super::*;
use crate::control::transfer::ContinueRoster;
use crate::moderation::{ChannelState, MAX_ROSTERS, RosterPin};

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Executed(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Executed {
    pub joint: Joint,
    /// If this Owner arranged succession while still using inherited
    /// roles, bind the first ordinary roster to that exact term.
    pub continued: Option<Signed<OwnerChange>>,
    pub previous: Option<Signed<AccountStanding>>,
    pub event: Signed<AccountStanding>,
    pub decision: Signed<OwnershipDecision>,
}

/// There may have been several closures before a surviving Owner
/// signed the next roster. None may be skipped.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Continuation(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    pub room: String,
    pub prior: ChannelState,
    pub executed: Vec<Executed>,
    pub link: Link,
}

/// An Owner can continue under the inherited key or sign the next
/// roster during a linked identity replacement. Both are existing
/// signed operations and must pass their original checks.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Link {
    #[debug("Owner(<redacted>)")]
    Owner { link: ContinueRoster },
    #[debug("Linked(<redacted>)")]
    Linked {
        event: Signed<AccountStanding>,
        renewal: crate::identity::Continuation,
    },
}

pub struct Review<'a> {
    pub channel: &'a Channel,
    pub pin: &'a RosterPin,
    pub keys: &'a [ServerKey],
    pub now: i64,
}

/// Compare these values with the reviewer's own control history.
/// A known departure, revocation, supersession, suspension or a gap
/// in required evidence forbids advancing the pin.
pub struct Claim<'a> {
    pub transfer: &'a ConditionalTransfer,
    pub grant: Digest,
    pub accepted: &'a Authority,
    pub closure: &'a AccountStanding,
    pub decision: &'a OwnershipDecision,
}

/// The last privately observed grant for this term at closure. A pending
/// offer does not replace an acceptance. Retain cancellations, withdrawals
/// and lapses even after a candidate returns.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    Unobserved,
    Accepted(Digest),
    Ended,
}

impl Claim<'_> {
    /// Supply the saved head and the signed operation for an acknowledged
    /// cancellation or withdrawal. A staged or refused operation is not a
    /// receipt. An inconsistent ordering must also withhold the pin.
    pub fn cancelled(&self, head: &Authority, change: &Signed<OwnerChange>) -> bool {
        let from = &self.transfer.from;
        let offer = self.transfer.offer;
        head.private
            && head.channel == self.accepted.channel
            && (change
                .decision(&from.owner, head, from)
                .is_some_and(|body| body.change == Change::SuccessorClear { offer })
                || change
                    .decision(&self.transfer.to, head, from)
                    .is_some_and(|body| {
                        body.change
                            == Change::SuccessorReply {
                                offer,
                                answer: Reply::Withdraw,
                            }
                    }))
    }
}

/// Local evidence at this closure. Never deserialize these fields from a
/// delivery. Resolve the non-guest admission independently, including its
/// uninterrupted validity since the offer. Return None for gaps or conflicts.
#[derive(Clone)]
pub struct Evidence {
    pub(in crate::control) channel: Channel,
    pub owner: Account,
    pub(in crate::control) member: Account,
    pub place: Digest,
    /// Revision at which this continuous place began.
    pub since: u64,
    /// Last signed standing record before closure, from a verified
    /// sequence without an outstanding suspension. An isolated predecessor
    /// cannot rule out a suspension hidden behind a later disable.
    pub standing: Option<Digest>,
    pub grant: Grant,
}

impl Evidence {
    /// Capture the locally verified member at execution. The caller must
    /// have checked that at least one authorized device remained throughout
    /// the term, even if the account changed phones.
    pub fn new(
        member: CurrentMember<'_>,
        owner: Account,
        place: Digest,
        since: u64,
        standing: Option<Digest>,
        grant: Grant,
    ) -> Self {
        Self {
            channel: member.channel.clone(),
            owner,
            member: member.account.clone(),
            place,
            since,
            standing,
            grant,
        }
    }

    fn confirms(&self, claim: &Claim<'_>, prior: Option<Digest>) -> bool {
        let transfer = claim.transfer;
        self.channel == transfer.authority.channel
            && self.owner == transfer.from.owner
            && self.member == transfer.to
            && self.place == transfer.place
            && self.since <= transfer.authority.revision
            && (self.standing == prior || (self.standing.is_none() && claim.closure.sequence == 2))
            && match self.grant {
                Grant::Unobserved => true,
                Grant::Accepted(known) => known == claim.grant,
                Grant::Ended => false,
            }
    }
}

impl<'a> Review<'a> {
    fn standing(&self, signed: &Signed<AccountStanding>) -> Option<(Origin<'a>, AccountStanding)> {
        self.keys.iter().find_map(|key| {
            let event = signed.open(&key.key)?;
            let origin = key.origin(&self.channel.host);
            origin
                .issued(&event.issuer, self.now)
                .then_some((origin, event))
        })
    }
}

pub(in crate::control) fn continuous(
    state: &ChannelState,
    assignment: &Assignment,
    start: &Authority,
    end: &Authority,
    continued: &mut Option<&Signed<OwnerChange>>,
) -> Option<()> {
    let owner = &assignment.owner;
    if !start.private
        || !end.private
        || start.channel != end.channel
        || start.revision > end.revision
    {
        return None;
    }
    if start.transition.is_some() && start.transition == end.transition {
        // The preceding executed step established this effective role.
        return (start.roster == end.roster && start.policy == end.policy).then_some(());
    }
    if end.transition.is_some() {
        return None;
    }
    let first = if start.transition.is_some() {
        let signed = continued.take()?;
        let prior = signed.open(&owner.identity)?.authority;
        let Change::ContinueRoster { next_roster, .. } =
            signed.decision(owner, &prior, assignment)?.change
        else {
            return None;
        };
        let link = state.rosters.first()?;
        if prior.channel != start.channel
            || !prior.private
            || prior.transition != start.transition
            || prior.roster != start.roster
            || prior.policy != start.policy
            || prior.revision < start.revision
            || prior.revision >= end.revision
            || link.by != owner.identity
            || link.hash() != next_roster.0
            || link.read()?.prev != prior.roster.0
        {
            return None;
        }
        0
    } else {
        state
            .rosters
            .iter()
            .position(|r| r.hash() == start.roster.0)?
    };
    for r in &state.rosters[first..] {
        let admins = r.read()?.admins;
        if !valid_owners(&admins, &start.channel.host, true)
            || !admins.iter().any(|a| is_owner(a, owner))
        {
            return None;
        }
    }
    Some(())
}

impl Executed {
    fn apply(
        &self,
        state: &mut ChannelState,
        room: &str,
        review: &Review<'_>,
        evidence: &mut impl FnMut(&Claim<'_>) -> Option<Evidence>,
    ) -> Option<Account> {
        let host = &review.channel.host;
        let admins = state.admins_at(Some(review.pin), host, true)?.roster.admins;
        let owner = admins.iter().find(|a| a.level == Level::Owner)?;
        let transfer = self.joint.transfer.open(&owner.key)?;
        let next = &transfer.to;
        let from = &transfer.from;
        let reply = self.joint.acceptance.open(&next.identity)?;
        let grant = Consent::binding(transfer.offer, reply.reply);
        let (origin, event) = review.standing(&self.event)?;
        let previous = match &self.previous {
            Some(s) => {
                let (issuer, old) = review.standing(s)?;
                if old.sequence == 0
                    || (old.sequence == 1
                        && !matches!(
                            s.advance(&issuer, &old.account, None, None, review.now),
                            Progress::Next(_)
                        ))
                {
                    return None;
                }
                Some(old)
            }
            None => None,
        };
        let decision = self.decision.open(&origin.key.key)?;
        let head = &decision.authority;
        if !head.private
            || &head.channel != review.channel
            || !state.matches_authority(head, room)
            || !is_owner(owner, &from.owner)
            || !from.owner.at_home(host)
            || !next.at_home(host)
            || next.identity == from.owner.identity
            || same_address(&next.address, &from.owner.address)
            || transfer.place.0 == [0; 32]
            || reply.transfer != self.joint.transfer.digest()
            || transfer.authority.revision >= reply.accepted.revision
            || reply.accepted.revision >= head.revision
            || state.policy.is_some() && !state.rules_for(room, None)?.allows(&next.address)
        {
            return None;
        }
        let mut continued = self.continued.as_ref();
        continuous(
            state,
            from,
            &transfer.authority,
            &reply.accepted,
            &mut continued,
        )?;
        continuous(state, from, &reply.accepted, head, &mut continued)?;
        if continued.is_some() {
            return None;
        }
        let closure = self.decision.final_closure(
            &origin,
            &self.event,
            &origin,
            previous.as_ref(),
            &Holding {
                head,
                assignment: from,
                grant: Some(grant),
                suspension: None,
            },
            review.now,
        )?;
        // Only the active status of this exact, countersigned grant may
        // come from the disposition. All other inputs remain independent.
        let claim = Claim {
            transfer: &transfer,
            grant,
            accepted: &reply.accepted,
            closure: &event,
            decision: &decision,
        };
        if closure.suspended
            || !evidence(&claim)?.confirms(&claim, self.previous.as_ref().map(Signed::digest))
        {
            return None;
        }
        let remaining = admins
            .into_iter()
            .filter(|a| !is_owner(a, &from.owner))
            .collect();
        let effective = install_successor(remaining, next)?;
        if !valid_owners(&effective, host, true) {
            return None;
        }
        let mut after = head.clone();
        after.transition = Some(self.decision.digest());
        after.revision = head.revision.checked_add(1)?;
        state.inherit(after, effective)?;
        Some(next.clone())
    }
}

impl Continuation {
    /// Return only the verified successor chain. Never use a wire
    /// inheritance digest as the effective roster or trust a newly
    /// supplied initial pin. The restart is still checked separately.
    pub fn verify(
        &self,
        review: &Review<'_>,
        mut evidence: impl FnMut(&Claim<'_>) -> Option<Evidence>,
    ) -> Option<ChannelState> {
        if self.prior.inheritance.is_some()
            || self.prior.rosters.len() > MAX_ROSTERS
            || self.executed.len() > MAX_ROSTERS
            || !crate::valid_room(&self.room)
        {
            return None;
        }
        let mut state = self.prior.clone();
        let mut incoming = None;
        for step in &self.executed {
            incoming = Some(step.apply(&mut state, &self.room, review, &mut evidence)?);
        }
        let owner = incoming?;
        match &self.link {
            Link::Owner { link } => {
                let signed = link.authority.open(&owner.identity)?;
                if signed.assignment.owner != owner {
                    return None;
                }
                state.continued(&self.room, &signed.authority, &signed.assignment, link)
            }
            Link::Linked { event, renewal } => {
                let (_, retired) = review.standing(event)?;
                let approval = renewal.approval.open(&owner.identity)?;
                if retired.account != owner
                    || retired.sequence == 0
                    || !state.matches_authority(&approval.authority, &self.room)
                {
                    return None;
                }
                let Standing::Retired { proof } = retired.standing else {
                    return None;
                };
                let who = Assignment {
                    owner,
                    holding: approval.holding,
                };
                let admins = state.admins(None)?;
                let current = transfer::Current {
                    authority: &approval.authority,
                    room: &self.room,
                    roster: state.rosters.last()?,
                    policy: state.policy.as_ref(),
                    effective: &admins.roster.admins,
                    assignment: &who,
                };
                current
                    .renews(&proof, retired.event, renewal)
                    .then(|| ChannelState {
                        rosters: vec![renewal.next.roster.clone()],
                        policy: renewal.next.rules.clone(),
                        inheritance: None,
                    })
            }
        }
    }
}
