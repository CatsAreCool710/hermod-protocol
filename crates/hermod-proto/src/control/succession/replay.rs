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
    pub link: ContinueRoster,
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
    pub closure: &'a AccountStanding,
    pub decision: &'a OwnershipDecision,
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

fn continuous(
    state: &ChannelState,
    owner: &Account,
    start: &Authority,
    end: &Authority,
) -> Option<()> {
    if !start.private
        || start.channel != end.channel
        || start.transition != end.transition
        || start.revision > end.revision
    {
        return None;
    }
    if start.transition.is_some() {
        // The preceding executed step established this effective role.
        return (start.roster == end.roster && start.policy == end.policy).then_some(());
    }
    let first = state
        .rosters
        .iter()
        .position(|r| r.hash() == start.roster.0)?;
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
        allowed: &mut impl FnMut(Claim<'_>) -> bool,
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
            Some(s) => Some(review.standing(s)?.1),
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
        continuous(state, &from.owner, &transfer.authority, &reply.accepted)?;
        continuous(state, &from.owner, &reply.accepted, head)?;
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
        if closure.suspended
            || !allowed(Claim {
                transfer: &transfer,
                grant,
                closure: &event,
                decision: &decision,
            })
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
        mut allowed: impl FnMut(Claim<'_>) -> bool,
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
            incoming = Some(step.apply(&mut state, &self.room, review, &mut allowed)?);
        }
        let owner = incoming?;
        let signed = self.link.authority.open(&owner.identity)?;
        if signed.assignment.owner != owner {
            return None;
        }
        state.continued(
            &self.room,
            &signed.authority,
            &signed.assignment,
            &self.link,
        )
    }
}
