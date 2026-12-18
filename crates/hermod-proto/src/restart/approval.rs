//! A private starter proposes one destination. The current Owner
//! independently signs the unchanged policy and the complete transition.
//! No grant or host assertion can stand in for this second signature.

use super::*;
use crate::{
    control::rules_hash,
    moderation::{ChannelState, Level, Policy, RosterPin, SignedPolicy, first_link},
};

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("OwnerRestart(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct OwnerRestart {
    pub authority: Authority,
    pub assignment: Assignment,
    pub frozen: Digest,
    pub previous: Digest,
    pub request: Digest,
    pub next: Digest,
    pub attempt: Attempt,
    pub rules: Option<Digest>,
}
impl Sealed for OwnerRestart {}
impl Statement for OwnerRestart {
    const PURPOSE: &'static str = "approve private channel restart";
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Approval(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub decision: Signed<OwnerRestart>,
    pub rules: Option<SignedPolicy>,
}

/// The channel and assignment come from the independently authenticated
/// control history. Verify frozen coverage, eligibility and the proposed
/// MLS head separately. A succession needs its normal signed continuation
/// before the successor can issue rules on the current roster.
pub struct Review<'a, A = &'a Assignment> {
    pub channel: &'a ChannelState,
    pub assignment: A,
    pub state: &'a RestartState,
    pub frozen: Digest,
    pub request: &'a Signed<StartOver>,
    pub next: &'a Signed<Head>,
    pub starter: &'a Device,
}

/// Only the host and the Owner have an independent holding id. A device
/// reviewing another account's decision must bring an earlier roster pin.
/// This distinction is for verification only. Signing and host activation
/// still require a Review with the actual local assignment.
#[derive(Clone, Copy)]
pub enum Reviewer<'a> {
    Owner(&'a Assignment),
    Member(&'a RosterPin),
}

impl Review<'_, Reviewer<'_>> {
    pub fn verify(&self, approval: &Approval) -> Option<ChannelState> {
        let signed;
        let assignment = match self.assignment {
            Reviewer::Owner(known) => known,
            Reviewer::Member(pin) => {
                let host = &self.state.authority.channel.host;
                let admins = self.channel.admins_at(Some(pin), host, true)?;
                let owner = admins
                    .roster
                    .admins
                    .iter()
                    .find(|a| a.level == Level::Owner)?;
                // Choose the verification key from the pinned chain first.
                // The holding is signed but opaque outside the Owner's home.
                signed = approval.decision.open(&owner.key)?;
                &signed.assignment
            }
        };
        Review {
            assignment,
            channel: self.channel,
            state: self.state,
            frozen: self.frozen,
            request: self.request,
            next: self.next,
            starter: self.starter,
        }
        .approved(approval)
    }
}

impl Review<'_> {
    /// A missing policy is itself signed as absent. Never turn an
    /// unreadable policy into default rules.
    pub fn destination(&self) -> Option<Option<Policy>> {
        let auth = &self.state.authority;
        let old = &self.state.position;
        let owner = &self.assignment.owner;
        let roster = self
            .channel
            .admins_at(None, &auth.channel.host, true)?
            .roster;
        let request = self.request.open(&self.starter.key)?;
        let head = self.next.open(&self.starter.key)?;
        let a = &request.create.attempt;
        if !auth.private
            || auth.revision != old.control_revision
            || auth.transition.is_some()
            || self.channel.inheritance.is_some()
            || !auth.binds(self.channel.rosters.last()?, self.channel.policy.as_ref())
            || first_link(&roster.origin) != auth.channel.origin_hash
            || !owner.at_home(&auth.channel.host)
            || !roster.admins.iter().any(|admin| {
                admin.level == Level::Owner
                    && admin.key == owner.identity
                    && crate::same_address(&admin.address, &owner.address)
            })
            || !self.starter.valid()
            || request.starter != *self.starter
            || request.frozen != self.frozen
            || request.previous != self.state.head.digest()
            || !request.create.valid()
            || a.operation != Operation::StartOver
            || a.revision != old.revision
            || a.control_revision != old.control_revision
            || a.base != 0
            || !a.group.valid()
            || a.group.group == old.group.group
            || a.group.room == old.group.room
            || old.group.generation.checked_add(1) != Some(a.group.generation)
            || head.attempt != *a
            || head.channel != auth.channel
            || head.previous != Some(request.previous)
            || head.epoch != 1
            || head.actor.group != a.group
            || head.actor.leaf != 0
            || head.actor.admitted != Some(0)
            || Device::from(&head.actor) != *self.starter
        {
            return None;
        }
        let Some(signed) = &self.channel.policy else {
            return Some(None);
        };
        let mut policy = signed.as_signed(&roster.admins, roster.index)?;
        if !policy.private
            || policy.room != old.group.room
            || policy.clone().whole() != policy
            || !policy.allows(&self.starter.account.address)
        {
            return None;
        }
        policy.room.clone_from(&a.group.room);
        Some(Some(policy))
    }

    pub fn decision(&self, rules: Option<&SignedPolicy>) -> Option<OwnerRestart> {
        let expected = self.destination()?;
        let owner = &self.assignment.owner;
        let roster = self.channel.admins(None)?.roster;
        match (expected, rules) {
            (None, None) => {}
            (Some(was), Some(new))
                if new.by == owner.identity
                    && new.policy == serde_json::to_vec(&was).ok()?
                    && new.as_signed(&roster.admins, roster.index)? == was => {}
            _ => return None,
        }
        Some(OwnerRestart {
            authority: self.state.authority.clone(),
            assignment: self.assignment.clone(),
            frozen: self.frozen,
            previous: self.state.head.digest(),
            request: self.request.digest(),
            next: self.next.digest(),
            attempt: self.next.open(&self.starter.key)?.attempt,
            rules: rules.map(rules_hash),
        })
    }

    /// Reconstruct the exact decision rather than trusting its signer
    /// to choose an earlier head, a new version or a different attempt.
    pub fn approved(&self, approval: &Approval) -> Option<ChannelState> {
        let decision = approval.decision.open(&self.assignment.owner.identity)?;
        (decision == self.decision(approval.rules.as_ref())?).then(|| ChannelState {
            policy: approval.rules.clone(),
            ..self.channel.clone()
        })
    }
}
