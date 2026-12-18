//! A final account event and its application to one holding. Never
//! reconstruct membership, a live grant or a trusted signing key from
//! this bundle. Replay uses the verified inputs at that revision.

use super::*;

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ClosureProof(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ClosureProof {
    pub event: Signed<AccountStanding>,
    pub decision: Signed<OwnershipDecision>,
    pub consent: Option<Consent>,
}

/// The local, verified place at execution and the heads on which both
/// parties acted. A suspension need not have ended for a place to exist.
pub struct Designation<'a> {
    pub member: CurrentMember<'a>,
    pub offered: &'a Authority,
    pub accepted: &'a Authority,
}

/// These inputs come from the independently checked ownership history.
/// Supply a grant only when a vacancy requires the designation. An
/// unresolved designation or uncertain survivor prevents a decision.
pub struct Before<'a> {
    pub holding: Holding<'a>,
    pub effective: &'a [Admin],
    pub standing: Option<&'a AccountStanding>,
    pub resolved: bool,
    pub successor: Option<Designation<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    End,
    Inherit {
        head: Box<Authority>,
        effective: Vec<Admin>,
    },
}

impl ClosureProof {
    /// A decision signs both the previous transition and the exact
    /// digests of the final event and applicable grant. Its digest is
    /// therefore also the predecessor for the next decision or roster.
    pub fn resolve(
        &self,
        before: Before<'_>,
        host: &Origin<'_>,
        home: &Origin<'_>,
        now: i64,
    ) -> Option<Resolution> {
        let current = &before.holding;
        if !before.resolved {
            return None;
        }
        let end =
            self.decision
                .final_closure(host, &self.event, home, before.standing, current, now)?;
        if self.consent.as_ref().map(Consent::digest) != end.grant {
            return None;
        }
        let choice = match (&self.consent, before.successor) {
            (None, None) => Successor::None,
            (Some(consent), Some(d))
                if d.member.channel == &current.head.channel
                    && before
                        .effective
                        .iter()
                        .filter(|a| a.level == Level::Owner)
                        .count()
                        == 1 =>
            {
                Successor::Designated {
                    candidate: d.member.account,
                    member: Some(d.member),
                    consent,
                    active: current.grant?,
                    offered: d.offered,
                    accepted: d.accepted,
                }
            }
            _ => return None,
        };
        match on_closure(&end, before.effective, true, choice) {
            Disposition::Delete => Some(Resolution::End),
            Disposition::Wait => None,
            Disposition::Continue(effective) => {
                let mut head = current.head.clone();
                if !valid_owners(&effective, &head.channel.host, head.private) {
                    return None;
                }
                head.revision = head.revision.checked_add(1)?;
                head.transition = Some(self.decision.digest());
                Some(Resolution::Inherit {
                    head: Box::new(head),
                    effective,
                })
            }
        }
    }
}

/// Only the digest crosses a serialization boundary. Readers must first
/// authenticate the preserved roster and replay the closure proofs from
/// their last trusted head. A claimed effective role is never an input.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Inheritance(<redacted>)")]
#[serde(transparent)]
pub struct Inheritance {
    digest: Digest,
    #[serde(skip)]
    verified: Option<Box<(Authority, Vec<Admin>)>>,
}

impl Inheritance {
    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub(crate) fn roles(
        &self,
        roster: &SignedRoster,
        rules: Option<&SignedPolicy>,
    ) -> Option<&[Admin]> {
        let (head, admins) = self.verified.as_deref()?;
        head.binds(roster, rules).then_some(admins.as_slice())
    }

    fn precedes(&self, next: &Authority) -> bool {
        self.verified.as_deref().is_some_and(|(prior, _)| {
            next.channel == prior.channel
                && next.private == prior.private
                && next.revision >= prior.revision
                && next.transition == Some(self.digest)
        })
    }
}

impl crate::moderation::ChannelState {
    pub(super) fn matches_authority(&self, head: &Authority, room: &str) -> bool {
        self.rosters
            .last()
            .is_some_and(|r| head.binds(r, self.policy.as_ref()))
            && self
                .inheritance
                .as_ref()
                .map_or_else(|| head.transition.is_none(), |proof| proof.precedes(head))
            && self
                .admins_at(None, &head.channel.host, head.private)
                .is_some_and(|a| {
                    crate::moderation::first_link(&a.roster.origin) == head.channel.origin_hash
                })
            && (self.policy.is_none()
                || self
                    .rules_for(room, None)
                    .is_some_and(|r| r.private == head.private))
    }

    /// One public Owner relinquishes only their own role. Supply the
    /// other current Owners from checked local assignments, independent
    /// of the departing person's assertion. Nobody gains a role.
    pub fn leave_with_owners(
        &mut self,
        room: &str,
        head: &Authority,
        assignment: &Assignment,
        survivors: &[Account],
        signed: &Signed<OwnerChange>,
    ) -> Option<Authority> {
        let change = signed.decision(&assignment.owner, head, assignment)?;
        let Change::LeaveWithOwners { remaining } = change.change else {
            return None;
        };
        if !self.matches_authority(head, room)
            || head.private
            || remaining.len() != survivors.len()
            || !remaining.iter().all(|a| survivors.contains(a))
        {
            return None;
        }
        let mut effective = self.admins(None)?.roster.admins;
        let departing = effective
            .iter()
            .position(|a| is_owner(a, &assignment.owner))?;
        effective.remove(departing);
        if effective.iter().filter(|a| a.level == Level::Owner).count() != remaining.len()
            || !remaining
                .iter()
                .all(|a| effective.iter().any(|role| is_owner(role, a)))
            || !valid_owners(&effective, &head.channel.host, false)
        {
            return None;
        }
        let mut next = head.clone();
        next.revision = next.revision.checked_add(1)?;
        next.transition = Some(signed.digest());
        self.inheritance = Some(Inheritance {
            digest: signed.digest(),
            verified: Some(Box::new((next.clone(), effective))),
        });
        Some(next)
    }

    /// Explicit deletion never settles a public holding by taking
    /// another Owner's channel away.
    pub fn can_end_channel(
        &self,
        room: &str,
        head: &Authority,
        assignment: &Assignment,
        signed: &Signed<OwnerChange>,
        checked: Option<&leave::Observation>,
    ) -> bool {
        self.matches_authority(head, room)
            && signed
                .decision(&assignment.owner, head, assignment)
                .is_some_and(|op| match op.change {
                    Change::DeleteChannel {
                        confirmed: true,
                        scope,
                    } => scope.allows(checked),
                    _ => false,
                })
            && self.admins(None).is_some_and(|roles| {
                let mut owners = roles
                    .roster
                    .admins
                    .iter()
                    .filter(|a| a.level == Level::Owner);
                owners
                    .next()
                    .is_some_and(|a| is_owner(a, &assignment.owner))
                    && owners.next().is_none()
            })
    }

    /// Apply only the verified role change. Leave the previous signatures
    /// intact. A terminal result authorizes no new roster.
    pub fn apply_closure(
        &mut self,
        room: &str,
        proof: &ClosureProof,
        before: Before<'_>,
        host: &Origin<'_>,
        home: &Origin<'_>,
        now: i64,
    ) -> Option<Resolution> {
        let authority = before.holding.head;
        if !self.matches_authority(authority, room)
            || self.admins(None)?.roster.admins != before.effective
        {
            return None;
        }
        let result = proof.resolve(before, host, home, now)?;
        if let Resolution::Inherit { head, effective } = &result {
            self.inherit((**head).clone(), effective.clone())?;
        }
        Some(result)
    }

    pub(super) fn inherit(&mut self, head: Authority, effective: Vec<Admin>) -> Option<()> {
        self.inheritance = Some(Inheritance {
            digest: head.transition?,
            verified: Some(Box::new((head, effective))),
        });
        Some(())
    }

    /// The caller retains the exact proof chain and this signed link.
    /// The next ordinary chain starts at the new, verified checkpoint.
    pub fn continued(
        &self,
        room: &str,
        head: &Authority,
        assignment: &Assignment,
        link: &transfer::ContinueRoster,
    ) -> Option<Self> {
        if !self.matches_authority(head, room)
            || !link.valid(&transfer::Current {
                authority: head,
                room,
                roster: self.rosters.last()?,
                policy: self.policy.as_ref(),
                effective: &self.admins(None)?.roster.admins,
                assignment,
            })
        {
            return None;
        }
        Some(Self {
            rosters: vec![link.next.roster.clone()],
            policy: link.next.rules.clone(),
            inheritance: None,
        })
    }
}
