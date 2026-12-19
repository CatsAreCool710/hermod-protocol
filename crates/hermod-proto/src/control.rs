//! Account and channel authority. The service and members verify the
//! same signed evidence. Neither a staff request nor a home-server
//! decision can stand in for the incoming owner's consent.

use crate::{
    binding::{Account, Channel, Id},
    federation::{ServerKey, key_id},
    moderation::{Admin, Level, MAX_ADMINS, SignedPolicy, SignedRoster},
    record::{Digest, Signed, Statement, private::Sealed},
    same_address, split_address, validate_domain,
};
use serde::{Deserialize, Serialize};

fn domain(s: &str) -> bool {
    validate_domain(s).is_ok_and(|v| v == s)
}
fn account(a: &Account) -> bool {
    split_address(&a.address)
        .1
        .is_some_and(|home| a.at_home(home))
}

/// Exact head on which an owner acts, including any inherited authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub channel: Channel,
    pub private: bool,
    pub revision: u64,
    pub roster: Digest,
    pub policy: Option<Digest>,
    pub transition: Option<Digest>,
}

pub fn rules_hash(r: &SignedPolicy) -> Digest {
    Digest::of("channel signed rules", &[&r.policy, &r.by, &r.signature])
}

/// Apply to an authenticated roster using the host and visibility from
/// the channel record. An unsigned public directory entry has no roster.
pub fn valid_owners(admins: &[Admin], host: &str, private: bool) -> bool {
    let mut count = 0;
    for a in admins.iter().filter(|a| a.level == Level::Owner) {
        if a.key.len() != 32 || crate::account_of_server(&a.address, host).is_none() {
            return false;
        }
        count += 1;
    }
    domain(host) && count > 0 && (!private || count == 1)
}

/// Resolve independently from the current admission and account lifetime.
/// Never deserialize an assertion of membership from the parties.
#[derive(Clone, Copy)]
pub struct CurrentMember<'a> {
    channel: &'a Channel,
    account: &'a Account,
}

impl<'a> CurrentMember<'a> {
    /// Use the authenticated MLS tree at the decision, or the admission
    /// preserved from that tree by the closure transaction. Check ordinary
    /// join authorization and continuity separately. A directory entry,
    /// ticket or pending self-join cannot establish occupancy.
    pub fn from_join(
        channel: &'a Channel,
        at: &crate::proposed::Position,
        occupied: &[crate::binding::Admission],
        leaf: &'a crate::binding::Admission,
        signed: &Signed<crate::restart::Head>,
    ) -> Option<Self> {
        let head = signed.join(channel, leaf)?;
        (at.contains(leaf)
            && head.attempt.control_revision <= at.control_revision
            && occupied.contains(leaf)
            && leaf.account.at_home(&channel.host))
        .then_some(Self {
            channel,
            account: &leaf.account,
        })
    }

    pub fn account(self) -> &'a Account {
        self.account
    }
}

impl Authority {
    pub fn eligible(&self, candidate: &Account, member: Option<CurrentMember<'_>>) -> bool {
        candidate.at_home(&self.channel.host)
            && (!self.private
                || member.is_some_and(|m| m.channel == &self.channel && m.account == candidate))
    }

    pub fn binds(&self, roster: &SignedRoster, rules: Option<&SignedPolicy>) -> bool {
        domain(&self.channel.host)
            && self.roster == Digest(roster.hash())
            && self.policy == rules.map(rules_hash)
    }
}

/// Each uninterrupted holding has a fresh assignment. Leaving and
/// returning to ownership cannot reactivate an old grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub owner: Account,
    pub holding: Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Accept,
    Decline,
    Withdraw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    SuccessorOffer {
        candidate: Account,
    },
    SuccessorReply {
        offer: Digest,
        answer: Reply,
    },
    SuccessorClear {
        offer: Digest,
    },
    HandoverOffer {
        candidate: Account,
        next_roster: SignedRoster,
    },
    HandoverReply {
        offer: Digest,
        answer: Reply,
        carried_rules: Option<Digest>,
    },
    PromoteOwner {
        candidate: Account,
        next_roster: SignedRoster,
    },
    AcceptPromotion {
        offer: Digest,
        answer: Reply,
        carried_rules: Option<Digest>,
    },
    LeaveWithOwners {
        remaining: Vec<Account>,
    },
    DeleteChannel {
        confirmed: bool,
        scope: leave::Deletion,
    },
    /// First new link after a conditional transfer.
    ContinueRoster {
        next_roster: Digest,
        carried_rules: Option<Digest>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerChange {
    pub authority: Authority,
    pub assignment: Assignment,
    pub actor: Account,
    pub operation: Id,
    pub change: Change,
}

impl Sealed for OwnerChange {}
impl Statement for OwnerChange {
    const PURPOSE: &'static str = "channel owner decision";
    // An offer carries the complete signed roster, including up to
    // MAX_ADMINS full addresses and keys in its base64 envelope.
    const LIMIT: usize = 96 * 1024;
}

impl Signed<OwnerChange> {
    /// Always supply the actor and current head independently of the
    /// submitted bytes. Check effective role and place in the same write.
    pub fn decision(
        &self,
        actor: &Account,
        expected: &Authority,
        assignment: &Assignment,
    ) -> Option<OwnerChange> {
        let statement = self.open(&actor.identity)?;
        if !actor.at_home(&expected.channel.host)
            || !assignment.owner.at_home(&expected.channel.host)
            || !domain(&expected.channel.host)
            || statement.assignment != *assignment
            || statement.actor != *actor
            || statement.authority != *expected
        {
            return None;
        }
        let owner = actor == &assignment.owner;
        let other = |a: &Account| {
            a.at_home(&expected.channel.host)
                && a.address != assignment.owner.address
                && a.identity != assignment.owner.identity
        };
        let valid = match &statement.change {
            Change::SuccessorOffer { candidate } => owner && other(candidate),
            Change::HandoverOffer {
                candidate,
                next_roster,
            } => {
                owner
                    && other(candidate)
                    && next_roster.by == actor.identity
                    && next_roster.read().is_some_and(|next| {
                        next.prev == expected.roster.0
                            && valid_owners(&next.admins, &expected.channel.host, expected.private)
                            && next.admins.iter().any(|a| is_owner(a, candidate))
                            && !next.admins.iter().any(|a| is_owner(a, actor))
                    })
            }
            Change::PromoteOwner {
                candidate,
                next_roster,
            } => {
                !expected.private
                    && owner
                    && other(candidate)
                    && next_roster.by == actor.identity
                    && next_roster.read().is_some_and(|next| {
                        next.prev == expected.roster.0
                            && valid_owners(&next.admins, &expected.channel.host, false)
                            && next.admins.iter().any(|a| is_owner(a, candidate))
                            && next.admins.iter().any(|a| is_owner(a, actor))
                    })
            }
            Change::SuccessorReply { .. } | Change::HandoverReply { .. } => other(actor),
            Change::AcceptPromotion { .. } => !expected.private && other(actor),
            Change::LeaveWithOwners { remaining } => {
                owner
                    && !expected.private
                    && !remaining.is_empty()
                    && remaining.len() < MAX_ADMINS
                    && remaining.iter().all(other)
                    && remaining.iter().enumerate().all(|(i, a)| {
                        remaining[..i]
                            .iter()
                            .all(|b| b.address != a.address && b.identity != a.identity)
                    })
            }
            Change::DeleteChannel { confirmed, scope } => {
                owner
                    && *confirmed
                    && match scope {
                        leave::Deletion::Everyone => true,
                        leave::Deletion::Last { observed } => observed.last(actor, expected),
                    }
            }
            Change::SuccessorClear { .. } => owner,
            Change::ContinueRoster { .. } => owner && expected.transition.is_some(),
        };
        valid.then_some(statement)
    }
}

/// The historical heads are authenticated at their own revisions.
/// Consent binds the exact signed offer. A later edit or an intervening
/// withdrawal must be checked against the host's current accepted digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub offer: Signed<OwnerChange>,
    pub reply: Signed<OwnerChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    Successor,
    Handover {
        next_roster: Digest,
        carried_rules: Option<Digest>,
    },
    Promotion {
        next_roster: Digest,
        carried_rules: Option<Digest>,
    },
}

impl Consent {
    pub fn digest(&self) -> Digest {
        Self::binding(self.offer.digest(), self.reply.digest())
    }

    fn binding(offer: Digest, reply: Digest) -> Digest {
        Digest::of("owner consent", &[&offer.0, &reply.0])
    }

    pub fn check(
        &self,
        assignment: &Assignment,
        candidate: &Account,
        offer_head: &Authority,
        reply_head: &Authority,
        member: Option<CurrentMember<'_>>,
    ) -> Option<Accepted> {
        if !reply_head.eligible(candidate, member)
            || offer_head.private != reply_head.private
            || offer_head.channel != reply_head.channel
            || offer_head.revision > reply_head.revision
        {
            return None;
        }
        let offer = self
            .offer
            .decision(&assignment.owner, offer_head, assignment)?;
        let reply = self.reply.decision(candidate, reply_head, assignment)?;
        if offer.operation == reply.operation {
            return None;
        }
        let exact = self.offer.digest();
        match (offer.change, reply.change) {
            (
                Change::SuccessorOffer { candidate: c },
                Change::SuccessorReply {
                    offer,
                    answer: Reply::Accept,
                },
            ) if c == *candidate
                && offer == exact
                && member.is_some_and(|m| {
                    m.account == candidate && m.channel == &reply_head.channel
                }) =>
            {
                Some(Accepted::Successor)
            }
            (
                Change::HandoverOffer {
                    candidate: c,
                    next_roster,
                },
                Change::HandoverReply {
                    offer,
                    answer: Reply::Accept,
                    carried_rules,
                },
            ) if c == *candidate
                && offer == exact
                && member.is_some_and(|m| {
                    m.account == candidate && m.channel == &reply_head.channel
                }) =>
            {
                Some(Accepted::Handover {
                    next_roster: Digest(next_roster.hash()),
                    carried_rules,
                })
            }
            (
                Change::PromoteOwner {
                    candidate: c,
                    next_roster,
                },
                Change::AcceptPromotion {
                    offer,
                    answer: Reply::Accept,
                    carried_rules,
                },
            ) if c == *candidate && offer == exact => Some(Accepted::Promotion {
                next_roster: Digest(next_roster.hash()),
                carried_rules,
            }),
            _ => None,
        }
    }
}

/// Effective roster after the only authorized role delta. The previous
/// signed chain and policy stay byte-exact in storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    Continue(Vec<Admin>),
    Delete,
    Wait,
}

/// The caller supplies verified present-day facts, including evidence of
/// cancellation or disqualification for a void designation. Loss of contact
/// is unknown. Only the last owner can trigger the successor rule.
pub enum Successor<'a> {
    None,
    Unknown,
    Designated {
        candidate: &'a Account,
        member: Option<CurrentMember<'a>>,
        consent: &'a Consent,
        active: Digest,
        offered: &'a Authority,
        accepted: &'a Authority,
    },
}

fn is_owner(a: &Admin, owner: &Account) -> bool {
    a.level == Level::Owner && a.key == owner.identity && same_address(&a.address, &owner.address)
}

/// Resolve an authenticated **final** closure, using an already verified
/// effective roster. Unknown standing among surviving owners defers disposal.
/// A suspended continuing owner or successor retains their place.
pub fn on_closure(
    decision: &FinalClosure,
    admins: &[Admin],
    survivors_known: bool,
    successor: Successor<'_>,
) -> Disposition {
    let assignment = &decision.assignment;
    if !survivors_known
        || !valid_owners(admins, &decision.channel.host, decision.private)
        || !admins.iter().any(|a| is_owner(a, &assignment.owner))
    {
        return Disposition::Wait;
    }
    if decision.private && decision.suspended {
        return Disposition::Delete;
    }
    let remaining: Vec<_> = admins
        .iter()
        .filter(|a| !is_owner(a, &assignment.owner))
        .cloned()
        .collect();
    if remaining.iter().any(|a| a.level == Level::Owner) {
        return Disposition::Continue(remaining);
    }
    match successor {
        Successor::Unknown => Disposition::Wait,
        Successor::None if decision.grant.is_none() => Disposition::Delete,
        Successor::None => Disposition::Wait,
        Successor::Designated {
            candidate,
            member,
            consent,
            active,
            offered,
            accepted,
        } => {
            if decision.grant != Some(active)
                || active != consent.digest()
                || offered.private != decision.private
                || offered.channel != decision.channel
                || accepted.revision > decision.revision
                || consent.check(assignment, candidate, offered, accepted, member)
                    != Some(Accepted::Successor)
            {
                return Disposition::Wait;
            }
            install_successor(remaining, candidate).map_or(Disposition::Wait, Disposition::Continue)
        }
    }
}

fn install_successor(mut remaining: Vec<Admin>, candidate: &Account) -> Option<Vec<Admin>> {
    if let Some(a) = remaining
        .iter_mut()
        .find(|a| a.key == candidate.identity || same_address(&a.address, &candidate.address))
    {
        if a.key != candidate.identity || !same_address(&a.address, &candidate.address) {
            return None;
        }
        a.level = Level::Owner;
    } else {
        remaining.push(Admin {
            address: candidate.address.clone(),
            key: candidate.identity.to_vec(),
            level: Level::Owner,
        });
    }
    Some(remaining)
}

/// Reversible restrictions cannot authorize a change of ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Standing {
    Suspended { until: Option<i64> },
    Disabled,
    Resumed { hold: Id },
    Retired { proof: Box<crate::identity::Proof> },
    Closed,
}

/// Lifetime and generation are checked against the verified key history
/// supplied by the account's domain, including after a rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuance {
    pub domain: String,
    pub generation: u64,
    pub key: String,
    pub at: i64,
}

/// An authenticated server key's period of use, independent of the
/// timestamps and key id asserted by a submitted record.
pub struct Origin<'a> {
    pub domain: &'a str,
    pub generation: u64,
    pub since: i64,
    pub key: &'a ServerKey,
}
/// How far a server's issuance time may be ahead of the checking
/// device's clock. Servers stamp whole seconds and clocks differ by a
/// fraction of a second even when both are synchronized, so an answer
/// stamped in the next second must not look like it came from the future.
/// Freshness never rests on this: each lookup carries its own challenge,
/// which expires by the device's own clock.
pub const ISSUED_SKEW_SECONDS: i64 = 300;

impl Origin<'_> {
    pub fn issued(&self, i: &Issuance, now: i64) -> bool {
        domain(self.domain)
            && self.domain == i.domain
            && i.generation == self.generation
            && i.key == self.key.id
            && i.key == key_id(&self.key.key)
            && self.generation == self.key.generation
            && self.since <= i.at
            && self.key.valid_at(i.at)
            && i.at <= now.saturating_add(ISSUED_SKEW_SECONDS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountStanding {
    pub issuer: Issuance,
    pub account: Account,
    pub sequence: u64,
    pub event: Id,
    pub standing: Standing,
}

impl Sealed for AccountStanding {}
impl AccountStanding {
    /// Check the inner signatures after verifying the home envelope.
    pub fn retirement(&self) -> Option<crate::identity::Change> {
        let Standing::Retired { proof } = &self.standing else {
            return None;
        };
        proof.verify(&self.account, self.event)
    }

    /// The account expected on the next standing event. This grants no
    /// membership, authority or trust in a new contact key.
    pub fn following_account(&self) -> Option<Account> {
        match self.standing {
            Standing::Closed => None,
            Standing::Retired { .. } => Some(Account {
                identity: self.retirement()?.next,
                ..self.account.clone()
            }),
            _ => Some(self.account.clone()),
        }
    }

    /// Only the loss path uses the existing final disposition rules.
    pub fn settles_holdings(&self) -> bool {
        self.standing == Standing::Closed
            || self
                .retirement()
                .is_some_and(|r| r.mode == crate::identity::Mode::StartOver)
    }

    /// A suspension is active through the signed interval unless an
    /// independently checked later event has already released it.
    pub fn suspends_at(&self, at: i64) -> bool {
        self.issuer.at <= at
            && matches!(self.standing, Standing::Suspended { until } if until.is_none_or(|end| at < end))
    }
}
impl Statement for AccountStanding {
    const PURPOSE: &'static str = "account standing";
}

/// A sequence gap is a request for missing facts. It can never release
/// a hold, reset a closed account or make a candidate eligible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    Next(AccountStanding),
    Duplicate,
    Missing(u64),
    Reject,
}
impl Signed<AccountStanding> {
    /// Supply the last verified event for ordering, plus the matching
    /// still-active restriction for a release. They can differ when a
    /// suspension overlaps a disable. Never take either from the new event.
    pub fn advance(
        &self,
        origin: &Origin<'_>,
        account: &Account,
        previous: Option<&AccountStanding>,
        active: Option<&AccountStanding>,
        now: i64,
    ) -> Progress {
        let Some(event) = self.open(&origin.key.key) else {
            return Progress::Reject;
        };
        if !origin.issued(&event.issuer, now)
            || event.account != *account
            || !account.at_home(origin.domain)
            || (matches!(event.standing, Standing::Retired { .. }) && event.retirement().is_none())
            || matches!(event.standing,Standing::Suspended{until:Some(end)} if end<=event.issuer.at)
        {
            return Progress::Reject;
        }
        let next = if let Some(old) = previous {
            if old == &event {
                return Progress::Duplicate;
            }
            if old.following_account().as_ref() != Some(account)
                || old.event == event.event
                || old.sequence >= event.sequence
                || old.issuer.at > event.issuer.at
            {
                return Progress::Reject;
            }
            old.sequence + 1
        } else {
            1
        };
        if event.sequence > next {
            return Progress::Missing(next);
        }
        if event.sequence != next {
            return Progress::Reject;
        }
        if let Standing::Resumed { hold } = &event.standing
            && !active.is_some_and(|old| {
                old.event == *hold
                    && old.event != event.event
                    && old.account.incarnation == account.incarnation
                    && old.account.address == account.address
                    && old.issuer.domain == origin.domain
                    && old.sequence != 0
                    && previous.is_some_and(|last| {
                        (old.sequence < last.sequence && old.issuer.at <= last.issuer.at)
                            || old == last
                    })
                    && matches!(
                        old.standing,
                        Standing::Disabled | Standing::Suspended { .. }
                    )
            })
        {
            return Progress::Reject;
        }
        Progress::Next(event)
    }
}

/// The channel host attests which local holding a final closure ends.
/// Members can verify this disposition against their own channel head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipDecision {
    pub issuer: Issuance,
    pub authority: Authority,
    pub holding: Id,
    pub event: Digest,
    /// Active suspension of the closing private Owner at the instant
    /// of closure. No reason, staff identity or successor is disclosed.
    pub suspension: Option<Id>,
    pub grant: Option<Digest>,
    pub operation: Id,
}

impl Sealed for OwnershipDecision {}
impl Statement for OwnershipDecision {
    const PURPOSE: &'static str = "apply account standing";
}

pub struct FinalClosure {
    suspended: bool,
    assignment: Assignment,
    channel: Channel,
    private: bool,
    revision: u64,
    grant: Option<Digest>,
}

/// The current local assignment and accepted designation. Resolve this
/// under the channel lock, separately from the received instruction.
pub struct Holding<'a> {
    /// From independently verified, ordered standing records. A
    /// separate disable may have been signed more recently.
    pub suspension: Option<&'a AccountStanding>,
    pub assignment: &'a Assignment,
    pub head: &'a Authority,
    pub grant: Option<Digest>,
}

impl Signed<OwnershipDecision> {
    pub fn final_closure(
        &self,
        origin: &Origin<'_>,
        event: &Signed<AccountStanding>,
        event_origin: &Origin<'_>,
        previous: Option<&AccountStanding>,
        current: &Holding<'_>,
        now: i64,
    ) -> Option<FinalClosure> {
        let instruction = self.open(&origin.key.key)?;
        if !origin.issued(&instruction.issuer, now)
            || origin.domain != event_origin.domain
            || origin.domain != current.head.channel.host
            || instruction.authority != *current.head
            || instruction.event != event.digest()
            || instruction.holding != current.assignment.holding
        {
            return None;
        }
        let Progress::Next(closure) =
            event.advance(event_origin, &current.assignment.owner, previous, None, now)
        else {
            return None;
        };
        if !closure.settles_holdings() || instruction.issuer.at < closure.issuer.at {
            return None;
        }
        let suspension = if current.head.private {
            if let Some(active) = current.suspension
                && (active.account.incarnation != closure.account.incarnation
                    || active.account.address != closure.account.address
                    || active.issuer.domain != origin.domain
                    || !active.suspends_at(closure.issuer.at)
                    || active.sequence == 0
                    || !previous.is_some_and(|p| {
                        (p == active
                            || (active.sequence < p.sequence && active.issuer.at <= p.issuer.at))
                            && p.standing != Standing::Resumed { hold: active.event }
                    }))
            {
                return None;
            }
            if previous
                .is_some_and(|p| p.suspends_at(closure.issuer.at) && current.suspension != Some(p))
            {
                return None;
            }
            current.suspension.map(|active| active.event)
        } else {
            None
        };
        if instruction.suspension != suspension
            || instruction.grant
                != if suspension.is_some() {
                    None
                } else {
                    current.grant
                }
        {
            return None;
        }
        Some(FinalClosure {
            suspended: suspension.is_some(),
            assignment: current.assignment.clone(),
            channel: current.head.channel.clone(),
            private: current.head.private,
            revision: current.head.revision,
            grant: instruction.grant,
        })
    }
}

pub mod closure;
pub mod leave;
pub mod settlement;
pub mod succession;
pub mod transfer;

#[cfg(test)]
mod tests;
