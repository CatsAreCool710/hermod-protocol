//! Evidence for a distinct set of external Removes. OpenMLS authenticates
//! and resolves MLS objects. This module deals only with Hermod records
//! and opaque bytes returned by the library.

use crate::{
    binding::{Account, Admission, Attempt, Group, Id, Operation},
    control::{AccountStanding, Authority, Issuance, Origin, Standing},
    due::{ActionKind, LEAST_IDLE_DAYS, MOST_IDLE_DAYS, MOST_REMOVALS, SignedChannelAction},
    keys::{MAX_DEVICE_LIST, SignedDeviceList},
    moderation::{SignedPolicy, SignedRoster, first_link},
    objects::{Commit, Manifest, REPLAY_SIDE},
    record::{Digest, Signed, Statement, private::Sealed},
    same_address, valid_key_device,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_COMMIT_DATA: usize = 64 * 1024;
/// One padded 4 KiB block plus the room seal (nonce and tag).
pub const SEALED_JOIN_NOTE: usize = 4096 + 40;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub group: Group,
    pub epoch: u64,
    pub revision: u64,
    pub control_revision: u64,
}

impl Position {
    pub fn matches(&self, a: &Attempt) -> bool {
        self.group == a.group
            && self.epoch == a.base
            && self.revision == a.revision
            && self.control_revision == a.control_revision
    }
    pub fn contains(&self, a: &Admission) -> bool {
        self.group == a.group
            && a.admitted.is_none_or(|at| at <= self.epoch)
            && valid_key_device(&a.device)
            && crate::split_address(&a.account.address)
                .1
                .is_some_and(|h| a.account.at_home(h))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Departure {
    pub place: Admission,
    pub at: i64,
}
impl Sealed for Departure {}
impl Statement for Departure {
    const PURPOSE: &'static str = "leave admission";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Idle {
    pub issuer: Issuance,
    pub place: Admission,
    pub since: i64,
    pub days: u32,
    pub policy: Digest,
}
impl Sealed for Idle {}
impl Statement for Idle {
    const PURPOSE: &'static str = "unrenewed admission";
}

impl Idle {
    /// Derive the expected policy from the independently verified host
    /// and the idle setting in effect when the observation was issued.
    pub fn policy(domain: &str, days: u32) -> Digest {
        Digest::of(
            "room idle policy",
            &[domain.as_bytes(), &days.to_be_bytes()],
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailedRule {
    Admission,
    Ticket,
    Guest,
    DeviceList,
    Kick,
    Invitation,
    Membership,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Refusal(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub witness: Admission,
    pub place: Admission,
    pub rule: FailedRule,
    pub prior: Digest,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub sealed_note: Vec<u8>,
}
impl Sealed for Refusal {}
impl Statement for Refusal {
    const PURPOSE: &'static str = "refused admission";
}

/// Preserve source signatures. A ticket and its signed acceptance remain
/// together under the original room seal, including any signed label.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Cause {
    #[debug("Ban(<redacted>)")]
    Ban {
        rules: SignedPolicy,
        authority: Authority,
    },
    #[debug("Kick(<redacted>)")]
    Kick {
        action: SignedChannelAction,
        authority: Authority,
    },
    #[debug("Left(<redacted>)")]
    Left { departure: Signed<Departure> },
    #[debug("GuestEnded(<redacted>)")]
    GuestEnded {
        admission: Signed<crate::guest::Link>,
        authority: Authority,
    },
    #[debug("Delisted(<redacted>)")]
    Delisted {
        account: Account,
        list: SignedDeviceList,
    },
    #[debug("Closed(<redacted>)")]
    Closed { event: Signed<AccountStanding> },
    #[debug("Retired(<redacted>)")]
    Retired { event: Signed<AccountStanding> },
    #[debug("Idle(<redacted>)")]
    Idle { observation: Signed<Idle> },
    #[debug("Refused(<redacted>)")]
    Refused { report: Signed<Refusal> },
}

/// These are necessary source checks. The application still checks the
/// signed authority chain, list freshness, renewed passes and later facts.
impl Cause {
    /// Signed roster required in addition to the authenticated source.
    pub fn authority(&self) -> Option<&Authority> {
        match self {
            Self::Ban { authority, .. }
            | Self::Kick { authority, .. }
            | Self::GuestEnded { authority, .. } => Some(authority),
            _ => None,
        }
    }

    /// The caller supplies a previously verified authority, pinned to
    /// this channel creation. The source and the replay sidecar cannot
    /// establish that trust themselves. Also check the exact admission
    /// at the action epoch for a kick, and later facts for a ban.
    pub fn authorized_action(
        &self,
        pinned: &Authority,
        signed: &SignedRoster,
        room: &str,
        address: &str,
    ) -> bool {
        if self.authority() != Some(pinned) || Digest(signed.hash()) != pinned.roster {
            return false;
        }
        let Some(roster) = signed.read() else {
            return false;
        };
        if first_link(&roster.origin) != pinned.channel.origin_hash
            || !crate::control::valid_owners(&roster.admins, &pinned.channel.host, pinned.private)
        {
            return false;
        }
        match self {
            Self::Ban { rules, .. } => {
                pinned.binds(signed, Some(rules))
                    && rules
                        .open(&roster.admins, roster.index)
                        .is_some_and(|policy| {
                            policy.room == room
                                && policy.private == pinned.private
                                && !policy.allows(address)
                        })
            }
            Self::Kick { action, .. } => {
                let Some(actor) = roster.admin(&action.by) else {
                    return false;
                };
                action.open(room).is_some_and(|k| {
                    k.kind == ActionKind::Kick && same_address(&k.account, address)
                }) && roster
                    .admins
                    .iter()
                    .all(|a| !same_address(&a.address, address) || a.level < actor.level)
            }
            _ => false,
        }
    }

    /// Verify what an observer without room secrets can check. Members
    /// additionally reproduce the failure using the sealed evidence.
    pub fn refusal_for(
        &self,
        channel: &crate::binding::Channel,
        place: &Admission,
        witness: &Admission,
        proof: &crate::restart::AdmissionProof,
    ) -> Option<Refusal> {
        let Self::Refused { report } = self else {
            return None;
        };
        let r = report.open(&witness.device_key)?;
        let h = proof.scope(channel, place)?;
        (r.witness == *witness
            && witness != place
            && witness.group == place.group
            && r.place == *place
            && r.prior == h.previous?
            && r.sealed_note == proof.sealed_note)
            .then_some(r)
    }

    pub fn covers_departure(&self, place: &Admission) -> bool {
        matches!(self,Self::Left{departure} if departure.open(&place.device_key).is_some_and(|leave|leave.place==*place))
    }
    pub fn covers_delisting(&self, place: &Admission, current: &SignedDeviceList) -> bool {
        let Self::Delisted { account, list } = self else {
            return false;
        };
        account == &place.account
            && list == current
            && list.list.len() <= MAX_DEVICE_LIST
            && list.open(&account.identity).is_some_and(|l| {
                l.address == account.address && !l.has(&place.device, &place.device_key)
            })
    }
    /// For an adopted leaf with an unknown entry epoch the verifier
    /// needs its own record of the same uninterrupted admission in a
    /// verified tree at or before the kick. Never take the observation
    /// from the proposer. An exact entry epoch takes precedence.
    pub fn covers_kick(
        &self,
        place: &Admission,
        position: &Position,
        observed: Option<(&Admission, u64)>,
    ) -> bool {
        let Self::Kick { action, .. } = self else {
            return false;
        };
        position.contains(place)
            && action.open(&place.group.room).is_some_and(|k| {
                k.kind == ActionKind::Kick
                    && same_address(&k.account, &place.account.address)
                    && k.group == place.group.group
                    && k.epoch <= position.epoch
                    && place
                        .admitted
                        .or_else(|| observed.and_then(|(seen, at)| (seen == place).then_some(at)))
                        .is_some_and(|at| at <= k.epoch)
            })
    }
    pub fn covers_closure(&self, place: &Admission, home: &Origin<'_>, now: i64) -> bool {
        let Self::Closed { event } = self else {
            return false;
        };
        event.open(&home.key.key).is_some_and(|e| {
            e.account == place.account
                && e.account.at_home(home.domain)
                && home.issued(&e.issuer, now)
                && e.sequence > 0
                && e.standing == Standing::Closed
        })
    }
    pub fn covers_retirement(&self, place: &Admission, home: &Origin<'_>, now: i64) -> bool {
        let Self::Retired { event } = self else {
            return false;
        };
        event.open(&home.key.key).is_some_and(|e| {
            e.account == place.account
                && e.account.at_home(home.domain)
                && home.issued(&e.issuer, now)
                && e.sequence > 0
                && e.retirement().is_some()
        })
    }
    pub fn covers_idle(
        &self,
        place: &Admission,
        hub: &Origin<'_>,
        policy: Digest,
        observed_since: Option<i64>,
        now: i64,
    ) -> bool {
        let Self::Idle { observation } = self else {
            return false;
        };
        let Some(idle) = observation.open(&hub.key.key) else {
            return false;
        };
        // Both histories must cover the entire policy interval ending
        // at issuance. A host may have seen the update earlier, before
        // the change reached a member or while the room was offline.
        let Some(start) = idle.issuer.at.checked_sub(i64::from(idle.days) * 86400) else {
            return false;
        };
        idle.place == *place
            && hub.issued(&idle.issuer, now)
            && idle.policy == policy
            && policy == Idle::policy(hub.domain, idle.days)
            && (LEAST_IDLE_DAYS..=MOST_IDLE_DAYS).contains(&idle.days)
            && (0..=start).contains(&idle.since)
            && observed_since.is_some_and(|since| (0..=start).contains(&since))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub id: Id,
    pub source: Cause,
}

/// The reference is the hash octets obtained from OpenMLS. No Hermod
/// code computes a proposal reference or parses the PublicMessage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub reference: Digest,
    pub place: Admission,
    pub cause: Id,
    pub overlaps: Vec<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backing {
    pub batch: Id,
    pub targets: Vec<Target>,
    pub evidence: Vec<Evidence>,
}

impl Backing {
    /// The authenticated table is strictly unique. An MLS reference
    /// repeated in the signed commit does not repeat a proof here.
    pub fn complete(&self, at: &Position) -> bool {
        if !at.group.valid()
            || self.targets.is_empty()
            || self.targets.len() > MOST_REMOVALS
            || self.evidence.is_empty()
            || self.evidence.len() > self.targets.len()
            || !self
                .targets
                .windows(2)
                .all(|w| w[0].place.leaf < w[1].place.leaf)
            || !self.evidence.windows(2).all(|w| w[0].id.0 < w[1].id.0)
        {
            return false;
        }
        let mut refs = HashSet::new();
        let mut needed = HashSet::new();
        for target in &self.targets {
            if !at.contains(&target.place)
                || !refs.insert(target.reference)
                || target.overlaps.contains(&target.cause)
                || !target.overlaps.windows(2).all(|w| w[0].0 < w[1].0)
            {
                return false;
            }
            needed.insert(target.cause);
        }
        self.evidence.len() == needed.len() && self.evidence.iter().all(|e| needed.contains(&e.id))
    }

    /// Use only after all senders, proposal types, path and reference
    /// forms have passed MLS intake. Never deduplicate by leaf index.
    pub fn exact<'a>(
        &self,
        at: &Position,
        resolved: impl IntoIterator<Item = (Digest, &'a Admission)>,
    ) -> bool {
        if !self.complete(at) {
            return false;
        }
        let expected: HashMap<_, _> = self
            .targets
            .iter()
            .map(|t| (t.reference, &t.place))
            .collect();
        let mut seen = HashSet::new();
        for (reference, place) in resolved {
            if expected.get(&reference) != Some(&place) {
                return false;
            }
            seen.insert(reference);
        }
        seen.len() == expected.len()
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub enum Content {
    Create,
    Adopt,
    Renew,
    Rotate,
    #[debug("StartOver(<redacted>)")]
    StartOver {
        previous: Digest,
        coverage: Digest,
    },
    #[debug("Join(<redacted>)")]
    Join {
        #[serde(with = "serde_with::As::<crate::B64>")]
        sealed_note: Vec<u8>,
    },
    #[debug("Remove(<redacted>)")]
    Remove {
        backing: Backing,
    },
}

/// Keep the original authenticated data when processing a signed commit.
/// Failure to parse a removal table is an audit finding, never evidence
/// that an unbacked removal was justified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authenticated {
    pub attempt: Attempt,
    pub content: Content,
}
impl Authenticated {
    pub fn sealed_note(&self) -> Option<&[u8]> {
        match &self.content {
            Content::Join { sealed_note } => Some(sealed_note),
            _ => None,
        }
    }

    pub fn valid(&self, at: &Position) -> bool {
        at.group.valid()
            && at.matches(&self.attempt)
            && match (&self.content, self.attempt.operation) {
                (Content::Create, Operation::Create)
                | (Content::StartOver { .. }, Operation::StartOver) => at.epoch == 0,
                (Content::Adopt, Operation::Adopt)
                | (Content::Renew, Operation::Renew)
                | (Content::Rotate, Operation::Rotate) => true,
                (Content::Join { sealed_note }, Operation::Join) => {
                    sealed_note.len() == SEALED_JOIN_NOTE
                }
                (Content::Remove { backing }, Operation::Remove) => backing.complete(at),
                _ => false,
            }
    }

    pub fn encode(&self, at: &Position) -> Option<Vec<u8>> {
        if !self.valid(at) {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_COMMIT_DATA).then_some(bytes)
    }
    pub fn decode(bytes: &[u8], at: &Position) -> Option<Self> {
        if bytes.len() > MAX_COMMIT_DATA {
            return None;
        }
        let data: Self = serde_json::from_slice(bytes).ok()?;
        data.valid(at).then_some(data)
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Proposed(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Proposed {
    pub target: Target,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub proposal: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub issuer: Issuance,
    pub position: Position,
    pub generation: u64,
    pub batch: Id,
    pub held: bool,
    pub remaining: u32,
    /// Mapping for later batches. Deferring a leaf cannot silently
    /// cancel any of the causes attached to its reference.
    pub deferred: Vec<Target>,
    pub proposals: Vec<Proposed>,
    /// Missing records permit staging for audit only.
    pub available: Vec<Evidence>,
    pub missing: Vec<Id>,
    pub canceled: Vec<Cancellation>,
}
impl Sealed for State {}
impl Statement for State {
    const PURPOSE: &'static str = "room removal state";
    const LIMIT: usize = REPLAY_SIDE;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cancellation {
    pub reference: Digest,
    pub cause: Id,
    pub superseding: Superseding,
}

impl Cancellation {
    /// Old proposal bytes can be retired on revocation only while the
    /// room remains held for a different active proposer.
    pub fn revoked_by(
        &self,
        installed: &crate::keylog::Proposer,
        proof: &crate::keylog::VerifiedProposer,
    ) -> bool {
        let Superseding::Revoked { proposer } = &self.superseding else {
            return false;
        };
        proposer.status == crate::keylog::KeyStatus::Revoked
            && proof.status_of(installed) == Some(proposer)
            && proof
                .active()
                .is_some_and(|next| next.generation > installed.generation)
    }
}

/// Proof of the later fact, checked against the same authority and
/// admission as the cause. A member head identifies a verified renewal
/// or an admission change in the accepted chain.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Superseding {
    /// Invalidates references only. Check this status against the
    /// fresh, consistent key log. Causes survive the settings change.
    #[debug("Revoked(<redacted>)")]
    Revoked { proposer: crate::keylog::Proposer },
    #[debug("Rules(<redacted>)")]
    Rules {
        rules: SignedPolicy,
        authority: Authority,
    },
    #[debug("Devices(<redacted>)")]
    Devices { list: SignedDeviceList },
    #[debug("MemberHead(<redacted>)")]
    MemberHead { head: Digest },
    #[debug("Terms(<redacted>)")]
    Terms {
        action: SignedChannelAction,
        authority: Authority,
    },
    #[debug("Admission(<redacted>)")]
    Admission { proof: Digest },
}

impl State {
    fn revoked(&self) -> bool {
        self.canceled
            .iter()
            .any(|c| matches!(c.superseding, Superseding::Revoked { .. }))
    }
    pub fn excluded(&self) -> impl Iterator<Item = &Target> {
        self.proposals
            .iter()
            .map(|p| &p.target)
            .chain(&self.deferred)
    }

    /// Check the signed exclusion set against the independently verified
    /// roster, including the exact device binding of each current target.
    pub fn matches_roster(&self, occupied: &[Admission]) -> bool {
        let places: HashMap<_, _> = occupied.iter().map(|a| (a.leaf, a)).collect();
        let mut leaves = HashSet::new();
        let mut refs = HashSet::new();
        !places.is_empty()
            && (!self.revoked()
                || (self.held && self.proposals.is_empty() && self.deferred.is_empty()))
            && places.len() == occupied.len()
            && occupied.iter().all(|a| self.position.contains(a))
            && self.deferred.len() == self.remaining as usize
            && self
                .deferred
                .windows(2)
                .all(|w| w[0].place.leaf < w[1].place.leaf)
            && self.excluded().all(|t| {
                leaves.insert(t.place.leaf)
                    && refs.insert(t.reference)
                    && places.get(&t.place.leaf) == Some(&&t.place)
                    && !t.overlaps.contains(&t.cause)
                    && t.overlaps.windows(2).all(|w| w[0].0 < w[1].0)
                    && !self.canceled.iter().any(|c| {
                        c.reference == t.reference
                            && (c.cause == t.cause || t.overlaps.contains(&c.cause))
                    })
            })
            && (self.held
                || (leaves.is_empty() && self.missing.is_empty() && self.available.is_empty()))
    }

    pub fn ready_batch(&self) -> Option<Backing> {
        if !self.position.group.valid()
            || !self.held
            || self.revoked()
            || !self.missing.is_empty()
            || self.canceled.iter().any(|c| {
                self.proposals.iter().any(|p| {
                    p.target.reference == c.reference
                        && (p.target.cause == c.cause || p.target.overlaps.contains(&c.cause))
                })
            })
            || self.proposals.len() > MOST_REMOVALS
            || self
                .proposals
                .iter()
                .any(|p| p.proposal.is_empty() || p.proposal.len() > crate::MAX_GROUP_MESSAGE)
        {
            return None;
        }
        let b = Backing {
            batch: self.batch,
            targets: self.proposals.iter().map(|p| p.target.clone()).collect(),
            evidence: self.available.clone(),
        };
        b.complete(&self.position).then_some(b)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nominated {
    pub position: Position,
    pub batch: Id,
    pub session: Id,
    pub expires: i64,
}

/// A lease asks one device to work. It grants no right to commit.
pub const NOMINATION_SECONDS: i64 = 15;
impl Nominated {
    /// The server checks this against its own outstanding lease and
    /// the latest signed state. A refusal cannot cancel the cause.
    pub fn for_device(
        &self,
        binding: &crate::binding::Binding,
        place: &Admission,
        now: i64,
    ) -> bool {
        let c = &binding.challenge;
        self.session == c.session
            && self.expires <= c.expires
            && self.expires > now
            && self.expires
                <= now
                    .saturating_add(NOMINATION_SECONDS)
                    .saturating_add(crate::CLOCK_SKEW_SECONDS)
            && self.position.contains(place)
            && place.group.room == c.room
            && place.account == c.account
            && place.device == binding.membership.cert.device
            && place.device_key.as_slice() == binding.membership.cert.key
            && place.membership_key == binding.membership_key
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    MissingProof,
    Contradicted,
    NoLongerMember,
    TooLarge,
    Unavailable,
    Stale,
    Conflict,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DueRefused {
    pub nomination: Nominated,
    pub by: Admission,
    pub reason: Reason,
}
impl Sealed for DueRefused {}
impl Statement for DueRefused {
    const PURPOSE: &'static str = "refuse nomination";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveWanted {
    pub position: Position,
    pub observer: Admission,
    pub target: Admission,
    pub evidence: Evidence,
}
impl Sealed for RemoveWanted {}
impl Statement for RemoveWanted {
    const PURPOSE: &'static str = "request removal";
    const LIMIT: usize = MAX_COMMIT_DATA;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Pending,
    Accepted,
    Committed,
    Rejected { reason: Reason },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub attempt: Attempt,
    pub submission: Digest,
    pub current: Position,
    pub outcome: Outcome,
    pub winner: Option<Id>,
}
impl Status {
    pub fn answers(&self, pending: &Attempt, digest: Digest) -> bool {
        self.attempt == *pending
            && self.submission == digest
            && match self.outcome {
                Outcome::Accepted | Outcome::Committed => {
                    self.winner == Some(pending.attempt)
                        && self.current.group == pending.group
                        && self.current.revision >= pending.revision
                        && self.current.control_revision >= pending.control_revision
                        && match pending.operation {
                            Operation::Repair | Operation::Control => {
                                pending.base == self.current.epoch
                            }
                            _ => pending.base.checked_add(1) == Some(self.current.epoch),
                        }
                }
                Outcome::Rejected { .. } => self.winner != Some(pending.attempt),
                Outcome::Pending | Outcome::Unknown => self.winner.is_none(),
            }
    }
}

/// Exact stored commit plus the manifest for the original proposal bytes,
/// installed key history and admission evidence needed to replay it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomCommit {
    pub commit: Commit,
    pub replay: Manifest,
    pub sequence: u64,
}

/// Exact public evidence used for a single accepted transition. The
/// installed generation applies before the commit. A setting change
/// carries its successor separately. Signed source facts remain in the
/// original commit's authenticated data.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ReplayEvidence(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ReplayEvidence {
    pub actor: Admission,
    pub installed: Option<crate::keylog::Proposer>,
    pub successor: Option<crate::keylog::Proposer>,
    pub proposals: Vec<Proposed>,
    /// One signed roster per distinct roster hash in the authenticated
    /// backing. The trust anchor comes from the receiver's channel chain.
    pub rosters: Vec<SignedRoster>,
}

/// A large active announcement uses the same bounded transfer as replay.
/// Each signed record is checked separately against the receiver's pins.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Announcement(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Announcement {
    pub state: Signed<State>,
    pub rosters: Vec<SignedRoster>,
}

/// Exact set and deterministic order. Supplied records never establish
/// a new authority. Missing links must be fetched before acting.
pub fn matches_authorities(evidence: &[Evidence], rosters: &[SignedRoster]) -> bool {
    let mut hashes: Vec<_> = evidence
        .iter()
        .filter_map(|e| e.source.authority().map(|a| a.roster.0))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes.len() == rosters.len()
        && hashes
            .iter()
            .zip(rosters)
            .all(|(hash, roster)| *hash == roster.hash() && roster.read().is_some())
}

impl RoomCommit {
    /// Rebind the original digest to this read. No part of a clear
    /// start or a superseded joining export is available on replay.
    pub fn fetch(&self, kind: crate::objects::Object) -> Option<Manifest> {
        use crate::objects::{Object, Transfer};
        let Transfer::Fetch { snapshot } = self.replay.transfer else {
            return None;
        };
        if self.replay.object != Object::ReplayEvidence
            || !self.replay.valid()
            || self.replay.scope != self.commit.attempt
            || !self.commit.valid()
            || self.commit.attempt.base.checked_add(1) != Some(self.sequence)
        {
            return None;
        }
        if kind == Object::ReplayEvidence {
            return Some(self.replay.clone());
        }
        if !matches!(kind, Object::Commit | Object::SealedJoin) {
            return None;
        }
        let mut m = self
            .commit
            .objects
            .iter()
            .find(|m| m.object == kind)?
            .clone();
        m.transfer = Transfer::Fetch { snapshot };
        m.valid().then_some(m)
    }
}

#[cfg(test)]
mod tests;
