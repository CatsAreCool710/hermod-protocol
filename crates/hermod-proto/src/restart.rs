//! The member-authenticated chain and fresh-group recovery records.
//! Every verifier supplies its *own* authenticated anchor, occupied leaves,
//! currently entitled places and verified causes.

use crate::{
    binding::{Account, Admission, Attempt, Channel, Group, Id, Operation},
    control::{Assignment, Authority, Issuance, Origin},
    objects::{Commit, Manifest, Object, Transfer},
    proposed::{Position, Proposed},
    record::{Digest, Signed, Statement, private::Sealed},
    split_address, valid_key_device,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub mod approval;
pub mod handshake;
pub mod invitation;
pub mod replay;
pub mod staging;

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[debug("Device(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub account: Account,
    pub id: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: [u8; 32],
}
impl From<&Admission> for Device {
    fn from(a: &Admission) -> Self {
        Self {
            account: a.account.clone(),
            id: a.device.clone(),
            key: a.device_key,
        }
    }
}
impl Device {
    pub fn valid(&self) -> bool {
        valid_key_device(&self.id)
            && split_address(&self.account.address)
                .1
                .is_some_and(|h| self.account.at_home(h))
    }
}

/// Signed by the acting device after staging the exact resulting tree.
/// The predecessor is a signed head digest, including across generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub channel: Channel,
    pub previous: Option<Digest>,
    pub attempt: Attempt,
    pub epoch: u64,
    pub context: Digest,
    pub tree: Digest,
    pub commit: Digest,
    pub actor: Admission,
}
impl Sealed for Head {}
impl Statement for Head {
    const PURPOSE: &'static str = "accepted group head";
}

/// Bind the sealed note twice on a self-join. The MLS signature covers
/// the AAD. The device signature also authenticates the extracted bytes
/// when the previous epoch has aged out of replay.
impl Head {
    pub fn commitment(op: Operation, wire: &[u8], note: Option<&[u8]>) -> Option<Digest> {
        if wire.is_empty() || wire.len() > crate::MAX_GROUP_MESSAGE {
            return None;
        }
        match (op, note) {
            (Operation::Join, Some(bytes)) if bytes.len() == crate::proposed::SEALED_JOIN_NOTE => {
                Some(Digest::of("public self-join", &[wire, bytes]))
            }
            (Operation::Join, _) | (_, Some(_)) => None,
            (_, None) => Some(Digest::of("public group commit", &[wire])),
        }
    }
}

/// Retained with the exact occupied admission. The original commit
/// lives inside the room seal. No tree, plaintext ticket or room key.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("AdmissionProof(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct AdmissionProof {
    pub head: Signed<Head>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub sealed_join: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub sealed_note: Vec<u8>,
}

impl AdmissionProof {
    /// Check only the public scope. Members additionally open the copy,
    /// check the signed commitment and judge the underlying invitation.
    pub fn scope(&self, channel: &Channel, place: &Admission) -> Option<Head> {
        (self.sealed_note.len() == crate::proposed::SEALED_JOIN_NOTE
            && !self.sealed_join.is_empty()
            && self.sealed_join.len() <= crate::MAX_GROUP_MESSAGE)
            .then_some(())?;
        self.head.join(channel, place)
    }
}

impl Signed<Head> {
    /// Check the device's original self-join at this exact admission.
    pub(crate) fn join(&self, channel: &Channel, place: &Admission) -> Option<Head> {
        let head = self.open(&place.device_key)?;
        let a = &head.attempt;
        (head.actor == *place
            && head.channel == *channel
            && head.previous.is_some()
            && a.operation == Operation::Join
            && a.group == place.group
            && a.group.valid()
            && a.base.checked_add(1) == Some(head.epoch)
            && place.admitted == Some(head.epoch))
        .then_some(head)
    }

    /// The caller obtains the expected actor from authenticated MLS and
    /// checks all digests against the verified result. A newly supplied
    /// head or a server count cannot initialize a replacement's trust.
    pub fn follows(&self, expected: &Head, previous: Option<(&Signed<Head>, &Head)>) -> bool {
        let a = &expected.attempt;
        if self.open(&expected.actor.device_key).as_ref() != Some(expected)
            || a.base.checked_add(1) != Some(expected.epoch)
            || !a.group.valid()
            || expected.actor.group != a.group
            || !Device::from(&expected.actor).valid()
            || expected.actor.admitted.is_some_and(|n| n > expected.epoch)
        {
            return false;
        }
        match (a.operation, previous) {
            (Operation::Create, None) => expected.previous.is_none() && a.base == 0,
            (Operation::Adopt, None) => expected.previous.is_none(),
            (Operation::Create | Operation::Adopt | Operation::Repair | Operation::Control, _)
            | (_, None) => false,
            (op, Some((signed, old))) => {
                let prior = &old.attempt;
                expected.previous == Some(signed.digest())
                    && old.channel == expected.channel
                    && signed.open(&old.actor.device_key).as_ref() == Some(old)
                    && prior.attempt != a.attempt
                    && prior.revision <= a.revision
                    && prior.control_revision <= a.control_revision
                    && if op == Operation::StartOver {
                        prior.group.generation.checked_add(1) == Some(a.group.generation)
                            && prior.group.group != a.group.group
                            && a.base == 0
                    } else {
                        prior.group == a.group && old.epoch == a.base
                    }
            }
        }
    }
}

/// Identity of the signed evidence that established a continuing place.
/// The original records, including the room-sealed invitation, must be
/// retained and verified while this place depends on them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Basis {
    Invitation {
        proof: Digest,
    },
    Admission {
        place: Admission,
        head: Digest,
        acceptance: Digest,
    },
    Owner {
        assignment: Assignment,
        acceptance: Digest,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    pub account: Account,
    pub authority: Authority,
    pub basis: Basis,
    pub listener: bool,
    pub guest_until: Option<i64>,
}
impl Basis {
    /// The account can keep its place after its last device leaves the
    /// tree. Establish the issuer's authority in the original room first.
    pub fn invitation(
        room: &str,
        account: &Account,
        issuer: &[u8],
        ticket: &crate::TicketRecord,
        accepted: &crate::JoinAccept,
    ) -> Option<Self> {
        (crate::same_address(&accepted.address, &account.address)
            && accepted.holds(room, &account.identity)
            && ticket.holds(room, issuer)
            && ticket.taken_with(room, accepted))
        .then(|| Self::Invitation {
            proof: Digest::of(
                "private continuing place",
                &[
                    room.as_bytes(),
                    issuer,
                    &ticket.signature,
                    &account.identity,
                    &account.incarnation.0,
                    &accepted.signature,
                    &accepted.proof,
                ],
            ),
        })
    }
}

impl Sealed for Place {}
impl Statement for Place {
    const PURPOSE: &'static str = "channel place";
}

impl Signed<Place> {
    /// Derive the expected terms independently from actual signed
    /// admission or ownership records. A signed statement alone does
    /// not establish a right or rule out a later revocation.
    pub fn confirms(&self, expected: &Place, issuer: &[u8; 32]) -> bool {
        self.open(issuer).as_ref() == Some(expected)
            && match &expected.basis {
                Basis::Invitation { .. } => expected.authority.private,
                Basis::Admission { place, .. } => {
                    place.account == expected.account && place.group.valid()
                }
                Basis::Owner { assignment, .. } => {
                    expected.account.at_home(&expected.authority.channel.host)
                        && assignment.owner == expected.account
                        && expected.guest_until.is_none()
                }
            }
    }
}

/// Every item here must already have passed MLS verification, authority,
/// effective-time and supersession checks. Multiple valid causes for a
/// single admission can share the *same* external proposal.
pub struct Covered<'a> {
    pub admission: &'a Admission,
    pub reference: Digest,
    pub scope: Scope,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Device,
    Account,
}

/// An in-memory comparison, never deserialized from a peer.
pub struct Coverage {
    position: Position,
    accounts: HashSet<Account>,
    devices: HashSet<Device>,
}

impl Coverage {
    pub fn compare<'a>(
        position: &Position,
        occupied: &[Admission],
        verified: impl IntoIterator<Item = Covered<'a>>,
    ) -> Option<Self> {
        let mut leaves = HashMap::new();
        if !position.group.valid()
            || occupied.is_empty()
            || !occupied
                .iter()
                .all(|a| position.contains(a) && leaves.insert(a.leaf, a).is_none())
        {
            return None;
        }
        let mut refs = HashMap::new();
        let mut targets = HashMap::new();
        let mut accounts = HashSet::new();
        let mut devices = HashSet::new();
        for c in verified {
            let a = c.admission;
            if leaves.get(&a.leaf) != Some(&a)
                || refs
                    .insert(c.reference, a.leaf)
                    .is_some_and(|old| old != a.leaf)
                || targets
                    .insert(a.leaf, c.reference)
                    .is_some_and(|old| old != c.reference)
            {
                return None;
            }
            devices.insert(Device::from(a));
            if c.scope == Scope::Account {
                accounts.insert(a.account.clone());
            }
        }
        (targets.len() == leaves.len()).then(|| Self {
            position: position.clone(),
            accounts,
            devices,
        })
    }
    pub fn position(&self) -> &Position {
        &self.position
    }

    /// Persist the exclusion scope checked by OpenMLS before the old
    /// tree goes away. A device exclusion covers either key or local id.
    pub fn exclusions(&self) -> impl Iterator<Item = (&Device, Scope)> {
        self.devices.iter().map(|d| {
            (
                d,
                if self.accounts.contains(&d.account) {
                    Scope::Account
                } else {
                    Scope::Device
                },
            )
        })
    }

    /// The device and place are independently verified against current
    /// authority, directory, standing and bans. Preserve all restrictions.
    pub fn allows(
        &self,
        authority: &Authority,
        device: &Device,
        current: &Place,
        now: i64,
    ) -> bool {
        device.valid()
            && current.account == device.account
            && current.guest_until.is_none_or(|expiry| now < expiry)
            && match &current.basis {
                Basis::Invitation { .. } => authority.private,
                Basis::Admission { place, .. } => place.account == device.account,
                Basis::Owner { assignment, .. } => {
                    device.account.at_home(&authority.channel.host)
                        && assignment.owner == device.account
                        && current.guest_until.is_none()
                }
            }
            && current.authority.private == authority.private
            && current.authority.channel == authority.channel
            && current.authority.revision <= authority.revision
            && authority.revision == self.position.control_revision
            && !self.accounts.contains(&device.account)
            && !self
                .devices
                .iter()
                .any(|d| d.key == device.key || (d.account == device.account && d.id == device.id))
    }
}

/// The signed frozen manifest belongs to one accepted head and snapshot.
/// Evidence pages bind original proposals and backing, authority, current
/// admissions and the ordered public key generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartState {
    pub issuer: Issuance,
    pub authority: Authority,
    pub position: Position,
    pub installed: u64,
    pub head: Signed<Head>,
    pub snapshot: Id,
    pub tree: Manifest,
    pub sealed_info: Manifest,
    pub evidence: Vec<Manifest>,
}
impl Sealed for RestartState {}
impl Statement for RestartState {
    const PURPOSE: &'static str = "frozen restart state";
    const LIMIT: usize = crate::MAX_GROUP_MESSAGE;
}

impl RestartState {
    pub fn binds(&self, anchor: &Head, hub: &Origin<'_>, now: i64) -> bool {
        let at = &self.position;
        let scope = &self.tree.scope;
        let fits = |m: &Manifest, object| {
            m.object == object
                && m.valid()
                && m.transfer
                    == Transfer::Fetch {
                        snapshot: self.snapshot,
                    }
                && m.scope == *scope
        };
        self.authority.channel == anchor.channel
            && anchor.channel.host == hub.domain
            && hub.issued(&self.issuer, now)
            && self.installed > 0
            && self.authority.revision == at.control_revision
            && self.head.open(&anchor.actor.device_key).as_ref() == Some(anchor)
            && anchor.attempt.group == at.group
            && anchor.epoch == at.epoch
            && anchor.attempt.control_revision <= at.control_revision
            && anchor.attempt.revision <= at.revision
            && at.matches(scope)
            && scope.operation == Operation::StartOver
            && fits(&self.tree, Object::PublicTree)
            && fits(&self.sealed_info, Object::SealedInfo)
            && !self.evidence.is_empty()
            && self
                .evidence
                .iter()
                .all(|m| fits(m, Object::RestartEvidence))
            && self
                .evidence
                .iter()
                .map(|m| m.digest)
                .collect::<HashSet<_>>()
                .len()
                == self.evidence.len()
    }
}

/// One evidence page. Preserve source records as signed. Look up every
/// linked record by digest before evaluating coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartPage {
    pub snapshot: Id,
    pub proposals: Vec<Proposed>,
    pub causes: Vec<crate::proposed::Evidence>,
    pub admissions: Vec<Signed<Place>>,
    pub supporting: Vec<Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartOver {
    pub frozen: Digest,
    pub previous: Digest,
    /// HPKE recipient derived from the old room key for this exact head.
    pub handshakes: [u8; 32],
    pub starter: Device,
    pub place: Digest,
    pub create: Commit,
}
impl Sealed for StartOver {}
impl Statement for StartOver {
    const PURPOSE: &'static str = "start over";
}

impl Signed<StartOver> {
    pub fn checks(
        &self,
        old: &Signed<RestartState>,
        snapshot: &RestartState,
        hub: &Origin<'_>,
        device: &Device,
        place: &Signed<Place>,
        private: bool,
    ) -> Option<StartOver> {
        let start = self.open(&device.key)?;
        let a = &start.create.attempt;
        let at = &snapshot.position;
        (snapshot.authority.private == private
            && start.starter == *device
            && start.place == place.digest()
            && start.frozen == old.digest()
            && old.open(&hub.key.key).as_ref() == Some(snapshot)
            && start.previous == snapshot.head.digest()
            && start.handshakes != [0; 32]
            && a.operation == Operation::StartOver
            && start.create.valid()
            && a.base == 0
            && a.revision == at.revision
            && a.control_revision == at.control_revision
            && a.group.group != at.group.group
            && (a.group.room != at.group.room) == private
            && at.group.generation.checked_add(1) == Some(a.group.generation))
        .then_some(start)
    }
}

/// Minimal durable receipt. No evidence bundle or joining key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restarted {
    pub issuer: Issuance,
    pub channel: Channel,
    pub previous: Digest,
    pub accepted: Digest,
    pub next: Digest,
    pub approval: Option<Digest>,
    pub attempt: Attempt,
}
impl Sealed for Restarted {}
impl Statement for Restarted {
    const PURPOSE: &'static str = "channel restarted";
}

pub const GRANT_SECONDS: i64 = 7 * 86400;

/// Signed headers for the original transition. Fetch separately from
/// the receipt and from the bound, sealed evidence pages. Never include
/// the clear starting export, room secret or a history hand-off.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("RestartHeaders(<redacted>)")]
pub struct RestartHeaders {
    pub control: Option<Box<replay::Control>>,
    pub state: Signed<RestartState>,
    pub request: Signed<StartOver>,
    pub head: Signed<Head>,
    pub starter: Device,
    pub place: Signed<Place>,
}

/// An offline reviewer first obtains only the key for the retained
/// verification bundle. A separate fresh recipient is required for
/// access to the room itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Evidence,
    Room,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("RestartKeyRequest(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct RestartKeyRequest {
    pub purpose: Purpose,
    pub channel: Channel,
    pub group: Group,
    pub receipt: Digest,
    pub recipient: Device,
    pub challenge: Id,
    pub issued: i64,
    pub expires: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub hpke: [u8; 32],
}
impl Sealed for RestartKeyRequest {}
impl Statement for RestartKeyRequest {
    const PURPOSE: &'static str = "private restart recipient";
}

impl Signed<RestartKeyRequest> {
    pub fn recipient(
        &self,
        device: &Device,
        channel: &Channel,
        group: &Group,
        receipt: Digest,
        now: i64,
    ) -> Option<RestartKeyRequest> {
        let r = self.open(&device.key)?;
        (r.recipient == *device
            && device.valid()
            && r.channel == *channel
            && r.group == *group
            && group.valid()
            && r.receipt == receipt
            && r.issued <= now.saturating_add(crate::CLOCK_SKEW_SECONDS)
            && now < r.expires
            && r.expires
                .checked_sub(r.issued)
                .is_some_and(|age| age <= GRANT_SECONDS)
            && r.hpke != [0; 32]
            && r.hpke != device.key)
            .then_some(r)
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("RestartKeyGrant(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct RestartKeyGrant {
    pub request: Digest,
    /// Signed head of the checked group at the moment of issue.
    pub head: Digest,
    pub by: Admission,
    pub expires: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub sealed_key: Vec<u8>,
}
impl Sealed for RestartKeyGrant {}
impl Statement for RestartKeyGrant {
    const PURPOSE: &'static str = "private restart grant";
}

impl Signed<RestartKeyGrant> {
    pub fn grant(
        &self,
        signer: &Admission,
        request: &Signed<RestartKeyRequest>,
        recipient: &RestartKeyRequest,
        now: i64,
    ) -> Option<RestartKeyGrant> {
        let g = self.open(&signer.device_key)?;
        (g.request == request.digest()
            && g.head != Digest([0; 32])
            && request
                .recipient(
                    &recipient.recipient,
                    &recipient.channel,
                    &signer.group,
                    recipient.receipt,
                    now,
                )
                .as_ref()
                == Some(recipient)
            && g.by == *signer
            && now < g.expires
            && g.expires <= recipient.expires
            && !g.sealed_key.is_empty())
        .then_some(g)
    }
}

#[cfg(test)]
mod tests;
