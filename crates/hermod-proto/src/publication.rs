//! A private pass ends before publication. Only the Owner sees the
//! complete preview. The removal carries one independently signed end
//! per account so even a large publication fits across multiple commits.
use crate::{
    JoinAccept, Reach, TicketRecord,
    binding::{Account, Admission, Id},
    control::{Assignment, Authority},
    keys::channel_room_id,
    moderation::{ChannelState, Level},
    proposed::{Position, SEALED_JOIN_NOTE},
    record::{Digest, Signed, Statement, private::Sealed},
};
use serde::{Deserialize, Serialize};

pub const PAGE: usize = 32;

/// Verify the original issuer against the authority at admission.
/// A subsequent private key change does not reissue a ticket.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("GuestPass(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct GuestPass {
    pub account: Account,
    pub issued_in: String,
    pub issuer: [u8; 32],
    pub ticket: TicketRecord,
    pub accept: JoinAccept,
}

impl GuestPass {
    pub fn valid(&self) -> bool {
        self.accept.is_guest()
            && crate::valid_room(&self.issued_in)
            && crate::same_address(&self.account.address, &self.accept.address)
            && self.accept.holds(&self.issued_in, &self.account.identity)
            && self.ticket.holds(&self.issued_in, &self.issuer)
            && self.ticket.taken_with(&self.issued_in, &self.accept)
    }
    pub fn digest(&self) -> Digest {
        Digest::of(
            "publication pass",
            &[&serde_json::to_vec(self).expect("pass record")],
        )
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Destination(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub name: String,
    pub reach: Reach,
}

impl Destination {
    pub fn room(&self, host: &str) -> Option<String> {
        (crate::validate_channel_name(&self.name).ok()? == self.name)
            .then(|| channel_room_id(&self.name, host, self.reach))
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Publication(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub authority: Authority,
    pub owner: Assignment,
    pub at: Position,
    pub destination: String,
    pub count: u32,
    pub passes: Digest,
}

impl Publication {
    /// Recompute on the device after assembling the ordered preview,
    /// and under the writer before ending any passes.
    pub fn review(
        authority: Authority,
        owner: Assignment,
        at: Position,
        destination: &Destination,
        passes: &[GuestPass],
    ) -> Option<Self> {
        let host = &authority.channel.host;
        let destination = destination.room(host)?;
        if !authority.private
            || !owner.owner.at_home(host)
            || !at.group.valid()
            || destination == at.group.room
            || at.control_revision != authority.revision
            || !passes
                .windows(2)
                .all(|p| p[0].account.address < p[1].account.address)
            || passes
                .iter()
                .any(|p| !p.valid() || p.account == owner.owner)
        {
            return None;
        }
        let count = passes.len().try_into().ok()?;
        let hashes = passes.iter().map(GuestPass::digest).collect::<Vec<_>>();
        let passes = Digest::of(
            "publication guest list",
            &[&serde_json::to_vec(&hashes).ok()?],
        );
        Some(Self {
            authority,
            owner,
            at,
            destination,
            count,
            passes,
        })
    }

    /// Independently supplied effective authority, including succession.
    pub fn authorized(&self, head: &Authority, owner: &Assignment, state: &ChannelState) -> bool {
        let who = &owner.owner;
        self.authority == *head
            && self.owner == *owner
            && head.private
            && who.at_home(&head.channel.host)
            && self.at.group.valid()
            && self.at.control_revision == head.revision
            && crate::valid_room(&self.destination)
            && self.destination != self.at.group.room
            && state
                .rosters
                .last()
                .is_some_and(|r| head.binds(r, state.policy.as_ref()))
            && state.inheritance.as_ref().map(|p| p.digest()) == head.transition
            && state
                .admins_at(None, &head.channel.host, true)
                .is_some_and(|admins| {
                    admins.roster.admin(&who.identity).is_some_and(|a| {
                        a.level == Level::Owner && crate::same_address(&who.address, &a.address)
                    })
                })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub plan: Publication,
    pub offset: u32,
    pub guests: Vec<GuestPass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndPass {
    pub plan: Publication,
    pub confirmation: Id,
    pub account: Account,
    pub pass: Digest,
    pub seal: Digest,
}
impl Sealed for EndPass {}
impl Statement for EndPass {
    const PURPOSE: &'static str = "end private guest pass before publication";
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("PassEnd(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct PassEnd {
    pub signed: Signed<EndPass>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub sealed: Vec<u8>,
}

impl PassEnd {
    pub fn verify(&self, owner: &Assignment) -> Option<EndPass> {
        let end = self.signed.open(&owner.owner.identity)?;
        let plan = &end.plan;
        (plan.owner == *owner
            && plan.authority.private
            && plan.count > 0
            && plan.at.group.valid()
            && plan.at.control_revision == plan.authority.revision
            && owner.owner.at_home(&plan.authority.channel.host)
            && crate::valid_room(&plan.destination)
            && plan.destination != plan.at.group.room
            && end.account != owner.owner
            && self.sealed.len() == SEALED_JOIN_NOTE
            && end.seal == Digest::of("sealed publication pass", &[&self.sealed]))
        .then_some(end)
    }
}

impl EndPass {
    /// A later admission never inherits the old removal, even on
    /// the same device. Members must also open and check the pass.
    pub fn covers(&self, place: &Admission, current: &Position) -> bool {
        let base = &self.plan.at;
        self.account == place.account
            && base.contains(place)
            && current.contains(place)
            && base.epoch <= current.epoch
            && base.revision <= current.revision
            && base.control_revision <= current.control_revision
    }
    pub fn matches(&self, pass: &GuestPass) -> bool {
        self.account == pass.account && self.pass == pass.digest() && pass.valid()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndPage {
    pub destination: Destination,
    pub offset: u32,
    pub decisions: Vec<PassEnd>,
}
