//! Version 1 device, room and server control messages. The transport
//! carries exact signed bodies. Never reserialize received evidence
//! before checking it or record a successful delivery on a partial read.

use crate::{
    binding::{
        Account, Admission, Attempt, Authorization, Challenge, Id, Operation, Proof, Session,
    },
    control::{
        AccountStanding, Assignment, Authority, Origin, OwnerChange,
        settlement::*,
        transfer::{ContinueRoster, TransferComplete},
    },
    keylog::{Lookup, ProposerProof},
    keys::SignedDeviceList,
    objects::{Commit, Manifest, Part},
    proposed::{
        Departure, DueRefused, Nominated, Position, Reason, RemoveWanted, RoomCommit, State, Status,
    },
    record::{Digest, Signed},
    restart::{Head, RestartKeyGrant, RestartKeyRequest, RestartState, Restarted, StartOver},
};
use serde::{Deserialize, Serialize};

/// Requests retained at the home. Reauthenticate before disclosing
/// assignments or making an account deletion plan.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountRequest {
    ReviewIdentity {
        operation: Id,
        mode: crate::identity::Mode,
        cursor: Option<crate::identity::Cursor>,
    },
    /// One signed holding per frame, never the entire set.
    StageIdentity {
        proof: Box<crate::identity::Proof>,
        continuation: Box<crate::identity::Continuation>,
    },
    ReplaceIdentity {
        change: Box<crate::identity::Replace>,
    },
    IdentityReceipt {
        operation: Id,
        consent: Digest,
    },
    CheckRetirement {
        query: crate::retirement::Query,
    },
    OwnedChannels {
        page: OwnedChannels,
    },
    DeletionPlan {
        request: Id,
    },
    CancelDeletion {
        plan: Id,
    },
    DeleteAccount {
        confirmation: Signed<DeleteAccount>,
    },
    Acknowledge {
        notice: Id,
        revision: u64,
    },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountResult {
    IdentityReview {
        page: Box<crate::identity::ReviewPage>,
    },
    IdentityStaged {
        approval: Digest,
    },
    IdentityRetired {
        event: Signed<AccountStanding>,
    },
    Retirement {
        answer: Signed<crate::retirement::Answer>,
    },
    OwnedPage {
        page: OwnedPage,
    },
    DeletionPlan {
        plan: AccountDeletionPlan,
        challenge: Id,
    },
    DeletionResult {
        decision: DeletionResult,
    },
    Change {
        notice: MemberNotice,
    },
    Offer {
        change: Signed<OwnerChange>,
    },
    Receipt {
        receipt: Signed<ControlReceipt>,
    },
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Mutation(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Mutation {
    pub attempt: Attempt,
    pub signature: Authorization,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Advance {
        commit: Commit,
        head: Signed<Head>,
        guest: Option<Signed<crate::guest::Link>>,
    },
    Repair {
        snapshot: Id,
        context: Digest,
        tree: Digest,
        commit: Commit,
    },
    StartOver {
        request: Signed<StartOver>,
        head: Signed<Head>,
        guest: Option<Signed<crate::guest::Link>>,
    },
    Owner {
        request: Signed<OwnerChange>,
    },
    /// Required for private successor offers and positive replies.
    Conditional {
        request: Signed<OwnerChange>,
        signature: crate::control::succession::Signature,
    },
    TransferComplete {
        transfer: Box<TransferComplete>,
    },
    ContinueRoster {
        link: Box<ContinueRoster>,
    },
    Grant {
        grant: Signed<RestartKeyGrant>,
    },
    /// Ask for routing under the member's current session. No report,
    /// evidence or local report id is part of the signed request.
    CaseRoute {
        channel: crate::binding::Channel,
        case: Id,
    },
}
impl Mutation {
    /// Session and signature first. Check operation, manifest and signer
    /// before passing the typed change on for the actual authority and
    /// MLS checks under the current position.
    pub fn verified(
        &self,
        session: &Session,
        current: &SignedDeviceList,
        now: i64,
    ) -> Option<Change> {
        let a = &self.attempt;
        if !session.verifies(current, now, a, &self.body, &self.signature) {
            return None;
        }
        let change: Change = serde_json::from_slice(&self.body).ok()?;
        let key = &session.binding().membership.cert.key;
        let checks = |head: &Signed<Head>, guest: &Option<Signed<crate::guest::Link>>| {
            head.open(key).is_some_and(|h| {
                h.attempt == *a
                    && guest
                        .as_ref()
                        .is_none_or(|link| link.for_head(head, &h).is_some())
                    && h.actor.account == session.binding().challenge.account
                    && h.actor.device == session.binding().membership.cert.device
                    && h.actor.device_key.as_slice() == key
                    && h.actor.membership_key == session.binding().membership_key
            })
        };
        let valid = match &change {
            Change::Advance {
                commit,
                head,
                guest,
            } => {
                !matches!(
                    a.operation,
                    Operation::Control | Operation::Repair | Operation::StartOver
                ) && commit.attempt == *a
                    && commit.valid()
                    && checks(head, guest)
            }
            Change::Repair { commit, .. } => {
                a.operation == Operation::Repair && commit.attempt == *a && commit.valid()
            }
            Change::StartOver {
                request,
                head,
                guest,
            } => {
                a.operation == Operation::StartOver
                    && request
                        .open(key)
                        .is_some_and(|s| s.create.attempt == *a && s.create.valid())
                    && checks(head, guest)
            }
            Change::CaseRoute { channel, case } => {
                let c = &session.binding().challenge;
                a.operation == Operation::Control
                    && a.attempt == *case
                    && channel.host == c.hub
                    && c.home != c.hub
            }
            Change::Owner { .. }
            | Change::Conditional { .. }
            | Change::TransferComplete { .. }
            | Change::ContinueRoster { .. }
            | Change::Grant { .. } => a.operation == Operation::Control,
        };
        valid.then_some(change)
    }
    pub fn digest(&self) -> Digest {
        Digest::of("room mutation body", &[&self.body])
    }
}

/// Host-facing operations. A departure remains independently signed and
/// deliverable during suspension without an open MLS session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Only in the authenticated frozen group, before submission.
    CutoverMember {
        member: Box<crate::binding::CutoverMember>,
    },
    /// Resolve before creating an invitation. Carries no room or peer list.
    ContactIdentity {
        address: String,
    },
    /// Bound to the recipient's session. Retry the same signed bytes.
    ConfirmContact {
        agreement: Box<crate::contact::Agreement>,
    },
    ContactStatus {
        invitation: Digest,
    },
    /// Local only, scoped to the device binding's room. Owners may
    /// look up an eligible candidate. Recipients can read their own offer.
    Ownership {
        candidate: Option<String>,
        offer: Option<Digest>,
    },
    Proposer {
        lookup: Lookup,
    },
    Challenge {
        room: String,
    },
    Bind {
        proof: Box<Proof>,
    },
    State {
        room: String,
    },
    Snapshot {
        position: Position,
    },
    Admissions {
        position: Position,
        snapshot: Id,
        after: Option<u32>,
    },
    AdmissionProof {
        position: Position,
        snapshot: Id,
        leaf: u32,
    },
    LeaveInfo {
        position: Position,
        cursor: Option<crate::control::leave::Cursor>,
    },
    Leave {
        /// Lookup hint only. Match the signed departure against the
        /// exact occupied admission, even for a device opening no room.
        place: Box<Admission>,
        departure: Signed<Departure>,
    },
    RemoveWanted {
        report: Signed<RemoveWanted>,
    },
    Volunteer {
        position: Position,
        batch: Id,
    },
    DueRefused {
        refusal: Signed<DueRefused>,
    },
    Upload {
        part: Part,
    },
    Submit {
        mutation: Mutation,
    },
    Status {
        attempt: Attempt,
        submission: Digest,
    },
    Fetch {
        manifest: Manifest,
        index: u8,
    },
    Replay {
        position: Position,
        snapshot: Id,
        after: u64,
    },
    SnapshotFailed {
        position: Position,
        snapshot: Id,
        reason: Reason,
    },
    RestartState {
        position: Position,
    },
    /// Sent on the destination binding. Look up the previous binding
    /// on this same device connection. Neither binding opens a room.
    StageRestart {
        previous: Id,
        signed: Signed<crate::restart::staging::Stage>,
        mutation: Mutation,
    },
    RestartReview {
        position: Position,
    },
    RestartResult {
        attempt: Attempt,
    },
    /// A continuing device may still be bound in the previous room.
    /// Resolve only the exact creation and predecessor group.
    RestartFollow {
        channel: crate::binding::Channel,
        previous: crate::binding::Group,
    },
    Succession {
        request: Signed<crate::control::succession::delivery::Lookup>,
    },
    RetiredHandshake {
        request: Signed<crate::restart::handshake::Lookup>,
    },
    RestartInvitation {
        request: Signed<crate::restart::invitation::Lookup>,
    },
    RestartProof {
        attempt: Attempt,
        anchor: Box<crate::restart::replay::Anchor>,
    },
    NextRestartKey {
        position: Position,
        after: Option<Digest>,
    },
    ApproveRestart {
        approval: crate::restart::approval::Approval,
    },
    RestartKey {
        request: Signed<RestartKeyRequest>,
    },
}

impl Request {
    /// Both ends of a live federation link check the same login,
    /// destination and selector before dispatch. An eligible route
    /// still requires the host's challenge, access and mutation checks.
    pub fn routed(
        &self,
        hub: &str,
        home: &str,
        login: &crate::binding::RemoteLogin,
        selector: Option<Id>,
    ) -> bool {
        if self.needs_session() != selector.is_some()
            || hub == home
            || !login.belongs_to(home, &login.account.address)
            || crate::federation::federation_domain(hub).as_deref() != Ok(hub)
        {
            return false;
        }
        match self {
            Self::Ownership { .. } | Self::ApproveRestart { .. } => false,
            Self::ContactIdentity { address } => {
                crate::account_of_server(address, hub).as_ref() == Some(address)
            }
            Self::Proposer { lookup } => lookup.domain == hub,
            Self::Challenge { room } => crate::valid_room(room),
            Self::Bind { proof } => login.matches(hub, home, &proof.binding),
            Self::Leave { place, .. } => place.account == login.account,
            Self::RestartFollow { channel, .. } => channel.host == hub,
            Self::RestartProof { attempt, anchor } => anchor.matches(hub, attempt),
            _ => true,
        }
    }

    /// A device can use several rooms on one connection. A binding
    /// reply already carries its own challenge. A signed departure
    /// can be delivered independently of any currently open room.
    pub fn needs_session(&self) -> bool {
        !matches!(
            self,
            Self::Proposer { .. }
                | Self::ContactIdentity { .. }
                | Self::Challenge { .. }
                | Self::Bind { .. }
                | Self::Leave { .. }
        )
    }
}

/// A private view for one party to an assignment, never staff or peers.
/// Verify the head against the channel chain before signing a change.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("OwnershipView(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct OwnershipView {
    pub head: Authority,
    pub assignment: Assignment,
    pub candidate: Option<Account>,
    /// Verified invitation digest for this private candidate only.
    pub place: Option<Digest>,
    pub conditional: Option<Signed<crate::control::succession::ConditionalTransfer>>,
    pub pending: Option<Signed<OwnerChange>>,
    pub successor: Option<crate::control::Consent>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    CutoverAccount {
        request: Digest,
        account: Account,
    },
    CaseRoute {
        request: Digest,
        route: CaseRoute,
    },
    ContactIdentity {
        account: Account,
    },
    ContactConfirmed {
        confirmed: Box<crate::contact::Confirmed>,
    },
    Ownership {
        view: Box<OwnershipView>,
    },
    LeaveInfo {
        page: Box<crate::control::leave::LeaveInfo>,
    },
    Proposer {
        proof: Box<ProposerProof>,
    },
    Challenge {
        challenge: Challenge,
    },
    Bound {
        session: Id,
        expires: i64,
    },
    Preparation {
        room: String,
        channel: Option<crate::binding::Channel>,
        generation: u64,
        revision: u64,
        control_revision: u64,
        frozen: Option<Adoption>,
    },
    Retired {
        generation: u64,
    },
    /// Read-only answer to State for a member of the final old group.
    MoveReplay {
        window: Box<MoveReplay>,
    },
    State {
        state: Signed<State>,
    },
    Evidence {
        manifest: Manifest,
    },
    Nominated {
        nomination: Nominated,
    },
    Refused {
        request: Digest,
        reason: Reason,
    },
    Received {
        request: Digest,
    },
    Status {
        status: Box<Status>,
    },
    Part {
        part: Part,
    },
    Commit {
        record: Box<RoomCommit>,
        head: Signed<Head>,
    },
    Snapshot {
        position: Position,
        snapshot: Id,
        tree: Box<Manifest>,
        sealed_info: Box<Manifest>,
        head: Signed<Head>,
        signer_leaf: u32,
    },
    Admissions {
        page: Box<Admissions>,
    },
    ReplayEnd {
        snapshot: Id,
        through: u64,
        gap: bool,
    },
    RefreshInfo {
        position: Position,
        snapshot: Id,
        context: Digest,
        tree: Digest,
    },
    RestartState {
        state: Signed<RestartState>,
        place: Signed<crate::restart::Place>,
    },
    WaitingForOwner {
        position: Position,
        owner: Account,
    },
    RestartReview {
        request: Signed<StartOver>,
        head: Signed<Head>,
        starter: crate::restart::Device,
        place: Signed<crate::restart::Place>,
    },
    Restarted {
        receipt: Signed<Restarted>,
    },
    RestartProof {
        headers: Box<crate::restart::RestartHeaders>,
        recipient: Signed<crate::restart::Place>,
    },
    Succession {
        delivery: Signed<crate::control::succession::delivery::Delivery>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        ciphertext: Vec<u8>,
    },
    RetiredHandshake {
        delivery: Signed<crate::restart::handshake::Delivery>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        ciphertext: Vec<u8>,
    },
    RestartInvitation {
        delivery: Signed<crate::restart::invitation::Delivery>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        ciphertext: Vec<u8>,
    },
    RestartKeyRequested {
        request: Signed<RestartKeyRequest>,
        recipient: crate::restart::Device,
        place: Signed<crate::restart::Place>,
    },
    RestartKeyGranted {
        grant: Signed<RestartKeyGrant>,
    },
}

/// Locator only. Check each signed change in sequence and independently
/// authenticate the sealed move note and the staff signature.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("MoveReplay(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct MoveReplay {
    pub channel: crate::binding::Channel,
    pub position: Position,
    pub snapshot: Id,
}

impl MoveReplay {
    /// Use the stored channel and last verified position. The redirect
    /// gives the epoch needed to open the note, never a new starting point.
    pub fn next(
        &self,
        channel: &crate::binding::Channel,
        last: &Position,
        note_epoch: u64,
    ) -> Option<Request> {
        let end = &self.position;
        (self.channel == *channel
            && end.group.valid()
            && end.group == last.group
            && end.epoch == note_epoch
            && last.epoch < end.epoch
            && last.revision <= end.revision
            && last.control_revision <= end.control_revision)
            .then(|| Request::Replay {
                position: end.clone(),
                snapshot: self.snapshot,
                after: last.epoch,
            })
    }
}

/// Public metadata only. The signed head and the verified snapshot must
/// independently cover every credential before using any of these places.
pub const ADMISSION_PAGE: usize = 64;

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Admissions(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Admissions {
    pub position: Position,
    pub snapshot: Id,
    pub after: Option<u32>,
    pub places: Vec<Admission>,
    pub more: bool,
}

impl Admissions {
    pub fn answers(&self, position: &Position, snapshot: Id, after: Option<u32>) -> bool {
        self.position == *position
            && self.snapshot == snapshot
            && self.after == after
            && !self.places.is_empty()
            && self.places.len() <= ADMISSION_PAGE
            && (!self.more || self.places.len() == ADMISSION_PAGE)
            && self
                .places
                .iter()
                .all(|p| position.contains(p) && after.is_none_or(|leaf| p.leaf > leaf))
            && self.places.windows(2).all(|p| p[0].leaf < p[1].leaf)
    }
}

pub const ADOPTION_SECONDS: i64 = 30 * 86400;
/// The former sealed group id may be unknown to the host at cutover.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Adoption(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Adoption {
    pub room: String,
    pub generation: u64,
    pub epoch: u64,
    pub cutover: i64,
    pub opened: Option<i64>,
}
impl Adoption {
    pub fn deadline(&self) -> Option<i64> {
        self.cutover.checked_add(ADOPTION_SECONDS)
    }
    pub fn retire(&self, now: i64) -> bool {
        self.opened.is_none() && self.deadline().is_some_and(|end| now >= end)
    }
    /// Apply only after authenticated membership proof, under the same
    /// lock as adoption and retirement. A stale but verified open counts.
    pub fn admit_open(&mut self, now: i64) -> bool {
        if now < self.cutover || self.deadline().is_none() || self.retire(now) {
            return false;
        }
        self.opened.get_or_insert(now);
        true
    }
}

/// Signed origin and destination bind the exact payload. Large reviewed
/// reports travel as separately bounded parts, never as a giant link frame.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "message", rename_all = "snake_case", deny_unknown_fields)]
pub enum Forwarded {
    Standing {
        event: Signed<AccountStanding>,
    },
    Devices {
        account: Account,
        list: SignedDeviceList,
    },
    Closure {
        event: Signed<AccountStanding>,
    },
    Case {
        submission: CaseSubmission,
    },
    Withdrawal {
        withdraw: WithdrawCase,
    },
    Restart {
        receipt: Signed<Restarted>,
    },
    Notice {
        account: Account,
        notice: Box<MemberNotice>,
        expires: Option<i64>,
    },
}
impl Forwarded {
    pub fn purpose(&self) -> Purpose {
        match self {
            Self::Standing { .. } => Purpose::Standing,
            Self::Devices { .. } => Purpose::Devices,
            Self::Closure { .. } => Purpose::Closure,
            Self::Case { .. } => Purpose::Case,
            Self::Withdrawal { .. } => Purpose::Withdrawal,
            Self::Restart { .. } => Purpose::Restart,
            Self::Notice { .. } => Purpose::Notice,
        }
    }

    pub fn received(
        header: &Signed<Delivery>,
        origin: &Origin<'_>,
        host: &str,
        bytes: &[u8],
        now: i64,
    ) -> Option<(Delivery, Self)> {
        if bytes.len() > crate::MAX_FRAME {
            return None;
        }
        let d = header.open(&origin.key.key)?;
        let d = header.received(origin, host, d.purpose, bytes, now)?;
        let body: Self = serde_json::from_slice(bytes).ok()?;
        if let Self::Notice {
            account,
            notice,
            expires,
        } = &body
        {
            // The destination rechecks the exact local account and route.
            // A contact ending also needs the evidence for the saved pair.
            if !account.at_home(host)
                || origin.domain == host
                || notice.channel.host != origin.domain
                || i64::try_from(notice.revision).is_err()
                || !match &notice.change {
                    ChannelNotice::ChannelChanged { .. } => true,
                    ChannelNotice::ChannelEnded { .. } => expires.is_some(),
                    ChannelNotice::ContactEnded { .. } => expires.is_none(),
                    _ => false,
                }
                || expires.is_some_and(|until| {
                    until <= d.issuer.at || until > d.issuer.at.saturating_add(30 * 86400)
                })
            {
                return None;
            }
        }
        (d.purpose == body.purpose()).then_some((d, body))
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ControlPart(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ControlPart {
    pub header: Signed<Delivery>,
    pub length: u32,
    pub index: u8,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub bytes: Vec<u8>,
}
impl ControlPart {
    pub fn valid(&self) -> bool {
        let total = self.length as usize;
        let offset = usize::from(self.index) * crate::TREE_PART;
        total <= crate::MAX_FRAME
            && offset < total
            && self.bytes.len() == (total - offset).min(crate::TREE_PART)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientMessage, RoomEvent, RoomRequest, ServerMessage,
        control::Issuance,
        federation::{LinkFrame, ServerKey, key_id},
        objects::fits,
    };
    use ed25519_dalek::SigningKey;

    #[test]
    fn a_move_only_replays_the_remaining_changes_of_the_saved_group() {
        let room = crate::to_b64(&[2; 32]);
        let channel = crate::binding::Channel {
            host: "example.org".into(),
            creation: Id::fresh(),
            origin_hash: crate::moderation::first_link(&room),
        };
        let mut last = Position {
            group: crate::binding::Group {
                group: [room.as_bytes(), &[0], &[1; 16]].concat(),
                room: room.clone(),
                generation: 3,
            },
            epoch: 9,
            revision: 10,
            control_revision: 2,
        };
        let window = MoveReplay {
            channel: channel.clone(),
            position: Position {
                epoch: 11,
                revision: 12,
                ..last.clone()
            },
            snapshot: Id::fresh(),
        };
        let reply = ServerMessage::Room {
            event: RoomEvent::Group {
                hub: None,
                answer: Box::new(Event::MoveReplay {
                    window: Box::new(window.clone()),
                }),
            },
        };
        assert_eq!(ServerMessage::from_json(&reply.to_json()).unwrap(), reply);
        assert!(!format!("{reply:?}").contains(&room));
        assert!(matches!(window.next(&channel,&last,11),
            Some(Request::Replay{position,snapshot,after:9})
                if position==window.position && snapshot==window.snapshot));
        assert!(window.next(&channel, &last, 10).is_none());
        let mut other = channel.clone();
        other.creation = Id::fresh();
        assert!(window.next(&other, &last, 11).is_none());
        last.group.generation += 1;
        assert!(window.next(&channel, &last, 11).is_none());
        last.group.generation -= 1;
        last.revision += 3;
        assert!(window.next(&channel, &last, 11).is_none());
        last = window.position.clone();
        assert!(window.next(&channel, &last, 11).is_none());
    }

    #[test]
    fn admission_pages_bind_the_read_and_do_not_repeat_a_leaf() {
        let room = crate::to_b64(&[1; 32]);
        let position = Position {
            group: crate::binding::Group {
                group: [room.as_bytes(), &[0], &[2; 16]].concat(),
                room,
                generation: 1,
            },
            epoch: 7,
            revision: 3,
            control_revision: 1,
        };
        let snapshot = Id::fresh();
        let place = Admission {
            group: position.group.clone(),
            leaf: 5,
            admitted: Some(3),
            account: Account {
                address: "kim@example.org".into(),
                incarnation: Id::fresh(),
                identity: [3; 32],
            },
            device: "kim-pc-00001".into(),
            device_key: [4; 32],
            membership_key: [5; 32],
        };
        let mut page = Admissions {
            position: position.clone(),
            snapshot,
            after: Some(4),
            places: vec![place.clone()],
            more: false,
        };
        assert!(page.answers(&position, snapshot, Some(4)));
        assert!(!page.answers(&position, Id::fresh(), Some(4)));
        assert!(!page.answers(&position, snapshot, None));
        let mut revised = position.clone();
        revised.revision += 1;
        assert!(!page.answers(&revised, snapshot, Some(4)));
        page.places.push(place.clone());
        assert!(!page.answers(&position, snapshot, Some(4)));
        page.places = (5..5 + ADMISSION_PAGE as u32)
            .map(|leaf| Admission {
                leaf,
                ..place.clone()
            })
            .collect();
        page.more = true;
        assert!(page.answers(&position, snapshot, Some(4)));
        let reply = ServerMessage::Room {
            event: RoomEvent::Group {
                hub: None,
                answer: Box::new(Event::Admissions {
                    page: Box::new(page),
                }),
            },
        };
        assert!(fits(&reply));
        assert_eq!(ServerMessage::from_json(&reply.to_json()).unwrap(), reply);
        assert!(!format!("{reply:?}").contains("kim@example.org"));
    }

    #[test]
    fn adoption_uses_the_original_deadline_and_verified_opens_survive_restart() {
        let mut frozen = Adoption {
            room: crate::to_b64(&[1; 32]),
            generation: 1,
            epoch: 21,
            cutover: 100,
            opened: None,
        };
        let end = 100 + 30 * 86400;
        assert!(!frozen.retire(end - 1));
        assert!(frozen.retire(end));
        assert!(!frozen.admit_open(end));
        assert!(frozen.admit_open(end - 1));
        let reply = ServerMessage::Room {
            event: RoomEvent::Group {
                hub: None,
                answer: Box::new(Event::Preparation {
                    room: frozen.room.clone(),
                    generation: frozen.generation,
                    channel: None,
                    revision: 3,
                    control_revision: 0,
                    frozen: Some(frozen),
                }),
            },
        };
        let encoded = reply.to_json();
        assert_eq!(ServerMessage::from_json(&encoded).unwrap(), reply);
        let ServerMessage::Room {
            event: RoomEvent::Group { hub: None, answer },
        } = ServerMessage::from_json(&encoded).unwrap()
        else {
            panic!()
        };
        let Event::Preparation {
            frozen: Some(mut frozen),
            generation,
            revision,
            room,
            ..
        } = *answer
        else {
            panic!()
        };
        assert_eq!((generation, revision), (1, 3));
        assert_eq!(room, frozen.room);
        assert!(!frozen.retire(end + 1));
        assert!(frozen.admit_open(end + 1));
        assert_eq!(frozen.opened, Some(end - 1));
    }
    #[test]
    fn a_group_route_names_the_host_even_before_the_room_opens() {
        let login = crate::binding::RemoteLogin {
            account: Account {
                address: "kim@example.org".into(),
                incarnation: Id::fresh(),
                identity: [1; 32],
            },
            device: "device_1".into(),
        };
        let home = "example.org";
        let hub = "hub.hermod.test";
        let room = crate::to_b64(&[1; 32]);
        let challenge = Request::Challenge { room: room.clone() };
        let session = Some(Id::fresh());
        assert!(challenge.routed(hub, home, &login, None));
        assert!(!challenge.routed(hub, home, &login, session));
        assert!(!challenge.routed(home, home, &login, None));
        assert!(!challenge.routed(hub, "example.net", &login, None));
        let query = Request::ContactIdentity {
            address: "sam@hub.hermod.test".into(),
        };
        assert!(query.routed(hub, home, &login, None));
        assert!(!query.routed("example.net", home, &login, None));
        let read = Request::State { room };
        assert!(!read.routed(hub, home, &login, None));
        assert!(read.routed(hub, home, &login, session));
        assert!(
            !Request::Ownership {
                candidate: None,
                offer: None
            }
            .routed(hub, home, &login, session)
        );
    }

    #[test]
    fn local_and_forwarded_requests_round_trip_without_printing_identifiers() {
        let room = crate::to_b64(&[1; 32]);
        let request = RoomRequest::Group {
            hub: Some("hub.hermod.test".into()),
            session: None,
            action: Box::new(Request::Challenge { room: room.clone() }),
        };
        let frame = LinkFrame::Request {
            conn: 7,
            request: request.clone(),
        };
        let bytes = serde_json::to_vec(&frame).unwrap();
        assert_eq!(serde_json::from_slice::<LinkFrame>(&bytes).unwrap(), frame);
        assert!(!format!("{frame:?}").contains(&room));
        let local = ClientMessage::Room { request };
        assert_eq!(ClientMessage::from_json(&local.to_json()).unwrap(), local);
        let session = Id::fresh();
        let query = ClientMessage::Room {
            request: RoomRequest::Group {
                hub: None,
                session: Some(session),
                action: Box::new(Request::Ownership {
                    candidate: Some("sam@example.org".into()),
                    offer: None,
                }),
            },
        };
        assert_eq!(ClientMessage::from_json(&query.to_json()).unwrap(), query);
        assert!(matches!(
            &query,
            ClientMessage::Room {
                request: RoomRequest::Group { hub: None, session: Some(id), action }
            } if *id == session && action.needs_session()
        ));
        assert!(!Request::Challenge { room: room.clone() }.needs_session());
        assert!(!format!("{query:?}").contains(&crate::to_b64(&session.0)));
        assert!(!format!("{query:?}").contains("sam@example.org"));
        for kind in ["ownership", "registration"] {
            assert!(serde_json::from_value::<Purpose>(kind.into()).is_err());
        }
        assert_eq!(
            serde_json::from_str::<MemberReason>(r#""ownership""#).unwrap(),
            MemberReason::Ownership
        );
        let ask = ClientMessage::AccountControl {
            action: Box::new(AccountRequest::DeletionPlan {
                request: Id::fresh(),
            }),
        };
        assert_eq!(ClientMessage::from_json(&ask.to_json()).unwrap(), ask);
        let receipt = ClientMessage::DeletionReceipt {
            protocol: crate::PROTOCOL_VERSION,
            proof: Digest([7; 32]),
        };
        assert_eq!(
            ClientMessage::from_json(&receipt.to_json()).unwrap(),
            receipt
        );
        assert_eq!(format!("{receipt:?}"), "DeletionReceipt");
    }

    #[test]
    fn a_host_can_forward_only_its_members_changes_to_their_home() {
        let signer = SigningKey::from_bytes(&[4; 32]);
        let key = signer.verifying_key().to_bytes().to_vec();
        let server = ServerKey {
            id: key_id(&key),
            key,
            generation: 1,
            since: 1,
            expires: 100,
        };
        let origin = server.origin("example.org");
        let account = Account {
            address: "kim@hermod.test".into(),
            incarnation: Id::fresh(),
            identity: [6; 32],
        };
        let mut notice = MemberNotice {
            id: Id::fresh(),
            channel: crate::binding::Channel {
                host: "example.org".into(),
                creation: Id::fresh(),
                origin_hash: [4; 32],
            },
            revision: 3,
            change: ChannelNotice::ChannelEnded { generation: 2 },
        };
        let accepts = |notice: &MemberNotice, expires: Option<i64>, host: &str| {
            let bytes = serde_json::to_vec(&Forwarded::Notice {
                account: account.clone(),
                notice: Box::new(notice.clone()),
                expires,
            })
            .unwrap();
            let d = Delivery {
                issuer: Issuance {
                    domain: origin.domain.into(),
                    generation: 1,
                    key: server.id.clone(),
                    at: 5,
                },
                destination: host.into(),
                purpose: Purpose::Notice,
                id: Id::fresh(),
                body: Delivery::body(&bytes),
            };
            Forwarded::received(
                &Signed::sign(&d, &signer).unwrap(),
                &origin,
                host,
                &bytes,
                10,
            )
            .is_some()
        };
        let home = "hermod.test";
        assert!(accepts(&notice, Some(5 + 30 * 86400), home));
        assert!(!accepts(&notice, None, home));
        assert!(!accepts(&notice, Some(6 + 30 * 86400), home));
        assert!(!accepts(&notice, Some(20), "example.net"));
        notice.channel.host = "example.net".into();
        assert!(!accepts(&notice, Some(20), home));
        notice.channel.host = "example.org".into();
        notice.change = ChannelNotice::SuccessorLapsed {
            offer: Digest([7; 32]),
        };
        assert!(!accepts(&notice, None, home));
    }

    #[test]
    fn federation_binds_the_unchanged_bytes_and_limits_each_link_frame() {
        let key = SigningKey::from_bytes(&[2; 32]);
        let public = key.verifying_key().to_bytes().to_vec();
        let server = ServerKey {
            id: key_id(&public),
            key: public,
            generation: 4,
            since: 1,
            expires: 100,
        };
        let origin = Origin {
            domain: "example.org",
            generation: 4,
            since: 1,
            key: &server,
        };
        let body = Forwarded::Withdrawal {
            withdraw: WithdrawCase {
                case: Id::fresh(),
                delivery: Id::fresh(),
            },
        };
        let mut bytes = serde_json::to_vec(&body).unwrap();
        let mut d = Delivery {
            issuer: Issuance {
                domain: origin.domain.into(),
                generation: 4,
                key: server.id.clone(),
                at: 5,
            },
            destination: "hermod.test".into(),
            purpose: body.purpose(),
            id: Id::fresh(),
            body: Delivery::body(&bytes),
        };
        let header = Signed::sign(&d, &key).unwrap();
        assert!(Forwarded::received(&header, &origin, "hermod.test", &bytes, 10).is_some());
        assert!(Forwarded::received(&header, &origin, "example.net", &bytes, 10).is_none());
        d.purpose = Purpose::Case;
        assert!(
            Forwarded::received(
                &Signed::sign(&d, &key).unwrap(),
                &origin,
                "hermod.test",
                &bytes,
                10
            )
            .is_none()
        );
        bytes.push(b' ');
        assert!(Forwarded::received(&header, &origin, "hermod.test", &bytes, 10).is_none());
        let mut part = ControlPart {
            header,
            length: crate::MAX_FRAME as u32,
            index: 3,
            bytes: vec![1; crate::TREE_PART],
        };
        assert!(part.valid());
        assert!(fits(&LinkFrame::ControlPart { part: part.clone() }));
        part.index += 1;
        assert!(!part.valid());
    }
}
