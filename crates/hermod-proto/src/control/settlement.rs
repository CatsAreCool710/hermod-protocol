//! Signed delivery and local account settlement. Staff never see the index.

use super::{Issuance, Origin, domain};
use crate::{
    binding::{Account, Channel, Id},
    moderation::MAX_ADMINS,
    record::{Digest, Signed, Statement, private::Sealed},
    report::{
        ANOTHER_MEMBER, CaseSubject, Report, ReportCategory, ReportedItem, THE_REPORTER,
        check_report,
    },
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Standing,
    Devices,
    Closure,
    Case,
    Withdrawal,
    Restart,
    Notice,
}

/// The digest covers the exact submitted body. Keep the same delivery
/// identity on every retry, including for a withdrawal before its case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub issuer: Issuance,
    pub destination: String,
    pub purpose: Purpose,
    pub id: Id,
    pub body: Digest,
}

impl Sealed for Delivery {}
impl Statement for Delivery {
    const PURPOSE: &'static str = "control delivery";
}

impl Delivery {
    pub fn body(bytes: &[u8]) -> Digest {
        Digest::of("delivery body", &[bytes])
    }
}

impl Signed<Delivery> {
    pub fn received(
        &self,
        origin: &Origin<'_>,
        host: &str,
        purpose: Purpose,
        body: &[u8],
        now: i64,
    ) -> Option<Delivery> {
        let request = self.open(&origin.key.key)?;
        (origin.issued(&request.issuer, now)
            && domain(host)
            && request.destination == host
            && request.purpose == purpose
            && !body.is_empty()
            && request.body == Delivery::body(body))
        .then_some(request)
    }
}

/// A refusal or conflict is not a durable acknowledgment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlReceipt {
    pub issuer: Issuance,
    pub destination: String,
    pub request: Digest,
    pub id: Id,
    pub result: Receipt,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Receipt {
    Stored,
    Conflict { revision: u64 },
}

impl Sealed for ControlReceipt {}
impl Statement for ControlReceipt {
    const PURPOSE: &'static str = "control receipt";
}

impl Signed<ControlReceipt> {
    /// Both servers can be the same for a local change. Verify against
    /// the exact original outbox entry and the intended receiving host.
    pub fn acknowledges(
        &self,
        receiver: &Origin<'_>,
        sender: &Origin<'_>,
        pending: &Signed<Delivery>,
        now: i64,
    ) -> Option<Receipt> {
        let reply = self.open(&receiver.key.key)?;
        let sent = pending.open(&sender.key.key)?;
        if !sender.issued(&sent.issuer, now)
            || !receiver.issued(&reply.issuer, now)
            || sent.destination != receiver.domain
            || reply.destination != sender.domain
            || sent.id != reply.id
            || pending.digest() != reply.request
        {
            return None;
        }
        (reply.result == Receipt::Stored).then_some(reply.result)
    }
}

/// A field on a subject-only page. Resolve a private name on the device.
/// The host derives every assignment from its own local index.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("OwnedChannel(<redacted>)")]
pub struct OwnedChannel {
    pub holding: Id,
    /// Match the device's local copy across a move or a fresh group.
    pub channel: Channel,
    pub revision: u64,
    pub public_name: Option<String>,
    pub other_owners: Vec<Account>,
    pub state: AssignmentState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum AssignmentState {
    Pending,
    Active,
    AwaitingConsent,
    Disputed,
    Unknown,
    Settled { receipt: Digest },
}

impl OwnedChannel {
    fn valid(&self, host: &str) -> bool {
        self.channel.host == host
            && domain(host)
            && self.other_owners.len() < MAX_ADMINS
            && (self.public_name.is_some() || self.other_owners.is_empty())
            && self.other_owners.iter().all(|a| a.at_home(host))
    }
}

pub const PAGE_SIZE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedChannels {
    pub plan: Id,
    pub snapshot: Digest,
    pub offset: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedPage {
    pub query: OwnedChannels,
    pub rows: Vec<OwnedChannel>,
    pub total: u64,
}

impl OwnedPage {
    pub fn next(
        &self,
        expected: &OwnedChannels,
        host: &str,
    ) -> Result<Option<OwnedChannels>, &'static str> {
        let end = expected
            .offset
            .checked_add(self.rows.len() as u64)
            .ok_or("page overflow")?;
        if self.query != *expected
            || self.rows.len() > PAGE_SIZE
            || end > self.total
            || (self.rows.is_empty() && end != self.total)
            || self.rows.iter().any(|r| !r.valid(host))
        {
            return Err("invalid ownership page");
        }
        Ok((end < self.total).then(|| OwnedChannels {
            offset: end,
            ..expected.clone()
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeletionPlan {
    pub account: Account,
    pub plan: Id,
    pub revision: u64,
    pub snapshot: Digest,
    pub total: u64,
    pub reconciled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAccount {
    pub reviewed: AccountDeletionPlan,
    pub request: Id,
    pub challenge: Id,
    pub confirmed: bool,
}
impl Sealed for DeleteAccount {}
impl Statement for DeleteAccount {
    const PURPOSE: &'static str = "final account deletion";
}

/// Compute from the complete home index in holding order. Public
/// labels and names shown by a device do not enter the home snapshot.
impl AccountDeletionPlan {
    pub fn from_index(
        account: Account,
        plan: Id,
        revision: u64,
        reconciled: bool,
        rows: &[OwnedChannel],
    ) -> Option<Self> {
        if !super::account(&account) || !rows.windows(2).all(|w| w[0].holding.0 < w[1].holding.0) {
            return None;
        }
        let mut snapshot = Digest::of(
            "deletion plan",
            &[
                &plan.0,
                &revision.to_be_bytes(),
                &account.incarnation.0,
                &account.identity,
                account.address.as_bytes(),
            ],
        );
        for row in rows {
            if !account.at_home(&row.channel.host) || !row.valid(&row.channel.host) {
                return None;
            }
            let state =
                serde_json::to_vec(&(&row.state, &row.other_owners, row.public_name.is_some()))
                    .ok()?;
            snapshot = Digest::of(
                "deletion assignment",
                &[
                    &snapshot.0,
                    &row.holding.0,
                    row.channel.host.as_bytes(),
                    &row.channel.creation.0,
                    &row.channel.origin_hash,
                    &row.revision.to_be_bytes(),
                    &state,
                ],
            );
        }
        Some(Self {
            account,
            plan,
            revision,
            snapshot,
            total: rows.len() as u64,
            reconciled,
        })
    }
}

/// Supply only after a fresh step-up, with the ownership fence held
/// and all receipts checked, in the same transaction as final closure.
impl Signed<DeleteAccount> {
    pub fn confirmed(
        &self,
        current: &AccountDeletionPlan,
        challenge: Id,
        rows: &[OwnedChannel],
    ) -> Option<Id> {
        let delete = self.open(&current.account.identity)?;
        if !delete.confirmed
            || !current.reconciled
            || delete.challenge != challenge
            || delete.reviewed != *current
            || rows
                .iter()
                .any(|r| !matches!(r.state, AssignmentState::Settled { .. }))
        {
            return None;
        }
        let found = AccountDeletionPlan::from_index(
            current.account.clone(),
            current.plan,
            current.revision,
            true,
            rows,
        )?;
        (found == *current).then_some(delete.request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeletionResult {
    Pending { plan: Id, revision: u64 },
    Canceled { plan: Id },
    Deleted { request: Id, receipt: Id },
}

/// Authorized recipients only. Multiple independent holds may remain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberNotice {
    pub id: Id,
    pub channel: Channel,
    pub revision: u64,
    pub change: ChannelNotice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelNotice {
    /// Stop the conversation and retain the peer's own history.
    ContactEnded {
        proof: Box<crate::contact::End>,
    },
    ChannelChanged {
        joins_locked: bool,
        listed: bool,
        suspended: bool,
        until: Option<i64>,
        reason: MemberReason,
    },
    PromotionLapsed {
        offer: Digest,
    },
    HandoverLapsed {
        offer: Digest,
    },
    SuccessorLapsed {
        offer: Digest,
    },
    ChannelEnded {
        generation: u64,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberReason {
    Ownership,
    Rules,
    JoinLimit,
    Suspension,
    Resumed,
    Restarted,
}

/// The device chooses a fresh case number, unrelated to its report id.
/// The host returns an opaque reference for that one number. The pair
/// is service routing only, never evidence of what someone said.
#[derive(derive_more::Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[debug("CaseRoute(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct CaseRoute {
    pub case: Id,
    pub binding: Id,
}

/// The host maps this random capability to one continuing place and
/// origin, and on first use to one case. It never goes in staff evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSubmission {
    pub case: Id,
    pub binding: Option<Id>,
    pub with_name: bool,
    pub with_note: bool,
    pub evidence: ReviewedCopy,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ReviewedCopy(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ReviewedCopy {
    pub subject: CaseSubject,
    pub from: Option<String>,
    pub note: Option<String>,
    pub category: ReportCategory,
    pub at: i64,
    pub items: Vec<ReportedItem>,
}

impl CaseSubmission {
    pub fn reviewed(
        report: &Report,
        case: Id,
        home: &str,
        host: &str,
        binding: Option<Id>,
    ) -> Option<Self> {
        if report.forwarded_by.is_some()
            || report.passed_to.is_some()
            || !domain(home)
            || !domain(host)
            || host == home
            || report.other_server(home).as_deref() != Some(host)
        {
            return None;
        }
        let reviewed = report.reviewed_copy(host)?;
        let subject = CaseSubject::from(&reviewed.about);
        if matches!(subject, CaseSubject::PrivateChannel {}) && report.hub.as_deref() != Some(host)
        {
            return None;
        }
        let mut items = reviewed.items;
        for item in &mut items {
            item.seq = None;
            if let crate::ReportedKind::Voice { kept_audio, .. } = &mut item.kind {
                *kept_audio = 0;
            }
        }
        let submission = Self {
            case,
            binding,
            with_name: report.forward_with_name,
            with_note: report.forward_note,
            evidence: ReviewedCopy {
                subject,
                from: reviewed.from,
                note: reviewed.note,
                category: reviewed.category,
                at: reviewed.at,
                items,
            },
        };
        submission.valid().then_some(submission)
    }

    pub fn valid(&self) -> bool {
        let e = &self.evidence;
        if (self.binding.is_some() && !matches!(e.subject, CaseSubject::PrivateChannel {}))
            || (!self.with_name && e.from.is_some())
            || (!self.with_note && e.note.is_some())
            || check_report(e.note.as_deref().unwrap_or_default(), &e.items).is_err()
        {
            return false;
        }
        e.items.iter().all(|i| {
            i.seq.is_none()
                && !matches!(i.kind, crate::ReportedKind::Voice { kept_audio, .. } if kept_audio != 0)
                && (i.from == THE_REPORTER || i.from == ANOTHER_MEMBER
                    || e.from.as_ref().is_some_and(|f|crate::same_address(f,&i.from))
                    || matches!(&e.subject,CaseSubject::Person{address} if crate::same_address(address,&i.from)))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawCase {
    pub case: Id,
    pub delivery: Id,
}
