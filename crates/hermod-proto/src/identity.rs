//! Identity retirement is final for one key in one lifetime. It never
//! admits the replacement or authenticates it to a contact.
use crate::{
    binding::{Account, Id},
    control::{Authority, transfer::Carried},
    keylog::{device_list_hash, identity_hash},
    keys::{DeviceCert, IdentityInfo, MAX_DEVICE_LIST, SignedDeviceList},
    record::{Digest, Signed, Statement, private::Sealed},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Linked,
    StartOver,
}

/// Shown privately to the authenticated account before confirmation.
/// Ordered by holding. Only a commitment travels with the retirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    pub holding: Id,
    pub authority: Authority,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Continue,
    LeaveCoowners,
    Pass { successor: Account, grant: Digest },
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub account: Account,
    pub revision: u64,
    pub last: Option<Digest>,
    pub version: u64,
    pub operation: Id,
    pub mode: Mode,
    pub challenge: Option<Id>,
    pub holdings: Vec<Effect>,
}

impl Review {
    pub fn change(&self, next: &IdentityInfo, first: &SignedDeviceList) -> Option<Change> {
        if self.challenge.is_some() != (self.mode == Mode::StartOver)
            || !self
                .holdings
                .windows(2)
                .all(|w| w[0].holding.0 < w[1].holding.0)
            || self.holdings.iter().any(|e| {
                (e.outcome == Outcome::Continue) != (self.mode == Mode::Linked)
                    || !self.account.at_home(&e.authority.channel.host)
            })
            || !next.verify()
            || first.list.len() > MAX_DEVICE_LIST
        {
            return None;
        }
        let list = first.open(&next.identity_key)?;
        if list.address != self.account.address
            || list.version != self.version.checked_add(1)?
            || list.devices.len() != 1
            || next.identity_key == self.account.identity
        {
            return None;
        }
        Some(Change {
            account: self.account.clone(),
            revision: self.revision,
            last: self.last,
            operation: self.operation,
            mode: self.mode,
            review: Digest::of("identity review", &[&serde_json::to_vec(self).ok()?]),
            next: next.identity_key.as_slice().try_into().ok()?,
            published: Digest(identity_hash(next)),
            first: Digest(device_list_hash(first)),
        })
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Change(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub account: Account,
    pub revision: u64,
    pub last: Option<Digest>,
    pub operation: Id,
    pub mode: Mode,
    pub review: Digest,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub next: [u8; 32],
    pub published: Digest,
    pub first: Digest,
}
impl Sealed for Change {}
impl Statement for Change {
    const PURPOSE: &'static str = "retire account identity";
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Proof(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Proof {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub next: [u8; 32],
    pub consent: Signed<Change>,
    pub previous: Option<Signed<Change>>,
}

impl Proof {
    /// Only meaningful inside a home-signed event or against a fresh
    /// local review. A new signature alone cannot authorize retirement.
    pub fn verify(&self, account: &Account, operation: Id) -> Option<Change> {
        let body = self.consent.open(&self.next)?;
        if body.account != *account
            || body.operation != operation
            || body.next != self.next
            || self.next == account.identity
        {
            return None;
        }
        match (&self.previous, body.mode) {
            (Some(old), Mode::Linked) if old.open(&account.identity)? == body => Some(body),
            (None, Mode::StartOver) => Some(body),
            _ => None,
        }
    }
}

/// A separate binding per holding keeps other channels out of replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Renewal {
    pub consent: Digest,
    pub holding: Id,
    pub authority: Authority,
    pub roster: Digest,
    pub rules: Option<Digest>,
}
impl Sealed for Renewal {}
impl Statement for Renewal {
    const PURPOSE: &'static str = "continue owner after identity change";
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    pub approval: Signed<Renewal>,
    pub next: Carried,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replace {
    pub proof: Proof,
    pub identity: IdentityInfo,
    pub certificate: DeviceCert,
    pub first: SignedDeviceList,
    pub holdings: Vec<Continuation>,
}
impl Replace {
    pub fn confirms(&self, current: &Review, device: &str) -> bool {
        let Some(expected) = current.change(&self.identity, &self.first) else {
            return false;
        };
        let cert = &self.certificate;
        self.proof.verify(&current.account, current.operation) == Some(expected)
            && cert.address == current.account.address
            && cert.device == device
            && crate::valid_key_device(device)
            && cert.verify(&self.identity.identity_key)
            && self
                .first
                .open(&self.identity.identity_key)
                .is_some_and(|l| l.has(device, &cert.key))
            && self.holdings.len()
                == current
                    .holdings
                    .iter()
                    .filter(|e| e.outcome == Outcome::Continue)
                    .count()
    }
}
