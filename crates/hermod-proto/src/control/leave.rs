//! A last-member confirmation is narrower than explicit deletion for all.
//! It is invalid as soon as either membership record changes.
use super::{Account, Authority};
use crate::{binding::Admission, proposed::Position, record::Digest};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const FRESH_SECONDS: i64 = 60;
pub const PAGE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Agreement {
    Current,
    Pending,
    Disputed,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Observation(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub position: Position,
    pub viewer: Admission,
    pub version: u64,
    pub checked_at: i64,
    pub leaves: u32,
    pub accounts: u32,
    pub agreement: Agreement,
}

impl Observation {
    pub fn fresh(&self, now: i64) -> bool {
        (-crate::CLOCK_SKEW_SECONDS..FRESH_SECONDS).contains(&now.saturating_sub(self.checked_at))
    }

    /// The device must already have verified these admissions against
    /// its own group. An unbound or removed device cannot count itself.
    pub fn matches(
        &self,
        at: &Position,
        viewer: &Admission,
        occupied: &[Admission],
        now: i64,
    ) -> bool {
        self.fresh(now)
            && at.group.valid()
            && &self.position == at
            && &self.viewer == viewer
            && occupied.contains(viewer)
            && occupied.iter().all(|a| at.contains(a))
            && self.leaves as usize == occupied.len()
            && occupied
                .iter()
                .map(|a| a.leaf)
                .collect::<HashSet<_>>()
                .len()
                == occupied.len()
            && self.accounts as usize
                == occupied
                    .iter()
                    .map(|a| &a.account)
                    .collect::<HashSet<_>>()
                    .len()
    }

    pub fn last(&self, actor: &Account, head: &Authority) -> bool {
        self.agreement == Agreement::Current
            && self.accounts == 1
            && self.leaves > 0
            && self.viewer.account == *actor
            && actor.at_home(&head.channel.host)
            && self.position.control_revision == head.revision
            && self.position.group.valid()
            && self.position.contains(&self.viewer)
    }

    pub fn digest(&self) -> Option<Digest> {
        Some(Digest::of(
            "leave observation",
            &[&serde_json::to_vec(self).ok()?],
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Deletion {
    Everyone,
    Last { observed: Box<Observation> },
}

impl Deletion {
    pub fn allows(&self, checked: Option<&Observation>) -> bool {
        match self {
            Self::Everyone => checked.is_none(),
            Self::Last { observed } => checked == Some(observed.as_ref()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub observation: Digest,
    pub checked_at: i64,
    pub offset: u32,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("LeaveInfo(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct LeaveInfo {
    pub observed: Observation,
    pub offset: u32,
    pub candidates: Vec<Account>,
    pub more: bool,
}

impl LeaveInfo {
    pub fn next(&self) -> Option<Cursor> {
        if !self.more || self.candidates.len() != PAGE {
            return None;
        }
        Some(Cursor {
            observation: self.observed.digest()?,
            checked_at: self.observed.checked_at,
            offset: self.offset.checked_add(PAGE as u32)?,
        })
    }

    /// Check the names against verified admissions before displaying
    /// them. An offer and its acceptance still need a fresh place check.
    pub fn valid_page(
        &self,
        head: &Authority,
        owner: bool,
        occupied: &[Admission],
        cursor: Option<Cursor>,
    ) -> bool {
        self.observed.position.control_revision == head.revision
            && self.candidates.len() <= PAGE
            && (!self.more || self.candidates.len() == PAGE)
            && match cursor {
                Some(c) => {
                    c.offset == self.offset
                        && !self.candidates.is_empty()
                        && self.observed.digest() == Some(c.observation)
                        && c.checked_at == self.observed.checked_at
                }
                None => self.offset == 0,
            }
            && self
                .candidates
                .windows(2)
                .all(|w| w[0].address < w[1].address)
            && self.candidates.iter().all(|a| {
                owner
                    && self.observed.agreement == Agreement::Current
                    && a.at_home(&head.channel.host)
                    && a.address != self.observed.viewer.account.address
                    && a.identity != self.observed.viewer.account.identity
                    && occupied.iter().any(|p| p.account == *a)
            })
    }
}
