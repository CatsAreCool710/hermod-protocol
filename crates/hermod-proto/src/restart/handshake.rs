//! A returning member can be behind the head that authorized a restart.
//! A grant reviewer also needs the new chain after epoch one. No snapshots, application
//! traffic, initial exports or history grants are accepted here.
use super::*;
use crate::{
    MAX_GROUP_MESSAGE, TREE_PART,
    binding::{Binding, CHALLENGE_SECONDS},
    objects::{REPLAY_COMMITS, REPLAY_SIDE},
    proposed::ReplayEvidence,
};

/// Allow for two base64-encoded commit copies, the head and HPKE framing.
/// Each component retains its original limit.
pub const MAX_SEALED: usize = REPLAY_SIDE + 4 * MAX_GROUP_MESSAGE;
pub const MAX_PARTS: usize = MAX_SEALED.div_ceil(TREE_PART);

#[derive(derive_more::Debug, Serialize, Deserialize)]
#[debug("Handshake(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Handshake {
    pub head: Signed<Head>,
    pub evidence: ReplayEvidence,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub commit: Vec<u8>,
    #[serde(with = "serde_with::As::<Option<crate::B64>>")]
    pub sealed_join: Option<Vec<u8>>,
}

impl Handshake {
    /// Public structure and actor signature only. The recipient checks
    /// the MLS commit itself against its own verified predecessor.
    pub fn check(&self, channel: &Channel, group: &Group, previous: Digest) -> Option<Head> {
        let actor = &self.evidence.actor;
        let h = self.head.open(&actor.device_key)?;
        let a = &h.attempt;
        (h.actor == *actor
            && actor.group == *group
            && h.channel == *channel
            && a.group == *group
            && group.valid()
            && a.base > 0
            && h.epoch == a.base.checked_add(1)?
            && h.previous == Some(previous)
            && !self.commit.is_empty()
            && self.commit.len() <= MAX_GROUP_MESSAGE
            && serde_json::to_vec(&self.evidence).ok()?.len() <= REPLAY_SIDE
            && self.evidence.installed.is_some()
            && (a.operation == Operation::Rotate) == self.evidence.successor.is_some()
            && (a.operation == Operation::Remove) != self.evidence.proposals.is_empty()
            && match a.operation {
                Operation::Join => self
                    .sealed_join
                    .as_ref()
                    .is_some_and(|s| !s.is_empty() && s.len() <= MAX_GROUP_MESSAGE),
                Operation::Renew | Operation::Remove | Operation::Rotate => {
                    self.sealed_join.is_none()
                }
                _ => false,
            })
        .then_some(h)
    }
}

pub fn info(receipt: Digest, previous: Digest) -> Vec<u8> {
    crate::keys::signed("sealed retired handshake", &[&receipt.0, &previous.0])
}

/// Each read selects one part of the change immediately after a known
/// member-signed head. Never use a room name, offset or receipt alone.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Lookup(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub channel: Channel,
    pub group: Group,
    pub receipt: Digest,
    pub previous: Digest,
    /// Absent when reading the predecessor. A grant lookup stays on
    /// the old binding and selects the next change in the new group.
    pub grant: Option<GrantCursor>,
    pub index: u8,
    pub nonce: Id,
    pub session: Id,
    pub issued: i64,
    pub hpke: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCursor {
    pub grant: Digest,
    pub after: u64,
}
impl Sealed for Lookup {}
impl Statement for Lookup {
    const PURPOSE: &'static str = "retired handshake request";
}

impl Signed<Lookup> {
    pub fn lookup(&self, binding: &Binding, now: i64) -> Option<Lookup> {
        let b = &binding.challenge;
        let q = self.open(&binding.membership.cert.key)?;
        (q.channel.host == b.hub
            && q.group.room == b.room
            && q.group.valid()
            && q.grant.is_none_or(|cursor| {
                cursor.after > 0
                    && cursor.after < REPLAY_COMMITS as u64
                    && cursor.grant != Digest([0; 32])
            })
            && usize::from(q.index) < MAX_PARTS
            && q.session == b.session
            && q.nonce == b.nonce
            && q.issued <= now.saturating_add(crate::CLOCK_SKEW_SECONDS)
            && q.issued
                .saturating_add(CHALLENGE_SECONDS)
                .saturating_add(crate::CLOCK_SKEW_SECONDS)
                > now
            && q.hpke != [0; 32]
            && q.hpke.as_slice() != binding.membership.cert.key
            && q.hpke != binding.membership_key
            && q.hpke != b.account.identity)
            .then_some(q)
    }
    pub fn info(&self) -> Vec<u8> {
        crate::keys::signed("retired handshake part", &[&self.digest().0])
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Delivery(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub request: Digest,
    pub ciphertext: Digest,
}
impl Sealed for Delivery {}
impl Statement for Delivery {
    const PURPOSE: &'static str = "retired handshake response";
}
impl Delivery {
    pub fn new(request: &Signed<Lookup>, ciphertext: &[u8]) -> Self {
        Self {
            request: request.digest(),
            ciphertext: Digest::of("retired handshake part", &[ciphertext]),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    pub length: u32,
    pub digest: Digest,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub bytes: Vec<u8>,
}

impl Chunk {
    pub fn digest(data: &[u8]) -> Digest {
        Digest::of("retired handshake bytes", &[data])
    }
    pub fn take(data: &[u8], index: u8) -> Option<Self> {
        (!data.is_empty() && data.len() <= MAX_SEALED).then_some(())?;
        Some(Self {
            length: data.len().try_into().ok()?,
            digest: Self::digest(data),
            bytes: data.chunks(TREE_PART).nth(usize::from(index))?.to_vec(),
        })
    }
}

/// Both the original acceptance time and the combined number of old
/// and new commits count. Never start a new clock at a restart.
pub fn retained(accepted: i64, now: i64, epoch: u64, last: u64, current: u64) -> bool {
    let age = now.saturating_sub(accepted);
    let count = last.checked_sub(epoch).and_then(|n| n.checked_add(current));
    epoch > 0
        && current > 0
        && (0..(crate::objects::REPLAY_DAYS * 86400) as i64).contains(&age)
        && count.is_some_and(|n| n < REPLAY_COMMITS as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_restart_does_not_reset_either_limit() {
        let expires = 100 + (crate::objects::REPLAY_DAYS * 86400) as i64;
        assert!(retained(100, expires - 1, 3, 65, 1));
        assert!(!retained(100, expires, 3, 65, 1));
        assert!(!retained(100, expires - 1, 3, 65, 2));
        assert!(!retained(100, 100, 66, 65, 1));
        assert!(!retained(100, 100, 1, u64::MAX, u64::MAX));
        assert!(Chunk::take(&[0], 1).is_none());
    }
}
