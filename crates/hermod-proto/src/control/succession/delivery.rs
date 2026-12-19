//! One short-lived device request for an executed private continuation.
//! A reply cannot be used as a room or evidence grant.
use super::*;
use crate::{
    binding::{Binding, CHALLENGE_SECONDS, Group},
    moderation::{RosterPin, first_link},
};

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Lookup(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub channel: Channel,
    pub group: Group,
    pub pin: RosterPin,
    /// Recovering via an already retired predecessor requires the
    /// matching restart receipt. Otherwise use the current group.
    pub receipt: Option<Digest>,
    pub session: Id,
    pub nonce: Id,
    pub issued: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub hpke: [u8; 32],
}
impl Sealed for Lookup {}
impl Statement for Lookup {
    const PURPOSE: &'static str = "read executed private succession";
}

impl Lookup {
    pub fn current(&self, now: i64) -> bool {
        self.issued <= now.saturating_add(crate::CLOCK_SKEW_SECONDS)
            && self
                .issued
                .saturating_add(CHALLENGE_SECONDS)
                .saturating_add(crate::CLOCK_SKEW_SECONDS)
                > now
    }

    pub fn bound(&self, binding: &Binding, now: i64) -> bool {
        let c = &binding.challenge;
        self.current(now)
            && self.session == c.session
            && self.nonce == c.nonce
            && self.channel.host == c.hub
            && self.group.valid()
            && self.group.room == c.room
            && self.pin.hash.len() == 32
            && self.pin.index > 0
            && first_link(&self.pin.origin) == self.channel.origin_hash
            && self.hpke != [0; 32]
            && self.hpke.as_slice() != binding.membership.cert.key
            && self.hpke != binding.membership_key
            && self.hpke != c.account.identity
    }
}

impl Signed<Lookup> {
    pub fn lookup(&self, binding: &Binding, now: i64) -> Option<Lookup> {
        self.open(&binding.membership.cert.key)
            .filter(|q| q.bound(binding, now))
    }

    pub fn info(&self) -> Vec<u8> {
        crate::keys::signed("executed private succession delivery", &[&self.digest().0])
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
    const PURPOSE: &'static str = "sealed private succession response";
}
impl Delivery {
    pub fn new(request: &Signed<Lookup>, ciphertext: &[u8]) -> Self {
        Self {
            request: request.digest(),
            ciphertext: Digest::of("sealed private succession", &[ciphertext]),
        }
    }
}
