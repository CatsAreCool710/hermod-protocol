//! Reconnect checks before an evidence grant. The pin and prior head come
//! from the requesting device. A receipt locates a result, never a pin.
use super::{
    approval::{Approval, Review, Reviewer},
    *,
};
use crate::{
    federation::ServerKey,
    moderation::{ChannelState, MAX_ROSTERS, RosterPin},
    objects::REPLAY_DAYS,
};

/// Private control evidence has the same lifetime as the sealed pages.
/// No offers, succession choices or directory of assignments.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Control(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub previous: ChannelState,
    pub approval: Approval,
}

impl Control {
    /// Only send the suffix beginning at the recipient's trusted roster.
    pub fn from_pin(&mut self, pin: &RosterPin) -> Option<()> {
        let start = self
            .previous
            .rosters
            .iter()
            .position(|r| r.hash().as_slice() == pin.hash)?;
        self.previous.rosters.drain(..start);
        self.previous.admins(Some(pin))?;
        Some(())
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Anchor(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub previous: Head,
    pub receipt: Signed<Restarted>,
    /// Required for private restarts. Public restarts retain the same room.
    pub pin: Option<RosterPin>,
}

impl Anchor {
    pub fn matches(&self, hub: &str, attempt: &Attempt) -> bool {
        let prior = &self.previous.attempt.group;
        let private = prior.room != attempt.group.room;
        self.previous.channel.host == hub
            && prior.valid()
            && attempt.group.valid()
            && prior.group != attempt.group.group
            && prior.generation.checked_add(1) == Some(attempt.group.generation)
            && attempt.operation == Operation::StartOver
            && attempt.base == 0
            && match &self.pin {
                Some(pin) => {
                    private
                        && pin.index > 0
                        && pin.hash.len() == 32
                        && crate::moderation::first_link(&pin.origin)
                            == self.previous.channel.origin_hash
                }
                None => !private,
            }
    }

    /// Followers use the device's outgoing anchor for this exact reply and
    /// discard both. Devices also check their own place, exclusion proofs,
    /// MLS state and, for the Owner, their independently known assignment.
    pub fn verify(
        &self,
        hub: &str,
        attempt: &Attempt,
        headers: &RestartHeaders,
        keys: &[ServerKey],
        now: i64,
    ) -> bool {
        self.check(hub, attempt, headers, keys, now).is_some()
    }

    fn check(
        &self,
        hub: &str,
        attempt: &Attempt,
        h: &RestartHeaders,
        keys: &[ServerKey],
        now: i64,
    ) -> Option<()> {
        if !self.matches(hub, attempt) {
            return None;
        }
        let receipt = keys.iter().find_map(|k| {
            self.receipt
                .open(&k.key)
                .filter(|r| k.origin(hub).issued(&r.issuer, now))
        })?;
        let (state, origin) = keys.iter().find_map(|k| {
            let origin = k.origin(hub);
            h.state
                .open(&k.key)
                .filter(|s| s.binds(&self.previous, &origin, now))
                .map(|s| (s, origin))
        })?;
        let start = h.request.checks(
            &h.state,
            &state,
            &origin,
            &h.starter,
            &h.place,
            self.pin.is_some(),
        )?;
        let head = h.head.open(&h.starter.key)?;
        let place = h.place.open(&origin.key.key)?;
        if receipt.issuer.at <= now.saturating_sub(REPLAY_DAYS as i64 * 86400)
            || receipt.issuer.at < state.issuer.at
            || receipt.channel != self.previous.channel
            || receipt.attempt != *attempt
            || start.create.attempt != *attempt
            || receipt.previous != state.head.digest()
            || receipt.accepted != h.request.digest()
            || receipt.next != h.head.digest()
            || !h.starter.valid()
            || place.account != h.starter.account
            || place.authority != state.authority
            || head.attempt != *attempt
            || head.epoch != 1
            || head.previous != Some(receipt.previous)
            || head.channel != receipt.channel
            || head.actor.group != attempt.group
            || head.actor.leaf != 0
            || head.actor.admitted != Some(0)
            || Device::from(&head.actor) != h.starter
        {
            return None;
        }
        match (&self.pin, h.control.as_deref(), receipt.approval) {
            (Some(pin), Some(control), Some(digest))
                if digest == control.approval.decision.digest()
                    && control.previous.rosters.len() <= MAX_ROSTERS =>
            {
                Review {
                    channel: &control.previous,
                    assignment: Reviewer::Member(pin),
                    state: &state,
                    frozen: h.state.digest(),
                    request: &h.request,
                    next: &h.head,
                    starter: &h.starter,
                }
                .verify(&control.approval)?;
            }
            (None, None, None) => {}
            _ => return None,
        }
        Some(())
    }
}
