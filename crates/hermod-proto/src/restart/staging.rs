//! A staging request conveys no right to open or subscribe to either
//! room. Both bindings must still belong to this connection. The host
//! separately checks the live frozen view and continuing entitlement.
use super::*;
use crate::{
    RoomKind, SignedDeviceList,
    binding::{Binding, Session},
    wire::{Change, Mutation},
};

/// Never include the destination auth key in a shared restart header.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Stage(<redacted>)")]
pub struct Stage {
    from: Id,
    from_nonce: Id,
    to: Id,
    to_nonce: Id,
    body: Digest,
    #[serde(with = "serde_with::As::<crate::B64>")]
    auth: [u8; 32],
}

impl Sealed for Stage {}
impl Statement for Stage {
    const PURPOSE: &'static str = "private restart staging";
}

impl Stage {
    pub fn new(old: &Binding, new: &Binding, mutation: &Mutation, auth: [u8; 32]) -> Option<Self> {
        let a = &old.challenge;
        let b = &new.challenge;
        (a.room != b.room
            && a.session != b.session
            && a.nonce != b.nonce
            && a.hub == b.hub
            && a.home == b.home
            && a.account == b.account
            && old.membership.cert == new.membership.cert
            && old.list_hash == new.list_hash
            && old.list_version == new.list_version
            && mutation.attempt.operation == Operation::StartOver
            && mutation.attempt.group.room == b.room
            && RoomKind::Private.matches(&auth, &b.room))
        .then(|| Self {
            from: a.session,
            from_nonce: a.nonce,
            to: b.session,
            to_nonce: b.nonce,
            body: mutation.digest(),
            auth,
        })
    }

    pub fn auth(&self) -> &[u8; 32] {
        &self.auth
    }
}

impl Signed<Stage> {
    pub fn staging(
        &self,
        old: &Session,
        new: &Session,
        current: &SignedDeviceList,
        mutation: &Mutation,
        now: i64,
    ) -> Option<(Stage, Signed<StartOver>, StartOver)> {
        let a = old.binding();
        let b = new.binding();
        let key = &b.membership.cert.key;
        let supplied = self.open(key)?;
        if now >= a.challenge.expires
            || !a.current(current)
            || supplied != Stage::new(a, b, mutation, supplied.auth)?
        {
            return None;
        }
        let Change::StartOver { request, .. } = mutation.verified(new, current, now)? else {
            return None;
        };
        let start = request.open(key)?;
        (start.starter.account == a.challenge.account
            && start.starter.id == a.membership.cert.device
            && start.starter.key.as_slice() == key)
            .then_some((supplied, request, start))
    }
}
