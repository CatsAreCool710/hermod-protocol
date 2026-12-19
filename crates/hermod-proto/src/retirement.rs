//! An account notice wakes devices. Only a fresh answer from the room's
//! host can settle a particular local copy, including after notices expire.
use crate::{
    binding::{Channel, Group, Id},
    federation::ServerKey,
    keys,
    record::{Digest, Signed, Statement, private},
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

/// Host facts saved before destroying the public state. A sealed group
/// that was never adopted has no independently verifiable group id here.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("End(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct End {
    pub channel: Channel,
    pub generation: u64,
    pub group: Option<Digest>,
}

impl End {
    pub fn observed(channel: Channel, group: &Group) -> Option<Self> {
        (group.valid() && group.generation > 0).then(|| Self {
            channel,
            generation: group.generation,
            group: Some(Self::group_id(&group.group)),
        })
    }

    pub fn group_id(group: &[u8]) -> Digest {
        Digest::of("retired MLS group", &[group])
    }
}

/// Save in device-local encrypted storage. Never sync a choice or a
/// copy id. Replace the id on a new installation, move or recreation.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("CopyState(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct CopyState {
    instance: Id,
    known: Option<End>,
    closed: bool,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Check(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub host: String,
    pub room: String,
    pub creation: Option<Id>,
    pub generation: Option<u64>,
    pub challenge: Digest,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Query(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub check: Check,
    proof: Signed<Check>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    auth_key: [u8; 32],
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Answer(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub check: Check,
    pub ended: Option<End>,
}

impl private::Sealed for Check {}
impl Statement for Check {
    const PURPOSE: &'static str = "check channel retirement";
}
impl private::Sealed for Answer {}
impl Statement for Answer {
    const PURPOSE: &'static str = "channel retirement answer";
}

impl Query {
    /// No membership row or ticket is needed. Use a separate signing
    /// purpose so this proof can never be used to open the room.
    pub fn prove(check: Check, auth: &SigningKey) -> Option<Self> {
        let auth_key = auth.verifying_key().to_bytes();
        keys::RoomKind::identify(&auth_key, &check.room)?;
        Some(Self {
            proof: Signed::sign(&check, auth)?,
            check,
            auth_key,
        })
    }

    pub fn valid_for(&self, host: &str) -> bool {
        self.check.host == host
            && crate::validate_domain(host).is_ok_and(|d| d == host)
            && keys::RoomKind::identify(&self.auth_key, &self.check.room).is_some()
            && self.check.creation.is_some() == self.check.generation.is_some()
            && self
                .check
                .generation
                .is_none_or(|g| g > 0 && i64::try_from(g).is_ok())
            && self.proof.open(&self.auth_key).as_ref() == Some(&self.check)
    }
}

/// One pending check per copy. Drop on disconnect, replacement or
/// timeout. Neither a notice nor an unsolicited answer creates one.
pub struct Pending {
    check: Check,
    copy: CopyState,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// No matching retirement. Grants no authority to join.
    Keep,
    /// Persist the closed state before asking once, on this device.
    Ask,
    Erase,
}

impl CopyState {
    pub fn new(known: Option<End>) -> Self {
        Self {
            instance: Id::fresh(),
            known,
            closed: false,
        }
    }

    pub fn binding(&self) -> Option<&End> {
        self.known.as_ref()
    }

    /// Identifies a local copy, including a list entry with no group yet.
    /// Never send it to a host or another device.
    pub fn instance(&self) -> Id {
        self.instance
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Bind the local confirmation to the exact closed copy on screen.
    pub fn confirmation(&self) -> Option<Id> {
        self.closed.then_some(self.instance)
    }

    pub fn check(&self, host: &str, room: &str) -> Pending {
        let check = Check {
            host: host.into(),
            room: room.into(),
            creation: self.known.as_ref().map(|k| k.channel.creation),
            generation: self.known.as_ref().map(|k| k.generation),
            challenge: Digest::of(
                "channel copy challenge",
                &[&self.instance.0, &Id::fresh().0],
            ),
        };
        Pending {
            check,
            copy: self.clone(),
        }
    }
}

impl Pending {
    pub fn request(&self) -> &Check {
        &self.check
    }

    /// Supply the current copy from the same local transaction that
    /// records closure or erases the keys, history and list entry. Use
    /// only independently authenticated keys of the requested host.
    pub fn settle(
        self,
        current: &mut CopyState,
        answer: &Signed<Answer>,
        host: &str,
        keys: &[ServerKey],
        now: i64,
    ) -> Option<Decision> {
        self.settle_with_end(current, answer, host, keys, now)
            .map(|(decision, _)| decision)
    }

    /// Return the authenticated lifetime as well as the decision about
    /// this copy. An answer to a name-only check can identify a previous
    /// creation without identifying the copy currently on this device.
    pub fn settle_with_end(
        self,
        current: &mut CopyState,
        answer: &Signed<Answer>,
        host: &str,
        keys: &[ServerKey],
        now: i64,
    ) -> Option<(Decision, Option<End>)> {
        if current != &self.copy || self.check.host != host {
            return None;
        }
        let answer = keys
            .iter()
            .filter(|k| k.valid_at(now))
            .find_map(|k| answer.open(&k.key))?;
        if self.check != answer.check {
            return None;
        }
        let Some(end) = answer.ended else {
            return Some((Decision::Keep, None));
        };
        if end.channel.host != host || end.generation == 0 {
            return None;
        }
        if let Some(known) = &current.known {
            if end.channel != known.channel || end.generation != known.generation {
                return None;
            }
            if let (Some(a), Some(b)) = (end.group, known.group) {
                return (a == b).then_some((Decision::Erase, Some(end)));
            }
        }
        if current.closed {
            return Some((Decision::Keep, Some(end)));
        }
        current.closed = true;
        Some((Decision::Ask, Some(end)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST: &str = "example.org";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn room() -> String {
        keys::room_id(key(1).verifying_key().as_bytes())
    }
    fn trusted() -> [ServerKey; 1] {
        let key = key(2).verifying_key().to_bytes().to_vec();
        [ServerKey {
            id: crate::federation::key_id(&key),
            key,
            generation: 1,
            since: 0,
            expires: 200,
        }]
    }
    fn end() -> End {
        let mut group = room().into_bytes();
        group.push(0);
        group.extend([4; 16]);
        End::observed(
            Channel {
                host: HOST.into(),
                creation: Id::fresh(),
                origin_hash: [1; 32],
            },
            &Group {
                room: room(),
                generation: 3,
                group,
            },
        )
        .unwrap()
    }
    fn answer(p: &Pending, end: End, signer: u8) -> Signed<Answer> {
        Signed::sign(
            &Answer {
                check: p.request().clone(),
                ended: Some(end),
            },
            &key(signer),
        )
        .unwrap()
    }
    #[test]
    fn proof_is_specific_to_the_room_and_host() {
        let p = CopyState::new(None).check(HOST, &room());
        assert!(Query::prove(p.request().clone(), &key(2)).is_none());
        let mut q = Query::prove(p.request().clone(), &key(1)).unwrap();
        assert!(q.valid_for(HOST));
        assert!(!q.valid_for("example.net"));
        q.check.host = "example.net".into();
        assert!(!q.valid_for("example.net"));
        assert!(!format!("{q:?}").contains(&room()));
    }
    #[test]
    fn only_the_exact_host_creation_generation_group_and_local_copy_can_be_erased() {
        let e = end();
        let mut copy = CopyState::new(Some(e.clone()));
        let mut wrong = vec![end()];
        let mut other = e.clone();
        other.generation += 1;
        wrong.push(other);
        let mut other = e.clone();
        other.channel.origin_hash = [0; 32];
        wrong.push(other);
        let mut other = e.clone();
        other.channel.host = "example.net".into();
        wrong.push(other);
        let mut other = e.clone();
        other.group = Some(Digest([0; 32]));
        wrong.push(other);
        for other in wrong {
            let p = copy.check(HOST, &room());
            let a = answer(&p, other, 2);
            assert_eq!(p.settle(&mut copy, &a, HOST, &trusted(), 100), None);
            assert!(!copy.closed());
        }
        for (signer, now) in [(1, 100), (2, 200)] {
            let p = copy.check(HOST, &room());
            let a = answer(&p, e.clone(), signer);
            assert_eq!(p.settle(&mut copy, &a, HOST, &trusted(), now), None);
        }
        let p = copy.check(HOST, &room());
        let mut replacement = CopyState::new(Some(e.clone()));
        let a = answer(&p, e.clone(), 2);
        assert_eq!(p.settle(&mut replacement, &a, HOST, &trusted(), 100), None);
        let p = copy.check(HOST, &room());
        let a = answer(&p, e, 2);
        assert_eq!(
            p.settle(&mut copy, &a, HOST, &trusted(), 100),
            Some(Decision::Erase)
        );
        assert_eq!(
            copy.check(HOST, &room())
                .settle(&mut copy, &a, HOST, &trusted(), 100),
            None
        );
    }
    #[test]
    fn an_unbound_copy_stays_closed_and_asks_only_once_across_restart() {
        let mut copy = CopyState::new(None);
        let e = end();
        for expected in [Decision::Ask, Decision::Keep] {
            let p = copy.check(HOST, &room());
            let a = answer(&p, e.clone(), 2);
            assert_eq!(
                p.settle(&mut copy, &a, HOST, &trusted(), 100),
                Some(expected)
            );
            copy = serde_json::from_slice(&serde_json::to_vec(&copy).unwrap()).unwrap();
            assert!(copy.closed());
        }
        let confirm = copy.confirmation().unwrap();
        assert_ne!(CopyState::new(Some(end())).confirmation(), Some(confirm));
    }
}
