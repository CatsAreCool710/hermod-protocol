//! Bounded objects for a single immutable submission or fetch. Measure
//! the final application or federation envelope separately at both ends.

use crate::{
    MAX_FRAME, MAX_GROUP_MESSAGE, MAX_TREE, TREE_PART,
    binding::{Attempt, Id, Operation},
    record::Digest,
};
use serde::{Deserialize, Serialize};

pub const STAGING_SECONDS: i64 = 600;
pub const REPLAY_DAYS: u64 = 30;
pub const REPLAY_COMMITS: usize = 64;
pub const REPLAY_SIDE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Object {
    PublicTree,
    InitialInfo,
    Commit,
    SealedInfo,
    SealedJoin,
    AdmissionProof,
    ReplayEvidence,
    RemovalState,
    RestartEvidence,
}
impl Object {
    pub fn limit(self) -> usize {
        match self {
            Self::PublicTree => MAX_TREE,
            Self::ReplayEvidence
            | Self::RestartEvidence
            | Self::RemovalState
            | Self::AdmissionProof => REPLAY_SIDE,
            Self::InitialInfo | Self::Commit | Self::SealedInfo | Self::SealedJoin => {
                MAX_GROUP_MESSAGE
            }
        }
    }
}

/// A snapshot id is stable for the duration of a consistent read. A write
/// uses the attempt id and also checks the authenticated device and session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transfer {
    Submit,
    Fetch { snapshot: Id },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub scope: Attempt,
    pub transfer: Transfer,
    pub object: Object,
    pub length: u32,
    pub count: u8,
    pub digest: Digest,
}

impl Manifest {
    pub fn describe(
        scope: Attempt,
        transfer: Transfer,
        object: Object,
        bytes: &[u8],
    ) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > object.limit() {
            return None;
        }
        let m = Self {
            scope,
            transfer,
            object,
            length: bytes.len().try_into().ok()?,
            count: bytes.len().div_ceil(TREE_PART).try_into().ok()?,
            digest: Digest::of("room object", &[bytes]),
        };
        m.valid().then_some(m)
    }

    pub fn valid(&self) -> bool {
        let size = self.length as usize;
        if size == 0
            || size > self.object.limit()
            || size.div_ceil(TREE_PART) != usize::from(self.count)
            || !self.scope.group.valid()
        {
            return false;
        }
        let start = matches!(
            self.scope.operation,
            Operation::Create | Operation::Adopt | Operation::StartOver
        );
        match (&self.transfer, self.object) {
            (Transfer::Fetch { .. }, Object::InitialInfo) => false,
            (
                Transfer::Submit,
                Object::RemovalState | Object::ReplayEvidence | Object::AdmissionProof,
            ) => false,
            (Transfer::Fetch { .. }, Object::AdmissionProof) => {
                self.scope.operation == Operation::Join
            }
            (Transfer::Fetch { .. }, Object::RemovalState) => {
                self.scope.operation == Operation::Remove
            }
            (Transfer::Submit, Object::InitialInfo | Object::PublicTree) => start,
            (_, Object::RestartEvidence) => self.scope.operation == Operation::StartOver,
            (_, Object::SealedJoin) => self.scope.operation == Operation::Join,
            _ => true,
        }
    }

    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.valid()
            && self.length as usize == bytes.len()
            && self.digest == Digest::of("room object", &[bytes])
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Part(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub manifest: Manifest,
    pub index: u8,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub bytes: Vec<u8>,
}

/// Never expose an unverified prefix to a decoder. A failed upload is
/// discarded by the caller. Exact retransmission is idempotent.
pub struct Assembly {
    manifest: Manifest,
    owner: Id,
    deadline: i64,
    parts: Vec<Option<Vec<u8>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PartError {
    #[error("invalid object size or purpose")]
    Invalid,
    #[error("part for another upload")]
    Scope,
    #[error("expired upload")]
    Expired,
    #[error("conflicting part")]
    Conflict,
    #[error("incomplete upload")]
    Incomplete,
    #[error("object digest mismatch")]
    Digest,
}

impl Assembly {
    pub fn new(manifest: Manifest, owner: Id, now: i64) -> Result<Self, PartError> {
        if !manifest.valid() {
            return Err(PartError::Invalid);
        }
        let parts = vec![None; usize::from(manifest.count)];
        Ok(Self {
            manifest,
            owner,
            deadline: now.checked_add(STAGING_SECONDS).ok_or(PartError::Expired)?,
            parts,
        })
    }

    pub fn put(&mut self, owner: Id, part: Part, now: i64) -> Result<(), PartError> {
        if now >= self.deadline {
            return Err(PartError::Expired);
        }
        if owner != self.owner || part.manifest != self.manifest {
            return Err(PartError::Scope);
        }
        let index = usize::from(part.index);
        let slot = self.parts.get_mut(index).ok_or(PartError::Invalid)?;
        let expected = TREE_PART.min(self.manifest.length as usize - index * TREE_PART);
        if part.bytes.len() != expected {
            return Err(PartError::Invalid);
        }
        if let Some(old) = slot {
            if old != &part.bytes {
                return Err(PartError::Conflict);
            }
        } else {
            *slot = Some(part.bytes);
        }
        Ok(())
    }

    pub fn finish(self, now: i64) -> Result<Vec<u8>, PartError> {
        if now >= self.deadline {
            return Err(PartError::Expired);
        }
        if self.parts.iter().any(Option::is_none) {
            return Err(PartError::Incomplete);
        }
        let mut bytes = Vec::with_capacity(self.manifest.length as usize);
        for p in self.parts.into_iter().flatten() {
            bytes.extend_from_slice(&p);
        }
        self.manifest
            .matches(&bytes)
            .then_some(bytes)
            .ok_or(PartError::Digest)
    }
}

/// Pass the final transport wrapper here, including any link encoding.
pub fn fits(frame: &impl Serialize) -> bool {
    serde_json::to_vec(frame).is_ok_and(|v| v.len() <= MAX_FRAME)
}

/// A submission lists each object exactly once, including its final
/// sealed or padded size. Ordinary commits never upload a tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub attempt: Attempt,
    pub objects: Vec<Manifest>,
}
impl Commit {
    pub fn valid(&self) -> bool {
        use Object::*;
        let required: &[_] = match self.attempt.operation {
            Operation::Create | Operation::StartOver | Operation::Adopt => {
                &[PublicTree, InitialInfo, Commit, SealedInfo]
            }
            Operation::Join => &[Commit, SealedInfo, SealedJoin],
            Operation::Remove | Operation::Renew | Operation::Rotate => &[Commit, SealedInfo],
            Operation::Repair => &[SealedInfo],
            Operation::Control => return false,
        };
        let restart = self.attempt.operation == Operation::StartOver;
        let mut seen = std::collections::HashSet::new();
        let mut pages = std::collections::HashSet::new();
        self.objects.iter().all(|m| {
            m.scope == self.attempt
                && m.transfer == Transfer::Submit
                && m.valid()
                && if m.object == Object::RestartEvidence {
                    restart && pages.insert(m.digest)
                } else {
                    required.contains(&m.object) && seen.insert(m.object)
                }
        }) && seen.len() == required.len()
            && (restart != pages.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::Group;
    fn attempt(operation: Operation) -> Attempt {
        let room = crate::to_b64(&[5; 32]);
        let group = [room.as_bytes(), b"\0", &[1; 16]].concat();
        Attempt {
            group: Group {
                room,
                generation: 1,
                group,
            },
            base: 2,
            operation,
            attempt: Id::fresh(),
            revision: 3,
            control_revision: 4,
        }
    }
    #[test]
    fn announcements_are_only_fetched_for_the_exact_removal_scope() {
        let scope = attempt(Operation::Remove);
        let snapshot = Transfer::Fetch {
            snapshot: Id::fresh(),
        };
        let bytes = vec![1; REPLAY_SIDE];
        let announcement = Manifest::describe(
            scope.clone(),
            snapshot.clone(),
            Object::RemovalState,
            &bytes,
        )
        .unwrap();
        assert!(announcement.matches(&bytes));
        assert!(!announcement.matches(b"replacement"));
        assert!(
            Manifest::describe(
                scope.clone(),
                Transfer::Submit,
                Object::RemovalState,
                &bytes
            )
            .is_none()
        );
        assert!(
            Manifest::describe(scope, Transfer::Submit, Object::ReplayEvidence, &bytes).is_none()
        );
        assert!(
            Manifest::describe(
                attempt(Operation::Join),
                snapshot,
                Object::RemovalState,
                &bytes
            )
            .is_none()
        );
    }

    #[test]
    fn objects_fit_one_exact_attempt_and_size() {
        for op in [
            Operation::Create,
            Operation::Adopt,
            Operation::StartOver,
            Operation::Remove,
            Operation::Renew,
            Operation::Rotate,
            Operation::Join,
        ] {
            let a = attempt(op);
            let mut objects = vec![Object::Commit, Object::SealedInfo];
            match op {
                Operation::Join => objects.push(Object::SealedJoin),
                Operation::Create | Operation::Adopt | Operation::StartOver => {
                    objects.extend([Object::PublicTree, Object::InitialInfo]);
                    if op == Operation::StartOver {
                        objects.push(Object::RestartEvidence);
                    }
                }
                _ => {}
            }
            let mut commit = Commit {
                attempt: a.clone(),
                objects: objects
                    .into_iter()
                    .map(|kind| {
                        Manifest::describe(a.clone(), Transfer::Submit, kind, b"exact").unwrap()
                    })
                    .collect(),
            };
            assert!(commit.valid());
            let snapshot = Id::fresh();
            let mut record = crate::proposed::RoomCommit {
                commit: commit.clone(),
                replay: Manifest::describe(
                    a.clone(),
                    Transfer::Fetch { snapshot },
                    Object::ReplayEvidence,
                    b"side",
                )
                .unwrap(),
                sequence: a.base + 1,
            };
            assert_eq!(
                record.fetch(Object::Commit).unwrap().transfer,
                Transfer::Fetch { snapshot }
            );
            assert_eq!(
                record.fetch(Object::SealedJoin).is_some(),
                op == Operation::Join
            );
            for hidden in [
                Object::PublicTree,
                Object::InitialInfo,
                Object::SealedInfo,
                Object::RestartEvidence,
            ] {
                assert!(record.fetch(hidden).is_none());
            }
            record.replay.scope.revision += 1;
            assert!(record.fetch(Object::Commit).is_none());
            if op == Operation::StartOver {
                let extra = Manifest::describe(
                    a.clone(),
                    Transfer::Submit,
                    Object::RestartEvidence,
                    b"second",
                )
                .unwrap();
                commit.objects.push(extra.clone());
                assert!(commit.valid());
                commit.objects.push(extra);
                assert!(!commit.valid());
                commit.objects.pop();
            }
            commit.objects[0].scope.revision += 1;
            assert!(!commit.valid());
            commit.objects[0].scope.revision -= 1;
            commit.objects[1] = commit.objects[0].clone();
            assert!(!commit.valid());
            assert!(
                Manifest::describe(
                    a.clone(),
                    Transfer::Fetch {
                        snapshot: Id::fresh()
                    },
                    Object::InitialInfo,
                    b"x"
                )
                .is_none()
            );
            assert!(
                Manifest::describe(
                    a,
                    Transfer::Submit,
                    Object::SealedInfo,
                    &vec![0; MAX_GROUP_MESSAGE + 1]
                )
                .is_none()
            );
        }
    }

    #[test]
    fn a_full_tree_part_fits_in_both_room_frames() {
        use crate::{ClientMessage, RoomEvent, RoomRequest, ServerMessage, wire};
        let full = |transfer| {
            let bytes = vec![0xff; TREE_PART];
            let manifest = Manifest::describe(
                attempt(Operation::Adopt),
                transfer,
                Object::PublicTree,
                &bytes,
            )
            .unwrap();
            Part {
                manifest,
                index: 0,
                bytes,
            }
        };
        let up = ClientMessage::Room {
            request: RoomRequest::Group {
                hub: Some("hub.hermod.test".into()),
                session: Some(Id::fresh()),
                action: Box::new(wire::Request::Upload {
                    part: full(Transfer::Submit),
                }),
            },
        };
        let down = ServerMessage::Room {
            event: RoomEvent::Group {
                hub: Some("hub.hermod.test".into()),
                answer: Box::new(wire::Event::Part {
                    part: full(Transfer::Fetch {
                        snapshot: Id::fresh(),
                    }),
                }),
            },
        };
        assert!(up.to_json().len() < MAX_FRAME / 2);
        assert!(down.to_json().len() < MAX_FRAME / 2);
        assert_eq!(ClientMessage::from_json(&up.to_json()).unwrap(), up);
        assert_eq!(ServerMessage::from_json(&down.to_json()).unwrap(), down);
    }

    #[test]
    fn a_maximum_tree_has_sixteen_bounded_parts_and_one_digest() {
        let a = attempt(Operation::Adopt);
        let bytes = vec![91; MAX_TREE];
        let manifest =
            Manifest::describe(a.clone(), Transfer::Submit, Object::PublicTree, &bytes).unwrap();
        assert_eq!(manifest.count, 16);
        let id = Id::fresh();
        let mut upload = Assembly::new(manifest.clone(), id, 5).unwrap();
        let part = |index| Part {
            manifest: manifest.clone(),
            index,
            bytes: vec![91; TREE_PART],
        };
        for index in (0..16).rev() {
            let p = part(index);
            assert!(fits(&p));
            upload.put(id, p, 6).unwrap();
        }
        upload.put(id, part(0), 7).unwrap();
        assert_eq!(upload.finish(8).unwrap(), bytes);
        assert!(
            Manifest::describe(
                a,
                Transfer::Submit,
                Object::PublicTree,
                &vec![5; MAX_TREE + 1]
            )
            .is_none()
        );
        let mut too_many = manifest;
        too_many.count = 17;
        assert!(matches!(
            Assembly::new(too_many, id, 0),
            Err(PartError::Invalid)
        ));
    }

    #[test]
    fn refuse_mixed_snapshots_partial_and_expired_uploads() {
        let manifest = Manifest::describe(
            attempt(Operation::Join),
            Transfer::Fetch {
                snapshot: Id::fresh(),
            },
            Object::SealedJoin,
            b"sealed",
        )
        .unwrap();
        let id = Id::fresh();
        let part = Part {
            manifest: manifest.clone(),
            index: 0,
            bytes: b"sealed".to_vec(),
        };
        let new = || Assembly::new(manifest.clone(), id, 2).unwrap();
        let mut upload = new();
        assert_eq!(
            upload.put(Id::fresh(), part.clone(), 3),
            Err(PartError::Scope)
        );
        let mut wrong = part.clone();
        wrong.manifest.transfer = Transfer::Fetch {
            snapshot: Id::fresh(),
        };
        assert_eq!(upload.put(id, wrong, 3), Err(PartError::Scope));
        assert_eq!(upload.finish(3), Err(PartError::Incomplete));
        let mut upload = new();
        let mut altered = part.clone();
        altered.bytes[1] ^= 1;
        upload.put(id, altered, 3).unwrap();
        assert_eq!(upload.put(id, part.clone(), 3), Err(PartError::Conflict));
        assert_eq!(upload.finish(4), Err(PartError::Digest));
        assert_eq!(new().put(id, part, 602), Err(PartError::Expired));
    }
}
