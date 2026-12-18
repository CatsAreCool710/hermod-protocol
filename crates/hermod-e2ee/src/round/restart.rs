//! Start a new generation only after independently checking the frozen
//! public tree, every external Remove and the continuing right to act.

use super::*;
use crate::account::{SEAL_BYTES, derive, open, seal};
use hermod_mls::coverage::{Frozen, Review, Verified};
use hermod_proto::{
    keys::{self, SignedDeviceList},
    objects::REPLAY_SIDE,
    restart::{Device as Recipient, Place, RestartState, StartOver},
};
use zeroize::Zeroizing;

/// The caller establishes authority, absence of superseding events,
/// account standing, current lists and access under the channel rules.
pub struct Right<'a> {
    pub place: &'a Place,
    pub signed: &'a Signed<Place>,
    pub issuer: &'a [u8; 32],
    pub current: &'a SignedDeviceList,
}

impl Right<'_> {
    pub fn allows(&self, verified: &Verified, device: &Recipient, now: i64) -> bool {
        self.listed(device, now)
            && verified
                .coverage()
                .allows(&verified.state().authority, device, self.place, now)
    }

    pub(crate) fn listed(&self, device: &Recipient, now: i64) -> bool {
        self.place.account == device.account
            && device.valid()
            && self.place.guest_until.is_none_or(|end| now < end)
            && self.signed.confirms(self.place, self.issuer)
            && self
                .current
                .open(&device.account.identity)
                .is_some_and(|l| {
                    l.address == device.account.address && l.has(&device.id, &device.key)
                })
    }
}

pub struct Recovery<'a> {
    pub old_room: &'a RoomKey,
    pub base: &'a Base<'a>,
    pub frozen: &'a Frozen<'a>,
}

impl Recovery<'_> {
    pub fn verify(&self, device: &Device, review: &mut impl Review) -> Result<Verified> {
        let (head, anchor) = self.base.previous.context("missing independent anchor")?;
        ensure!(anchor == self.frozen.anchor, "different anchor");
        let snapshot = Snapshot {
            tree: self.frozen.tree,
            info: self.frozen.sealed_info,
        };
        let public = snapshot.open(self.old_room, self.base)?;
        let view = View::check(
            &public,
            self.base.at,
            self.base.installed,
            self.base.occupied,
        )?;
        let verified = view.coverage(&device.crypto, self.frozen, device.now(), review)?;
        ensure!(verified.state().head == *head, "wrong previous signature");
        Ok(verified)
    }
}

/// A sealed evidence page has its own purpose, position and attempt.
/// Never put old history or a clear joining export in this record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub state: Signed<RestartState>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub tree: Vec<u8>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub info: Vec<u8>,
    #[serde(with = "serde_with::As::<Vec<hermod_proto::B64>>")]
    pub pages: Vec<Vec<u8>>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    first: Vec<u8>,
}

/// Only the room key can open this part of the starter's signed
/// evidence. The evidence grant cannot reveal a joining export.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct First {
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub(crate) tree: Vec<u8>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub(crate) info: Vec<u8>,
    pub(crate) installed: Proposer,
}

impl First {
    fn key(room: &RoomKey) -> Zeroizing<[u8; 32]> {
        derive(&room.to_bytes(), "hermod private restart checkpoint v1")
    }

    pub(super) fn seal(
        room: &RoomKey,
        attempt: &Attempt,
        tree: Vec<u8>,
        info: &[u8],
        installed: Option<&Proposer>,
    ) -> Result<Vec<u8>> {
        ensure!(
            room.private()
                && attempt.base == 0
                && attempt.operation == Operation::StartOver
                && room.id() == attempt.group.room
                && tree.len() <= hermod_proto::MAX_TREE
                && info.len() <= hermod_proto::MAX_GROUP_MESSAGE,
            "invalid restart checkpoint"
        );
        let data = Self {
            tree,
            info: info.to_vec(),
            installed: installed.context("missing restart proposer")?.clone(),
        };
        let plain = Zeroizing::new(serde_json::to_vec(&data)?);
        Ok(seal(
            &Self::key(room),
            &serde_json::to_vec(attempt)?,
            &plain,
        ))
    }
}

fn scope(a: &Attempt, n: usize) -> Result<Vec<u8>> {
    Ok(keys::signed(
        "restart review",
        &[&serde_json::to_vec(a)?, &u64::try_from(n)?.to_be_bytes()],
    ))
}

pub(crate) fn review_key(room: &RoomKey) -> Zeroizing<[u8; 32]> {
    derive(&room.to_bytes(), "hermod restart review v1")
}

impl Proof {
    pub(crate) fn first(&self, room: &RoomKey, start: &StartOver) -> Result<First> {
        let a = &start.create.attempt;
        ensure!(
            room.private()
                && a.operation == Operation::StartOver
                && a.base == 0
                && room.id() == a.group.room
                && self.state.digest() == start.frozen,
            "wrong restart checkpoint"
        );
        let plain = Zeroizing::new(open(
            &First::key(room),
            &serde_json::to_vec(a)?,
            &self.first,
        )?);
        let first: First = serde_json::from_slice(&plain)?;
        ensure!(
            first.tree.len() <= hermod_proto::MAX_TREE
                && start
                    .create
                    .objects
                    .iter()
                    .any(|m| m.object == Object::SealedInfo && m.matches(&first.info)),
            "unrelated first export"
        );
        Ok(first)
    }

    /// Use only after the enclosing starter request and manifests have
    /// been checked. Repeat Recovery::verify with the prior trusted head.
    pub fn open<'a>(
        room: &RoomKey,
        start: &StartOver,
        pages: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self> {
        let a = &start.create.attempt;
        ensure!(
            room.id() == a.group.room
                && a.operation == Operation::StartOver
                && start.create.valid(),
            "wrong review room"
        );
        let proof = Self::open_evidence(&review_key(room), start, pages)?;
        if room.private() {
            proof.first(room, start)?;
        } else {
            ensure!(proof.first.is_empty(), "unexpected private checkpoint");
        }
        Ok(proof)
    }

    pub(crate) fn open_evidence<'a>(
        key: &[u8; 32],
        start: &StartOver,
        pages: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self> {
        let a = &start.create.attempt;
        ensure!(
            a.operation == Operation::StartOver && start.create.valid(),
            "invalid evidence manifest"
        );
        let mut plain = Zeroizing::new(Vec::new());
        let mut pages = pages.into_iter();
        for (n, m) in start
            .create
            .objects
            .iter()
            .filter(|m| m.object == Object::RestartEvidence)
            .enumerate()
        {
            let sealed = pages.next().context("missing review page")?;
            ensure!(m.matches(sealed), "wrong review page");
            plain.extend(open(key, &scope(a, n)?, sealed)?);
        }
        ensure!(pages.next().is_none(), "extra review page");
        let proof: Proof = serde_json::from_slice(&plain)?;
        ensure!(
            proof.state.digest() == start.frozen,
            "unrelated review evidence"
        );
        Ok(proof)
    }
}

pub(super) struct Start<'a> {
    pub(super) frozen: &'a Frozen<'a>,
    handshakes: [u8; 32],
    verified: Verified,
    room: &'a RoomKey,
    place: &'a Signed<Place>,
    pub(super) private: bool,
}
impl Start<'_> {
    pub(super) fn anchor(&self) -> &Signed<Head> {
        &self.verified.state().head
    }
    pub(super) fn auth(&self, base: &Base<'_>) -> Authenticated {
        Authenticated {
            attempt: base.attempt(Operation::StartOver),
            content: Content::StartOver {
                previous: self.anchor().digest(),
                coverage: self.verified.frozen(),
            },
        }
    }
    pub(super) fn sealed(&self, attempt: &Attempt, first: Vec<u8>) -> Result<Vec<Bytes>> {
        let data = Proof {
            first,
            state: self.frozen.signed.clone(),
            tree: self.frozen.tree.to_vec(),
            info: self.frozen.sealed_info.to_vec(),
            pages: self.frozen.pages.to_vec(),
        };
        let key = review_key(self.room);
        let plain = Zeroizing::new(serde_json::to_vec(&data)?);
        plain
            .chunks(REPLAY_SIDE - SEAL_BYTES)
            .enumerate()
            .map(|(n, part)| {
                Ok(Bytes {
                    kind: Object::RestartEvidence,
                    data: seal(&key, &scope(attempt, n)?, part),
                })
            })
            .collect()
    }
    pub(super) fn change(
        &self,
        key: &ed25519_dalek::SigningKey,
        actor: &Admission,
        create: Commit,
        head: Signed<Head>,
        guest: Option<Signed<hermod_proto::guest::Link>>,
    ) -> Result<Change> {
        let device = Recipient::from(actor);
        let value = StartOver {
            frozen: self.verified.frozen(),
            previous: self.anchor().digest(),
            handshakes: self.handshakes,
            starter: device.clone(),
            place: self.place.digest(),
            create,
        };
        let request = Signed::sign(&value, key).context("oversized restart request")?;
        ensure!(
            request
                .checks(
                    self.frozen.signed,
                    self.verified.state(),
                    self.frozen.origin,
                    &device,
                    self.place,
                    self.private
                )
                .is_some(),
            "invalid restart request"
        );
        Ok(Change::StartOver {
            request,
            head,
            guest,
        })
    }
    pub(super) fn save(&self, conn: &mut SqliteConnection, attempt: &Attempt) -> Result<()> {
        let key = Zeroizing::new(hermod_proto::to_b64(&self.room.to_bytes()));
        block(set(conn, &name(attempt), &key))
    }
}

fn name(a: &Attempt) -> String {
    format!("restart-key:{}", hermod_proto::to_b64(&a.attempt.0))
}
pub(crate) fn discard(conn: &mut SqliteConnection, a: &Attempt) -> Result<()> {
    block(
        sqlx::query("DELETE FROM hermod_device WHERE key=?")
            .bind(name(a))
            .execute(conn),
    )?;
    Ok(())
}

impl Device {
    /// Persist the new room key with its attempt. On loss of the answer,
    /// recover it by attempt until it has been saved to the local vault.
    pub fn start_over(
        &mut self,
        recovery: &Recovery<'_>,
        right: &Right<'_>,
        current: &Proposer,
        private: bool,
        review: &mut impl Review,
    ) -> Result<(RoomKey, Draft)> {
        ensure!(
            recovery
                .base
                .installed
                .is_some_and(|k| k.can_restart_with(current)),
            "wrong restart proposer"
        );
        let verified = recovery.verify(self, review)?;
        let who = Recipient {
            account: right.place.account.clone(),
            id: self.id.clone(),
            key: self.device_key.verifying_key().to_bytes(),
        };
        ensure!(
            right.allows(&verified, &who, self.now()),
            "ineligible restart"
        );
        ensure!(
            private == recovery.old_room.private() && private == verified.state().authority.private,
            "different restart kind"
        );
        let at = verified.coverage().position();
        let room = if private {
            RoomKey::random()
        } else {
            recovery.old_room.clone()
        };
        let next = Position {
            group: self.fresh_group(
                &room,
                at.group
                    .generation
                    .checked_add(1)
                    .context("final generation")?,
            )?,
            epoch: 0,
            revision: at.revision,
            control_revision: at.control_revision,
        };
        let e = self.enroll(&who.account, &next.group)?;
        let start = Start {
            frozen: recovery.frozen,
            handshakes: recovery
                .old_room
                .handshake_recipient(self, verified.state().head.digest())?,
            verified,
            room: &room,
            place: right.signed,
            private,
        };
        let base = Base {
            channel: recovery.base.channel,
            at: &next,
            occupied: &[e.admission(0, Some(0))?],
            installed: Some(current),
            previous: None,
        };
        let draft = self.create_group(&room, &base, &e, Some(&start))?;
        Ok((room, draft))
    }

    /// Stage a private draft on the authenticated link without opening
    /// the new room. Rebinding after a disconnect needs a new signature.
    pub fn stage_restart(
        &mut self,
        old: &hermod_proto::binding::Proof,
        new: &hermod_proto::binding::Proof,
        draft: &Draft,
    ) -> Result<hermod_proto::wire::Request> {
        use hermod_proto::{restart::staging::Stage, wire::Request};
        let room = self.restart_room(draft.attempt())?;
        ensure!(room.private(), "public restart uses its existing room");
        let mutation = draft
            .authorize(self, new)
            .context("incorrect starter binding")?;
        let scope = Stage::new(
            &old.binding,
            &new.binding,
            &mutation,
            room.auth_key().as_slice().try_into()?,
        )
        .context("inconsistent staging request")?;
        let signed = Signed::sign(&scope, &self.device_key).context("invalid staging scope")?;
        Ok(Request::StageRestart {
            previous: old.binding.challenge.session,
            signed,
            mutation,
        })
    }

    pub fn restart_room(&mut self, attempt: &Attempt) -> Result<RoomKey> {
        let value = Zeroizing::new(
            block(get(&mut self.conn, &name(attempt)))?.context("no pending restart key")?,
        );
        let bytes = Zeroizing::new(hermod_proto::from_b64(&value).context("invalid restart key")?);
        let room = RoomKey::for_id(bytes.as_slice().try_into()?, &attempt.group.room)
            .context("wrong restart key")?;
        ensure!(
            attempt.operation == Operation::StartOver && attempt.group.room == room.id(),
            "different restart"
        );
        Ok(room)
    }

    pub fn restart_saved(&mut self, attempt: &Attempt) -> Result<()> {
        ensure!(
            !waiting(&mut self.conn, &attempt.group.room),
            "unsettled restart"
        );
        self.restart_room(attempt)?;
        discard(&mut self.conn, attempt)?;
        crate::scrub(&mut self.conn);
        Ok(())
    }
}
