//! Member changes persist together with the exact submission, before
//! transmission. Only a result for that same attempt can settle it.

use crate::{
    Device, Group as Local, Provider, RoomKey, archive, block, current_group_id, get,
    membership::Enrollment, note_places, raise_seen, set, set_current_group, set_left,
};
use anyhow::{Context, Result, bail, ensure};
use hermod_mls::{
    intake,
    observer::head,
    policy::{View, sender_extension},
};
use hermod_proto::{
    TREE_PART,
    binding::{Admission, Attempt, Channel, Group, Id, Operation, Proof},
    keylog::{KeyStatus, Proposer},
    objects::{Commit, Manifest, Object, Part, Transfer},
    proposed::{Authenticated, Content, Outcome, Position, Status},
    record::{Digest, Signed},
    restart::Head,
    wire::{Change, Mutation},
};
use openmls::prelude::tls_codec::Serialize as _;
mod adoption;
pub(crate) mod checkpoint;
mod joining;
pub use adoption::Candidate;
pub use checkpoint::Checkpoint;
pub(crate) use joining::forget_parked;
pub mod restart;
pub use joining::{Join, Snapshot};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bytes {
    kind: Object,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    data: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    commit: Commit,
    head: Signed<Head>,
    actor: Admission,
    roster: checkpoint::Members,
    /// On rejection restore a displaced local group, and retain the
    /// confirmed signer of a returning device.
    parked: bool,
    replaced: Option<Admission>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    body: Vec<u8>,
    objects: Vec<Bytes>,
}

impl Draft {
    /// The authenticated body only. No key-store record or signer.
    pub fn change(&self) -> Result<Change> {
        Ok(serde_json::from_slice(&self.body)?)
    }
    pub fn attempt(&self) -> &Attempt {
        &self.commit.attempt
    }
    pub fn actor(&self) -> &Admission {
        &self.actor
    }
    pub fn head(&self) -> &Signed<Head> {
        &self.head
    }
    pub fn submission(&self) -> Digest {
        Digest::of("room mutation body", &[&self.body])
    }
    pub fn object(&self, kind: Object) -> Option<&[u8]> {
        self.objects
            .iter()
            .find(|b| b.kind == kind)
            .map(|b| b.data.as_slice())
    }
    pub fn restart_pages(&self) -> impl Iterator<Item = &[u8]> {
        self.objects
            .iter()
            .filter(|b| b.kind == Object::RestartEvidence)
            .map(|b| b.data.as_slice())
    }

    pub fn parts(&self) -> impl Iterator<Item = Part> + '_ {
        self.commit
            .objects
            .iter()
            .zip(&self.objects)
            .flat_map(|(manifest, b)| {
                b.data
                    .chunks(TREE_PART)
                    .enumerate()
                    .map(move |(index, bytes)| Part {
                        manifest: manifest.clone(),
                        index: index as u8,
                        bytes: bytes.to_vec(),
                    })
            })
    }
    pub fn authorize(&self, device: &Device, proof: &Proof) -> Option<Mutation> {
        let b = &proof.binding;
        if b.membership_key != self.actor.membership_key
            || b.challenge.account != self.actor.account
            || b.membership.cert.device != self.actor.device
            || b.membership.cert.key != self.actor.device_key
        {
            return None;
        }
        device.authorize_change(proof, self.commit.attempt.clone(), self.body.clone())
    }
    fn save(&self, conn: &mut SqliteConnection) -> Result<()> {
        let key = draft_key(&self.attempt().group.room);
        ensure!(block(get(conn, &key))?.is_none(), "unsettled change");
        block(set(conn, &key, &serde_json::to_string(self)?))
    }
}

pub(crate) fn draft_key(room: &str) -> String {
    format!("draft:{room}")
}
pub(crate) fn waiting(conn: &mut SqliteConnection, room: &str) -> bool {
    !matches!(block(get(conn, &draft_key(room))), Ok(None))
        || !matches!(block(get(conn, &format!("pending:{room}"))), Ok(None))
}

/// Independently verified channel, group, key and admission records.
pub struct Base<'a> {
    pub channel: &'a Channel,
    pub at: &'a Position,
    pub occupied: &'a [Admission],
    pub installed: Option<&'a Proposer>,
    pub previous: Option<(&'a Signed<Head>, &'a Head)>,
}

impl Base<'_> {
    pub fn attempt(&self, operation: Operation) -> Attempt {
        Attempt {
            group: self.at.group.clone(),
            base: self.at.epoch,
            revision: self.at.revision,
            control_revision: self.at.control_revision,
            operation,
            attempt: Id::fresh(),
        }
    }

    pub(crate) fn verify(&self, group: &PublicGroup) -> Result<()> {
        ensure!(
            self.installed.is_none_or(|k| k.domain == self.channel.host),
            "wrong proposer domain"
        );
        View::check(group, self.at, self.installed, self.occupied)?;
        if let Some((signed, old)) = self.previous {
            let ctx = group.group_context();
            ensure!(
                old.channel == *self.channel
                    && old.attempt.group == self.at.group
                    && old.epoch == self.at.epoch
                    && signed.open(&old.actor.device_key).as_ref() == Some(old)
                    && old.tree.0.as_slice() == ctx.tree_hash()
                    && old.context
                        == Digest::of("public group context", &[&ctx.tls_serialize_detached()?]),
                "conflicting prior head"
            );
        }
        Ok(())
    }
}

struct Build<'a> {
    base: &'a Base<'a>,
    actor: &'a Admission,
    auth: Authenticated,
    replacement: Option<&'a Proposer>,
    restart: Option<&'a restart::Start<'a>>,
}

impl Build<'_> {
    fn finish(
        &self,
        signer: &ed25519_dalek::SigningKey,
        ctx: &GroupContext,
        objects: Vec<Bytes>,
        room: &RoomKey,
        guest_note: Option<&hermod_proto::JoinNote>,
    ) -> Result<Draft> {
        let attempt = &self.auth.attempt;
        let previous = if let Some(start) = self.restart {
            Some((start.anchor(), start.frozen.anchor))
        } else {
            self.base.previous
        };
        let wire = objects
            .iter()
            .find(|b| b.kind == Object::Commit)
            .context("missing commit")?;
        let h = head(
            self.base.channel,
            previous.map(|p| p.0),
            attempt,
            self.actor,
            ctx,
            &wire.data,
            self.auth.sealed_note(),
        )?;
        let signed = Signed::sign(&h, signer).context("cannot sign group head")?;
        ensure!(signed.follows(&h, previous), "invalid head transition");
        let guest = if let Some(note) = guest_note {
            let link = hermod_proto::guest::Link {
                channel: h.channel.clone(),
                place: h.actor.clone(),
                head: signed.digest(),
                terms: hermod_proto::guest::Link::terms(note).context("invalid guest terms")?,
                sealed: room.seal_guest(&signed.digest(), note)?,
            };
            let proof = Signed::sign(&link, signer).context("oversized guest proof")?;
            ensure!(
                proof.for_head(&signed, &h).is_some(),
                "invalid guest admission"
            );
            Some(proof)
        } else {
            None
        };
        let manifests = objects
            .iter()
            .map(|b| {
                Manifest::describe(attempt.clone(), Transfer::Submit, b.kind, &b.data)
                    .context("room object too large")
            })
            .collect::<Result<Vec<_>>>()?;
        let commit = Commit {
            attempt: attempt.clone(),
            objects: manifests,
        };
        ensure!(commit.valid(), "incomplete submission");
        let change = if let Some(start) = self.restart {
            start.change(signer, self.actor, commit.clone(), signed.clone(), guest)?
        } else {
            Change::Advance {
                commit: commit.clone(),
                head: signed.clone(),
                guest,
            }
        };
        let body = serde_json::to_vec(&change)?;
        Ok(Draft {
            commit,
            head: signed,
            actor: self.actor.clone(),
            roster: checkpoint::Members::new(self.base, self.replacement)?,
            parked: false,
            replaced: None,
            body,
            objects,
        })
    }

    fn stage(
        &self,
        device_key: &ed25519_dalek::SigningKey,
        enrollment: &Enrollment,
        room: &RoomKey,
        group: &mut MlsGroup,
        provider: &Provider<'_>,
    ) -> Result<Draft> {
        let attempt = &self.auth.attempt;
        let op = attempt.operation;
        ensure!(
            room.id() == attempt.group.room
                && group.is_active()
                && group.pending_commit().is_none()
                && enrollment.admission(group.own_leaf_index().u32(), self.actor.admitted)?
                    == *self.actor
                && self.replacement.is_none_or(
                    |p| p.domain == self.base.channel.host && p.status == KeyStatus::Active
                ),
            "unexpected member change"
        );
        self.base.verify(group.public_group())?;
        let batch = match &self.auth.content {
            Content::Remove { backing } => Some(backing),
            _ => None,
        };
        let queued = group
            .pending_proposals()
            .map(intake::queued)
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            match batch {
                None => queued.is_empty(),
                Some(b) =>
                    b.targets.len() == queued.len()
                        && b.targets.iter().all(|t| queued
                            .iter()
                            .any(|r| r.reference == t.reference && r.leaf == t.place.leaf)),
            },
            "wrong pending proposals"
        );
        let aad = self
            .auth
            .encode(self.base.at)
            .context("invalid or oversized authenticated data")?;
        let mut objects = Vec::new();
        if matches!(
            op,
            Operation::Create | Operation::Adopt | Operation::StartOver
        ) {
            let info = group.export_group_info(provider.crypto(), &enrollment.signer, false)?;
            objects.push(Bytes {
                kind: Object::InitialInfo,
                data: info.tls_serialize_detached()?,
            });
            objects.push(Bytes {
                kind: Object::PublicTree,
                data: group.export_ratchet_tree().tls_serialize_detached()?,
            });
        }
        group.set_aad(aad.clone());
        let mut builder = group
            .commit_builder()
            .force_self_update(true)
            .consume_proposal_store(batch.is_some());
        if let Some(key) = self.replacement {
            builder = builder
                .propose_group_context_extensions(Extensions::single(sender_extension(key))?)?;
        }
        let bundle = builder
            .load_psks(provider.storage())?
            .create_group_info(true)
            .build(
                provider.rand(),
                provider.crypto(),
                &enrollment.signer,
                |item| {
                    (self.replacement.is_some()
                        && matches!(item.proposal(), Proposal::GroupContextExtensions(_))
                        && item.proposal_or_ref_type() == ProposalOrRefType::Proposal)
                        || batch.is_some_and(|b| {
                            intake::queued(item).is_ok_and(|r| {
                                b.targets
                                    .iter()
                                    .any(|t| t.reference == r.reference && t.place.leaf == r.leaf)
                            })
                        })
                },
            )?
            .stage_commit(provider)?;
        let stage = group.pending_commit().context("missing staged change")?;
        let view = View::check(
            group.public_group(),
            self.base.at,
            self.base.installed,
            self.base.occupied,
        )?;
        let checked = view.inspect(
            &Sender::Member(group.own_leaf_index()),
            self.actor,
            stage,
            op,
            self.replacement,
        )?;
        checked.authenticated(&aad, attempt, batch)?;
        let (commit, _, info) = bundle.into_messages();
        let info = info
            .context("missing sealed successor")?
            .tls_serialize_detached()?;
        objects.push(Bytes {
            kind: Object::Commit,
            data: commit.tls_serialize_detached()?,
        });
        objects.push(Bytes {
            kind: Object::SealedInfo,
            data: room.wrap_info(stage.epoch().as_u64(), &info),
        });
        if let Some(start) = self.restart {
            // The published GroupInfo describes the staged tree. The
            // initial tree above belongs to the deliberately empty epoch.
            let first = if start.private {
                let tree = stage
                    .export_ratchet_tree(provider.crypto(), group.export_ratchet_tree())?
                    .context("missing first restart tree")?
                    .tls_serialize_detached()?;
                let info = &objects.last().context("missing sealed export")?.data;
                restart::First::seal(room, attempt, tree, info, self.base.installed)?
            } else {
                Vec::new()
            };
            objects.extend(start.sealed(attempt, first)?);
        }
        self.finish(
            device_key,
            stage.group_context(),
            objects,
            room,
            enrollment.guest.as_ref(),
        )
    }
}

impl Device {
    pub fn fresh_group(&self, room: &RoomKey, generation: u64) -> Result<Group> {
        let room = room.id();
        let group = crate::new_group_id(&room, &self.crypto)?
            .as_slice()
            .to_owned();
        Ok(Group {
            group,
            room,
            generation,
        })
    }

    pub fn draft(&mut self, room: &str) -> Result<Option<Draft>> {
        let Some(json) = block(get(&mut self.conn, &draft_key(room)))? else {
            return Ok(None);
        };
        let draft: Draft = serde_json::from_str(&json)?;
        ensure!(
            draft.attempt().group.room == room
                && draft.commit.valid()
                && draft.objects.len() == draft.commit.objects.len()
                && draft
                    .objects
                    .iter()
                    .zip(&draft.commit.objects)
                    .all(|(b, m)| m.object == b.kind && m.matches(&b.data)),
            "damaged pending change"
        );
        Ok(Some(draft))
    }

    pub fn start_group(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        enrollment: &Enrollment,
    ) -> Result<Draft> {
        self.create_group(room, base, enrollment, None)
    }

    fn create_group(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        enrollment: &Enrollment,
        restart: Option<&restart::Start<'_>>,
    ) -> Result<Draft> {
        let at = base.at;
        self.check_creation(base.channel, at.group.generation)?;
        let id = GroupId::from_slice(&at.group.group);
        let key = base.installed.context("missing current proposer")?;
        let actor = enrollment.admission(0, Some(0))?;
        let replaced = restart.map(|s| s.superseded(self)).transpose()?.flatten();
        ensure!(
            at.epoch == 0
                && base.previous.is_none()
                && base.occupied == [actor.clone()]
                && actor.group == at.group
                && key.domain == base.channel.host
                && key.status == KeyStatus::Active
                && (!waiting(&mut self.conn, &at.group.room)
                    || replaced
                        .as_ref()
                        .is_some_and(|d| d.attempt().group.room == at.group.room)),
            "invalid start"
        );
        let config = crate::group_config()
            .with_group_context_extensions(Extensions::single(sender_extension(key))?)
            .build();
        let build = Build {
            base,
            actor: &actor,
            auth: match restart {
                Some(start) => start.auth(base),
                None => Authenticated {
                    attempt: base.attempt(Operation::Create),
                    content: Content::Create,
                },
            },
            restart,
            replacement: None,
        };
        let mut tx = block(self.conn.begin())?;
        if let Some(old) = replaced {
            let a = old.attempt();
            let former = GroupId::from_slice(&a.group.group);
            ensure!(
                former != id
                    && current_group_id(&mut tx, &a.group.room).as_ref() != Some(&former)
                    && old.actor().account == actor.account
                    && old.actor().device == actor.device
                    && old.actor().device_key == actor.device_key,
                "different or settled starter"
            );
            let provider = Provider::new(&mut tx, &self.crypto);
            MlsGroup::load(provider.storage(), &former)?
                .context("missing prior draft")?
                .delete(provider.storage())?;
            crate::membership::erase(&mut tx, old.actor())?;
            restart::discard(&mut tx, a)?;
            block(
                sqlx::query("DELETE FROM hermod_device WHERE key=?")
                    .bind(draft_key(&a.group.room))
                    .execute(&mut *tx),
            )?;
        }
        let provider = Provider::new(&mut tx, &self.crypto);
        ensure!(
            MlsGroup::load(provider.storage(), &id)?.is_none(),
            "group already exists"
        );
        let mut group = MlsGroup::new_with_group_id(
            &provider,
            &enrollment.signer,
            &config,
            id,
            enrollment.credential.clone(),
        )?;
        let draft = build.stage(&self.device_key, enrollment, room, &mut group, &provider)?;
        enrollment.retain(&mut tx, &actor)?;
        if let Some(start) = restart {
            start.save(&mut tx, &draft)?;
        }
        draft.save(&mut tx)?;
        block(tx.commit())?;
        self.groups.remove(&at.group.room);
        Ok(draft)
    }

    pub fn rotate(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        actor: &Admission,
        key: &Proposer,
    ) -> Result<Draft> {
        ensure!(base.installed.is_some(), "adoption required");
        self.change_settings(room, base, actor, key)
    }

    fn change_settings(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        actor: &Admission,
        key: &Proposer,
    ) -> Result<Draft> {
        let (operation, content) = if base.installed.is_none() {
            (Operation::Adopt, Content::Adopt)
        } else {
            (Operation::Rotate, Content::Rotate)
        };
        self.change_group(
            room,
            Build {
                base,
                actor,
                auth: Authenticated {
                    attempt: base.attempt(operation),
                    content,
                },
                restart: None,
                replacement: Some(key),
            },
        )
    }

    pub fn renew_group(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        actor: &Admission,
    ) -> Result<Draft> {
        self.change_group(
            room,
            Build {
                base,
                actor,
                auth: Authenticated {
                    attempt: base.attempt(Operation::Renew),
                    content: Content::Renew,
                },
                restart: None,
                replacement: None,
            },
        )
    }

    /// Both the nominated member and a talker use the same checks.
    /// The caller supplies current access and the application verdict
    /// for every signed cause, including its authority and freshness.
    pub fn carry_batch(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        actor: &Admission,
        eligible: bool,
        mut backed: impl FnMut(&Admission, &hermod_proto::proposed::Evidence) -> bool,
    ) -> Result<Draft> {
        self.hold_output(&room.id());
        let state = crate::queue::current(&mut self.conn, base)?;
        ensure!(
            eligible
                && base.installed.is_some_and(Proposer::allows_removes)
                && base.occupied.contains(actor)
                && !base.occupied.iter().any(|a| a.account == actor.account
                    && a.device == actor.device
                    && state.excluded().any(|t| t.place == *a)),
            "ineligible committer"
        );
        let backing = state.ready_batch().context("incomplete removal evidence")?;
        for t in &backing.targets {
            ensure!(
                backing
                    .evidence
                    .iter()
                    .any(|e| e.id == t.cause && backed(&t.place, e)),
                "unsupported removal"
            );
        }
        self.change_group(
            room,
            Build {
                base,
                actor,
                auth: Authenticated {
                    attempt: base.attempt(Operation::Remove),
                    content: Content::Remove { backing },
                },
                restart: None,
                replacement: None,
            },
        )
    }

    fn change_group(&mut self, room: &RoomKey, build: Build<'_>) -> Result<Draft> {
        let id = room.id();
        self.check_creation(build.base.channel, build.base.at.group.generation)?;
        ensure!(
            self.retirement_state(&id)? == crate::retirement::Action::Keep,
            "closed copy"
        );
        ensure!(!waiting(&mut self.conn, &id), "unsettled change");
        if build.base.installed.is_some() {
            crate::admission::confirmed(&mut self.conn, build.base)?;
            if build.auth.attempt.operation == Operation::Renew {
                ensure!(
                    !crate::queue::current(&mut self.conn, build.base)?.held,
                    "pending work"
                );
            }
        }
        let e = self.retained(build.actor)?;
        let current = current_group_id(&mut self.conn, &id).context("missing group")?;
        let mut tx = block(self.conn.begin())?;
        let provider = Provider::new(&mut tx, &self.crypto);
        let mut group =
            MlsGroup::load(provider.storage(), &current)?.context("missing stored group")?;
        let draft = build.stage(&self.device_key, &e, room, &mut group, &provider)?;
        draft.save(&mut tx)?;
        block(tx.commit())?;
        // Keep recent receive keys while this same group has a tentative
        // member commit. The accepted epoch is still the only live one.
        if let Some(local) = self.groups.get_mut(&id) {
            local.released = None;
            local.mls = group;
        }
        Ok(draft)
    }

    /// Re-seal only the unchanged accepted snapshot. Device authorization
    /// signs the failed snapshot id, public context and sealed bytes. A
    /// repair is not a group transition and cannot install a different head.
    pub fn repair_info(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        actor: &Admission,
        snapshot: Id,
    ) -> Result<Draft> {
        let name = room.id();
        ensure!(
            name == base.at.group.room
                && base.at.epoch > 0
                && base.occupied.contains(actor)
                && !waiting(&mut self.conn, &name)
                && self.is_ready(&name),
            "no authorized snapshot"
        );
        let head = crate::admission::confirmed(&mut self.conn, base)?;
        let (_, accepted) = base.previous.context("missing accepted context")?;
        ensure!(
            !crate::queue::current(&mut self.conn, base)?.held,
            "pending work"
        );
        let e = self.retained(actor)?;
        let g = self.groups.get(&name).context("missing group")?;
        base.verify(g.mls.public_group())?;
        ensure!(
            g.mls.own_leaf_index().u32() == actor.leaf,
            "wrong repair signer"
        );
        let info = g
            .mls
            .export_group_info(&self.crypto, &e.signer, false)?
            .tls_serialize_detached()?;
        let data = room.wrap_info(base.at.epoch, &info);
        let attempt = base.attempt(Operation::Repair);
        let kind = Object::SealedInfo;
        let manifest = Manifest::describe(attempt.clone(), Transfer::Submit, kind, &data)
            .context("oversized repair")?;
        let commit = Commit {
            attempt,
            objects: vec![manifest],
        };
        let body = serde_json::to_vec(&Change::Repair {
            snapshot,
            context: accepted.context,
            tree: accepted.tree,
            commit: commit.clone(),
        })?;
        let draft = Draft {
            commit,
            head,
            actor: actor.clone(),
            roster: checkpoint::Members::new(base, None)?,
            parked: false,
            replaced: None,
            body,
            objects: vec![Bytes { kind, data }],
        };
        draft.save(&mut self.conn)?;
        self.hold_output(&name);
        Ok(draft)
    }

    /// The answer and the locally saved bytes must identify one request.
    /// An unknown or pending outcome never causes a retry or key erasure.
    pub fn settle(&mut self, status: &Status) -> Result<bool> {
        self.settle_checked(status, None)
    }

    /// A host's acceptance cannot release a tentative private restart.
    /// Bind the verified Owner approval and receipt to our stored draft.
    pub fn settle_private_restart(
        &mut self,
        status: &Status,
        transition: &crate::grant::Transition<'_>,
    ) -> Result<bool> {
        self.settle_checked(status, Some(transition))
    }

    fn settle_checked(
        &mut self,
        status: &Status,
        transition: Option<&crate::grant::Transition<'_>>,
    ) -> Result<bool> {
        let room = &status.attempt.group.room;
        let Some(draft) = self.draft(room)? else {
            return Ok(false);
        };
        if !status.answers(draft.attempt(), draft.submission()) {
            return Ok(false);
        }
        let accepted = match &status.outcome {
            Outcome::Pending | Outcome::Unknown => return Ok(false),
            Outcome::Accepted | Outcome::Committed => true,
            Outcome::Rejected { .. } => false,
        };
        let now = self.now();
        if accepted
            && draft.attempt().operation == Operation::StartOver
            && self.restart_room(draft.attempt())?.private()
        {
            let Some(transition) = transition else {
                return Ok(false);
            };
            let Change::StartOver { request, head, .. } = draft.change()? else {
                bail!("missing private restart");
            };
            ensure!(
                transition.check(now)?.attempt == status.attempt
                    && *transition.start == request
                    && *transition.next == head
                    && *transition.starter == draft.actor,
                "different private restart"
            );
        } else if transition.is_some() {
            return Ok(false);
        }
        let id = GroupId::from_slice(&status.attempt.group.group);
        let mut tx = block(self.conn.begin())?;
        if draft.attempt().operation == Operation::Repair {
            // No MLS state to merge or discard. Leave the accepted head,
            // epoch and receive cache unchanged, even if the repair lost.
            block(
                sqlx::query("DELETE FROM hermod_device WHERE key=?")
                    .bind(draft_key(room))
                    .execute(&mut *tx),
            )?;
            block(tx.commit())?;
            return Ok(true);
        }
        let provider = Provider::new(&mut tx, &self.crypto);
        let mut group =
            MlsGroup::load(provider.storage(), &id)?.context("missing tentative group")?;
        if accepted {
            if group.pending_commit().is_some() {
                group.merge_pending_commit(&provider)?;
            }
            ensure!(
                group.epoch().as_u64() == status.current.epoch,
                "tentative epoch mismatch"
            );
            let joined = draft.attempt().operation == Operation::Join;
            if joined {
                joining::accept(&mut tx, &draft, &group)?;
            }
            if let Some(old) = current_group_id(&mut tx, room)
                && old != id
            {
                set_left(&mut tx, &old)?;
            }
            let accepted = draft
                .head
                .open(&draft.actor.device_key)
                .context("invalid local head")?;
            crate::retirement::bind(&mut tx, &accepted.channel, &status.attempt.group)?;
            set_current_group(&mut tx, room, &id)?;
            raise_seen(&mut tx, &id, status.current.epoch)?;
            block(set(
                &mut tx,
                &format!("head:{room}"),
                &serde_json::to_string(&draft.head)?,
            ))?;
            draft
                .roster
                .save(&mut tx, &group, &status.current, &draft.head, &accepted)?;
            note_places(&mut tx, &group, now);
            if joined {
                // Record our own admission after the baseline. Otherwise
                // every earlier occupant looks like a witnessed join.
                arrival(&mut tx, &group, &draft.actor, now)?;
            }
        } else {
            match draft.attempt().operation {
                Operation::Join => {
                    group.delete(provider.storage())?;
                    joining::reject(&mut tx, &draft)?;
                }
                Operation::Create | Operation::StartOver => {
                    group.delete(provider.storage())?;
                    crate::membership::erase(&mut tx, &draft.actor)?;
                }
                Operation::Adopt | Operation::Rotate | Operation::Renew | Operation::Remove => {
                    group.clear_pending_commit(provider.storage())?;
                }
                _ => bail!("unexpected tentative operation"),
            }
        }
        if !accepted && status.attempt.operation == Operation::StartOver {
            restart::discard(&mut tx, &status.attempt)?;
        }
        block(
            sqlx::query("DELETE FROM hermod_device WHERE key=?")
                .bind(draft_key(room))
                .execute(&mut *tx),
        )?;
        block(tx.commit())?;
        let previous = self.groups.remove(room);
        if let Some(mut local) = previous.filter(|g| {
            g.mls.group_id() == &id
                && matches!(
                    status.attempt.operation,
                    Operation::Adopt | Operation::Rotate | Operation::Renew | Operation::Remove
                )
        }) {
            local.mls = group;
            local.released = None;
            if accepted {
                local.refresh_keys(room, &self.crypto, now);
                archive(&mut self.conn, room, &local);
                crate::prune_heard(&mut self.conn, &local);
            }
            self.groups.insert(room.clone(), local);
        } else if accepted {
            let local = Local::new(room, group, &self.crypto, now);
            archive(&mut self.conn, room, &local);
            self.groups.insert(room.clone(), local);
        }
        if accepted {
            crate::prune_archive(&mut self.conn, self.windows);
        }
        crate::scrub(&mut self.conn);
        Ok(true)
    }
}

/// A replacement at the same index with the same signer is still a
/// new admission. A normal path update never calls this function.
pub(crate) fn arrival(
    conn: &mut SqliteConnection,
    group: &MlsGroup,
    actor: &Admission,
    now: i64,
) -> Result<()> {
    let member = group
        .members()
        .find(|m| m.index.u32() == actor.leaf)
        .context("missing new member")?;
    ensure!(
        member.signature_key == actor.membership_key
            && actor.admitted == Some(group.epoch().as_u64()),
        "wrong admission"
    );
    let grp = base16ct::lower::encode_string(group.group_id().as_slice());
    block(sqlx::query("INSERT OR REPLACE INTO hermod_places (grp,place,keys,epoch,seen,heard) VALUES (?,?,?,?,?,1)")
        .bind(grp).bind(crate::place_of(&member)).bind(crate::keys_of(&member))
        .bind(i64::try_from(group.epoch().as_u64())?).bind(now).execute(conn))?;
    Ok(())
}
