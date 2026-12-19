//! Process delivered handshakes and fetched changes the same way.
//! The public pass checks the entire transition even for an evicted
//! recipient. The member pass checks the secrets that a hub cannot.

use crate::{
    Applied, Device, Group, Joined, Member, Provider, admission, archive, block, current_group_id,
    get, note_places, prune_archive, prune_heard, queue, raise_seen,
    round::{self, Base},
    set,
};
use anyhow::{Context, Result, bail, ensure};
use hermod_mls::{intake, observer::head, policy::View};
use hermod_proto::{
    binding::{Admission, Attempt, Operation},
    keylog::Proposer,
    objects::REPLAY_COMMITS,
    proposed::{Authenticated, Backing, Content, Evidence, Proposed},
    record::{Digest, Signed},
    restart::Head,
};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};

/// The application checks the authenticated delivery envelope, actor,
/// key history and effective revisions before supplying these values.
pub struct Delivery<'a> {
    pub attempt: &'a Attempt,
    pub actor: &'a Admission,
    pub head: &'a Signed<Head>,
    pub wire: &'a [u8],
    pub sealed_join: Option<&'a [u8]>,
    pub proposals: &'a [Proposed],
    pub replacement: Option<&'a Proposer>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Judgment {
    Supported,
    Missing,
    Contradicted,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Finding {
    pub reference: Digest,
    pub place: Admission,
    pub judgment: Judgment,
}

/// Keep the member's original signed data. A newly supplied explanation
/// can never replace the cause that the committer actually attested.
#[derive(Clone, Serialize, Deserialize)]
pub struct Audit {
    pub head: Signed<Head>,
    pub actor: Admission,
    pub proposer: Proposer,
    pub discrepancies: bool,
    pub targets: Vec<Finding>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub commit: Vec<u8>,
    pub proposals: Vec<Proposed>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Unresolved {
    pub audits: Vec<Audit>,
    pub gap: bool,
}

impl Unresolved {
    fn read(conn: &mut SqliteConnection, room: &str) -> Result<Self> {
        let Some(s) = block(get(conn, &format!("unresolved:{room}")))? else {
            return Ok(Self::default());
        };
        Ok(serde_json::from_str(&s)?)
    }
    fn save(&self, conn: &mut SqliteConnection, room: &str) -> Result<()> {
        block(set(
            conn,
            &format!("unresolved:{room}"),
            &serde_json::to_string(self)?,
        ))
    }
    fn record(conn: &mut SqliteConnection, room: &str, audit: Audit) -> Result<()> {
        let mut pending = Self::read(conn, room)?;
        if pending.audits.len() >= REPLAY_COMMITS {
            pending.gap = true;
        } else {
            pending.audits.push(audit);
        }
        pending.save(conn, room)
    }
}

impl Device {
    pub fn unresolved(&mut self, room: &str) -> Result<Unresolved> {
        Unresolved::read(&mut self.conn, room)
    }

    /// The engine has durably recorded the outcome and any warning.
    pub fn resolved(&mut self, room: &str, head: Digest) -> Result<()> {
        let mut pending = self.unresolved(room)?;
        pending.audits.retain(|a| a.head.digest() != head);
        pending.save(&mut self.conn, room)
    }

    pub fn receive_change(
        &mut self,
        room: &crate::RoomKey,
        base: &Base<'_>,
        change: &Delivery<'_>,
        mut judge: impl FnMut(&Admission, &Evidence) -> Judgment,
    ) -> Result<Applied> {
        let name = room.id();
        self.check_creation(base.channel, base.at.group.generation)?;
        self.hold_output(&name);
        let a = change.attempt;
        let op = a.operation;
        ensure!(
            name == a.group.room
                && base.at.matches(a)
                && matches!(
                    op,
                    Operation::Adopt
                        | Operation::Rotate
                        | Operation::Renew
                        | Operation::Join
                        | Operation::Remove
                )
                && change
                    .replacement
                    .is_none_or(|p| p.domain == base.channel.host)
                && !round::waiting(&mut self.conn, &name),
            "unexpected change or unsettled attempt"
        );
        if let Some((id, epoch)) = self.group_epoch(&name)
            && id == a.group.group
        {
            if epoch < a.base {
                return Ok(Applied::Behind);
            }
            if epoch > a.base {
                return Ok(Applied::Stale);
            }
        }
        if op == Operation::Join {
            ensure!(
                change
                    .sealed_join
                    .is_some_and(|seal| room.matches_join(change.wire, seal)),
                "missing or different sealed self-join"
            );
        } else {
            ensure!(change.sealed_join.is_none(), "unexpected sealed copy");
        }
        ensure!(
            op == Operation::Remove || change.proposals.is_empty(),
            "extra proposals"
        );
        let now = self.now();
        let mut tx = block(self.conn.begin())?;
        let id = current_group_id(&mut tx, &name).context("missing confirmed group")?;
        if op != Operation::Adopt {
            admission::confirmed(&mut tx, base)?;
        }
        let observed = queue::read(&mut tx, &name)?
            .filter(|s| s.position.group == a.group && s.position.epoch == a.base);
        if let Some(s) = &observed {
            ensure!(
                s.position.revision <= a.revision
                    && s.position.control_revision <= a.control_revision,
                "stale announcement"
            );
        }
        let provider = Provider::new(&mut tx, &self.crypto);
        let mut group = MlsGroup::load(provider.storage(), &id)?.context("missing active group")?;
        ensure!(
            group.is_active() && group.pending_commit().is_none(),
            "not active"
        );
        base.verify(group.public_group())?;
        let own = base
            .occupied
            .iter()
            .find(|p| p.leaf == group.own_leaf_index().u32())
            .context("missing own admission")?;
        queue::queue(&mut group, &provider, change.proposals)?;
        let public = group.public_group();
        let message = intake::handshake(public, change.wire, ContentType::Commit)?;
        let processed = public.process_message(provider.crypto(), message.clone())?;
        let sender = processed.sender().clone();
        let aad = processed.aad().to_vec();
        let ProcessedMessageContent::StagedCommitMessage(stage) = processed.into_content() else {
            bail!("expected a commit")
        };
        let view = View::check(public, base.at, base.installed, base.occupied)?;
        let checked = view.inspect(&sender, change.actor, &stage, op, change.replacement)?;
        let data = (op != Operation::Remove)
            .then(|| checked.authenticated(&aad, a, None))
            .transpose()?;
        let next = head(
            base.channel,
            base.previous.map(|p| p.0),
            a,
            change.actor,
            stage.group_context(),
            change.wire,
            data.as_ref().and_then(Authenticated::sealed_note),
        )?;
        ensure!(
            change.head.follows(&next, base.previous),
            "unverified public transition"
        );
        let mut joined = None;
        let mut admission_proof = None;
        let mut audit = None;
        if op == Operation::Remove {
            let backing = match Authenticated::decode(&aad, base.at) {
                Some(Authenticated {
                    attempt,
                    content: Content::Remove { backing },
                }) if attempt == *a => Some(backing),
                _ => None,
            };
            let exact = checked.authenticated(&aad, a, backing.as_ref()).is_ok();
            let announced = observed.as_ref().filter(|s| s.position == *base.at);
            let discrepancies = !exact
                || announced.is_some_and(|s| s.ready_batch() != backing)
                || !same_originals(change.proposals, backing.as_ref());
            let targets = checked
                .removals()
                .iter()
                .map(|&(reference, p)| {
                    let evidence = backing.as_ref().and_then(|b| {
                        let target = b
                            .targets
                            .iter()
                            .find(|t| t.reference == reference && t.place == *p)?;
                        b.evidence.iter().find(|e| e.id == target.cause)
                    });
                    let judgment = evidence.map_or(Judgment::Missing, |e| judge(p, e));
                    Finding {
                        reference,
                        place: p.clone(),
                        judgment,
                    }
                })
                .collect::<Vec<_>>();
            if discrepancies || targets.iter().any(|t| t.judgment != Judgment::Supported) {
                audit = Some(Audit {
                    head: change.head.clone(),
                    actor: change.actor.clone(),
                    proposer: base.installed.context("no installed key")?.clone(),
                    discrepancies,
                    targets,
                    commit: change.wire.to_vec(),
                    proposals: change.proposals.to_vec(),
                });
            }
        } else if let Some(Authenticated {
            content: Content::Join { sealed_note },
            ..
        }) = data
        {
            let path = stage.update_path_leaf_node().context("missing join path")?;
            let member = Member::check_credential(
                &name,
                path.credential(),
                path.signature_key().as_slice(),
                change.actor.leaf,
            )
            .context("invalid joiner")?;
            let before = group
                .members()
                .map(|m| Member::check(&name, &m).context("invalid prior credential"))
                .collect::<Result<Vec<_>>>()?;
            let note = room.open_join_note(a, &sealed_note)?;
            admission_proof = Some(hermod_proto::restart::AdmissionProof {
                head: change.head.clone(),
                sealed_join: change.sealed_join.context("missing sealed join")?.to_vec(),
                sealed_note,
            });
            joined = Some(Joined {
                room: name.clone(),
                member,
                before,
                note,
            });
        }
        let processed = group.process_message(&provider, message)?;
        ensure!(
            processed.sender() == &sender && processed.aad() == aad,
            "member transcript differs"
        );
        let ProcessedMessageContent::StagedCommitMessage(actual) = processed.into_content() else {
            bail!("expected member commit")
        };
        if !actual.self_removed() {
            ensure!(
                actual.group_context() == stage.group_context(),
                "member result differs"
            );
        }
        if let Some(audit) = audit {
            Unresolved::record(&mut tx, &name, audit)?;
        }
        let provider = Provider::new(&mut tx, &self.crypto);
        group.merge_staged_commit(&provider, *actual)?;
        let active = group.is_active();
        if active {
            ensure!(
                group.public_group().group_context() == stage.group_context()
                    && group.export_ratchet_tree().tls_serialize_detached()?.len()
                        <= hermod_proto::MAX_TREE,
                "inconsistent resulting tree"
            );
            if joined.is_some() {
                round::arrival(&mut tx, &group, change.actor, now)?;
            }
            round::checkpoint::received(
                &mut tx,
                &group,
                base,
                change.replacement,
                change.head,
                &next,
            )?;
            if let Some(proof) = admission_proof {
                round::checkpoint::record(&mut tx, change.actor, &proof)?;
            }
            note_places(&mut tx, &group, now);
        } else {
            ensure!(
                op == Operation::Remove && change.proposals.iter().any(|p| p.target.place == *own),
                "unexpected local removal"
            );
            group.delete(provider.storage())?;
            round::checkpoint::forget(&mut tx, &name)?;
            crate::membership::erase(&mut tx, own)?;
            block(
                sqlx::query("DELETE FROM hermod_device WHERE key=?")
                    .bind(format!("group:{name}"))
                    .execute(&mut *tx),
            )?;
            block(
                sqlx::query("UPDATE hermod_epochs SET ended=? WHERE room=? AND ended IS NULL")
                    .bind(now)
                    .bind(&name)
                    .execute(&mut *tx),
            )?;
        }
        crate::retirement::bind(&mut tx, base.channel, &a.group)?;
        raise_seen(&mut tx, &id, next.epoch)?;
        block(set(
            &mut tx,
            &format!("head:{name}"),
            &serde_json::to_string(change.head)?,
        ))?;
        block(tx.commit())?;
        if let Some(join) = joined {
            self.joins.push(join);
        }
        let result = if active {
            let g = match self.groups.entry(name.clone()) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(Group::new(&name, group, &self.crypto, now))
                }
                std::collections::hash_map::Entry::Occupied(e) => {
                    let g = e.into_mut();
                    g.mls = group;
                    g.refresh_keys(&name, &self.crypto, now);
                    g
                }
            };
            archive(&mut self.conn, &name, g);
            prune_heard(&mut self.conn, g);
            Applied::Merged
        } else {
            self.groups.remove(&name);
            Applied::Removed
        };
        prune_archive(&mut self.conn, self.windows);
        crate::scrub(&mut self.conn);
        Ok(result)
    }
}

fn same_originals(items: &[Proposed], backing: Option<&Backing>) -> bool {
    backing.is_some_and(|b| items.iter().map(|p| &p.target).eq(&b.targets))
}
