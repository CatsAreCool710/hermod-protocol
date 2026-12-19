//! Same-device recovery preserves the original credential and signer.
//! An external commit is already merged by OpenMLS when finalize returns.
//! Keep a displaced local copy until this particular attempt is settled.

use super::*;
use crate::{Seen, Storage, external_join, seen};
use hermod_proto::{MAX_GROUP_MESSAGE, MAX_TREE, control::Origin, proposed::State};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls_rust_crypto::OpenMlsRustCrypto;

pub struct Snapshot<'a> {
    pub info: &'a [u8],
    pub tree: &'a [u8],
}

impl Snapshot<'_> {
    pub(crate) fn open(&self, room: &RoomKey, base: &Base<'_>) -> Result<PublicGroup> {
        ensure!(
            room.id() == base.at.group.room
                && base.at.epoch > 0
                && base.previous.is_some()
                && base.installed.is_some()
                && self.info.len() <= MAX_GROUP_MESSAGE
                && self.tree.len() <= MAX_TREE,
            "unexpected snapshot"
        );
        let info = room.unwrap_info(base.at.epoch, self.info)?;
        let MlsMessageBodyIn::GroupInfo(info) =
            MlsMessageIn::tls_deserialize_exact(info)?.extract()
        else {
            bail!("expected GroupInfo")
        };
        ensure!(
            info.group_id().as_slice() == base.at.group.group
                && info.epoch().as_u64() == base.at.epoch
                && info.extensions().external_pub().is_some()
                && info.extensions().iter().count() == 1,
            "unexpected sealed GroupInfo"
        );
        let tmp = OpenMlsRustCrypto::default();
        let (public, _) = PublicGroup::from_external(
            tmp.crypto(),
            tmp.storage(),
            RatchetTreeIn::tls_deserialize_exact(self.tree)?,
            info,
            ProposalStore::new(),
        )?;
        base.verify(&public)?;
        Ok(public)
    }
}

/// The device has verified the signed chain and account entitlement.
/// A server announcement alone cannot establish that trust.
pub struct Join<'a> {
    pub snapshot: Snapshot<'a>,
    pub note: &'a [u8],
    pub origin: &'a Origin<'a>,
    pub state: &'a Signed<State>,
}

impl Device {
    pub fn join_group(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        enrollment: &Enrollment,
        join: Join<'_>,
    ) -> Result<Draft> {
        let name = room.id();
        self.check_creation(base.channel, base.at.group.generation)?;
        self.hold_output(&name);
        let now = self.now();
        let state = join
            .state
            .open(&join.origin.key.key)
            .context("unsigned join state")?;
        ensure!(
            join.origin.domain == base.channel.host
                && join.origin.issued(&state.issuer, now)
                && now < join.origin.key.expires
                && state.position == *base.at
                && !state.held
                && state.matches_roster(base.occupied)
                && base.installed.is_some_and(
                    |k| k.status == KeyStatus::Active && k.generation == state.generation
                )
                && !waiting(&mut self.conn, &name),
            "unavailable join"
        );
        let public = join.snapshot.open(room, base)?;
        let group = public.group_id();
        match seen(&mut self.conn, group)? {
            Seen::Left => bail!("retired group"),
            Seen::Epoch(high) if base.at.epoch < high => bail!("rolled back group"),
            Seen::Epoch(high) if base.at.epoch == high => {
                crate::admission::confirmed(&mut self.conn, base)?;
            }
            _ => {}
        }
        let replaced = base
            .occupied
            .iter()
            .find(|a| a.membership_key.as_slice() == enrollment.signer.public());
        if let Some(old) = replaced {
            ensure!(
                self.retained(old)?.credential.credential == enrollment.credential.credential,
                "lost membership signer"
            );
        }
        let attempt = base.attempt(Operation::Join);
        let auth = Authenticated {
            content: Content::Join {
                sealed_note: room.seal_join_note(&attempt, join.note)?,
            },
            attempt,
        };
        let aad = auth.encode(base.at).context("invalid join binding")?;
        let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(
            room.unwrap_info(base.at.epoch, join.snapshot.info)?,
        )?
        .extract() else {
            bail!("expected GroupInfo")
        };
        let tree = RatchetTreeIn::tls_deserialize_exact(join.snapshot.tree)?;
        let tmp = OpenMlsRustCrypto::default();
        external_join(
            &name,
            &tmp,
            replaced.is_some(),
            info.clone(),
            tree.clone(),
            (enrollment.credential.clone(), &enrollment.signer),
            &aad,
        )?;

        let mut tx = block(self.conn.begin())?;
        let parked = MlsGroup::load(&Storage::new(&mut tx), group)?.is_some();
        if parked {
            move_group(&mut tx, &auth.attempt, Slot::Park)?;
            ensure!(
                MlsGroup::load(&Storage::new(&mut tx), group)?.is_none(),
                "old state still present"
            );
        }
        let provider = Provider::new(&mut tx, &self.crypto);
        let (joined, bundle) = external_join(
            &name,
            &provider,
            replaced.is_some(),
            info,
            tree,
            (enrollment.credential.clone(), &enrollment.signer),
            &aad,
        )?;
        let actor =
            enrollment.admission(joined.own_leaf_index().u32(), Some(joined.epoch().as_u64()))?;
        ensure!(
            actor.device == self.id
                && actor.device_key == self.device_key.verifying_key().to_bytes(),
            "wrong joining device"
        );
        let wire = bundle.commit().tls_serialize_detached()?;
        let msg = intake::handshake(&public, &wire, ContentType::Commit)?;
        let processed = public.process_message(provider.crypto(), msg)?;
        ensure!(processed.aad() == aad, "unbound join");
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(stage) = processed.into_content() else {
            bail!("expected commit")
        };
        let view = View::check(&public, base.at, base.installed, base.occupied)?;
        let checked = view.inspect(&sender, &actor, &stage, Operation::Join, None)?;
        checked.authenticated(&aad, &auth.attempt, None)?;
        ensure!(
            stage.group_context() == joined.public_group().group_context(),
            "join state disagrees"
        );
        let info = joined
            .export_group_info(provider.crypto(), &enrollment.signer, false)?
            .tls_serialize_detached()?;
        let objects = vec![
            Bytes {
                kind: Object::SealedJoin,
                data: room.wrap(&wire),
            },
            Bytes {
                kind: Object::Commit,
                data: wire,
            },
            Bytes {
                kind: Object::SealedInfo,
                data: room.wrap_info(joined.epoch().as_u64(), &info),
            },
        ];
        let build = Build {
            base,
            actor: &actor,
            auth,
            replacement: None,
            restart: None,
        };
        let note = hermod_proto::JoinNote::from_bytes(join.note);
        let guest = if note.accept.as_ref().is_some_and(|a| a.is_guest()) {
            ensure!(
                enrollment.guest.as_ref().is_none_or(|g| g == &note),
                "conflicting guest terms"
            );
            Some(&note)
        } else {
            enrollment.guest.as_ref()
        };
        let mut draft = build.finish(
            &self.device_key,
            stage.group_context(),
            objects,
            room,
            guest,
        )?;
        draft.parked = parked;
        draft.replaced = replaced.cloned();
        if replaced.is_none() {
            enrollment.retain(&mut tx, &actor)?;
        }
        draft.save(&mut tx)?;
        block(tx.commit())?;
        self.groups.remove(&name);
        Ok(draft)
    }
}

enum Slot {
    Park,
    Restore,
    Retire,
}

/// Move opaque SQLx adapter rows under a temporary storage key. Group
/// identity inside the rows never changes. Use the same JsonCodec key as
/// the adapter. No interpretation of MLS values, including proposal data.
fn move_group(conn: &mut SqliteConnection, attempt: &Attempt, slot: Slot) -> Result<()> {
    let id = GroupId::from_slice(&attempt.group.group);
    let active = serde_json::to_vec(&id)?;
    let parked = format!("pending:{}", hermod_proto::to_b64(&attempt.attempt.0)).into_bytes();
    for table in [
        "openmls_group_data",
        "openmls_proposal",
        "openmls_own_leaf_node",
        "openmls_epoch_key_pairs",
    ] {
        let result = match slot {
            Slot::Park | Slot::Restore => {
                let (from, to) = if matches!(slot, Slot::Park) {
                    (&active, &parked)
                } else {
                    (&parked, &active)
                };
                block(
                    sqlx::query(&format!("UPDATE {table} SET group_id=? WHERE group_id=?"))
                        .bind(to)
                        .bind(from)
                        .execute(&mut *conn),
                )?
            }
            Slot::Retire => block(
                sqlx::query(&format!("DELETE FROM {table} WHERE group_id=?"))
                    .bind(&parked)
                    .execute(&mut *conn),
            )?,
        };
        ensure!(
            table != "openmls_group_data" || result.rows_affected() > 0,
            "missing displaced group"
        );
    }
    Ok(())
}

pub(crate) fn forget_parked(conn: &mut SqliteConnection, draft: &Draft) -> Result<()> {
    if draft.parked {
        move_group(conn, draft.attempt(), Slot::Retire)?;
    }
    Ok(())
}

pub(super) fn reject(conn: &mut SqliteConnection, draft: &Draft) -> Result<()> {
    if draft.parked {
        move_group(conn, draft.attempt(), Slot::Restore)?;
    }
    if draft.replaced.is_none() {
        crate::membership::erase(conn, &draft.actor)?;
    }
    Ok(())
}
pub(super) fn accept(conn: &mut SqliteConnection, draft: &Draft, group: &MlsGroup) -> Result<()> {
    if draft.parked {
        move_group(conn, draft.attempt(), Slot::Retire)?;
    }
    if let Some(old) = &draft.replaced {
        crate::membership::replace(conn, old, &draft.actor)?;
    }
    // A fresh snapshot cannot show what happened during an absence.
    // Discard the previous observation window only on acceptance.
    let grp = base16ct::lower::encode_string(group.group_id().as_slice());
    block(
        sqlx::query("DELETE FROM hermod_places WHERE grp = ?")
            .bind(grp)
            .execute(conn),
    )?;
    Ok(())
}
