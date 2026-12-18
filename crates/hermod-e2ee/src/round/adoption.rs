//! Existing groups are frozen. A verified stale device can authenticate
//! an open but only the exact accepted epoch can supply a starting tree.

use super::*;
use crate::{Member, Storage};
use hermod_proto::{
    binding::{Account, Challenge, CutoverMember, Opening},
    keys::SignedDeviceList,
    wire::Adoption,
};

pub struct Candidate {
    pub epoch: u64,
    pub actor: Admission,
    pub occupied: Vec<Admission>,
}

impl Device {
    /// An existing device can prove its own place before it has resolved
    /// the other accounts in a stale tree. Never mint a new signer here.
    pub fn adoption_proof(
        &mut self,
        frozen: &Adoption,
        hub: &str,
        challenge: &Challenge,
        current: &SignedDeviceList,
    ) -> Result<Proof> {
        let room = &frozen.room;
        ensure!(
            challenge.room == *room && challenge.hub == hub,
            "wrong room or host"
        );
        self.hold_output(room);
        ensure!(!waiting(&mut self.conn, room), "unresolved former change");
        let id = current_group_id(&mut self.conn, room).context("missing earlier group")?;
        let mls = MlsGroup::load(&Storage::new(&mut self.conn), &id)?
            .context("missing active membership")?;
        let opening = Opening {
            group: Group {
                room: room.clone(),
                generation: frozen.generation,
                group: id.as_slice().to_vec(),
            },
            epoch: mls.epoch().as_u64(),
            leaf: mls.own_leaf_index().u32(),
            cutover: frozen.cutover,
            frozen_epoch: frozen.epoch,
        };
        ensure!(
            opening.matches(frozen)
                && mls.is_active()
                && mls.pending_commit().is_none()
                && mls
                    .public_group()
                    .group_context()
                    .extensions()
                    .iter()
                    .next()
                    .is_none(),
            "not a confirmed earlier state"
        );
        let leaf = mls.own_leaf_node().context("missing local membership")?;
        let actor = Admission {
            group: opening.group.clone(),
            leaf: opening.leaf,
            admitted: None,
            account: challenge.account.clone(),
            device: self.id.clone(),
            device_key: self.device_key().as_slice().try_into()?,
            membership_key: leaf.signature_key().as_slice().try_into()?,
        };
        self.retain_admission(&actor)?;
        self.retained(&actor)?
            .prove(self, hub, challenge, current, Some(opening))
    }

    /// Resolve accounts before offering the tree. A stale claimant can
    /// stop retirement but cannot present credentials from its old epoch.
    pub fn adoption_members(&mut self, frozen: &Adoption) -> Result<Vec<CutoverMember>> {
        let room = &frozen.room;
        self.hold_output(room);
        ensure!(!waiting(&mut self.conn, room), "unresolved former change");
        let id = current_group_id(&mut self.conn, room).context("missing earlier group")?;
        let mls = MlsGroup::load(&Storage::new(&mut self.conn), &id)?
            .context("missing active membership")?;
        ensure!(
            mls.is_active()
                && mls.pending_commit().is_none()
                && hermod_proto::binding::belongs_to_room(room, id.as_slice())
                && mls.epoch().as_u64() == frozen.epoch
                && mls
                    .public_group()
                    .group_context()
                    .extensions()
                    .iter()
                    .next()
                    .is_none(),
            "not the frozen group"
        );
        let mut seen = std::collections::HashSet::new();
        let mut queries = Vec::new();
        for m in mls.members() {
            let membership = hermod_mls::credential(room, &m.credential, &m.signature_key)
                .context("unverified member")?;
            if seen.insert((
                membership.cert.address.clone(),
                membership.identity_key.clone(),
            )) {
                queries.push(CutoverMember {
                    room: room.clone(),
                    membership,
                    membership_key: m.signature_key.as_slice().try_into()?,
                });
            }
        }
        Ok(queries)
    }

    /// Resolve each existing credential against trusted account history.
    /// A missing arrival epoch stays unknown. A signature-key refresh
    /// does not supply an earlier arrival time.
    pub fn candidate(
        &mut self,
        frozen: &Adoption,
        mut resolve: impl FnMut(&Member) -> Option<Account>,
    ) -> Result<Candidate> {
        let room = &frozen.room;
        self.hold_output(room);
        ensure!(!waiting(&mut self.conn, room), "unresolved former change");
        let id = current_group_id(&mut self.conn, room).context("missing earlier group")?;
        let mls = MlsGroup::load(&Storage::new(&mut self.conn), &id)?
            .context("missing active membership")?;
        let epoch = mls.epoch().as_u64();
        ensure!(
            mls.is_active() && mls.pending_commit().is_none() && epoch <= frozen.epoch,
            "unconfirmed or conflicting epoch"
        );
        let at = Position {
            group: Group {
                room: room.clone(),
                group: id.as_slice().to_vec(),
                generation: frozen.generation,
            },
            epoch,
            revision: 0,
            control_revision: 0,
        };
        let occupied = mls
            .members()
            .map(|m| {
                let member = Member::check(room, &m).context("unverified credential")?;
                let account = resolve(&member).context("unknown account")?;
                Ok(Admission {
                    group: at.group.clone(),
                    leaf: m.index.u32(),
                    admitted: None,
                    account,
                    device: member.device,
                    device_key: member.device_key.as_slice().try_into()?,
                    membership_key: m.signature_key.as_slice().try_into()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        View::check(mls.public_group(), &at, None, &occupied)?;
        let actor = occupied
            .iter()
            .find(|a| a.leaf == mls.own_leaf_index().u32())
            .context("missing own place")?
            .clone();
        self.retain_admission(&actor)?;
        Ok(Candidate {
            epoch,
            actor,
            occupied,
        })
    }

    /// After independently establishing the adopted roster and checking
    /// any prior epoch marks, recover a stranded pre-cutover signer. Never
    /// promote an unanswered change or replay a former wire format.
    /// The caller still needs a verified catch-up or explicit self-join.
    pub fn reconcile_cutover(
        &mut self,
        room: &RoomKey,
        base: &Base<'_>,
        snapshot: Snapshot<'_>,
    ) -> Result<Option<Admission>> {
        let name = room.id();
        self.hold_output(&name);
        ensure!(self.draft(&name)?.is_none(), "settle current attempt first");
        let public = snapshot.open(room, base)?;
        let id = public.group_id();
        let marker = format!("pending:{name}");
        let mut tx = block(self.conn.begin())?;
        let tentative = block(get(&mut tx, &marker))?;
        if let Some(p) = &tentative {
            ensure!(
                crate::unhex(p).as_deref() == Some(id.as_slice()),
                "different pending group"
            );
        } else {
            ensure!(
                current_group_id(&mut tx, &name).as_ref() == Some(id),
                "different earlier group"
            );
        }
        let mut old = MlsGroup::load(&Storage::new(&mut tx), id)?.context("no earlier state")?;
        ensure!(
            old.public_group()
                .group_context()
                .extensions()
                .iter()
                .next()
                .is_none()
                && old.is_active()
                && old.epoch().as_u64() < base.at.epoch
                && (tentative.is_some() || old.pending_commit().is_some()),
            "not a frozen attempt"
        );
        match crate::seen(&mut tx, id)? {
            crate::Seen::Left => bail!("retired group"),
            crate::Seen::Epoch(high) => ensure!(high < base.at.epoch, "stale recovery"),
            crate::Seen::Never => {}
        }
        let leaf = old.own_leaf_node().context("no earlier leaf")?;
        let key = leaf.signature_key().as_slice();
        let place = base.occupied.iter().find(|p| p.membership_key == key);
        if let Some(a) = place {
            ensure!(
                a.device == self.id
                    && a.account.address == self.address
                    && a.device_key == self.device_key.verifying_key().to_bytes()
                    && a.leaf == old.own_leaf_index().u32()
                    && public
                        .leaf(LeafNodeIndex::new(a.leaf))
                        .is_some_and(|n| n.credential() == leaf.credential()),
                "conflicting admission"
            );
            crate::membership::retain_existing(
                &mut tx,
                a,
                CredentialWithKey {
                    credential: leaf.credential().clone(),
                    signature_key: leaf.signature_key().clone(),
                },
            )?;
        }
        if old.pending_commit().is_some() {
            old.clear_pending_commit(&Storage::new(&mut tx))?;
        }
        if tentative.is_some() {
            // The tentative group is never a confirmed member epoch.
            // Retain only a signer which actually occurs in the roster.
            if place.is_none() {
                let leaf = old.own_leaf_node().context("missing tentative leaf")?;
                ensure!(
                    !crate::membership::retained_key(&mut tx, leaf),
                    "known admission"
                );
                openmls_basic_credential::SignatureKeyPair::delete(
                    &Storage::new(&mut tx),
                    leaf.signature_key().as_slice(),
                    crate::CIPHERSUITE.signature_algorithm(),
                )?;
            }
            old.delete(&Storage::new(&mut tx))?;
            block(
                sqlx::query("DELETE FROM hermod_device WHERE key=?")
                    .bind(marker)
                    .execute(&mut *tx),
            )?;
        }
        block(tx.commit())?;
        self.groups.remove(&name);
        crate::scrub(&mut self.conn);
        Ok(place.cloned())
    }

    pub fn adopt(
        &mut self,
        room: &RoomKey,
        frozen: &Adoption,
        base: &Base<'_>,
        actor: &Admission,
        key: &Proposer,
    ) -> Result<Draft> {
        ensure!(
            base.installed.is_none()
                && base.previous.is_none()
                && frozen.room == room.id()
                && frozen.room == base.at.group.room
                && frozen.generation == base.at.group.generation
                && frozen.epoch == base.at.epoch
                && frozen.opened.is_some(),
            "unexpected adoption base"
        );
        self.change_settings(room, base, actor, key)
    }
}
