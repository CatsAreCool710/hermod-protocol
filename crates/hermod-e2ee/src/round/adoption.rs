//! Existing groups are frozen. A verified stale device can authenticate
//! an open but only the exact accepted epoch can supply a starting tree.

use super::*;
use crate::{Member, Storage};
use hermod_proto::{binding::Account, wire::Adoption};

pub struct Candidate {
    pub epoch: u64,
    pub actor: Admission,
    pub occupied: Vec<Admission>,
}

impl Device {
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
        ensure!(
            !waiting(&mut self.conn, room)
                && block(get(&mut self.conn, &format!("pending:{room}")))?.is_none(),
            "unresolved former change"
        );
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
                && frozen.opened.is_some()
                && block(get(&mut self.conn, &format!("pending:{}", frozen.room)))?.is_none(),
            "unexpected adoption base"
        );
        self.change_settings(room, base, actor, key)
    }
}
