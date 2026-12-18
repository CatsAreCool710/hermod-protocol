//! Local continuation of a verified public group. Capture the account
//! lifetimes the MLS credentials alone do not encode. The OpenMLS member
//! store remains the only local copy of the tree and epoch secrets.
use super::*;
use crate::handshake::Replay;
use hermod_proto::{federation::ServerKey, restart::Restarted};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Members {
    installed: Proposer,
    occupied: Vec<Admission>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    at: Position,
    roster: Members,
    signer: [u8; 32],
}

/// Independently verified against the local member group when read.
/// Access, trust and output must still be reviewed for this epoch.
pub struct Checkpoint {
    saved: Saved,
    signed: Signed<Head>,
    head: Head,
    own: usize,
}

impl Checkpoint {
    pub fn base(&self) -> Base<'_> {
        Base {
            channel: &self.head.channel,
            at: &self.saved.at,
            occupied: &self.saved.roster.occupied,
            installed: Some(&self.saved.roster.installed),
            previous: Some((&self.signed, &self.head)),
        }
    }

    pub fn own(&self) -> &Admission {
        &self.saved.roster.occupied[self.own]
    }
}

impl Members {
    pub(super) fn new(base: &Base<'_>, key: Option<&Proposer>) -> Result<Self> {
        Ok(Self {
            installed: key
                .or(base.installed)
                .context("missing proposer for next epoch")?
                .clone(),
            occupied: base.occupied.to_vec(),
        })
    }

    /// Use the result of the actual MLS merge even when the backing was
    /// disputed. A claimed set of targets is never proof of departure.
    pub(super) fn save(
        mut self,
        conn: &mut SqliteConnection,
        group: &MlsGroup,
        at: &Position,
        signed: &Signed<Head>,
        head: &Head,
    ) -> Result<()> {
        if head.attempt.operation == Operation::Join {
            self.occupied
                .retain(|p| p.membership_key != head.actor.membership_key);
            self.occupied.push(head.actor.clone());
        }
        let leaves: std::collections::HashSet<_> = group.members().map(|m| m.index.u32()).collect();
        self.occupied.retain(|p| leaves.contains(&p.leaf));
        self.occupied.sort_unstable_by_key(|p| p.leaf);
        let base = Base {
            channel: &head.channel,
            at,
            occupied: &self.occupied,
            installed: Some(&self.installed),
            previous: Some((signed, head)),
        };
        base.verify(group.public_group())?;
        let data = Saved {
            at: at.clone(),
            roster: self,
            signer: head.actor.device_key,
        };
        block(set(
            conn,
            &format!("checkpoint:{}", at.group.room),
            &serde_json::to_string(&data)?,
        ))
    }
}

pub(crate) fn received(
    conn: &mut SqliteConnection,
    group: &MlsGroup,
    base: &Base<'_>,
    key: Option<&Proposer>,
    signed: &Signed<Head>,
    head: &Head,
) -> Result<()> {
    let at = Position {
        epoch: head.epoch,
        revision: head
            .attempt
            .revision
            .checked_add(1)
            .context("revision overflow")?,
        control_revision: head.attempt.control_revision,
        group: head.attempt.group.clone(),
    };
    Members::new(base, key)?.save(conn, group, &at, signed, head)
}

pub(crate) fn forget(conn: &mut SqliteConnection, room: &str) -> Result<()> {
    block(
        sqlx::query("DELETE FROM hermod_device WHERE key=?")
            .bind(format!("checkpoint:{room}"))
            .execute(conn),
    )?;
    Ok(())
}

impl Device {
    /// Reload a settled membership. Never select a draft or a head
    /// offered by the server as the beginning of historical replay.
    pub fn checkpoint(&mut self, room: &str) -> Result<Option<Checkpoint>> {
        ensure!(
            self.retirement_state(room)? == crate::retirement::Action::Keep
                && !waiting(&mut self.conn, room),
            "closed or unsettled group"
        );
        let Some(value) = block(get(&mut self.conn, &format!("checkpoint:{room}")))? else {
            return Ok(None);
        };
        let mut saved: Saved = serde_json::from_str(&value)?;
        // A later announcement can supersede the control or removal
        // revision without a new MLS head. Never cross epochs here.
        if let Some(state) = crate::queue::read(&mut self.conn, room)?
            && state.position.group == saved.at.group
            && state.position.epoch == saved.at.epoch
        {
            ensure!(
                state.position.revision >= saved.at.revision
                    && state.position.control_revision >= saved.at.control_revision
                    && state.generation == saved.roster.installed.generation
                    && state.matches_roster(&saved.roster.occupied),
                "conflicting local revision"
            );
            saved.at = state.position;
        }
        let bytes =
            block(get(&mut self.conn, &format!("head:{room}")))?.context("missing local head")?;
        let signed: Signed<Head> = serde_json::from_str(&bytes)?;
        let head = signed.open(&saved.signer).context("invalid local head")?;
        ensure!(
            saved.at.group.room == room && head.actor.device_key == saved.signer,
            "wrong group or actor"
        );
        let g = self.group(room).context("missing local member")?;
        ensure!(
            g.mls.is_active() && g.mls.pending_commit().is_none(),
            "not a confirmed member"
        );
        let own = saved
            .roster
            .occupied
            .iter()
            .position(|p| p.leaf == g.mls.own_leaf_index().u32())
            .context("missing confirmed place")?;
        let value = Checkpoint {
            saved,
            signed,
            head,
            own,
        };
        value.base().verify(g.mls.public_group())?;
        self.retained(value.own())?;
        Ok(Some(value))
    }

    /// The snapshot is made locally, never transmitted. Reuse the
    /// ordinary sealed GroupInfo verifier and disposable public group.
    pub fn replay_retired(
        &mut self,
        room: &RoomKey,
        receipt: &Signed<Restarted>,
        keys: &[ServerKey],
    ) -> Result<Replay> {
        let name = room.id();
        self.hold_output(&name);
        let pin = self
            .checkpoint(&name)?
            .context("missing local checkpoint")?;
        let enrollment = self.retained(pin.own())?;
        let g = self.groups.get(&name).context("missing local group")?;
        let base = pin.base();
        let info = g
            .mls
            .export_group_info(&self.crypto, &enrollment.signer, false)?
            .tls_serialize_detached()?;
        let snapshot = Snapshot {
            info: &room.wrap_info(base.at.epoch, &info),
            tree: &g.mls.export_ratchet_tree().tls_serialize_detached()?,
        };
        Replay::begin(room, &base, snapshot, receipt, keys, self.now())
    }
}
