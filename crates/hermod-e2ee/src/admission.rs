//! Release output for one checked epoch. The engine supplies current
//! authorization, trust decisions and signed lists. Reloading a group
//! always requires a fresh review, including after recovery or replay.

use crate::{Device, block, get, round::Base, set};
use anyhow::{Context, Result, ensure};
use hermod_proto::{
    binding::Admission,
    keylog::{KeyStatus, device_list_hash},
    keys::SignedDeviceList,
    proposed::State,
    record::Digest,
    record::Signed,
    restart::Head,
};
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};

pub enum Review<'a> {
    /// The engine has checked identity continuity, the current key log,
    /// the admission proof and continuing access for this exact place.
    Authorized(&'a SignedDeviceList),
    /// Includes an unanswered fetch, a changed pin and personal distrust.
    Waiting,
    /// An objective failure. Persist until the place has actually gone.
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Waiting,
    Refused,
    Released,
}

#[derive(Serialize, Deserialize)]
struct Floor {
    version: u64,
    hash: [u8; 32],
}

fn listed(conn: &mut SqliteConnection, a: &Admission, signed: &SignedDeviceList) -> Result<bool> {
    let list = signed
        .open(&a.account.identity)
        .context("unverified device list")?;
    ensure!(list.address == a.account.address, "wrong account list");
    let key = format!(
        "list:{}",
        hermod_proto::to_b64(
            &Digest::of(
                "list floor",
                &[
                    a.account.address.as_bytes(),
                    &a.account.identity,
                    &a.account.incarnation.0
                ]
            )
            .0
        )
    );
    let hash = device_list_hash(signed);
    if let Some(s) = block(get(conn, &key))? {
        let old: Floor = serde_json::from_str(&s)?;
        ensure!(
            list.version > old.version || (list.version == old.version && old.hash == hash),
            "device list rollback or conflict"
        );
    }
    block(set(
        conn,
        &key,
        &serde_json::to_string(&Floor {
            version: list.version,
            hash,
        })?,
    ))?;
    Ok(list.has(&a.device, &a.device_key))
}

pub(crate) fn confirmed(conn: &mut SqliteConnection, base: &Base<'_>) -> Result<Signed<Head>> {
    crate::retirement::live(conn, base.channel, base.at.group.generation)?;
    let (signed, _) = base.previous.context("no verified head")?;
    let v = block(get(conn, &format!("head:{}", base.at.group.room)))?
        .context("missing accepted head")?;
    let accepted: Signed<Head> = serde_json::from_str(&v)?;
    ensure!(&accepted == signed, "different accepted head");
    Ok(accepted)
}

impl Device {
    /// Call before staging a change or fetching a new trust or access fact.
    pub fn hold_output(&mut self, room: &str) {
        if let Some(g) = self.groups.get_mut(room) {
            g.released = None;
        }
    }

    /// Run against the last verified state saved by synchronize. Checking
    /// an older head, even with genuine proofs, cannot re-open the gate.
    pub fn review<'a>(
        &mut self,
        base: &Base<'_>,
        access: bool,
        mut review: impl FnMut(&Admission) -> Review<'a>,
    ) -> Result<Gate> {
        let room = &base.at.group.room;
        self.hold_output(room);
        ensure!(
            self.retirement_state(room)? == crate::retirement::Action::Keep,
            "channel copy is closed"
        );
        let installed = base.installed.context("missing installed proposer")?;
        let g = self.group(room).context("missing confirmed group")?;
        base.verify(g.mls.public_group())?;
        ensure!(g.mls.is_active() && base.at.epoch > 0, "inactive group");
        let own = g.mls.own_leaf_index().u32();
        let actor = base
            .occupied
            .iter()
            .find(|a| a.leaf == own)
            .context("missing own admission")?;
        self.retained(actor)?;
        let mut tx = block(self.conn.begin())?;
        confirmed(&mut tx, base)?;
        let state: State = crate::queue::current(&mut tx, base)?;
        let mut wait = !access || state.held || installed.status != KeyStatus::Active;
        let name = format!("failed:{room}");
        let mut failed: Vec<Admission> = block(get(&mut tx, &name))?
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or_default();
        failed.retain(|a| base.occupied.contains(a));
        for a in base.occupied {
            if failed.contains(a) {
                continue;
            }
            match review(a) {
                Review::Waiting => wait = true,
                Review::Refused => failed.push(a.clone()),
                Review::Authorized(signed) => {
                    if !listed(&mut tx, a, signed)? {
                        failed.push(a.clone());
                    }
                }
            }
        }
        block(set(&mut tx, &name, &serde_json::to_string(&failed)?))?;
        block(tx.commit())?;
        if !failed.is_empty() {
            return Ok(Gate::Refused);
        }
        if wait {
            return Ok(Gate::Waiting);
        }
        let g = self.group(room).context("group changed")?;
        ensure!(
            g.mls.epoch().as_u64() == base.at.epoch
                && !g.mls.has_pending_proposals()
                && g.mls.pending_commit().is_none(),
            "unsettled change"
        );
        g.released = Some(base.at.epoch);
        Ok(Gate::Released)
    }
}
