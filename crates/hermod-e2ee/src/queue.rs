//! One accepted signed revision and its OpenMLS queue share a transaction.

use crate::{
    Device, Provider,
    admission::confirmed,
    block, current_group_id, get,
    round::{self, Base},
    set,
};
use anyhow::{Context, Result, ensure};
use hermod_mls::intake;
use hermod_proto::{
    control::Origin,
    due::MOST_REMOVALS,
    proposed::{Cancellation, Cause, Proposed, State, Superseding, Target},
    record::Signed,
};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};

#[derive(Serialize, Deserialize)]
struct Saved {
    signed: Signed<State>,
    key: [u8; 32],
}

pub(crate) fn read(conn: &mut SqliteConnection, room: &str) -> Result<Option<State>> {
    let Some(s) = block(get(conn, &format!("removal:{room}")))? else {
        return Ok(None);
    };
    let saved: Saved = serde_json::from_str(&s)?;
    Ok(Some(
        saved
            .signed
            .open(&saved.key)
            .context("corrupt stored state")?,
    ))
}

pub(crate) fn current(conn: &mut SqliteConnection, base: &Base<'_>) -> Result<State> {
    let state = read(conn, &base.at.group.room)?.context("no verified removal state")?;
    ensure!(
        state.position == *base.at
            && base
                .installed
                .is_some_and(|p| p.generation == state.generation)
            && state.matches_roster(base.occupied),
        "stale removal state"
    );
    Ok(state)
}

// The application verifies the later fact against its trusted authority.
// Also compare it with the evidence we actually saved for this cause.
// Deferred targets may have only an identifier in the earlier batch.
fn consistent(old: &State, new: &State, target: &Target, cancel: &Cancellation) -> bool {
    old.available
        .iter()
        .filter(|e| e.id == cancel.cause)
        .all(|e| match (&e.source, &cancel.superseding) {
            (_, Superseding::Revoked { .. }) => true,
            (
                Cause::Ban {
                    authority: before, ..
                },
                Superseding::Rules { authority, .. },
            ) => {
                before.channel == authority.channel
                    && before.private == authority.private
                    && before.revision < authority.revision
                    && authority.revision <= new.position.control_revision
            }
            (Cause::Delisted { list: before, .. }, Superseding::Devices { list }) => {
                let p = &target.place;
                let key = &p.account.identity;
                e.source.covers_delisting(p, before)
                    && before.open(key).zip(list.open(key)).is_some_and(|(a, b)| {
                        a.version < b.version
                            && a.address == b.address
                            && b.has(&p.device, &p.device_key)
                    })
            }
            _ => false,
        })
}

fn supersedes(
    old: &State,
    new: &State,
    mut verified: impl FnMut(&Target, &Cancellation) -> bool,
) -> Result<()> {
    let a = &old.position;
    let b = &new.position;
    if a.group != b.group {
        ensure!(b.group.generation > a.group.generation, "earlier group");
        return Ok(());
    }
    ensure!(
        b.epoch >= a.epoch && b.revision >= a.revision && b.control_revision >= a.control_revision,
        "stale removal state"
    );
    if a.epoch != b.epoch {
        return Ok(());
    }
    if a.revision == b.revision {
        ensure!(old == new, "contradictory revision");
        return Ok(());
    }
    for target in old.excluded() {
        let retained = new.excluded().find(|p| p.reference == target.reference);
        if let Some(p) = retained {
            ensure!(p.place == target.place, "changed target");
        }
        for id in std::iter::once(&target.cause).chain(&target.overlaps) {
            if retained.is_some_and(|p| p.cause == *id || p.overlaps.contains(id)) {
                continue;
            }
            ensure!(
                new.canceled.iter().any(|c| c.reference == target.reference
                    && c.cause == *id
                    && consistent(old, new, target, c)
                    && verified(target, c)),
                "unproved cancellation"
            );
        }
    }
    Ok(())
}

/// Recheck the signature, sender, kind, reference and exact leaf before
/// storing anything. Live state and replay use the same intake.
pub(crate) fn queue(
    group: &mut MlsGroup,
    provider: &Provider<'_>,
    items: &[Proposed],
) -> Result<()> {
    ensure!(
        items.len() <= MOST_REMOVALS
            && items
                .windows(2)
                .all(|w| w[0].target.place.leaf < w[1].target.place.leaf),
        "unexpected proposal order"
    );
    let mut checked = Vec::with_capacity(items.len());
    for item in items {
        let msg = intake::handshake(group.public_group(), &item.proposal, ContentType::Proposal)?;
        let processed = group.process_message(provider, msg)?;
        let (r, p) = intake::proposal(group.public_group(), processed)?;
        ensure!(
            r.reference == item.target.reference && r.leaf == item.target.place.leaf,
            "wrong proposal binding"
        );
        checked.push(p);
    }
    group.clear_pending_proposals(provider.storage())?;
    for p in checked {
        group.store_pending_proposal(provider.storage(), p)?;
    }
    Ok(())
}

impl Device {
    /// Only the current authenticated server key can announce live state.
    /// The caller checks each superseding fact against the original cause.
    pub fn synchronize(
        &mut self,
        base: &Base<'_>,
        origin: &Origin<'_>,
        signed: &Signed<State>,
        verified: impl FnMut(&Target, &Cancellation) -> bool,
    ) -> Result<()> {
        let room = &base.at.group.room;
        self.check_creation(base.channel, base.at.group.generation)?;
        self.hold_output(room);
        let now = self.now();
        let state = signed
            .open(&origin.key.key)
            .context("invalid removal announcement")?;
        ensure!(
            origin.domain == base.channel.host
                && origin.issued(&state.issuer, now)
                && now < origin.key.expires
                && base
                    .installed
                    .is_some_and(|p| p.generation == state.generation
                        && (p.allows_removes()
                            || (state.held && state.excluded().next().is_none())))
                && state.position == *base.at
                && state.matches_roster(base.occupied)
                && !round::waiting(&mut self.conn, room),
            "wrong removal state"
        );
        let mut tx = block(self.conn.begin())?;
        confirmed(&mut tx, base)?;
        if let Some(old) = read(&mut tx, room)? {
            supersedes(&old, &state, verified)?;
        }
        let id = current_group_id(&mut tx, room).context("missing accepted group")?;
        let provider = Provider::new(&mut tx, &self.crypto);
        let mut group = MlsGroup::load(provider.storage(), &id)?.context("missing group")?;
        ensure!(
            group.is_active() && group.pending_commit().is_none(),
            "not confirmed"
        );
        base.verify(group.public_group())?;
        queue(&mut group, &provider, &state.proposals)?;
        let saved = Saved {
            signed: signed.clone(),
            key: origin.key.key.as_slice().try_into()?,
        };
        block(set(
            &mut tx,
            &format!("removal:{room}"),
            &serde_json::to_string(&saved)?,
        ))?;
        block(tx.commit())?;
        if let Some(local) = self.groups.get_mut(room) {
            local.mls = group;
        }
        Ok(())
    }
}
