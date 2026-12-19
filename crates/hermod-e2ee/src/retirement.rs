//! Device-local channel lifetime. No closure event or failed open is
//! permission to forget a channel. Recheck the copy inside the key-store
//! transaction and leave a durable instruction for app storage.
use crate::{
    CIPHERSUITE, Device, RoomKey, Storage, block, get, membership, round, scrub, set, set_left,
    unhex,
};
use anyhow::{Context, Result, ensure};
use hermod_proto::{
    binding::{Channel, Group, Id, Operation},
    federation::ServerKey,
    record::Signed,
    retirement::{Answer, CopyState, Decision, End, Pending, Query},
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_basic_credential::SignatureKeyPair;
use serde::{Deserialize, Serialize};
use sqlx::{Connection, SqliteConnection};

#[derive(Serialize, Deserialize)]
struct Local {
    host: String,
    copy: CopyState,
    // Persist the id of the question or cleanup in the encrypted
    // device database. Never share it through the account vault.
    cleanup: Option<Id>,
}

fn load(conn: &mut SqliteConnection, room: &str) -> Result<Option<Local>> {
    block(get(conn, &format!("copy:{room}")))?
        .map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(Into::into)
}
fn save(conn: &mut SqliteConnection, room: &str, local: &Local) -> Result<()> {
    block(set(
        conn,
        &format!("copy:{room}"),
        &serde_json::to_string(local)?,
    ))
}

// A public name can be used again. Keep the floor independently of
// copy:<room>, which describes only the current copy and its cleanup.
// The optional group digest is evidence for erasure, not part of the
// lifetime. A different group id cannot revive a retired creation.
fn ended_key(channel: &Channel, generation: u64) -> String {
    let digest = hermod_proto::record::Digest::of(
        "ended channel creation",
        &[
            channel.host.as_bytes(),
            &channel.creation.0,
            &channel.origin_hash,
            &generation.to_be_bytes(),
        ],
    );
    format!("ended:{}", hermod_proto::to_b64(&digest.0))
}

fn remember(conn: &mut SqliteConnection, end: &End) -> Result<()> {
    block(set(conn, &ended_key(&end.channel, end.generation), "1"))
}

pub(crate) fn live(conn: &mut SqliteConnection, channel: &Channel, generation: u64) -> Result<()> {
    ensure!(
        block(get(conn, &ended_key(channel, generation)))?.is_none(),
        "retired channel creation"
    );
    Ok(())
}

/// Older stores have a room-scoped closure or unfinished cleanup. Copy
/// any known lifetime to its permanent floor before allowing traffic.
/// Leave the confirmation and crash-recovery tokens intact.
pub(crate) async fn convert(conn: &mut SqliteConnection) -> Result<()> {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT value FROM hermod_device WHERE key GLOB 'copy:*'")
            .fetch_all(&mut *conn)
            .await?;
    for row in rows {
        let local: Local = serde_json::from_str(&row)?;
        if state(&local) != Action::Keep
            && let Some(end) = local.copy.binding()
        {
            sqlx::query("INSERT OR IGNORE INTO hermod_device(key,value) VALUES(?, '1')")
                .bind(ended_key(&end.channel, end.generation))
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}

/// Capture the authenticated destination before the room disappears
/// from the account's list. Never infer it from a reused room name.
pub(crate) fn departure_host(conn: &mut SqliteConnection, group: &Group) -> Result<String> {
    let local = load(conn, &group.room)?.context("no prior channel")?;
    let known = local.copy.binding().context("unknown channel creation")?;
    ensure!(
        known.channel.host == local.host
            && !local.copy.closed()
            && End::observed(known.channel.clone(), group).as_ref() == Some(known),
        "different departure group"
    );
    Ok(local.host)
}

// A newly listed public name can have a copy id just for its query,
// before any MLS state exists. Never infer this from a missing pin alone.
fn empty(conn: &mut SqliteConnection, room: &str) -> Result<bool> {
    for label in [
        "group",
        "pending",
        "draft",
        "head",
        "checkpoint",
        "removal",
        "unresolved",
    ] {
        if block(get(conn, &format!("{label}:{room}")))?.is_some() {
            return Ok(false);
        }
    }
    let retained: bool = block(
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM hermod_epochs WHERE room=?)
            OR EXISTS(SELECT 1 FROM hermod_handoff WHERE room=?)
            OR EXISTS(SELECT 1 FROM hermod_restart_keys WHERE room=?)",
        )
        .bind(room)
        .bind(room)
        .bind(room)
        .fetch_one(&mut *conn),
    )?;
    Ok(!retained && membership::in_room(conn, room)?.is_empty())
}

/// Called in the acceptance transaction, both on replay and on an
/// originating device. A later creation gets a fresh instance.
pub(crate) fn bind(conn: &mut SqliteConnection, channel: &Channel, group: &Group) -> Result<()> {
    let room = &group.room;
    live(conn, channel, group.generation)?;
    let end = End::observed(channel.clone(), group).context("invalid group binding")?;
    if let Some(old) = load(conn, room)? {
        ensure!(
            old.cleanup.is_none() && !old.copy.closed(),
            "channel copy is closed"
        );
        if old.copy.binding() == Some(&end) {
            return Ok(());
        }
    }
    save(
        conn,
        room,
        &Local {
            host: channel.host.clone(),
            copy: CopyState::new(Some(end)),
            cleanup: None,
        },
    )
}

/// A replacement phone can have verified a prior head without having
/// held an MLS signer there. Never overwrite a different local binding.
pub(crate) fn bind_start(
    conn: &mut SqliteConnection,
    channel: &Channel,
    group: &Group,
) -> Result<End> {
    let end = End::observed(channel.clone(), group).context("invalid previous group")?;
    if let Some(local) = load(conn, &group.room)? {
        ensure!(
            local.host == channel.host && local.copy.binding().is_none_or(|known| known == &end),
            "different local channel incarnation"
        );
    }
    bind(conn, channel, group)?;
    Ok(end)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// No local retirement decision.
    Keep,
    /// Only the name is present. A previous creation ended. A verified
    /// new creation may bind, or the user can drop this list entry.
    Vacant(Id),
    /// Ask once. The person can also choose to keep this copy closed.
    Ask(Id),
    /// Already asked. No traffic, automatic erasure or repeat prompt.
    Closed(Id),
    /// Key material is gone. Finish *local* history and list cleanup,
    /// then acknowledge with the same id before any replacement.
    Cleanup(Id),
}

fn state(local: &Local) -> Action {
    if let Some(id) = local.cleanup {
        return Action::Cleanup(id);
    }
    local
        .copy
        .confirmation()
        .map_or(Action::Keep, Action::Closed)
}

impl Device {
    /// Check a proposed or signed head before accepting it as a basis for work.
    pub fn check_creation(&mut self, channel: &Channel, generation: u64) -> Result<()> {
        live(&mut self.conn, channel, generation)
    }

    pub fn retirement_state(&mut self, room: &str) -> Result<Action> {
        Ok(load(&mut self.conn, room)?
            .as_ref()
            .map_or(Action::Keep, state))
    }

    /// The account vault may already name a replacement installed on a
    /// different device. Check the cleanup token and its exact lifetime
    /// before removing a pinned entry from that shared list.
    pub fn cleanup_covers(
        &mut self,
        room: &str,
        token: Id,
        channel: &Channel,
        group: &Group,
    ) -> Result<bool> {
        let Some(local) = load(&mut self.conn, room)? else {
            return Ok(false);
        };
        Ok(local.cleanup == Some(token)
            && group.room == room
            && local
                .copy
                .binding()
                .is_some_and(|end| end.channel == *channel && end.generation == group.generation))
    }

    /// Keep pending only on this connection. A never-adopted copy
    /// lacks a creation pin, even if it has a trusted roster.
    pub fn check_retirement(&mut self, host: &str, key: &RoomKey) -> Result<(Pending, Query)> {
        self.check_copy(host, key, false)
    }

    /// Only for a public list entry with no app history or local group.
    /// A different device's account pin must still be checked on join.
    /// Includes an empty name closed by a previous version on receiving
    /// a retirement answer for an earlier creation.
    pub fn check_empty_name(
        &mut self,
        host: &str,
        key: &RoomKey,
    ) -> Result<Option<(Pending, Query)>> {
        let room = key.id();
        if key.private()
            || load(&mut self.conn, &room)?.is_some_and(|l| {
                l.cleanup.is_some() || (l.copy.binding().is_some() && !l.copy.closed())
            })
            || !empty(&mut self.conn, &room)?
        {
            return Ok(None);
        }
        self.check_copy(host, key, true).map(Some)
    }

    fn check_copy(&mut self, host: &str, key: &RoomKey, vacant: bool) -> Result<(Pending, Query)> {
        let room = key.id();
        let local = match load(&mut self.conn, &room)? {
            Some(saved) => saved,
            None => {
                let local = Local {
                    host: host.into(),
                    copy: CopyState::new(None),
                    cleanup: None,
                };
                save(&mut self.conn, &room, &local)?;
                local
            }
        };
        ensure!(
            local.host == host && (vacant || state(&local) == Action::Keep),
            "no open copy on this host"
        );
        let p = local.copy.check(host, &room);
        let q = key.retirement(&p).context("wrong room")?;
        Ok((p, q))
    }

    /// The answer to a name-only check identifies the last retirement,
    /// not a live creation. Save that floor before permitting a new bind.
    /// The caller must still have no app history here. This does not
    /// authorize discarding any account pin.
    pub fn settle_empty_name(
        &mut self,
        key: &RoomKey,
        pending: Pending,
        answer: &Signed<Answer>,
        keys: &[ServerKey],
        now: i64,
    ) -> Result<Option<Action>> {
        let room = pending.request().room.clone();
        ensure!(!key.private() && key.id() == room, "not this public name");
        let mut tx = block(self.conn.begin())?;
        let Some(mut local) = load(&mut tx, &room)? else {
            return Ok(None);
        };
        if local.cleanup.is_some()
            || (local.copy.binding().is_some() && !local.copy.closed())
            || !empty(&mut tx, &room)?
        {
            return Ok(None);
        }
        let Some((_, end)) =
            pending.settle_with_end(&mut local.copy, answer, &local.host, keys, now)
        else {
            return Ok(None);
        };
        let Some(end) = end else {
            return Ok(Some(state(&local)));
        };
        remember(&mut tx, &end)?;
        local.copy = CopyState::new(None);
        save(&mut tx, &room, &local)?;
        block(tx.commit())?;
        Ok(Some(Action::Vacant(local.copy.instance())))
    }

    /// A hostile or out-of-order reply has no side effect.
    pub fn settle_retirement(
        &mut self,
        pending: Pending,
        answer: &Signed<Answer>,
        keys: &[ServerKey],
        now: i64,
    ) -> Result<Option<Action>> {
        let room = pending.request().room.clone();
        let Some(mut local) = load(&mut self.conn, &room)? else {
            return Ok(None);
        };
        if state(&local) != Action::Keep {
            return Ok(None);
        }
        let Some((decision, end)) =
            pending.settle_with_end(&mut local.copy, answer, &local.host, keys, now)
        else {
            return Ok(None);
        };
        match decision {
            Decision::Keep => Ok(Some(Action::Keep)),
            Decision::Ask => {
                self.hold_output(&room);
                let mut tx = block(self.conn.begin())?;
                remember(&mut tx, &end.context("missing retirement")?)?;
                save(&mut tx, &room, &local)?;
                block(tx.commit())?;
                Ok(Some(Action::Ask(
                    local.copy.confirmation().context("no confirmation")?,
                )))
            }
            Decision::Erase => self.retire_copy(&room, local).map(Some),
        }
    }

    /// Confirm a local-only dismissal. A successful bind replaces the
    /// instance, invalidating any question still on screen.
    pub fn dismiss_empty_name(&mut self, room: &str, token: Id) -> Result<Option<Action>> {
        let Some(local) = load(&mut self.conn, room)? else {
            return Ok(None);
        };
        if state(&local) != Action::Keep
            || local.copy.instance() != token
            || local.copy.binding().is_some()
            || !empty(&mut self.conn, room)?
        {
            return Ok(None);
        }
        self.retire_copy(room, local).map(Some)
    }

    pub fn confirm_retirement(&mut self, room: &str, token: Id) -> Result<Option<Action>> {
        let Some(local) = load(&mut self.conn, room)? else {
            return Ok(None);
        };
        if state(&local) != Action::Closed(token) {
            return Ok(None);
        }
        self.retire_copy(room, local).map(Some)
    }

    pub fn finish_retirement(&mut self, room: &str, token: Id) -> Result<bool> {
        if self.retirement_state(room)? != Action::Cleanup(token) {
            return Ok(false);
        }
        block(
            sqlx::query("DELETE FROM hermod_device WHERE key=?")
                .bind(format!("copy:{room}"))
                .execute(&mut self.conn),
        )?;
        Ok(true)
    }

    fn retire_copy(&mut self, room: &str, mut local: Local) -> Result<Action> {
        self.hold_output(room);
        let draft = self.draft(room)?;
        // Only a still-tentative private destination belongs to this
        // cleanup. A settled destination has its own copy and instance.
        let mut candidate = None;
        if let Some(end) = local.copy.binding()
            && let Some(saved) = round::restart::find(&mut self.conn, room, end)?
            && saved.attempt.group.room != room
            && let Some(d) = self.draft(&saved.attempt.group.room)?
        {
            ensure!(
                d.attempt() == &saved.attempt
                    && d.submission() == saved.submission
                    && d.head().digest() == saved.first,
                "conflicting private restart"
            );
            candidate = Some(d);
        }
        let departures = self.departures()?;
        let device = self.device_key();
        let mut tx = block(self.conn.begin())?;
        let saved = load(&mut tx, room)?.context("missing copy")?;
        ensure!(
            saved.copy == local.copy && saved.cleanup.is_none(),
            "copy changed"
        );
        let mut groups = Vec::new();
        if let Some(start) = candidate {
            let a = start.attempt();
            groups.push(a.group.group.clone());
            membership::erase(&mut tx, start.actor())?;
            round::restart::discard(&mut tx, a)?;
            block(
                sqlx::query("DELETE FROM hermod_device WHERE key=?")
                    .bind(round::draft_key(&a.group.room))
                    .execute(&mut *tx),
            )?;
        }
        for label in ["group", "pending"] {
            if let Some(s) = block(get(&mut tx, &format!("{label}:{room}")))? {
                let id = unhex(&s).context("invalid saved group")?;
                ensure!(
                    hermod_proto::binding::belongs_to_room(room, &id),
                    "wrong room group"
                );
                if let Some(known) = local.copy.binding() {
                    ensure!(
                        known.group == Some(End::group_id(&id)),
                        "different installed group"
                    );
                }
                groups.push(id);
            }
        }
        if let Some(d) = draft {
            let a = d.attempt();
            let head = d
                .head()
                .open(&d.actor().device_key)
                .context("unverified draft")?;
            ensure!(
                head.channel.host == local.host
                    && local
                        .copy
                        .binding()
                        .is_some_and(|b| b.channel == head.channel),
                "another creation has an unsettled attempt"
            );
            groups.push(a.group.group.clone());
            round::forget_parked(&mut tx, &d)?;
            if a.operation == Operation::StartOver {
                round::restart::discard(&mut tx, a)?;
            }
        }
        for a in membership::in_room(&mut tx, room)? {
            groups.push(a.group.group.clone());
            membership::erase(&mut tx, &a)?;
        }
        for pending in departures {
            let record = pending.signed;
            if record
                .open(&device)
                .is_some_and(|d| d.place.group.room == room)
            {
                block(
                    sqlx::query("DELETE FROM hermod_device WHERE key=?")
                        .bind(format!(
                            "departure:{}",
                            hermod_proto::to_b64(&record.digest().0)
                        ))
                        .execute(&mut *tx),
                )?;
            }
        }
        let archived: Vec<String> = block(
            sqlx::query_scalar("SELECT DISTINCT grp FROM hermod_epochs WHERE room=?")
                .bind(room)
                .fetch_all(&mut *tx),
        )?;
        for text in archived {
            let Some(id) = unhex(&text) else { continue };
            if hermod_proto::binding::belongs_to_room(room, &id) {
                groups.push(id);
            }
        }
        groups.sort();
        groups.dedup();
        for bytes in groups {
            let id = GroupId::from_slice(&bytes);
            let store = Storage::new(&mut tx);
            if let Some(mut group) = MlsGroup::load(&store, &id)? {
                if let Some(leaf) = group.own_leaf_node() {
                    SignatureKeyPair::delete(
                        &store,
                        leaf.signature_key().as_slice(),
                        CIPHERSUITE.signature_algorithm(),
                    )?;
                }
                group.delete(&store)?;
            }
            set_left(&mut tx, &id)?;
            for table in ["hermod_frames", "hermod_places"] {
                block(
                    sqlx::query(&format!("DELETE FROM {table} WHERE grp=?"))
                        .bind(base16ct::lower::encode_string(&bytes))
                        .execute(&mut *tx),
                )?;
            }
        }
        for table in ["hermod_epochs", "hermod_handoff", "hermod_restart_keys"] {
            block(
                sqlx::query(&format!("DELETE FROM {table} WHERE room=?"))
                    .bind(room)
                    .execute(&mut *tx),
            )?;
        }
        if let Some(end) = local.copy.binding() {
            remember(&mut tx, end)?;
        }
        round::checkpoint::forget(&mut tx, room)?;
        for label in [
            "group",
            "pending",
            "draft",
            "head",
            "removal",
            "failed",
            "unresolved",
        ] {
            block(
                sqlx::query("DELETE FROM hermod_device WHERE key=?")
                    .bind(format!("{label}:{room}"))
                    .execute(&mut *tx),
            )?;
        }
        local.cleanup = Some(Id::fresh());
        save(&mut tx, room, &local)?;
        block(tx.commit())?;
        self.groups.remove(room);
        self.joins.retain(|join| join.room != room);
        scrub(&mut self.conn);
        Ok(state(&local))
    }
}
