//! Credential continuity independent of disposable MLS state. The signer
//! stays in the OpenMLS keystore. Only its id and exact BasicCredential
//! bytes are retained separately for the admission.

use crate::{CIPHERSUITE, Device, Membership, Storage, block, get, set};
use anyhow::{Context, Result, ensure};
use hermod_proto::{
    binding::{Account, Admission, Attempt, Binding, Challenge, Group, Proof},
    keylog::device_list_hash,
    keys::SignedDeviceList,
    proposed::{Departure, DueRefused, Nominated, Reason},
    record::Signed,
    wire::Mutation,
};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use serde::{Deserialize, Serialize};
use sqlx::SqliteConnection;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    place: Admission,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    credential: Vec<u8>,
}
fn name(a: &Admission) -> String {
    format!("admission:{}", hermod_proto::to_b64(&a.membership_key))
}

fn check(m: &Membership, a: &Admission) -> bool {
    m.valid_for(&a.group.room, &a.membership_key)
        && m.identity_key == a.account.identity
        && m.cert.address == a.account.address
        && m.cert.device == a.device
        && m.cert.key == a.device_key
}

impl Saved {
    fn read(conn: &mut SqliteConnection, a: &Admission) -> Result<Self> {
        let value = block(get(conn, &name(a)))?.context("missing retained admission")?;
        let saved: Self = serde_json::from_str(&value)?;
        ensure!(
            saved.place == *a && check(&serde_json::from_slice(&saved.credential)?, a),
            "stale admission"
        );
        Ok(saved)
    }
}

/// Ephemeral access to one signer. Never expose a raw signing operation.
pub struct Enrollment {
    pub(crate) guest: Option<hermod_proto::JoinNote>,
    pub(crate) signer: SignatureKeyPair,
    pub(crate) credential: CredentialWithKey,
    account: Account,
    group: Group,
}

impl Enrollment {
    /// Carry the original signed pass across a private move or restart.
    /// The ordinary join note can then present the separate move pass.
    pub fn carry_guest(&mut self, note: hermod_proto::JoinNote) -> Result<()> {
        ensure!(
            hermod_proto::guest::Link::terms(&note).is_some(),
            "missing guest terms"
        );
        self.guest = Some(note);
        Ok(())
    }

    pub fn admission(&self, leaf: u32, admitted: Option<u64>) -> Result<Admission> {
        let m: Membership =
            serde_json::from_slice(self.credential.credential.serialized_content())?;
        let a = Admission {
            group: self.group.clone(),
            leaf,
            admitted,
            account: self.account.clone(),
            device: m.cert.device.clone(),
            device_key: m.cert.key.as_slice().try_into()?,
            membership_key: self.signer.public().try_into()?,
        };
        ensure!(check(&m, &a), "invalid membership");
        Ok(a)
    }

    /// Store within the transaction accepting this admission. In particular,
    /// an unanswered replacement does not overwrite the confirmed place.
    pub(crate) fn retain(&self, conn: &mut SqliteConnection, place: &Admission) -> Result<()> {
        ensure!(
            self.admission(place.leaf, place.admitted)? == *place,
            "wrong admission"
        );
        self.signer.store(&Storage::new(conn))?;
        let saved = Saved {
            place: place.clone(),
            credential: self.credential.credential.serialized_content().to_owned(),
        };
        block(set(conn, &name(place), &serde_json::to_string(&saved)?))
    }

    pub fn proof(
        &self,
        device: &Device,
        hub: &str,
        challenge: &Challenge,
        current: &SignedDeviceList,
    ) -> Result<Proof> {
        self.prove(device, hub, challenge, current, None)
    }

    pub(crate) fn prove(
        &self,
        device: &Device,
        hub: &str,
        challenge: &Challenge,
        current: &SignedDeviceList,
        opening: Option<hermod_proto::binding::Opening>,
    ) -> Result<Proof> {
        let b = Binding {
            challenge: challenge.clone(),
            opening,
            membership: serde_json::from_slice(self.credential.credential.serialized_content())?,
            membership_key: self.signer.public().try_into()?,
            list_version: current
                .open(&self.account.identity)
                .context("invalid device list")?
                .version,
            list_hash: device_list_hash(current),
        };
        ensure!(
            challenge.hub == hub
                && challenge.room == self.group.room
                && challenge.account == self.account
                && self.account.at_home(&challenge.home)
                && device.now() < challenge.expires
                && b.current(current)
                && b.membership.cert.device == device.id(),
            "invalid room challenge"
        );
        let possession = openmls_traits::signatures::Signer::sign(&self.signer, &b.possession())
            .map_err(|_| anyhow::anyhow!("membership signing failed"))?;
        b.prove(&device.device_key, possession.as_slice().try_into()?)
            .context("device key mismatch")
    }
}

impl Device {
    /// For fresh creation or after proving the old device is absent.
    pub fn enroll(&self, account: &Account, group: &Group) -> Result<Enrollment> {
        ensure!(
            group.valid()
                && account.address == self.address()
                && self
                    .secret
                    .as_ref()
                    .is_some_and(|s| s.identity_key() == account.identity),
            "wrong membership account"
        );
        let (signer, credential) = self.membership(&group.room)?;
        Ok(Enrollment {
            guest: None,
            signer,
            credential,
            account: account.clone(),
            group: group.clone(),
        })
    }

    /// Pin the exact credential held in an existing group before adoption
    /// or disposing of stale group state.
    pub fn retain_admission(&mut self, a: &Admission) -> Result<()> {
        let room = &a.group.room;
        let g = self.group(room).context("missing local group")?;
        ensure!(
            g.mls.is_active()
                && g.mls.group_id().as_slice() == a.group.group
                && g.mls.own_leaf_index().u32() == a.leaf,
            "unexpected local admission"
        );
        let leaf = g.mls.own_leaf_node().context("missing local membership")?;
        let credential = CredentialWithKey {
            credential: leaf.credential().clone(),
            signature_key: leaf.signature_key().clone(),
        };
        ensure!(
            credential.signature_key.as_slice() == a.membership_key
                && a.device == self.id
                && a.device_key.as_slice() == self.device_key()
                && a.account.address == self.address,
            "wrong membership signer"
        );
        retain_existing(&mut self.conn, a, credential)
    }

    /// Both the scratch and real external commit use this exact value.
    /// Failure must not allocate another signer for the occupied device.
    pub fn retained(&mut self, a: &Admission) -> Result<Enrollment> {
        let saved = Saved::read(&mut self.conn, a)?;
        ensure!(
            a.account.address == self.address
                && a.device == self.id
                && a.device_key.as_slice() == self.device_key()
                && self
                    .secret
                    .as_ref()
                    .is_some_and(|s| s.identity_key() == a.account.identity),
            "wrong device"
        );
        let signer = SignatureKeyPair::read(
            &Storage::new(&mut self.conn),
            &a.membership_key,
            CIPHERSUITE.signature_algorithm(),
        )
        .filter(|k| k.public() == a.membership_key)
        .context("membership signer unavailable")?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(saved.credential).into(),
            signature_key: signer.public().into(),
        };
        Ok(Enrollment {
            guest: None,
            signer,
            credential,
            account: a.account.clone(),
            group: a.group.clone(),
        })
    }

    pub fn depart(&self, a: &Admission) -> Option<Signed<Departure>> {
        if !a.group.valid()
            || a.account.address != self.address
            || a.device != self.id
            || a.device_key.as_slice() != self.device_key()
            || self.secret.as_ref()?.identity_key() != a.account.identity
        {
            return None;
        }
        Signed::sign(
            &Departure {
                place: a.clone(),
                at: self.now(),
            },
            &self.device_key,
        )
    }

    /// Only call after reproducing an objective failure. A missing
    /// proof leaves the gate closed and cannot produce this report.
    pub fn refuse_join(
        &mut self,
        room: &crate::RoomKey,
        base: &crate::round::Base<'_>,
        by: &Admission,
        target: &Admission,
        proof: &hermod_proto::restart::AdmissionProof,
        rule: hermod_proto::proposed::FailedRule,
    ) -> Option<Signed<hermod_proto::proposed::RemoveWanted>> {
        use hermod_proto::{
            binding::Id,
            proposed::{Cause, Evidence, Refusal, RemoveWanted},
        };
        if by == target
            || !base.at.contains(by)
            || !base.occupied.contains(by)
            || by.device != self.id
            || by.device_key.as_slice() != self.device_key()
            || self.retained(by).is_err()
        {
            return None;
        }
        room.admission_note(base, target, proof).ok()?;
        let report = Signed::sign(
            &Refusal {
                witness: by.clone(),
                place: target.clone(),
                rule,
                prior: proof.scope(base.channel, target)?.previous?,
                sealed_note: proof.sealed_note.clone(),
            },
            &self.device_key,
        )?;
        Signed::sign(
            &RemoveWanted {
                position: base.at.clone(),
                observer: by.clone(),
                target: target.clone(),
                evidence: Evidence {
                    id: Id::fresh(),
                    source: Cause::Refused { report },
                },
            },
            &self.device_key,
        )
    }

    /// A negative answer is scoped to this one request. It remains
    /// possible during recovery when the MLS group is no longer usable.
    pub fn refuse_nomination(
        &mut self,
        proof: &Proof,
        by: &Admission,
        nomination: &Nominated,
        reason: Reason,
    ) -> Option<Signed<DueRefused>> {
        if !nomination.for_device(&proof.binding, by, self.now())
            || by.device != self.id
            || by.device_key.as_slice() != self.device_key()
            || self.retained(by).is_err()
        {
            return None;
        }
        Signed::sign(
            &DueRefused {
                nomination: nomination.clone(),
                by: by.clone(),
                reason,
            },
            &self.device_key,
        )
    }

    pub fn authorize_change(
        &self,
        proof: &Proof,
        attempt: Attempt,
        body: Vec<u8>,
    ) -> Option<Mutation> {
        let b = &proof.binding;
        if b.challenge.account.address != self.address
            || b.membership.cert.device != self.id
            || self.now() >= b.challenge.expires
        {
            return None;
        }
        let signature = b.authorize(&self.device_key, &attempt, &body)?;
        Some(Mutation {
            attempt,
            body,
            signature,
        })
    }

    /// Erase only the confirmed old admission. Reusing a signer in a
    /// replacement must not allow a late answer to erase the new one.
    pub fn retire_admission(&mut self, a: &Admission) -> Result<()> {
        let mut tx = block(sqlx::Connection::begin(&mut self.conn))?;
        erase(&mut tx, a)?;
        block(tx.commit())?;
        crate::scrub(&mut self.conn);
        Ok(())
    }
}

pub(crate) fn retain_existing(
    conn: &mut SqliteConnection,
    a: &Admission,
    credential: CredentialWithKey,
) -> Result<()> {
    let signer = SignatureKeyPair::read(
        &Storage::new(conn),
        &a.membership_key,
        CIPHERSUITE.signature_algorithm(),
    )
    .context("membership signer unavailable")?;
    let e = Enrollment {
        guest: None,
        signer,
        credential,
        account: a.account.clone(),
        group: a.group.clone(),
    };
    e.retain(conn, a)
}

pub(crate) fn replace(conn: &mut SqliteConnection, old: &Admission, new: &Admission) -> Result<()> {
    let mut saved = Saved::read(conn, old)?;
    ensure!(
        old.group == new.group
            && old.membership_key == new.membership_key
            && old.account == new.account
            && old.device == new.device
            && old.device_key == new.device_key
            && new.admitted > old.admitted,
        "unrelated admission"
    );
    saved.place = new.clone();
    block(set(conn, &name(new), &serde_json::to_string(&saved)?))
}

pub(crate) fn retained_key(conn: &mut SqliteConnection, leaf: &LeafNode) -> bool {
    let key = format!(
        "admission:{}",
        hermod_proto::to_b64(leaf.signature_key().as_slice())
    );
    // Never erase an otherwise recoverable signer on a transient read failure.
    !matches!(block(get(conn, &key)), Ok(None))
}

pub(crate) fn in_room(conn: &mut SqliteConnection, room: &str) -> Result<Vec<Admission>> {
    let saved: Vec<String> = block(
        sqlx::query_scalar("SELECT value FROM hermod_device WHERE key LIKE 'admission:%'")
            .fetch_all(conn),
    )?;
    let mut found = Vec::new();
    for json in saved {
        let record: Saved = serde_json::from_str(&json)?;
        if record.place.group.room == room {
            found.push(record.place);
        }
    }
    Ok(found)
}

pub(crate) fn erase(conn: &mut SqliteConnection, a: &Admission) -> Result<()> {
    Saved::read(conn, a)?;
    SignatureKeyPair::delete(
        &Storage::new(conn),
        &a.membership_key,
        CIPHERSUITE.signature_algorithm(),
    )?;
    block(
        sqlx::query("DELETE FROM hermod_device WHERE key=?")
            .bind(name(a))
            .execute(conn),
    )?;
    Ok(())
}

fn departure_name(id: hermod_proto::record::Digest) -> String {
    format!("departure:{}", hermod_proto::to_b64(&id.0))
}

/// Encrypted device storage only. The destination is never part of
/// the wire statement or a hint obtained from a later room.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingDeparture {
    pub host: String,
    pub signed: Signed<Departure>,
}

impl Device {
    /// Keep the original device signature until receipt, including
    /// if the room has already gone from the local channel list.
    pub fn queue_departure(&mut self, a: &Admission) -> Result<Signed<Departure>> {
        self.hold_output(&a.group.room);
        let pending = self.departures()?;
        if let Some(saved) = pending
            .iter()
            .find(|d| d.signed.open(&a.device_key).is_some_and(|v| v.place == *a))
        {
            return Ok(saved.signed.clone());
        }
        ensure!(
            pending.len() < crate::MOST_LEAVES_KEPT,
            "unacknowledged departures full"
        );
        let record = self.depart(a).context("wrong departing device")?;
        let saved = PendingDeparture {
            host: crate::retirement::departure_host(&mut self.conn, &a.group)?,
            signed: record.clone(),
        };
        block(set(
            &mut self.conn,
            &departure_name(record.digest()),
            &serde_json::to_string(&saved)?,
        ))?;
        Ok(record)
    }
    pub fn departures(&mut self) -> Result<Vec<PendingDeparture>> {
        let rows: Vec<(String, String)> = block(
            sqlx::query_as(
                "SELECT key,value FROM hermod_device WHERE key LIKE 'departure:%' ORDER BY key",
            )
            .fetch_all(&mut self.conn),
        )?;
        rows.iter()
            .map(|(name, s)| {
                let pending: PendingDeparture = serde_json::from_str(s)?;
                ensure!(
                    departure_name(pending.signed.digest()) == *name
                        && hermod_proto::validate_domain(&pending.host)
                            .is_ok_and(|h| h == pending.host)
                        && pending.signed.open(&self.device_key()).is_some(),
                    "damaged departure"
                );
                Ok(pending)
            })
            .collect()
    }
    pub fn departure_delivered(
        &mut self,
        host: &str,
        receipt: hermod_proto::record::Digest,
    ) -> Result<bool> {
        let Some(data) = block(get(&mut self.conn, &departure_name(receipt)))? else {
            return Ok(false);
        };
        let pending: PendingDeparture = serde_json::from_str(&data)?;
        if pending.host != host || pending.signed.digest() != receipt {
            return Ok(false);
        }
        Ok(block(
            sqlx::query("DELETE FROM hermod_device WHERE key=?")
                .bind(departure_name(receipt))
                .execute(&mut self.conn),
        )?
        .rows_affected()
            == 1)
    }
}
