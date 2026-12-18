//! Private restart grants use independent recipients for reviewing
//! evidence and for the room key. Neither grants MLS membership.

use crate::{
    Device, RoomKey,
    account::random32,
    block,
    handoff::hpke,
    round::{
        Base,
        restart::{Proof, Right, review_key},
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use hermod_mls::coverage::Verified;
use hermod_proto::{
    binding::{Admission, Id, Operation},
    control::Origin,
    keys,
    record::{Digest, Signed},
    restart::{
        Device as Recipient, GRANT_SECONDS, Head, Purpose, RestartKeyGrant, RestartKeyRequest,
        Restarted, StartOver, approval::Reviewer,
    },
};
use openmls::prelude::{
    HpkeCiphertext, OpenMlsCrypto,
    tls_codec::{Deserialize as _, Serialize as _},
};
use zeroize::Zeroizing;

mod isolated;
pub use isolated::{Candidate, Inspection, Review};

/// Check the device against the latest list for its independently
/// pinned identity. This does not certify any place in the group.
pub struct Responder(Admission);

impl Responder {
    pub fn listed(by: &Admission, list: &hermod_proto::keys::SignedDeviceList) -> Option<Self> {
        let known = list.open(&by.account.identity)?;
        (known.address == by.account.address && known.has(&by.device, &by.device_key))
            .then(|| Self(by.clone()))
    }
}

/// The caller also verifies the new epoch and its successors against
/// public state, and checks current access on each use of this record.
pub struct Transition<'a> {
    pub channel: &'a hermod_proto::moderation::ChannelState,
    pub reviewer: Reviewer<'a>,
    pub approval: &'a hermod_proto::restart::approval::Approval,
    pub verified: &'a Verified,
    pub receipt: &'a Signed<Restarted>,
    pub origin: &'a Origin<'a>,
    pub start: &'a Signed<StartOver>,
    pub next: &'a Signed<Head>,
    pub starter: &'a Admission,
}

impl Transition<'_> {
    pub(crate) fn check(&self, now: i64) -> Result<Restarted> {
        let receipt = self
            .receipt
            .open(&self.origin.key.key)
            .context("invalid restart receipt")?;
        let state = self.verified.state();
        let owner = hermod_proto::restart::approval::Review {
            channel: self.channel,
            assignment: self.reviewer,
            state,
            frozen: self.verified.frozen(),
            request: self.start,
            next: self.next,
            starter: &self.starter.into(),
        };
        ensure!(
            receipt.approval == Some(self.approval.decision.digest())
                && owner.verify(self.approval).is_some(),
            "missing or invalid channel Owner approval"
        );
        let first = self
            .next
            .open(&self.starter.device_key)
            .context("invalid restart head")?;
        let start = self
            .start
            .open(&self.starter.device_key)
            .context("invalid restart signature")?;
        let a = &receipt.attempt;
        let old = &state.position;
        ensure!(
            self.origin.issued(&receipt.issuer, now)
                && self.origin.domain == receipt.channel.host
                && receipt.channel == state.authority.channel
                && receipt.previous == state.head.digest()
                && receipt.accepted == self.start.digest()
                && receipt.next == self.next.digest()
                && start.frozen == self.verified.frozen()
                && start.previous == receipt.previous
                && start.starter == Recipient::from(self.starter)
                && start.create.valid()
                && start.create.attempt == *a
                && a.operation == Operation::StartOver
                && a.revision == old.revision
                && a.control_revision == old.control_revision
                && a.group.room != old.group.room
                && old.group.generation.checked_add(1) == Some(a.group.generation)
                && a.base == 0
                && first.epoch == 1
                && first.previous == Some(receipt.previous)
                && first.channel == receipt.channel
                && first.attempt == *a
                && first.actor == *self.starter
                && self.starter.group == a.group
                && self.starter.leaf == 0
                && self.starter.admitted == Some(0),
            "unrelated private restart"
        );
        Ok(receipt)
    }

    fn recipient(
        &self,
        request: &Signed<RestartKeyRequest>,
        device: &Recipient,
        right: &Right<'_>,
        now: i64,
    ) -> Result<RestartKeyRequest> {
        let receipt = self.check(now)?;
        ensure!(
            right.allows(self.verified, device, now),
            "ineligible recipient"
        );
        request
            .recipient(
                device,
                &receipt.channel,
                &receipt.attempt.group,
                self.receipt.digest(),
                now,
            )
            .context("invalid recipient request")
    }
}

/// These signed headers are available to an entitled device before it
/// has the encrypted tree. They authorize asking for evidence only.
/// Supply the independently trusted old head, Owner and channel rules.
pub struct Checkpoint<'a> {
    pub review: &'a hermod_proto::restart::approval::Review<'a, Reviewer<'a>>,
    pub anchor: &'a Head,
    pub state: &'a Signed<hermod_proto::restart::RestartState>,
    pub issuer: &'a Origin<'a>,
    pub approval: &'a hermod_proto::restart::approval::Approval,
    pub receipt: &'a Signed<Restarted>,
    pub origin: &'a Origin<'a>,
}

impl Checkpoint<'_> {
    fn check(&self, recipient: &Recipient, right: &Right<'_>, now: i64) -> Result<Restarted> {
        let state = self.review.state;
        let outcome = self
            .receipt
            .open(&self.origin.key.key)
            .context("invalid restart receipt")?;
        let next = self
            .review
            .next
            .open(&self.review.starter.key)
            .context("invalid restart head")?;
        ensure!(
            self.state.digest() == self.review.frozen
                && self.state.open(&self.issuer.key.key).as_ref() == Some(state)
                && state.binds(self.anchor, self.issuer, now)
                && self.review.verify(self.approval).is_some()
                && outcome.approval == Some(self.approval.decision.digest())
                && self.origin.issued(&outcome.issuer, now)
                && self.origin.domain == outcome.channel.host
                && outcome.channel == state.authority.channel
                && outcome.previous == state.head.digest()
                && outcome.accepted == self.review.request.digest()
                && outcome.next == self.review.next.digest()
                && outcome.attempt == next.attempt
                && right.place.authority == state.authority
                && right.listed(recipient, now),
            "unverified restart headers"
        );
        Ok(outcome)
    }
}

fn scope(r: &Signed<RestartKeyRequest>, purpose: Purpose) -> Vec<u8> {
    let label = match purpose {
        Purpose::Evidence => "private restart evidence grant",
        Purpose::Room => "private restart grant",
    };
    keys::signed(label, &[&r.digest().0])
}

impl Device {
    fn recipient(&self, right: &Right<'_>) -> Result<Recipient> {
        let account = right.place.account.clone();
        ensure!(
            self.address == account.address
                && self
                    .secret
                    .as_ref()
                    .is_some_and(|s| s.identity_key() == account.identity),
            "wrong recipient account"
        );
        Ok(Recipient {
            account,
            id: self.id.clone(),
            key: self.device_key.verifying_key().to_bytes(),
        })
    }

    pub fn request_restart_key(
        &mut self,
        transition: &Transition<'_>,
        right: &Right<'_>,
    ) -> Result<Signed<RestartKeyRequest>> {
        self.expire_restart_keys()?;
        let now = self.now();
        let receipt = transition.check(now)?;
        let recipient = self.recipient(right)?;
        ensure!(
            right.allows(transition.verified, &recipient, now),
            "ineligible recipient"
        );
        self.request_key(
            receipt,
            transition.receipt.digest(),
            recipient,
            Purpose::Room,
        )
    }

    pub fn request_restart_evidence(
        &mut self,
        checkpoint: &Checkpoint<'_>,
        right: &Right<'_>,
    ) -> Result<Signed<RestartKeyRequest>> {
        self.expire_restart_keys()?;
        let recipient = self.recipient(right)?;
        let receipt = checkpoint.check(&recipient, right, self.now())?;
        self.request_key(
            receipt,
            checkpoint.receipt.digest(),
            recipient,
            Purpose::Evidence,
        )
    }

    fn request_key(
        &mut self,
        receipt: Restarted,
        digest: Digest,
        recipient: Recipient,
        purpose: Purpose,
    ) -> Result<Signed<RestartKeyRequest>> {
        let now = self.now();
        let group = receipt.attempt.group;
        let saved: Option<String> = block(
            sqlx::query_scalar("SELECT signed FROM hermod_restart_keys WHERE room=?")
                .bind(&group.room)
                .fetch_optional(&mut self.conn),
        )?;
        if let Some(s) = saved {
            let request: Signed<RestartKeyRequest> = serde_json::from_str(&s)?;
            ensure!(
                request
                    .recipient(&recipient, &receipt.channel, &group, digest, now)
                    .is_some_and(|r| r.purpose == purpose),
                "different pending request"
            );
            return Ok(request);
        }
        let seed = Zeroizing::new(random32());
        let pair = self
            .crypto
            .derive_hpke_keypair(hpke(), seed.as_slice())
            .map_err(|_| anyhow!("recipient key generation failed"))?;
        let r = RestartKeyRequest {
            purpose,
            channel: receipt.channel,
            group,
            receipt: digest,
            recipient,
            challenge: Id::fresh(),
            issued: now,
            expires: now.checked_add(GRANT_SECONDS).context("expiry overflow")?,
            hpke: pair.public.as_slice().try_into()?,
        };
        let request = Signed::sign(&r, &self.device_key).context("request too large")?;
        ensure!(
            request
                .recipient(&r.recipient, &r.channel, &r.group, digest, now)
                .as_ref()
                == Some(&r),
            "invalid recipient request"
        );
        let secret = Zeroizing::new(pair.private.to_vec());
        block(sqlx::query("INSERT INTO hermod_restart_keys(room,request,signed,secret,expires) VALUES(?,?,?,?,?)")
            .bind(&r.group.room).bind(request.digest().0.as_slice()).bind(serde_json::to_string(&request)?)
            .bind(secret.as_slice()).bind(r.expires).execute(&mut self.conn))?;
        Ok(request)
    }

    pub fn grant_restart_key(
        &mut self,
        transition: &Transition<'_>,
        base: &Base<'_>,
        room: &RoomKey,
        request: &Signed<RestartKeyRequest>,
        recipient: &Recipient,
        right: &Right<'_>,
    ) -> Result<Signed<RestartKeyGrant>> {
        let now = self.now();
        let r = transition.recipient(request, recipient, right, now)?;
        ensure!(
            r.channel == *base.channel && r.group == base.at.group && room.id() == r.group.room,
            "wrong recipient group"
        );
        crate::admission::confirmed(&mut self.conn, base)?;
        let g = self.group(&room.id()).context("no current group")?;
        base.verify(g.mls.public_group())?;
        ensure!(g.ready(), "membership not cleared");
        let by = base
            .occupied
            .iter()
            .find(|p| p.leaf == g.mls.own_leaf_index().u32())
            .context("missing grant signer")?;
        self.retained(by)?;
        let key = match r.purpose {
            Purpose::Room => Zeroizing::new(room.to_bytes()),
            Purpose::Evidence => review_key(room),
        };
        let sealed = self
            .crypto
            .hpke_seal(
                hpke(),
                &r.hpke,
                &scope(request, r.purpose),
                &[],
                key.as_slice(),
            )
            .map_err(|_| anyhow!("restart key sealing failed"))?;
        let grant = RestartKeyGrant {
            request: request.digest(),
            head: base.previous.context("missing grant head")?.0.digest(),
            by: by.clone(),
            expires: r.expires,
            sealed_key: sealed.tls_serialize_detached()?,
        };
        Signed::sign(&grant, &self.device_key).context("grant too large")
    }

    /// The signer identifies a candidate. Only the disposable replay
    /// can establish that this device actually occupies the claimed leaf.
    pub fn open_restart_key(
        &mut self,
        transition: &Transition<'_>,
        right: &Right<'_>,
        request: &Signed<RestartKeyRequest>,
        signer: &Responder,
        grant: &Signed<RestartKeyGrant>,
    ) -> Result<Candidate> {
        self.expire_restart_keys()?;
        let now = self.now();
        let r = transition.recipient(request, &self.recipient(right)?, right, now)?;
        ensure!(r.purpose == Purpose::Room, "wrong grant purpose");
        let (key, body) = self.open_key(&r, request, signer, grant)?;
        let room = RoomKey::from_bytes(*key);
        ensure!(room.id() == r.group.room, "wrong granted key");
        self.cancel_restart_key(request.digest())?;
        Ok(Candidate::new(room, r, body, grant.digest()))
    }

    /// This path returns the old evidence only. Run Recovery::verify
    /// against an independent anchor before requesting a room key.
    pub fn open_restart_evidence<'a>(
        &mut self,
        checkpoint: &Checkpoint<'_>,
        right: &Right<'_>,
        request: &Signed<RestartKeyRequest>,
        signer: &Responder,
        grant: &Signed<RestartKeyGrant>,
        pages: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Inspection> {
        self.expire_restart_keys()?;
        let now = self.now();
        let recipient = self.recipient(right)?;
        let receipt = checkpoint.check(&recipient, right, now)?;
        let r = request
            .recipient(
                &recipient,
                &receipt.channel,
                &receipt.attempt.group,
                checkpoint.receipt.digest(),
                now,
            )
            .filter(|r| r.purpose == Purpose::Evidence)
            .context("invalid evidence request")?;
        let start = checkpoint
            .review
            .request
            .open(&checkpoint.review.starter.key)
            .context("invalid restart request")?;
        let (key, body) = self.open_key(&r, request, signer, grant)?;
        let proof = Proof::open_evidence(&key, &start, pages)?;
        self.cancel_restart_key(request.digest())?;
        Ok(Inspection::new(proof, r, body))
    }

    fn open_key(
        &mut self,
        r: &RestartKeyRequest,
        request: &Signed<RestartKeyRequest>,
        signer: &Responder,
        grant: &Signed<RestartKeyGrant>,
    ) -> Result<(Zeroizing<[u8; 32]>, RestartKeyGrant)> {
        let now = self.now();
        let g = grant
            .grant(&signer.0, request, r, now)
            .context("invalid private grant")?;
        let secret: Vec<u8> = block(
            sqlx::query_scalar(
                "SELECT secret FROM hermod_restart_keys WHERE room=? AND request=? AND expires>?",
            )
            .bind(&r.group.room)
            .bind(g.request.0.as_slice())
            .bind(now)
            .fetch_optional(&mut self.conn),
        )?
        .context("missing recipient key")?;
        let secret = Zeroizing::new(secret);
        let cipher = HpkeCiphertext::tls_deserialize_exact(&g.sealed_key)?;
        let key = Zeroizing::new(
            self.crypto
                .hpke_open(hpke(), &cipher, &secret, &scope(request, r.purpose), &[])
                .map_err(|_| anyhow!("grant does not open"))?,
        );
        Ok((Zeroizing::new(key.as_slice().try_into()?), g))
    }

    pub fn cancel_restart_key(&mut self, request: Digest) -> Result<()> {
        block(
            sqlx::query("DELETE FROM hermod_restart_keys WHERE request=?")
                .bind(request.0.as_slice())
                .execute(&mut self.conn),
        )?;
        crate::scrub(&mut self.conn);
        Ok(())
    }

    pub fn expire_restart_keys(&mut self) -> Result<()> {
        let changed = block(
            sqlx::query("DELETE FROM hermod_restart_keys WHERE expires<=?")
                .bind(self.now())
                .execute(&mut self.conn),
        )?;
        if changed.rows_affected() > 0 {
            crate::scrub(&mut self.conn);
        }
        Ok(())
    }
}
