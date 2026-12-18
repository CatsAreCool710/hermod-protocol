//! Verify a missed handshake in a disposable OpenMLS public group.
//! No old message keys, pending proposals or membership are restored.
use crate::{
    Device, RoomKey,
    account::{derive, random32},
    handoff::hpke,
    round::{Base, Snapshot},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use hermod_mls::{intake, observer::head, policy::View};
use hermod_proto::restart::invitation;
use hermod_proto::{
    TREE_PART,
    binding::{Admission, Binding, Group, Operation},
    federation::ServerKey,
    keylog::Proposer,
    objects::REPLAY_COMMITS,
    proposed::{Authenticated, Content, Position, ReplayEvidence},
    record::{Digest, Signed},
    restart::{
        AdmissionProof, Head, Restarted,
        handshake::{self, Chunk, Delivery, GrantCursor, Handshake, Lookup, MAX_SEALED},
    },
    wire::{Event, Request},
};
use openmls::prelude::{tls_codec::Deserialize as _, *};
use openmls_rust_crypto::OpenMlsRustCrypto;
use zeroize::Zeroizing;

/// In-memory only, consumed even on failure. Opening the transport
/// does not decide entitlement. The caller must independently check
/// the invitation and its later history.
pub struct PendingInvitation {
    signed: Signed<invitation::Lookup>,
    secret: Zeroizing<Vec<u8>>,
}

impl Device {
    pub fn request_restart_invitation(
        &self,
        binding: &Binding,
        scope: invitation::Scope,
    ) -> Result<PendingInvitation> {
        let seed = Zeroizing::new(random32());
        let pair = self
            .crypto
            .derive_hpke_keypair(hpke(), seed.as_slice())
            .map_err(|_| anyhow!("admission recipient key generation failed"))?;
        let q = invitation::Lookup {
            scope,
            session: binding.challenge.session,
            nonce: binding.challenge.nonce,
            issued: self.now(),
            hpke: pair.public.as_slice().try_into()?,
        };
        let signed = Signed::sign(&q, &self.device_key).context("invalid admission request")?;
        ensure!(
            signed.lookup(binding, self.now()).is_some(),
            "invalid admission scope"
        );
        Ok(PendingInvitation {
            signed,
            secret: Zeroizing::new(pair.private.to_vec()),
        })
    }
}

impl PendingInvitation {
    pub fn request(&self) -> Request {
        Request::RestartInvitation {
            request: self.signed.clone(),
        }
    }
    pub fn digest(&self) -> Digest {
        self.signed.digest()
    }

    pub fn receive(
        self,
        device: &Device,
        binding: &Binding,
        scope: &invitation::Scope,
        keys: &[ServerKey],
        answer: &Event,
    ) -> Result<invitation::Invitation> {
        let now = device.now();
        ensure!(
            self.signed
                .lookup(binding, now)
                .is_some_and(|q| q.scope == *scope),
            "obsolete admission request"
        );
        let Event::RestartInvitation {
            delivery,
            ciphertext,
        } = answer
        else {
            bail!("wrong admission answer")
        };
        ensure!(
            ciphertext.len() <= TREE_PART + 1024,
            "oversized admission answer"
        );
        let expected = invitation::Delivery::new(&self.signed, ciphertext);
        ensure!(
            keys.iter()
                .any(|k| k.valid_at(now) && delivery.open(&k.key).as_ref() == Some(&expected)),
            "invalid admission answer"
        );
        let data = open(device, &self.secret, &self.signed.info(), ciphertext)?;
        ensure!(data.len() <= TREE_PART, "oversized admission facts");
        Ok(serde_json::from_slice(&data)?)
    }
}

impl RoomKey {
    fn handshake_keys(
        &self,
        device: &Device,
        last: Digest,
    ) -> Result<([u8; 32], Zeroizing<Vec<u8>>)> {
        let seed = derive(
            &self.to_bytes(),
            &format!(
                "hermod retired handshake v1 {}",
                hermod_proto::to_b64(&last.0)
            ),
        );
        let pair = device
            .crypto
            .derive_hpke_keypair(hpke(), seed.as_slice())
            .map_err(|_| anyhow!("handshake key generation failed"))?;
        Ok((
            pair.public.as_slice().try_into()?,
            Zeroizing::new(pair.private.to_vec()),
        ))
    }
    pub(crate) fn handshake_recipient(&self, device: &Device, last: Digest) -> Result<[u8; 32]> {
        Ok(self.handshake_keys(device, last)?.0)
    }
}

pub struct Pending {
    request: Signed<Lookup>,
    secret: Zeroizing<Vec<u8>>,
}
impl Pending {
    pub fn request(&self) -> Request {
        Request::RetiredHandshake {
            request: self.request.clone(),
        }
    }
}

pub struct Replay {
    tmp: OpenMlsRustCrypto,
    public: PublicGroup,
    receipt: Digest,
    grant: Option<(Group, Digest)>,
    last: Digest,
    old: Head,
    signed: Signed<Head>,
    position: Position,
    occupied: Vec<Admission>,
    installed: Proposer,
    changes: usize,
    bytes: Vec<u8>,
    expected: Option<(usize, Digest)>,
}

fn open(device: &Device, key: &[u8], info: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let ciphertext = HpkeCiphertext::tls_deserialize_exact(data)?;
    let plain = device
        .crypto
        .hpke_open(hpke(), &ciphertext, key, info, &[])
        .map_err(|_| anyhow!("handshake opening failed"))?;
    Ok(Zeroizing::new(plain.to_vec()))
}

impl Replay {
    /// Start only from a previously verified checkpoint. The receipt
    /// chooses a destination, never the device's initial head or roster.
    pub fn begin(
        room: &RoomKey,
        base: &Base<'_>,
        snapshot: Snapshot<'_>,
        receipt: &Signed<Restarted>,
        keys: &[ServerKey],
        now: i64,
    ) -> Result<Self> {
        let restart = keys
            .iter()
            .find_map(|k| {
                receipt
                    .open(&k.key)
                    .filter(|r| k.origin(&base.channel.host).issued(&r.issuer, now))
            })
            .context("invalid restart receipt")?;
        let next = &restart.attempt;
        ensure!(
            restart.channel == *base.channel
                && next.operation == Operation::StartOver
                && next.base == 0
                && next.group.valid()
                && base.at.group.generation.checked_add(1) == Some(next.group.generation)
                && next.group.group != base.at.group.group
                && (next.group.room != base.at.group.room) == room.private()
                && next.revision >= base.at.revision
                && next.control_revision >= base.at.control_revision,
            "wrong restart receipt"
        );
        Self::new(
            room,
            base,
            snapshot,
            receipt.digest(),
            restart.previous,
            None,
        )
    }

    pub(crate) fn new(
        room: &RoomKey,
        base: &Base<'_>,
        snapshot: Snapshot<'_>,
        receipt: Digest,
        last: Digest,
        grant: Option<(Group, Digest)>,
    ) -> Result<Self> {
        let (signed, old) = base.previous.context("missing saved head")?;
        let installed = base.installed.context("missing saved key")?;
        Ok(Self {
            tmp: Default::default(),
            public: snapshot.open(room, base)?,
            receipt,
            last,
            grant,
            old: old.clone(),
            signed: signed.clone(),
            position: base.at.clone(),
            occupied: base.occupied.to_vec(),
            installed: installed.clone(),
            changes: 0,
            bytes: Vec::new(),
            expected: None,
        })
    }

    pub fn complete(&self) -> bool {
        self.signed.digest() == self.last && self.bytes.is_empty()
    }
    pub fn base(&self) -> Base<'_> {
        Base {
            channel: &self.old.channel,
            at: &self.position,
            occupied: &self.occupied,
            installed: Some(&self.installed),
            previous: Some((&self.signed, &self.old)),
        }
    }

    fn cursor(&self) -> (&Group, Option<GrantCursor>) {
        match &self.grant {
            None => (&self.position.group, None),
            Some((old, grant)) => (
                old,
                Some(GrantCursor {
                    grant: *grant,
                    after: self.position.epoch,
                }),
            ),
        }
    }

    pub fn request(&self, device: &Device, binding: &Binding) -> Result<Pending> {
        ensure!(
            !self.complete() && self.changes < REPLAY_COMMITS - 1,
            "no next handshake"
        );
        let seed = Zeroizing::new(random32());
        let pair = device
            .crypto
            .derive_hpke_keypair(hpke(), seed.as_slice())
            .map_err(|_| anyhow!("handshake key generation failed"))?;
        let (group, grant) = self.cursor();
        let ask = Lookup {
            channel: self.old.channel.clone(),
            group: group.clone(),
            grant,
            receipt: self.receipt,
            previous: self.signed.digest(),
            index: (self.bytes.len() / TREE_PART).try_into()?,
            nonce: binding.challenge.nonce,
            session: binding.challenge.session,
            issued: device.now(),
            hpke: pair.public.as_slice().try_into()?,
        };
        let request =
            Signed::sign(&ask, &device.device_key).context("invalid handshake request")?;
        ensure!(
            request.lookup(binding, device.now()).is_some(),
            "wrong handshake binding"
        );
        Ok(Pending {
            request,
            secret: Zeroizing::new(pair.private.to_vec()),
        })
    }

    /// Consume the scratch group on any failure. The caller advances
    /// neither pin until the chain is complete and the signed ownership
    /// history and the restart have passed their own checks.
    pub fn receive(
        mut self,
        connection: Connection<'_>,
        pending: Pending,
        answer: &Event,
        review: impl FnOnce(&Authenticated, &ReplayEvidence, Option<&AdmissionProof>) -> bool,
    ) -> Result<Self> {
        let Connection {
            room,
            device,
            binding,
            keys,
        } = connection;
        let q = pending
            .request
            .lookup(binding, device.now())
            .context("stale handshake request")?;
        ensure!(
            room.id() == self.position.group.room
                && q.channel == self.old.channel
                && (&q.group, q.grant) == self.cursor()
                && q.receipt == self.receipt
                && q.previous == self.signed.digest()
                && usize::from(q.index) * TREE_PART == self.bytes.len()
                && !self.complete()
                && self.changes < REPLAY_COMMITS - 1,
            "wrong handshake cursor"
        );
        let Event::RetiredHandshake {
            delivery,
            ciphertext,
        } = answer
        else {
            bail!("missing retired handshake")
        };
        let expected = Delivery::new(&pending.request, ciphertext);
        ensure!(
            ciphertext.len() <= 2 * TREE_PART
                && keys.iter().any(|k| k.valid_at(device.now())
                    && delivery.open(&k.key).as_ref() == Some(&expected)),
            "invalid handshake delivery"
        );
        let chunk: Chunk = serde_json::from_slice(&open(
            device,
            &pending.secret,
            &pending.request.info(),
            ciphertext,
        )?)?;
        let length = chunk.length as usize;
        ensure!(
            length <= MAX_SEALED
                && self.bytes.len() < length
                && chunk.bytes.len() == (length - self.bytes.len()).min(TREE_PART)
                && self.expected.is_none_or(|e| e == (length, chunk.digest)),
            "wrong retired handshake page"
        );
        self.expected = Some((length, chunk.digest));
        self.bytes.extend(chunk.bytes);
        if self.bytes.len() == length {
            ensure!(
                Chunk::digest(&self.bytes) == chunk.digest,
                "conflicting retired handshake"
            );
            let change: Handshake = if self.grant.is_some() {
                // Already sealed to this recipient's fresh HPKE key.
                // Live records need no extra retired copy.
                serde_json::from_slice(&self.bytes)?
            } else {
                let (_, key) = room.handshake_keys(device, self.last)?;
                let plain = open(
                    device,
                    &key,
                    &handshake::info(self.receipt, q.previous),
                    &self.bytes,
                )?;
                serde_json::from_slice(&plain)?
            };
            self.apply(room, change, review)?;
            self.bytes.clear();
            self.expected = None;
        }
        Ok(self)
    }

    fn apply(
        &mut self,
        room: &RoomKey,
        item: Handshake,
        review: impl FnOnce(&Authenticated, &ReplayEvidence, Option<&AdmissionProof>) -> bool,
    ) -> Result<()> {
        let h = item
            .check(
                &self.old.channel,
                &self.position.group,
                self.signed.digest(),
            )
            .context("unrelated handshake")?;
        let a = &h.attempt;
        let e = &item.evidence;
        let key = e.installed.as_ref().context("missing installed key")?;
        ensure!(
            a.base == self.position.epoch
                && a.control_revision >= self.position.control_revision
                && a.revision >= self.position.revision
                && key.domain == self.installed.domain
                && key.generation == self.installed.generation
                && key.key == self.installed.key,
            "discontinuous handshake"
        );
        let at = Position {
            revision: a.revision,
            control_revision: a.control_revision,
            ..self.position.clone()
        };
        for p in &e.proposals {
            let message = intake::handshake(&self.public, &p.proposal, ContentType::Proposal)?;
            let processed = self.public.process_message(self.tmp.crypto(), message)?;
            let (r, queued) = intake::proposal(&self.public, processed)?;
            ensure!(
                r.reference == p.target.reference && r.leaf == p.target.place.leaf,
                "unexpected retired proposal"
            );
            self.public.add_proposal(self.tmp.storage(), queued)?;
        }
        let message = intake::handshake(&self.public, &item.commit, ContentType::Commit)?;
        let processed = self.public.process_message(self.tmp.crypto(), message)?;
        let aad = processed.aad().to_vec();
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(stage) = processed.into_content() else {
            bail!("not a handshake commit")
        };
        let view = View::check(&self.public, &at, Some(key), &self.occupied)?;
        let checked = view.inspect(&sender, &e.actor, &stage, a.operation, e.successor.as_ref())?;
        let auth = Authenticated::decode(&aad, &at).context("bad authenticated handshake")?;
        let batch = if let Content::Remove { backing } = &auth.content {
            ensure!(
                key.allows_removes() && e.proposals.iter().map(|p| &p.target).eq(&backing.targets),
                "wrong retired removal batch"
            );
            Some(backing)
        } else {
            None
        };
        let auth = checked.authenticated(&aad, a, batch)?;
        let expected = head(
            &self.old.channel,
            Some(&self.signed),
            a,
            &e.actor,
            stage.group_context(),
            &item.commit,
            auth.sealed_note(),
        )?;
        ensure!(
            item.head
                .follows(&expected, Some((&self.signed, &self.old))),
            "wrong retired head"
        );
        let proof = if let Some(sealed_join) = item.sealed_join {
            ensure!(
                room.matches_join(&item.commit, &sealed_join),
                "wrong sealed join"
            );
            let sealed_note = auth.sealed_note().context("missing sealed note")?.to_vec();
            room.open_join_note(a, &sealed_note)?;
            self.occupied
                .retain(|p| p.membership_key != e.actor.membership_key);
            self.occupied.push(e.actor.clone());
            Some(AdmissionProof {
                head: item.head.clone(),
                sealed_join,
                sealed_note,
            })
        } else {
            None
        };
        if let Some(b) = batch {
            self.occupied
                .retain(|p| !b.targets.iter().any(|t| t.place == *p));
        }
        if let Some(next) = &e.successor {
            self.installed = next.clone();
        }
        self.public.merge_commit(self.tmp.storage(), *stage)?;
        self.position = Position {
            epoch: h.epoch,
            revision: a.revision.checked_add(1).context("revision overflow")?,
            ..at
        };
        self.signed = item.head;
        self.old = h;
        self.changes += 1;
        self.base().verify(&self.public)?;
        ensure!(
            review(&auth, e, proof.as_ref()),
            "unverified handshake history"
        );
        Ok(())
    }
}

pub struct Connection<'a> {
    pub room: &'a RoomKey,
    pub device: &'a Device,
    pub binding: &'a Binding,
    pub keys: &'a [ServerKey],
}
