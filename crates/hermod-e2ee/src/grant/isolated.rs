//! A grant signer can be absent from the trusted predecessor.
//! Only this verifier sees the tentative key. It cannot open a room,
//! install an MLS member, or release a partially checked candidate.
use super::*;
use crate::{
    handshake::{Connection, Pending, Replay},
    round::Snapshot,
};
use hermod_proto::{
    binding::Binding,
    federation::ServerKey,
    keys::SignedDeviceList,
    proposed::{Authenticated, Position, ReplayEvidence},
    wire::Event,
};

pub struct Inspection {
    pub proof: Proof,
    request: RestartKeyRequest,
    grant: RestartKeyGrant,
}

impl Inspection {
    pub(super) fn new(proof: Proof, request: RestartKeyRequest, grant: RestartKeyGrant) -> Self {
        Self {
            proof,
            request,
            grant,
        }
    }
}

pub struct Candidate {
    room: RoomKey,
    request: RestartKeyRequest,
    grant: RestartKeyGrant,
    digest: Digest,
}

impl Candidate {
    pub(super) fn new(
        room: RoomKey,
        request: RestartKeyRequest,
        grant: RestartKeyGrant,
        digest: Digest,
    ) -> Self {
        Self {
            room,
            request,
            grant,
            digest,
        }
    }

    /// A recipient that already verified the frozen group before the
    /// restart has no evidence grant. It still needs the signed pages.
    pub fn from_saved<'a>(
        self,
        transition: &Transition<'_>,
        pages: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Review> {
        let start = transition
            .start
            .open(&transition.starter.device_key)
            .context("wrong starter")?;
        let proof = Proof::open(&self.room, &start, pages)?;
        self.begin(transition, &proof, None)
    }

    /// Both signatures are provisional. Keep their senders and exact
    /// signing heads together until the final independent check.
    pub fn from_inspection(
        self,
        transition: &Transition<'_>,
        inspection: &Inspection,
    ) -> Result<Review> {
        let early = &inspection.request;
        ensure!(
            early.receipt == self.request.receipt
                && early.recipient == self.request.recipient
                && early.group == self.request.group
                && early.channel == self.request.channel
                && early.hpke != self.request.hpke
                && early.challenge != self.request.challenge
                && early.purpose == Purpose::Evidence
                && self.request.purpose == Purpose::Room,
            "different evidence recipient"
        );
        self.begin(
            transition,
            &inspection.proof,
            Some(inspection.grant.clone()),
        )
    }

    fn begin(
        self,
        t: &Transition<'_>,
        proof: &Proof,
        evidence: Option<RestartKeyGrant>,
    ) -> Result<Review> {
        let r = &self.request;
        ensure!(
            r.receipt == t.receipt.digest() && proof.state.digest() == t.verified.frozen(),
            "unrelated restart evidence"
        );
        let start = t
            .start
            .open(&t.starter.device_key)
            .context("invalid starter")?;
        let first = proof.first(&self.room, &start)?;
        let head = t
            .next
            .open(&t.starter.device_key)
            .context("invalid first head")?;
        ensure!(
            head.epoch == 1
                && head.actor == *t.starter
                && head.attempt == start.create.attempt
                && head.attempt.group == r.group
                && head.channel == r.channel
                && start.previous == t.verified.state().head.digest()
                && head.previous == Some(start.previous),
            "wrong first group"
        );
        let at = Position {
            group: r.group.clone(),
            epoch: 1,
            revision: head.attempt.revision,
            control_revision: head.attempt.control_revision,
        };
        let base = Base {
            at: &at,
            channel: &r.channel,
            installed: Some(&first.installed),
            previous: Some((t.next, &head)),
            occupied: std::slice::from_ref(t.starter),
        };
        let snapshot = Snapshot {
            info: &first.info,
            tree: &first.tree,
        };
        let prior = t.verified.state().position.group.clone();
        let chain = Replay::new(
            &self.room,
            &base,
            snapshot,
            r.receipt,
            self.grant.head,
            Some((prior, self.digest)),
        )?;
        let mut review = Review {
            candidate: self,
            evidence,
            chain,
            witnessed: false,
        };
        review.observe()?;
        Ok(review)
    }
}

pub struct Review {
    candidate: Candidate,
    evidence: Option<RestartKeyGrant>,
    chain: Replay,
    witnessed: bool,
}

impl Review {
    fn observe(&mut self) -> Result<()> {
        let base = self.chain.base();
        if let Some(early) = &self.evidence {
            if base.previous.context("missing grant head")?.0.digest() == early.head {
                self.witnessed = true;
            }
            ensure!(
                !self.witnessed || base.occupied.contains(&early.by),
                "evidence sender is absent or replaced"
            );
        }
        Ok(())
    }

    pub fn base(&self) -> Base<'_> {
        self.chain.base()
    }
    pub fn complete(&self) -> bool {
        self.chain.complete()
    }
    pub fn request(&self, device: &Device, binding: &Binding) -> Result<Pending> {
        self.unexpired(device.now())?;
        self.chain.request(device, binding)
    }
    fn unexpired(&self, now: i64) -> Result<()> {
        ensure!(
            now < self.candidate.grant.expires
                && self
                    .evidence
                    .as_ref()
                    .is_none_or(|early| now < early.expires),
            "expired grant"
        );
        Ok(())
    }

    /// Verify the original sealed note inside the isolated group. The
    /// caller checks the invitation and all backing at the effective
    /// epoch without receiving a key or a handle to the live group.
    pub fn receive(
        mut self,
        device: &Device,
        binding: &Binding,
        keys: &[ServerKey],
        pending: Pending,
        answer: &Event,
        review: impl FnOnce(&Authenticated, &ReplayEvidence, Option<&[u8]>) -> bool,
    ) -> Result<Self> {
        self.unexpired(device.now())?;
        let room = &self.candidate.room;
        let c = Connection {
            room,
            device,
            binding,
            keys,
        };
        self.chain = self.chain.receive(c, pending, answer, |auth, side, join| {
            let note = match join {
                Some(proof) => match room.open_join_note(&auth.attempt, &proof.sealed_note) {
                    Ok(note) => Some(Zeroizing::new(note)),
                    Err(_) => return false,
                },
                None => None,
            };
            review(auth, side, note.as_ref().map(|n| n.as_slice()))
        })?;
        self.observe()?;
        Ok(self)
    }

    /// The caller checks known competing heads, standing, exclusions
    /// and current identity pins. Return only the latest verified list
    /// for an entitled responder, and None if any evidence is missing.
    pub fn accept(
        self,
        device: &Device,
        t: &Transition<'_>,
        right: &Right<'_>,
        delivery: Digest,
        mut authorized: impl FnMut(&Admission) -> Option<SignedDeviceList>,
    ) -> Result<RoomKey> {
        let now = device.now();
        self.unexpired(now)?;
        let receipt = t.check(now)?;
        let r = &self.candidate.request;
        let base = self.chain.base();
        ensure!(
            self.complete()
                && (self.evidence.is_none() || self.witnessed)
                && t.receipt.digest() == r.receipt
                && r.group == receipt.attempt.group
                && r.recipient == device.recipient(right)?
                && right.allows(t.verified, &r.recipient, now)
                && delivery == self.candidate.grant.head
                && delivery == base.previous.context("no delivery head")?.0.digest(),
            "incomplete or conflicting grant replay"
        );
        for grant in self.evidence.iter().chain([&self.candidate.grant]) {
            let by = &grant.by;
            ensure!(
                base.occupied.contains(by)
                    && authorized(by)
                        .and_then(|list| list.open(&by.account.identity))
                        .is_some_and(|l| l.address == by.account.address
                            && l.has(&by.device, &by.device_key)),
                "ineligible grant sender"
            );
        }
        Ok(self.candidate.room)
    }
}
