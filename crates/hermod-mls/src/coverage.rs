//! The hub uses its current public group. A member or replacement phone
//! uses an independently anchored snapshot, opened in disposable storage.
//! No mutation, nomination or giant commit is needed to prove coverage.
use crate::{intake, policy::View};
use anyhow::{Context, Result, ensure};
use hermod_proto::{
    binding::{Admission, Id},
    control::Origin,
    proposed::{Cause, Evidence},
    record::{Digest, Signed},
    restart::{Coverage, Covered, Head, RestartPage, RestartState, Scope},
};
use openmls::prelude::{ContentType, OpenMlsCrypto, tls_codec::Serialize as _};
use std::collections::{HashMap, HashSet};

pub struct Frozen<'a> {
    pub origin: &'a Origin<'a>,
    pub signed: &'a Signed<RestartState>,
    /// This head must already be known or independently authenticated.
    pub anchor: &'a Head,
    pub tree: &'a [u8],
    pub sealed_info: &'a [u8],
    pub pages: &'a [Vec<u8>],
}

pub struct Verified {
    frozen: Digest,
    state: RestartState,
    coverage: Coverage,
}
impl Verified {
    pub fn frozen(&self) -> Digest {
        self.frozen
    }
    pub fn state(&self) -> &RestartState {
        &self.state
    }
    pub fn coverage(&self) -> &Coverage {
        &self.coverage
    }
}

/// Independently check admission and supporting signatures at their
/// effective time, and all current authority, freshness and exclusions.
pub trait Review {
    fn admission_proofs(&mut self, page: &RestartPage) -> bool;
    fn supported(&mut self, place: &Admission, evidence: &Evidence) -> bool;
}

impl View<'_> {
    pub fn coverage(
        &self,
        crypto: &impl OpenMlsCrypto,
        frozen: &Frozen<'_>,
        now: i64,
        review: &mut impl Review,
    ) -> Result<Verified> {
        let state = frozen
            .signed
            .open(&frozen.origin.key.key)
            .context("unsigned frozen manifest")?;
        let ctx = self.group.group_context();
        ensure!(
            state.binds(frozen.anchor, frozen.origin, now)
                && state.position == *self.at
                && self
                    .installed
                    .is_some_and(|key| key.domain == frozen.origin.domain
                        && key.generation == state.installed)
                && frozen.anchor.context
                    == Digest::of("public group context", &[&ctx.tls_serialize_detached()?])
                && frozen.anchor.tree.0.as_slice() == ctx.tree_hash()
                && self.places.get(&frozen.anchor.actor.leaf) == Some(&&frozen.anchor.actor)
                && state.tree.matches(frozen.tree)
                && self.group.export_ratchet_tree().tls_serialize_detached()? == frozen.tree
                && state.sealed_info.matches(frozen.sealed_info)
                && state.evidence.len() == frozen.pages.len(),
            "conflicting restart state"
        );
        let mut causes = HashMap::<Id, Evidence>::new();
        let mut proposals = Vec::new();
        for (manifest, bytes) in state.evidence.iter().zip(frozen.pages) {
            ensure!(manifest.matches(bytes), "incorrect evidence page");
            let page: RestartPage = serde_json::from_slice(bytes)?;
            ensure!(
                page.snapshot == state.snapshot && review.admission_proofs(&page),
                "unverified restart evidence"
            );
            for e in page.causes {
                ensure!(causes.insert(e.id, e).is_none(), "duplicate cause")
            }
            proposals.extend(page.proposals);
            ensure!(
                proposals.len() <= self.places.len(),
                "extra restart proposal"
            );
        }
        let mut used = HashSet::new();
        let mut leaves = HashSet::new();
        let mut verified = Vec::new();
        for p in &proposals {
            let target = &p.target;
            let msg = intake::handshake(self.group, &p.proposal, ContentType::Proposal)?;
            let (r, _) = intake::proposal(self.group, self.group.process_message(crypto, msg)?)?;
            ensure!(
                r.reference == target.reference
                    && r.leaf == target.place.leaf
                    && self.places.get(&r.leaf) == Some(&&target.place)
                    && leaves.insert(r.leaf)
                    && !target.overlaps.contains(&target.cause)
                    && target.overlaps.windows(2).all(|w| w[0].0 < w[1].0),
                "wrong restart target"
            );
            for id in std::iter::once(&target.cause).chain(&target.overlaps) {
                let e = causes.get(id).context("absent restart cause")?;
                ensure!(
                    review.supported(&target.place, e),
                    "unverified restart cause"
                );
                let scope = match e.source {
                    Cause::Ban { .. }
                    | Cause::Kick { .. }
                    | Cause::Closed { .. }
                    | Cause::Publication { .. }
                    | Cause::GuestEnded { .. } => Scope::Account,
                    Cause::Left { .. }
                    | Cause::Delisted { .. }
                    | Cause::Idle { .. }
                    | Cause::Refused { .. } => Scope::Device,
                };
                used.insert(*id);
                verified.push(Covered {
                    admission: &target.place,
                    reference: r.reference,
                    scope,
                });
            }
        }
        ensure!(used.len() == causes.len(), "unmapped cause");
        let occupied = self.places.values().copied().cloned().collect::<Vec<_>>();
        let coverage =
            Coverage::compare(self.at, &occupied, verified).context("incomplete coverage")?;
        Ok(Verified {
            frozen: frozen.signed.digest(),
            state,
            coverage,
        })
    }
}
