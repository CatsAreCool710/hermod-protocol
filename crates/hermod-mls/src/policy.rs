//! One positive policy for member and observer staging. Inputs are the
//! pre-change group, authenticated sender, admission records at that epoch
//! and the already verified server key history. Never trust an outer
//! operation code to select which proposals can bypass inspection.

use crate::{
    CIPHERSUITE, credential,
    intake::{Removal, resolved},
};
use anyhow::{Result, anyhow, bail, ensure};
use hermod_proto::{
    binding::{Admission, Attempt, Operation},
    keylog::{KeyStatus, Proposer},
    proposed::{Authenticated, Backing, Content, Position},
    record::Digest,
};
use openmls::prelude::*;
use std::collections::{HashMap, HashSet};

pub fn sender_extension(logged: &Proposer) -> Extension {
    Extension::ExternalSenders(vec![ExternalSender::new(
        logged.key.as_slice().into(),
        BasicCredential::new(logged.credential()).into(),
    )])
}

fn settings(ctx: &GroupContext, key: Option<&Proposer>) -> bool {
    match key {
        None => ctx.extensions().iter().next().is_none(),
        Some(p) => p.entry().is_some() && ctx.extensions().iter().eq([&sender_extension(p)]),
    }
}

fn matches_leaf(a: &Admission, leaf: &LeafNode) -> bool {
    let key = leaf.signature_key().as_slice();
    key == a.membership_key
        && leaf.extensions().iter().next().is_none()
        && credential(&a.group.room, leaf.credential(), key).is_some_and(|m| {
            let (name, domain) = hermod_proto::split_address(&m.cert.address);
            domain.is_some_and(|h| hermod_proto::address_key(name, h) == a.account.address)
                && m.identity_key == a.account.identity
                && m.cert.device == a.device
                && m.cert.key == a.device_key
        })
}

/// A pre-change tree checked against the exact occupied admissions.
/// None for the installed key is permitted only for adoption.
pub struct View<'a> {
    pub(crate) group: &'a PublicGroup,
    pub(crate) at: &'a Position,
    pub(crate) installed: Option<&'a Proposer>,
    pub(crate) places: HashMap<u32, &'a Admission>,
}

impl<'a> View<'a> {
    pub fn check(
        group: &'a PublicGroup,
        at: &'a Position,
        installed: Option<&'a Proposer>,
        occupied: &'a [Admission],
    ) -> Result<Self> {
        ensure!(
            at.group.valid()
                && group.group_id().as_slice() == at.group.group
                && group.group_context().epoch().as_u64() == at.epoch
                && group.version() == ProtocolVersion::Mls10
                && group.ciphersuite() == CIPHERSUITE
                && settings(group.group_context(), installed),
            "invalid public group binding"
        );
        ensure!(
            !occupied.is_empty() && group.members().count() == occupied.len(),
            "incomplete admissions"
        );
        let mut places = HashMap::new();
        // An existing group can have two authenticated pre-adoption
        // leaves for one certified device. Preserve each admission.
        // A new external commit still cannot create a duplicate.
        let mut keys = HashSet::new();
        for a in occupied {
            ensure!(
                at.contains(a)
                    && places.insert(a.leaf, a).is_none()
                    && keys.insert(a.membership_key)
                    && group
                        .leaf(LeafNodeIndex::new(a.leaf))
                        .is_some_and(|l| matches_leaf(a, l)),
                "invalid admitted credential"
            );
        }
        Ok(Self {
            group,
            at,
            installed,
            places,
        })
    }

    pub fn target(&self, place: &Admission) -> Result<Target<'a>> {
        let key = self
            .installed
            .ok_or_else(|| anyhow!("no installed proposer"))?;
        ensure!(
            key.allows_removes() && self.places.get(&place.leaf) == Some(&place),
            "unavailable removal target"
        );
        Ok(Target {
            at: self.at,
            key,
            leaf: place.leaf,
        })
    }

    /// Verify structural safety even when the signed backing is missing
    /// or disputed. A policy error here always prevents a merge.
    pub fn inspect(
        &self,
        sender: &Sender,
        actor: &Admission,
        stage: &StagedCommit,
        operation: Operation,
        replacement: Option<&Proposer>,
    ) -> Result<Transition<'a>> {
        let ctx = stage.group_context();
        ensure!(
            ctx.group_id() == self.group.group_id()
                && ctx.protocol_version() == ProtocolVersion::Mls10
                && ctx.ciphersuite() == CIPHERSUITE
                && self.at.epoch.checked_add(1) == Some(ctx.epoch().as_u64())
                && actor.group == self.at.group,
            "unexpected staged group"
        );
        // An Add can be valid MLS even with no update path. Veto it
        // explicitly for every operation, including referenced proposals.
        ensure!(
            stage.add_proposals().next().is_none(),
            "extra proposal (Add)"
        );
        let path = stage
            .update_path_leaf_node()
            .ok_or_else(|| anyhow!("missing update path"))?;
        ensure!(matches_leaf(actor, path), "invalid path credential");
        let settings_change = matches!(operation, Operation::Adopt | Operation::Rotate);
        ensure!(
            settings_change == replacement.is_some()
                && (operation == Operation::Adopt) == self.installed.is_none()
                && settings(ctx, replacement.or(self.installed)),
            "unexpected sender settings"
        );
        let mut removals = Vec::new();
        match (operation, sender) {
            (Operation::Join, Sender::NewMemberCommit) => self.join(actor, path, stage)?,
            (_, Sender::Member(index)) => {
                let old = self
                    .group
                    .leaf(*index)
                    .ok_or_else(|| anyhow!("missing acting member"))?;
                ensure!(
                    self.places.get(&index.u32()) == Some(&actor)
                        && old.credential() == path.credential()
                        && old.signature_key() == path.signature_key()
                        && old.encryption_key() != path.encryption_key(),
                    "unexpected member update"
                );
                match operation {
                    Operation::Remove => {
                        ensure!(
                            self.installed.is_some_and(Proposer::allows_removes),
                            "unavailable Remove signer"
                        );
                        for Removal { reference, leaf } in resolved(stage, *index)? {
                            let place = self
                                .places
                                .get(&leaf)
                                .ok_or_else(|| anyhow!("unoccupied target"))?;
                            removals.push((reference, *place));
                        }
                    }
                    Operation::Renew | Operation::Create | Operation::StartOver => {
                        ensure!(stage.queued_proposals().next().is_none(), "extra proposal");
                        if operation != Operation::Renew {
                            ensure!(
                                self.at.epoch == 0
                                    && self.places.len() == 1
                                    && actor.admitted == Some(0),
                                "invalid starting membership"
                            );
                        }
                    }
                    Operation::Adopt | Operation::Rotate => {
                        let next = replacement.ok_or_else(|| anyhow!("missing successor"))?;
                        ensure!(
                            next.status == KeyStatus::Active
                                && self.installed.is_none_or(|old| old.domain == next.domain
                                    && old.generation < next.generation
                                    && old.key != next.key),
                            "invalid sender rotation"
                        );
                        let mut proposals = stage.queued_proposals();
                        let item = proposals
                            .next()
                            .ok_or_else(|| anyhow!("missing settings proposal"))?;
                        ensure!(
                            proposals.next().is_none()
                                && item.sender() == sender
                                && item.proposal_or_ref_type() == ProposalOrRefType::Proposal
                                && matches!(item.proposal(),Proposal::GroupContextExtensions(c) if c.extensions()==ctx.extensions()),
                            "invalid settings proposal"
                        );
                    }
                    _ => bail!("invalid member operation"),
                }
            }
            _ => bail!("invalid commit sender"),
        }
        Ok(Transition {
            at: self.at,
            operation,
            removals,
        })
    }

    fn join(&self, actor: &Admission, path: &LeafNode, stage: &StagedCommit) -> Result<()> {
        let mut init = false;
        let mut removed = None;
        for item in stage.queued_proposals() {
            ensure!(
                item.sender() == &Sender::NewMemberCommit
                    && item.proposal_or_ref_type() == ProposalOrRefType::Proposal,
                "external commit includes a reference"
            );
            match item.proposal() {
                Proposal::ExternalInit(_) if !init => init = true,
                Proposal::Remove(r) if removed.is_none() => removed = Some(r.removed().u32()),
                _ => bail!("invalid external commit proposal"),
            }
        }
        ensure!(
            init && actor.admitted == Some(stage.epoch().as_u64())
                && actor.leaf == self.group.ext_commit_sender_index(stage)?.u32()
                && hermod_proto::valid_key_device(&actor.device)
                && hermod_proto::split_address(&actor.account.address)
                    .1
                    .is_some_and(|h| actor.account.at_home(h)),
            "invalid external admission"
        );
        let mut expected = None;
        for a in self.places.values() {
            if a.device_key == actor.device_key
                || a.membership_key == actor.membership_key
                || (a.account.address == actor.account.address && a.device == actor.device)
            {
                let old = self
                    .group
                    .leaf(LeafNodeIndex::new(a.leaf))
                    .ok_or_else(|| anyhow!("missing old leaf"))?;
                ensure!(
                    expected.is_none()
                        && a.account == actor.account
                        && a.device == actor.device
                        && a.device_key == actor.device_key
                        && a.membership_key == actor.membership_key
                        && old.credential() == path.credential()
                        && old.signature_key() == path.signature_key()
                        && old.encryption_key() != path.encryption_key(),
                    "invalid device replacement"
                );
                expected = Some(a.leaf);
            }
        }
        ensure!(expected == removed, "wrong replacement target");
        Ok(())
    }
}

/// Only a checked occupied admission can produce a target. No arbitrary
/// group id, leaf or proposal object can be supplied to the signing API.
pub struct Target<'a> {
    at: &'a Position,
    key: &'a Proposer,
    leaf: u32,
}
impl Target<'_> {
    pub fn position(&self) -> &Position {
        self.at
    }
    pub fn installed(&self) -> &Proposer {
        self.key
    }
    pub fn leaf(&self) -> u32 {
        self.leaf
    }
}

pub struct Transition<'a> {
    at: &'a Position,
    operation: Operation,
    removals: Vec<(Digest, &'a Admission)>,
}

impl<'a> Transition<'a> {
    pub fn removals(&self) -> &[(Digest, &'a Admission)] {
        &self.removals
    }

    /// Mandatory for the host and any local builder. A receiver keeps
    /// the structural result for audit if the member's evidence differs.
    /// The caller must verify all sources and the join seal independently.
    pub fn authenticated(
        &self,
        aad: &[u8],
        attempt: &Attempt,
        batch: Option<&Backing>,
    ) -> Result<Authenticated> {
        let data = Authenticated::decode(aad, self.at)
            .ok_or_else(|| anyhow!("invalid authenticated record"))?;
        ensure!(
            &data.attempt == attempt && self.operation == attempt.operation,
            "unexpected attempt"
        );
        match (&data.content, batch) {
            (Content::Remove { backing }, Some(wanted)) => ensure!(
                backing == wanted && backing.exact(self.at, self.removals.iter().copied()),
                "wrong targets or evidence"
            ),
            (Content::Remove { .. }, None) | (_, Some(_)) => bail!("unexpected batch"),
            _ => {}
        }
        Ok(data)
    }
}
