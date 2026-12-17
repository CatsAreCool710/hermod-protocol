//! Public state at the hosting server. Use a fresh observer per serialized
//! write and discard it on every error. The caller must roll back the
//! borrowed SQLx transaction on any error, including application checks.

use crate::{
    CIPHERSUITE,
    intake::{self, Removal},
    policy::{Target, View},
    storage::{Provider, Storage},
};
use anyhow::{Context, Result, bail, ensure};
use hermod_proto::{
    MAX_GROUP_MESSAGE, MAX_TREE,
    binding::{Account, Admission, Attempt, Channel, Group, Operation},
    keylog::Proposer,
    proposed::{Authenticated, Backing, Position},
    record::{Digest, Signed},
    restart::Head,
};
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use std::collections::HashSet;

/// Verified current application records, read under the room lock.
pub struct Current<'a> {
    pub at: &'a Position,
    pub occupied: &'a [Admission],
    pub installed: Option<&'a Proposer>,
}

/// An authenticated pre-cutover tree with no durable storage. Its
/// credentials identify candidates for lookup, never account lifetimes.
pub struct Predecessor {
    group: PublicGroup,
    at: Position,
}
impl Predecessor {
    pub fn verify(at: &Position, info: &[u8], tree: &[u8]) -> Result<Self> {
        let (info, tree) = Observer::initial(at, info, tree)?;
        let tmp = openmls_rust_crypto::OpenMlsRustCrypto::default();
        let (group, _) = PublicGroup::from_external(
            tmp.crypto(),
            tmp.storage(),
            tree,
            info,
            ProposalStore::new(),
        )?;
        ensure!(
            group.group_context().extensions().iter().next().is_none(),
            "unexpected previous settings"
        );
        Ok(Self {
            group,
            at: at.clone(),
        })
    }

    /// Resolve every occupied leaf. Multiple earlier admissions of the
    /// same certified device retain separate leaf and signer identities.
    pub fn admissions(
        &self,
        mut resolve: impl FnMut(&str, &[u8]) -> Option<Account>,
    ) -> Result<Vec<Admission>> {
        let id = &self.at.group;
        let places = self
            .group
            .members()
            .map(|member| {
                let m = crate::credential(&id.room, &member.credential, &member.signature_key)
                    .context("invalid membership")?;
                let account = resolve(&m.cert.address, &m.identity_key)
                    .context("missing verified account lifetime")?;
                Ok(Admission {
                    group: id.clone(),
                    leaf: member.index.u32(),
                    admitted: None,
                    account,
                    device: m.cert.device,
                    device_key: m.cert.key.as_slice().try_into()?,
                    membership_key: member.signature_key.as_slice().try_into()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        View::check(&self.group, &self.at, None, &places)?;
        Ok(places)
    }
}

/// The host supplies the independently bound device and expected attempt.
/// The authority, coverage and seal checks precede any publication.
pub struct Submission<'a> {
    pub channel: &'a Channel,
    pub attempt: &'a Attempt,
    pub actor: &'a Admission,
    pub head: &'a Signed<Head>,
    pub prior: Option<(&'a Signed<Head>, &'a Head)>,
    pub next_key: Option<&'a Proposer>,
    pub batch: Option<&'a Backing>,
    pub wire: &'a [u8],
}

/// Compute the expected head on both endpoints from the library's exact
/// GroupContext serialization and tree hash. Preserve the original commit.
pub fn head(
    channel: &Channel,
    previous: Option<&Signed<Head>>,
    attempt: &Attempt,
    actor: &Admission,
    context: &GroupContext,
    wire: &[u8],
    sealed_note: Option<&[u8]>,
) -> Result<Head> {
    ensure!(
        context.group_id().as_slice() == attempt.group.group
            && context.ciphersuite() == CIPHERSUITE
            && context.protocol_version() == ProtocolVersion::Mls10
            && attempt.base.checked_add(1) == Some(context.epoch().as_u64())
            && actor.group == attempt.group
            && !wire.is_empty()
            && wire.len() <= MAX_GROUP_MESSAGE,
        "invalid head scope"
    );
    Ok(Head {
        channel: channel.clone(),
        previous: previous.map(Signed::digest),
        attempt: attempt.clone(),
        actor: actor.clone(),
        epoch: context.epoch().as_u64(),
        context: Digest::of(
            "public group context",
            &[&context.tls_serialize_detached()?],
        ),
        tree: Digest(
            context
                .tree_hash()
                .try_into()
                .context("invalid tree hash length")?,
        ),
        commit: Head::commitment(attempt.operation, wire, sealed_note)
            .context("invalid commit binding")?,
    })
}

pub struct Observer(PublicGroup);

impl Observer {
    /// Clear GroupInfo is accepted only for the initial import. Never
    /// publish this group or grant access before the advancing commit.
    /// For local recovery, use a disposable connection with no prior rows.
    fn initial(
        at: &Position,
        info: &[u8],
        tree: &[u8],
    ) -> Result<(VerifiableGroupInfo, RatchetTreeIn)> {
        let id = &at.group;
        ensure!(
            id.valid() && info.len() <= MAX_GROUP_MESSAGE && tree.len() <= MAX_TREE,
            "invalid group import"
        );
        let MlsMessageBodyIn::GroupInfo(gi) = MlsMessageIn::tls_deserialize_exact(info)?.extract()
        else {
            bail!("expected initial GroupInfo")
        };
        ensure!(
            gi.group_id().as_slice() == id.group
                && gi.epoch().as_u64() == at.epoch
                && gi.group_context().ciphersuite() == CIPHERSUITE
                && gi.group_context().protocol_version() == ProtocolVersion::Mls10
                && gi.extensions().external_pub().is_some()
                && gi.extensions().iter().count() == 1,
            "unexpected GroupInfo"
        );
        Ok((gi, RatchetTreeIn::tls_deserialize_exact(tree)?))
    }

    fn import(
        provider: &Provider<'_>,
        current: &Current<'_>,
        info: &[u8],
        tree: &[u8],
    ) -> Result<Self> {
        let (gi, tree) = Self::initial(current.at, info, tree)?;
        ensure!(
            PublicGroup::load(provider.storage(), gi.group_id())?.is_none(),
            "existing group"
        );
        let (public, _) = PublicGroup::from_external(
            provider.crypto(),
            provider.storage(),
            tree,
            gi,
            ProposalStore::new(),
        )?;
        let observer = Self(public);
        observer.view(current)?;
        ensure!(
            observer.pending(provider.storage())?.is_empty(),
            "stale proposal queue"
        );
        Ok(observer)
    }

    /// Creation and adoption have no separately persistable starting state.
    pub fn start(
        provider: &Provider<'_>,
        current: &Current<'_>,
        info: &[u8],
        tree: &[u8],
        change: &Submission<'_>,
    ) -> Result<Authenticated> {
        ensure!(
            matches!(
                change.attempt.operation,
                Operation::Create | Operation::StartOver | Operation::Adopt
            ),
            "unexpected initial operation"
        );
        Self::import(provider, current, info, tree)?.apply(provider, current, change)
    }

    pub fn load(store: &Storage<'_>, current: &Current<'_>) -> Result<Self> {
        ensure!(
            current.at.group.valid() && current.installed.is_some() && current.at.epoch > 0,
            "inactive public state"
        );
        let id = GroupId::from_slice(&current.at.group.group);
        let observer = Self(PublicGroup::load(store, &id)?.context("missing public group")?);
        observer.view(current)?;
        observer.pending(store)?;
        Ok(observer)
    }

    pub fn view<'a>(&'a self, current: &Current<'a>) -> Result<View<'a>> {
        View::check(&self.0, current.at, current.installed, current.occupied)
    }

    /// Recheck every signed Remove against the stored public tree. The
    /// host has no joining key and cannot open the sealed GroupInfo.
    pub fn coverage(
        &self,
        current: &Current<'_>,
        frozen: &crate::coverage::Frozen<'_>,
        now: i64,
        review: &mut impl crate::coverage::Review,
    ) -> Result<crate::coverage::Verified> {
        self.view(current)?.coverage(
            &openmls_rust_crypto::RustCrypto::default(),
            frozen,
            now,
            review,
        )
    }

    pub fn tree(&self) -> Result<Vec<u8>> {
        let tree = self.0.export_ratchet_tree().tls_serialize_detached()?;
        ensure!(tree.len() <= MAX_TREE, "public tree too large");
        Ok(tree)
    }

    pub fn target<'a>(
        &'a self,
        current: &Current<'a>,
        admission: &Admission,
    ) -> Result<Target<'a>> {
        self.view(current)?.target(admission)
    }

    fn pending(&self, store: &Storage<'_>) -> Result<Vec<Removal>> {
        let mut leaves = HashSet::new();
        let mut items = Vec::new();
        for (reference, q) in self.0.queued_proposals(store)? {
            let r = intake::queued(&q)?;
            ensure!(
                q.proposal_reference_ref() == &reference
                    && leaves.insert(r.leaf)
                    && self.0.leaf(LeafNodeIndex::new(r.leaf)).is_some(),
                "invalid persisted proposal"
            );
            items.push(r);
        }
        items.sort_unstable_by_key(|r| r.leaf);
        Ok(items)
    }

    /// Verify the exact signed proposal even if it was already stored.
    pub fn queue(
        &mut self,
        provider: &Provider<'_>,
        wire: &[u8],
        expected: &Admission,
        current: &Current<'_>,
    ) -> Result<Removal> {
        let target = self.view(current)?.target(expected)?.leaf();
        let message = intake::handshake(&self.0, wire, ContentType::Proposal)?;
        let processed = self.0.process_message(provider.crypto(), message)?;
        let (r, item) = intake::proposal(&self.0, processed)?;
        ensure!(r.leaf == target, "proposal for another admission");
        let saved = self.pending(provider.storage())?;
        if let Some(old) = saved
            .iter()
            .find(|x| x.leaf == r.leaf || x.reference == r.reference)
        {
            ensure!(old == &r, "conflicting Remove");
        } else {
            self.0.add_proposal(provider.storage(), item)?;
        }
        Ok(r)
    }

    pub fn cancel(&mut self, store: &Storage<'_>, reference: Digest) -> Result<bool> {
        let pending = self.0.queued_proposals(store)?;
        let Some((id, _)) = pending.iter().find(|(id, _)| id.as_slice() == reference.0) else {
            return Ok(false);
        };
        self.0.remove_proposal(store, id)?;
        Ok(true)
    }

    pub fn advance(
        self,
        provider: &Provider<'_>,
        current: &Current<'_>,
        change: &Submission<'_>,
    ) -> Result<Authenticated> {
        ensure!(
            matches!(
                change.attempt.operation,
                Operation::Renew | Operation::Remove | Operation::Rotate | Operation::Join
            ),
            "unexpected active operation"
        );
        self.apply(provider, current, change)
    }

    fn apply(
        mut self,
        provider: &Provider<'_>,
        current: &Current<'_>,
        change: &Submission<'_>,
    ) -> Result<Authenticated> {
        let a = change.attempt;
        ensure!(
            current.at.matches(a)
                && current
                    .installed
                    .is_none_or(|k| k.domain == change.channel.host)
                && change
                    .next_key
                    .is_none_or(|k| k.domain == change.channel.host),
            "unexpected host or attempt"
        );
        let pending = self.pending(provider.storage())?;
        ensure!(
            match change.batch {
                Some(b) =>
                    pending.len() == b.targets.len()
                        && pending
                            .iter()
                            .zip(&b.targets)
                            .all(|(p, t)| p.reference == t.reference && p.leaf == t.place.leaf),
                None => pending.is_empty(),
            },
            "unexpected proposal batch"
        );
        let message = intake::handshake(&self.0, change.wire, ContentType::Commit)?;
        let processed = self.0.process_message(provider.crypto(), message)?;
        let sender = processed.sender().clone();
        let aad = processed.aad().to_vec();
        let ProcessedMessageContent::StagedCommitMessage(stage) = processed.into_content() else {
            bail!("expected commit")
        };
        let view = self.view(current)?;
        let checked = view.inspect(&sender, change.actor, &stage, a.operation, change.next_key)?;
        let authenticated = checked.authenticated(&aad, a, change.batch)?;
        let expected = head(
            change.channel,
            change.prior.map(|(s, _)| s),
            a,
            change.actor,
            stage.group_context(),
            change.wire,
            authenticated.sealed_note(),
        )?;
        ensure!(
            change.head.follows(&expected, change.prior),
            "invalid signed continuation"
        );
        self.0.merge_commit(provider.storage(), *stage)?;
        ensure!(
            self.0.export_ratchet_tree().tls_serialize_detached()?.len() <= MAX_TREE,
            "resulting tree too large"
        );
        Ok(authenticated)
    }

    /// Remove references explicitly. PublicGroup::delete alone leaves
    /// the adapter's pending proposals behind.
    pub fn retire(store: &Storage<'_>, group: &Group) -> Result<()> {
        ensure!(group.valid(), "invalid group id");
        let id = GroupId::from_slice(&group.group);
        let mut g = PublicGroup::load(store, &id)?.context("missing public group")?;
        for (reference, _) in g.queued_proposals(store)? {
            g.remove_proposal(store, &reference)?;
        }
        PublicGroup::delete(store, &id)?;
        Ok(())
    }
}
