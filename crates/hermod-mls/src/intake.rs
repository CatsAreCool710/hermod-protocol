//! Positive policy for public handshakes. Call after checking the
//! group's installed external sender against its authenticated key history.

use anyhow::{Result, anyhow, bail, ensure};
use hermod_proto::{MAX_GROUP_MESSAGE, due::MOST_REMOVALS, record::Digest};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use std::collections::{HashMap, HashSet};

/// The caller also checks the room binding and current revision before
/// opening a proposal or commit. Never accept an encrypted handshake.
pub fn handshake(
    group: &PublicGroup,
    wire: &[u8],
    expected: ContentType,
) -> Result<ProtocolMessage> {
    ensure!(
        matches!(expected, ContentType::Proposal | ContentType::Commit)
            && wire.len() <= MAX_GROUP_MESSAGE,
        "invalid public handshake"
    );
    let message = MlsMessageIn::tls_deserialize_exact(wire)?.try_into_protocol_message()?;
    ensure!(
        group.ciphersuite() == super::CIPHERSUITE
            && group.version() == ProtocolVersion::Mls10
            && message.wire_format() == WireFormat::PublicMessage
            && message.content_type() == expected
            && message.group_id() == group.group_id()
            && message.epoch() == group.group_context().epoch(),
        "unexpected MLS handshake context"
    );
    Ok(message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removal {
    pub reference: Digest,
    pub leaf: u32,
}

/// Apply this to every persisted entry again before building a commit.
pub fn queued(item: &QueuedProposal) -> Result<Removal> {
    ensure!(
        item.sender() == &Sender::External(SenderExtensionIndex::new(0))
            && item.proposal_or_ref_type() == ProposalOrRefType::Reference,
        "unexpected proposal source"
    );
    let Proposal::Remove(remove) = item.proposal() else {
        bail!("only Remove may be queued")
    };
    let hash = item
        .proposal_reference_ref()
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("invalid reference length"))?;
    Ok(Removal {
        reference: Digest(hash),
        leaf: remove.removed().u32(),
    })
}

/// Both the public observer and member call this before storage. The
/// bytes must have been processed by OpenMLS against this exact group.
pub fn proposal(
    group: &PublicGroup,
    processed: ProcessedMessage,
) -> Result<(Removal, QueuedProposal)> {
    ensure!(
        processed.group_id() == group.group_id()
            && processed.epoch() == group.group_context().epoch()
            && processed.sender() == &Sender::External(SenderExtensionIndex::new(0))
            && processed.aad().is_empty(),
        "unexpected proposal context"
    );
    let ProcessedMessageContent::ProposalMessage(item) = processed.into_content() else {
        bail!("expected an external Remove")
    };
    let removal = queued(&item)?;
    ensure!(
        group.leaf(LeafNodeIndex::new(removal.leaf)).is_some(),
        "unoccupied Remove target"
    );
    Ok((removal, *item))
}

/// Compare references as returned by OpenMLS. It resolves references
/// before staging and keeps one queue entry for identical references.
/// Reject two *distinct* proposals for one leaf. This is the structural
/// check only. Membership, path identity, exact targets, operation,
/// revisions and backing are checked separately before acceptance.
pub fn resolved(stage: &StagedCommit, committer: LeafNodeIndex) -> Result<Vec<Removal>> {
    ensure!(
        stage.update_path_leaf_node().is_some(),
        "removal requires a fresh path"
    );
    let mut refs = HashMap::new();
    let mut leaves = HashSet::new();
    let mut result = Vec::new();
    for item in stage.queued_proposals() {
        let r = queued(item)?;
        if let Some(previous) = refs.insert(r.reference, r.leaf) {
            ensure!(previous == r.leaf, "inconsistent proposal reference");
            continue;
        }
        ensure!(
            r.leaf != committer.u32() && leaves.insert(r.leaf) && result.len() < MOST_REMOVALS,
            "invalid set of Remove targets"
        );
        result.push(r);
    }
    ensure!(!result.is_empty(), "empty removal");
    result.sort_unstable_by_key(|r| r.leaf);
    Ok(result)
}
