//! Stock OpenMLS must resolve a repeated reference identically at each
//! recipient. The public messages in this vector were signed once, outside
//! the application. In the fixture generator only, OpenMLS 0.9.2 appended
//! the sole Remove reference to its commit list twice before signing.
//! It computed the path, transcript and confirmation tag normally.
//! The production builder only emits distinct references.

use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair as Pair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use std::{cell::RefCell, convert::Infallible};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

// Recreate the synthetic initial member from test entropy. Fixture
// files contain public MLS messages only, never a client store.
struct Source(RefCell<StdRng>);
impl OpenMlsRand for Source {
    type Error = Infallible;
    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        let mut v = [0; N];
        self.0.borrow_mut().fill_bytes(&mut v);
        Ok(v)
    }
    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        let mut v = vec![0; len];
        self.0.borrow_mut().fill_bytes(&mut v);
        Ok(v)
    }
}

struct Provider {
    random: Source,
    crypto: RustCrypto,
    store: MemoryStorage,
}
impl Provider {
    fn new(seed: u64) -> Self {
        Self {
            random: Source(RefCell::new(StdRng::seed_from_u64(seed))),
            crypto: RustCrypto::default(),
            store: MemoryStorage::default(),
        }
    }
}
impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = Source;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage {
        &self.store
    }
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &Source {
        &self.random
    }
}

fn pair(seed: u64) -> Pair {
    let k = ed25519_dalek::SigningKey::generate(&mut StdRng::seed_from_u64(seed));
    Pair::from_raw(
        SUITE.signature_algorithm(),
        k.to_bytes().to_vec(),
        k.verifying_key().to_bytes().to_vec(),
    )
}
fn identity(who: &str, key: &Pair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(who.as_bytes().to_vec()).into(),
        signature_key: key.public().into(),
    }
}
fn create(p: &Provider) -> MlsGroup {
    let sender = identity("hermod hub example.org", &pair(4));
    let ext = Extension::ExternalSenders(vec![ExternalSender::new(
        sender.signature_key,
        sender.credential,
    )]);
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .lifetime(openmls::key_packages::Lifetime::init(1, 4102444800))
        .with_group_context_extensions(Extensions::single(ext).unwrap())
        .build();
    let k = pair(1);
    let mut group = MlsGroup::new_with_group_id(
        p,
        &k,
        &config,
        GroupId::random(p.rand()),
        identity("kim", &k),
    )
    .unwrap();
    group
        .commit_builder()
        .force_self_update(true)
        .load_psks(p.storage())
        .unwrap()
        .build(p.rand(), p.crypto(), &k, |_| true)
        .unwrap()
        .stage_commit(p)
        .unwrap();
    group.merge_pending_commit(p).unwrap();
    group
}
fn snapshot(g: &MlsGroup, p: &Provider) -> (VerifiableGroupInfo, RatchetTreeIn) {
    let info = g.export_group_info(p.crypto(), &pair(1), false).unwrap();
    let MlsMessageBodyIn::GroupInfo(info) =
        MlsMessageIn::tls_deserialize_exact(info.tls_serialize_detached().unwrap())
            .unwrap()
            .extract()
    else {
        panic!()
    };
    let tree = RatchetTreeIn::tls_deserialize_exact(
        g.export_ratchet_tree().tls_serialize_detached().unwrap(),
    )
    .unwrap();
    (info, tree)
}
fn msg(bytes: &[u8]) -> ProtocolMessage {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .try_into_protocol_message()
        .unwrap()
}

#[derive(serde::Deserialize)]
struct Transcript {
    first_join: String,
    second_join: String,
    proposal: String,
    commit: String,
    sender_tree: String,
}

fn member_stage(group: &mut MlsGroup, p: &Provider, wire: &[u8]) -> Box<StagedCommit> {
    let ProcessedMessageContent::StagedCommitMessage(stage) =
        group.process_message(p, msg(wire)).unwrap().into_content()
    else {
        panic!("expected commit")
    };
    stage
}

fn hub_stage(group: &PublicGroup, p: &Provider, wire: &[u8]) -> Box<StagedCommit> {
    let ProcessedMessageContent::StagedCommitMessage(stage) = group
        .process_message(p.crypto(), msg(wire))
        .unwrap()
        .into_content()
    else {
        panic!("expected public commit")
    };
    stage
}

fn check_removal(stage: &StagedCommit, proposal: &QueuedProposal) {
    let distinct = hermod_mls::intake::resolved(stage, LeafNodeIndex::new(2)).unwrap();
    assert_eq!(distinct.len(), 1);
    assert_eq!(distinct[0].leaf, 1);
    assert_eq!(
        distinct[0].reference.0.as_slice(),
        proposal.proposal_reference_ref().as_slice()
    );
    assert!(hermod_mls::intake::resolved(stage, LeafNodeIndex::new(1)).is_err());
    let mut resolved = stage.queued_proposals();
    let item = resolved.next().unwrap();
    assert!(resolved.next().is_none());
    assert_eq!(
        item.sender(),
        &Sender::External(SenderExtensionIndex::new(0))
    );
    assert_eq!(item.proposal_or_ref_type(), ProposalOrRefType::Reference);
    assert_eq!(
        item.proposal_reference_ref(),
        proposal.proposal_reference_ref()
    );
    let Proposal::Remove(remove) = item.proposal() else {
        panic!("expected Remove")
    };
    assert_eq!(remove.removed(), LeafNodeIndex::new(1));
    assert!(stage.update_path_leaf_node().is_some());
}

#[test]
fn repeated_remove_reference_has_one_effect_on_the_hub_member_and_offline_replay() {
    let transcript: Transcript =
        serde_json::from_str(include_str!("fixtures/repeated_remove.json")).unwrap();
    let decode = |s: &str| hermod_proto::from_b64(s).unwrap();
    let live = Provider::new(101);
    let replay = Provider::new(101);
    let observer = Provider::new(104);
    let mut kim = create(&live);
    let mut offline = create(&replay);
    let (info, tree) = snapshot(&kim, &live);
    let (mut hub, _) = PublicGroup::from_external(
        observer.crypto(),
        observer.storage(),
        tree,
        info,
        ProposalStore::new(),
    )
    .unwrap();
    for wire in [&transcript.first_join, &transcript.second_join].map(|s| decode(s)) {
        let stage = hub_stage(&hub, &observer, &wire);
        hub.merge_commit(observer.storage(), *stage).unwrap();
        for (member, provider) in [(&mut kim, &live), (&mut offline, &replay)] {
            let stage = member_stage(member, provider, &wire);
            member.merge_staged_commit(provider, *stage).unwrap();
        }
    }
    assert_eq!(hub.members().count(), 3);
    let base = offline.epoch();
    let id = offline.group_id().clone();
    drop(offline);
    let proposal = decode(&transcript.proposal);
    let commit = decode(&transcript.commit);
    use hermod_mls::intake;
    let wire = intake::handshake(&hub, &proposal, ContentType::Proposal).unwrap();
    assert!(intake::handshake(&hub, &proposal, ContentType::Commit).is_err());
    assert!(
        intake::handshake(
            &hub,
            &[proposal.as_slice(), &[0]].concat(),
            ContentType::Proposal
        )
        .is_err()
    );
    let processed = hub.process_message(observer.crypto(), wire).unwrap();
    let (_, q) = intake::proposal(&hub, processed).unwrap();
    // Guard the fixture itself with the library's TLS encoding of two
    // consecutive references. No inspection of private serialization fields.
    let reference = ProposalOrRef::Reference(Box::new(q.proposal_reference_ref().clone()));
    let twice = reference.tls_serialize_detached().unwrap().repeat(2);
    assert!(commit.windows(twice.len()).any(|b| b == twice));
    hub.add_proposal(observer.storage(), q.clone()).unwrap();
    let stage = hub_stage(&hub, &observer, &commit);
    check_removal(&stage, &q);
    hub.merge_commit(observer.storage(), *stage).unwrap();

    let apply = |member: &mut MlsGroup, p: &Provider| {
        let wire =
            intake::handshake(member.public_group(), &proposal, ContentType::Proposal).unwrap();
        let processed = member.process_message(p, wire).unwrap();
        let (_, item) = intake::proposal(member.public_group(), processed).unwrap();
        member.store_pending_proposal(p.storage(), item).unwrap();
        let stage = member_stage(member, p, &commit);
        check_removal(&stage, &q);
        member.merge_staged_commit(p, *stage).unwrap();
    };
    apply(&mut kim, &live);

    let mut returned = MlsGroup::load(replay.storage(), &id).unwrap().unwrap();
    let error = returned.process_message(&replay, msg(&commit)).unwrap_err();
    assert!(matches!(
        error,
        ProcessMessageError::InvalidCommit(StageCommitError::MissingProposal)
    ));
    assert_eq!(returned.epoch(), base);
    apply(&mut returned, &replay);

    let expected = decode(&transcript.sender_tree);
    assert_eq!(
        hub.export_ratchet_tree().tls_serialize_detached().unwrap(),
        expected
    );
    assert_eq!(hub.members().count(), 2);
    assert!(hub.leaf(LeafNodeIndex::new(1)).is_none());
    for member in [&kim, &returned] {
        assert_eq!(member.epoch(), hub.group_context().epoch());
        assert_eq!(member.epoch().as_u64(), base.as_u64() + 1);
        assert_eq!(
            member
                .export_ratchet_tree()
                .tls_serialize_detached()
                .unwrap(),
            expected
        );
        assert_eq!(
            member.epoch_authenticator().as_slice(),
            kim.epoch_authenticator().as_slice()
        );
    }
}
