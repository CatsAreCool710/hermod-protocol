//! Deliberately create MLS messages outside the production server graph.
//! All are signed with fresh test keys. A valid MLS object can still
//! violate the application's authorization rules.

use ed25519_dalek::{Signer as _, SigningKey};
use hermod_mls::{
    CIPHERSUITE as SUITE, intake,
    policy::{View, sender_extension},
};
use hermod_proto::{
    binding::{Account, Admission, Attempt, Group, Id, Membership, Operation},
    keylog::{KeyStatus, Proposer},
    keys::DeviceCert,
    proposed::{Authenticated, Content, Position},
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair as Pair;
use openmls_rust_crypto::{MemoryStorage, OpenMlsRustCrypto as P};

fn pair() -> Pair {
    Pair::new(SUITE.signature_algorithm()).unwrap()
}

struct TestMember {
    signer: Pair,
    credential: CredentialWithKey,
    place: Admission,
}

fn identity(group: &Group, n: u8) -> TestMember {
    let address = format!("member{n}@example.org");
    let device = format!("device_{n}");
    let signer = pair();
    let account_key = SigningKey::from_bytes(&[n + 20; 32]);
    let device_key = SigningKey::from_bytes(&[n + 40; 32]);
    let key = device_key.verifying_key().to_bytes();
    let account = Account {
        address: address.clone(),
        identity: account_key.verifying_key().to_bytes(),
        incarnation: Id::fresh(),
    };
    let cert = DeviceCert {
        signature: account_key
            .sign(&DeviceCert::signed_message(&address, &device, &key))
            .to_bytes()
            .to_vec(),
        address,
        device: device.clone(),
        key: key.to_vec(),
    };
    let m = Membership {
        identity_key: account.identity.to_vec(),
        cert,
        signature: device_key
            .sign(&Membership::signed_message(&group.room, signer.public()))
            .to_bytes()
            .to_vec(),
    };
    let credential = CredentialWithKey {
        credential: BasicCredential::new(serde_json::to_vec(&m).unwrap()).into(),
        signature_key: signer.public().into(),
    };
    let place = Admission {
        group: group.clone(),
        leaf: n.into(),
        admitted: Some(if n == 0 { 0 } else { u64::from(n) + 1 }),
        account,
        device,
        device_key: key,
        membership_key: signer.public().try_into().unwrap(),
    };
    TestMember {
        signer,
        credential,
        place,
    }
}

fn logged(pair: &Pair) -> Proposer {
    Proposer {
        domain: "example.org".into(),
        generation: 1,
        key: pair.public().try_into().unwrap(),
        at: 1,
        status: KeyStatus::Active,
    }
}

struct Room {
    p: P,
    member: TestMember,
    g: MlsGroup,
    hub: P,
    public: PublicGroup,
    external: Pair,
    key: Proposer,
    guest: P,
    guest_group: MlsGroup,
    second: TestMember,
    roster: Vec<Admission>,
    at: Position,
}
fn wire(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().unwrap()
}
fn stage(msg: ProcessedMessage) -> (Sender, Vec<u8>, Box<StagedCommit>) {
    let sender = msg.sender().clone();
    let aad = msg.aad().to_owned();
    let ProcessedMessageContent::StagedCommitMessage(c) = msg.into_content() else {
        panic!("expected commit")
    };
    (sender, aad, c)
}
fn snapshot(
    g: &MlsGroup,
    p: &P,
    k: &Pair,
) -> (
    openmls::messages::group_info::VerifiableGroupInfo,
    RatchetTreeIn,
) {
    let info = g.export_group_info(p.crypto(), k, false).unwrap();
    let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(wire(&info))
        .unwrap()
        .extract()
    else {
        panic!()
    };
    (
        info,
        RatchetTreeIn::tls_deserialize_exact(
            g.export_ratchet_tree().tls_serialize_detached().unwrap(),
        )
        .unwrap(),
    )
}
fn advance(g: &mut MlsGroup, p: &P, k: &Pair, add: Option<KeyPackage>) -> MlsMessageOut {
    g.commit_builder()
        .consume_proposal_store(true)
        .propose_adds(add)
        .force_self_update(true)
        .load_psks(p.storage())
        .unwrap()
        .build(p.rand(), p.crypto(), k, |_| true)
        .unwrap()
        .stage_commit(p)
        .unwrap()
        .into_commit()
}
fn join(g: &MlsGroup, p: &P, k: &Pair, client: &P, who: &TestMember) -> (MlsGroup, MlsMessageOut) {
    let (info, tree) = snapshot(g, p, k);
    let (group, result) = MlsGroup::external_commit_builder()
        .with_config(
            MlsGroupJoinConfig::builder()
                .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build(),
        )
        .with_ratchet_tree(tree)
        .build_group(client, info, who.credential.clone())
        .unwrap()
        .load_psks(client.storage())
        .unwrap()
        .build(client.rand(), client.crypto(), &who.signer, |_| true)
        .unwrap()
        .finalize(client)
        .unwrap();
    (group, result.into_commit())
}
fn room() -> Room {
    room_with_key(None)
}
fn room_with_key(installed: Option<Proposer>) -> Room {
    let p = P::default();
    let hub = P::default();
    let guest = P::default();
    let external = pair();
    let key = installed.unwrap_or_else(|| logged(&external));
    let room = hermod_proto::to_b64(&[3; 32]);
    let group = Group {
        group: [room.as_bytes(), b"\0", &[7; 16]].concat(),
        generation: 1,
        room,
    };
    let member = identity(&group, 0);
    let second = identity(&group, 1);
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .with_group_context_extensions(Extensions::single(sender_extension(&key)).unwrap())
        .build();
    let mut g = MlsGroup::new_with_group_id(
        &p,
        &member.signer,
        &config,
        GroupId::from_slice(&group.group),
        member.credential.clone(),
    )
    .unwrap();
    let (info, tree) = snapshot(&g, &p, &member.signer);
    let (mut public, _) = PublicGroup::from_external(
        hub.crypto(),
        hub.storage(),
        tree,
        info,
        ProposalStore::new(),
    )
    .unwrap();
    let mut at = Position {
        group: group.clone(),
        epoch: 0,
        revision: 1,
        control_revision: 1,
    };
    let attempt = Attempt {
        group,
        base: 0,
        revision: 1,
        control_revision: 1,
        operation: Operation::Create,
        attempt: Id::fresh(),
    };
    let data = Authenticated {
        attempt: attempt.clone(),
        content: Content::Create,
    };
    g.set_aad(data.encode(&at).unwrap());
    let start = advance(&mut g, &p, &member.signer, None);
    let roster = vec![member.place.clone(), second.place.clone()];
    let message = intake::handshake(&public, &wire(&start), ContentType::Commit).unwrap();
    let (sender, aad, staged) = stage(public.process_message(hub.crypto(), message).unwrap());
    let checked = View::check(&public, &at, Some(&key), &roster[..1]).unwrap();
    let result = checked
        .inspect(&sender, &member.place, &staged, Operation::Create, None)
        .unwrap();
    assert_eq!(result.authenticated(&aad, &attempt, None).unwrap(), data);
    let mut wrong = attempt.clone();
    wrong.revision += 1;
    assert!(result.authenticated(&aad, &wrong, None).is_err());
    public.merge_commit(hub.storage(), *staged).unwrap();
    g.merge_pending_commit(&p).unwrap();
    at.epoch += 1;
    let (guest_group, join) = join(&g, &p, &member.signer, &guest, &second);
    let message = intake::handshake(&public, &wire(&join), ContentType::Commit).unwrap();
    let (sender, _, staged) = stage(
        public
            .process_message(hub.crypto(), message.clone())
            .unwrap(),
    );
    let (_, _, on_member) = stage(g.process_message(&p, message).unwrap());
    for (before, after) in [(&public, &staged), (g.public_group(), &on_member)] {
        View::check(before, &at, Some(&key), &roster[..1])
            .unwrap()
            .inspect(&sender, &second.place, after, Operation::Join, None)
            .unwrap();
    }
    public.merge_commit(hub.storage(), *staged).unwrap();
    g.merge_staged_commit(&p, *on_member).unwrap();
    at.epoch += 1;
    assert_eq!(
        public.export_ratchet_tree(),
        guest_group.export_ratchet_tree()
    );
    Room {
        p,
        member,
        g,
        hub,
        public,
        external,
        key,
        guest,
        guest_group,
        second,
        roster,
        at,
    }
}

fn package(r: &Room) -> (KeyPackage, TestMember) {
    let extra = identity(&r.at.group, 2);
    let p = P::default();
    let kp = KeyPackage::builder()
        .build(SUITE, &p, &extra.signer, extra.credential.clone())
        .unwrap();
    (kp.key_package().clone(), extra)
}
fn external_add(r: &Room, key_package: KeyPackage) -> MlsMessageOut {
    ExternalProposal::new_add::<P>(
        key_package,
        r.g.group_id().clone(),
        r.g.epoch(),
        &r.external,
        SenderExtensionIndex::new(0),
    )
    .unwrap()
}

#[test]
fn hostile_hub_add_and_other_proposals_are_dropped_before_storage() {
    let mut r = room();
    let (kp, extra) = package(&r);
    let add = external_add(&r, kp.clone());
    let settings = ExternalProposal::new_group_context_extensions::<P>(
        Extensions::single(sender_extension(&logged(&pair()))).unwrap(),
        r.g.group_id().clone(),
        r.g.epoch(),
        &r.external,
        SenderExtensionIndex::new(0),
    )
    .unwrap();
    let newcomer =
        JoinProposal::new::<MemoryStorage>(kp, r.g.group_id().clone(), r.g.epoch(), &extra.signer)
            .unwrap();
    for proposal in [add, settings, newcomer] {
        let msg = intake::handshake(&r.public, &wire(&proposal), ContentType::Proposal).unwrap();
        let from_hub = r
            .public
            .process_message(r.hub.crypto(), msg.clone())
            .unwrap();
        assert!(intake::proposal(&r.public, from_hub).is_err());
        let on_member = r.g.process_message(&r.p, msg).unwrap();
        assert!(intake::proposal(r.g.public_group(), on_member).is_err());
        assert_eq!(r.g.pending_proposals().count(), 0);
        assert!(
            r.public
                .queued_proposals(r.hub.storage())
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn a_retiring_signer_cannot_add_or_sign_for_the_successor_context() {
    let mut old = room();
    old.key.status = KeyStatus::Retiring;
    let mut next = room();
    next.key.generation = old.key.generation + 1;
    assert!(old.key.can_restart_with(&next.key));
    let view = View::check(&old.public, &old.at, Some(&old.key), &old.roster).unwrap();
    assert!(view.target(&old.roster[1]).is_ok());
    let (kp, _) = package(&old);
    let add = external_add(&old, kp);
    let msg = intake::handshake(&old.public, &wire(&add), ContentType::Proposal).unwrap();
    let processed = old
        .public
        .process_message(old.hub.crypto(), msg.clone())
        .unwrap();
    assert!(intake::proposal(&old.public, processed).is_err());
    let processed = old.g.process_message(&old.p, msg).unwrap();
    assert!(intake::proposal(old.g.public_group(), processed).is_err());
    assert_eq!(old.g.pending_proposals().count(), 0);
    for status in [KeyStatus::Retired, KeyStatus::Revoked] {
        let stopped = Proposer {
            status,
            ..old.key.clone()
        };
        let view = View::check(&old.public, &old.at, Some(&stopped), &old.roster).unwrap();
        assert!(view.target(&old.roster[1]).is_err());
    }
    // The old signer knows the exact new id, epoch and leaf.
    assert!(View::check(&next.public, &next.at, Some(&old.key), &next.roster).is_err());
    let wrong = ExternalProposal::new_remove::<P>(
        LeafNodeIndex::new(next.roster[1].leaf),
        next.g.group_id().clone(),
        next.g.epoch(),
        &old.external,
        SenderExtensionIndex::new(0),
    )
    .unwrap();
    let msg = intake::handshake(&next.public, &wire(&wrong), ContentType::Proposal).unwrap();
    assert!(
        next.public
            .process_message(next.hub.crypto(), msg.clone())
            .is_err()
    );
    assert!(next.g.process_message(&next.p, msg).is_err());
    assert_eq!(next.g.pending_proposals().count(), 0);
    assert!(
        next.public
            .queued_proposals(next.hub.storage())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_inline_or_previously_stored_add_is_never_merged() {
    for by_ref in [true, false] {
        let mut r = room();
        let (kp, _) = package(&r);
        let inline = if by_ref {
            let add = external_add(&r, kp);
            let msg = intake::handshake(&r.public, &wire(&add), ContentType::Proposal).unwrap();
            // Simulate a poisoned queue at every endpoint, deliberately
            // bypassing intake in this integration test only.
            let ProcessedMessageContent::ProposalMessage(q) = r
                .public
                .process_message(r.hub.crypto(), msg.clone())
                .unwrap()
                .into_content()
            else {
                panic!()
            };
            assert!(intake::queued(&q).is_err());
            r.public.add_proposal(r.hub.storage(), *q.clone()).unwrap();
            r.g.store_pending_proposal(r.p.storage(), *q.clone())
                .unwrap();
            r.guest_group
                .store_pending_proposal(r.guest.storage(), *q)
                .unwrap();
            None
        } else {
            Some(kp)
        };
        let commit = advance(&mut r.g, &r.p, &r.member.signer, inline);
        let msg = intake::handshake(&r.public, &wire(&commit), ContentType::Commit).unwrap();
        let (sender, _, hub) = stage(
            r.public
                .process_message(r.hub.crypto(), msg.clone())
                .unwrap(),
        );
        let (_, _, receiver) = stage(r.guest_group.process_message(&r.guest, msg).unwrap());
        for (before, staged) in [
            (&r.public, hub.as_ref()),
            (r.guest_group.public_group(), receiver.as_ref()),
            (r.g.public_group(), r.g.pending_commit().unwrap()),
        ] {
            assert_eq!(staged.add_proposals().count(), 1);
            let proposal = staged.queued_proposals().next().unwrap();
            assert_eq!(
                proposal.proposal_or_ref_type(),
                if by_ref {
                    ProposalOrRefType::Reference
                } else {
                    ProposalOrRefType::Proposal
                }
            );
            let checked = View::check(before, &r.at, Some(&r.key), &r.roster).unwrap();
            for op in [
                Operation::Renew,
                Operation::Remove,
                Operation::Join,
                Operation::Create,
            ] {
                assert!(
                    checked
                        .inspect(&sender, &r.member.place, staged, op, None)
                        .is_err()
                );
            }
        }
        assert_eq!(
            r.public.export_ratchet_tree(),
            r.guest_group.export_ratchet_tree()
        );
        assert_eq!(r.guest_group.epoch(), r.g.epoch());
    }
}

#[test]
fn a_removal_is_checked_even_on_the_device_being_removed() {
    use hermod_proto::{
        proposed::{Backing, Cause, Departure, Evidence, Target},
        record::Signed,
    };
    let mut r = room();
    let leaving = &r.second.place;
    let sender = SenderExtensionIndex::new(0);
    let remove = ExternalProposal::new_remove::<P>(
        LeafNodeIndex::new(leaving.leaf),
        r.g.group_id().clone(),
        r.g.epoch(),
        &r.external,
        sender,
    )
    .unwrap();
    let msg = intake::handshake(&r.public, &wire(&remove), ContentType::Proposal).unwrap();
    let (item, q) = intake::proposal(
        &r.public,
        r.public
            .process_message(r.hub.crypto(), msg.clone())
            .unwrap(),
    )
    .unwrap();
    r.public.add_proposal(r.hub.storage(), q).unwrap();
    for (p, g) in [(&r.guest, &mut r.guest_group), (&r.p, &mut r.g)] {
        let processed = g.process_message(p, msg.clone()).unwrap();
        let (other, q) = intake::proposal(g.public_group(), processed).unwrap();
        assert_eq!(item, other);
        g.store_pending_proposal(p.storage(), q).unwrap();
    }
    let cause = Id::fresh();
    let departure = Signed::sign(
        &Departure {
            place: leaving.clone(),
            at: 1,
        },
        &SigningKey::from_bytes(&[41; 32]),
    )
    .unwrap();
    let batch = Backing {
        batch: Id::fresh(),
        targets: vec![Target {
            place: leaving.clone(),
            reference: item.reference,
            cause,
            overlaps: vec![],
        }],
        evidence: vec![Evidence {
            id: cause,
            source: Cause::Left { departure },
        }],
    };
    assert!(batch.evidence[0].source.covers_departure(leaving));
    let attempt = Attempt {
        group: r.at.group.clone(),
        base: r.at.epoch,
        revision: r.at.revision,
        control_revision: r.at.control_revision,
        attempt: Id::fresh(),
        operation: Operation::Remove,
    };
    let data = Authenticated {
        attempt: attempt.clone(),
        content: Content::Remove {
            backing: batch.clone(),
        },
    };
    r.g.set_aad(data.encode(&r.at).unwrap());
    let commit = advance(&mut r.g, &r.p, &r.member.signer, None);
    let message = intake::handshake(&r.public, &wire(&commit), ContentType::Commit).unwrap();
    let (by, aad, public) = stage(
        r.public
            .process_message(r.hub.crypto(), message.clone())
            .unwrap(),
    );
    let (on_device, device_aad, member) =
        stage(r.guest_group.process_message(&r.guest, message).unwrap());
    assert_eq!((on_device, device_aad), (by.clone(), aad.clone()));
    assert!(member.self_removed());
    for (before, after) in [
        (&r.public, public.as_ref()),
        (r.guest_group.public_group(), member.as_ref()),
        (r.g.public_group(), r.g.pending_commit().unwrap()),
    ] {
        let view = View::check(before, &r.at, Some(&r.key), &r.roster).unwrap();
        let change = view
            .inspect(&by, &r.member.place, after, Operation::Remove, None)
            .unwrap();
        assert_eq!(change.removals(), &[(item.reference, leaving)]);
        assert_eq!(
            change.authenticated(&aad, &attempt, Some(&batch)).unwrap(),
            data
        );
        let mut bad = batch.clone();
        bad.targets[0].place.admitted = Some(1);
        assert!(change.authenticated(&aad, &attempt, Some(&bad)).is_err());
        let false_data = Authenticated {
            attempt: attempt.clone(),
            content: Content::Remove {
                backing: bad.clone(),
            },
        };
        assert!(
            change
                .authenticated(&false_data.encode(&r.at).unwrap(), &attempt, Some(&bad))
                .is_err()
        );
        let mut bad = batch.clone();
        bad.batch = Id::fresh();
        assert!(change.authenticated(&aad, &attempt, Some(&bad)).is_err());
        assert!(
            view.inspect(&by, leaving, after, Operation::Remove, None)
                .is_err()
        );
        assert!(
            view.inspect(&by, &r.member.place, after, Operation::Renew, None)
                .is_err()
        );
    }
    r.public.merge_commit(r.hub.storage(), *public).unwrap();
    r.guest_group
        .merge_staged_commit(&r.guest, *member)
        .unwrap();
    r.g.merge_pending_commit(&r.p).unwrap();
    assert!(!r.guest_group.is_active());
    assert_eq!(r.public.export_ratchet_tree(), r.g.export_ratchet_tree());
}

#[test]
fn a_replacement_needs_the_original_device_credential_and_membership_signer() {
    let r = room();
    for same in [true, false] {
        let mut another = identity(&r.at.group, 1);
        another.place.account.incarnation = r.second.place.account.incarnation;
        let who = if same { &r.second } else { &another };
        let fresh = P::default();
        let (_, commit) = join(&r.g, &r.p, &r.member.signer, &fresh, who);
        let msg = intake::handshake(&r.public, &wire(&commit), ContentType::Commit).unwrap();
        let (sender, _, stage) = stage(r.public.process_message(r.hub.crypto(), msg).unwrap());
        let mut actor = who.place.clone();
        actor.admitted = Some(r.at.epoch + 1);
        actor.leaf = r.public.ext_commit_sender_index(&stage).unwrap().u32();
        let view = View::check(&r.public, &r.at, Some(&r.key), &r.roster).unwrap();
        assert_eq!(
            view.inspect(&sender, &actor, &stage, Operation::Join, None)
                .is_ok(),
            same
        );
        assert_eq!(stage.remove_proposals().count(), usize::from(same));
    }
}

#[test]
fn neither_an_invented_admission_nor_a_substituted_hub_can_select_a_target() {
    let r = room();
    let view = View::check(&r.public, &r.at, Some(&r.key), &r.roster).unwrap();
    assert_eq!(view.target(&r.second.place).unwrap().leaf(), 1);
    let mut old = r.second.place.clone();
    old.admitted = Some(0);
    assert!(view.target(&old).is_err());
    let mut forged = r.roster.clone();
    forged[1].device_key[0] ^= 1;
    assert!(View::check(&r.public, &r.at, Some(&r.key), &forged).is_err());
    assert!(View::check(&r.public, &r.at, Some(&logged(&pair())), &r.roster).is_err());
    assert!(View::check(&r.public, &r.at, None, &r.roster).is_err());
    assert!(View::check(&r.public, &r.at, Some(&r.key), &r.roster[..1]).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_persisted_installed_key_can_make_a_remove_for_this_leaf() {
    use hermod_mls::storage::Storage;
    use hermod_proposer::Proposer as SigningService;
    use sqlx::{Connection, SqliteConnection};

    let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    Storage::new(&mut conn).run_migrations().unwrap();
    let mut tx = conn.begin().await.unwrap();
    let key = SigningService::generate(&Storage::new(&mut tx)).unwrap();
    let public: [u8; 32] = key.public().try_into().unwrap();
    tx.commit().await.unwrap();
    let key = SigningService::load(&Storage::new(&mut conn), &public).unwrap();
    let r = room_with_key(Some(Proposer {
        domain: "example.org".into(),
        generation: 1,
        key: public,
        at: 1,
        status: KeyStatus::Active,
    }));
    let view = View::check(&r.public, &r.at, Some(&r.key), &r.roster).unwrap();
    let other = SigningService::generate(&Storage::new(&mut conn)).unwrap();
    assert!(other.remove(view.target(&r.roster[1]).unwrap()).is_err());
    let retained = Proposer {
        status: KeyStatus::Retiring,
        ..r.key.clone()
    };
    let old = View::check(&r.public, &r.at, Some(&retained), &r.roster).unwrap();
    assert!(key.remove(old.target(&r.roster[1]).unwrap()).is_ok());
    let moved = room_with_key(Some(Proposer {
        generation: 2,
        key: other.public().try_into().unwrap(),
        ..r.key.clone()
    }));
    let new = View::check(&moved.public, &moved.at, Some(&moved.key), &moved.roster).unwrap();
    assert!(key.remove(new.target(&moved.roster[1]).unwrap()).is_err());
    let bytes = key.remove(view.target(&r.roster[1]).unwrap()).unwrap();
    let msg = intake::handshake(&r.public, &bytes, ContentType::Proposal).unwrap();
    let processed = r.public.process_message(r.hub.crypto(), msg).unwrap();
    let (remove, _) = intake::proposal(&r.public, processed).unwrap();
    assert_eq!(remove.leaf, 1);
    key.retire(&Storage::new(&mut conn)).unwrap();
    assert!(SigningService::load(&Storage::new(&mut conn), &public).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_start_adoption_and_pending_references_share_one_transaction() {
    use hermod_mls::{
        observer::{Current, Observer, Submission, head},
        storage::{Provider, Storage},
    };
    use hermod_proto::{binding::Channel, record::Signed};
    use openmls_rust_crypto::RustCrypto;
    use sqlx::{Connection, SqliteConnection};
    let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    Storage::new(&mut conn).run_migrations().unwrap();
    sqlx::query("CREATE TABLE accepted (generation INTEGER PRIMARY KEY)")
        .execute(&mut conn)
        .await
        .unwrap();
    let crypto = RustCrypto::default();
    for adopt in [false, true] {
        let p = P::default();
        let external = pair();
        let key = logged(&external);
        let room = hermod_proto::to_b64(&[8; 32]);
        let group = Group {
            group: [room.as_bytes(), b"\0", &[u8::from(adopt); 16]].concat(),
            generation: 1,
            room,
        };
        let member = identity(&group, 0);
        let mut cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY);
        if !adopt {
            cfg = cfg
                .with_group_context_extensions(Extensions::single(sender_extension(&key)).unwrap());
        }
        let mut g = MlsGroup::new_with_group_id(
            &p,
            &member.signer,
            &cfg.build(),
            GroupId::from_slice(&group.group),
            member.credential.clone(),
        )
        .unwrap();
        if adopt {
            advance(&mut g, &p, &member.signer, None);
            g.merge_pending_commit(&p).unwrap();
        }
        let channel = Channel {
            host: key.domain.clone(),
            creation: Id::fresh(),
            origin_hash: [9; 32],
        };
        let at = Position {
            group,
            epoch: g.epoch().as_u64(),
            revision: 1,
            control_revision: 2,
        };
        let attempt = Attempt {
            group: at.group.clone(),
            base: at.epoch,
            revision: at.revision,
            control_revision: at.control_revision,
            attempt: Id::fresh(),
            operation: if adopt {
                Operation::Adopt
            } else {
                Operation::Create
            },
        };
        let data = Authenticated {
            attempt: attempt.clone(),
            content: if adopt {
                Content::Adopt
            } else {
                Content::Create
            },
        };
        let info = wire(
            &g.export_group_info(p.crypto(), &member.signer, false)
                .unwrap(),
        );
        let tree = g.export_ratchet_tree().tls_serialize_detached().unwrap();
        g.set_aad(data.encode(&at).unwrap());
        let mut builder = g.commit_builder().force_self_update(true);
        if adopt {
            builder = builder
                .propose_group_context_extensions(
                    Extensions::single(sender_extension(&key)).unwrap(),
                )
                .unwrap();
        }
        let commit = wire(
            &builder
                .load_psks(p.storage())
                .unwrap()
                .build(p.rand(), p.crypto(), &member.signer, |_| true)
                .unwrap()
                .stage_commit(&p)
                .unwrap()
                .into_commit(),
        );
        let expected = head(
            &channel,
            None,
            &attempt,
            &member.place,
            g.pending_commit().unwrap().group_context(),
            &commit,
            None,
        )
        .unwrap();
        let signed = Signed::sign(&expected, &SigningKey::from_bytes(&[40; 32])).unwrap();
        let occupied = [member.place.clone()];
        let starting = Current {
            at: &at,
            occupied: &occupied,
            installed: (!adopt).then_some(&key),
        };
        let submission = Submission {
            channel: &channel,
            attempt: &attempt,
            actor: &member.place,
            head: &signed,
            prior: None,
            next_key: adopt.then_some(&key),
            batch: None,
            wire: &commit,
        };
        let next = Position {
            epoch: at.epoch + 1,
            ..at.clone()
        };
        let accepted = Current {
            at: &next,
            installed: Some(&key),
            occupied: &occupied,
        };
        let bad = Signed::sign(&expected, &SigningKey::from_bytes(&[41; 32])).unwrap();
        let mut tx = conn.begin().await.unwrap();
        assert!(
            Observer::start(
                &Provider::new(&mut tx, &crypto),
                &starting,
                &info,
                &tree,
                &Submission {
                    head: &bad,
                    ..submission
                }
            )
            .is_err()
        );
        tx.rollback().await.unwrap();
        assert!(
            PublicGroup::load(&Storage::new(&mut conn), g.group_id())
                .unwrap()
                .is_none()
        );
        for rollback in [true, false] {
            let mut tx = conn.begin().await.unwrap();
            assert_eq!(
                Observer::start(
                    &Provider::new(&mut tx, &crypto),
                    &starting,
                    &info,
                    &tree,
                    &submission
                )
                .unwrap(),
                data
            );
            sqlx::query("INSERT INTO accepted VALUES (?)")
                .bind(i64::from(adopt))
                .execute(&mut *tx)
                .await
                .unwrap();
            if rollback {
                tx.rollback().await.unwrap();
                assert!(Observer::load(&Storage::new(&mut conn), &accepted).is_err());
                let row: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM accepted WHERE generation=?")
                        .bind(i64::from(adopt))
                        .fetch_one(&mut conn)
                        .await
                        .unwrap();
                assert_eq!(row, 0);
            } else {
                tx.commit().await.unwrap();
            }
        }
        g.merge_pending_commit(&p).unwrap();
        let proposal = wire(
            &ExternalProposal::new_remove::<P>(
                g.own_leaf_index(),
                g.group_id().clone(),
                g.epoch(),
                &external,
                SenderExtensionIndex::new(0),
            )
            .unwrap(),
        );
        let remove = {
            let mut tx = conn.begin().await.unwrap();
            let provider = Provider::new(&mut tx, &crypto);
            let mut observer = Observer::load(provider.storage(), &accepted).unwrap();
            assert_eq!(
                observer.tree().unwrap(),
                g.export_ratchet_tree().tls_serialize_detached().unwrap()
            );
            let one = observer
                .queue(&provider, &proposal, &member.place, &accepted)
                .unwrap();
            assert_eq!(
                observer
                    .queue(&provider, &proposal, &member.place, &accepted)
                    .unwrap(),
                one
            );
            tx.commit().await.unwrap();
            one
        };
        let mut tx = conn.begin().await.unwrap();
        let s = Storage::new(&mut tx);
        let mut observer = Observer::load(&s, &accepted).unwrap();
        assert!(observer.cancel(&s, remove.reference).unwrap());
        assert!(!observer.cancel(&s, remove.reference).unwrap());
        tx.rollback().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        let s = Storage::new(&mut tx);
        assert_eq!(
            PublicGroup::load(&s, g.group_id())
                .unwrap()
                .unwrap()
                .queued_proposals(&s)
                .unwrap()
                .len(),
            1
        );
        Observer::retire(&s, &at.group).unwrap();
        assert!(PublicGroup::load(&s, g.group_id()).unwrap().is_none());
        assert!(g.public_group().queued_proposals(&s).unwrap().is_empty());
        tx.commit().await.unwrap();
    }
}
