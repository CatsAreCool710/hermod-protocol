//! Build pre-cutover data with stock OpenMLS. Bulk KeyPackages are
//! only used to make a large tree without thousands of live devices.
use super::*;
use crate::{CIPHERSUITE, group_config, set_current_group};
use hermod_proto::{MAX_GROUP_MESSAGE, MAX_TREE, wire::Adoption};
use openmls::prelude::{GroupId, KeyPackage, MlsGroup, OpenMlsProvider, tls_codec::Serialize as _};

async fn adopt(kim: &mut Device, other: &Device, members: usize) -> Hub {
    let maker = account(kim);
    let guest = account(other);
    let binding = kim.fresh_group(&lobby(), 1).unwrap();
    let id = GroupId::from_slice(&binding.group);
    let first = kim.enroll(&maker, &binding).unwrap();
    let provider = Provider::new(&mut kim.conn, &kim.crypto);
    first.signer.store(provider.storage()).unwrap();
    let mut mls = MlsGroup::new_with_group_id(
        &provider,
        &first.signer,
        &group_config().build(),
        id.clone(),
        first.credential.clone(),
    )
    .unwrap();
    let tmp = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let packages = (1..members)
        .map(|_| {
            let e = other.enroll(&guest, &binding).unwrap();
            KeyPackage::builder()
                .build(CIPHERSUITE, &tmp, &e.signer, e.credential)
                .unwrap()
                .key_package()
                .clone()
        })
        .collect::<Vec<_>>();
    if !packages.is_empty() {
        mls.add_members(&provider, &first.signer, &packages)
            .unwrap();
        mls.merge_pending_commit(&provider).unwrap();
    }
    let epoch = mls.epoch().as_u64();
    if members >= 600 {
        let whole = mls
            .export_group_info(provider.crypto(), &first.signer, true)
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        assert!(whole.len() > MAX_GROUP_MESSAGE);
    }
    let tree = mls.export_ratchet_tree().tls_serialize_detached().unwrap();
    set_current_group(&mut kim.conn, &room(), &id).unwrap();
    let now = kim.now();
    let mut frozen = Adoption {
        room: room(),
        generation: 1,
        epoch,
        cutover: now,
        opened: None,
    };
    let mut stale = frozen.clone();
    stale.epoch += 1;
    let pending = hermod_proto::binding::Pending::issue(
        "example.org".into(),
        "example.org".into(),
        maker.clone(),
        room(),
        Id::fresh(),
        now,
    )
    .unwrap();
    let list = kim.secret().unwrap().sign_device_list(
        &maker.address,
        1,
        vec![hermod_proto::keys::DeviceEntry {
            device: kim.id().into(),
            key: kim.device_key(),
        }],
    );
    let ch = pending.challenge().clone();
    assert!(
        first
            .proof(kim, "example.org", &ch, &list)
            .unwrap()
            .binding
            .opening
            .is_none()
    );
    let proof = kim
        .adoption_proof(&stale, "example.org", &ch, &list)
        .unwrap();
    let claim = proof.binding.opening.as_ref().unwrap();
    assert!(claim.matches(&stale));
    assert!(!claim.matches(&frozen));
    assert_eq!(claim.epoch, epoch);
    assert_eq!(claim.group, binding);
    assert_eq!(
        proof.binding.membership_key.as_slice(),
        first.signer.public()
    );
    assert!(pending.accept(proof, &list, now).is_some());
    assert!(kim.adoption_members(&stale).is_err());
    let lookups = kim.adoption_members(&frozen).unwrap();
    assert_eq!(lookups.len(), members.min(2));
    let own = lookups.iter().find(|q| q.matches(&maker)).unwrap();
    assert_eq!(own.home(), Some("example.org"));
    assert!(!own.matches(&guest));
    let mut swapped = own.clone();
    swapped.room = hermod_proto::to_b64(&[93; 32]);
    assert_ne!(swapped.reference(), own.reference());
    assert!(swapped.home().is_none());
    let mut changed = own.clone();
    changed.membership_key[0] ^= 1;
    assert!(changed.home().is_none());
    assert_ne!(changed.reference(), own.reference());
    assert!(!format!("{own:?}").contains(&maker.address));
    if members > 1 {
        assert!(lookups.iter().any(|q| q.matches(&guest)));
    }
    let resolve = |m: &crate::Member| {
        Some(if m.address == maker.address {
            maker.clone()
        } else {
            guest.clone()
        })
    };
    assert!(kim.candidate(&frozen, |_| None).is_err());
    let candidate = kim.candidate(&stale, resolve).unwrap();
    assert_eq!(candidate.epoch, epoch);
    let at = Position {
        group: binding,
        epoch,
        revision: 1,
        control_revision: 1,
    };
    let mut hub = Hub::empty(at, candidate.occupied).await;
    let base = Base {
        installed: None,
        ..hub.base()
    };
    assert!(stale.admit_open(now));
    assert!(
        kim.adopt(&lobby(), &stale, &base, &candidate.actor, &hub.key)
            .is_err()
    );
    assert!(
        kim.adopt(&lobby(), &frozen, &base, &candidate.actor, &hub.key)
            .is_err()
    );
    assert!(frozen.admit_open(now));
    let draft = kim
        .adopt(&lobby(), &frozen, &base, &candidate.actor, &hub.key)
        .unwrap();
    assert_eq!(draft.object(Object::PublicTree).unwrap(), tree);
    let info = draft.object(Object::InitialInfo).unwrap();
    let inspect = |tree: &[u8]| hermod_mls::observer::Predecessor::verify(&hub.at, info, tree);
    assert!(inspect(&tree[1..]).is_err());
    let prior = inspect(&tree).unwrap();
    assert!(prior.admissions(|_, _| None).is_err());
    assert!(prior.admissions(|_, _| Some(guest.clone())).is_err());
    let verified = prior
        .admissions(|address, key| {
            [maker.clone(), guest.clone()]
                .into_iter()
                .find(|a| a.address == address && a.identity == key)
        })
        .unwrap();
    assert_eq!(verified, hub.roster);
    assert!(verified.iter().all(|a| a.admitted.is_none()));
    assert!(tree.len() <= MAX_TREE);
    assert_eq!(draft.object(Object::SealedInfo).unwrap().len(), 4096 + 40);
    assert!(!kim.is_ready(&room()));
    hub.accept(kim, &draft, None);
    assert_eq!(hub.roster.len(), members);
    assert_eq!(hub.at.epoch, epoch + 1);
    assert!(!kim.is_ready(&room()));
    assert!(kim.candidate(&frozen, resolve).is_err());
    assert!(
        kim.adoption_proof(&stale, "example.org", &ch, &list)
            .is_err()
    );
    hub
}

async fn large(members: usize) {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let other = accounts.device("sam@example.org").await;
    let mut hub = adopt(&mut kim, &other, members).await;
    let mut bo = accounts.device("bo@example.org").await;
    let e = bo.enroll(&account(&bo), &hub.at.group).unwrap();
    let at = std::time::Instant::now();
    let join = hub.join(&mut bo, &e).unwrap();
    let joined = at.elapsed();
    assert!(join.object(Object::Commit).unwrap().len() <= MAX_GROUP_MESSAGE);
    assert!(join.object(Object::SealedJoin).unwrap().len() <= MAX_GROUP_MESSAGE);
    assert_eq!(join.object(Object::SealedInfo).unwrap().len(), 4096 + 40);
    assert!(join.object(Object::PublicTree).is_none());
    let at = std::time::Instant::now();
    kim.receive_change(
        &lobby(),
        &hub.base(),
        &delivery(&join, &[]),
        |_, _| unreachable!(),
    )
    .unwrap();
    let applied = at.elapsed();
    hub.accept(&mut bo, &join, None);
    for member in [&mut bo, &mut kim] {
        assert_eq!(member.members(&room()).len(), members + 1);
        let public = member
            .group(&room())
            .unwrap()
            .mls
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        assert_eq!(public, hub.tree);
    }
    eprintln!(
        "{members} members, {} public tree bytes, joined in {joined:?}, applied in {applied:?}",
        hub.tree.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_group_is_joined_with_its_tree_apart() {
    large(600).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement: run on its own, with --release"]
async fn a_group_of_two_thousand() {
    large(2000).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remote_admission_selects_its_own_home_before_adoption() {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let other = accounts.device("sam@example.net").await;
    let hub = adopt(&mut kim, &other, 2).await;
    assert!(hub.roster.iter().any(|m| m.account.at_home("example.net")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_occupied_epoch_is_adopted_in_place() {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let other = accounts.device("sam@example.org").await;
    let hub = adopt(&mut kim, &other, 1).await;
    assert_eq!(hub.at.epoch, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commit_takes_out_at_most_64_places() {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let other = accounts.device("sam@example.org").await;
    let mut hub = adopt(&mut kim, &other, 66).await;
    let list = accounts
        .secret(other.address())
        .sign_device_list(other.address(), 2, vec![]);
    let cause = Evidence {
        id: Id::fresh(),
        source: Cause::Delisted {
            account: hub.roster[1].account.clone(),
            list: list.clone(),
        },
    };
    let (issuer, key, mut state) = announcement(&hub.base());
    state.held = true;
    state.available.push(cause.clone());
    for i in 1..hub.roster.len() {
        let admission = hub.roster[i].clone();
        let mut item = hub.leave(&admission);
        item.target.cause = cause.id;
        state.proposals.push(item);
    }
    assert!(state.ready_batch().is_none());
    assert!(
        kim.synchronize(
            &hub.base(),
            &origin(&key),
            &Signed::sign(&state, &issuer).unwrap(),
            |_, _| false
        )
        .is_err()
    );
    let last = state.proposals.pop().unwrap();
    let now = Current {
        at: &hub.at,
        installed: Some(&hub.key),
        occupied: &hub.roster,
    };
    let store = Storage::new(&mut hub.db);
    let mut observer = Observer::load(&store, &now).unwrap();
    assert!(observer.cancel(&store, last.target.reference).unwrap());
    state.deferred.push(last.target);
    state.remaining = 1;
    let base = hub.base();
    kim.synchronize(
        &base,
        &origin(&key),
        &Signed::sign(&state, &issuer).unwrap(),
        |_, _| false,
    )
    .unwrap();
    let draft = kim
        .carry_batch(&lobby(), &base, &hub.roster[0], true, |p, e| {
            e.source.covers_delisting(p, &list)
        })
        .unwrap();
    let batch = state.ready_batch().unwrap();
    assert_eq!(batch.targets.len(), 64);
    assert_eq!(batch.evidence.len(), 1);
    hub.accept(&mut kim, &draft, Some(&batch));
    assert_eq!(hub.roster.len(), 2);
    assert_closed(&mut kim);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranded_pre_cutover_signer_needs_an_authenticated_successor() {
    use crate::{block, set};
    let mut accounts = Accounts::default();
    // VACUUM INTO inherits SQLITE_OPEN_MEMORY from an in-memory
    // connection. Exercise the actual durable key store at both ends.
    let temp = tempfile::tempdir().unwrap();
    let mut kim = accounts
        .open(Some(&temp.path().join("original.db")), "kim@example.org")
        .await;
    let maker = account(&kim);
    let binding = kim.fresh_group(&lobby(), 1).unwrap();
    let id = GroupId::from_slice(&binding.group);
    let first = kim.enroll(&maker, &binding).unwrap();
    let provider = Provider::new(&mut kim.conn, &kim.crypto);
    first.signer.store(provider.storage()).unwrap();
    MlsGroup::new_with_group_id(
        &provider,
        &first.signer,
        &group_config().build(),
        id.clone(),
        first.credential.clone(),
    )
    .unwrap();
    let path = temp.path().join("interrupted.db");
    sqlx::query("VACUUM INTO ?")
        .bind(path.to_str().unwrap())
        .execute(&mut kim.conn)
        .await
        .unwrap();
    set_current_group(&mut kim.conn, &room(), &id).unwrap();
    let now = kim.now();
    let frozen = Adoption {
        room: room(),
        generation: 1,
        epoch: 0,
        cutover: now,
        opened: Some(now),
    };
    let c = kim.candidate(&frozen, |_| Some(maker.clone())).unwrap();
    let mut hub = Hub::empty(
        Position {
            group: binding,
            epoch: 0,
            revision: 1,
            control_revision: 1,
        },
        c.occupied,
    )
    .await;
    let draft = kim
        .adopt(
            &lobby(),
            &frozen,
            &Base {
                installed: None,
                ..hub.base()
            },
            &c.actor,
            &hub.key,
        )
        .unwrap();
    hub.accept(&mut kim, &draft, None);

    // The same local device after reopening its interrupted old key store.
    assert!(path.is_file());
    let mut stranded = accounts.open(Some(&path), "kim@example.org").await;
    assert_eq!(stranded.id, kim.id);
    assert_eq!(stranded.device_key(), kim.device_key());
    assert!(
        MlsGroup::load(&Storage::new(&mut stranded.conn), &id)
            .unwrap()
            .is_some()
    );
    let pending = format!("pending:{}", room());
    block(set(
        &mut stranded.conn,
        &pending,
        &base16ct::lower::encode_string(id.as_slice()),
    ))
    .unwrap();
    assert!(stranded.is_waiting(&room()));
    assert!(
        stranded
            .candidate(&frozen, |_| Some(maker.clone()))
            .is_err()
    );
    stranded.forget(&room());
    assert!(stranded.is_waiting(&room()));
    assert!(
        stranded
            .reconcile_cutover(
                &lobby(),
                &hub.base(),
                Snapshot {
                    info: &[],
                    tree: &hub.tree
                }
            )
            .is_err()
    );
    assert!(stranded.is_waiting(&room()));
    let place = stranded
        .reconcile_cutover(
            &lobby(),
            &hub.base(),
            Snapshot {
                info: &hub.info,
                tree: &hub.tree,
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(place, c.actor);
    assert!(!stranded.is_waiting(&room()));
    assert_eq!(stranded.epoch(&room()), None);
    assert_closed(&mut stranded);
    let e = stranded.retained(&place).unwrap();
    let retry = hub.join(&mut stranded, &e).unwrap();
    hub.accept(&mut stranded, &retry, None);
    assert_eq!(hub.roster.len(), 1);
    assert_eq!(hub.roster[0].membership_key, place.membership_key);
    stranded.close().await.unwrap();
    kim.close().await.unwrap();
}
