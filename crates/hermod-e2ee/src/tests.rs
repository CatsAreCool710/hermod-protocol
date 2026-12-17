//! Several devices and a stand-in for the server's ordering.

use std::collections::HashMap;

use super::*;

fn lobby() -> RoomKey {
    RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local)
}

/// What the server keeps for a room, and the order it accepts things in.
/// It only ever sees sealed bytes.
#[derive(Default)]
struct Server {
    epoch: Option<u64>,
    group_info: Vec<u8>,
    tree: Vec<u8>,
    log: Vec<(u64, Vec<u8>)>,
}

impl Server {
    fn create(&mut self, started: Started) -> bool {
        if self.epoch.is_some() {
            return false;
        }
        self.epoch = Some(0);
        self.group_info = started.group_info;
        self.tree = started.tree;
        true
    }

    /// Accepts the first commit for the current epoch. Returns the new epoch.
    fn commit(&mut self, c: &Commit) -> Option<u64> {
        if self.epoch != Some(c.epoch) {
            return None;
        }
        self.log.push((c.epoch, c.commit.clone()));
        self.group_info = c.group_info.clone();
        self.tree = c.tree.clone();
        self.epoch = Some(c.epoch + 1);
        self.epoch
    }

    /// Brings a device up to date, as fetching from the server does.
    fn catch_up(&self, device: &mut Device) {
        let from = device.epoch(&lobby().id()).unwrap();
        for (epoch, commit) in self.log.iter().filter(|(e, _)| *e >= from) {
            assert_eq!(
                device.apply(&lobby(), *epoch, commit).unwrap(),
                Applied::Merged,
                "epoch {epoch}"
            );
        }
    }
}

/// Account secrets by address, so devices of one account share theirs.
#[derive(Default)]
struct Accounts(HashMap<String, AccountSecret>);

impl Accounts {
    fn secret(&mut self, address: &str) -> AccountSecret {
        self.0
            .entry(address.to_lowercase())
            .or_insert_with(AccountSecret::generate)
            .clone()
    }

    async fn device(&mut self, address: &str) -> Device {
        self.open(None, address).await
    }

    async fn open(&mut self, path: Option<&Path>, address: &str) -> Device {
        let mut device = Device::open(path).await.unwrap();
        device.bind(address).await.unwrap();
        device.set_secret(self.secret(address)).await.unwrap();
        device
    }

    /// What an app would keep: devices whose identity key is the one it
    /// knows for their address.
    fn keep<'a>(&'a mut self) -> impl Fn(&Member) -> bool + 'a {
        let known: HashMap<String, Vec<u8>> = self
            .0
            .iter()
            .map(|(a, s)| (a.clone(), s.identity_key()))
            .collect();
        move |m: &Member| known.get(&m.address) == Some(&m.identity_key)
    }
}

/// The SFrame key id inside a wrapped frame.
fn inner_key_id(wrap: &[u8], frame: &[u8]) -> u64 {
    let inner = unwrap_frame(wrap, frame).unwrap();
    EncryptedFrame::try_new(&inner[..])
        .unwrap()
        .header()
        .key_id()
}

fn room() -> String {
    lobby().id()
}

/// `device` joins and the server accepts it.
fn join(server: &mut Server, device: &mut Device) -> Commit {
    let c = device
        .join(
            &lobby(),
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            &[],
        )
        .unwrap();
    let epoch = server.commit(&c).expect("accepted");
    device.accepted(&room(), epoch).unwrap();
    c
}

/// A GroupInfo for group `group` of the lobby that `maker` makes alone,
/// `updates` epochs on, with a credential vouching for `credential_room`,
/// sealed with the lobby's key as anyone who knows it can. Returns its
/// epoch, the sealed GroupInfo and the sealed ratchet tree.
fn forged_info(
    maker: &mut Device,
    group: GroupId,
    credential_room: &str,
    updates: usize,
) -> (u64, Vec<u8>, Vec<u8>) {
    let (signer, credential) = maker.new_signer(credential_room).unwrap();
    let provider = Provider::new(&mut maker.conn, &maker.crypto);
    let mut mls =
        MlsGroup::new_with_group_id(&provider, &signer, &create_config(), group, credential)
            .unwrap();
    for _ in 0..updates {
        mls.commit_builder()
            .force_self_update(true)
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.rand(), provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        mls.merge_pending_commit(&provider).unwrap();
    }
    let info = mls
        .export_group_info(provider.crypto(), &signer, false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let tree = mls.export_ratchet_tree().tls_serialize_detached().unwrap();
    let epoch = mls.epoch().as_u64();
    (
        epoch,
        lobby().wrap_info(epoch, &info),
        lobby().wrap_tree(epoch, &tree),
    )
}

fn hears(from: &mut Device, to: &mut Device) {
    let frame = from.encrypt(&room(), b"opus frame").unwrap();
    assert_ne!(&frame[..], b"opus frame");
    let opened = to.decrypt(&room(), &frame, |_| true).unwrap();
    assert_eq!(opened.payload, b"opus frame");
    assert_eq!(
        opened.sender.map(|s| format!("{}#{}", s.address, s.device)),
        Some(from.identity()),
        "the sender is known"
    );
}

async fn started(accounts: &mut Accounts, server: &mut Server, address: &str) -> Device {
    let mut first = accounts.device(address).await;
    assert!(server.create(first.create(&lobby()).unwrap()));
    first.accepted(&room(), 0).unwrap();
    first
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_join_and_hear_each_other() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = accounts.device("kim@example.org").await;
    assert!(kim.identity().starts_with("kim@example.org#"));
    assert!(server.create(kim.create(&lobby()).unwrap()));
    assert!(!kim.is_ready(&room()), "not before the server agrees");
    kim.accepted(&room(), 0).unwrap();
    assert!(kim.is_ready(&room()));

    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    let members = kim.members(&room());
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m.address == "bo@example.org"
        && m.identity_key == accounts.secret("bo@example.org").identity_key()));

    // What the server keeps names nobody.
    assert!(!String::from_utf8_lossy(&server.group_info).contains("example.org"));
    assert!(
        !server
            .log
            .iter()
            .any(|(_, c)| String::from_utf8_lossy(c).contains("example.org"))
    );

    // A device that is not in the group hears nothing.
    let mut eve = accounts.device("eve@example.org").await;
    let frame = kim.encrypt(&room(), b"secret").unwrap();
    assert!(eve.decrypt(&room(), &frame, |_| true).is_err());
    // And without the room key, nothing the server keeps opens.
    let other = RoomKey::random();
    assert!(
        eve.join(
            &other,
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            &[]
        )
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_needs_its_account_secret_to_join() {
    let mut accounts = Accounts::default();
    let mut server = Server::default();
    let _kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut unlinked = Device::open(None).await.unwrap();
    unlinked.bind("bo@example.org").await.unwrap();
    assert!(unlinked.cert().is_none());
    let err = unlinked
        .join(
            &lobby(),
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            &[],
        )
        .unwrap_err();
    assert!(err.to_string().contains("not linked"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_orders_commits_and_losers_catch_up() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;

    // Two devices join from the same GroupInfo; the second is turned away.
    let mut bo = accounts.device("bo@example.org").await;
    let mut sam = accounts.device("sam@example.org").await;
    let bo_join = bo
        .join(
            &lobby(),
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            &[],
        )
        .unwrap();
    let sam_join = sam
        .join(
            &lobby(),
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            &[],
        )
        .unwrap();
    bo.accepted(&room(), server.commit(&bo_join).unwrap())
        .unwrap();
    assert_eq!(server.commit(&sam_join), None);
    sam.rejected(&room());
    assert_eq!(sam.epoch(&room()), None, "the join that lost is forgotten");

    // Sam tries again from the new GroupInfo.
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    assert_eq!(kim.epoch(&room()), Some(2));
    hears(&mut sam, &mut kim);
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut sam);

    // A commit from too far ahead says to catch up first.
    let mut late = accounts.device("kim@example.org").await;
    let first = join(&mut server, &mut late);
    let mut ahead = accounts.device("bo@example.org").await;
    let second = join(&mut server, &mut ahead);
    assert_eq!(
        kim.apply(&lobby(), second.epoch, &second.commit).unwrap(),
        Applied::Behind
    );
    assert_eq!(
        kim.apply(&lobby(), first.epoch, &first.commit).unwrap(),
        Applied::Merged
    );
    assert_eq!(
        kim.apply(&lobby(), first.epoch, &first.commit).unwrap(),
        Applied::Stale
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_that_should_go_are_taken_out() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);

    // Sam's device should go (say it logged out for good); Kim notices.
    let sam_device = sam.id().to_string();
    let keep = |m: &Member| m.device != sam_device;
    assert_eq!(bo.tidy(&lobby(), &|_| true).unwrap(), None, "nothing to do");
    let removal = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    assert!(kim.is_waiting(&room()));
    // Bo noticed too, but Kim's commit got there first.
    let also = bo.tidy(&lobby(), &keep).unwrap().expect("a commit");
    let epoch = server.commit(&removal).unwrap();
    assert_eq!(server.commit(&also), None);
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    bo.rejected(&room()); // arrives after; harmless
    assert_eq!(
        sam.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Removed
    );
    assert_eq!(sam.epoch(&room()), None);
    assert_eq!(kim.members(&room()).len(), 2);

    // Sam's old key no longer opens anything, and the others still hear each other.
    hears(&mut kim, &mut bo);
    let frame = kim.encrypt(&room(), b"after").unwrap();
    assert!(sam.decrypt(&room(), &frame, |_| true).is_err());

    // The GroupInfo from a removal still lets someone join.
    let mut back = accounts.device("sam@example.org").await;
    join(&mut server, &mut back);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut back);
}

/// The server answers a device's changes in the order they came, and
/// passes others' changes on as it takes them, so one that beat a change
/// of this device's can come before the answer to it. Here Kim and Bo
/// both take Sam out, Kim's change is taken, and Bo hears of it before
/// the server's answer to its own. Bo renews its keys whenever it can,
/// as the app does after each change. Before, Bo could renew at once.
/// The answer that turned its first change away then dropped the
/// renewal, which the server had taken; the next renewal was made, and
/// the answer that took the first renewal merged that one, which the
/// server never took. Bo's group split from Kim's at the same epoch, and
/// neither read the other again.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_is_never_taken_for_a_later_change() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    let sam_device = sam.id().to_string();
    let keep = |m: &Member| m.device != sam_device;
    // The server's answers to Bo, in order: the epoch it took a change
    // into, or none for one it turned away.
    let mut answers = std::collections::VecDeque::new();
    let renew =
        |bo: &mut Device, server: &mut Server, answers: &mut std::collections::VecDeque<_>| {
            if let Some(c) = bo.update(&lobby()).unwrap() {
                answers.push_back(server.commit(&c));
            }
        };

    let from_bo = bo.tidy(&lobby(), &keep).unwrap().expect("a commit");
    let from_kim = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    kim.accepted(&room(), server.commit(&from_kim).unwrap())
        .unwrap();
    answers.push_back(server.commit(&from_bo));
    assert_eq!(
        bo.apply(&lobby(), from_kim.epoch, &from_kim.commit)
            .unwrap(),
        Applied::Merged
    );
    renew(&mut bo, &mut server, &mut answers);
    assert!(
        bo.is_waiting(&room()),
        "the answer to its change is to come"
    );
    // The answer that turns Bo's first change away.
    assert_eq!(answers.pop_front(), Some(None));
    bo.rejected(&room());
    renew(&mut bo, &mut server, &mut answers);
    while let Some(answer) = answers.pop_front() {
        match answer {
            Some(epoch) => bo.accepted(&room(), epoch).unwrap(),
            None => bo.rejected(&room()),
        }
    }

    // Kim follows what the server took, and the two see one group.
    server.catch_up(&mut kim);
    assert_eq!(kim.epoch(&room()), bo.epoch(&room()));
    let now = 1_000_000;
    let mark = kim.seal_epoch_mark(&lobby(), now, &[]).unwrap();
    assert_eq!(
        bo.open_epoch_mark(&lobby(), &mark, now).unwrap().view,
        GroupView::Same
    );
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_joins_again_drops_its_old_place() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bo.db");
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

    // Bo's copy goes bad (say it fell far behind) and Bo joins afresh.
    bo.forget(&room());
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), 3, "old and new place");
    let tidy = bo
        .tidy(&lobby(), &|_| true)
        .unwrap()
        .expect("drops the old place");
    bo.accepted(&room(), server.commit(&tidy).unwrap()).unwrap();
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), 2);
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_exact_admission_and_signer_survive_loss_of_group_state() {
    use hermod_proto::{
        binding::{Account, Admission, Group as Binding, Id, Pending},
        keys::DeviceEntry,
    };
    let mut accounts = Accounts::default();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("member.db");
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    kim.create(&lobby()).unwrap();
    kim.accepted(&room(), 0).unwrap();
    let account = Account {
        address: kim.address.clone(),
        identity: accounts
            .secret(kim.address())
            .identity_key()
            .try_into()
            .unwrap(),
        incarnation: Id::fresh(),
    };
    let list = accounts.secret(&account.address).sign_device_list(
        &account.address,
        1,
        vec![DeviceEntry {
            device: kim.id.clone(),
            key: kim.device_key(),
        }],
    );
    let g = kim.group(&room()).unwrap();
    let group = Binding {
        room: room(),
        generation: 1,
        group: g.mls.group_id().as_slice().to_vec(),
    };
    let leaf = g.mls.own_leaf_node().unwrap();
    let credential = leaf.credential().clone();
    let membership_key = leaf.signature_key().as_slice().try_into().unwrap();
    let place = Admission {
        account: account.clone(),
        group,
        leaf: 0,
        admitted: Some(0),
        device: kim.id.clone(),
        device_key: kim.device_key().try_into().unwrap(),
        membership_key,
    };
    kim.retain_admission(&place).unwrap();
    kim.forget(&room());
    kim.close().await.unwrap();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let retained = kim.retained(&place).unwrap();
    assert_eq!(retained.credential.credential, credential);
    assert_eq!(retained.signer.public(), place.membership_key);
    let now = kim.now();
    let pending = Pending::issue(
        "hermod.test".into(),
        "example.org".into(),
        account,
        room(),
        Id::fresh(),
        now,
    )
    .unwrap();
    assert!(
        retained
            .proof(&kim, "example.net", pending.challenge(), &list)
            .is_err()
    );
    let proof = retained
        .proof(&kim, "hermod.test", pending.challenge(), &list)
        .unwrap();
    assert!(pending.accept(proof, &list, now).is_some());
    let mut other = place.clone();
    other.admitted = Some(4);
    assert!(kim.retained(&other).is_err());
    assert!(kim.retire_admission(&other).is_err());
    assert!(kim.retained(&place).is_ok());
    kim.retire_admission(&place).unwrap();
    assert!(kim.retained(&place).is_err());
    assert!(
        SignatureKeyPair::read(
            &Storage::new(&mut kim.conn),
            &membership_key,
            CIPHERSUITE.signature_algorithm()
        )
        .is_none()
    );
    let departure = kim.depart(&place).unwrap();
    assert_eq!(departure.open(&place.device_key).unwrap().place, place);
    other.device_key[0] ^= 1;
    assert!(kim.depart(&other).is_none());
    kim.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn someone_posing_as_another_account_is_taken_out() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    // Mallory's device claims to be one of Kim's, with a certificate signed
    // by an identity key of Mallory's own.
    let mut fake = Device::open(None).await.unwrap();
    fake.bind("kim@example.org").await.unwrap();
    fake.set_secret(AccountSecret::generate()).await.unwrap();
    let c = join(&mut server, &mut fake);
    // Everyone takes the commit, so nobody falls out of step...
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    // ...and then takes the impostor out, since Kim's identity key is not
    // the one it shows.
    let keep = accounts.keep();
    let removal = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    kim.accepted(&room(), server.commit(&removal).unwrap())
        .unwrap();
    assert_eq!(kim.members(&room()).len(), 1);
    assert_eq!(
        fake.apply(&lobby(), removal.epoch, &removal.commit)
            .unwrap(),
        Applied::Removed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys").join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;

    let (id, before) = {
        let mut kim = accounts.open(Some(&path), "kim@example.org").await;
        join(&mut server, &mut kim);
        server.catch_up(&mut bo);
        (kim.id().to_string(), kim.encrypt(&room(), b"one").unwrap())
    };
    assert_eq!(
        bo.decrypt(&room(), &before, |_| true).unwrap().payload,
        b"one"
    );

    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("Kim@Example.org").await.unwrap();
    assert_eq!(kim.id(), id, "same device");
    assert_eq!(
        kim.secret(),
        Some(&accounts.secret("kim@example.org")),
        "the account secret is kept"
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    let after = kim.encrypt(&room(), b"two").unwrap();
    // A new session gives new keys, so frame counters starting over again
    // never repeat a nonce.
    let wrap = kim.groups[&room()].epochs.back().unwrap().wrap.clone();
    assert_ne!(inner_key_id(&wrap, &before), inner_key_id(&wrap, &after));
    assert_eq!(
        bo.decrypt(&room(), &after, |_| true).unwrap().payload,
        b"two"
    );
    hears(&mut bo, &mut kim);

    // The store belongs to one account.
    drop(kim);
    let mut other = Device::open(Some(&path)).await.unwrap();
    assert!(other.bind("bo@example.org").await.is_err());

    // Logging out for good deletes the keys: next time is a new device.
    other.destroy().await.unwrap();
    assert!(!path.exists());
    let fresh = Device::open(Some(&path)).await.unwrap();
    assert_ne!(fresh.id(), id);
    assert!(fresh.secret().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn audio_from_the_last_epoch_still_plays() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let in_flight = kim.encrypt(&room(), b"late").unwrap();
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    assert_eq!(bo.epoch(&room()), Some(2));
    let late = bo.decrypt(&room(), &in_flight, |_| true).unwrap();
    assert_eq!(late.payload, b"late");
    // It plays, marked as from an epoch that is over.
    assert!(late.ended.is_some());
    server.catch_up(&mut kim);
    let now = kim.encrypt(&room(), b"now").unwrap();
    assert_eq!(bo.decrypt(&room(), &now, |_| true).unwrap().ended, None);
}

/// `device` renews its own keys and the server takes the commit.
fn renewed(server: &mut Server, device: &mut Device) {
    let c = device.update(&lobby()).unwrap().expect("a commit");
    let epoch = server.commit(&c).expect("accepted");
    device.accepted(&room(), epoch).unwrap();
}

/// The group changes three times during one voice message. Kim, who
/// talks, moves to each new epoch at once; Bo hears every frame late,
/// once he is past all three; Sam, who came in during it, hears those
/// sealed after he came in. No frame is lost.
#[tokio::test(flavor = "multi_thread")]
async fn three_changes_during_a_voice_message_lose_no_frame() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let mut frames = vec![kim.encrypt_audio(&room(), &turn, b"0").unwrap()];
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    frames.push(kim.encrypt_audio(&room(), &turn, b"1").unwrap());
    renewed(&mut server, &mut kim);
    frames.push(kim.encrypt_audio(&room(), &turn, b"2").unwrap());
    server.catch_up(&mut sam);
    renewed(&mut server, &mut sam);
    server.catch_up(&mut kim);
    frames.push(kim.encrypt_audio(&room(), &turn, b"3").unwrap());
    // Bo is three epochs on from the first frame by the time it comes.
    server.catch_up(&mut bo);
    assert_eq!(bo.epoch(&room()), Some(4));
    for (i, frame) in frames.iter().enumerate() {
        let opened = bo.decrypt_audio(&room(), &turn, frame, |_| true).unwrap();
        assert_eq!(opened.payload, i.to_string().as_bytes());
    }
    server.catch_up(&mut sam);
    for (i, frame) in frames.iter().enumerate().skip(1) {
        let opened = sam.decrypt_audio(&room(), &turn, frame, |_| true).unwrap();
        assert_eq!(opened.payload, i.to_string().as_bytes());
    }
}

/// A talker that took in a change before a listener did seals in the
/// epoch after the listener's: the listener's device can tell, so the
/// app keeps the frame until it has taken in the change, and then it
/// opens. Frames of the epoch it is in, or of another, are not ahead.
#[tokio::test(flavor = "multi_thread")]
async fn a_frame_of_the_next_epoch_is_known_for_one_and_opens_after_the_change() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let now = kim.encrypt_audio(&room(), &turn, b"now").unwrap();
    assert!(!bo.audio_ahead(&room(), &now));
    renewed(&mut server, &mut kim);
    let next = kim.encrypt_audio(&room(), &turn, b"next").unwrap();
    assert!(bo.audio_ahead(&room(), &next));
    assert!(bo.decrypt_audio(&room(), &turn, &next, |_| true).is_err());
    renewed(&mut server, &mut kim);
    let after = kim.encrypt_audio(&room(), &turn, b"after").unwrap();
    assert!(
        !bo.audio_ahead(&room(), &after),
        "two epochs on is not the next"
    );
    server.catch_up(&mut bo);
    let opened = bo.decrypt_audio(&room(), &turn, &next, |_| true).unwrap();
    assert_eq!(opened.payload, b"next");
}

/// A frame of an epoch this device moved past opens for
/// `PAST_EPOCH_SECONDS` after it moved on, not a second more.
#[tokio::test(flavor = "multi_thread")]
async fn a_frame_of_an_epoch_left_too_long_ago_is_dropped() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let on_time = kim.encrypt_audio(&room(), &turn, b"on time").unwrap();
    let late = kim.encrypt_audio(&room(), &turn, b"late").unwrap();
    renewed(&mut server, &mut kim);
    server.catch_up(&mut bo);
    bo.skew = PAST_EPOCH_SECONDS;
    assert!(bo.decrypt_audio(&room(), &turn, &on_time, |_| true).is_ok());
    bo.skew = PAST_EPOCH_SECONDS + 1;
    assert!(bo.decrypt_audio(&room(), &turn, &late, |_| true).is_err());
    // The epoch it is in opens whatever the time.
    let now = kim.encrypt_audio(&room(), &turn, b"now").unwrap();
    assert!(bo.decrypt_audio(&room(), &turn, &now, |_| true).is_ok());
}

/// However quickly the group changes, a device keeps the live keys of
/// at most `MOST_PAST_EPOCHS` epochs it moved past.
#[tokio::test(flavor = "multi_thread")]
async fn at_most_so_many_past_epochs_are_kept() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let first = kim.encrypt_audio(&room(), &turn, b"first").unwrap();
    renewed(&mut server, &mut kim);
    let second = kim.encrypt_audio(&room(), &turn, b"second").unwrap();
    for _ in 0..MOST_PAST_EPOCHS {
        renewed(&mut server, &mut kim);
    }
    server.catch_up(&mut bo);
    assert!(bo.decrypt_audio(&room(), &turn, &first, |_| true).is_err());
    assert!(bo.decrypt_audio(&room(), &turn, &second, |_| true).is_ok());
}

#[test]
fn local_keys_open_only_their_own_audio() {
    let mut key = LocalKey::new().unwrap();
    let turn = new_turn();
    let frame = key.encrypt(&turn, b"echo").unwrap();
    assert_eq!(key.decrypt(&turn, &frame).unwrap(), b"echo");
    assert!(LocalKey::new().unwrap().decrypt(&turn, &frame).is_err());
    // An older recording does not open as this turn's.
    assert!(key.decrypt(&new_turn(), &frame).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_and_stale_group_info_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let (first_info, first_tree) = (server.group_info.clone(), server.tree.clone());
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    // A frame plays once; the same bytes again are refused.
    let frame = kim.encrypt(&room(), b"hello").unwrap();
    assert!(bo.decrypt(&room(), &frame, |_| true).is_ok());
    assert!(bo.decrypt(&room(), &frame, |_| true).is_err(), "replayed");
    let next = kim.encrypt(&room(), b"again").unwrap();
    assert!(bo.decrypt(&room(), &next, |_| true).is_ok());

    // Audio opens only in the turn it was sealed for: a recording from an
    // earlier turn, never heard here, does not pass for a new turn's.
    let (old, new) = (new_turn(), new_turn());
    let recorded = kim.encrypt_audio(&room(), &old, b"old turn").unwrap();
    assert!(
        bo.decrypt_audio(&room(), &new, &recorded, |_| true)
            .is_err(),
        "other turn"
    );
    // Nor does audio pass for a note, or a note for audio.
    assert!(
        bo.decrypt(&room(), &recorded, |_| true).is_err(),
        "audio as a note"
    );
    let note = kim.encrypt(&room(), b"note").unwrap();
    assert!(
        bo.decrypt_audio(&room(), &new, &note, |_| true).is_err(),
        "note as audio"
    );
    // Failing to open used nothing up: the frame still plays in its turn.
    assert_eq!(
        bo.decrypt_audio(&room(), &old, &recorded, |_| true)
            .unwrap()
            .payload,
        b"old turn"
    );

    // The GroupInfo of epoch 0, offered as the current one, does not open.
    let mut sam = accounts.device("sam@example.org").await;
    assert!(
        sam.join(&lobby(), 1, &first_info, &first_tree, &[])
            .is_err()
    );
    // The current one does.
    assert!(
        sam.join(&lobby(), 1, &server.group_info, &server.tree, &[])
            .is_ok()
    );

    // Notes signed by a device check out against its place in the group,
    // and not against anyone else's.
    let signature = kim.sign(&room(), b"talk");
    let members = bo.members(&room());
    let kim_member = members
        .iter()
        .find(|m| m.address == "kim@example.org")
        .unwrap();
    let bo_member = members
        .iter()
        .find(|m| m.address == "bo@example.org")
        .unwrap();
    assert!(kim_member.verify(&room(), b"talk", &signature));
    assert!(!kim_member.verify(&room(), b"other", &signature));
    assert!(!bo_member.verify(&room(), b"talk", &signature));
    assert!(!kim_member.verify("another room", b"talk", &signature));
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_are_refused_after_a_restart_and_when_keys_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let (first, second) = {
        let mut kim = accounts.open(Some(&path), "kim@example.org").await;
        join(&mut server, &mut kim);
        server.catch_up(&mut bo);
        let first = bo.encrypt(&room(), b"one").unwrap();
        let second = bo.encrypt(&room(), b"two").unwrap();
        assert_eq!(
            kim.decrypt(&room(), &first, |_| true).unwrap().payload,
            b"one"
        );

        // Keys dropped from memory to make room for others: frames heard
        // with them still do not play again.
        kim.groups.get_mut(&room()).unwrap().receive.clear();
        assert!(kim.decrypt(&room(), &first, |_| true).is_err(), "replayed");
        (first, second)
    };

    // After a restart, the recorded frame is still refused, and the next
    // one from the same run of Bo's app plays.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    assert!(
        kim.decrypt(&room(), &first, |_| true).is_err(),
        "replayed after a restart"
    );
    assert_eq!(
        kim.decrypt(&room(), &second, |_| true).unwrap().payload,
        b"two"
    );
    assert!(kim.decrypt(&room(), &second, |_| true).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_group_is_not_joined_again() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let (old_epoch, old_info, old_tree) = (
        server.epoch.unwrap(),
        server.group_info.clone(),
        server.tree.clone(),
    );
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Bo's copy goes bad. The server offers the GroupInfo of an epoch Bo
    // has been past, sealed for that epoch: refused.
    bo.forget(&room());
    let err = bo
        .join(&lobby(), old_epoch, &old_info, &old_tree, &[])
        .unwrap_err();
    assert!(err.to_string().contains("older"), "{err}");
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut bo);

    // The room is started over (`hermod-server channel reset`): a new
    // group, at a lower epoch, is joined all the same...
    let (left_epoch, left_info, left_tree) = (
        server.epoch.unwrap(),
        server.group_info.clone(),
        server.tree.clone(),
    );
    let mut reset = Server::default();
    let mut kim = accounts.device("kim@example.org").await;
    assert!(reset.create(kim.create(&lobby()).unwrap()));
    kim.accepted(&room(), 0).unwrap();
    join(&mut reset, &mut bo);
    reset.catch_up(&mut kim);
    hears(&mut kim, &mut bo);
    // ...and the group it left behind is not joined again.
    bo.forget(&room());
    let err = bo
        .join(&lobby(), left_epoch, &left_info, &left_tree, &[])
        .unwrap_err();
    assert!(err.to_string().contains("started over"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_group_info_leaves_the_group_a_device_has() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    // A GroupInfo of the same group, whose only member vouched for
    // another room: it does not do.
    let group = bo.groups[&room()].mls.group_id().clone();
    let mut maker = accounts.device("sam@example.org").await;
    let (epoch, info, tree) = forged_info(&mut maker, group, "another room", 1);
    let err = bo.join(&lobby(), epoch, &info, &tree, &[]).unwrap_err();
    assert!(err.to_string().contains("checks out"), "{err}");
    // Bo still has the group it had.
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_made_up_group_info_does_not_bar_the_real_group() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    // Someone with the room key makes up the same group, far ahead.
    let group = bo.groups[&room()].mls.group_id().clone();
    let mut maker = accounts.device("sam@example.org").await;
    let (epoch, info, tree) = forged_info(&mut maker, group, &room(), 5);
    assert!(epoch > server.epoch.unwrap());
    // Bo joins it, but the server, which has the room at epoch 1, does
    // not take the join.
    let c = bo.join(&lobby(), epoch, &info, &tree, &[]).unwrap();
    assert!(server.commit(&c).is_none());
    bo.rejected(&room());
    // The real group is still joined.
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_member_cannot_flood_the_key_store_with_key_ids() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    // Each run of Kim's app has its own key id; so does a made-up one.
    let run = |kim: &mut Device, n: u64| {
        kim.session = run_context(n, n);
        kim.groups.get_mut(&room()).unwrap().send_keys = [None, None];
        kim.encrypt(&room(), b"note").unwrap()
    };
    for n in 0..MAX_KEYS_PER_SENDER as u64 {
        let frame = run(&mut kim, n);
        assert!(bo.decrypt(&room(), &frame, |_| true).is_ok(), "run {n}");
    }
    let frame = run(&mut kim, 1000);
    assert!(bo.decrypt(&room(), &frame, |_| true).is_err());
    // Keys already heard still open.
    let frame = run(&mut kim, 3);
    assert!(bo.decrypt(&room(), &frame, |_| true).is_ok());
    // A stored turn said to be from the last epoch there is opens nothing,
    // rather than counting past it.
    assert!(bo.open_stored_note(&room(), u64::MAX, &frame).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_named_by_the_room_id_alone_is_not_the_rooms() {
    let mut accounts = Accounts::default();
    let mut maker = accounts.device("sam@example.org").await;
    let (epoch, info, tree) = forged_info(
        &mut maker,
        GroupId::from_slice(room().as_bytes()),
        &room(),
        0,
    );
    let mut bo = accounts.device("bo@example.org").await;
    let err = bo.join(&lobby(), epoch, &info, &tree, &[]).unwrap_err();
    assert!(err.to_string().contains("another group"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commits_that_add_someone_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    // Bo's device puts in a device of Eve's, which did not join by itself.
    let mut eve = accounts.device("eve@example.org").await;
    let (eve_signer, eve_credential) = eve.new_signer(&room()).unwrap();
    let key_package = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            &Provider::new(&mut eve.conn, &eve.crypto),
            &eve_signer,
            eve_credential,
        )
        .unwrap()
        .key_package()
        .clone();
    let adding = {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = &mut bo;
        let g = Device::load(groups, conn, crypto, &room()).unwrap();
        let signer = Device::signer(conn, &g.mls).unwrap();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .propose_adds([key_package])
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.rand(), provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        let (commit, _, _) = bundle.into_messages();
        Commit {
            epoch: g.mls.epoch().as_u64(),
            commit: lobby().wrap(&commit.tls_serialize_detached().unwrap()),
            group_info: Vec::new(),
            tree: Vec::new(),
        }
    };
    server.commit(&adding).unwrap();
    let err = kim
        .apply(&lobby(), adding.epoch, &adding.commit)
        .unwrap_err();
    assert!(err.to_string().contains("never make"), "{err}");
    assert_eq!(kim.epoch(&room()), Some(1), "not applied");
    assert_eq!(kim.members(&room()).len(), 2);
}

/// A frame sealed under another member's key, with the counter the
/// forger picks. Any member can make one: every member's SFrame key
/// comes from the epoch's shared base key.
fn sealed_as(
    forger: &mut Device,
    real: &[u8],
    counter: u64,
    binding: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let g = forger.groups.get_mut(&room()).unwrap();
    let epoch = g.mls.epoch().as_u64();
    let keys = g.epochs.iter().find(|e| e.epoch == epoch).unwrap();
    let key_id = MlsKeyId::from_key_id(inner_key_id(&keys.wrap, real), key_id_bits());
    let key = EncryptionKey::derive_from_mls(SFRAME, &BaseKey(&keys.base), key_id).unwrap();
    let mut counter = MonotonicCounter::with_start_value(counter, u64::MAX);
    let frame = MediaFrame::try_with_meta_data(&mut counter, payload, binding)
        .unwrap()
        .encrypt(&key)
        .unwrap();
    wrap_frame(&keys.wrap, epoch, frame.sframe_cipher_text()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_frame_made_under_anothers_key_does_not_silence_them() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    let far = (1 << 63) - 1;

    // Notes are signed. Bo seals one under Kim's note key with the
    // highest counter there is; it is not signed by Kim's device, so
    // the app turns it down.
    let first = kim.encrypt(&room(), b"one").unwrap();
    let signed = |by: &Device, body: &[u8]| [body, &by.sign(&room(), body)[..]].concat();
    let checks = |opened: &Opened| {
        let (body, signature) = opened
            .payload
            .split_at(opened.payload.len().saturating_sub(64));
        opened
            .sender
            .as_ref()
            .is_some_and(|m| m.verify(&room(), body, signature))
    };
    let junk = signed(&bo, b"junk");
    let forged = sealed_as(&mut bo, &first, far, NOTE_BINDING, &junk);
    assert!(
        matches!(
            sam.decrypt(&room(), &forged, checks),
            Err(OpenError::NotTheirs)
        ),
        "a note under Kim's key that Kim did not sign"
    );
    // Kim's real notes still open, the one before it and those after,
    // also after a restart of what Sam holds in memory.
    let real = kim.encrypt(&room(), &signed(&kim, b"two")).unwrap();
    assert_eq!(
        sam.decrypt(&room(), &real, checks).unwrap().payload[..3],
        *b"two"
    );
    sam.groups.get_mut(&room()).unwrap().receive.clear();
    let real = kim.encrypt(&room(), &signed(&kim, b"three")).unwrap();
    assert_eq!(
        sam.decrypt(&room(), &real, checks).unwrap().payload[..5],
        *b"three"
    );
    // A note that checks out counts as heard, as before.
    assert!(matches!(
        sam.decrypt(&room(), &real, checks),
        Err(OpenError::Replayed)
    ));

    // Audio is not signed: the app takes a talk's audio only from the
    // member whose signed note started it. Bo, in a talk of its own,
    // seals a frame under Kim's audio key.
    let (kims, bos) = (new_turn(), new_turn());
    let audio = kim.encrypt_audio(&room(), &kims, b"a").unwrap();
    let from = |address: &'static str| {
        move |opened: &Opened| opened.sender.as_ref().is_some_and(|m| m.address == address)
    };
    let forged = sealed_as(&mut bo, &audio, far, &audio_binding(&bos), b"junk");
    assert!(
        matches!(
            sam.decrypt_audio(&room(), &bos, &forged, from("bo@example.org")),
            Err(OpenError::NotTheirs)
        ),
        "audio under Kim's key in Bo's talk"
    );
    for frame in [audio, kim.encrypt_audio(&room(), &kims, b"b").unwrap()] {
        assert!(
            sam.decrypt_audio(&room(), &kims, &frame, from("kim@example.org"))
                .is_ok(),
            "Kim's own audio still plays"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn frames_out_of_order_play_once() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let frames: Vec<Vec<u8>> = (0..200u8)
        .map(|i| kim.encrypt_audio(&room(), &turn, &[i]).unwrap())
        .collect();
    // Notes in between do not use up audio counters.
    let note = kim.encrypt(&room(), b"note").unwrap();
    let after = kim.encrypt_audio(&room(), &turn, b"after").unwrap();

    // Frames that come late, within the window, still play...
    let last = bo
        .decrypt_audio(&room(), &turn, &frames[100], |_| true)
        .unwrap();
    let late = bo
        .decrypt_audio(&room(), &turn, &frames[99], |_| true)
        .unwrap();
    assert_eq!(late.payload, [99]);
    assert_eq!(last.counter, late.counter + 1, "counters go up by one");
    assert_eq!(
        bo.decrypt_audio(&room(), &turn, &frames[0], |_| true)
            .unwrap()
            .payload,
        [0],
        "100 frames late is still in the window"
    );
    // ...once.
    for i in [99, 100, 0] {
        assert!(matches!(
            bo.decrypt_audio(&room(), &turn, &frames[i], |_| true),
            Err(OpenError::Replayed)
        ));
    }
    // Further back than the window is refused, though it was never heard.
    assert!(
        bo.decrypt_audio(&room(), &turn, &frames[199], |_| true)
            .is_ok()
    );
    assert!(matches!(
        bo.decrypt_audio(&room(), &turn, &frames[50], |_| true),
        Err(OpenError::Replayed)
    ));
    assert!(
        bo.decrypt_audio(&room(), &turn, &frames[150], |_| true)
            .is_ok()
    );

    // A frame that does not open is told apart from a replay, and uses
    // nothing up.
    assert!(matches!(
        bo.decrypt_audio(&room(), &new_turn(), &after, |_| true),
        Err(OpenError::Failed(_))
    ));
    let opened = bo.decrypt_audio(&room(), &turn, &after, |_| true).unwrap();
    assert_eq!(opened.counter, last.counter + 100, "notes count apart");
    assert_eq!(
        bo.decrypt(&room(), &note, |_| true)
            .unwrap()
            .sender
            .unwrap()
            .address,
        "kim@example.org"
    );
    // Audio and notes have keys of their own.
    let wrap = kim.groups[&room()].epochs.back().unwrap().wrap.clone();
    let key_id = |f: &[u8]| inner_key_id(&wrap, f);
    assert_ne!(key_id(&note), key_id(&after));
    assert!(matches!(
        bo.decrypt(&room(), &after, |_| true),
        Err(OpenError::Failed(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn each_run_has_its_own_key_ids() {
    let mut sessions = std::collections::HashSet::new();
    for _ in 0..8 {
        let device = Device::open(None).await.unwrap();
        assert_eq!(device.session >> CONTEXT_BITS, 0, "fits in the key id");
        assert_eq!(device.session & 1, 0, "the kind bit is clear");
        sessions.insert(device.session);
    }
    assert_eq!(sessions.len(), 8);
    // The count of runs is kept in the key store and goes up with every
    // start, so two runs never share a context, whatever the random bits.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    let run_of = |session: u64| session >> (CONTEXT_BITS - RUN_BITS);
    for run in 1..=3 {
        let device = Device::open(Some(&path)).await.unwrap();
        assert_eq!(run_of(device.session), run);
    }
    assert_eq!(run_of(run_context(5, u64::MAX)), 5);
    assert_eq!(run_context(5, u64::MAX) >> CONTEXT_BITS, 0);
    assert_eq!(run_context(5, u64::MAX) & 1, 0);
    assert_ne!(run_context(1 << RUN_BITS, 0), run_context(1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sender_is_known_for_older_epochs() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let in_flight = kim.encrypt_audio(&room(), &turn, b"late").unwrap();
    // The group changes while the frame is on its way.
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    let opened = bo
        .decrypt_audio(&room(), &turn, &in_flight, |_| true)
        .unwrap();
    assert_eq!(opened.payload, b"late");
    assert_eq!(
        opened.sender.map(|m| m.address),
        Some("kim@example.org".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_the_server_does_not_take_does_not_lock_a_device_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bo.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

    // The server offers Bo another group for the room, then turns the join
    // away: Bo is still in the room's group.
    let mut other = Server::default();
    let mut mallory = accounts.device("mallory@example.org").await;
    assert!(other.create(mallory.create(&lobby()).unwrap()));
    mallory.accepted(&room(), 0).unwrap();
    bo.join(&lobby(), 0, &other.group_info, &other.tree, &[])
        .unwrap();
    assert!(!bo.is_ready(&room()));
    bo.rejected(&room());
    assert!(bo.is_ready(&room()));
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);

    // Or never answers, and the app stops: the room still has its group.
    bo.join(&lobby(), 0, &other.group_info, &other.tree, &[])
        .unwrap();
    drop(bo);
    let mut bo = Device::open(Some(&path)).await.unwrap();
    bo.bind("bo@example.org").await.unwrap();
    assert!(bo.is_ready(&room()), "the group from before");
    assert!(!bo.is_waiting(&room()));
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
    // A group made and never confirmed is dropped the same way.
    bo.create(&lobby()).unwrap();
    drop(bo);
    let mut bo = Device::open(Some(&path)).await.unwrap();
    bo.bind("bo@example.org").await.unwrap();
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut bo, &mut kim);

    // Neither group was left behind for good: both can still be joined.
    let current = (server.group_info.clone(), server.tree.clone());
    bo.forget(&room());
    assert!(bo.join(&lobby(), 1, &current.0, &current.1, &[]).is_ok());
    bo.rejected(&room());
    let c = bo
        .join(&lobby(), 0, &other.group_info, &other.tree, &[])
        .unwrap();
    // Once the server takes the other group, the old one is left behind.
    bo.accepted(&room(), other.commit(&c).unwrap()).unwrap();
    bo.forget(&room());
    let err = bo
        .join(&lobby(), 1, &current.0, &current.1, &[])
        .unwrap_err();
    assert!(err.to_string().contains("started over"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_highest_epoch_is_kept_after_every_change() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let group = kim.groups[&room()].mls.group_id().clone();
    assert_eq!(seen(&mut kim.conn, &group).unwrap(), Seen::Epoch(0));
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    assert_eq!(seen(&mut kim.conn, &group).unwrap(), Seen::Epoch(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_opens_in_one_app_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let first = Device::open(Some(&path)).await.unwrap();
    let err = Device::open(Some(&path)).await.unwrap_err();
    assert!(err.downcast_ref::<KeyStoreInUse>().is_some(), "{err:#}");
    assert!(err.to_string().contains("another Hermod app"));
    drop(first);
    assert!(Device::open(Some(&path)).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn heard_counters_never_go_down() {
    let mut device = Device::open(None).await.unwrap();
    keep_heard(&mut device.conn, "g", 1, 7, 50).unwrap();
    keep_heard(&mut device.conn, "g", 1, 7, 20).unwrap();
    assert_eq!(heard(&mut device.conn, "g", 1, 7).unwrap(), Some(50));
}

#[tokio::test(flavor = "multi_thread")]
async fn deleted_secrets_leave_no_copy_in_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let mut device = Device::open(Some(&path)).await.unwrap();
    device.bind("kim@example.org").await.unwrap();
    let secret = AccountSecret::generate();
    let text = base16ct::lower::encode_string(&secret.to_bytes());
    device.set_secret(secret).await.unwrap();
    let files = || {
        ["", "-wal"]
            .iter()
            .filter_map(|end| std::fs::read(format!("{}{end}", path.display())).ok())
            .collect::<Vec<_>>()
    };
    let holds = |files: &[Vec<u8>]| {
        files
            .iter()
            .any(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    };
    assert!(holds(&files()), "the secret is kept");
    device.clear_secret().await.unwrap();
    assert!(!holds(&files()), "and then gone");
    // So is a secret that was replaced.
    let replaced = AccountSecret::generate();
    let text = base16ct::lower::encode_string(&replaced.to_bytes());
    device.set_secret(replaced).await.unwrap();
    let holds = |files: &[Vec<u8>]| {
        files
            .iter()
            .any(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    };
    assert!(holds(&files()));
    device.set_secret(AccountSecret::generate()).await.unwrap();
    assert!(!holds(&files()));
}

/// Moves the group on `n` epochs: someone new joins each time.
async fn new_epochs(accounts: &mut Accounts, server: &mut Server, n: usize) {
    for i in 0..n {
        let mut other = accounts.device(&format!("guest{i}@example.org")).await;
        join(server, &mut other);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_names_what_it_answers_only_inside_the_seal() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);

    // The note a message travels as, without and with the id of the
    // message it answers.
    let answered = "0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d0e";
    let plain =
        br#"{"at":1,"kind":"text","id":"0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d0f","body":"yes"}"#;
    let reply = format!(
        r#"{{"at":1,"kind":"text","id":"0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d10","body":"yes","reply_to":"{answered}"}}"#
    );
    let sealed_plain = bo.seal_text(&room(), plain).unwrap();
    let sealed_reply = bo.seal_text(&room(), reply.as_bytes()).unwrap();
    // The server, which keeps both, cannot tell which is a reply, or to
    // what: the id is not readable, and padding hides the longer note.
    assert_eq!(sealed_plain.len(), sealed_reply.len());
    assert!(
        !sealed_reply
            .windows(answered.len())
            .any(|w| w == answered.as_bytes())
    );
    // A member reads it whole.
    let opened = kim.open_text(&room(), &sealed_reply).unwrap();
    assert_eq!(opened.payload, reply.as_bytes());
    assert_eq!(opened.sender.unwrap().address, "bo@example.org");
}

#[tokio::test(flavor = "multi_thread")]
async fn stored_history_opens_after_the_group_moves_on_and_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    kim.keep_history_keys(Duration::from_secs(3600), Duration::from_secs(3600));
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);

    // Bo writes and talks in epoch 1: live, and the copy the server keeps.
    let text = bo.seal_text(&room(), b"on my way").unwrap();
    let later = bo.seal_text(&room(), b"nearly there").unwrap();
    let (epoch, stored_later) = bo
        .seal_history_item(&room(), "m2", b"nearly there")
        .unwrap();
    assert_eq!(epoch, 1);
    let turn = new_turn();
    let note = bo.encrypt(&room(), b"talk note").unwrap();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    // Live, Kim reads it at once.
    let opened = kim.open_text(&room(), &text).unwrap();
    assert_eq!(opened.payload, b"on my way");
    assert_eq!(opened.sender.unwrap().address, "bo@example.org");
    assert_eq!(opened.ended, None);
    // A channel's welcome is sealed apart: it opens only as a welcome, in
    // its own epoch.
    let (epoch, welcome) = bo.seal_welcome(&room(), b"be kind").unwrap();
    assert_eq!(epoch, 1);
    assert_eq!(
        kim.open_welcome(&room(), 1, &welcome).as_deref(),
        Some(b"be kind".as_slice())
    );
    assert!(kim.open_welcome(&room(), 2, &welcome).is_none());
    // A move note likewise opens only as one.
    let (epoch, moved) = bo.seal_move(&room(), b"elsewhere").unwrap();
    assert_eq!(
        kim.open_move(&room(), epoch, &moved).as_deref(),
        Some(b"elsewhere".as_slice())
    );
    assert!(kim.open_welcome(&room(), epoch, &moved).is_none());
    assert!(kim.open_text(&room(), &welcome).is_err());
    // Each is padded to steps of 1 KiB, so welcomes of different
    // lengths seal to one size, and a long one to the next step.
    let (_, longer) = bo.seal_welcome(&room(), &[b'w'; 900]).unwrap();
    assert_eq!(welcome.len(), longer.len());
    assert_eq!(welcome.len(), 1024 + 40);
    let (_, two_kib) = bo.seal_welcome(&room(), &[b'w'; 1500]).unwrap();
    assert_eq!(two_kib.len(), 2048 + 40);
    assert_eq!(moved.len(), 1024 + 40);
    // A move note never gets past what the server keeps.
    let (_, most) = bo.seal_move(&room(), &[b'm'; 1500]).unwrap();
    assert_eq!(most.len(), hermod_proto::MAX_MOVE_NOTE);
    assert!(bo.seal_move(&room(), &[b'm'; 2048]).is_err());

    // Five more epochs, and longer than live audio keys are kept.
    new_epochs(&mut accounts, &mut server, 5).await;
    server.catch_up(&mut kim);
    kim.skew = PAST_EPOCH_SECONDS + 1;
    assert!(
        kim.decrypt_audio(&room(), &turn, &frame, |_| true).is_err(),
        "live keys are gone"
    );
    drop(kim);

    // After a restart, the stored turn still opens with the kept keys, and
    // plays as often as asked; the windows were kept. A text message from
    // epochs back opens too, from its history item, as often as asked,
    // and says who sent it and when its epoch ended. MLS no longer opens
    // the live copy: it keeps two past epochs.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    assert!(kim.open_text(&room(), &later).is_err());
    for _ in 0..2 {
        let stored = kim.open_history_item(&room(), 1, &stored_later).unwrap();
        assert_eq!(stored.note, b"nearly there");
        assert_eq!(stored.id, "m2");
        assert_eq!(stored.sender.address, "bo@example.org");
        assert!(stored.ended.is_some(), "it says when its epoch ended");
    }
    for _ in 0..2 {
        let played = kim.open_stored_audio(&room(), 1, &turn, &frame).unwrap();
        assert_eq!(played.payload, b"opus");
        assert_eq!(played.sender.unwrap().address, "bo@example.org");
    }
    assert_eq!(
        kim.open_stored_note(&room(), 1, &note).unwrap().payload,
        b"talk note"
    );
    // Only for its own turn, kind and epoch.
    assert!(
        kim.open_stored_audio(&room(), 1, &new_turn(), &frame)
            .is_none()
    );
    assert!(kim.open_stored_note(&room(), 1, &frame).is_none());
    // The server's epoch may be ahead of the talker's: the frame tells.
    assert!(kim.open_stored_audio(&room(), 2, &turn, &frame).is_some());
    // Or behind: the talker moved on during the turn (someone joined).
    assert!(kim.open_stored_audio(&room(), 0, &turn, &frame).is_some());
    // A note cannot pass for a text message, nor the other way round.
    assert!(kim.open_text(&room(), &note).is_err());
    assert!(kim.open_stored_note(&room(), 1, &later).is_none());

    // With the windows closed, the old keys go: text and voice apart.
    kim.keep_history_keys(Duration::from_secs(3600), Duration::ZERO);
    assert!(kim.open_stored_audio(&room(), 1, &turn, &frame).is_none());
    assert!(kim.open_welcome(&room(), 1, &welcome).is_some());
    assert!(kim.open_history_item(&room(), 1, &stored_later).is_some());
    kim.keep_history_keys(Duration::ZERO, Duration::ZERO);
    assert!(kim.open_welcome(&room(), 1, &welcome).is_none());
    assert!(kim.open_history_item(&room(), 1, &stored_later).is_none());
    drop(kim);
    // Also after a restart.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    assert!(kim.open_history_item(&room(), 1, &stored_later).is_none());
    // The current epoch's keys are kept whatever the windows.
    let now = bo_current(&mut bo, &server);
    assert_eq!(kim.open_text(&room(), &now).unwrap().payload, b"now");
    // A conversation gone from the device takes its kept keys along.
    kim.drop_history_keys(&room());
    drop(kim);
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    // The group itself is still there, so the current epoch opens from it.
    let again = bo.seal_text(&room(), b"again").unwrap();
    assert_eq!(kim.open_text(&room(), &again).unwrap().payload, b"again");
    // Leaving takes the group along: nothing of it opens after.
    let last = bo.seal_text(&room(), b"last").unwrap();
    kim.forget(&room());
    assert!(kim.open_text(&room(), &last).is_err());
}

/// Bo, caught up, writes "now" in the current epoch.
fn bo_current(bo: &mut Device, server: &Server) -> Vec<u8> {
    server.catch_up(bo);
    bo.seal_text(&room(), b"now").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn text_opens_once_and_hides_its_sender() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Short and long messages are padded to the same sizes.
    let short = bo.seal_text(&room(), b"hi").unwrap();
    let longer = bo.seal_text(&room(), &[b'x'; 150]).unwrap();
    assert_eq!(short.len(), longer.len());
    let long = bo.seal_text(&room(), &[b'x'; 400]).unwrap();
    assert!(long.len() > short.len());

    // It is an MLS PrivateMessage: what is readable in it is the group
    // and the epoch, and nothing of the sender. Two members' messages of
    // the same size differ only in what is encrypted.
    let from_kim = kim.seal_text(&room(), b"hi").unwrap();
    assert_eq!(from_kim.len(), short.len());
    for sealed in [&short, &from_kim] {
        let message = MlsMessageIn::tls_deserialize_exact(sealed.as_slice())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        assert!(matches!(message, ProtocolMessage::PrivateMessage(_)));
        assert_eq!(message.epoch().as_u64(), 2);
    }

    // Each member opens it once, and learns who sent it from the group.
    let opened = kim.open_text(&room(), &short).unwrap();
    assert_eq!(opened.payload, b"hi");
    assert_eq!(opened.sender.unwrap().identity_key, {
        let s = accounts.secret("bo@example.org");
        s.identity_key()
    });
    assert!(matches!(
        kim.open_text(&room(), &short),
        Err(OpenError::Replayed)
    ));
    assert_eq!(sam.open_text(&room(), &short).unwrap().payload, b"hi");
    // Out of order is fine.
    assert_eq!(kim.open_text(&room(), &long).unwrap().payload.len(), 400);
    assert_eq!(kim.open_text(&room(), &longer).unwrap().payload.len(), 150);
    // The sender cannot open its own: it knows what it sent.
    assert!(matches!(bo.open_text(&room(), &short), Err(OpenError::Own)));
    // Tampered with, it does not open.
    let mut bad = from_kim.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(matches!(
        bo.open_text(&room(), &bad),
        Err(OpenError::Failed(_))
    ));
    assert_eq!(bo.open_text(&room(), &from_kim).unwrap().payload, b"hi");

    // Someone who was not in the group then cannot open it.
    let mut eve = accounts.device("eve@example.org").await;
    join(&mut server, &mut eve);
    assert!(eve.open_text(&room(), &long).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn wrapped_frames_show_only_their_epoch() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let turn = new_turn();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    // The epoch's low byte in front, then nothing that reads as SFrame:
    // the header with the sender's place and counter is inside the wrap.
    assert_eq!(frame[0], 1);
    let keys = bo.groups[&room()].epochs.back().unwrap();
    let inner = unwrap_frame(&keys.wrap, &frame).unwrap();
    assert_eq!(frame.len(), 1 + inner.len() + 16);
    let header = EncryptedFrame::try_with_meta_data(&inner, audio_binding(&turn)).unwrap();
    let id = MlsKeyId::from_key_id(header.header().key_id(), key_id_bits());
    assert_eq!(id.member_index(), 0, "the inner header names the sender");
    assert!(
        !frame[1..]
            .windows(inner.len().min(8))
            .any(|w| w == &inner[..inner.len().min(8)]),
        "the header is not readable from outside"
    );
    // A frame changed on the way, or wrapped for another epoch, is refused.
    let mut bad = frame.clone();
    bad[5] ^= 1;
    assert!(kim.decrypt_audio(&room(), &turn, &bad, |_| true).is_err());
    let mut other = frame.clone();
    other[0] = 0;
    assert!(kim.decrypt_audio(&room(), &turn, &other, |_| true).is_err());
    assert_eq!(
        kim.decrypt_audio(&room(), &turn, &frame, |_| true)
            .unwrap()
            .payload,
        b"opus"
    );
}

/// A member's commit may put another credential and signing key in its
/// maker's place: MLS allows it. That would be a device of any account
/// in the group that never joined, so nobody's device looked at how it
/// came in. No device takes such a commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_commit_that_hands_its_makers_place_to_another_is_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();
    assert_eq!(kim.take_joins().len(), 1, "Bo's own");

    // Eve's device makes what a device shows to be in this room's
    // group, and gives it to Bo's, with the key that signs for it.
    // Bo's device also makes one of its own, anew.
    let mut eve = accounts.device("eve@example.org").await;
    let of_eve = eve.new_signer(&room()).unwrap();
    let of_bo = bo.new_signer(&room()).unwrap();
    for (new_signer, new_credential) in [of_eve, of_bo] {
        let handing_over = {
            let Device {
                groups,
                conn,
                crypto,
                ..
            } = &mut bo;
            let g = Device::load(groups, conn, crypto, &room()).unwrap();
            let signer = Device::signer(conn, &g.mls).unwrap();
            let provider = Provider::new(conn, crypto);
            let bundle = g
                .mls
                .commit_builder()
                .leaf_node_parameters(
                    LeafNodeParameters::builder()
                        .with_credential_with_key(new_credential.clone())
                        .build(),
                )
                .load_psks(provider.storage())
                .unwrap()
                .build_with_new_signer(
                    provider.rand(),
                    provider.crypto(),
                    &signer,
                    NewSignerBundle {
                        signer: &new_signer,
                        credential_with_key: new_credential,
                    },
                    |_| true,
                )
                .unwrap()
                .stage_commit(&provider)
                .unwrap();
            let (commit, _, _) = bundle.into_messages();
            g.mls.clear_pending_commit(provider.storage()).unwrap();
            Commit {
                epoch: g.mls.epoch().as_u64(),
                commit: lobby().wrap(&commit.tls_serialize_detached().unwrap()),
                group_info: Vec::new(),
                tree: Vec::new(),
            }
        };
        let err = kim
            .apply(&lobby(), handing_over.epoch, &handing_over.commit)
            .unwrap_err();
        assert!(err.to_string().contains("to another device"), "{err}");
        assert_eq!(kim.epoch(&room()), Some(1), "not applied");
        assert!(kim.take_joins().is_empty());
        let members = kim.members(&room());
        assert_eq!(members.len(), 2);
        assert!(members.iter().all(|m| m.address != "eve@example.org"));
    }
    // Bo's device still renews its own keys, as before.
    let update = bo.update(&lobby()).unwrap().expect("a commit");
    let epoch = server.commit(&update).expect("accepted");
    bo.accepted(&room(), epoch).unwrap();
    assert_eq!(
        kim.apply(&lobby(), update.epoch, &update.commit).unwrap(),
        Applied::Merged
    );
    hears(&mut bo, &mut kim);
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_renew_their_own_keys() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let before = bo.groups[&room()].epochs.back().unwrap().base.clone();

    // Kim renews her keys: a commit with nothing in it but her new path.
    let update = kim.update(&lobby()).unwrap().expect("a commit");
    assert_eq!(kim.update(&lobby()).unwrap(), None, "one at a time");
    let epoch = server.commit(&update).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), update.epoch, &update.commit).unwrap(),
        Applied::Merged
    );
    assert!(bo.take_removals().is_empty());
    assert_eq!(bo.epoch(&room()), Some(2));
    assert_eq!(bo.members(&room()).len(), 2);
    let after = bo.groups[&room()].epochs.back().unwrap().base.clone();
    assert_ne!(before, after, "the group's keys are new");
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    // One that loses the race is dropped and can be made again.
    let lost = bo.update(&lobby()).unwrap().expect("a commit");
    let won = kim.update(&lobby()).unwrap().expect("a commit");
    let epoch = server.commit(&won).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(server.commit(&lost), None);
    bo.rejected(&room());
    server.catch_up(&mut bo);
    hears(&mut bo, &mut kim);
    // A device that joins later reads the GroupInfo an update left.
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
}

#[tokio::test(flavor = "multi_thread")]
async fn removals_by_other_accounts_are_reported() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Kim takes Sam out, with no reason anyone else can see.
    let removal = kim
        .tidy(&lobby(), &|m| m.address != "sam@example.org")
        .unwrap()
        .expect("a commit");
    let epoch = server.commit(&removal).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    // Bo merges it, as everyone does, and is told who removed whom.
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    let reported = bo.take_removals();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].room, room());
    assert_eq!(reported[0].target.address, "sam@example.org");
    assert_eq!(reported[0].by.address, "kim@example.org");
    assert!(bo.take_removals().is_empty());
    assert_eq!(
        sam.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Removed
    );

    // An account taking out its own device is nobody else's business.
    let mut kim2 = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim2);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);
    let own = kim2.id().to_string();
    let removal = kim
        .tidy(&lobby(), &|m| m.device != own)
        .unwrap()
        .expect("a commit");
    let epoch = server.commit(&removal).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    assert!(bo.take_removals().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_under_a_borrowed_address_is_reported() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    // A device that claims Kim's address with a certificate of its own...
    let mut fake = Device::open(None).await.unwrap();
    fake.bind("kim@example.org").await.unwrap();
    fake.set_secret(AccountSecret::generate()).await.unwrap();
    join(&mut server, &mut fake);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);
    // ...takes Kim's real device out. It is not Kim's account doing so.
    let real = kim.id().to_string();
    let removal = fake
        .tidy(&lobby(), &|m| m.device != real)
        .unwrap()
        .expect("a commit");
    let epoch = server.commit(&removal).expect("accepted");
    fake.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    let reported = bo.take_removals();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].target.device, real);
    assert!(!reported[0].target.same_account(&reported[0].by));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_of_another_layout_is_not_opened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    let device = Device::open(Some(&path)).await.unwrap();
    drop(device);
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE hermod_device SET value = '1' WHERE key = 'format'")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    let err = Device::open(Some(&path)).await.unwrap_err();
    assert!(err.to_string().contains("older Hermod"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_encrypted_key_store_needs_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    let key = [7u8; 32];
    if !cipher_available().await {
        // Built without SQLCipher: asking for encryption is refused, not
        // quietly skipped.
        let err = Device::open_with_key(Some(&path), Some(&key))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<NoCipher>().is_some(), "{err}");
        return;
    }
    let device = Device::open_with_key(Some(&path), Some(&key))
        .await
        .unwrap();
    let id = device.id().to_string();
    drop(device);
    // The file does not read as a database, nor show what is in it.
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(!bytes.windows(id.len()).any(|w| w == id.as_bytes()));
    // It opens with its key only.
    assert!(Device::open(Some(&path)).await.is_err());
    assert!(
        Device::open_with_key(Some(&path), Some(&[8u8; 32]))
            .await
            .is_err()
    );
    let again = Device::open_with_key(Some(&path), Some(&key))
        .await
        .unwrap();
    assert_eq!(again.id(), id);
}

#[test]
fn a_move_signature_covers_its_rooms_and_version() {
    let admin = AccountSecret::generate();
    let signature = admin.sign_move("old", "new", 7);
    let check = |from: &str, to: &str, version: u64| {
        hermod_proto::keys::verify(
            &admin.identity_key(),
            &hermod_proto::keys::channel_move_message(from, to, version),
            &signature,
        )
    };
    assert!(check("old", "new", 7));
    // Played again at another version, or for other rooms, it fails.
    assert!(!check("old", "new", 8));
    assert!(!check("old", "other", 7));
    assert!(!check("new", "old", 7));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_is_copied_before_an_update_changes_its_layout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    // Encrypted as the apps' are, where the build can.
    let key = cipher_available().await.then_some([7u8; 32]);
    let raw = |file: std::path::PathBuf| async move {
        let mut options = SqliteConnectOptions::new().filename(file);
        if let Some(key) = &key {
            options = options.pragma("key", cipher_pragma(key).to_string());
        }
        options.connect().await.unwrap()
    };

    // A new store, and one that is up to date: nothing to copy.
    let device = Device::open_with_key(Some(&path), key.as_ref())
        .await
        .unwrap();
    let id = device.id().to_string();
    drop(device);
    drop(
        Device::open_with_key(Some(&path), key.as_ref())
            .await
            .unwrap(),
    );
    assert!(store_copies(&path).is_empty());

    // As an older Hermod left it: the newest migration not run yet.
    let mut conn = raw(path.clone()).await;
    let last: i64 = sqlx::query_scalar("SELECT max(version) FROM _openmls_sqlx_migrations")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    sqlx::query("DELETE FROM _openmls_sqlx_migrations WHERE version = ?")
        .bind(last)
        .execute(&mut conn)
        .await
        .unwrap();
    // The copy made before the update.
    copy_before_migrating(&mut conn, &path).await.unwrap();
    conn.close().await.unwrap();
    let copy = store_copy_path(&path, last);
    assert_eq!(store_copies(&path), vec![copy.clone()]);
    if key.is_some() {
        let bytes = std::fs::read(&copy).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
    }
    // The copy opens with the same key, as it was before the update.
    let mut conn = raw(copy.clone()).await;
    let kept: String = sqlx::query_scalar("SELECT value FROM hermod_device WHERE key = 'id'")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept, id);
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _openmls_sqlx_migrations")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert!(!applied.contains(&last), "{applied:?}");
    conn.close().await.unwrap();

    // One still there is from an update that did not finish: it is kept
    // as it was, not replaced by a copy of the half-updated store.
    let before = std::fs::read(&copy).unwrap();
    let mut conn = raw(path.clone()).await;
    copy_before_migrating(&mut conn, &path).await.unwrap();
    conn.close().await.unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), before);

    // Once the store has opened after the update, the copy, which holds
    // secrets deleted since, goes.
    let device = Device::open_with_key(Some(&path), key.as_ref())
        .await
        .unwrap();
    assert_eq!(device.id(), id);
    assert!(store_copies(&path).is_empty());

    // Logging out for good deletes any copy with the store.
    std::fs::write(store_copy_path(&path, 1), "left over").unwrap();
    device.destroy().await.unwrap();
    assert!(store_copies(&path).is_empty());
    assert!(!path.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn sealing_adds_at_most_audio_seal_bytes() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let added: Vec<usize> = (0..70_000u32)
        .map(|_| kim.encrypt_audio(&room(), &turn, &[0u8; 24]).unwrap().len() - 24)
        .collect();
    assert_eq!(added[0], crate::AUDIO_SEAL_LEAST);
    // A key store that has run fewer than 256 times: a byte under the
    // most, which `what_sealing_adds_follows_the_counts` reaches.
    assert_eq!(
        added.iter().max(),
        Some(&(crate::AUDIO_SEAL_BYTES - 1)),
        "long turns reach it"
    );
    assert!(added.is_sorted());
    // What a server counts on when it holds a talk to a quality.
    assert_eq!(
        crate::AUDIO_SEAL_BYTES,
        hermod_proto::moderation::AUDIO_SEAL_ROOM as usize
    );
    assert_eq!(
        crate::AUDIO_SEAL_LEAST,
        hermod_proto::moderation::AUDIO_SEAL_LEAST as usize
    );
}

/// The size of a sealed packet of sound says how long the sound in it
/// is in bytes and how many packets the device has sealed, and nothing
/// of what the sound is: a server that sees every size learns no word
/// from them.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_said_does_not_change_a_sealed_packets_size() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let commit = join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    drop(commit);
    // Two talks of 600 packets, each packet as long as the other
    // talk's, with nothing else alike: silence in one, and bytes that
    // differ from packet to packet in the other.
    let lengths = |i: usize| [30, 60, 120, 180, 90, 48][i % 6];
    let (quiet, loud) = (new_turn(), new_turn());
    let mut sizes = [Vec::new(), Vec::new()];
    for i in 0..600usize {
        let silence = vec![0u8; lengths(i)];
        let speech: Vec<u8> = (0..lengths(i))
            .map(|n| (n * 31 + i * 17 + 5) as u8)
            .collect();
        sizes[0].push(kim.encrypt_audio(&room(), &quiet, &silence).unwrap().len());
        sizes[1].push(bo.encrypt_audio(&room(), &loud, &speech).unwrap().len());
    }
    assert_eq!(sizes[0], sizes[1]);
    // And each size is the sound's and what the count adds.
    for (i, size) in sizes[0].iter().enumerate() {
        let count = match i {
            0..8 => 0,
            8..256 => 1,
            _ => 2,
        };
        assert_eq!(*size, lengths(i) + crate::AUDIO_SEAL_LEAST + count, "{i}");
    }
}

/// What SFrame's header takes, by the counts in it: a frame's number
/// in its run, and the run's number in the key id.
#[test]
fn what_sealing_adds_follows_the_counts() {
    let added = |runs: u64, frame: u64| {
        let id = MlsKeyId::try_new(
            run_context(runs, u64::MAX) | 1,
            255u64,
            65_535u64,
            key_id_bits(),
        )
        .unwrap();
        let key = EncryptionKey::derive_from_mls(SFRAME, &BaseKey(&[7u8; 32]), id).unwrap();
        let mut counter = MonotonicCounter::with_start_value(frame, u64::MAX);
        let sealed =
            MediaFrame::try_with_meta_data(&mut counter, [0u8; 30].as_slice(), b"x".as_slice())
                .unwrap()
                .encrypt(&key)
                .unwrap();
        // The epoch byte and the wrap's tag come on top.
        wrap_frame(&[9u8; 32], 5, sealed.sframe_cipher_text())
            .unwrap()
            .len()
            - 30
    };
    assert_eq!(added(1, 0), AUDIO_SEAL_LEAST);
    assert_eq!(added(1, 7), AUDIO_SEAL_LEAST);
    assert_eq!(added(1, 8), AUDIO_SEAL_LEAST + 1);
    assert_eq!(added(1, 256), AUDIO_SEAL_LEAST + 2);
    assert_eq!(added(255, 65_536), AUDIO_SEAL_LEAST + 3);
    // The key id grows once, at the 256th run, for good: the count of
    // runs has 16 bits.
    assert_eq!(added(256, 0), AUDIO_SEAL_LEAST + 1);
    assert_eq!(added(65_535, 65_536), AUDIO_SEAL_BYTES);
    assert_eq!(added(65_535, (1 << 24) - 1), AUDIO_SEAL_BYTES);
}

#[tokio::test(flavor = "multi_thread")]
async fn members_given_different_changes_see_that_the_group_split() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();
    let now = 1_000_000;

    // In the same group, each sees that the other is.
    let mark = kim.seal_epoch_mark(&lobby(), now, &[]).unwrap();
    assert!(Device::is_epoch_mark(&mark));
    assert!(!Device::is_epoch_mark(
        &kim.encrypt(&room(), b"a note").unwrap()
    ));
    let opened = bo.open_epoch_mark(&lobby(), &mark, now + 7).unwrap();
    assert_eq!(opened.member.address, "kim@example.org");
    assert_eq!(opened.view, GroupView::Same);
    // When it was signed, not when it was opened.
    assert_eq!(opened.at, now);
    assert!(opened.heads.is_empty());
    // It names nobody and shows nothing to someone without the room's
    // key, and an old one, or one changed on the way, is not taken.
    assert!(!String::from_utf8_lossy(&mark).contains("example.org"));
    assert!(bo.open_epoch_mark(&RoomKey::random(), &mark, now).is_none());
    assert!(
        bo.open_epoch_mark(&lobby(), &mark, now + EPOCH_MARK_SECONDS + 1)
            .is_none()
    );
    let mut bent = mark.clone();
    *bent.last_mut().unwrap() ^= 1;
    assert!(bo.open_epoch_mark(&lobby(), &bent, now).is_none());
    // Someone who is not in the group says nothing about it.
    let mut eve = accounts.device("eve@example.org").await;
    assert!(eve.seal_epoch_mark(&lobby(), now, &[]).is_none());

    // A hostile server gives Kim one change for the epoch and Bo
    // another: Sam joins in what Kim sees, Ana in what Bo sees.
    let mut sam = accounts.device("sam@example.org").await;
    let mut ana = accounts.device("ana@example.org").await;
    let (epoch, info, tree) = (
        server.epoch.unwrap(),
        server.group_info.clone(),
        server.tree.clone(),
    );
    let sam_join = sam.join(&lobby(), epoch, &info, &tree, &[]).unwrap();
    let ana_join = ana.join(&lobby(), epoch, &info, &tree, &[]).unwrap();
    assert_eq!(
        kim.apply(&lobby(), sam_join.epoch, &sam_join.commit)
            .unwrap(),
        Applied::Merged
    );
    assert_eq!(
        bo.apply(&lobby(), ana_join.epoch, &ana_join.commit)
            .unwrap(),
        Applied::Merged
    );
    assert_eq!(kim.epoch(&room()), bo.epoch(&room()));
    // They no longer hear each other, and each one's mark tells the
    // other why.
    let frame = kim.encrypt(&room(), b"opus frame").unwrap();
    assert!(bo.decrypt(&room(), &frame, |_| true).is_err());
    let from_kim = kim.seal_epoch_mark(&lobby(), now, &[]).unwrap();
    let from_bo = bo.seal_epoch_mark(&lobby(), now, &[]).unwrap();
    assert_eq!(
        bo.open_epoch_mark(&lobby(), &from_kim, now).unwrap().view,
        GroupView::Split
    );
    assert_eq!(
        kim.open_epoch_mark(&lobby(), &from_bo, now).unwrap().view,
        GroupView::Split
    );
    // A mark from the epoch before says nothing.
    assert_eq!(
        kim.open_epoch_mark(&lobby(), &mark, now).unwrap().view,
        GroupView::OtherEpoch
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_comes_in_says_what_it_joined_with() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    assert!(kim.take_joins().is_empty());

    // Bo's device puts a note into its join. Kim's reads it when it
    // applies the commit, with the group as it was before Bo came in.
    let mut bo = accounts.device("bo@example.org").await;
    let c = bo
        .join(
            &lobby(),
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            b"the ticket",
        )
        .unwrap();
    bo.accepted(&room(), server.commit(&c).unwrap()).unwrap();
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    let joins = kim.take_joins();
    assert_eq!(joins.len(), 1);
    let joined = &joins[0];
    assert_eq!(joined.room, room());
    assert_eq!(joined.member.address, "bo@example.org");
    assert_eq!(
        joined.member.identity_key,
        accounts.secret("bo@example.org").identity_key()
    );
    assert_eq!(joined.note, b"the ticket");
    assert_eq!(joined.before.len(), 1);
    assert_eq!(joined.before[0].address, "kim@example.org");
    assert!(!joined.had_place());
    // Read once.
    assert!(kim.take_joins().is_empty());

    // A second device of Bo's comes in with no note: the account had a
    // place already.
    let mut second = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut second);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();
    bo.apply(&lobby(), c.epoch, &c.commit).unwrap();
    let joins = kim.take_joins();
    assert_eq!(joins.len(), 1);
    assert!(joins[0].note.is_empty());
    assert!(joins[0].had_place());
    assert_eq!(joins[0].before.len(), 2);
    // So does one under new keys: the account changed its keys.
    let mut new_keys = joins[0].clone();
    new_keys.member.identity_key = AccountSecret::generate().identity_key();
    new_keys.member.address = "Bo@Example.Org".into();
    assert!(new_keys.had_place());
    new_keys.member.address = "ana@example.org".into();
    assert!(!new_keys.had_place());
    assert_eq!(bo.take_joins().len(), 1);

    // A member's own commit is no join.
    let c = kim.update(&lobby()).unwrap().unwrap();
    kim.accepted(&room(), server.commit(&c).unwrap()).unwrap();
    bo.apply(&lobby(), c.epoch, &c.commit).unwrap();
    assert!(bo.take_joins().is_empty());

    // The note is under the joining device's signature: a commit whose
    // note was changed on the way is not applied.
    let mut sam = accounts.device("sam@example.org").await;
    let c = sam
        .join(
            &lobby(),
            server.epoch.unwrap(),
            &server.group_info,
            &server.tree,
            b"one",
        )
        .unwrap();
    let opened = lobby().unwrap(&c.commit).unwrap();
    let at = opened
        .windows(3)
        .position(|w| w == b"one")
        .expect("the note is in the commit as written");
    let mut changed = opened.clone();
    changed[at..at + 3].copy_from_slice(b"two");
    assert!(
        kim.apply(&lobby(), c.epoch, &lobby().wrap(&changed))
            .is_err()
    );
    assert!(kim.take_joins().is_empty());
}

#[test]
fn an_account_signs_a_channel_action_for_its_room() {
    use hermod_proto::due::ActionKind;
    let kim = AccountSecret::generate();
    let kick = kim.sign_channel_action("r", (&[1; 48], 7), "Sam@Example.net", ActionKind::Kick, 9);
    let action = kick.open("r").expect("opens for its room");
    assert_eq!(action.account, hermod_proto::account_key("sam@example.net"));
    assert_eq!(
        (action.epoch, action.kind, action.at),
        (7, ActionKind::Kick, 9)
    );
    assert_eq!(kick.by, kim.identity_key());
    assert!(kick.open("s").is_none());
}

#[test]
fn an_account_signs_tickets_and_joins() {
    let kim = AccountSecret::generate();
    let terms = hermod_proto::TicketTerms {
        guest: Some(3600),
        listener: true,
        ..Default::default()
    };
    let ticket = hermod_proto::JoinTicket::random();
    let record = kim.sign_ticket(
        "r",
        "kim@example.org",
        (&ticket.hash(), &ticket.key()),
        &terms,
        5,
    );
    assert!(record.holds("r", &kim.identity_key()));
    assert!(!record.holds("r", &AccountSecret::generate().identity_key()));
    assert_eq!(record.terms(), terms);
    assert_eq!(record.hash, ticket.hash());
    assert_eq!(record.key, ticket.key());
    let sam = AccountSecret::generate();
    let accept = sam.sign_join_accept("r", "sam@example.net", &ticket, 3600, true, 9);
    assert!(accept.holds("r", &sam.identity_key()));
    assert!(!accept.holds("r", &kim.identity_key()));
    assert!(record.fits(&accept));
    assert!(record.taken_with("r", &accept));
    // Signed for another ticket, it is not taken with this one, though
    // the terms are the same.
    let other = hermod_proto::JoinTicket::random();
    let wrong = sam.sign_join_accept("r", "sam@example.net", &other, 3600, true, 9);
    assert!(wrong.holds("r", &sam.identity_key()));
    assert!(!record.taken_with("r", &wrong));
    // Nor is one that names this ticket and was proved with another:
    // what a server that knows the hash could put together.
    let forged = hermod_proto::JoinAccept {
        ticket: record.hash.clone(),
        ..wrong
    };
    assert!(record.fits(&forged) && !record.taken_with("r", &forged));
}

/// A newcomer from `address` joins, and Kim's and Bo's devices catch up.
async fn newcomer(
    accounts: &mut Accounts,
    server: &mut Server,
    (kim, bo): (&mut Device, &mut Device),
    address: &str,
) -> Device {
    let mut device = accounts.device(address).await;
    join(server, &mut device);
    server.catch_up(kim);
    server.catch_up(bo);
    device
}

/// `device`'s place in the group as `seen_by` has it.
fn leaf_of(seen_by: &mut Device, device: &Device) -> u32 {
    seen_by
        .members(&room())
        .into_iter()
        .find(|m| m.device == device.id())
        .expect("in the group")
        .leaf
}

/// Kim's device takes the place `leaf` out with `backing`, or with none
/// at all; Bo's device merges the commit and says how it judged it.
fn taken_out(
    server: &mut Server,
    (kim, bo): (&mut Device, &mut Device),
    leaf: u32,
    backing: Option<Backing>,
) -> Removal {
    let commit = match backing {
        Some(backing) => kim.remove(
            &lobby(),
            &CommitBacking {
                dues: vec![hermod_proto::due::Removal { leaf, backing }],
                refresh: false,
            },
        ),
        None => kim.tidy(&lobby(), &|m: &Member| m.leaf != leaf),
    }
    .unwrap()
    .expect("a commit");
    let epoch = server.commit(&commit).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), commit.epoch, &commit.commit).unwrap(),
        Applied::Merged
    );
    let mut reported = bo.take_removals();
    assert_eq!(reported.len(), 1, "every removal is reported");
    reported.remove(0)
}

fn group_of(device: &mut Device) -> (Vec<u8>, u64) {
    let g = device.group(&room()).unwrap();
    (g.mls.group_id().as_slice().to_vec(), g.mls.epoch().as_u64())
}

/// Every removal is judged by what the commit says backs it: some by the
/// device alone, others as far as signatures go, for the app to finish;
/// with no backing, or a wrong one, it is not called for.
#[tokio::test(flavor = "multi_thread")]
async fn each_removal_is_judged_by_what_backs_it() {
    use hermod_proto::due::{ActionKind, ClosureKind, ServerAccountClosure};
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let now = now_secs() as u64;

    // Nothing at all backs it.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam1@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(&mut server, (&mut kim, &mut bo), leaf, None);
    assert_eq!(
        (r.backing, r.verdict),
        (None, Verdict::Uncalled(Uncalled::NoBacking))
    );
    assert_eq!(
        (r.target.address.as_str(), r.by.address.as_str()),
        ("sam1@example.org", "kim@example.org")
    );

    // The device's own leave is enough on its own; another's is not.
    let mut sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam2@example.org",
    )
    .await;
    let leave = sam.sign_leave(&room()).expect("in the group");
    // Kept until it is marked sent.
    assert_eq!(sam.unsent_leaves(), std::slice::from_ref(&leave));
    sam.leave_sent(&room());
    assert!(sam.unsent_leaves().is_empty());
    let leaf = leaf_of(&mut bo, &sam);
    assert_eq!(leave.leaf, leaf);
    // The group and epoch a staff action is bound to are the group's.
    let (group, epoch) = bo.group_epoch(&room()).unwrap();
    assert_eq!(
        (group.as_slice(), epoch),
        (leave.group.as_slice(), sam.epoch(&room()).unwrap())
    );
    assert_eq!(kim.group_epoch("another room"), None);
    let others = bo.sign_leave(&room()).unwrap();
    let wrong = SignedLeave { leaf, ..others };
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Left { leave: wrong }),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam3@example.org",
    )
    .await;
    let mut sam = sam;
    let leave = sam.sign_leave(&room()).unwrap();
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Left { leave }),
    );
    assert_eq!(r.verdict, Verdict::Called);

    // A kick signed for this group, at an epoch the place was there in.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam4@example.org",
    )
    .await;
    let staff = accounts.secret("kim@example.org");
    let kick = |group: (&[u8], u64), who: &str| Backing::Kick {
        action: Box::new(staff.sign_channel_action(&room(), group, who, ActionKind::Kick, now)),
    };
    let (group, epoch) = group_of(&mut kim);
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(kick((&group, epoch), "sam4@example.org")),
    );
    assert_eq!(r.verdict, Verdict::Check);
    // One for another account, or another group, is no backing.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam5@example.org",
    )
    .await;
    let (group, epoch) = group_of(&mut kim);
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(kick((&group, epoch), "sam1@example.org")),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam5@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(kick((&[9; 48], epoch), "sam5@example.org")),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));
    // A kick from before the account came in again takes out nothing.
    let (group, epoch) = group_of(&mut kim);
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam5@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(kick((&group, epoch), "sam5@example.org")),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::AfterKick));

    // The account's own list of its devices, without this one.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam6@example.org",
    )
    .await;
    let secret = accounts.secret("sam6@example.org");
    let device_key = bo
        .members(&room())
        .into_iter()
        .find(|m| m.device == sam.id())
        .unwrap()
        .device_key;
    let without = secret.sign_device_list("sam6@example.org", 2, Vec::new());
    let with = secret.sign_device_list(
        "sam6@example.org",
        3,
        vec![hermod_proto::keys::DeviceEntry {
            device: sam.id().to_string(),
            key: device_key,
        }],
    );
    let leaf = leaf_of(&mut bo, &sam);
    let devices = |list| Backing::Devices {
        address: "sam6@example.org".into(),
        list,
    };
    let r = taken_out(&mut server, (&mut kim, &mut bo), leaf, Some(devices(with)));
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam6@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(devices(without)),
    );
    assert_eq!(r.verdict, Verdict::Check);
    // A list under another key: the account's after a change of keys,
    // for the app to check against the key it holds for them. Never for
    // another account.
    let new_keys = AccountSecret::generate();
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam6@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(devices(new_keys.sign_device_list(
            "sam6@example.org",
            4,
            Vec::new(),
        ))),
    );
    assert_eq!(r.verdict, Verdict::Check);
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam6@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Devices {
            address: "eve@example.org".into(),
            list: new_keys.sign_device_list("eve@example.org", 4, Vec::new()),
        }),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));

    // A guest's own acceptance, once its time is over.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam7@example.org",
    )
    .await;
    let guest = accounts.secret("sam7@example.org");
    let ticket = hermod_proto::JoinTicket::random();
    let accept = |at| Backing::GuestEnded {
        accept: Box::new(guest.sign_join_accept(
            &room(),
            "sam7@example.org",
            &ticket,
            3600,
            false,
            at,
        )),
    };
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(&mut server, (&mut kim, &mut bo), leaf, Some(accept(now)));
    assert_eq!(
        r.verdict,
        Verdict::Uncalled(Uncalled::BadBacking),
        "not over yet"
    );
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam7@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(accept(now - 7200)),
    );
    assert_eq!(r.verdict, Verdict::Check);

    // A closure of this account, and the rules, for the app to check.
    let closure = |account: &str| Backing::Closed {
        closure: ServerAccountClosure {
            account: account.into(),
            kind: ClosureKind::Deleted,
            at: now,
            key: "k1".into(),
            signature: vec![1; 64],
        },
    };
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam8@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(closure("sam9@example.org")),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam8@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(closure("Sam8@example.org")),
    );
    assert_eq!(r.verdict, Verdict::Check);
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam9@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Rules { version: 3 }),
    );
    assert_eq!(r.verdict, Verdict::Check);
    assert_eq!(r.backing, Some(Backing::Rules { version: 3 }));
    // A join the committer turned down: the app checks its own record.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam11@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Refused),
    );
    assert_eq!(r.verdict, Verdict::Check);

    // Idle: only a place this device itself saw unchanged for that long,
    // and never for fewer days than the least.
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam10@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Idle { days: 30 }),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::NotIdle));
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam10@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    bo.skew = 31 * 86_400;
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Idle { days: 29 }),
    );
    assert_eq!(r.verdict, Verdict::Uncalled(Uncalled::BadBacking));
    bo.skew = 0;
    let sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam10@example.org",
    )
    .await;
    let leaf = leaf_of(&mut bo, &sam);
    bo.skew = 31 * 86_400;
    let r = taken_out(
        &mut server,
        (&mut kim, &mut bo),
        leaf,
        Some(Backing::Idle { days: 30 }),
    );
    assert_eq!(r.verdict, Verdict::Called);
}

/// A device finds idle the members whose keys it has seen unchanged for
/// long enough by its own clock; a renewal of one's own keys counts as
/// heard from, and a device that came in lately finds nobody idle.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_renews_its_keys_is_not_idle() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    assert!(kim.quiet_members(&room(), 30).is_empty());

    kim.skew = 31 * 86_400;
    let mut quiet: Vec<String> = kim
        .quiet_members(&room(), 30)
        .into_iter()
        .map(|m| m.address)
        .collect();
    quiet.sort();
    assert_eq!(quiet, ["bo@example.org", "sam@example.org"]);
    let renewal = bo.update(&lobby()).unwrap().expect("a commit");
    bo.accepted(&room(), server.commit(&renewal).unwrap())
        .unwrap();
    server.catch_up(&mut kim);
    let quiet: Vec<String> = kim
        .quiet_members(&room(), 30)
        .into_iter()
        .map(|m| m.address)
        .collect();
    assert_eq!(quiet, ["sam@example.org"]);

    // A device that came in lately has seen nobody for long.
    let mut lee = accounts.device("lee@example.org").await;
    join(&mut server, &mut lee);
    assert!(lee.quiet_members(&room(), 30).is_empty());
}

/// Kim's device carries `dues`, with `check` for what only the app can
/// tell, and the server takes the commit if there is one.
fn carried(server: &mut Server, kim: &mut Device, dues: &[(u64, Due)], check: bool) -> Carried {
    let carried = kim.carry(&lobby(), dues, &|_, _| check).unwrap();
    if let Some(commit) = &carried.commit {
        let epoch = server.commit(commit).expect("accepted");
        kim.accepted(&room(), epoch).unwrap();
    }
    carried
}

/// A device carries out what is called for in one commit, and refuses
/// the rest with a reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_carries_dues_or_says_why_not() {
    use hermod_proto::due::{ActionKind, Due, DueRefusal};
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let mut sam = newcomer(
        &mut accounts,
        &mut server,
        (&mut kim, &mut bo),
        "sam@example.org",
    )
    .await;
    let now = now_secs() as u64;
    let staff = accounts.secret("kim@example.org");
    let (group, epoch) = group_of(&mut kim);
    let kick = |group: &[u8]| Due::Kicked {
        action: Box::new(staff.sign_channel_action(
            &room(),
            (group, epoch),
            "sam@example.org",
            ActionKind::Kick,
            now,
        )),
    };
    let guest = accounts.secret("sam@example.org");
    let ticket = hermod_proto::JoinTicket::random();
    let pass = Due::GuestEnded {
        account: "sam@example.org".into(),
        accept: Box::new(guest.sign_join_accept(
            &room(),
            "sam@example.org",
            &ticket,
            3600,
            false,
            now,
        )),
    };
    let gone = Due::Left {
        leave: SignedLeave {
            leaf: 40,
            ..sam.sign_leave(&room()).unwrap()
        },
    };

    // A device not in the group carries nothing.
    let mut eve = accounts.device("eve@example.org").await;
    let none = eve
        .carry(&lobby(), &[(1, Due::Refresh)], &|_, _| true)
        .unwrap();
    assert!(none.commit.is_none());
    assert_eq!(none.refused, [(1, DueRefusal::NotInGroup)]);

    // Nothing here is called for: each says why.
    let c = carried(
        &mut server,
        &mut kim,
        &[
            (1, kick(&[9; 48])),
            (2, pass),
            (3, gone),
            (4, Due::Idle { days: 29 }),
            (5, Due::Idle { days: 30 }),
            (6, Due::Rules),
            (7, kick(&group)),
        ],
        false,
    );
    assert!(c.commit.is_none());
    assert!(c.dues.is_empty() && c.later.is_empty());
    assert_eq!(
        c.refused,
        [
            (1, DueRefusal::BadBacking),
            (2, DueRefusal::NotYet),
            (3, DueRefusal::TooOld),
            (4, DueRefusal::BadBacking),
            (5, DueRefusal::NotYet),
            (7, DueRefusal::BadBacking),
        ]
    );

    // The kick, as the app finds it holds, with a refresh: one commit.
    let c = carried(
        &mut server,
        &mut kim,
        &[(7, kick(&group)), (8, Due::Refresh)],
        true,
    );
    assert_eq!(c.dues, [7, 8]);
    assert!(c.refused.is_empty());
    let commit = c.commit.unwrap();
    assert_eq!(
        bo.apply(&lobby(), commit.epoch, &commit.commit).unwrap(),
        Applied::Merged
    );
    let r = bo.take_removals();
    assert_eq!(r.len(), 1);
    assert_eq!(
        (r[0].target.address.as_str(), r[0].verdict),
        ("sam@example.org", Verdict::Check)
    );
    assert_eq!(
        sam.apply(&lobby(), commit.epoch, &commit.commit).unwrap(),
        Applied::Removed
    );

    // Refreshes asked for again within four hours make no more commits.
    for n in 9..12 {
        let c = carried(&mut server, &mut kim, &[(n, Due::Refresh)], true);
        assert!(c.commit.is_none());
        assert_eq!(c.refused, [(n, DueRefusal::NotYet)]);
    }
    kim.skew = hermod_proto::due::REFRESH_FLOOR_SECONDS as i64;
    let c = carried(&mut server, &mut kim, &[(12, Due::Refresh)], true);
    assert!(c.commit.is_some());
    assert_eq!(c.dues, [12]);
}

/// A device that came into the group after a quiet member has no word
/// of when that member last renewed its keys: it takes nobody out as
/// idle itself, and does not count it against a device whose own record
/// is long enough. A place it saw come in lately it does count.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_came_in_later_takes_nobody_out_as_idle_nor_reports_it() {
    use hermod_proto::due::Due;
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    // A month on, by everyone's clock but Sam's: Ana comes in.
    kim.skew = 31 * 86_400;
    let mut ana = accounts.device("ana@example.org").await;
    ana.skew = 31 * 86_400;
    join(&mut server, &mut ana);
    server.catch_up(&mut kim);
    let idle = [(1, Due::Idle { days: 30 })];
    let c = carried(&mut server, &mut ana, &idle, true);
    assert!(c.commit.is_none());
    assert_eq!(c.refused, [(1, hermod_proto::due::DueRefusal::NotYet)]);
    // Kim saw Sam unchanged for a month, and Ana come in just now.
    let c = carried(&mut server, &mut kim, &idle, true);
    assert_eq!(c.dues, [1]);
    let left: Vec<String> = kim
        .members(&room())
        .into_iter()
        .map(|m| m.address)
        .collect();
    assert_eq!(left.len(), 2);
    assert!(!left.iter().any(|a| a == "sam@example.org"), "{left:?}");
    server.catch_up(&mut ana);
    let removals = ana.take_removals();
    assert_eq!(removals.len(), 1);
    assert_eq!(removals[0].target.address, "sam@example.org");
    assert_eq!(removals[0].verdict, Verdict::Called);
}

/// A commit takes out at most 64 places; the rest wait for the next.
#[tokio::test(flavor = "multi_thread")]
async fn a_commit_takes_out_at_most_64_places() {
    use hermod_proto::due::{Due, MOST_REMOVALS};
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    for n in 0..=MOST_REMOVALS {
        let mut device = accounts.device(&format!("p{n}@example.org")).await;
        join(&mut server, &mut device);
    }
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), MOST_REMOVALS + 2);
    kim.skew = 31 * 86_400;
    let idle = [(1, Due::Idle { days: 30 })];
    let c = carried(&mut server, &mut kim, &idle, true);
    assert!(c.commit.is_some());
    assert!(c.dues.is_empty());
    assert_eq!(c.later, [1]);
    assert_eq!(kim.members(&room()).len(), 2);
    let c = carried(&mut server, &mut kim, &idle, true);
    assert_eq!(c.dues, [1]);
    assert_eq!(kim.members(&room()).len(), 1);
}

/// A group of `members` member devices of `maker`'s account for the
/// lobby, made at once as a large public channel grows over time, with
/// real credentials. Returns the group, its first member's signer, and
/// how long adding the others took.
fn crowd(
    maker: &Device,
    provider: &openmls_rust_crypto::OpenMlsRustCrypto,
    members: usize,
) -> (MlsGroup, SignatureKeyPair, std::time::Duration) {
    let room = room();
    let (signer, credential) = maker.membership(&room).unwrap();
    let group = new_group_id(&room, provider.crypto()).unwrap();
    let mut mls =
        MlsGroup::new_with_group_id(provider, &signer, &create_config(), group, credential)
            .unwrap();
    let packages: Vec<KeyPackage> = (1..members)
        .map(|_| {
            let (signer, credential) = maker.membership(&room).unwrap();
            KeyPackage::builder()
                .build(CIPHERSUITE, provider, &signer, credential)
                .unwrap()
                .key_package()
                .clone()
        })
        .collect();
    let at = std::time::Instant::now();
    mls.add_members(provider, &signer, &packages).unwrap();
    mls.merge_pending_commit(provider).unwrap();
    let took = at.elapsed();
    assert_eq!(mls.members().count(), members);
    (mls, signer, took)
}

/// The group's sealed GroupInfo and ratchet tree, as the server keeps
/// them.
fn kept(
    mls: &MlsGroup,
    signer: &SignatureKeyPair,
    provider: &impl OpenMlsProvider,
) -> (Vec<u8>, Vec<u8>) {
    let epoch = mls.epoch().as_u64();
    let info = mls
        .export_group_info(provider.crypto(), signer, false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let tree = mls.export_ratchet_tree().tls_serialize_detached().unwrap();
    (
        lobby().wrap_info(epoch, &info),
        lobby().wrap_tree(epoch, &tree),
    )
}

/// A group far larger than a GroupInfo holding its own tree could be
/// is joined: the tree comes apart, and the commits stay small.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_group_is_joined_with_its_tree_apart() {
    let mut accounts = Accounts::default();
    let maker = accounts.device("kim@example.org").await;
    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let (mut mls, signer, _) = crowd(&maker, &provider, 600);
    let epoch = mls.epoch().as_u64();
    let (info, tree) = kept(&mls, &signer, &provider);
    // With the tree in it, the GroupInfo would be over the cap.
    let whole = mls
        .export_group_info(provider.crypto(), &signer, true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    assert!(whole.len() > hermod_proto::MAX_GROUP_MESSAGE);
    // Without it, the GroupInfo is small: padded to the least size.
    assert_eq!(info.len(), 4096 + 40);
    assert!(tree.len() <= hermod_proto::MAX_TREE);

    let mut bo = accounts.device("bo@example.org").await;
    let c = bo.join(&lobby(), epoch, &info, &tree, &[]).unwrap();
    assert!(c.commit.len() <= hermod_proto::MAX_GROUP_MESSAGE);
    assert_eq!(c.group_info.len(), 4096 + 40);
    assert!(c.tree.len() <= hermod_proto::MAX_TREE);
    bo.accepted(&room(), epoch + 1).unwrap();
    // A member takes the join, and the two hear each other.
    let message = MlsMessageIn::tls_deserialize_exact(lobby().unwrap(&c.commit).unwrap())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = mls.process_message(&provider, message).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("not a commit");
    };
    mls.merge_staged_commit(&provider, *staged).unwrap();
    assert_eq!(mls.members().count(), 601);
    assert_eq!(bo.members(&room()).len(), 601);
    // The tree Bo hands on is the group's as the member has it.
    let (_, after) = kept(&mls, &signer, &provider);
    assert_eq!(
        lobby().unwrap_tree(epoch + 1, &c.tree).unwrap(),
        lobby().unwrap_tree(epoch + 1, &after).unwrap()
    );
}

/// A tree sealed for another epoch, or with another room's key, does
/// not open; one that opens but is not the GroupInfo's is refused by MLS.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_for_another_epoch_or_room_is_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let (zero, one) = (kim.create(&lobby()).unwrap().tree, server.tree.clone());
    kim.rejected(&room());
    let epoch = server.epoch.unwrap();
    let info = server.group_info.clone();
    let mut sam = accounts.device("sam@example.org").await;

    // The tree of epoch 0, offered for epoch 1.
    let err = sam.join(&lobby(), epoch, &info, &zero, &[]).unwrap_err();
    assert!(err.to_string().contains("ratchet tree"), "{err}");
    // Epoch 1's tree, sealed with another room's key.
    let other = RoomKey::for_channel("Den", "example.org", hermod_proto::Reach::Local);
    let plain = lobby().unwrap_tree(epoch, &one).unwrap();
    let err = sam
        .join(&lobby(), epoch, &info, &other.wrap_tree(epoch, &plain), &[])
        .unwrap_err();
    assert!(err.to_string().contains("ratchet tree"), "{err}");
    // A tree that opens, but is another group's: the GroupInfo does not
    // name it.
    let unrelated = lobby().unwrap_tree(0, &zero).unwrap();
    let err = sam
        .join(
            &lobby(),
            epoch,
            &info,
            &lobby().wrap_tree(epoch, &unrelated),
            &[],
        )
        .unwrap_err();
    assert!(err.to_string().contains("does not do"), "{err}");
    // GroupInfo and tree together are joined.
    join(&mut server, &mut sam);
}

/// Step 14's measurements: the sizes and times of a group with 2,000
/// member devices, as a large public channel has. Slow: run on its own,
/// built for release:
/// `cargo test -p hermod-e2ee --release --lib -- --ignored --nocapture a_group_of_two_thousand`.
/// The numbers are in encryption.md, under Limits.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement: run on its own, with --release"]
async fn a_group_of_two_thousand() {
    use std::time::Instant;
    const MEMBERS: usize = 2000;
    let mut accounts = Accounts::default();
    let maker = accounts.device("kim@example.org").await;
    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let (mut mls, signer, added) = crowd(&maker, &provider, MEMBERS);
    let epoch = mls.epoch().as_u64();
    let whole = mls
        .export_group_info(provider.crypto(), &signer, true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let (info, tree) = kept(&mls, &signer, &provider);

    // Someone new joins from the GroupInfo and the tree, as the apps do.
    let mut bo = accounts.device("bo@example.org").await;
    let at = Instant::now();
    let c = bo.join(&lobby(), epoch, &info, &tree, &[]).unwrap();
    let joined = at.elapsed();

    // A member applies that join.
    let at = Instant::now();
    let message = MlsMessageIn::tls_deserialize_exact(lobby().unwrap(&c.commit).unwrap())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = mls.process_message(&provider, message).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("not a commit");
    };
    mls.merge_staged_commit(&provider, *staged).unwrap();
    let applied = at.elapsed();

    // A member's own commit: one removal.
    let at = Instant::now();
    let (removal, _, _) = mls
        .remove_members(&provider, &signer, &[LeafNodeIndex::new(7)])
        .unwrap();
    let removed = at.elapsed();
    let removal = removal.tls_serialize_detached().unwrap();

    assert!(tree.len() <= hermod_proto::MAX_TREE);
    assert!(c.commit.len() <= hermod_proto::MAX_GROUP_MESSAGE);
    eprintln!("members: {MEMBERS}");
    eprintln!("adding them in one commit: {added:?}");
    eprintln!("a GroupInfo with the tree in it: {} bytes", whole.len());
    eprintln!("the GroupInfo, sealed: {} bytes", info.len());
    eprintln!("the ratchet tree, sealed: {} bytes", tree.len());
    eprintln!("joining from them: {joined:?}");
    eprintln!("the join's commit, sealed: {} bytes", c.commit.len());
    eprintln!("a member applying it: {applied:?}");
    eprintln!(
        "a member's removal commit: {} bytes, made in {removed:?}",
        removal.len()
    );
}

/// A history item opens with its own epoch's text history key, for its
/// room and group only, and only as its sender's device signed it.
#[tokio::test(flavor = "multi_thread")]
async fn a_history_item_opens_only_where_and_as_it_was_sent() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.open(None, "kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);

    let (epoch, item) = bo.seal_history_item(&room(), "m1", b"hello").unwrap();
    let opened = kim.open_history_item(&room(), epoch, &item).unwrap();
    assert_eq!(opened.note, b"hello");
    assert_eq!(opened.sender.address, "bo@example.org");
    assert_eq!(opened.ended, None);
    // Not as another epoch's, or another room's.
    assert!(kim.open_history_item(&room(), epoch - 1, &item).is_none());
    assert!(
        kim.open_history_item("another room", epoch, &item)
            .is_none()
    );

    // Sealed for another group of the room: it does not open.
    let key: [u8; 32] = {
        let g = bo.group(&room()).unwrap();
        g.epochs
            .back()
            .unwrap()
            .history
            .as_slice()
            .try_into()
            .unwrap()
    };
    let seal = |item: &SignedHistoryItem, group: &[u8]| {
        let plain = pad(&serde_json::to_vec(item).unwrap());
        account::seal(&key, &history_aad(&room(), group, epoch), &plain)
    };
    let group = bo
        .group(&room())
        .unwrap()
        .mls
        .group_id()
        .as_slice()
        .to_vec();
    let mut forged = SignedHistoryItem {
        id: "m2".into(),
        address: "bo@example.org".into(),
        device: bo.id.clone(),
        note: b"mine".to_vec(),
        signature: Vec::new(),
    };
    forged.signature = bo
        .device_key
        .sign(&forged.signed(&room(), &group, epoch))
        .to_bytes()
        .to_vec();
    assert!(
        kim.open_history_item(&room(), epoch, &seal(&forged, &group))
            .is_some()
    );
    assert!(
        kim.open_history_item(&room(), epoch, &seal(&forged, b"another group"))
            .is_none()
    );
    // Bo's device, which holds the key, cannot pass words off as Kim's:
    // her device signs her items.
    forged.address = "kim@example.org".into();
    forged.device = kim.id.clone();
    assert!(
        kim.open_history_item(&room(), epoch, &seal(&forged, &group))
            .is_none()
    );
    // Nor change what was signed, its id included.
    forged.address = "bo@example.org".into();
    forged.device = bo.id.clone();
    forged.id = "m3".into();
    assert!(
        kim.open_history_item(&room(), epoch, &seal(&forged, &group))
            .is_none()
    );
}

/// History items are padded to a multiple of 256 bytes: their sealed
/// size says only roughly how long they are.
#[tokio::test(flavor = "multi_thread")]
async fn history_items_hide_their_length_within_256_bytes() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut sealed = |note: &[u8]| bo.seal_history_item(&room(), "m1", note).unwrap().1.len();
    // The nonce and the tag around a whole number of 256-byte blocks.
    let short = sealed(b"hi");
    assert_eq!((short - 40) % 256, 0);
    assert_eq!(sealed(b"hello there"), short);
    assert_eq!(sealed(&[b'a'; 20]), short);
    let long = sealed(&[b'a'; 600]);
    assert_eq!((long - 40) % 256, 0);
    assert!(long > short);
    assert_eq!(pad(b"x").len() % 256, 0);
    assert_eq!(unpad(&pad(b"x")), Some(b"x".as_slice()));
}

/// A device that joins is handed the keys of the history before its
/// join, sealed to the key it made for that: then stored text and voice
/// of those epochs open for it. Only that key opens a bundle, a key the
/// joiner's device did not sign is not sealed to, and keys outside the
/// window are not kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_is_handed_the_keys_of_history_sealed_to_its_own_key() {
    use hermod_proto::handoff::Window;
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    bo.keep_history_keys(Duration::from_secs(3600), Duration::from_secs(3600));
    // Bo writes and talks in epoch 0, then the group moves on twice.
    let (epoch, stored) = bo
        .seal_history_item(&room(), "m1", b"before you came")
        .unwrap();
    assert_eq!(epoch, 0);
    let turn = new_turn();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    new_epochs(&mut accounts, &mut server, 2).await;
    server.catch_up(&mut bo);

    // Rae joins, and makes a key for the hand-off.
    let mut rae = accounts.device("rae@example.org").await;
    join(&mut server, &mut rae);
    server.catch_up(&mut bo);
    assert!(rae.open_history_item(&room(), 0, &stored).is_none());
    let key = rae.make_handoff_key(&room()).unwrap();
    assert_eq!(key.epoch, 3);
    // It is kept, signed, for when the bundle comes, after a restart too.
    assert_eq!(rae.handoff_keys(&room()), std::slice::from_ref(&key));

    // A key that Rae's device did not sign is not sealed to.
    let mut forged = key.clone();
    forged.key = vec![9; 32];
    assert!(
        bo.seal_history_bundle(&room(), &forged, |_| Window::NONE)
            .is_err()
    );

    let all = Window {
        text_from: Some(0),
        voice_from: Some(0),
    };
    let bundle = bo.seal_history_bundle(&room(), &key, |_| all).unwrap();
    assert_eq!(bundle.parts.len(), 1);
    // Epochs 0, 1 and 2: Rae has its own from 3 on.
    assert_eq!(bundle.epochs, 3);

    // Sealed to Rae's key, it opens with no other: not with a second key
    // Rae made.
    let other = rae.make_handoff_key(&room()).unwrap();
    assert!(
        rae.open_history_bundle(&room(), &other, all, &bundle.parts[0])
            .is_err()
    );
    // Rae's rules allow no text: the voice keys are kept, not the text.
    let voice_only = Window {
        text_from: None,
        voice_from: Some(0),
    };
    let opened = rae
        .open_history_bundle(&room(), &key, voice_only, &bundle.parts[0])
        .unwrap();
    assert_eq!(
        (
            opened.part,
            opened.parts,
            opened.text.len(),
            opened.voice.len()
        ),
        (0, 1, 0, 3)
    );
    assert_eq!(opened.window, voice_only);
    assert_eq!(opened.carrier.address, "bo@example.org");
    assert!(rae.open_history_item(&room(), 0, &stored).is_none());
    let played = rae.open_stored_audio(&room(), 0, &turn, &frame).unwrap();
    assert_eq!(played.payload, b"opus");
    assert_eq!(played.sender.unwrap().address, "bo@example.org");
}

/// With text allowed, a joiner reads what was written before it came,
/// signed by who wrote it; a window that starts after an epoch ended
/// hands nothing of it; and once its key is forgotten, a bundle sealed
/// to it opens no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_reads_stored_text_from_the_window_it_was_handed() {
    use hermod_proto::handoff::Window;
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    bo.keep_history_keys(Duration::from_secs(3600), Duration::from_secs(3600));
    let (_, stored) = bo
        .seal_history_item(&room(), "m1", b"before you came")
        .unwrap();
    new_epochs(&mut accounts, &mut server, 1).await;
    server.catch_up(&mut bo);
    let mut rae = accounts.device("rae@example.org").await;
    join(&mut server, &mut rae);
    server.catch_up(&mut bo);
    let key = rae.make_handoff_key(&room()).unwrap();

    // A window that starts after epoch 0 ended hands nothing of it.
    let later = Window {
        text_from: Some(now_secs() as u64 + 60),
        voice_from: None,
    };
    let none = bo.seal_history_bundle(&room(), &key, |_| later).unwrap();
    assert_eq!((none.epochs, none.parts.len()), (0, 1));
    let opened = rae
        .open_history_bundle(&room(), &key, later, &none.parts[0])
        .unwrap();
    assert_eq!(
        (opened.parts, opened.text.len(), opened.voice.len()),
        (1, 0, 0)
    );

    let text = Window {
        text_from: Some(0),
        voice_from: None,
    };
    let bundle = bo.seal_history_bundle(&room(), &key, |_| text).unwrap();
    rae.open_history_bundle(&room(), &key, text, &bundle.parts[0])
        .unwrap();
    let item = rae.open_history_item(&room(), 0, &stored).unwrap();
    assert_eq!(item.note, b"before you came");
    assert_eq!(item.id, "m1");
    assert_eq!(item.sender.address, "bo@example.org");

    rae.forget_handoff_key(&key);
    assert!(rae.handoff_keys(&room()).is_empty());
    assert!(
        rae.open_history_bundle(&room(), &key, text, &bundle.parts[0])
            .is_err()
    );
}

/// When a device joined is the carrier's own word, not the joiner's. A
/// key Rae's own device signs that names an epoch before its add is
/// refused, so Rae gets nothing from before it joined; the window is
/// worked out from when the carrier saw the join.
#[tokio::test(flavor = "multi_thread")]
async fn a_hand_off_key_naming_an_epoch_before_the_join_gets_nothing() {
    use hermod_proto::handoff::Window;
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    bo.keep_history_keys(Duration::from_secs(3600), Duration::from_secs(3600));
    new_epochs(&mut accounts, &mut server, 2).await;
    server.catch_up(&mut bo);
    let mut rae = accounts.device("rae@example.org").await;
    join(&mut server, &mut rae);
    server.catch_up(&mut bo);
    let key = rae.make_handoff_key(&room()).unwrap();
    assert_eq!(key.epoch, 3);

    let all = Window {
        text_from: Some(0),
        voice_from: Some(0),
    };
    for epoch in [0, 1, 2] {
        let mut early = key.clone();
        early.epoch = epoch;
        early.signature = rae
            .device_key
            .sign(&early.signed_message())
            .to_bytes()
            .to_vec();
        assert!(early.verify(&rae.device_key.verifying_key().to_bytes()));
        let refused = bo.seal_history_bundle(&room(), &early, |_| all);
        assert!(refused.is_err(), "epoch {epoch} was taken");
    }
    // The key as made goes, and the window is asked for at the join Bo saw.
    let before = now_secs() as u64;
    let mut asked = None;
    let bundle = bo
        .seal_history_bundle(&room(), &key, |joined| {
            asked = Some(joined);
            Window::NONE
        })
        .unwrap();
    let joined = asked.expect("the window was asked for");
    assert!(
        joined + 5 >= before && joined <= now_secs() as u64,
        "{joined}"
    );
    assert_eq!(bundle.epochs, 0);
}

/// Keys a hand-off gave that opened nothing are forgotten, and the next
/// hand-off's keys for the same epochs are taken in their place. Without
/// forgetting them, the first keys would stand.
#[tokio::test(flavor = "multi_thread")]
async fn handed_keys_that_opened_nothing_give_way_to_the_next_hand_off() {
    use hermod_proto::handoff::Window;
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    bo.keep_history_keys(Duration::from_secs(3600), Duration::from_secs(3600));
    let (_, stored) = bo
        .seal_history_item(&room(), "m1", b"before you came")
        .unwrap();
    new_epochs(&mut accounts, &mut server, 1).await;
    server.catch_up(&mut bo);
    let mut rae = accounts.device("rae@example.org").await;
    join(&mut server, &mut rae);
    server.catch_up(&mut bo);
    let all = Window {
        text_from: Some(0),
        voice_from: Some(0),
    };
    let key = rae.make_handoff_key(&room()).unwrap();
    let bundle = bo.seal_history_bundle(&room(), &key, |_| all).unwrap();
    let opened = rae
        .open_history_bundle(&room(), &key, all, &bundle.parts[0])
        .unwrap();
    assert_eq!(
        (opened.text.as_slice(), opened.voice.as_slice()),
        (&[0, 1][..], &[0, 1][..])
    );
    // Only the text keys are forgotten: the voice keys stay, and the
    // next hand-off fills the text keys in again beside them.
    assert!(rae.open_history_item(&room(), 0, &stored).is_some());

    rae.forget_handed(&room(), &opened.text, &[]);
    assert!(rae.open_history_item(&room(), 0, &stored).is_none());
    // Rae's own keys, from its join on, stay.
    let (_, own) = rae.seal_history_item(&room(), "m2", b"mine").unwrap();
    let epoch = rae.handoff_keys(&room())[0].epoch;
    rae.forget_handed(&room(), &[epoch], &[epoch]);
    assert!(rae.open_history_item(&room(), epoch, &own).is_some());

    let again = rae.make_handoff_key(&room()).unwrap();
    let bundle = bo.seal_history_bundle(&room(), &again, |_| all).unwrap();
    rae.open_history_bundle(&room(), &again, all, &bundle.parts[0])
        .unwrap();
    let item = rae.open_history_item(&room(), 0, &stored).unwrap();
    assert_eq!(item.note, b"before you came");
}

/// Notes of one kind seal to one size whatever they say: 256 bytes, or
/// past that steps of 1 KiB; they open as they were. Epoch marks too.
#[tokio::test(flavor = "multi_thread")]
async fn notes_and_epoch_marks_seal_to_padded_sizes() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    let short = kim.encrypt(&room(), b"Away").unwrap();
    let longer = kim.encrypt(&room(), &[b'x'; 200]).unwrap();
    assert_eq!(short.len(), longer.len());
    let a_kib = kim.encrypt(&room(), &[b'y'; 300]).unwrap();
    let nearly = kim.encrypt(&room(), &[b'z'; 1000]).unwrap();
    assert_eq!(a_kib.len(), nearly.len());
    assert!(a_kib.len() > short.len());
    assert_eq!(
        bo.decrypt(&room(), &short, |_| true).unwrap().payload,
        b"Away"
    );
    assert_eq!(
        bo.decrypt(&room(), &nearly, |_| true).unwrap().payload,
        [b'z'; 1000]
    );
    // The longest fits in a room post once sealed; a longer one is not
    // sealed at all.
    let most = MAX_PADDED_NOTE - 4;
    assert!(kim.encrypt(&room(), &vec![1; most]).unwrap().len() <= hermod_proto::MAX_NOTE);
    assert!(kim.encrypt(&room(), &vec![1; most + 1]).is_err());

    // A mark signed at another time, of another epoch, is the same size.
    let mark = kim.seal_epoch_mark(&lobby(), 1_000_000, &[]).unwrap();
    let c = join(&mut server, &mut accounts.device("rae@example.org").await);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();
    let later = kim.seal_epoch_mark(&lobby(), 9_999_999_999, &[]).unwrap();
    assert_eq!(mark.len(), later.len());
}

/// Commits, GroupInfos and trees of groups of different sizes seal to
/// one size, the next power of two and at least 4 KiB, so their size
/// says little of how many devices are in a group.
#[tokio::test(flavor = "multi_thread")]
async fn commits_group_infos_and_trees_seal_to_padded_sizes() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let two = join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let mut rae = accounts.device("rae@example.org").await;
    let three = join(&mut server, &mut rae);
    for c in [&two, &three] {
        assert_eq!(c.commit.len(), 4096 + 40);
        assert_eq!(c.group_info.len(), 4096 + 40);
        assert_eq!(c.tree.len(), 4096 + 40);
    }
    // And they open as they were.
    assert!(lobby().unwrap(&three.commit).unwrap().len() < 4096);
}

/// An epoch mark carries the newest heads of key logs its device has,
/// under its signature: the server that knows a public channel's room key
/// can open a mark and seal it again, and cannot change the heads in it.
#[tokio::test(flavor = "multi_thread")]
async fn epoch_marks_carry_key_log_heads_under_their_signature() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();
    let now = 1_000_000;
    let head = |size| TreeHead {
        domain: "example.org".into(),
        size,
        root: vec![size as u8; 32],
        at: 5,
        key: "k1".into(),
        signature: vec![9; 64],
    };
    let heads: Vec<TreeHead> = (1..=10).map(head).collect();

    // At most eight go, the first ones; they come back as sealed.
    let mark = kim.seal_epoch_mark(&lobby(), now, &heads).unwrap();
    let opened = bo.open_epoch_mark(&lobby(), &mark, now).unwrap();
    assert_eq!(opened.heads, heads[..MAX_MARK_HEADS]);
    // Eight heads make a mark of about 2 KiB.
    let bare = kim.seal_epoch_mark(&lobby(), now, &[]).unwrap();
    assert!(
        mark.len() <= bare.len() + 2048,
        "{} {}",
        mark.len(),
        bare.len()
    );

    // The server opens the mark with the room's key and changes a head.
    let padded = lobby()
        .unwrap_mark(mark.strip_prefix(EPOCH_MARK).unwrap())
        .unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(unpad(&padded).unwrap()).unwrap();
    json["heads"][0]["size"] = 99.into();
    let mut bent = EPOCH_MARK.to_vec();
    bent.extend(lobby().wrap_mark(&pad_note(&serde_json::to_vec(&json).unwrap()).unwrap()));
    assert!(bo.open_epoch_mark(&lobby(), &bent, now).is_none());
    // Nor can it add heads past eight.
    json["heads"] = serde_json::to_value(&heads).unwrap();
    let mut more = EPOCH_MARK.to_vec();
    more.extend(lobby().wrap_mark(&pad_note(&serde_json::to_vec(&json).unwrap()).unwrap()));
    assert!(bo.open_epoch_mark(&lobby(), &more, now).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_public_epoch_is_never_usable_and_only_the_exact_answer_advances_the_creator() {
    use crate::round::Base;
    use hermod_proto::{
        binding::{Account, Channel, Id},
        keylog::{KeyStatus, Proposer},
        objects::Object,
        proposed::{Outcome, Position, Status},
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("creator.db");
    let mut accounts = Accounts::default();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let account = Account {
        address: kim.address.clone(),
        identity: accounts
            .secret(kim.address())
            .identity_key()
            .try_into()
            .unwrap(),
        incarnation: Id::fresh(),
    };
    let channel = Channel {
        host: "example.org".into(),
        creation: Id::fresh(),
        origin_hash: [1; 32],
    };
    let proposer = |n: u8| Proposer {
        domain: channel.host.clone(),
        generation: n.into(),
        status: KeyStatus::Active,
        at: 1,
        key: SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes(),
    };
    let key = proposer(1);
    let at = Position {
        group: kim.fresh_group(&lobby(), 1).unwrap(),
        epoch: 0,
        revision: 1,
        control_revision: 1,
    };
    let e = kim.enroll(&account, &at.group).unwrap();
    let occupied = [e.admission(0, Some(0)).unwrap()];
    let base = Base {
        at: &at,
        channel: &channel,
        installed: Some(&key),
        occupied: &occupied,
        previous: None,
    };
    let draft = kim.start_group(&lobby(), &base, &e).unwrap();
    assert!(!kim.is_ready(&room()));
    assert!(kim.is_waiting(&room()));
    assert!(kim.seal_text(&room(), b"held").is_err());
    assert!(draft.object(Object::InitialInfo).is_some());
    assert!(draft.object(Object::PublicTree).is_some());
    let sealed = draft.object(Object::SealedInfo).unwrap();
    assert!(lobby().unwrap_info(0, sealed).is_err());
    let successor = lobby().unwrap_info(1, sealed).unwrap();
    assert!(
        matches!(MlsMessageIn::tls_deserialize_exact(successor).unwrap().extract(),
        MlsMessageBodyIn::GroupInfo(info) if info.epoch().as_u64()==1 && info.extensions().external_pub().is_some())
    );
    kim.close().await.unwrap();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    assert!(!kim.is_ready(&room()));
    assert_eq!(
        kim.draft(&room()).unwrap().unwrap().submission(),
        draft.submission()
    );
    let mut status = Status {
        attempt: draft.attempt().clone(),
        current: at.clone(),
        submission: draft.submission(),
        winner: None,
        outcome: Outcome::Unknown,
    };
    assert!(!kim.settle(&status).unwrap());
    status.outcome = Outcome::Accepted;
    status.current.epoch += 1;
    status.winner = Some(status.attempt.attempt);
    let mut wrong = status.clone();
    wrong.attempt.attempt = Id::fresh();
    assert!(!kim.settle(&wrong).unwrap());
    assert!(kim.settle(&status).unwrap());
    assert!(!kim.settle(&status).unwrap());
    assert_eq!(kim.epoch(&room()), Some(1));
    assert!(kim.draft(&room()).unwrap().is_none());
    let head = draft.head().open(&occupied[0].device_key).unwrap();
    let next = Base {
        at: &status.current,
        previous: Some((draft.head(), &head)),
        ..base
    };
    use crate::admission::{Gate, Review};
    let (hub, origin_key, mut announcement) = announcement(&next);
    let origin = origin(&origin_key);
    assert!(!kim.is_ready(&room()));
    let signed = hermod_proto::record::Signed::sign(&announcement, &hub).unwrap();
    kim.synchronize(&next, &origin, &signed, |_, _| false)
        .unwrap();
    assert_eq!(
        kim.review(&next, true, |_| Review::Waiting).unwrap(),
        Gate::Waiting
    );
    assert_closed(&mut kim);
    let list = |n| {
        accounts.secret(&account.address).sign_device_list(
            &account.address,
            n,
            vec![hermod_proto::keys::DeviceEntry {
                device: occupied[0].device.clone(),
                key: occupied[0].device_key.to_vec(),
            }],
        )
    };
    let mut list = list;
    let current = list(2);
    let stale = list(1);
    assert_eq!(
        kim.review(&next, false, |_| Review::Authorized(&current))
            .unwrap(),
        Gate::Waiting
    );
    assert_eq!(
        kim.review(&next, true, |_| Review::Authorized(&current))
            .unwrap(),
        Gate::Released
    );
    kim.seal_text(&room(), b"cleared").unwrap();
    kim.encrypt_audio(&room(), &new_turn(), b"cleared").unwrap();
    assert!(
        kim.review(&next, true, |_| Review::Authorized(&stale))
            .is_err()
    );
    assert_closed(&mut kim);
    assert_eq!(
        kim.review(&next, true, |_| Review::Authorized(&current))
            .unwrap(),
        Gate::Released
    );
    kim.close().await.unwrap();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    assert_closed(&mut kim);
    assert_eq!(
        kim.review(&next, true, |_| Review::Authorized(&current))
            .unwrap(),
        Gate::Released
    );
    announcement.held = true;
    let conflict = hermod_proto::record::Signed::sign(&announcement, &hub).unwrap();
    assert!(
        kim.synchronize(&next, &origin, &conflict, |_, _| false)
            .is_err()
    );
    assert_closed(&mut kim);
    announcement.position.revision += 1;
    let next = Base {
        at: &announcement.position,
        ..next
    };
    let held = hermod_proto::record::Signed::sign(&announcement, &hub).unwrap();
    kim.synchronize(&next, &origin, &held, |_, _| false)
        .unwrap();
    assert_eq!(
        kim.review(&next, true, |_| Review::Authorized(&current))
            .unwrap(),
        Gate::Waiting
    );
    assert!(kim.renew_group(&lobby(), &next, &occupied[0]).is_err());
    assert_closed(&mut kim);
    assert_eq!(
        kim.review(&next, true, |_| Review::Refused).unwrap(),
        Gate::Refused
    );
    let rotated = kim
        .change_settings(&lobby(), &next, &occupied[0], &proposer(2))
        .unwrap();
    assert!(rotated.object(Object::PublicTree).is_none());
    assert!(rotated.object(Object::InitialInfo).is_none());
    assert!(!kim.settle(&status).unwrap());
    assert!(kim.is_waiting(&room()));
    let another = Status {
        attempt: rotated.attempt().clone(),
        current: Position {
            epoch: 2,
            ..next.at.clone()
        },
        submission: rotated.submission(),
        winner: Some(rotated.attempt().attempt),
        outcome: Outcome::Committed,
    };
    assert!(kim.settle(&another).unwrap());
    assert_eq!(kim.epoch(&room()), Some(2));
    kim.close().await.unwrap();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let head = rotated.head().open(&occupied[0].device_key).unwrap();
    let key = proposer(2);
    let next = Base {
        at: &another.current,
        installed: Some(&key),
        previous: Some((rotated.head(), &head)),
        ..next
    };
    let (hub, origin_key, clean) = self::announcement(&next);
    let signed = hermod_proto::record::Signed::sign(&clean, &hub).unwrap();
    kim.synchronize(&next, &self::origin(&origin_key), &signed, |_, _| false)
        .unwrap();
    assert_eq!(
        kim.review(&next, true, |_| Review::Authorized(&current))
            .unwrap(),
        Gate::Refused
    );
    assert_closed(&mut kim);
    kim.close().await.unwrap();
}

fn assert_closed(kim: &mut Device) {
    assert!(!kim.is_ready(&room()));
    assert!(kim.seal_text(&room(), b"wait").is_err());
    assert!(kim.encrypt(&room(), b"wait").is_err());
    assert!(kim.encrypt_audio(&room(), &new_turn(), b"wait").is_err());
    assert!(kim.seal_history_item(&room(), "receipt", b"wait").is_err());
    assert!(kim.seal_move(&room(), b"wait").is_err());
    assert!(kim.seal_welcome(&room(), b"wait").is_err());
    assert!(kim.make_handoff_key(&room()).is_err());
}

fn origin(key: &hermod_proto::federation::ServerKey) -> hermod_proto::control::Origin<'_> {
    hermod_proto::control::Origin {
        domain: "example.org",
        generation: 1,
        since: 0,
        key,
    }
}
fn announcement(
    base: &crate::round::Base<'_>,
) -> (
    SigningKey,
    hermod_proto::federation::ServerKey,
    hermod_proto::proposed::State,
) {
    use hermod_proto::{
        binding::Id,
        control::Issuance,
        federation::{ServerKey, key_id},
        proposed::State,
    };
    let hub = SigningKey::from_bytes(&[42; 32]);
    let key = hub.verifying_key().to_bytes().to_vec();
    let now = now_secs();
    let issuer = Issuance {
        domain: base.channel.host.clone(),
        generation: 1,
        key: key_id(&key),
        at: now,
    };
    let public = ServerKey {
        id: issuer.key.clone(),
        key,
        expires: now + 3600,
    };
    (
        hub,
        public,
        State {
            issuer,
            position: base.at.clone(),
            generation: base.installed.unwrap().generation,
            batch: Id::fresh(),
            held: false,
            remaining: 0,
            excluded: vec![],
            proposals: vec![],
            available: vec![],
            missing: vec![],
            canceled: vec![],
        },
    )
}

mod public;
