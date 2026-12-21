//! Exercise live and stored media across real public epochs. Tests
//! submit through OpenMLS and replay the accepted bytes in order.
use super::{Hub, account, announcement, delivery, origin};
use crate::round::{Base, Draft};
use crate::tests::{Accounts, assert_closed, hears, inner_key_id, lobby, room};
use crate::*;
use hermod_proto::{
    binding::Admission,
    keys::DeviceEntry,
    proposed::{Position, State},
    record::Signed,
    restart::Head,
};
use std::collections::HashMap;

struct Event {
    at: Position,
    roster: Vec<Admission>,
    previous: (Signed<Head>, Head),
    draft: Draft,
}
#[derive(Default)]
struct Server {
    hub: Option<Hub>,
    events: Vec<Event>,
    accounts: HashMap<String, AccountSecret>,
    state: Option<Signed<State>>,
}

impl Server {
    fn hub(&self) -> &Hub {
        self.hub.as_ref().unwrap()
    }
    fn announce(&mut self, device: &mut Device) {
        self.accounts
            .insert(device.address.clone(), device.secret.clone().unwrap());
        let (issuer, _, state) = announcement(&self.hub().base());
        self.state = Some(Signed::sign(&state, &issuer).unwrap());
        self.release(device);
    }
    fn release(&self, d: &mut Device) {
        use crate::admission::{Gate, Review};
        let base = self.hub().base();
        let (_, key, _) = announcement(&base);
        let lists: HashMap<_, _> = self
            .accounts
            .iter()
            .map(|(name, secret)| {
                let entries = base
                    .occupied
                    .iter()
                    .filter(|a| a.account.address == *name)
                    .map(|a| DeviceEntry {
                        device: a.device.clone(),
                        key: a.device_key.to_vec(),
                    })
                    .collect();
                (name, secret.sign_device_list(name, base.at.epoch, entries))
            })
            .collect();
        d.synchronize(
            &base,
            &origin(&key),
            self.state.as_ref().unwrap(),
            |_, _| false,
        )
        .unwrap();
        self.hub().check_saved(d);
        assert_eq!(
            d.review(&base, true, |a| Review::Authorized(
                &lists[&a.account.address]
            ))
            .unwrap(),
            Gate::Released
        );
    }
    fn accept(&mut self, member: &mut Device, draft: Draft) {
        let hub = self.hub.as_mut().unwrap();
        let event = Event {
            at: hub.at.clone(),
            roster: hub.roster.clone(),
            previous: hub.head.clone().unwrap(),
            draft,
        };
        hub.accept(member, &event.draft, None);
        self.events.push(event);
        self.announce(member);
    }
    fn catch_up(&self, member: &mut Device) {
        let from = member.epoch(&room()).unwrap();
        for e in self.events.iter().filter(|e| e.at.epoch >= from) {
            let base = Base {
                at: &e.at,
                occupied: &e.roster,
                previous: Some((&e.previous.0, &e.previous.1)),
                ..self.hub().base()
            };
            assert_eq!(
                member
                    .receive_change(
                        &lobby(),
                        &base,
                        &delivery(&e.draft, &[]),
                        |_, _| unreachable!()
                    )
                    .unwrap(),
                Applied::Merged
            );
        }
        self.release(member);
    }
}

async fn started(accounts: &mut Accounts, server: &mut Server, address: &str) -> Device {
    let mut d = accounts.device(address).await;
    server.hub = Some(Hub::create(&mut d).await);
    server.announce(&mut d);
    d
}
fn join(server: &mut Server, d: &mut Device) {
    let base = server.hub().base();
    let a = base
        .occupied
        .iter()
        .find(|a| a.account.address == d.address)
        .map(|a| a.account.clone())
        .unwrap_or_else(|| account(d));
    let e = d.enroll(&a, &base.at.group).unwrap();
    let draft = server.hub().join(d, &e).unwrap();
    server.accept(d, draft);
}
fn renewed(server: &mut Server, d: &mut Device) {
    let base = server.hub().base();
    let a = base.occupied.iter().find(|a| a.device == d.id).unwrap();
    let draft = d.renew_group(&lobby(), &base, a).unwrap();
    server.accept(d, draft);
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
    assert_eq!(kim.epoch(&room()), Some(2));
    assert!(!kim.is_ready(&room()));
    server.release(&mut kim);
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
    assert_eq!(bo.epoch(&room()), Some(3));
    let late = bo.decrypt(&room(), &in_flight, |_| true).unwrap();
    assert_eq!(late.payload, b"late");
    // It plays, marked as from an epoch that is over.
    assert!(late.ended.is_some());
    server.catch_up(&mut kim);
    let now = kim.encrypt(&room(), b"now").unwrap();
    assert_eq!(bo.decrypt(&room(), &now, |_| true).unwrap().ended, None);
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
    assert_eq!(bo.epoch(&room()), Some(5));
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

#[tokio::test(flavor = "multi_thread")]
async fn a_text_before_its_commit_is_recognized_and_opens_once_afterward() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut sam = started(&mut accounts, &mut server, "sam@example.org").await;
    let mut kim = accounts.device("kim@example.net").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut sam);
    renewed(&mut server, &mut sam);
    let next = sam.seal_text(&room(), b"after").unwrap();
    assert!(kim.open_text(&room(), &next).is_err());
    assert!(kim.text_ahead(&room(), &next));
    assert!(!kim.text_ahead(&room(), &next[..next.len() - 1]));
    assert!(!kim.text_ahead("elsewhere", &next));
    server.catch_up(&mut kim);
    assert!(!kim.text_ahead(&room(), &next));
    assert_eq!(kim.open_text(&room(), &next).unwrap().payload, b"after");
    assert!(matches!(
        kim.open_text(&room(), &next),
        Err(OpenError::Replayed)
    ));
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
    let epoch = bo.epoch(&room()).unwrap();
    renewed(&mut server, &mut kim);
    server.catch_up(&mut bo);
    // A second can tick between recording departure and opening the
    // frame. Test both sides of the boundary from that same instant.
    let left = bo.groups[&room()]
        .epochs
        .iter()
        .find(|keys| keys.epoch == epoch)
        .unwrap()
        .left
        .unwrap();
    bo.test_now = Some(left + PAST_EPOCH_SECONDS);
    assert!(bo.decrypt_audio(&room(), &turn, &on_time, |_| true).is_ok());
    bo.test_now = Some(left + PAST_EPOCH_SECONDS + 1);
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
async fn the_highest_epoch_is_kept_after_every_change() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let group = kim.groups[&room()].mls.group_id().clone();
    assert_eq!(seen(&mut kim.conn, &group).unwrap(), Seen::Epoch(1));
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    assert_eq!(seen(&mut kim.conn, &group).unwrap(), Seen::Epoch(3));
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

    // Bo sends live and stored copies in epoch 2.
    let text = bo.seal_text(&room(), b"on my way").unwrap();
    let later = bo.seal_text(&room(), b"nearly there").unwrap();
    let (epoch, stored_later) = bo
        .seal_history_item(&room(), "m2", b"nearly there")
        .unwrap();
    assert_eq!(epoch, 2);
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
    assert_eq!(epoch, 2);
    assert_eq!(
        kim.open_welcome(&room(), 2, &welcome).as_deref(),
        Some(b"be kind".as_slice())
    );
    assert!(kim.open_welcome(&room(), 3, &welcome).is_none());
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
    kim.test_now = Some(kim.now() + PAST_EPOCH_SECONDS + 1);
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
        let stored = kim.open_history_item(&room(), 2, &stored_later).unwrap();
        assert_eq!(stored.note, b"nearly there");
        assert_eq!(stored.id, "m2");
        assert_eq!(stored.sender.address, "bo@example.org");
        assert!(stored.ended.is_some(), "it says when its epoch ended");
    }
    for _ in 0..2 {
        let played = kim.open_stored_audio(&room(), 2, &turn, &frame).unwrap();
        assert_eq!(played.payload, b"opus");
        assert_eq!(played.sender.unwrap().address, "bo@example.org");
    }
    assert_eq!(
        kim.open_stored_note(&room(), 2, &note).unwrap().payload,
        b"talk note"
    );
    // Only for its own turn, kind and epoch.
    assert!(
        kim.open_stored_audio(&room(), 2, &new_turn(), &frame)
            .is_none()
    );
    assert!(kim.open_stored_note(&room(), 2, &frame).is_none());
    // The server's epoch may be ahead of the talker's: the frame tells.
    assert!(kim.open_stored_audio(&room(), 3, &turn, &frame).is_some());
    // Or behind: the talker moved on during the turn (someone joined).
    assert!(kim.open_stored_audio(&room(), 1, &turn, &frame).is_some());
    // A note cannot pass for a text message, nor the other way round.
    assert!(kim.open_text(&room(), &note).is_err());
    assert!(kim.open_stored_note(&room(), 2, &later).is_none());

    // With the windows closed, the old keys go: text and voice apart.
    kim.keep_history_keys(Duration::from_secs(3600), Duration::ZERO);
    assert!(kim.open_stored_audio(&room(), 2, &turn, &frame).is_none());
    assert!(kim.open_welcome(&room(), 2, &welcome).is_some());
    assert!(kim.open_history_item(&room(), 2, &stored_later).is_some());
    kim.keep_history_keys(Duration::ZERO, Duration::ZERO);
    assert!(kim.open_welcome(&room(), 2, &welcome).is_none());
    assert!(kim.open_history_item(&room(), 2, &stored_later).is_none());
    drop(kim);
    // Also after a restart.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    assert!(kim.open_history_item(&room(), 2, &stored_later).is_none());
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
        assert_eq!(message.epoch().as_u64(), 3);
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
    assert_eq!(frame[0], 2);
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
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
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
    // Bo writes and talks in epoch 1, then the group moves on twice.
    let (epoch, stored) = bo
        .seal_history_item(&room(), "m1", b"before you came")
        .unwrap();
    assert_eq!(epoch, 1);
    let turn = new_turn();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    new_epochs(&mut accounts, &mut server, 2).await;
    server.catch_up(&mut bo);

    // Rae joins, and makes a key for the hand-off.
    let mut rae = accounts.device("rae@example.org").await;
    join(&mut server, &mut rae);
    server.catch_up(&mut bo);
    assert!(rae.open_history_item(&room(), 1, &stored).is_none());
    let key = rae.make_handoff_key(&room()).unwrap();
    assert_eq!(key.epoch, 4);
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
    // Rae gets epochs 1 to 3 and has its own from 4 on.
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
    assert!(rae.open_history_item(&room(), 1, &stored).is_none());
    let played = rae.open_stored_audio(&room(), 1, &turn, &frame).unwrap();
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

    // A window that starts after epoch 1 ended hands nothing of it.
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
    let item = rae.open_history_item(&room(), 1, &stored).unwrap();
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
    assert_eq!(key.epoch, 4);

    let all = Window {
        text_from: Some(0),
        voice_from: Some(0),
    };
    for epoch in [0, 1, 2, 3] {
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
        (&[1, 2][..], &[1, 2][..])
    );
    // Only the text keys are forgotten: the voice keys stay, and the
    // next hand-off fills the text keys in again beside them.
    assert!(rae.open_history_item(&room(), 1, &stored).is_some());

    rae.forget_handed(&room(), &opened.text, &[]);
    assert!(rae.open_history_item(&room(), 1, &stored).is_none());
    // Rae's own keys, from its join on, stay.
    let (_, own) = rae.seal_history_item(&room(), "m2", b"mine").unwrap();
    let epoch = rae.handoff_keys(&room())[0].epoch;
    rae.forget_handed(&room(), &[epoch], &[epoch]);
    assert!(rae.open_history_item(&room(), epoch, &own).is_some());

    let again = rae.make_handoff_key(&room()).unwrap();
    let bundle = bo.seal_history_bundle(&room(), &again, |_| all).unwrap();
    rae.open_history_bundle(&room(), &again, all, &bundle.parts[0])
        .unwrap();
    let item = rae.open_history_item(&room(), 1, &stored).unwrap();
    assert_eq!(item.note, b"before you came");
}

/// Notes of one kind seal to one size whatever they say: 256 bytes, or
/// past that steps of 1 KiB; they open as they were. Epoch marks too.
#[tokio::test(flavor = "multi_thread")]
async fn notes_and_epoch_marks_seal_to_padded_sizes() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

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
    join(&mut server, &mut accounts.device("rae@example.org").await);
    server.catch_up(&mut kim);
    let later = kim.seal_epoch_mark(&lobby(), 9_999_999_999, &[]).unwrap();
    assert_eq!(mark.len(), later.len());
}

/// An epoch mark carries the newest heads of key logs its device has,
/// under its signature: the server that knows a public channel's room key
/// can open a mark and seal it again, and cannot change the heads in it.
#[tokio::test(flavor = "multi_thread")]
async fn epoch_marks_carry_key_log_heads_under_their_signature() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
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
async fn sealed_join_copies_and_successor_info_are_padded_and_no_tree_is_uploaded() {
    use hermod_proto::objects::Object;
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    for name in ["bo@example.org", "rae@example.org"] {
        let mut d = accounts.device(name).await;
        join(&mut server, &mut d);
        server.catch_up(&mut kim);
        let draft = &server.events.last().unwrap().draft;
        let sealed = draft.object(Object::SealedJoin).unwrap();
        let wire = draft.object(Object::Commit).unwrap();
        assert!(lobby().matches_join(wire, sealed));
        assert_eq!(
            sealed.len(),
            wire.len().saturating_add(4).next_power_of_two().max(4096) + 40
        );
        assert_eq!(draft.object(Object::SealedInfo).unwrap().len(), 4096 + 40);
        assert!(draft.object(Object::PublicTree).is_none());
    }
}

fn draft(server: &Server, d: &mut Device, note: &[u8]) -> Draft {
    let base = server.hub().base();
    let a = base
        .occupied
        .iter()
        .find(|a| a.account.address == d.address)
        .map(|a| a.account.clone())
        .unwrap_or_else(|| super::account(d));
    let e = d.enroll(&a, &base.at.group).unwrap();
    server.hub().join_with(d, &e, note).unwrap()
}

fn apply(d: &mut Device, base: &Base<'_>, change: &Draft) -> Applied {
    d.receive_change(
        &lobby(),
        base,
        &delivery(change, &[]),
        |_, _| unreachable!(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_join_and_hear_each_other() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    assert!(kim.identity().starts_with("kim@example.org#"));
    assert!(kim.is_ready(&room()));
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    assert_eq!(kim.epoch(&room()), Some(2));
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    let members = kim.members(&room());
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m.address == "bo@example.org"
        && m.identity_key == accounts.secret("bo@example.org").identity_key()));

    assert!(!String::from_utf8_lossy(&server.hub().info).contains("example.org"));
    for e in &server.events {
        let sealed = e
            .draft
            .object(hermod_proto::objects::Object::SealedJoin)
            .unwrap();
        assert!(!String::from_utf8_lossy(sealed).contains("example.org"));
    }
    let mut eve = accounts.device("eve@example.org").await;
    let frame = kim.encrypt(&room(), b"secret").unwrap();
    assert!(eve.decrypt(&room(), &frame, |_| true).is_err());
    // And without the room key, nothing the server keeps opens.
    let other = RoomKey::random();

    let snapshot = crate::round::Snapshot {
        info: &server.hub().info,
        tree: &server.hub().tree,
    };
    assert!(snapshot.open(&other, &server.hub().base()).is_err());
    let unlinked = Device::open(None).await.unwrap();
    assert!(unlinked.cert().is_none());
    assert!(
        unlinked
            .enroll(&super::account(&eve), &server.hub().at.group)
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_and_stale_group_info_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;

    let (first_info, first_tree) = (server.hub().info.clone(), server.hub().tree.clone());
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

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

    let snapshot = crate::round::Snapshot {
        info: &first_info,
        tree: &first_tree,
    };
    assert!(snapshot.open(&lobby(), &server.hub().base()).is_err());
    let mut sam = accounts.device("sam@example.org").await;
    let _fresh = draft(&server, &mut sam, &[]);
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
async fn members_given_different_changes_see_that_the_group_split() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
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

    let sam_join = draft(&server, &mut sam, &[]);
    let ana_join = draft(&server, &mut ana, &[]);
    assert_eq!(
        apply(&mut kim, &server.hub().base(), &sam_join),
        Applied::Merged
    );
    assert_eq!(
        apply(&mut bo, &server.hub().base(), &ana_join),
        Applied::Merged
    );
    assert_eq!(kim.epoch(&room()), bo.epoch(&room()));
    server.accept(&mut sam, sam_join);
    server.release(&mut kim);
    assert!(!bo.is_ready(&room()));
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

    let first = draft(&server, &mut bo, b"the ticket");
    server.accept(&mut bo, first);
    server.catch_up(&mut kim);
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

    let other = draft(&server, &mut second, &[]);
    server.accept(&mut second, other);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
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

    renewed(&mut server, &mut kim);
    server.catch_up(&mut bo);
    assert!(bo.take_joins().is_empty());
    let mut sam = accounts.device("sam@example.org").await;
    let join = draft(&server, &mut sam, b"one");
    let mut delivered = delivery(&join, &[]);
    let mut changed = delivered.wire.to_vec();
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    let matching = lobby().wrap(&changed);
    delivered.wire = &changed;
    delivered.sealed_join = Some(&matching);
    assert!(
        kim.receive_change(
            &lobby(),
            &server.hub().base(),
            &delivered,
            |_, _| unreachable!()
        )
        .is_err()
    );
    assert!(kim.take_joins().is_empty());
}

fn refuse_invalid(kim: &mut Device, server: &Server, wire: &[u8]) -> String {
    let base = server.hub().base();
    let attempt = base.attempt(hermod_proto::binding::Operation::Renew);
    let bad = crate::replay::Delivery {
        attempt: &attempt,
        actor: &base.occupied[1],
        head: base.previous.unwrap().0,
        wire,
        sealed_join: None,
        proposals: &[],
        replacement: None,
    };
    let err = kim
        .receive_change(&lobby(), &base, &bad, |_, _| unreachable!())
        .unwrap_err();
    assert_eq!(kim.epoch(&room()), Some(2));
    assert_eq!(kim.members(&room()).len(), 2);
    err.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn commits_that_add_someone_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;

    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let mut eve = accounts.device("eve@example.org").await;
    let (eve_signer, eve_credential) = eve.membership(&room()).unwrap();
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

        commit.tls_serialize_detached().unwrap()
    };
    let err = refuse_invalid(&mut kim, &server, &adding);
    assert!(err.contains("extra proposal"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commit_that_hands_its_makers_place_to_another_is_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;

    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    assert_eq!(kim.take_joins().len(), 1, "Bo's own");

    // Eve's device makes what a device shows to be in this room's
    // group, and gives it to Bo's, with the key that signs for it.
    // Bo's device also makes one of its own, anew.
    let eve = accounts.device("eve@example.org").await;
    let of_eve = eve.membership(&room()).unwrap();
    let of_bo = bo.membership(&room()).unwrap();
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

            commit.tls_serialize_detached().unwrap()
        };
        let err = refuse_invalid(&mut kim, &server, &handing_over);
        assert!(err.contains("invalid path credential"), "{err}");
        assert!(kim.take_joins().is_empty());
        assert!(
            kim.members(&room())
                .iter()
                .all(|m| m.address != "eve@example.org")
        );
    }
    renewed(&mut server, &mut bo);
    server.catch_up(&mut kim);
    hears(&mut bo, &mut kim);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_orders_commits_and_losers_catch_up() {
    use hermod_proto::proposed::{Outcome, Reason, Status};
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let mut sam = accounts.device("sam@example.org").await;
    let win = draft(&server, &mut bo, &[]);
    let lost = draft(&server, &mut sam, &[]);
    let winner = Some(win.attempt().attempt);
    server.accept(&mut bo, win);
    assert!(
        sam.settle(&Status {
            attempt: lost.attempt().clone(),
            submission: lost.submission(),
            current: server.hub().at.clone(),
            winner,
            outcome: Outcome::Rejected {
                reason: Reason::Stale
            }
        })
        .unwrap()
    );
    assert!(sam.epoch(&room()).is_none());
    assert!(sam.retained(lost.actor()).is_err());
    join(&mut server, &mut sam);
    let [first, second] = server.events.as_slice() else {
        panic!("two messages")
    };
    let base = |e: usize| {
        let e = &server.events[e];
        Base {
            at: &e.at,
            occupied: &e.roster,
            previous: Some((&e.previous.0, &e.previous.1)),
            ..server.hub().base()
        }
    };
    assert_eq!(apply(&mut kim, &base(1), &second.draft), Applied::Behind);
    assert_eq!(apply(&mut kim, &base(0), &first.draft), Applied::Merged);
    assert_eq!(apply(&mut kim, &base(0), &first.draft), Applied::Stale);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    assert_eq!(kim.epoch(&room()), Some(3));
    hears(&mut kim, &mut sam);
    hears(&mut sam, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_exact_admission_and_signer_survive_loss_of_group_state() {
    use hermod_proto::{
        binding::{Admission, Group as Binding, Id, Pending},
        keys::DeviceEntry,
    };
    let mut accounts = Accounts::default();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("member.db");
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let hub = Hub::create(&mut kim).await;
    let account = hub.roster[0].account.clone();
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
        admitted: 0,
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
    use hermod_proto::proposed::{Nominated, Position, Reason};
    let ask = Nominated {
        position: Position {
            group: place.group.clone(),
            epoch: 1,
            revision: 1,
            control_revision: 0,
        },
        batch: Id::fresh(),
        session: pending.challenge().session,
        expires: now + 10,
    };
    let session = pending.accept(proof.clone(), &list, now).unwrap();
    let answer = kim
        .refuse_nomination(&proof, &place, &ask, Reason::NoLongerMember)
        .unwrap();
    let declined = answer.open(&place.device_key).unwrap();
    assert_eq!(declined.nomination, ask);
    assert_eq!(declined.by, place);
    assert_eq!(declined.reason, Reason::NoLongerMember);
    assert!(!ask.for_device(session.binding(), &place, ask.expires));
    // A device whose clock is a little behind the server's still sees its
    // lease; one far behind does not.
    assert!(ask.for_device(session.binding(), &place, now - 1));
    assert!(!ask.for_device(
        session.binding(),
        &place,
        ask.expires
            - hermod_proto::proposed::NOMINATION_SECONDS
            - hermod_proto::CLOCK_SKEW_SECONDS
            - 1
    ));
    let mut wrong = ask.clone();
    wrong.session = Id::fresh();
    assert!(
        kim.refuse_nomination(&proof, &place, &wrong, Reason::MissingProof)
            .is_none()
    );
    let mut other = place.clone();
    other.admitted = 4;
    assert!(kim.retained(&other).is_err());
    assert!(kim.retire_admission(&other).is_err());
    assert!(kim.retained(&place).is_ok());
    kim.retire_admission(&place).unwrap();
    assert!(kim.retained(&place).is_err());
    assert!(
        kim.refuse_nomination(&proof, &place, &ask, Reason::MissingProof)
            .is_none()
    );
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
async fn devices_renew_their_own_keys() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let before = bo.groups[&room()].epochs.back().unwrap().base.clone();

    // Kim renews her keys: a commit with nothing in it but her new path.
    let base = server.hub().base();
    let me = base.occupied.iter().find(|p| p.device == kim.id).unwrap();
    let change = kim.renew_group(&lobby(), &base, me).unwrap();
    assert!(kim.renew_group(&lobby(), &base, me).is_err());
    server.accept(&mut kim, change);
    server.catch_up(&mut bo);
    assert!(bo.unresolved(&room()).unwrap().audits.is_empty());
    assert_eq!(bo.epoch(&room()), Some(3));
    assert_eq!(bo.members(&room()).len(), 2);
    let after = bo.groups[&room()].epochs.back().unwrap().base.clone();
    assert_ne!(before, after, "the group's keys are new");
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    let base = server.hub().base();
    let lost = bo.renew_group(&lobby(), &base, &base.occupied[0]).unwrap();
    renewed(&mut server, &mut kim);
    assert!(
        bo.settle(&super::Status {
            current: server.hub().at.clone(),
            attempt: lost.attempt().clone(),
            submission: lost.submission(),
            outcome: super::Outcome::Rejected {
                reason: super::Reason::Stale
            },
            winner: None,
        })
        .unwrap()
    );
    server.catch_up(&mut bo);
    hears(&mut bo, &mut kim);
    // A device that joins later reads the GroupInfo an update left.
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
}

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

    // Age only Kim's observations. The live hub still has to supply
    // current announcements signed by a key valid at the time of use.
    sqlx::query("UPDATE hermod_places SET seen = seen - ?")
        .bind(31 * 86_400)
        .execute(&mut kim.conn)
        .await
        .unwrap();
    let old = kim.observation(&room(), 1).unwrap();
    assert_eq!(old.admitted, Some(2));
    let mut quiet: Vec<String> = kim
        .quiet_members(&room(), 30)
        .into_iter()
        .map(|m| m.address)
        .collect();
    quiet.sort();
    assert_eq!(quiet, ["bo@example.org", "sam@example.org"]);
    renewed(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let quiet: Vec<String> = kim
        .quiet_members(&room(), 30)
        .into_iter()
        .map(|m| m.address)
        .collect();
    assert_eq!(quiet, ["sam@example.org"]);
    let current = kim.observation(&room(), 1).unwrap();
    assert!(current.saw_change && current.since > old.since);
    assert_eq!(current.admitted, old.admitted);

    // A device that came in lately has seen nobody for long.
    let mut lee = accounts.device("lee@example.org").await;
    join(&mut server, &mut lee);
    assert!(lee.quiet_members(&room(), 30).is_empty());
    for leaf in 0..3 {
        let prior = lee.observation(&room(), leaf).unwrap();
        assert!(!prior.saw_change);
        assert_eq!(prior.admitted, None);
    }
    let own = lee.observation(&room(), 3).unwrap();
    assert!(own.saw_change);
    assert_eq!(own.admitted, lee.epoch(&room()));
    server.catch_up(&mut bo);
    renewed(&mut server, &mut bo);
    server.catch_up(&mut lee);
    let changed = lee.observation(&room(), 1).unwrap();
    assert!(changed.saw_change);
    assert_eq!(changed.admitted, None);
    assert!(!lee.observation(&room(), 2).unwrap().saw_change);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_needs_its_account_secret_to_join() {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let hub = Hub::create(&mut kim).await;
    let mut unlinked = Device::open(None).await.unwrap();
    unlinked.bind("kim@example.org").await.unwrap();
    assert!(unlinked.cert().is_none());
    assert!(
        unlinked
            .enroll(&hub.roster[0].account, &hub.at.group)
            .is_err()
    );
    unlinked
        .set_secret(AccountSecret::generate())
        .await
        .unwrap();
    assert!(
        unlinked
            .enroll(&hub.roster[0].account, &hub.at.group)
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_current_member_can_repair_the_same_snapshot_without_changing_the_tree() {
    use hermod_proto::{binding::Id, objects::Object, wire::Change};
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let first = server.hub().tree.clone();
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let hub = server.hub();
    let base = hub.base();
    let me = &base.occupied[0];
    let failed = Id::fresh();
    assert!(kim.repair_info(&lobby(), &base, me, failed).is_err());
    server.catch_up(&mut kim);
    let epoch = kim.epoch_view(&room()).unwrap();
    let change = kim.repair_info(&lobby(), &base, me, failed).unwrap();
    assert_closed(&mut kim);
    let Change::Repair {
        snapshot,
        context,
        tree,
        commit,
    } = change.change().unwrap()
    else {
        panic!("expected repair")
    };
    assert_eq!(failed, snapshot);
    assert_eq!(context, base.previous.unwrap().1.context);
    assert_eq!(tree, base.previous.unwrap().1.tree);
    assert!(commit.valid());
    assert_eq!(commit.objects.len(), 1);
    let info = change.object(Object::SealedInfo).unwrap();
    let fresh = crate::round::Snapshot {
        info,
        tree: &hub.tree,
    };
    fresh.open(&lobby(), &base).unwrap();
    assert!(fresh.open(&RoomKey::random(), &base).is_err());
    assert!(
        crate::round::Snapshot { info, tree: &first }
            .open(&lobby(), &base)
            .is_err()
    );
    let mut broken = info.to_vec();
    broken[10] ^= 1;
    assert!(
        crate::round::Snapshot {
            info: &broken,
            tree: &hub.tree
        }
        .open(&lobby(), &base)
        .is_err()
    );
    let mut status = super::Status {
        attempt: change.attempt().clone(),
        current: hub.at.clone(),
        submission: change.submission(),
        outcome: super::Outcome::Accepted,
        winner: Some(change.attempt().attempt),
    };
    status.current.epoch += 1;
    assert!(!kim.settle(&status).unwrap());
    status.current = hub.at.clone();
    assert!(kim.settle(&status).unwrap());
    assert_eq!(kim.epoch_view(&room()).unwrap(), epoch);
    server.release(&mut kim);
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_group_is_not_joined_again_after_losing_local_mls_state() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let mut h = server.hub.take().unwrap();
    let place = h.roster[1].clone();
    let old = (h.info.clone(), h.tree.clone(), h.at.clone(), h.head.clone());
    let renewal = kim.renew_group(&lobby(), &h.base(), &h.roster[0]).unwrap();
    assert_eq!(apply(&mut bo, &h.base(), &renewal), Applied::Merged);
    h.accept(&mut kim, &renewal, None);
    bo.forget(&room());
    let enrollment = bo.retained(&place).unwrap();
    let current = (h.info, h.tree, h.at, h.head);
    (h.info, h.tree, h.at, h.head) = old;
    let err = h.join(&mut bo, &enrollment).err().expect("refuse rollback");
    assert!(err.to_string().contains("rolled back group"), "{err}");
    assert!(!bo.is_waiting(&room()));
    (h.info, h.tree, h.at, h.head) = current;
    let retry = h.join(&mut bo, &enrollment).unwrap();
    h.accept(&mut bo, &retry, None);
    assert_eq!(bo.epoch(&room()), Some(4));
}
