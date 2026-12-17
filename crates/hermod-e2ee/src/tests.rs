//! Several devices and a stand-in for the server's ordering.

use std::collections::HashMap;

use super::*;

fn lobby() -> RoomKey {
    // The shared join fixture presents an invitation. Keep the key
    // reproducible across restarts, including tests that give it to
    // an untrusted relay.
    RoomKey::from_bytes([73; 32])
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
        .rotate(&lobby(), &next, &occupied[0], &proposer(2))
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
        generation: 1,
        since: 0,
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
            deferred: vec![],
            proposals: vec![],
            available: vec![],
            missing: vec![],
            canceled: vec![],
        },
    )
}

mod public;
