//! Device operations against a real public observer and Remove signer.
use super::{Accounts, Device, Storage, announcement, assert_closed, lobby, origin, room};
use crate::{
    Provider,
    membership::Enrollment,
    round::{Base, Draft, Join, Snapshot},
};
use hermod_mls::observer::{Current, Observer, Submission};
use hermod_proto::{
    binding::{Account, Admission, Channel, Id, Operation},
    keylog::{KeyStatus, Proposer},
    objects::Object,
    proposed::{Backing, Outcome, Position, Reason, Status},
    record::Signed,
    restart::Head,
};
use openmls_rust_crypto::RustCrypto;
use sqlx::{Connection, SqliteConnection};

struct Hub {
    db: SqliteConnection,
    crypto: RustCrypto,
    signer: hermod_proposer::Proposer,
    channel: Channel,
    at: Position,
    key: Proposer,
    roster: Vec<Admission>,
    head: Option<(Signed<Head>, Head)>,
    tree: Vec<u8>,
    info: Vec<u8>,
}

fn account(d: &Device) -> Account {
    Account {
        address: d.address.clone(),
        incarnation: Id::fresh(),
        identity: d
            .secret
            .as_ref()
            .unwrap()
            .identity_key()
            .try_into()
            .unwrap(),
    }
}

impl Hub {
    fn base(&self) -> Base<'_> {
        Base {
            channel: &self.channel,
            at: &self.at,
            installed: Some(&self.key),
            occupied: &self.roster,
            previous: self.head.as_ref().map(|(s, h)| (s, h)),
        }
    }
    async fn create(kim: &mut Device) -> Self {
        let mut db = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        Storage::new(&mut db).run_migrations().unwrap();
        let signer = hermod_proposer::Proposer::generate(&Storage::new(&mut db)).unwrap();
        let channel = Channel {
            host: "example.org".into(),
            creation: Id::fresh(),
            origin_hash: [1; 32],
        };
        let key = Proposer {
            domain: channel.host.clone(),
            generation: 1,
            status: KeyStatus::Active,
            at: 1,
            key: signer.public().try_into().unwrap(),
        };
        let at = Position {
            group: kim.fresh_group(&lobby(), 1).unwrap(),
            epoch: 0,
            revision: 1,
            control_revision: 1,
        };
        let e = kim.enroll(&account(kim), &at.group).unwrap();
        let mut hub = Self {
            db,
            crypto: RustCrypto::default(),
            signer,
            channel,
            key,
            at,
            roster: vec![e.admission(0, Some(0)).unwrap()],
            head: None,
            tree: vec![],
            info: vec![],
        };
        let draft = kim.start_group(&lobby(), &hub.base(), &e).unwrap();
        hub.accept(kim, &draft, None);
        hub
    }

    fn accept(&mut self, member: &mut Device, draft: &Draft, batch: Option<&Backing>) {
        let p = Provider::new(&mut self.db, &self.crypto);
        let now = Current {
            at: &self.at,
            installed: Some(&self.key),
            occupied: &self.roster,
        };
        let change = Submission {
            channel: &self.channel,
            attempt: draft.attempt(),
            actor: draft.actor(),
            head: draft.head(),
            prior: self.head.as_ref().map(|(s, h)| (s, h)),
            next_key: None,
            batch,
            wire: draft.object(Object::Commit).unwrap(),
        };
        match draft.attempt().operation {
            Operation::Create => {
                Observer::start(
                    &p,
                    &now,
                    draft.object(Object::InitialInfo).unwrap(),
                    draft.object(Object::PublicTree).unwrap(),
                    &change,
                )
                .unwrap();
            }
            op => {
                Observer::load(&Storage::new(&mut self.db), &now)
                    .unwrap()
                    .advance(&Provider::new(&mut self.db, &self.crypto), &now, &change)
                    .unwrap();
                match op {
                    Operation::Join => {
                        self.roster
                            .retain(|a| a.membership_key != draft.actor().membership_key);
                        self.roster.push(draft.actor().clone());
                    }
                    Operation::Remove => self
                        .roster
                        .retain(|a| !batch.unwrap().targets.iter().any(|t| t.place == *a)),
                    Operation::Renew => {}
                    _ => unreachable!(),
                }
            }
        }
        self.at.epoch += 1;
        self.at.revision += 1;
        self.tree = Observer::load(
            &Storage::new(&mut self.db),
            &Current {
                at: &self.at,
                installed: Some(&self.key),
                occupied: &self.roster,
            },
        )
        .unwrap()
        .tree()
        .unwrap();
        self.head = Some((
            draft.head().clone(),
            draft.head().open(&draft.actor().device_key).unwrap(),
        ));
        self.info = draft.object(Object::SealedInfo).unwrap().to_vec();
        assert!(
            member
                .settle(&Status {
                    attempt: draft.attempt().clone(),
                    current: self.at.clone(),
                    submission: draft.submission(),
                    outcome: Outcome::Accepted,
                    winner: Some(draft.attempt().attempt)
                })
                .unwrap()
        );
    }

    fn join(&self, d: &mut Device, e: &Enrollment) -> anyhow::Result<Draft> {
        let base = self.base();
        let (hub, key, state) = announcement(&base);
        let state = Signed::sign(&state, &hub).unwrap();
        let origin = origin(&key);
        d.join_group(
            &lobby(),
            &base,
            e,
            Join {
                origin: &origin,
                state: &state,
                note: b"signed private invitation",
                snapshot: Snapshot {
                    info: &self.info,
                    tree: &self.tree,
                },
            },
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_a_device_keeps_the_old_place_until_the_exact_attempt_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("return.db");
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let mut hub = Hub::create(&mut kim).await;
    assert_eq!(hub.key.key.as_slice(), hub.signer.public());
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    let account = account(&bo);
    let enrollment = bo.enroll(&account, &hub.at.group).unwrap();
    let first = hub.join(&mut bo, &enrollment).unwrap();
    assert!(lobby().matches_join(
        first.object(Object::Commit).unwrap(),
        first.object(Object::SealedJoin).unwrap()
    ));
    assert!(
        !first
            .object(Object::Commit)
            .unwrap()
            .windows(17)
            .any(|w| w == b"signed private in")
    );
    hub.accept(&mut bo, &first, None);
    assert_closed(&mut bo);
    let old = first.actor();
    let other = bo.enroll(&account, &hub.at.group).unwrap();
    assert!(hub.join(&mut bo, &other).is_err());
    assert_eq!(bo.epoch(&room()), Some(2));
    let e = bo.retained(old).unwrap();
    let losing = hub.join(&mut bo, &e).unwrap();
    assert!(bo.retained(old).is_ok());
    bo.close().await.unwrap();
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    assert_closed(&mut bo);
    assert!(
        bo.settle(&Status {
            attempt: losing.attempt().clone(),
            current: hub.at.clone(),
            submission: losing.submission(),
            outcome: Outcome::Rejected {
                reason: Reason::Stale
            },
            winner: None
        })
        .unwrap()
    );
    assert_eq!(bo.epoch(&room()), Some(2));
    let e = bo.retained(old).unwrap();
    let retry = hub.join(&mut bo, &e).unwrap();
    assert_ne!(retry.attempt(), losing.attempt());
    assert!(!lobby().matches_join(
        retry.object(Object::Commit).unwrap(),
        losing.object(Object::SealedJoin).unwrap()
    ));
    hub.accept(&mut bo, &retry, None);
    assert_eq!(hub.roster.len(), 2);
    assert_eq!(retry.actor().leaf, old.leaf);
    assert_eq!(retry.actor().membership_key, old.membership_key);
    assert_ne!(retry.actor().admitted, old.admitted);
    assert!(bo.retained(old).is_err());
    bo.retained(retry.actor()).unwrap();
    assert_closed(&mut bo);
    bo.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sole_occupant_can_resync_with_its_verified_existing_signer() {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let mut hub = Hub::create(&mut kim).await;
    let e = kim.retained(&hub.roster[0]).unwrap();
    let draft = hub.join(&mut kim, &e).unwrap();
    hub.accept(&mut kim, &draft, None);
    assert_eq!(hub.roster, [draft.actor().clone()]);
    assert_eq!(hub.at.epoch, 2);
    assert_closed(&mut kim);
}
