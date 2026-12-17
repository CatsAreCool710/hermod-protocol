//! Device operations against a real public observer and Remove signer.
use super::{Accounts, Device, Storage, announcement, assert_closed, lobby, origin, room};
use crate::{
    Applied, Provider,
    membership::Enrollment,
    replay::{Delivery, Judgment},
    round::{Base, Draft, Join, Snapshot},
};
use hermod_mls::observer::{Current, Observer, Submission};
use hermod_proto::{
    binding::{Account, Admission, Channel, Id, Operation},
    keylog::{KeyStatus, Proposer},
    objects::Object,
    proposed::{Backing, Cause, Evidence, Outcome, Position, Proposed, Reason, Status, Target},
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
        Self::create_in(kim, &lobby()).await
    }
    async fn create_in(kim: &mut Device, room: &crate::RoomKey) -> Self {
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
            group: kim.fresh_group(room, 1).unwrap(),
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
        let draft = kim.start_group(room, &hub.base(), &e).unwrap();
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

fn delivery<'a>(d: &'a Draft, proposals: &'a [Proposed]) -> Delivery<'a> {
    Delivery {
        attempt: d.attempt(),
        actor: d.actor(),
        head: d.head(),
        wire: d.object(Object::Commit).unwrap(),
        sealed_join: d.object(Object::SealedJoin),
        proposals,
        replacement: None,
    }
}

impl Hub {
    fn leave(&mut self, place: &Admission) -> Proposed {
        let now = Current {
            at: &self.at,
            installed: Some(&self.key),
            occupied: &self.roster,
        };
        let mut observer = Observer::load(&Storage::new(&mut self.db), &now).unwrap();
        let proposal = self
            .signer
            .remove(observer.target(&now, place).unwrap())
            .unwrap();
        let r = observer
            .queue(
                &Provider::new(&mut self.db, &self.crypto),
                &proposal,
                place,
                &now,
            )
            .unwrap();
        let target = Target {
            place: place.clone(),
            cause: Id::fresh(),
            reference: r.reference,
            overlaps: vec![],
        };
        Proposed { proposal, target }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_needs_the_original_proposal_and_a_removed_device_keeps_its_own_audit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receiver.db");
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let mut hub = Hub::create(&mut kim).await;
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    let e = bo.enroll(&account(&bo), &hub.at.group).unwrap();
    let first = hub.join(&mut bo, &e).unwrap();
    let bad = Delivery {
        sealed_join: Some(&lobby().wrap(b"another commit")),
        ..delivery(&first, &[])
    };
    assert!(
        kim.receive_change(&lobby(), &hub.base(), &bad, |_, _| unreachable!())
            .is_err()
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    assert_closed(&mut kim);
    assert_eq!(
        kim.receive_change(
            &lobby(),
            &hub.base(),
            &delivery(&first, &[]),
            |_, _| unreachable!()
        )
        .unwrap(),
        Applied::Merged
    );
    let arrival = kim.take_joins().pop().unwrap();
    assert_eq!(arrival.note, b"signed private invitation");
    assert_eq!(arrival.before.len(), 1);
    assert!(!arrival.had_place());
    assert_closed(&mut kim);
    hub.accept(&mut bo, &first, None);
    let mut rae = accounts.device("rae@example.org").await;
    let e = rae.enroll(&account(&rae), &hub.at.group).unwrap();
    let second = hub.join(&mut rae, &e).unwrap();
    for member in [&mut bo, &mut kim] {
        member
            .receive_change(
                &lobby(),
                &hub.base(),
                &delivery(&second, &[]),
                |_, _| unreachable!(),
            )
            .unwrap();
    }
    hub.accept(&mut rae, &second, None);
    let place = first.actor();
    let departure = bo.depart(place).unwrap();
    let item = hub.leave(place);
    let actor = &hub.roster[0];
    let (issuer, key, mut state) = announcement(&hub.base());
    let origin = origin(&key);
    state.held = true;
    state.excluded = vec![place.leaf];
    state.proposals.push(item.clone());
    state.missing.push(item.target.cause);
    let base = hub.base();
    kim.synchronize(
        &base,
        &origin,
        &Signed::sign(&state, &issuer).unwrap(),
        |_, _| false,
    )
    .unwrap();
    assert!(
        kim.carry_batch(&lobby(), &base, actor, true, |_, _| true)
            .is_err()
    );
    assert_closed(&mut kim);
    let mut dropped = state.clone();
    dropped.position.revision += 1;
    dropped.held = false;
    dropped.missing.clear();
    dropped.excluded.clear();
    dropped.proposals.clear();
    let later = Base {
        at: &dropped.position,
        ..hub.base()
    };
    assert!(
        kim.synchronize(
            &later,
            &origin,
            &Signed::sign(&dropped, &issuer).unwrap(),
            |_, _| false
        )
        .is_err()
    );
    state.missing.clear();
    state.available.push(Evidence {
        id: item.target.cause,
        source: Cause::Left { departure },
    });
    hub.at.revision += 1;
    state.position = hub.at.clone();
    let base = hub.base();
    let complete = Signed::sign(&state, &issuer).unwrap();
    kim.synchronize(&base, &origin, &complete, |_, _| false)
        .unwrap();
    bo.synchronize(&base, &origin, &complete, |_, _| false)
        .unwrap();
    assert!(
        bo.carry_batch(&lobby(), &base, place, true, |_, _| true)
            .is_err()
    );
    assert!(
        kim.carry_batch(&lobby(), &base, actor, true, |_, _| false)
            .is_err()
    );
    assert!(
        kim.carry_batch(&lobby(), &base, actor, false, |_, _| true)
            .is_err()
    );
    let removal = kim
        .carry_batch(&lobby(), &base, actor, true, |p, e| {
            e.source.covers_departure(p)
        })
        .unwrap();
    assert!(
        bo.receive_change(
            &lobby(),
            &base,
            &delivery(&removal, &[]),
            |_, _| unreachable!()
        )
        .is_err()
    );
    assert_eq!(bo.epoch(&room()), Some(3));
    bo.close().await.unwrap();
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    let delivered = delivery(&removal, &state.proposals);
    assert_eq!(
        bo.receive_change(&lobby(), &base, &delivered, |p, e| {
            assert!(e.source.covers_departure(p));
            Judgment::Missing
        })
        .unwrap(),
        Applied::Removed
    );
    assert!(bo.retained(place).is_err());
    bo.close().await.unwrap();
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    let unresolved = bo.unresolved(&room()).unwrap();
    assert!(!unresolved.gap);
    assert_eq!(unresolved.audits.len(), 1);
    let event = &unresolved.audits[0];
    assert!(!event.discrepancies);
    assert_eq!(event.actor, *actor);
    assert_eq!(event.proposer, hub.key);
    assert_eq!(event.targets.len(), 1);
    assert_eq!(event.targets[0].place, *place);
    assert_eq!(event.targets[0].judgment, Judgment::Missing);
    assert_eq!(event.commit, delivered.wire);
    assert_eq!(event.proposals, state.proposals);
    bo.resolved(&room(), event.head.digest()).unwrap();
    assert!(bo.unresolved(&room()).unwrap().audits.is_empty());
    assert_eq!(
        rae.receive_change(&lobby(), &base, &delivered, |p, e| {
            assert!(e.source.covers_departure(p));
            Judgment::Supported
        })
        .unwrap(),
        Applied::Merged
    );
    assert!(rae.unresolved(&room()).unwrap().audits.is_empty());
    hub.accept(&mut kim, &removal, state.ready_batch().as_ref());
    for member in [&mut kim, &mut rae] {
        use openmls::prelude::tls_codec::Serialize as _;
        assert_eq!(
            member
                .group(&room())
                .unwrap()
                .mls
                .export_ratchet_tree()
                .tls_serialize_detached()
                .unwrap(),
            hub.tree
        );
        assert_closed(member);
    }
    bo.close().await.unwrap();
}

mod restart;

mod traffic;
