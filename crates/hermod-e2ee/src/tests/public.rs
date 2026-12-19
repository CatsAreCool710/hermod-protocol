//! Device operations against a real public observer and Remove signer.
mod handshakes;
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
    last_join: Option<hermod_proto::restart::AdmissionProof>,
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
        let at = Position {
            group: kim.fresh_group(room, 1).unwrap(),
            epoch: 0,
            revision: 1,
            control_revision: 1,
        };
        let e = kim.enroll(&account(kim), &at.group).unwrap();
        let mut hub = Self::empty(at, vec![e.admission(0, Some(0)).unwrap()]).await;
        hub.channel.origin_hash = hermod_proto::moderation::first_link(&room.id());
        let draft = kim.start_group(room, &hub.base(), &e).unwrap();
        hub.accept(kim, &draft, None);
        hub
    }

    async fn empty(at: Position, roster: Vec<Admission>) -> Self {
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
        Self {
            db,
            crypto: RustCrypto::default(),
            signer,
            channel,
            key,
            at,
            roster,
            head: None,
            tree: vec![],
            info: vec![],
            last_join: None,
        }
    }

    fn accept(&mut self, member: &mut Device, draft: &Draft, batch: Option<&Backing>) {
        let p = Provider::new(&mut self.db, &self.crypto);
        let adopting = draft.attempt().operation == Operation::Adopt;
        let now = Current {
            at: &self.at,
            installed: (!adopting).then_some(&self.key),
            occupied: &self.roster,
        };
        let change = Submission {
            channel: &self.channel,
            attempt: draft.attempt(),
            actor: draft.actor(),
            head: draft.head(),
            prior: self.head.as_ref().map(|(s, h)| (s, h)),
            next_key: adopting.then_some(&self.key),
            batch,
            wire: draft.object(Object::Commit).unwrap(),
        };
        match draft.attempt().operation {
            Operation::Create | Operation::Adopt => {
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
                let data = Observer::load(&Storage::new(&mut self.db), &now)
                    .unwrap()
                    .advance(&Provider::new(&mut self.db, &self.crypto), &now, &change)
                    .unwrap();
                match op {
                    Operation::Join => {
                        self.last_join = Some(hermod_proto::restart::AdmissionProof {
                            head: draft.head().clone(),
                            sealed_join: draft.object(Object::SealedJoin).unwrap().to_vec(),
                            sealed_note: data.sealed_note().unwrap().to_vec(),
                        });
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

    fn check_saved(&self, member: &mut Device) {
        let pin = member.checkpoint(&self.at.group.room).unwrap().unwrap();
        let base = pin.base();
        assert_eq!(base.at, &self.at);
        assert_eq!(base.previous, self.base().previous);
        assert_eq!(base.installed, Some(&self.key));
        assert_eq!(base.occupied.len(), self.roster.len());
        assert!(self.roster.iter().all(|p| base.occupied.contains(p)));
        assert_eq!(pin.own().account.address, member.address);
    }

    fn join(&self, d: &mut Device, e: &Enrollment) -> anyhow::Result<Draft> {
        self.join_with(d, e, b"signed private invitation")
    }
    fn join_with(&self, d: &mut Device, e: &Enrollment, note: &[u8]) -> anyhow::Result<Draft> {
        self.join_in(&lobby(), d, e, note)
    }
    fn join_in(
        &self,
        room: &crate::RoomKey,
        d: &mut Device,
        e: &Enrollment,
        note: &[u8],
    ) -> anyhow::Result<Draft> {
        let base = self.base();
        let (hub, key, state) = announcement(&base);
        let state = Signed::sign(&state, &hub).unwrap();
        let origin = origin(&key);
        d.join_group(
            room,
            &base,
            e,
            Join {
                origin: &origin,
                state: &state,
                note,
                snapshot: Snapshot {
                    info: &self.info,
                    tree: &self.tree,
                },
            },
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_join_replays_without_the_old_private_ticket_or_room_key() -> anyhow::Result<()> {
    use hermod_proto::Reach;
    for reach in [Reach::Local, Reach::Federated] {
        let public = || crate::RoomKey::for_channel("Lobby", "example.org", reach);
        let mut accounts = Accounts::default();
        let mut kim = accounts.device("kim@example.org").await;
        let mut hub = Hub::create_in(&mut kim, &public()).await;
        let mut bo = accounts.device("bo@example.org").await;
        let e = bo.enroll(&account(&bo), &hub.at.group)?;
        assert!(
            hub.join_in(&public(), &mut bo, &e, b"signed private invitation")
                .is_err()
        );
        let join = hub.join_in(&public(), &mut bo, &e, b"")?;
        assert_eq!(
            kim.receive_change(
                &public(),
                &hub.base(),
                &delivery(&join, &[]),
                |_, _| unreachable!()
            )?,
            Applied::Merged
        );
        assert!(kim.take_joins().pop().unwrap().note.is_empty());
        hub.accept(&mut bo, &join, None);
        let proof = hub.last_join.as_ref().unwrap();
        assert!(
            public()
                .admission_note(&hub.base(), join.actor(), proof)?
                .is_empty()
        );
        assert!(
            lobby()
                .admission_note(&hub.base(), join.actor(), proof)
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_candidate_needs_the_original_join_and_a_still_occupied_leaf() {
    check_candidate(&lobby().id()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_continuing_member_joins_in_the_new_room_with_the_original_signed_place() {
    let original = crate::RoomKey::random().id();
    assert_ne!(original, lobby().id());
    check_candidate(&original).await;
}

async fn check_candidate(original: &str) {
    use hermod_proto::{JoinNote, JoinTicket, TicketTerms, restart::Basis};
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let mut hub = Hub::create(&mut kim).await;
    let mut bo = accounts.device("bo@example.org").await;
    let candidate = account(&bo);
    let enrollment = bo.enroll(&candidate, &hub.at.group).unwrap();
    let ticket = JoinTicket::random();
    let room = lobby();
    let signed = kim.secret().unwrap().sign_ticket(
        original,
        &kim.address,
        (&ticket.hash(), &ticket.key()),
        &TicketTerms::default(),
        100,
    );
    let accepted =
        bo.secret()
            .unwrap()
            .sign_join_accept(original, &candidate.address, &ticket, 0, false, 101);
    let issuer = hub.roster[0].account.identity;
    let expected = Basis::invitation(original, &candidate, &issuer, &signed, &accepted).unwrap();
    let note = JoinNote {
        ticket: Some(signed),
        accept: Some(accepted),
    };
    let join = hub
        .join_with(&mut bo, &enrollment, &note.to_bytes())
        .unwrap();
    hub.accept(&mut bo, &join, None);
    let proof = hub.last_join.as_ref().unwrap();
    let leaf = join.actor();
    let base = hub.base();
    let read = |base: &Base<'_>, leaf: &Admission| {
        room.invited_member(base, leaf, proof, |n| {
            (n == &note).then_some((original, issuer))
        })
        .map(|(member, proof)| (member.account().clone(), Basis::Invitation { proof }))
    };
    assert_eq!(read(&base, leaf), Some((candidate, expected)));
    assert!(room.invited_member(&base, leaf, proof, |_| None).is_none());
    assert!(
        room.invited_member(&base, leaf, proof, |_| Some((original, [0; 32])))
            .is_none()
    );
    let wrong = crate::RoomKey::random().id();
    assert!(
        room.invited_member(&base, leaf, proof, |_| Some((&wrong, issuer)))
            .is_none()
    );
    let current = room.id();
    if original != current {
        assert!(
            room.invited_member(&base, leaf, proof, |_| Some((&current, issuer)))
                .is_none()
        );
    }
    assert!(
        read(
            &Base {
                occupied: &hub.roster[..1],
                ..base
            },
            leaf
        )
        .is_none()
    );
    let mut other = hub.channel.clone();
    other.creation = Id::fresh();
    assert!(
        read(
            &Base {
                channel: &other,
                ..base
            },
            leaf
        )
        .is_none()
    );
    let mut reused = leaf.clone();
    reused.account.incarnation = Id::fresh();
    assert!(
        read(
            &Base {
                occupied: std::slice::from_ref(&reused),
                ..base
            },
            &reused
        )
        .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn retained_admission_binds_the_note_the_room_copy_and_the_reporting_device() {
    use hermod_proto::proposed::FailedRule;
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let mut hub = Hub::create(&mut kim).await;
    let mut bo = accounts.device("bo@example.org").await;
    let e = bo.enroll(&account(&bo), &hub.at.group).unwrap();
    let join = hub.join_with(&mut bo, &e, b"invalid invitation").unwrap();
    hub.accept(&mut bo, &join, None);
    let proof = hub.last_join.as_ref().unwrap();
    let by = &hub.roster[0];
    let target = join.actor();
    let room = lobby();
    assert_eq!(
        room.admission_note(&hub.base(), target, proof).unwrap(),
        b"invalid invitation"
    );
    let mut changed = proof.clone();
    changed.sealed_note = room.seal_join_note(join.attempt(), b"other").unwrap();
    assert!(bo.keep_admission(&room, target, &changed).is_err());
    assert!(bo.saved_admissions(&room).unwrap().is_empty());
    bo.keep_admission(&room, target, proof).unwrap();
    assert_eq!(
        bo.saved_admissions(&room).unwrap(),
        vec![(target.leaf, proof.clone())]
    );
    bo.forget(&room.id());
    assert!(
        crate::block(crate::get(
            &mut bo.conn,
            &format!("join-proof:{}:{}", room.id(), target.leaf)
        ))
        .unwrap()
        .is_none()
    );
    assert!(room.admission_note(&hub.base(), target, &changed).is_err());
    assert!(
        kim.refuse_join(&room, &hub.base(), by, target, &changed, FailedRule::Ticket)
            .is_none()
    );
    changed = proof.clone();
    changed.sealed_join = room.wrap(b"other commit");
    assert!(room.admission_note(&hub.base(), target, &changed).is_err());
    assert!(room.admission_note(&hub.base(), by, proof).is_err());
    let signed = kim
        .refuse_join(
            &room,
            &hub.base(),
            by,
            target,
            proof,
            FailedRule::Invitation,
        )
        .unwrap();
    let cause = signed.open(&by.device_key).unwrap().evidence.source;
    let report = cause.refusal_for(&hub.channel, target, by, proof).unwrap();
    assert_eq!(report.rule, FailedRule::Invitation);
    assert!(
        cause
            .refusal_for(&hub.channel, target, target, proof)
            .is_none()
    );
    let mut later = target.clone();
    later.admitted = Some(hub.at.epoch + 1);
    assert!(cause.refusal_for(&hub.channel, &later, by, proof).is_none());
    let mut other = hub.channel.clone();
    other.creation = Id::fresh();
    assert!(cause.refusal_for(&other, target, by, proof).is_none());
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
    let original = hub.last_join.clone().unwrap();
    bo.keep_admission(&lobby(), old, &original).unwrap();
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
    assert_eq!(
        bo.saved_admissions(&lobby()).unwrap(),
        vec![(old.leaf, original.clone())]
    );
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
    assert!(bo.saved_admissions(&lobby()).unwrap().is_empty());
    assert!(
        bo.keep_admission(&lobby(), retry.actor(), &original)
            .is_err()
    );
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
    hub.check_saved(&mut kim);
    hub.check_saved(&mut bo);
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
    let cached = bo.saved_admissions(&lobby()).unwrap();
    assert_eq!(
        cached,
        vec![(second.actor().leaf, hub.last_join.clone().unwrap())]
    );
    assert_closed(&mut bo);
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
    assert!(
        crate::block(crate::get(
            &mut bo.conn,
            &format!("join-proof:{}:{}", room(), second.actor().leaf)
        ))
        .unwrap()
        .is_none()
    );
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
        assert!(
            member
                .saved_admissions(&lobby())
                .unwrap()
                .iter()
                .all(|(leaf, _)| *leaf != place.leaf)
        );
        assert!(
            crate::block(crate::get(
                &mut member.conn,
                &format!("join-proof:{}:{}", room(), place.leaf)
            ))
            .unwrap()
            .is_none()
        );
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

mod guests;
mod restart;

mod traffic;

#[tokio::test(flavor = "multi_thread")]
async fn departure_keeps_the_original_host_after_forgetting_and_reopening() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("prior.db");
    let mut people = Accounts::default();
    let mut kim = people.open(Some(&path), "kim@example.org").await;
    let hub = Hub::create(&mut kim).await;
    let mut wrong = hub.roster[0].clone();
    wrong.group.generation += 1;
    assert!(kim.queue_departure(&wrong).is_err());
    let signed = kim.queue_departure(&hub.roster[0])?;
    kim.forget(&room());
    kim.close().await?;
    let mut kim = people.open(Some(&path), "kim@example.org").await;
    assert!(kim.checkpoint(&room())?.is_none());
    assert!(!kim.departure_delivered("elsewhere.example", signed.digest())?);
    let pending = kim.departures()?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].host, hub.channel.host);
    assert_eq!(pending[0].signed, signed);
    assert!(kim.departure_delivered(&hub.channel.host, signed.digest())?);
    assert!(kim.departures()?.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nominee_and_talker_commit_the_same_set_and_late_answers_cannot_settle_a_retry() {
    let mut accounts = Accounts::default();
    let mut kim = accounts.device("kim@example.org").await;
    let mut hub = Hub::create(&mut kim).await;
    let mut bo = accounts.device("bo@example.org").await;
    let mut sam = accounts.device("sam@example.org").await;
    let e = bo.enroll(&account(&bo), &hub.at.group).unwrap();
    let bo_join = hub.join(&mut bo, &e).unwrap();
    kim.receive_change(
        &lobby(),
        &hub.base(),
        &delivery(&bo_join, &[]),
        |_, _| unreachable!(),
    )
    .unwrap();
    hub.accept(&mut bo, &bo_join, None);
    let e = sam.enroll(&account(&sam), &hub.at.group).unwrap();
    let sam_join = hub.join(&mut sam, &e).unwrap();
    for member in [&mut bo, &mut kim] {
        member
            .receive_change(
                &lobby(),
                &hub.base(),
                &delivery(&sam_join, &[]),
                |_, _| unreachable!(),
            )
            .unwrap();
    }
    hub.accept(&mut sam, &sam_join, None);
    let target = sam_join.actor();
    let item = hub.leave(target);
    let (issuer, key, mut state) = announcement(&hub.base());
    let origin = origin(&key);
    let departure = sam.queue_departure(target).unwrap();
    assert_eq!(sam.queue_departure(target).unwrap(), departure);
    let records = sam.departures().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].signed, departure);
    assert_eq!(records[0].host, hub.channel.host);
    assert!(
        !sam.departure_delivered(&hub.channel.host, hermod_proto::record::Digest([0; 32]))
            .unwrap()
    );
    assert!(
        !sam.departure_delivered("elsewhere.example", departure.digest())
            .unwrap()
    );
    assert!(
        sam.departure_delivered(&hub.channel.host, departure.digest())
            .unwrap()
    );
    assert!(sam.departures().unwrap().is_empty());
    state.held = true;
    let later = hub.leave(bo_join.actor());
    state.deferred.push(later.target.clone());
    state.remaining = 1;
    state.available.push(Evidence {
        id: item.target.cause,
        source: Cause::Left { departure },
    });
    state.proposals.push(item);
    bo.synchronize(
        &hub.base(),
        &origin,
        &Signed::sign(&state, &issuer).unwrap(),
        |_, _| false,
    )
    .unwrap();
    assert!(
        bo.carry_batch(&lobby(), &hub.base(), bo_join.actor(), true, |_, _| true)
            .is_err()
    );
    hub.at.revision += 1;
    state.position = hub.at.clone();
    state.deferred.clear();
    state.remaining = 0;
    assert!(
        bo.synchronize(
            &hub.base(),
            &origin,
            &Signed::sign(&state, &issuer).unwrap(),
            |_, _| false
        )
        .is_err()
    );
    let list = accounts.secret(bo.address()).sign_device_list(
        bo.address(),
        3,
        vec![hermod_proto::keys::DeviceEntry {
            device: bo.id.clone(),
            key: bo.device_key(),
        }],
    );
    state.canceled.push(hermod_proto::proposed::Cancellation {
        reference: later.target.reference,
        cause: later.target.cause,
        superseding: hermod_proto::proposed::Superseding::Devices { list },
    });
    // A valid listing for Sam cannot withdraw Sam's signed departure,
    // even with the correct cause and proposal reference.
    let mut unrelated = state.clone();
    let leaving = unrelated.proposals.pop().unwrap().target;
    unrelated.available.clear();
    unrelated.held = false;
    let restored = accounts.secret(sam.address()).sign_device_list(
        sam.address(),
        4,
        vec![hermod_proto::keys::DeviceEntry {
            device: sam.id.clone(),
            key: sam.device_key(),
        }],
    );
    unrelated
        .canceled
        .push(hermod_proto::proposed::Cancellation {
            reference: leaving.reference,
            cause: leaving.cause,
            superseding: hermod_proto::proposed::Superseding::Devices { list: restored },
        });
    assert!(unrelated.matches_roster(&hub.roster));
    let err = bo
        .synchronize(
            &hub.base(),
            &origin,
            &Signed::sign(&unrelated, &issuer).unwrap(),
            |_, _| true,
        )
        .unwrap_err();
    assert_eq!(err.to_string(), "unproved cancellation");
    let current = Current {
        at: &hub.at,
        occupied: &hub.roster,
        installed: Some(&hub.key),
    };
    let mut observer = Observer::load(&Storage::new(&mut hub.db), &current).unwrap();
    assert!(
        observer
            .cancel(&Storage::new(&mut hub.db), later.target.reference)
            .unwrap()
    );
    let base = hub.base();
    let signed = Signed::sign(&state, &issuer).unwrap();
    for member in [&mut bo, &mut kim] {
        member.synchronize(&base,&origin,&signed,|t,c|{
            matches!(&c.superseding,hermod_proto::proposed::Superseding::Devices{list}
                if list.open(&t.place.account.identity).is_some_and(|devices|devices.version==3 && devices.has(&t.place.device,&t.place.device_key)))
        }).unwrap();
        assert_closed(member);
    }
    let check = |p: &Admission, e: &Evidence| e.source.covers_departure(p);
    let won = kim
        .carry_batch(&lobby(), &base, &hub.roster[0], true, check)
        .unwrap();
    let lost = bo
        .carry_batch(&lobby(), &base, bo_join.actor(), true, check)
        .unwrap();
    assert_ne!(won.attempt().attempt, lost.attempt().attempt);
    let batch = state.ready_batch().unwrap();
    for d in [&won, &lost] {
        let public = kim.group(&room()).unwrap().mls.public_group();
        let wire = d.object(Object::Commit).unwrap();
        let message =
            hermod_mls::intake::handshake(public, wire, openmls::prelude::ContentType::Commit)
                .unwrap();
        let processed = public.process_message(&hub.crypto, message).unwrap();
        let auth = hermod_proto::proposed::Authenticated::decode(processed.aad(), base.at).unwrap();
        assert_eq!(
            auth.content,
            hermod_proto::proposed::Content::Remove {
                backing: batch.clone()
            }
        );
    }
    let rejected = Status {
        attempt: lost.attempt().clone(),
        current: Position {
            epoch: base.at.epoch + 1,
            ..base.at.clone()
        },
        submission: lost.submission(),
        outcome: Outcome::Rejected {
            reason: Reason::Stale,
        },
        winner: Some(won.attempt().attempt),
    };
    assert!(
        bo.receive_change(
            &lobby(),
            &base,
            &delivery(&won, &state.proposals),
            |_, _| Judgment::Supported
        )
        .is_err()
    );
    assert!(bo.settle(&rejected).unwrap());
    assert_eq!(
        bo.receive_change(
            &lobby(),
            &base,
            &delivery(&won, &state.proposals),
            |p, e| {
                assert!(check(p, e));
                Judgment::Supported
            }
        )
        .unwrap(),
        Applied::Merged
    );
    assert_eq!(
        sam.receive_change(
            &lobby(),
            &base,
            &delivery(&won, &state.proposals),
            |p, e| {
                assert!(check(p, e));
                Judgment::Supported
            }
        )
        .unwrap(),
        Applied::Removed
    );
    assert!(sam.epoch(&room()).is_none());
    hub.accept(&mut kim, &won, Some(&batch));
    let (_, _, clear) = announcement(&hub.base());
    bo.synchronize(
        &hub.base(),
        &origin,
        &Signed::sign(&clear, &issuer).unwrap(),
        |_, _| false,
    )
    .unwrap();
    let later = bo
        .renew_group(&lobby(), &hub.base(), bo_join.actor())
        .unwrap();
    assert!(!bo.settle(&rejected).unwrap());
    assert_eq!(
        bo.draft(&room()).unwrap().unwrap().attempt(),
        later.attempt()
    );
    kim.receive_change(
        &lobby(),
        &hub.base(),
        &delivery(&later, &[]),
        |_, _| unreachable!(),
    )
    .unwrap();
    hub.accept(&mut bo, &later, None);
    assert_eq!(kim.epoch(&room()), bo.epoch(&room()));
}

mod adoption;

#[tokio::test(flavor = "multi_thread")]
async fn retirement_erases_only_the_matched_group_and_survives_local_cleanup_interruption()
-> anyhow::Result<()> {
    use crate::retirement::Action;
    use hermod_proto::{
        federation::{ServerKey, key_id},
        retirement::{Answer, End},
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("return.db");
    let mut accounts = Accounts::default();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let host = "example.org";
    let hub = Hub::create(&mut kim).await;
    let place = &hub.roster[0];
    let id = room();
    let other = crate::RoomKey::random();
    let other_hub = Hub::create_in(&mut kim, &other).await;
    let signer = ed25519_dalek::SigningKey::from_bytes(&[44; 32]);
    let key = signer.verifying_key().to_bytes().to_vec();
    let keys = [ServerKey {
        id: key_id(&key),
        key,
        generation: 1,
        since: 0,
        expires: 200,
    }];
    let end = End::observed(hub.channel.clone(), &hub.at.group).unwrap();
    let check = |kim: &mut Device, e: End| -> anyhow::Result<_> {
        let (pending, query) = kim.check_retirement(host, &lobby())?;
        let reply = Signed::sign(
            &Answer {
                check: query.check,
                ended: Some(e),
            },
            &signer,
        )
        .unwrap();
        Ok((pending, reply))
    };
    let mut mismatch = end.clone();
    mismatch.channel.creation = Id::fresh();
    let (p, a) = check(&mut kim, mismatch)?;
    assert_eq!(kim.settle_retirement(p, &a, &keys, 100)?, None);
    assert!(kim.retained(place).is_ok());
    assert_eq!(kim.epoch(&id), Some(hub.at.epoch));
    let count = |kim: &mut Device| {
        crate::block(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM hermod_epochs WHERE room=?")
                .bind(&id)
                .fetch_one(&mut kim.conn),
        )
    };
    assert!(count(&mut kim)? > 0);
    let stale_head = crate::get(&mut kim.conn, &format!("head:{id}"))
        .await?
        .unwrap();
    let stale_pin = crate::get(&mut kim.conn, &format!("checkpoint:{id}"))
        .await?
        .unwrap();
    let (late, old) = check(&mut kim, end.clone())?;
    let (p, a) = check(&mut kim, end)?;
    let (issuer, server, clear) = announcement(&hub.base());
    kim.synchronize(
        &hub.base(),
        &origin(&server),
        &Signed::sign(&clear, &issuer).unwrap(),
        |_, _| false,
    )?;
    let list = kim.secret.as_ref().unwrap().sign_device_list(
        &kim.address,
        1,
        vec![hermod_proto::keys::DeviceEntry {
            device: place.device.clone(),
            key: place.device_key.to_vec(),
        }],
    );
    assert_eq!(
        kim.review(&hub.base(), true, |_| crate::admission::Review::Authorized(
            &list
        ))?,
        crate::admission::Gate::Released
    );
    let (epoch, welcome) = kim.seal_welcome(&id, b"first creation")?;
    assert!(kim.open_welcome(&id, epoch, &welcome).is_some());
    kim.renew_group(&lobby(), &hub.base(), place)?;
    let Some(Action::Cleanup(token)) = kim.settle_retirement(p, &a, &keys, 100)? else {
        panic!("expected cleanup")
    };
    assert_eq!(count(&mut kim)?, 0);
    assert!(kim.epoch(&id).is_none());
    assert!(kim.draft(&id)?.is_none());
    assert!(kim.retained(place).is_err());
    assert!(kim.retained(&other_hub.roster[0]).is_ok());
    kim.close().await?;
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    assert_eq!(kim.retirement_state(&id)?, Action::Cleanup(token));
    assert!(kim.cleanup_covers(&id, token, &hub.channel, &hub.at.group)?);
    let mut later = hub.channel.clone();
    later.creation = Id::fresh();
    assert!(!kim.cleanup_covers(&id, token, &later, &hub.at.group)?);
    assert!(!kim.cleanup_covers(&id, Id::fresh(), &hub.channel, &hub.at.group)?);
    assert!(!kim.finish_retirement(&id, Id::fresh())?);
    assert!(kim.finish_retirement(&id, token)?);
    let recreated = Hub::create(&mut kim).await;
    assert_eq!(kim.settle_retirement(late, &old, &keys, 100)?, None);
    assert!(kim.retained(&recreated.roster[0]).is_ok());
    assert!(kim.open_welcome(&id, epoch, &welcome).is_none());
    // Neither a different group id nor a replayed checkpoint escapes
    // the floor. This fixture deliberately reuses even the generation.
    assert!(crate::retirement::bind(&mut kim.conn, &hub.channel, &hub.at.group).is_err());
    assert!(crate::retirement::bind(&mut kim.conn, &hub.channel, &recreated.at.group).is_err());
    let enrollment = kim.enroll(&account(&kim), &hub.at.group)?;
    assert!(
        matches!(hub.join(&mut kim, &enrollment), Err(e) if e.to_string() == "retired channel creation")
    );
    recreated.check_saved(&mut kim);
    crate::set(&mut kim.conn, &format!("head:{id}"), &stale_head).await?;
    crate::set(&mut kim.conn, &format!("checkpoint:{id}"), &stale_pin).await?;
    assert!(matches!(kim.checkpoint(&id), Err(e) if e.to_string() == "retired channel creation"));
    assert!(count(&mut kim)? > 0);
    assert!(!kim.finish_retirement(&id, token)?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_room_record_becomes_a_creation_floor_on_load() -> anyhow::Result<()> {
    use hermod_proto::retirement::{CopyState, End};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("prior.db");
    let mut accounts = Accounts::default();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let key = crate::RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local);
    let group = kim.fresh_group(&key, 1)?;
    let channel = Channel {
        host: "example.org".into(),
        creation: Id::fresh(),
        origin_hash: hermod_proto::moderation::first_link(&key.id()),
    };
    let end = End::observed(channel.clone(), &group).unwrap();
    let mut legacy = serde_json::json!({
        "host":channel.host, "copy":CopyState::new(Some(end)), "cleanup":null
    });
    legacy["copy"]["closed"] = true.into();
    let row = format!("copy:{}", key.id());
    crate::set(&mut kim.conn, &row, &legacy.to_string()).await?;
    kim.close().await?;

    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    assert!(kim.check_creation(&channel, 1).is_err());
    // A fresh answer replaces the per-room row, even if an older
    // version had already marked the name closed.
    let (pending, query) = kim.check_empty_name("example.org", &key)?.unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let public = signer.verifying_key().to_bytes().to_vec();
    let keys = [hermod_proto::federation::ServerKey {
        id: hermod_proto::federation::key_id(&public),
        key: public,
        generation: 1,
        since: 0,
        expires: 200,
    }];
    let answer = Signed::sign(
        &hermod_proto::retirement::Answer {
            check: query.check,
            ended: End::observed(channel.clone(), &group),
        },
        &signer,
    )
    .unwrap();
    let Some(crate::retirement::Action::Vacant(token)) =
        kim.settle_empty_name(&key, pending, &answer, &keys, 100)?
    else {
        panic!("expected an empty name")
    };
    kim.close().await?;
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    assert!(crate::retirement::bind(&mut kim.conn, &channel, &group).is_err());
    kim.check_creation(&channel, 2)?;
    let recreated = Hub::create_in(&mut kim, &key).await;
    recreated.check_saved(&mut kim);
    assert!(kim.dismiss_empty_name(&key.id(), token)?.is_none());
    assert!(kim.check_creation(&channel, 1).is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unbound_copy_is_asked_once_even_across_restart() -> anyhow::Result<()> {
    use crate::retirement::Action;
    use hermod_proto::{
        federation::{ServerKey, key_id},
        retirement::{Answer, End},
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("old.db");
    let mut accounts = Accounts::default();
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    let hub = Hub::create(&mut kim).await;
    let id = room();
    // Model a store that has no authenticated creation pin.
    sqlx::query("DELETE FROM hermod_device WHERE key=?")
        .bind(format!("copy:{id}"))
        .execute(&mut kim.conn)
        .await?;
    let (pending, query) = kim.check_retirement("example.org", &lobby())?;
    let signer = ed25519_dalek::SigningKey::from_bytes(&[55; 32]);
    let key = signer.verifying_key().to_bytes().to_vec();
    let keys = [ServerKey {
        id: key_id(&key),
        key,
        generation: 1,
        since: 0,
        expires: 200,
    }];
    let reply = Signed::sign(
        &Answer {
            check: query.check,
            ended: Some(End {
                channel: hub.channel,
                generation: 1,
                group: None,
            }),
        },
        &signer,
    )
    .unwrap();
    let Some(Action::Ask(id_on_screen)) = kim.settle_retirement(pending, &reply, &keys, 100)?
    else {
        panic!("expected a question")
    };
    kim.close().await?;
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    assert_eq!(kim.retirement_state(&id)?, Action::Closed(id_on_screen));
    assert!(kim.check_retirement("example.org", &lobby()).is_err());
    assert!(kim.confirm_retirement(&id, Id::fresh())?.is_none());
    assert!(kim.retained(&hub.roster[0]).is_ok());
    assert!(matches!(
        kim.confirm_retirement(&id, id_on_screen)?,
        Some(Action::Cleanup(_))
    ));
    assert!(kim.retained(&hub.roster[0]).is_err());
    assert!(kim.confirm_retirement(&id, id_on_screen)?.is_none());
    Ok(())
}
