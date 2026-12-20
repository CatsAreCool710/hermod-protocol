use super::*;
use crate::{
    RoomKey,
    round::restart::{Proof, Recovery, Right},
};
use hermod_mls::coverage::{Frozen, Review};
use hermod_proto::{
    control::{Assignment, Authority, rules_hash},
    keys::{DeviceEntry, SignedDeviceList},
    moderation::{Admin, ChannelState, Level, NextRoster, Policy},
    objects::{Manifest, Transfer},
    proposed::Content,
    record::Digest,
    restart::{Basis, Place, RestartPage, RestartState},
    wire::Change,
};

struct Check<'a> {
    current: &'a SignedDeviceList,
    owner: &'a Signed<Place>,
}

impl Review for Check<'_> {
    fn admission_proofs(&mut self, page: &RestartPage) -> bool {
        page.admissions.iter().eq([self.owner]) && page.supporting.is_empty()
    }
    fn supported(&mut self, a: &Admission, e: &Evidence) -> bool {
        e.source.covers_delisting(a, self.current)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_replacement_phone_checks_every_leaf_and_starts_a_fresh_private_group() {
    private_restart("kim@example.org", "kim@example.org", false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_local_or_remote_member_can_prepare_but_only_ana_can_release_the_restart() {
    private_restart("kim@example.org", "ana@example.org", false).await;
    private_restart("kim@example.net", "ana@example.org", false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_private_restart_waiting_for_the_owner_is_erased_only_on_exact_closure() {
    private_restart("kim@example.net", "ana@example.org", true).await;
}

async fn private_restart(starter: &str, holder: &str, close: bool) {
    let mut accounts = Accounts::default();
    let mut old = accounts.device(starter).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("starter.db");
    let mut phone = accounts.open(Some(&path), starter).await;
    let old_key = RoomKey::random();
    let mut hub = Hub::create_in(&mut old, &old_key).await;
    let old_place = hub.roster[0].clone();
    let account = &old_place.account;
    let secret = accounts.secret(&account.address);
    let current = secret.sign_device_list(
        &account.address,
        2,
        vec![DeviceEntry {
            device: phone.id.clone(),
            key: phone.device_key(),
        }],
    );
    let previous = secret.sign_device_list(
        &account.address,
        1,
        vec![DeviceEntry {
            device: old.id.clone(),
            key: old.device_key(),
        }],
    );
    let item = hub.leave(&old_place);
    let prior = Current {
        at: &hub.at,
        occupied: &hub.roster,
        installed: Some(&hub.key),
    };
    let observer = Observer::load(&Storage::new(&mut hub.db), &prior).unwrap();
    let (server, key, state) = announcement(&hub.base());
    let origin = origin(&key);
    let snapshot = Id::fresh();
    let ana = accounts.secret(holder);
    let admin = accounts.secret("bo@example.org");
    let roster = ana.sign_roster(&NextRoster::first(&old_key.id()).roster(vec![
        Admin {
            address: holder.into(),
            level: Level::Owner,
            key: ana.identity_key(),
        },
        Admin {
            address: "bo@example.org".into(),
            level: Level::Admin,
            key: admin.identity_key(),
        },
    ]));
    let banned = "sam@example.net";
    let rules = Policy {
        room: old_key.id(),
        private: true,
        version: 3,
        roster: 1,
        banned: vec![banned.into()],
        talk_limit: 30,
        ..Default::default()
    };
    let policy = admin.sign_policy(&rules);
    let channel =
        ChannelState::start_with(&old_key.id(), roster.clone(), Some(policy.clone()), true)
            .unwrap();
    let assignment = Assignment {
        owner: if holder == starter {
            account.clone()
        } else {
            Account {
                address: holder.into(),
                identity: ana.identity_key().try_into().unwrap(),
                incarnation: Id::fresh(),
            }
        },
        holding: Id::fresh(),
    };
    let authority = Authority {
        private: true,
        channel: hub.channel.clone(),
        revision: hub.at.control_revision,
        roster: Digest(roster.hash()),
        policy: Some(rules_hash(&policy)),
        transition: None,
    };
    let ticket = hermod_proto::JoinTicket::random();
    let issued = ana.sign_ticket(
        &old_key.id(),
        holder,
        (&ticket.hash(), &ticket.key()),
        &hermod_proto::TicketTerms {
            label: Some("evening guest".into()),
            ..Default::default()
        },
        1,
    );
    let accepted = secret.sign_join_accept(&old_key.id(), starter, &ticket, 0, false, 2);
    let invitation =
        |room: &str, issuer: &[u8]| Basis::invitation(room, account, issuer, &issued, &accepted);
    assert!(invitation(&RoomKey::random().id(), &ana.identity_key()).is_none());
    assert!(invitation(&old_key.id(), &admin.identity_key()).is_none());
    let place = Place {
        account: account.clone(),
        authority: authority.clone(),
        listener: false,
        guest_until: None,
        basis: if holder == starter {
            Basis::Owner {
                assignment: assignment.clone(),
                acceptance: Digest([7; 32]),
            }
        } else {
            invitation(&old_key.id(), &ana.identity_key()).unwrap()
        },
    };
    assert!(
        !serde_json::to_string(&place)
            .unwrap()
            .contains("evening guest")
    );
    let owner = Signed::sign(&place, &server).unwrap();
    let issuer = server.verifying_key().to_bytes();
    let right = Right {
        place: &place,
        signed: &owner,
        issuer: &issuer,
        current: &current,
    };
    let page = RestartPage {
        snapshot,
        proposals: vec![item.clone()],
        causes: vec![Evidence {
            id: item.target.cause,
            source: Cause::Delisted {
                account: account.clone(),
                list: current.clone(),
            },
        }],
        admissions: vec![owner.clone()],
        supporting: vec![],
    };
    let pages = vec![serde_json::to_vec(&page).unwrap()];
    let scope = hub.base().attempt(Operation::StartOver);
    let manifest = |kind, data: &[u8]| {
        Manifest::describe(scope.clone(), Transfer::Fetch { snapshot }, kind, data).unwrap()
    };
    let (head, anchor) = hub.head.as_ref().unwrap();
    let state = RestartState {
        issuer: state.issuer,
        authority,
        position: hub.at.clone(),
        installed: hub.key.generation,
        head: head.clone(),
        snapshot,
        tree: manifest(Object::PublicTree, &hub.tree),
        sealed_info: manifest(Object::SealedInfo, &hub.info),
        evidence: vec![manifest(Object::RestartEvidence, &pages[0])],
    };
    let signed = Signed::sign(&state, &server).unwrap();
    let frozen = Frozen {
        origin: &origin,
        signed: &signed,
        anchor,
        tree: &hub.tree,
        sealed_info: &hub.info,
        pages: &pages,
    };
    let base = hub.base();
    let recovery = Recovery {
        old_room: &old_key,
        base: &base,
        frozen: &frozen,
    };
    let mut check = Check {
        current: &current,
        owner: &owner,
    };
    let verified = recovery.verify(&phone, &mut check).unwrap();
    let hosted = observer
        .coverage(&prior, &frozen, phone.now(), &mut check)
        .unwrap();
    assert_eq!(hosted.frozen(), verified.frozen());
    assert_eq!(hosted.state(), verified.state());
    assert!(
        !verified
            .coverage()
            .allows(&state.authority, &(&old_place).into(), &place, old.now())
    );
    let old_right = Right {
        current: &previous,
        ..right
    };
    assert!(
        old.start_over(&recovery, &old_right, &hub.key, true, &mut check)
            .is_err()
    );
    let mut stale = Check {
        current: &previous,
        owner: &owner,
    };
    assert!(recovery.verify(&phone, &mut stale).is_err());
    let missing = Frozen {
        pages: &[],
        ..frozen
    };
    assert!(
        Recovery {
            frozen: &missing,
            ..recovery
        }
        .verify(&phone, &mut check)
        .is_err()
    );
    let short = Frozen {
        tree: &hub.tree[..hub.tree.len() - 1],
        ..frozen
    };
    assert!(
        Recovery {
            frozen: &short,
            ..recovery
        }
        .verify(&phone, &mut check)
        .is_err()
    );
    let mut damaged = page.clone();
    damaged.proposals.push(item);
    let duplicates = vec![serde_json::to_vec(&damaged).unwrap()];
    let altered = RestartState {
        evidence: vec![manifest(Object::RestartEvidence, &duplicates[0])],
        ..state.clone()
    };
    let hostile = Signed::sign(&altered, &server).unwrap();
    let bad = Frozen {
        signed: &hostile,
        pages: &duplicates,
        ..frozen
    };
    assert!(
        Recovery {
            frozen: &bad,
            ..recovery
        }
        .verify(&phone, &mut check)
        .is_err()
    );
    let mut changed = anchor.clone();
    changed.tree.0[0] ^= 1;
    let wrong = Frozen {
        anchor: &changed,
        ..frozen
    };
    assert!(
        Recovery {
            frozen: &wrong,
            ..recovery
        }
        .verify(&phone, &mut check)
        .is_err()
    );

    assert!(
        phone
            .start_over(&recovery, &right, &hub.key, false, &mut check)
            .is_err()
    );
    let (room, draft) = phone
        .start_over(&recovery, &right, &hub.key, true, &mut check)
        .unwrap();
    assert_ne!(room, old_key);
    assert_eq!(phone.restart_room(draft.attempt()).unwrap(), room);
    assert!(!phone.is_ready(&room.id()));
    // No progress in either revision. Leave this exact attempt intact.
    assert!(
        phone
            .start_over(&recovery, &right, &hub.key, true, &mut check)
            .is_err()
    );
    assert_eq!(phone.restart_room(draft.attempt()).unwrap(), room);
    assert_eq!(
        phone.draft(&room.id()).unwrap().unwrap().attempt(),
        draft.attempt()
    );
    {
        use hermod_proto::{
            binding::{Id, Pending},
            wire::Request,
        };
        let t = phone.now();
        // The simulated host verifies at t. Issue on the same clock,
        // including when signing the bindings crosses a wall-clock second.
        phone.test_now = Some(t);
        let prior = phone.enroll(account, &hub.at.group).unwrap();
        let next = phone.retained(draft.actor()).unwrap();
        let bind = |key: &RoomKey, slot: &crate::membership::Enrollment| {
            let pending = Pending::issue(
                hub.channel.host.clone(),
                hermod_proto::split_address(starter).1.unwrap().to_owned(),
                account.clone(),
                key.id(),
                Id::fresh(),
                t,
            )
            .unwrap();
            let proof = slot
                .proof(&phone, &hub.channel.host, pending.challenge(), &current)
                .unwrap();
            (pending.accept(proof.clone(), &current, t).unwrap(), proof)
        };
        let (old_session, from) = bind(&old_key, &prior);
        let (destination, to) = bind(&room, &next);
        let (reconnected, _) = bind(&old_key, &prior);
        let (rebound, _) = bind(&room, &next);
        if let Basis::Invitation { proof } = place.basis {
            use hermod_proto::{
                JoinNote,
                restart::invitation::{Delivery, Invitation, Review, Scope},
                wire::Event,
            };
            let scope = Scope {
                channel: hub.channel.clone(),
                previous: hub.at.group.clone(),
                attempt: draft.attempt().clone(),
                frozen: verified.frozen(),
                place: proof,
                review: Review::Starter {
                    receipt: Digest([44; 32]),
                },
            };
            let facts = Invitation {
                room: old_key.id(),
                note: JoinNote {
                    ticket: Some(issued.clone()),
                    accept: Some(accepted.clone()),
                },
                keep: None,
            };
            let ask = || {
                phone
                    .request_restart_invitation(&from.binding, scope.clone())
                    .unwrap()
            };
            let pending = ask();
            let Request::RestartInvitation { request } = pending.request() else {
                unreachable!()
            };
            // A device clock a little ahead of the server's is accepted;
            // one far ahead is not.
            assert!(
                hermod_mls::handshake::deliver_invitation(&request, &from.binding, t - 1, &facts)
                    .is_ok()
            );
            assert!(
                hermod_mls::handshake::deliver_invitation(
                    &request,
                    &from.binding,
                    t - hermod_proto::CLOCK_SKEW_SECONDS - 1,
                    &facts
                )
                .is_err()
            );
            let ciphertext =
                hermod_mls::handshake::deliver_invitation(&request, &from.binding, t, &facts)
                    .unwrap();
            assert!(
                hermod_mls::handshake::deliver_invitation(&request, &to.binding, t, &facts)
                    .is_err()
            );
            assert!(
                hermod_mls::handshake::deliver_invitation(
                    &request,
                    &from.binding,
                    from.binding.challenge.expires,
                    &facts
                )
                .is_err()
            );
            let delivery = Signed::sign(&Delivery::new(&request, &ciphertext), &server).unwrap();
            let answer = Event::RestartInvitation {
                delivery,
                ciphertext,
            };
            assert!(
                !serde_json::to_string(&answer)
                    .unwrap()
                    .contains("evening guest")
            );
            let keys = std::slice::from_ref(&key);
            assert!(
                ask()
                    .receive(&phone, &from.binding, &scope, keys, &answer)
                    .is_err()
            );
            let other = Scope {
                review: Review::Recipient {
                    receipt: Digest([44; 32]),
                    request: Digest([45; 32]),
                },
                ..scope.clone()
            };
            assert!(
                phone
                    .request_restart_invitation(&from.binding, other.clone())
                    .is_err()
            );
            assert!(phone.request_restart_invitation(&to.binding, other).is_ok());
            let wrong = Scope {
                frozen: Digest([48; 32]),
                ..scope.clone()
            };
            let refusal = |expected: &Scope, corrupt: bool| {
                let test = ask();
                let Request::RestartInvitation { request } = test.request() else {
                    unreachable!()
                };
                let mut ciphertext =
                    hermod_mls::handshake::deliver_invitation(&request, &from.binding, t, &facts)
                        .unwrap();
                if corrupt {
                    ciphertext[0] ^= 1;
                }
                let delivery =
                    Signed::sign(&Delivery::new(&request, &ciphertext), &server).unwrap();
                assert!(
                    test.receive(
                        &phone,
                        &from.binding,
                        expected,
                        keys,
                        &Event::RestartInvitation {
                            delivery,
                            ciphertext
                        }
                    )
                    .is_err()
                );
            };
            refusal(&scope, true);
            refusal(&wrong, false);
            let fresh = pending
                .receive(&phone, &from.binding, &scope, keys, &answer)
                .unwrap();
            assert_eq!(fresh, facts);
            let holds = |page: &Invitation, who: &Place| {
                page.matches(&scope, who, &old_key.id(), &ana.identity_key(), t, |_| {
                    false
                })
            };
            assert!(holds(&fresh, &place));
            let mut forged = place.clone();
            forged.basis = Basis::Invitation {
                proof: Digest([45; 32]),
            };
            assert!(!holds(&fresh, &forged));
            let mut altered = fresh.clone();
            altered.note.ticket.as_mut().unwrap().label = None;
            assert!(!holds(&altered, &place));
            assert!(
                !fresh.matches(&scope, &place, &room.id(), &ana.identity_key(), t, |_| {
                    false
                })
            );
            assert!(!fresh.matches(
                &scope,
                &place,
                &old_key.id(),
                &admin.identity_key(),
                t,
                |_| false
            ));
            let guest_ticket = ana.sign_ticket(
                &old_key.id(),
                holder,
                (&ticket.hash(), &ticket.key()),
                &hermod_proto::TicketTerms {
                    guest: Some(3600),
                    listener: true,
                    ..Default::default()
                },
                1,
            );
            let guest_accept =
                secret.sign_join_accept(&old_key.id(), starter, &ticket, 3600, true, 2);
            let basis = Basis::invitation(
                &old_key.id(),
                account,
                &ana.identity_key(),
                &guest_ticket,
                &guest_accept,
            )
            .unwrap();
            let Basis::Invitation { proof } = basis else {
                unreachable!()
            };
            let guest_scope = Scope {
                place: proof,
                ..scope.clone()
            };
            let mut guest = Place {
                basis,
                guest_until: Some(3602),
                listener: true,
                ..place.clone()
            };
            let admission = Invitation {
                room: old_key.id(),
                note: JoinNote {
                    ticket: Some(guest_ticket),
                    accept: Some(guest_accept),
                },
                keep: None,
            };
            let check = |p: &Place, time, kept| {
                admission.matches(
                    &guest_scope,
                    p,
                    &old_key.id(),
                    &ana.identity_key(),
                    time,
                    |_| kept,
                )
            };
            assert!(check(&guest, 3601, false));
            assert!(!check(&guest, 3602, true));
            guest.guest_until = None;
            assert!(!check(&guest, 3602, false));
            assert!(check(&guest, 3602, true));
            guest.listener = false;
            assert!(!check(&guest, 3602, true));
        }
        assert!(phone.stage_restart(&to, &to, &draft).is_err());
        assert!(phone.stage_restart(&to, &from, &draft).is_err());
        let stage = phone.stage_restart(&from, &to, &draft).unwrap();
        let wire = serde_json::to_vec(&stage).unwrap();
        let Request::StageRestart {
            previous: source,
            signed,
            mut mutation,
        } = serde_json::from_slice(&wire).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(source, old_session.binding().challenge.session);
        let (scope, _, start) = signed
            .staging(&old_session, &destination, &current, &mutation, t)
            .unwrap();
        assert_eq!(scope.auth().as_slice(), room.auth_key());
        assert_eq!(&start.create.attempt, draft.attempt());
        assert!(
            signed
                .staging(&reconnected, &destination, &current, &mutation, t)
                .is_none()
        );
        assert!(
            signed
                .staging(&old_session, &rebound, &current, &mutation, t)
                .is_none()
        );
        assert!(
            signed
                .staging(&old_session, &destination, &previous, &mutation, t)
                .is_none()
        );
        assert!(
            signed
                .staging(
                    &old_session,
                    &destination,
                    &current,
                    &mutation,
                    from.binding.challenge.expires
                )
                .is_none()
        );
        mutation.body.push(b' ');
        mutation.signature = to
            .binding
            .authorize(&phone.device_key, &mutation.attempt, &mutation.body)
            .unwrap();
        assert!(mutation.verified(&destination, &current, t).is_some());
        assert!(
            signed
                .staging(&old_session, &destination, &current, &mutation, t)
                .is_none()
        );
        phone.test_now = None;
    }
    assert_ne!(draft.attempt().group.group, hub.at.group.group);
    assert_eq!(
        draft.attempt().group.generation,
        hub.at.group.generation + 1
    );
    let Change::StartOver { request, .. } = draft.change().unwrap() else {
        panic!("incorrect body")
    };
    let req = request
        .checks(
            &signed,
            &state,
            &origin,
            &draft.actor().into(),
            &owner,
            true,
        )
        .unwrap();
    assert!(Proof::open(&old_key, &req, draft.restart_pages()).is_err());
    let bundle = Proof::open(&room, &req, draft.restart_pages()).unwrap();
    assert_eq!(bundle.tree, hub.tree);
    assert_eq!(bundle.info, hub.info);
    assert_eq!(bundle.pages, pages);
    let fresh = Position {
        group: draft.attempt().group.clone(),
        epoch: 0,
        revision: hub.at.revision,
        control_revision: hub.at.control_revision,
    };
    let now = Current {
        at: &fresh,
        occupied: std::slice::from_ref(draft.actor()),
        installed: Some(&hub.key),
    };
    let change = Submission {
        channel: &hub.channel,
        attempt: draft.attempt(),
        actor: draft.actor(),
        head: draft.head(),
        prior: Some((head, anchor)),
        next_key: None,
        batch: None,
        wire: draft.object(Object::Commit).unwrap(),
    };
    let auth = Observer::start(
        &Provider::new(&mut hub.db, &hub.crypto),
        &now,
        draft.object(Object::InitialInfo).unwrap(),
        draft.object(Object::PublicTree).unwrap(),
        &change,
    )
    .unwrap();
    assert_eq!(
        auth.content,
        Content::StartOver {
            previous: head.digest(),
            coverage: signed.digest()
        }
    );
    let accepted = Status {
        attempt: draft.attempt().clone(),
        submission: draft.submission(),
        outcome: Outcome::Accepted,
        current: Position { epoch: 1, ..fresh },
        winner: Some(draft.attempt().attempt),
    };
    assert!(!phone.settle(&accepted).unwrap());
    drop(phone);
    let mut phone = accounts.open(Some(&path), starter).await;
    assert_eq!(phone.restart_room(draft.attempt()).unwrap(), room);
    let saved = phone
        .saved_start(&hub.channel, &hub.at.group)
        .unwrap()
        .unwrap();
    assert_eq!(&saved.attempt, draft.attempt());
    assert_eq!(saved.submission, draft.submission());
    assert_eq!(saved.frozen, verified.frozen());
    assert_eq!(saved.first, draft.head().digest());
    assert_eq!(saved.previous, *anchor);
    let mut wrong = saved.attempt.clone();
    wrong.revision += 1;
    assert!(phone.restart_room(&wrong).is_err());
    let mut different = hub.channel.clone();
    different.creation = Id::fresh();
    assert!(
        phone
            .saved_start(&different, &hub.at.group)
            .unwrap()
            .is_none()
    );
    assert!(
        phone
            .saved_start(&hub.channel, &wrong.group)
            .unwrap()
            .is_none()
    );
    assert!(!phone.settle(&accepted).unwrap());
    assert!(phone.draft(&room.id()).unwrap().is_some());
    assert!(!phone.is_ready(&room.id()));
    if close {
        use hermod_proto::retirement::{Answer, End};
        let check = |phone: &mut Device, creation: &Channel| {
            let (pending, q) = phone.check_retirement(&hub.channel.host, &old_key).unwrap();
            let answer = Signed::sign(
                &Answer {
                    check: q.check,
                    ended: End::observed(creation.clone(), &hub.at.group),
                },
                &server,
            )
            .unwrap();
            phone
                .settle_retirement(pending, &answer, std::slice::from_ref(&key), phone.now())
                .unwrap()
        };
        assert_eq!(check(&mut phone, &different), None);
        assert!(phone.retained(draft.actor()).is_ok());
        assert_eq!(phone.restart_room(draft.attempt()).unwrap(), room);
        assert!(matches!(
            check(&mut phone, &hub.channel),
            Some(crate::retirement::Action::Cleanup(_))
        ));
        drop(phone);
        let mut reopened = accounts.open(Some(&path), starter).await;
        assert!(reopened.draft(&room.id()).unwrap().is_none());
        assert!(reopened.retained(draft.actor()).is_err());
        assert!(reopened.restart_room(draft.attempt()).is_err());
        assert!(
            reopened
                .saved_start(&hub.channel, &hub.at.group)
                .unwrap()
                .is_none()
        );
        return;
    }
    let review = hermod_proto::restart::approval::Review {
        state: &state,
        channel: &channel,
        assignment: &assignment,
        frozen: signed.digest(),
        request: &request,
        next: draft.head(),
        starter: &draft.actor().into(),
    };
    assert!(admin.approve_restart(&review).is_none());
    if holder != starter {
        assert!(secret.approve_restart(&review).is_none());
    }
    let approval = ana.approve_restart(&review).unwrap();
    let next = review.approved(&approval).unwrap();
    use hermod_proto::restart::approval::{Review as Inspection, Reviewer};
    let pin = channel.admins(None).unwrap().pin;
    let inspect = Inspection {
        assignment: Reviewer::Member(&pin),
        channel: &channel,
        state: &state,
        frozen: signed.digest(),
        request: &request,
        next: draft.head(),
        starter: &draft.actor().into(),
    };
    assert_eq!(inspect.verify(&approval), Some(next.clone()));
    // The private restart review table in docs/encryption.md. An
    // independent assignment and a member pin are different evidence.
    let wrong_assignment = Assignment {
        holding: Id::fresh(),
        ..assignment.clone()
    };
    let mut wrong_pin = pin.clone();
    wrong_pin.hash[0] ^= 1;
    let mut another = signed.digest();
    another.0[0] ^= 1;
    for (case, assignment, frozen, accepted) in [
        (
            "current holding",
            Reviewer::Owner(&assignment),
            signed.digest(),
            true,
        ),
        (
            "earlier holding",
            Reviewer::Owner(&wrong_assignment),
            signed.digest(),
            false,
        ),
        (
            "pinned chain",
            Reviewer::Member(&pin),
            signed.digest(),
            true,
        ),
        (
            "different chain",
            Reviewer::Member(&wrong_pin),
            signed.digest(),
            false,
        ),
        (
            "owner sees another snapshot",
            Reviewer::Owner(&assignment),
            another,
            false,
        ),
        (
            "member sees another snapshot",
            Reviewer::Member(&pin),
            another,
            false,
        ),
    ] {
        let review = Inspection {
            assignment,
            frozen,
            ..inspect
        };
        assert_eq!(review.verify(&approval).is_some(), accepted, "{case}");
    }
    let reviewer = if holder == starter {
        Reviewer::Owner(&assignment)
    } else {
        Reviewer::Member(&pin)
    };
    let device_review = Inspection {
        assignment: reviewer,
        ..inspect
    };
    let expected = Policy {
        room: room.id(),
        ..rules.clone()
    };
    assert_eq!(next.rules_for(&room.id(), None), Some(expected.clone()));
    assert!(!next.rules_for(&room.id(), None).unwrap().allows(banned));
    let decision = approval.decision.open(&ana.identity_key()).unwrap();
    let mut altered = approval.clone();
    altered.decision = Signed::sign(&decision, &admin.identity()).unwrap();
    assert!(review.approved(&altered).is_none());
    let mut changed = expected.clone();
    changed.banned.clear();
    for wrong in [
        changed,
        rules.clone(),
        Policy {
            talk_limit: 35,
            ..expected
        },
    ] {
        let mut altered = approval.clone();
        let policy = ana.sign_policy(&wrong);
        let mut signed_change = decision.clone();
        signed_change.rules = Some(rules_hash(&policy));
        altered.rules = Some(policy);
        altered.decision = Signed::sign(&signed_change, &ana.identity()).unwrap();
        assert!(review.approved(&altered).is_none());
        assert!(inspect.verify(&altered).is_none());
    }
    use hermod_proto::restart::approval::OwnerRestart;
    for change in [
        |s: &mut OwnerRestart| s.authority.channel.creation = Id::fresh(),
        |s: &mut OwnerRestart| s.attempt.group.generation += 1,
        |s: &mut OwnerRestart| s.attempt.group.room = hermod_proto::to_b64(&[22; 32]),
        |s: &mut OwnerRestart| s.attempt.attempt = Id::fresh(),
        |s: &mut OwnerRestart| s.assignment.holding = Id::fresh(),
        |s: &mut OwnerRestart| s.next.0[0] ^= 1,
        |s: &mut OwnerRestart| s.previous.0[0] ^= 1,
        |s: &mut OwnerRestart| s.frozen.0[0] ^= 1,
        |s: &mut OwnerRestart| s.request.0[0] ^= 1,
    ] {
        let mut forged = decision.clone();
        change(&mut forged);
        let mut altered = approval.clone();
        altered.decision = Signed::sign(&forged, &ana.identity()).unwrap();
        assert!(review.approved(&altered).is_none());
        assert_eq!(
            inspect.verify(&altered).is_some(),
            forged.assignment != assignment
        );
    }
    // A handover and a second term are distinct links even with the
    // same identity key. The holding is checked locally by each Owner.
    let mut history = channel.clone();
    let mut roles = history.admins(None).unwrap().roster.admins;
    for (outgoing, incoming, term) in [(&ana, &admin, 2), (&admin, &ana, 3)] {
        roles[0].level = if term == 2 {
            Level::Admin
        } else {
            Level::Owner
        };
        roles[1].level = if term == 2 {
            Level::Owner
        } else {
            Level::Admin
        };
        let link = history
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(roles.clone());
        assert!(history.extend(outgoing.sign_roster(&link)));
        history.policy = Some(incoming.sign_policy(&Policy {
            roster: term,
            ..rules.clone()
        }));
        let mut current = state.clone();
        current.authority.roster = Digest(history.rosters.last().unwrap().hash());
        current.authority.policy = history.policy.as_ref().map(rules_hash);
        let fresh = Signed::sign(&current, &server).unwrap();
        let mut start = request.open(&draft.actor().device_key).unwrap();
        start.frozen = fresh.digest();
        let submit = Signed::sign(&start, &phone.device_key).unwrap();
        let mut second = Assignment {
            holding: Id::fresh(),
            ..assignment.clone()
        };
        if term == 2 {
            second.owner.address = "bo@example.org".into();
            second.owner.identity = admin.identity_key().try_into().unwrap();
            second.owner.incarnation = Id::fresh();
        }
        let local = Inspection {
            channel: &history,
            assignment: &second,
            state: &current,
            frozen: fresh.digest(),
            request: &submit,
            ..review
        };
        let peer = Inspection {
            channel: &history,
            state: &current,
            frozen: fresh.digest(),
            request: &submit,
            ..inspect
        };
        let genuine = incoming.approve_restart(&local).unwrap();
        assert!(peer.verify(&genuine).is_some());
        assert!(peer.verify(&approval).is_none());
        let mut stale = genuine.clone();
        let exact = genuine.decision.open(&incoming.identity_key()).unwrap();
        stale.decision = Signed::sign(&exact, &outgoing.identity()).unwrap();
        assert!(peer.verify(&stale).is_none());
        if term == 3 {
            assert!(
                Inspection {
                    assignment: &assignment,
                    ..local
                }
                .approved(&genuine)
                .is_none()
            );
            let mut gap = history.clone();
            gap.rosters.remove(1);
            assert!(
                Inspection {
                    channel: &gap,
                    ..peer
                }
                .verify(&genuine)
                .is_none()
            );
        }
    }
    assert!(
        old_key
            .unwrap_info(1, draft.object(Object::SealedInfo).unwrap())
            .is_err()
    );
    assert!(!phone.is_ready(&room.id()));
    use crate::{
        admission::{Gate, Review as AdmissionReview},
        grant::Transition,
    };
    use hermod_proto::restart::{Device as Recipient, GRANT_SECONDS, Restarted};
    let mut sibling = accounts.device(starter).await;
    let devices = vec![
        DeviceEntry {
            device: phone.id.clone(),
            key: phone.device_key(),
        },
        DeviceEntry {
            device: sibling.id.clone(),
            key: sibling.device_key(),
        },
    ];
    let latest = secret.sign_device_list(&account.address, 3, devices);
    let allowed = Right {
        current: &latest,
        ..right
    };
    let recipient = Recipient {
        account: account.clone(),
        id: sibling.id.clone(),
        key: sibling.device_key.verifying_key().to_bytes(),
    };
    let receipt = Restarted {
        issuer: state.issuer.clone(),
        channel: hub.channel.clone(),
        previous: head.digest(),
        accepted: request.digest(),
        next: draft.head().digest(),
        approval: Some(approval.decision.digest()),
        attempt: draft.attempt().clone(),
    };
    let receipt = Signed::sign(&receipt, &server).unwrap();
    use hermod_proto::restart::{
        RestartHeaders,
        replay::{Anchor, Control},
    };
    let proof = RestartHeaders {
        control: Some(Box::new(Control {
            previous: channel.clone(),
            approval: approval.clone(),
        })),
        state: signed.clone(),
        request: request.clone(),
        head: draft.head().clone(),
        starter: draft.actor().into(),
        place: owner.clone(),
    };
    let prior = Anchor {
        previous: anchor.clone(),
        pin: Some(pin.clone()),
        receipt: receipt.clone(),
    };
    let accepts = |expected: &Anchor, h: &RestartHeaders, at| {
        expected.verify(
            origin.domain,
            draft.attempt(),
            h,
            std::slice::from_ref(&key),
            at,
        )
    };
    assert!(accepts(&prior, &proof, phone.now()));
    assert!(!accepts(&prior, &proof, state.issuer.at + 30 * 86400));
    let mut fork = prior.clone();
    fork.pin.as_mut().unwrap().hash[0] ^= 1;
    assert!(!accepts(&fork, &proof, phone.now()));
    let mut missing = proof.clone();
    missing.control.as_mut().unwrap().previous.policy = None;
    assert!(!accepts(&prior, &missing, phone.now()));
    missing.control = None;
    assert!(!accepts(&prior, &missing, phone.now()));
    let transition = Transition {
        channel: &channel,
        reviewer,
        approval: &approval,
        verified: &verified,
        origin: &origin,
        receipt: &receipt,
        start: &request,
        next: draft.head(),
        starter: draft.actor(),
    };
    let wrong = Transition {
        approval: &altered,
        ..transition
    };
    assert!(phone.settle_private_restart(&accepted, &wrong).is_err());
    assert!(sibling.request_restart_key(&wrong, &allowed).is_err());
    assert!(
        phone
            .settle_private_restart(&accepted, &transition)
            .unwrap()
    );
    assert!(
        !phone
            .settle_private_restart(&accepted, &transition)
            .unwrap()
    );
    assert!(old.request_restart_key(&transition, &old_right).is_err());
    assert_eq!(
        phone
            .saved_start(&hub.channel, &hub.at.group)
            .unwrap()
            .unwrap()
            .first,
        draft.head().digest()
    );
    assert!(sibling.request_restart_key(&transition, &right).is_err());
    let ask = sibling.request_restart_key(&transition, &allowed).unwrap();
    assert_eq!(
        sibling.request_restart_key(&transition, &allowed).unwrap(),
        ask
    );
    let first = draft.head().open(&draft.actor().device_key).unwrap();
    let live = Base {
        at: &accepted.current,
        channel: &hub.channel,
        occupied: std::slice::from_ref(draft.actor()),
        installed: Some(&hub.key),
        previous: Some((draft.head(), &first)),
    };
    let checkpoint = bundle.first(&room, &req).unwrap();
    assert!(bundle.first(&old_key, &req).is_err());
    let mut different = req.clone();
    different.create.attempt.attempt = hermod_proto::binding::Id::fresh();
    assert!(bundle.first(&room, &different).is_err());
    assert_eq!(checkpoint.installed, hub.key);
    let snapshot = crate::round::Snapshot {
        tree: &checkpoint.tree,
        info: &checkpoint.info,
    };
    snapshot.open(&room, &live).unwrap();
    assert!(
        crate::round::Snapshot {
            tree: draft.object(Object::PublicTree).unwrap(),
            ..snapshot
        }
        .open(&room, &live)
        .is_err()
    );
    assert!(
        phone
            .grant_restart_key(&transition, &live, &room, &ask, &recipient, &allowed)
            .is_err()
    );
    let (_, _, clean) = announcement(&live);
    phone
        .synchronize(
            &live,
            &origin,
            &Signed::sign(&clean, &server).unwrap(),
            |_, _| false,
        )
        .unwrap();
    assert_eq!(
        phone
            .review(&live, true, |_| AdmissionReview::Authorized(&latest))
            .unwrap(),
        Gate::Released
    );
    let grant = phone
        .grant_restart_key(&transition, &live, &room, &ask, &recipient, &allowed)
        .unwrap();
    assert!(
        phone
            .grant_restart_key(&transition, &live, &room, &ask, &recipient, &right)
            .is_err()
    );
    use crate::grant::Responder;
    let sender = Responder::listed(&grant.grant_locator().unwrap(), &latest).unwrap();
    assert!(Responder::listed(&old_place, &latest).is_none());
    let wrong = Responder::listed(&old_place, &previous).unwrap();
    assert!(
        old.open_restart_key(&transition, &old_right, &ask, &sender, &grant)
            .is_err()
    );
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &ask, &wrong, &grant)
            .is_err()
    );
    assert_eq!(
        sibling
            .open_restart_key(&transition, &allowed, &ask, &sender, &grant)
            .unwrap()
            .from_saved(&transition, draft.restart_pages())
            .unwrap()
            .accept(
                &sibling,
                &transition,
                &allowed,
                draft.head().digest(),
                |_| Some(latest.clone())
            )
            .unwrap(),
        room
    );
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &ask, &sender, &grant)
            .is_err()
    );
    assert!(!sibling.is_ready(&room.id()));
    // This device did not see the frozen tree before the restart.
    // It has an independent old anchor and the signed headers, but
    // neither the old MLS member keys nor the new private room key.
    let mut offline = accounts.device(starter).await;
    let latest_list = secret.sign_device_list(
        &account.address,
        4,
        [&phone, &sibling, &offline]
            .map(|device| DeviceEntry {
                device: device.id.clone(),
                key: device.device_key(),
            })
            .to_vec(),
    );
    let offline_right = Right {
        current: &latest_list,
        ..right
    };
    let who = Recipient {
        account: account.clone(),
        id: offline.id.clone(),
        key: offline.device_key.verifying_key().to_bytes(),
    };
    let headers = crate::grant::Checkpoint {
        review: &device_review,
        anchor,
        state: &signed,
        issuer: &origin,
        approval: &approval,
        receipt: &receipt,
        origin: &origin,
    };
    let bad = crate::grant::Checkpoint {
        approval: &altered,
        ..headers
    };
    assert!(
        offline
            .request_restart_evidence(&bad, &offline_right)
            .is_err()
    );
    assert!(
        offline
            .request_restart_evidence(&headers, &allowed)
            .is_err()
    );
    let inspect = offline
        .request_restart_evidence(&headers, &offline_right)
        .unwrap();
    assert_eq!(
        offline
            .request_restart_evidence(&headers, &offline_right)
            .unwrap(),
        inspect
    );
    assert!(
        offline
            .request_restart_key(&transition, &offline_right)
            .is_err()
    );
    let answer = phone
        .grant_restart_key(&transition, &live, &room, &inspect, &who, &offline_right)
        .unwrap();
    let early = Responder::listed(&answer.grant_locator().unwrap(), &latest_list).unwrap();
    assert!(
        offline
            .open_restart_key(&transition, &offline_right, &inspect, &early, &answer)
            .is_err()
    );
    assert!(
        offline
            .open_restart_evidence(&headers, &offline_right, &inspect, &early, &answer, [])
            .is_err()
    );
    let recovered = offline
        .open_restart_evidence(
            &headers,
            &offline_right,
            &inspect,
            &early,
            &answer,
            draft.restart_pages(),
        )
        .unwrap();
    assert!(
        offline
            .open_restart_evidence(
                &headers,
                &offline_right,
                &inspect,
                &early,
                &answer,
                draft.restart_pages()
            )
            .is_err()
    );
    assert!(!offline.is_ready(&room.id()));
    let earlier = Frozen {
        origin: &origin,
        signed: &recovered.proof.state,
        anchor,
        tree: &recovered.proof.tree,
        sealed_info: &recovered.proof.info,
        pages: &recovered.proof.pages,
    };
    let checked = Recovery {
        old_room: &old_key,
        base: &hub.base(),
        frozen: &earlier,
    }
    .verify(&offline, &mut check)
    .unwrap();
    let confirmed = Transition {
        verified: &checked,
        ..transition
    };
    let join = offline
        .request_restart_key(&confirmed, &offline_right)
        .unwrap();
    assert_ne!(
        inspect.open(&who.key).unwrap().hpke,
        join.open(&who.key).unwrap().hpke
    );
    let room_answer = phone
        .grant_restart_key(&confirmed, &live, &room, &join, &who, &offline_right)
        .unwrap();
    assert!(
        offline
            .open_restart_evidence(
                &headers,
                &offline_right,
                &join,
                &early,
                &room_answer,
                draft.restart_pages()
            )
            .is_err()
    );
    let signer = room_answer.grant_locator().unwrap();
    let tentative = offline
        .open_restart_key(
            &confirmed,
            &offline_right,
            &join,
            &Responder::listed(&signer, &latest_list).unwrap(),
            &room_answer,
        )
        .unwrap()
        .from_inspection(&confirmed, &recovered)
        .unwrap();
    assert!(tentative.complete());
    assert!(!offline.is_ready(&room.id()));
    let mut senders = Vec::new();
    assert_eq!(
        tentative
            .accept(
                &offline,
                &confirmed,
                &offline_right,
                draft.head().digest(),
                |by| {
                    senders.push(by.clone());
                    Some(latest_list.clone())
                }
            )
            .unwrap(),
        room
    );
    assert_eq!(senders, vec![signer.clone(), signer]);
    assert!(!offline.is_ready(&room.id()));
    let other = sibling.request_restart_key(&transition, &allowed).unwrap();
    assert_ne!(other, ask);
    let another = phone
        .grant_restart_key(&transition, &live, &room, &other, &recipient, &allowed)
        .unwrap();
    sibling.test_now = Some(sibling.now() + GRANT_SECONDS + 1);
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &other, &sender, &another)
            .is_err()
    );
    sibling.test_now = None;
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &other, &sender, &another)
            .is_err()
    );
    // A phone which joined after activation supplies the room key
    // while the starter is offline. The evidence signer was the starter.
    // No sender admission is supplied by the receiving fixture.
    use hermod_proto::{
        proposed::ReplayEvidence,
        restart::handshake::{Delivery, Handshake},
        wire::{Event, Request},
    };
    let slot = sibling.enroll(account, &accepted.current.group).unwrap();
    let note = hermod_proto::JoinNote {
        ticket: Some(issued.clone()),
        accept: Some(secret.sign_join_accept(&old_key.id(), starter, &ticket, 0, false, 2)),
    }
    .to_bytes();
    let joined = sibling
        .join_group(
            &room,
            &live,
            &slot,
            crate::round::Join {
                snapshot: crate::round::Snapshot {
                    tree: &checkpoint.tree,
                    info: &checkpoint.info,
                },
                note: &note,
                origin: &origin,
                state: &Signed::sign(&clean, &server).unwrap(),
            },
        )
        .unwrap();
    let next = Position {
        epoch: 2,
        revision: live.at.revision + 1,
        ..live.at.clone()
    };
    let joined_head = joined.head().open(&joined.actor().device_key).unwrap();
    let new = Base {
        at: &next,
        occupied: &[draft.actor().clone(), joined.actor().clone()],
        previous: Some((joined.head(), &joined_head)),
        ..live
    };
    assert!(
        sibling
            .settle(&Status {
                attempt: joined.attempt().clone(),
                submission: joined.submission(),
                current: next.clone(),
                outcome: Outcome::Accepted,
                winner: Some(joined.attempt().attempt)
            })
            .unwrap()
    );
    let (_, _, clean) = announcement(&new);
    sibling
        .synchronize(
            &new,
            &origin,
            &Signed::sign(&clean, &server).unwrap(),
            |_, _| false,
        )
        .unwrap();
    assert_eq!(
        sibling
            .review(&new, true, |_| AdmissionReview::Authorized(&latest_list))
            .unwrap(),
        Gate::Released
    );
    let enrollment = offline.enroll(account, &hub.at.group).unwrap();
    let home = hermod_proto::split_address(starter).1.unwrap();
    let challenge = hermod_proto::binding::Pending::issue(
        hub.channel.host.clone(),
        home.into(),
        account.clone(),
        hub.at.group.room.clone(),
        Id::fresh(),
        offline.now(),
    )
    .unwrap();
    if home != hub.channel.host {
        assert!(
            enrollment
                .proof(&offline, home, challenge.challenge(), &latest_list)
                .is_err()
        );
    }
    let bound = enrollment
        .proof(
            &offline,
            &hub.channel.host,
            challenge.challenge(),
            &latest_list,
        )
        .unwrap()
        .binding;
    let item = Handshake {
        head: joined.head().clone(),
        evidence: ReplayEvidence {
            actor: joined.actor().clone(),
            installed: Some(hub.key.clone()),
            successor: None,
            proposals: vec![],
            rosters: vec![],
        },
        commit: joined.object(Object::Commit).unwrap().to_vec(),
        sealed_join: Some(joined.object(Object::SealedJoin).unwrap().to_vec()),
    };
    let bytes = serde_json::to_vec(&item).unwrap();
    for mode in 0..5 {
        let ask = offline
            .request_restart_key(&confirmed, &offline_right)
            .unwrap();
        let answer = sibling
            .grant_restart_key(&confirmed, &new, &room, &ask, &who, &offline_right)
            .unwrap();
        let by = answer.grant_locator().unwrap();
        let mut replay = offline
            .open_restart_key(
                &confirmed,
                &offline_right,
                &ask,
                &Responder::listed(&by, &latest_list).unwrap(),
                &answer,
            )
            .unwrap()
            .from_inspection(&confirmed, &recovered)
            .unwrap();
        assert!(!replay.complete());
        let final_head = joined.head().digest();
        if mode == 0 {
            assert!(
                replay
                    .accept(&offline, &confirmed, &offline_right, final_head, |_| Some(
                        latest_list.clone()
                    ))
                    .is_err()
            );
            continue;
        }
        let mut reviewed = false;
        while !replay.complete() {
            let pending = replay.request(&offline, &bound).unwrap();
            let Request::RetiredHandshake { request } = pending.request() else {
                unreachable!()
            };
            let lookup = request.lookup(&bound, offline.now()).unwrap();
            let cursor = lookup.grant.unwrap();
            assert_eq!(cursor.after, 1);
            assert_eq!(cursor.grant, answer.digest());
            assert_eq!(lookup.previous, draft.head().digest());
            let ciphertext =
                hermod_mls::handshake::deliver(&request, &bound, offline.now(), &bytes).unwrap();
            let delivery = Signed::sign(&Delivery::new(&request, &ciphertext), &server).unwrap();
            replay = replay
                .receive(
                    &offline,
                    &bound,
                    std::slice::from_ref(&key),
                    pending,
                    &Event::RetiredHandshake {
                        delivery,
                        ciphertext,
                    },
                    |_, side, opened| {
                        reviewed = opened == Some(note.as_slice()) && side.actor == by;
                        reviewed
                    },
                )
                .unwrap();
        }
        assert!(reviewed);
        assert!(!offline.is_ready(&room.id()));
        let destination = if mode == 1 {
            draft.head().digest()
        } else {
            final_head
        };
        let result = replay.accept(&offline, &confirmed, &offline_right, destination, |p| {
            if (mode == 2 && p == draft.actor()) || (mode == 3 && p == &by) {
                None
            } else {
                Some(latest_list.clone())
            }
        });
        if mode == 4 {
            assert_eq!(result.unwrap(), room)
        } else {
            assert!(result.is_err())
        }
    }
    phone.restart_saved(draft.attempt()).unwrap();
    assert!(
        phone
            .saved_start(&hub.channel, &hub.at.group)
            .unwrap()
            .is_none()
    );
    assert!(phone.restart_room(draft.attempt()).is_err());
}
