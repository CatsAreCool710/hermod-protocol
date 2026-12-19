use super::*;
use crate::federation::{ServerKey, key_id};
use ed25519_dalek::SigningKey;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn example() -> (Position, Backing) {
    let room = crate::to_b64(&[5; 32]);
    let group = Group {
        group: [room.as_bytes(), b"\0", &[9; 16]].concat(),
        room,
        generation: 1,
    };
    let at = Position {
        group: group.clone(),
        epoch: 12,
        revision: 5,
        control_revision: 3,
    };
    let place = Admission {
        group,
        leaf: 1,
        admitted: Some(3),
        account: Account {
            address: "kim@example.org".into(),
            identity: key(1).verifying_key().to_bytes(),
            incarnation: Id::fresh(),
        },
        device: "device_1".into(),
        device_key: key(2).verifying_key().to_bytes(),
        membership_key: key(3).verifying_key().to_bytes(),
    };
    let departure = Signed::sign(
        &Departure {
            place: place.clone(),
            at: 100,
        },
        &key(2),
    )
    .unwrap();
    let id = Id([8; 16]);
    let b = Backing {
        batch: Id::fresh(),
        targets: vec![Target {
            reference: Digest([4; 32]),
            place,
            cause: id,
            overlaps: vec![],
        }],
        evidence: vec![Evidence {
            id,
            source: Cause::Left { departure },
        }],
    };
    (at, b)
}
fn attempt(at: &Position) -> Attempt {
    Attempt {
        group: at.group.clone(),
        base: at.epoch,
        revision: at.revision,
        control_revision: at.control_revision,
        operation: Operation::Remove,
        attempt: Id::fresh(),
    }
}

#[test]
fn a_departure_requires_the_exact_group_and_signing_device_even_after_reuse() {
    let (_, backing) = example();
    let original = &backing.targets[0].place;
    let source = &backing.evidence[0].source;
    assert!(source.covers_departure(original));
    for changed in 0..6 {
        let mut other = original.clone();
        match changed {
            0 => other.group.room.push('x'),
            1 => other.group.group.push(1),
            2 => other.leaf += 1,
            3 => other.device_key = key(4).verifying_key().to_bytes(),
            4 => other.admitted = Some(4),
            _ => other.membership_key = key(5).verifying_key().to_bytes(),
        }
        assert!(!source.covers_departure(&other));
    }
    let forged = Signed::sign(
        &Departure {
            place: original.clone(),
            at: 100,
        },
        &key(4),
    )
    .unwrap();
    assert!(!(Cause::Left { departure: forged }).covers_departure(original));
}

#[test]
fn a_kick_of_an_adopted_leaf_requires_independent_prior_observation() {
    use crate::{binding::Channel, due::ChannelAction};
    use ed25519_dalek::Signer;
    let (at, backing) = example();
    let mut place = backing.targets[0].place.clone();
    place.admitted = None;
    let action = ChannelAction {
        room: at.group.room.clone(),
        group: at.group.group.clone(),
        account: place.account.address.clone(),
        epoch: 10,
        kind: ActionKind::Kick,
        at: 1000,
    };
    let by = key(6);
    let kick = Cause::Kick {
        action: SignedChannelAction {
            by: by.verifying_key().to_bytes().to_vec(),
            signature: by.sign(&action.signed_message()).to_bytes().to_vec(),
            action,
        },
        authority: Authority {
            channel: Channel {
                host: "example.org".into(),
                creation: Id::fresh(),
                origin_hash: first_link(&at.group.room),
            },
            private: true,
            revision: 1,
            roster: Digest([1; 32]),
            policy: None,
            transition: None,
        },
    };
    assert!(!kick.covers_kick(&place, &at, None));
    assert!(!kick.covers_kick(&place, &at, Some((&place, 11))));
    assert!(kick.covers_kick(&place, &at, Some((&place, 10))));
    assert!(kick.covers_kick(&place, &at, Some((&place, 8))));
    let mut other = place.clone();
    other.membership_key = key(7).verifying_key().to_bytes();
    assert!(!kick.covers_kick(&place, &at, Some((&other, 8))));
    place.admitted = Some(11);
    assert!(!kick.covers_kick(&place, &at, Some((&place, 8))));
    place.admitted = Some(10);
    assert!(kick.covers_kick(&place, &at, None));
}

#[test]
fn only_the_same_reference_for_the_same_admission_can_repeat() {
    let (at, mut b) = example();
    let place = b.targets[0].place.clone();
    let r = b.targets[0].reference;
    let other = Digest([7; 32]);
    assert!(b.exact(&at, [(r, &place), (r, &place)]));
    assert!(!b.exact(&at, []));
    assert!(!b.exact(&at, [(r, &place), (other, &place)]));
    for change in 0..6 {
        let mut later = place.clone();
        match change {
            0 => later.admitted = Some(5),
            1 => later.account.incarnation = Id::fresh(),
            2 => later.device_key[0] ^= 1,
            3 => later.membership_key[0] ^= 1,
            4 => later.leaf = 9,
            _ => later.group.generation += 1,
        }
        assert!(!b.exact(&at, [(r, &place), (r, &later)]));
        assert!(!b.evidence[0].source.covers_departure(&later));
    }
    assert!(b.evidence[0].source.covers_departure(&place));
    b.targets.push(b.targets[0].clone());
    assert!(!b.complete(&at));
    b.targets[1].reference = other;
    assert!(!b.complete(&at));
    b.targets[1].place.leaf += 1;
    assert!(b.complete(&at));
    assert!(!b.exact(&at, [(r, &place), (r, &place)]));
    assert!(b.exact(&at, [(other, &b.targets[1].place), (r, &place)]));
    b.targets[1].reference = r;
    assert!(!b.complete(&at));
}

#[test]
fn one_copy_of_each_required_source_in_bounded_signed_data() {
    let (at, mut b) = example();
    let data = |b: &Backing| Authenticated {
        attempt: attempt(&at),
        content: Content::Remove { backing: b.clone() },
    };
    let a = data(&b);
    let bytes = a.encode(&at).unwrap();
    assert_eq!(Authenticated::decode(&bytes, &at), Some(a));
    let mut changed = at.clone();
    changed.revision += 1;
    assert!(Authenticated::decode(&bytes, &changed).is_none());
    let duplicate = String::from_utf8(bytes)
        .unwrap()
        .replace("\"targets\":", "\"targets\":[],\"targets\":");
    assert!(Authenticated::decode(duplicate.as_bytes(), &at).is_none());
    b.evidence.push(b.evidence[0].clone());
    assert!(data(&b).encode(&at).is_none());
    b.evidence.pop();
    for i in 2..=65u8 {
        let mut t = b.targets[0].clone();
        t.place.leaf = i.into();
        t.reference = Digest([i + 10; 32]);
        b.targets.push(t);
    }
    assert!(!b.complete(&at));
    b.targets.pop();
    assert!(data(&b).encode(&at).is_some());
    b.targets[0].overlaps = (1..=4000u128).map(|x| Id(x.to_be_bytes())).collect();
    assert!(b.complete(&at));
    assert!(data(&b).encode(&at).is_none());
    b.evidence.clear();
    assert!(!b.complete(&at));
}

fn origin() -> ServerKey {
    let key = key(9).verifying_key().to_bytes().to_vec();
    ServerKey {
        id: key_id(&key),
        key,
        generation: 1,
        since: 0,
        expires: i64::MAX,
    }
}
fn issuer() -> Issuance {
    Issuance {
        domain: "hermod.test".into(),
        key: origin().id,
        generation: 1,
        at: 30 * 86400 + 10,
    }
}
#[test]
fn a_closure_requires_the_home_signature_for_that_exact_lifetime() {
    let (_, b) = example();
    let place = &b.targets[0].place;
    let home = Origin {
        key: &origin(),
        since: 0,
        domain: "example.org",
        generation: 1,
    };
    let now = issuer().at;
    let event = AccountStanding {
        issuer: Issuance {
            domain: home.domain.into(),
            ..issuer()
        },
        account: place.account.clone(),
        event: Id::fresh(),
        sequence: 1,
        standing: Standing::Closed,
    };
    let close = |fact: &AccountStanding, signer| Cause::Closed {
        event: Signed::sign(fact, &key(signer)).unwrap(),
    };
    let good = close(&event, 9);
    {
        use crate::identity::{Change, Mode, Proof};
        let body = Change {
            account: place.account.clone(),
            next: key(6).verifying_key().to_bytes(),
            revision: 4,
            operation: event.event,
            mode: Mode::Linked,
            last: None,
            first: Digest([4; 32]),
            published: Digest([7; 32]),
            review: Digest([8; 32]),
        };
        let proof = Proof {
            next: body.next,
            consent: Signed::sign(&body, &key(6)).unwrap(),
            previous: Some(Signed::sign(&body, &key(1)).unwrap()),
        };
        let retirement = AccountStanding {
            standing: Standing::Retired {
                proof: Box::new(proof),
            },
            ..event.clone()
        };
        let cause = |n| Cause::Retired {
            event: Signed::sign(&retirement, &key(n)).unwrap(),
        };
        assert!(cause(9).covers_retirement(place, &home, now));
        assert!(!cause(7).covers_retirement(place, &home, now));
        assert!(!cause(9).covers_closure(place, &home, now));
        assert!(!close(&retirement, 9).covers_closure(place, &home, now));
        let mut other = place.clone();
        other.account.identity = body.next;
        assert!(!cause(9).covers_retirement(&other, &home, now));
        other.account = place.account.clone();
        other.account.incarnation = Id::fresh();
        assert!(!cause(9).covers_retirement(&other, &home, now));
    }
    assert!(good.covers_closure(place, &home, now));
    assert!(good.covers_closure(place, &home, now - 1));
    assert!(!good.covers_closure(place, &home, now - crate::control::ISSUED_SKEW_SECONDS - 1));
    assert!(!close(&event, 7).covers_closure(place, &home, now));
    assert!(!good.covers_closure(
        place,
        &Origin {
            domain: "hermod.test",
            ..home
        },
        now
    ));
    assert!(!good.covers_closure(
        place,
        &Origin {
            since: now + 1,
            ..home
        },
        now + 1
    ));
    for change in 0..6 {
        let mut other = event.clone();
        match change {
            0 => other.account.incarnation = Id::fresh(),
            1 => other.account.identity = key(5).verifying_key().to_bytes(),
            2 => other.account.address = "sam@example.org".into(),
            3 => other.issuer.generation += 1,
            4 => other.sequence = 0,
            _ => other.standing = Standing::Suspended { until: None },
        }
        assert!(!close(&other, 9).covers_closure(place, &home, now));
    }
}

#[test]
fn a_signed_interval_alone_never_proves_idleness() {
    let (_, b) = example();
    let place = &b.targets[0].place;
    let policy = Idle::policy("hermod.test", 30);
    let hub = Origin {
        key: &origin(),
        since: 0,
        domain: "hermod.test",
        generation: 1,
    };
    let idle = Idle {
        issuer: issuer(),
        since: 10,
        place: place.clone(),
        days: 30,
        policy,
    };
    let now = idle.issuer.at;
    let cause = Cause::Idle {
        observation: Signed::sign(&idle, &key(9)).unwrap(),
    };
    assert!(cause.covers_idle(place, &hub, policy, Some(10), now));
    assert!(!cause.covers_idle(place, &hub, policy, None, now));
    assert!(!cause.covers_idle(place, &hub, policy, Some(11), now));
    assert!(!cause.covers_idle(place, &hub, policy, Some(-1), now));
    // The host saw the update three seconds before this reviewer.
    // Only the common interval ending at issuance counts, even on replay.
    let earlier = Cause::Idle {
        observation: Signed::sign(
            &Idle {
                since: 7,
                ..idle.clone()
            },
            &key(9),
        )
        .unwrap(),
    };
    assert!(earlier.covers_idle(place, &hub, policy, Some(10), now));
    assert!(!earlier.covers_idle(place, &hub, policy, Some(11), now + 86400));
    assert!(!cause.covers_idle(place, &hub, Digest([2; 32]), Some(10), now));
    assert!(cause.covers_idle(place, &hub, policy, Some(10), now - 1));
    assert!(!cause.covers_idle(
        place,
        &hub,
        policy,
        Some(10),
        now - crate::control::ISSUED_SKEW_SECONDS - 1
    ));
    for (since, days, claim) in [
        (10, 29, Idle::policy(hub.domain, 29)),
        (10, 30, Idle::policy("example.org", 30)),
        (10, 30, Idle::policy(hub.domain, 90)),
        (11, 30, policy),
        (-1, 30, policy),
    ] {
        let changed = Idle {
            since,
            days,
            policy: claim,
            ..idle.clone()
        };
        let false_claim = Cause::Idle {
            observation: Signed::sign(&changed, &key(9)).unwrap(),
        };
        assert!(!false_claim.covers_idle(place, &hub, claim, Some(0), now));
    }
}
#[test]
fn an_incomplete_or_canceled_batch_is_only_for_audit() {
    let (at, b) = example();
    let mut state = State {
        issuer: issuer(),
        position: at,
        generation: 1,
        batch: b.batch,
        held: true,
        remaining: 0,
        deferred: vec![],
        proposals: vec![Proposed {
            target: b.targets[0].clone(),
            proposal: vec![1],
        }],
        available: b.evidence.clone(),
        missing: vec![],
        canceled: vec![],
    };
    let first = b.targets[0].place.clone();
    assert!(state.matches_roster(std::slice::from_ref(&first)));
    state.remaining = 1;
    assert!(!state.matches_roster(std::slice::from_ref(&first)));
    let mut later = first.clone();
    later.leaf += 1;
    state.deferred.push(Target {
        place: later.clone(),
        reference: Digest([92; 32]),
        ..b.targets[0].clone()
    });
    assert!(state.matches_roster(&[first.clone(), later]));
    assert!(!state.matches_roster(&[first]));
    state.remaining = 0;
    state.deferred.pop();
    assert_eq!(state.ready_batch(), Some(b.clone()));
    state.missing.push(b.evidence[0].id);
    assert!(state.ready_batch().is_none());
    state.missing.clear();
    state.canceled.push(Cancellation {
        reference: b.targets[0].reference,
        cause: b.evidence[0].id,
        superseding: Superseding::MemberHead {
            head: Digest([4; 32]),
        },
    });
    assert!(state.ready_batch().is_none());
    state.canceled[0].cause = Id::fresh();
    state.canceled[0].superseding = Superseding::Revoked {
        proposer: crate::keylog::Proposer {
            domain: "hermod.test".into(),
            generation: state.generation,
            key: [5; 32],
            status: crate::keylog::KeyStatus::Revoked,
            at: 42,
        },
    };
    let occupied = [b.targets[0].place.clone()];
    assert!(state.ready_batch().is_none());
    assert!(!state.matches_roster(&occupied));
    state.proposals.clear();
    state.available.clear();
    assert!(state.matches_roster(&occupied));
    state.held = false;
    assert!(!state.matches_roster(&occupied));
}
#[test]
fn a_delayed_answer_never_completes_a_different_attempt() {
    let (mut at, _) = example();
    let a = attempt(&at);
    at.epoch += 1;
    let digest = Digest([6; 32]);
    let s = Status {
        attempt: a.clone(),
        submission: digest,
        current: at,
        outcome: Outcome::Accepted,
        winner: Some(a.attempt),
    };
    assert!(s.answers(&a, digest));
    assert!(!s.answers(&a, Digest([7; 32])));
    let mut next = a.clone();
    next.revision += 1;
    assert!(!s.answers(&next, digest));
    next = a;
    next.attempt = Id::fresh();
    assert!(!s.answers(&next, digest));
}
