use super::*;
use ed25519_dalek::SigningKey;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn digest(n: u8) -> Digest {
    Digest([n; 32])
}
fn channel() -> Channel {
    Channel {
        host: "hermod.test".into(),
        creation: Id([1; 16]),
        origin_hash: [2; 32],
    }
}
fn at() -> Position {
    let room = crate::to_b64(&[1; 32]);
    let group = Group {
        group: [room.as_bytes(), b"\0", &[2; 16]].concat(),
        room,
        generation: 7,
    };
    Position {
        group,
        epoch: 5,
        revision: 12,
        control_revision: 4,
    }
}
fn leaf(n: u8) -> Admission {
    Admission {
        group: at().group,
        leaf: n.into(),
        admitted: 3,
        account: Account {
            address: "sam@hermod.test".into(),
            incarnation: Id([2; 16]),
            identity: key(8).verifying_key().to_bytes(),
        },
        device: format!("device_{n}"),
        device_key: key(n).verifying_key().to_bytes(),
        membership_key: key(n + 70).verifying_key().to_bytes(),
    }
}
fn target(a: &Admission) -> Covered<'_> {
    Covered {
        admission: a,
        reference: digest(a.leaf as u8),
        scope: Scope::Device,
    }
}
fn place() -> Place {
    let account = leaf(1).account;
    Place {
        account: account.clone(),
        listener: true,
        guest_until: None,
        authority: Authority {
            private: true,
            channel: channel(),
            revision: 4,
            roster: digest(2),
            policy: None,
            transition: None,
        },
        basis: Basis::Owner {
            assignment: Assignment {
                owner: account,
                holding: Id::fresh(),
            },
            acceptance: digest(8),
        },
    }
}

#[test]
fn coverage_includes_later_batches_and_never_relies_on_a_count() {
    let leaves = (1..=65).map(leaf).collect::<Vec<_>>();
    assert!(Coverage::compare(&at(), &[], []).is_none());
    assert!(Coverage::compare(&at(), &leaves, leaves[..64].iter().map(target)).is_none());
    assert!(Coverage::compare(&at(), &leaves, leaves.iter().map(target)).is_some());
    let a = &leaves[0];
    let b = &leaves[1];
    assert!(Coverage::compare(&at(), &leaves[..2], [target(a), target(a)]).is_none());
    assert!(Coverage::compare(&at(), &leaves[..2], [target(a), target(b), target(a)]).is_some());
    let mut stale = b.clone();
    stale.admitted = 1;
    assert!(Coverage::compare(&at(), &leaves[..2], [target(a), target(&stale)]).is_none());
    let second = Covered {
        reference: digest(9),
        ..target(a)
    };
    assert!(Coverage::compare(&at(), &leaves[..1], [target(a), second]).is_none());
    let alias = Covered {
        reference: digest(1),
        ..target(b)
    };
    assert!(Coverage::compare(&at(), &leaves[..2], [target(a), alias]).is_none());
}

#[test]
fn a_new_phone_can_replace_a_delisted_phone_but_cannot_evade_an_account_ban() {
    let leaves = [leaf(1)];
    let covered = Coverage::compare(&at(), &leaves, [target(&leaves[0])]).unwrap();
    let old = Device::from(&leaves[0]);
    let new = Device::from(&leaf(2));
    let mut member = place();
    let authority = member.authority.clone();
    assert!(!covered.allows(&authority, &old, &member, 100));
    assert!(covered.allows(&authority, &new, &member, 100));
    let reused = Device {
        key: new.key,
        ..old.clone()
    };
    assert!(!covered.allows(&authority, &reused, &member, 100));
    let reused = Device {
        key: old.key,
        ..new.clone()
    };
    assert!(!covered.allows(&authority, &reused, &member, 100));
    let ban = Covered {
        scope: Scope::Account,
        ..target(&leaves[0])
    };
    let banned = Coverage::compare(&at(), &leaves, [target(&leaves[0]), ban]).unwrap();
    assert!(!banned.allows(&authority, &new, &member, 100));
    member.basis = Basis::Admission {
        place: leaf(1),
        head: digest(6),
        acceptance: digest(5),
    };
    member.guest_until = Some(100);
    let accepted = Signed::sign(&member, &key(9)).unwrap();
    assert!(accepted.confirms(&member, &key(9).verifying_key().to_bytes()));
    assert!(!covered.allows(&authority, &new, &member, 100));
    member.listener = false;
    assert!(!accepted.confirms(&member, &key(9).verifying_key().to_bytes()));
    member.guest_until = None;
    member.basis = Basis::Invitation { proof: digest(3) };
    assert!(covered.allows(&authority, &new, &member, 100));
    member.authority.private = false;
    let public = Signed::sign(&member, &key(9)).unwrap();
    assert!(!public.confirms(&member, &key(9).verifying_key().to_bytes()));
    assert!(!covered.allows(&member.authority, &new, &member, 100));
}

#[test]
fn a_restart_extends_the_independent_anchor_and_changes_group() {
    let a = at();
    let mut old = Head {
        channel: channel(),
        previous: None,
        attempt: Attempt {
            group: a.group,
            base: 0,
            revision: a.revision,
            control_revision: a.control_revision,
            attempt: Id::fresh(),
            operation: Operation::Create,
        },
        actor: Admission {
            admitted: 0,
            ..leaf(1)
        },
        epoch: 1,
        context: digest(1),
        tree: digest(2),
        commit: digest(3),
    };
    let signed = Signed::sign(&old, &key(1)).unwrap();
    assert!(signed.follows(&old, None));
    let mut fresh = old.clone();
    fresh.previous = Some(signed.digest());
    fresh.attempt.attempt = Id::fresh();
    fresh.attempt.operation = Operation::StartOver;
    fresh.attempt.group.generation += 1;
    fresh.attempt.group.group[50] ^= 1;
    fresh.actor = leaf(2);
    fresh.actor.group = fresh.attempt.group.clone();
    fresh.actor.admitted = 0;
    fresh.attempt.base = 0;
    fresh.epoch = 1;
    let next = Signed::sign(&fresh, &key(2)).unwrap();
    assert!(next.follows(&fresh, Some((&signed, &old))));
    assert!(!next.follows(&fresh, None));
    let mut repeated = fresh.clone();
    repeated
        .attempt
        .group
        .group
        .clone_from(&old.attempt.group.group);
    repeated.actor.group = repeated.attempt.group.clone();
    assert!(
        !Signed::sign(&repeated, &key(2))
            .unwrap()
            .follows(&repeated, Some((&signed, &old)))
    );
    old.context = digest(8);
    assert!(!next.follows(&fresh, Some((&signed, &old))));
}

#[test]
fn grants_expire_with_their_request_and_bind_the_new_group_and_recipient() {
    let device = Device::from(&leaf(1));
    let request = RestartKeyRequest {
        purpose: Purpose::Room,
        channel: channel(),
        group: at().group,
        receipt: digest(3),
        recipient: device.clone(),
        issued: 10,
        expires: 10 + GRANT_SECONDS,
        hpke: [2; 32],
        challenge: Id::fresh(),
    };
    let signed = Signed::sign(&request, &key(1)).unwrap();
    assert!(
        signed
            .recipient(&device, &channel(), &at().group, digest(3), 10)
            .is_some()
    );
    assert!(
        signed
            .recipient(&device, &channel(), &at().group, digest(4), 10)
            .is_none()
    );
    // The requester's clock a little ahead of the checker's: accepted.
    assert!(
        signed
            .recipient(&device, &channel(), &at().group, digest(3), 9)
            .is_some()
    );
    assert!(
        signed
            .recipient(
                &device,
                &channel(),
                &at().group,
                digest(3),
                10 - crate::CLOCK_SKEW_SECONDS - 1
            )
            .is_none()
    );
    assert!(
        signed
            .recipient(&device, &channel(), &at().group, digest(3), request.expires)
            .is_none()
    );
    let other = Device::from(&leaf(2));
    assert!(
        signed
            .recipient(&other, &channel(), &at().group, digest(3), 10)
            .is_none()
    );
    let grant = RestartKeyGrant {
        request: signed.digest(),
        head: digest(8),
        by: leaf(2),
        expires: request.expires,
        sealed_key: vec![4; 80],
    };
    let reply = Signed::sign(&grant, &key(2)).unwrap();
    assert_eq!(reply.grant_locator(), Some(leaf(2)));
    assert!(
        Signed::sign(&grant, &key(3))
            .unwrap()
            .grant_locator()
            .is_none()
    );
    assert_eq!(reply.grant(&leaf(2), &signed, &request, 11), Some(grant));
    assert!(reply.grant(&leaf(3), &signed, &request, 11).is_none());
    let mut changed = request.clone();
    changed.purpose = Purpose::Evidence;
    let review = Signed::sign(&changed, &key(1)).unwrap();
    assert!(reply.grant(&leaf(2), &review, &changed, 11).is_none());
    changed.purpose = Purpose::Room;
    changed.challenge = Id::fresh();
    let fresh = Signed::sign(&changed, &key(1)).unwrap();
    assert!(reply.grant(&leaf(2), &fresh, &changed, 11).is_none());
    changed.expires += 1;
    assert!(
        Signed::sign(&changed, &key(1))
            .unwrap()
            .recipient(&device, &channel(), &at().group, digest(3), 11)
            .is_none()
    );
}

#[test]
fn a_start_cannot_switch_snapshot_or_revision_or_reuse_the_private_room() {
    use crate::federation::{ServerKey, key_id};
    let public = key(7).verifying_key().to_bytes().to_vec();
    let server = ServerKey {
        id: key_id(&public),
        key: public,
        generation: 1,
        since: 10,
        expires: 200,
    };
    let hub = Origin {
        domain: "hermod.test",
        generation: 1,
        since: 10,
        key: &server,
    };
    let issuer = Issuance {
        domain: hub.domain.into(),
        key: server.id.clone(),
        generation: 1,
        at: 50,
    };
    let a = at();
    let scope = Attempt {
        group: a.group.clone(),
        base: a.epoch,
        revision: a.revision,
        control_revision: a.control_revision,
        operation: Operation::StartOver,
        attempt: Id::fresh(),
    };
    let anchor = Head {
        channel: channel(),
        previous: None,
        attempt: Attempt {
            operation: Operation::Renew,
            base: a.epoch - 1,
            attempt: Id::fresh(),
            ..scope.clone()
        },
        actor: leaf(1),
        epoch: a.epoch,
        context: digest(1),
        tree: digest(2),
        commit: digest(3),
    };
    let snapshot = Id::fresh();
    let make = |object| {
        Manifest::describe(
            scope.clone(),
            Transfer::Fetch { snapshot },
            object,
            &[1; 32],
        )
        .unwrap()
    };
    let state = RestartState {
        issuer,
        authority: place().authority,
        position: a,
        installed: 1,
        head: Signed::sign(&anchor, &key(1)).unwrap(),
        snapshot,
        tree: make(Object::PublicTree),
        sealed_info: make(Object::SealedInfo),
        evidence: vec![make(Object::RestartEvidence)],
    };
    assert!(state.binds(&anchor, &hub, 51));
    let foreign = crate::control::Origin {
        domain: "example.org",
        ..hub
    };
    assert!(!state.binds(&anchor, &foreign, 51));
    let mut bad = state.clone();
    bad.snapshot = Id::fresh();
    assert!(!bad.binds(&anchor, &hub, 51));
    let old = Signed::sign(&state, &key(7)).unwrap();
    let recipient = Device::from(&leaf(2));
    let proof = Signed::sign(&place(), &key(9)).unwrap();
    let try_start = |revision, private, frozen| {
        let room = if private {
            crate::to_b64(&[9; 32])
        } else {
            scope.group.room.clone()
        };
        let group = Group {
            group: [room.as_bytes(), b"\0", &[3; 16]].concat(),
            room,
            generation: scope.group.generation + 1,
        };
        let attempt = Attempt {
            group,
            base: 0,
            revision,
            attempt: Id::fresh(),
            ..scope.clone()
        };
        let objects = [
            Object::PublicTree,
            Object::InitialInfo,
            Object::Commit,
            Object::SealedInfo,
            Object::RestartEvidence,
        ]
        .into_iter()
        .map(|o| Manifest::describe(attempt.clone(), Transfer::Submit, o, &[2; 32]).unwrap())
        .collect();
        let start = StartOver {
            frozen,
            previous: state.head.digest(),
            handshakes: [9; 32],
            starter: recipient.clone(),
            place: proof.digest(),
            create: Commit { attempt, objects },
        };
        Signed::sign(&start, &key(2)).unwrap()
    };
    let good = try_start(scope.revision, true, old.digest());
    assert!(
        good.checks(&old, &state, &hub, &recipient, &proof, true)
            .is_some()
    );
    assert!(
        good.checks(&old, &bad, &hub, &recipient, &proof, true)
            .is_none()
    );
    assert!(
        try_start(scope.revision - 1, true, old.digest())
            .checks(&old, &state, &hub, &recipient, &proof, true)
            .is_none()
    );
    assert!(
        try_start(scope.revision, false, old.digest())
            .checks(&old, &state, &hub, &recipient, &proof, true)
            .is_none()
    );
    assert!(
        try_start(scope.revision, false, old.digest())
            .checks(&old, &state, &hub, &recipient, &proof, false)
            .is_none()
    );
    let mut public = state.clone();
    public.authority.private = false;
    let signed = Signed::sign(&public, &key(7)).unwrap();
    assert!(
        try_start(scope.revision, false, signed.digest())
            .checks(&signed, &public, &hub, &recipient, &proof, false)
            .is_some()
    );
}
