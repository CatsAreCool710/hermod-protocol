use super::*;
use ed25519_dalek::SigningKey;

pub(super) fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
pub(super) fn person(name: &str, n: u8) -> Account {
    Account {
        address: format!("{name}@example.org"),
        incarnation: Id([n; 16]),
        identity: key(n).verifying_key().to_bytes(),
    }
}
fn owner() -> Assignment {
    Assignment {
        owner: person("kim", 1),
        registration: Id([3; 16]),
    }
}
fn head() -> Authority {
    Authority {
        channel: Channel {
            host: "hub.hermod.test".into(),
            creation: Id([4; 16]),
            origin_hash: Digest::of("origin", &[b"created"]).0,
        },
        revision: 5,
        roster: Digest([5; 32]),
        policy: None,
        transition: None,
    }
}
pub(super) fn server() -> ServerKey {
    let k = key(7).verifying_key().to_bytes();
    ServerKey {
        id: key_id(&k),
        key: k.to_vec(),
        expires: 400,
    }
}
pub(super) fn origin(k: &ServerKey) -> Origin<'_> {
    Origin {
        domain: "example.org",
        key: k,
        since: 10,
        generation: 2,
    }
}
pub(super) fn issuer() -> Issuance {
    Issuance {
        domain: "example.org".into(),
        key: server().id,
        at: 100,
        generation: 2,
    }
}
fn event(state: Standing, n: u64) -> AccountStanding {
    AccountStanding {
        issuer: issuer(),
        account: owner().owner,
        sequence: n,
        event: Id::fresh(),
        standing: state,
    }
}
fn decision(actor: Account, n: u8, change: Change) -> Signed<OwnerChange> {
    Signed::sign(
        &OwnerChange {
            authority: head(),
            assignment: owner(),
            actor,
            operation: Id::fresh(),
            change,
        },
        &key(n),
    )
    .unwrap()
}
fn consent(answer: Reply) -> Consent {
    let candidate = person("sam", 2);
    let offer = decision(
        owner().owner,
        1,
        Change::SuccessorOffer {
            candidate: candidate.clone(),
        },
    );
    let reply = decision(
        candidate,
        2,
        Change::SuccessorReply {
            offer: offer.digest(),
            answer,
        },
    );
    Consent { offer, reply }
}
fn closed(standing: Standing, grant: Option<Digest>) -> Option<FinalClosure> {
    let k = server();
    let at = origin(&k);
    let event = Signed::sign(&event(standing, 1), &key(7)).unwrap();
    let instruction = OwnershipDecision {
        issuer: issuer(),
        destination: head().channel.host,
        registration: owner().registration,
        revision: head().revision,
        event: event.digest(),
        grant,
        operation: Id::fresh(),
    };
    let signed = Signed::sign(&instruction, &key(7)).unwrap();
    let mut state = Holding {
        assignment: &owner(),
        head: &head(),
        grant,
    };
    let mut newer = head();
    newer.revision += 1;
    state.head = &newer;
    assert!(
        signed
            .final_closure(&at, &event, &at, None, &state, 101)
            .is_none()
    );
    let original = head();
    state.head = &original;
    signed.final_closure(&at, &event, &at, None, &state, 101)
}

#[test]
fn succession_requires_two_matching_signatures_and_the_current_assignment() {
    let candidate = person("sam", 2);
    let ok = consent(Reply::Accept);
    let check = |c: &Consent| c.check(&owner(), &candidate, &head(), &head());
    assert_eq!(check(&ok), Some(Accepted::Successor));
    assert_eq!(check(&consent(Reply::Decline)), None);
    assert_eq!(check(&consent(Reply::Withdraw)), None);
    let mut other = consent(Reply::Accept);
    other.reply = ok.reply.clone();
    assert_eq!(check(&other), None);
    other.offer = decision(
        owner().owner,
        7,
        Change::SuccessorOffer {
            candidate: candidate.clone(),
        },
    );
    assert!(
        other
            .offer
            .decision(&owner().owner, &head(), &owner())
            .is_none()
    );
    let mut reassigned = owner();
    reassigned.registration = Id::fresh();
    assert!(
        ok.check(&reassigned, &candidate, &head(), &head())
            .is_none()
    );
    let mut other = head();
    other.channel.creation = Id::fresh();
    assert!(ok.check(&owner(), &candidate, &head(), &other).is_none());
    let mut recycled = candidate.clone();
    recycled.incarnation = Id::fresh();
    assert!(ok.check(&owner(), &recycled, &head(), &head()).is_none());
    let mut transfer = ok.clone();
    transfer.reply = decision(
        candidate.clone(),
        2,
        Change::HandoverReply {
            offer: ok.offer.digest(),
            answer: Reply::Accept,
            carried_rules: None,
        },
    );
    assert_eq!(check(&transfer), None);
    let mut bytes = serde_json::to_value(&ok.offer).unwrap();
    bytes["bytes"] = "AA".into();
    let bad: Signed<OwnerChange> = serde_json::from_value(bytes).unwrap();
    assert!(bad.open(&owner().owner.identity).is_none());
    assert!(!format!("{ok:?}").contains("example.org"));
}

#[test]
fn closing_an_owner_preserves_coowners_then_uses_only_the_last_owners_successor() {
    let c = consent(Reply::Accept);
    let grant = Some(c.digest());
    assert!(closed(Standing::Disabled, grant).is_none());
    assert!(closed(Standing::Suspended { until: None }, grant).is_none());
    let final_event = closed(Standing::Closed, grant).unwrap();
    let roster = |account: Account, level| Admin {
        address: account.address,
        key: account.identity.to_vec(),
        level,
    };
    let mut admins = vec![
        roster(owner().owner, Level::Owner),
        roster(person("sam", 2), Level::Moderator),
    ];
    let candidate = person("sam", 2);
    let expected = head();
    let choice = || Successor::Designated {
        candidate: &candidate,
        consent: &c,
        active: c.digest(),
        offered: &expected,
        accepted: &expected,
    };
    assert_eq!(
        on_closure(&final_event, &admins, false, choice()),
        Disposition::Wait
    );
    assert_eq!(
        on_closure(&final_event, &admins, true, Successor::Unknown),
        Disposition::Wait
    );
    assert_eq!(
        on_closure(&final_event, &admins, true, Successor::None),
        Disposition::Wait
    );
    assert_eq!(
        on_closure(&final_event, &admins, true, choice()),
        Disposition::Continue(vec![roster(candidate.clone(), Level::Owner)])
    );
    let cleared = closed(Standing::Closed, None).unwrap();
    assert_eq!(
        on_closure(&cleared, &admins, true, choice()),
        Disposition::Wait
    );
    assert_eq!(
        on_closure(&cleared, &admins, true, Successor::None),
        Disposition::Delete
    );
    admins.push(roster(person("rae", 3), Level::Owner));
    assert_eq!(
        on_closure(&final_event, &admins, true, choice()),
        Disposition::Continue(admins[1..].to_vec())
    );
}

#[test]
fn status_is_scoped_ordered_and_terminal() {
    let k = server();
    let at = origin(&k);
    let account = owner().owner;
    let disabled = event(Standing::Disabled, 1);
    let signed = Signed::sign(&disabled, &key(7)).unwrap();
    assert_eq!(
        signed.advance(&at, &account, None, 100),
        Progress::Next(disabled.clone())
    );
    assert_eq!(
        signed.advance(&at, &account, Some(&disabled), 102),
        Progress::Duplicate
    );
    assert_eq!(signed.advance(&at, &account, None, 99), Progress::Reject);
    let foreign = Origin {
        domain: "example.net",
        ..origin(&k)
    };
    assert_eq!(
        signed.advance(&foreign, &account, None, 101),
        Progress::Reject
    );
    let late = Origin {
        since: 101,
        ..origin(&k)
    };
    assert_eq!(signed.advance(&late, &account, None, 101), Progress::Reject);
    let resumed = event(
        Standing::Resumed {
            hold: disabled.event,
        },
        2,
    );
    let signed = Signed::sign(&resumed, &key(7)).unwrap();
    assert_eq!(
        signed.advance(&at, &account, None, 101),
        Progress::Missing(1)
    );
    assert_eq!(
        signed.advance(&at, &account, Some(&event(Standing::Disabled, 1)), 101),
        Progress::Reject
    );
    assert_eq!(
        signed.advance(&at, &account, Some(&disabled), 101),
        Progress::Next(resumed)
    );
    assert_eq!(
        signed.advance(&at, &account, Some(&event(Standing::Closed, 1)), 101),
        Progress::Reject
    );
}
