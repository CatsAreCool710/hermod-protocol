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
        holding: Id([3; 16]),
    }
}
fn head() -> Authority {
    Authority {
        private: true,
        channel: Channel {
            host: "example.org".into(),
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
        generation: 2,
        since: 10,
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
fn changed_keys(mode: crate::identity::Mode) -> (Id, crate::identity::Proof) {
    use crate::identity::{Change, Mode, Proof};
    let change = Change {
        account: owner().owner,
        next: key(4).verifying_key().to_bytes(),
        revision: 3,
        operation: Id::fresh(),
        mode,
        last: None,
        first: Digest([1; 32]),
        published: Digest([2; 32]),
        review: Digest([3; 32]),
    };
    (
        change.operation,
        Proof {
            next: change.next,
            consent: Signed::sign(&change, &key(4)).unwrap(),
            previous: (mode == Mode::Linked).then(|| Signed::sign(&change, &key(1)).unwrap()),
        },
    )
}

#[test]
fn retirement_advances_the_lifetime_and_keeps_active_restrictions() {
    use crate::identity::Mode;
    let server = server();
    let origin = origin(&server);
    for mode in [Mode::Linked, Mode::StartOver] {
        let disabled = event(Standing::Disabled, 1);
        let (operation, proof) = changed_keys(mode);
        let mut retired = event(
            Standing::Retired {
                proof: Box::new(proof),
            },
            2,
        );
        let advance = |value: &AccountStanding, previous: &AccountStanding, hold| {
            Signed::sign(value, &key(7)).unwrap().advance(
                &origin,
                &value.account,
                Some(previous),
                hold,
                101,
            )
        };
        assert_eq!(advance(&retired, &disabled, None), Progress::Reject);
        retired.event = operation;
        assert_eq!(
            advance(&retired, &disabled, None),
            Progress::Next(retired.clone())
        );
        assert_eq!(retired.settles_holdings(), mode == Mode::StartOver);
        let mut resume = event(
            Standing::Resumed {
                hold: disabled.event,
            },
            3,
        );
        assert_eq!(
            advance(&resume, &retired, Some(&disabled)),
            Progress::Reject
        );
        resume.account.identity = key(4).verifying_key().to_bytes();
        assert_eq!(
            advance(&resume, &retired, Some(&disabled)),
            Progress::Next(resume.clone())
        );
        let mut other = disabled.clone();
        other.account.incarnation = Id::fresh();
        assert_eq!(advance(&resume, &retired, Some(&other)), Progress::Reject);
        let Standing::Retired { proof } = &mut retired.standing else {
            unreachable!()
        };
        proof.previous = Some(proof.consent.clone());
        assert_eq!(advance(&retired, &disabled, None), Progress::Reject);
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
#[test]
fn the_exercisable_transfer_binds_both_records_and_the_exact_verified_place() {
    use succession::{ConditionalTransfer, Joint};
    let prior = owner();
    let candidate = person("sam", 2);
    let mut grant = consent(Reply::Accept);
    let place = Digest([8; 32]);
    let channel = head().channel;
    let joined = CurrentMember {
        channel: &channel,
        account: &candidate,
    };
    let payload =
        ConditionalTransfer::for_offer(&grant.offer, &prior, &head(), joined, place).unwrap();
    let transfer = Signed::sign(&payload, &key(1)).unwrap();
    let mut answer = grant.reply.open(&candidate.identity).unwrap();
    answer.authority.revision += 1;
    let accepted = answer.authority.clone();
    grant.reply = Signed::sign(&answer, &key(2)).unwrap();
    let proof = transfer
        .countersignature(&grant, &prior, &accepted, joined, place)
        .unwrap();
    let joint = Joint {
        transfer,
        acceptance: Signed::sign(&proof, &key(2)).unwrap(),
    };
    assert!(joint.matches(&grant, &prior, &accepted, joined, place));
    assert!(!joint.matches(&grant, &prior, &accepted, joined, Digest([9; 32])));
    let mut later = prior.clone();
    later.holding = Id::fresh();
    assert!(!joint.matches(&grant, &later, &accepted, joined, place));
    let mut new_account = candidate.clone();
    new_account.incarnation = Id::fresh();
    assert!(!joint.matches(
        &grant,
        &prior,
        &accepted,
        CurrentMember {
            account: &new_account,
            ..joined
        },
        place
    ));
    let mut forged = joint.clone();
    forged.acceptance = Signed::sign(&proof, &key(7)).unwrap();
    assert!(!forged.matches(&grant, &prior, &accepted, joined, place));
    let mut wrong = payload.clone();
    wrong.authority.channel.creation = Id::fresh();
    forged.transfer = Signed::sign(&wrong, &key(1)).unwrap();
    assert!(
        !forged
            .transfer
            .matches_offer(&grant.offer, &prior, &head(), joined, place)
    );
    let mut other = grant.clone();
    answer.operation = Id::fresh();
    other.reply = Signed::sign(&answer, &key(2)).unwrap();
    assert!(!joint.matches(&other, &prior, &accepted, joined, place));
    answer.change = Change::SuccessorReply {
        offer: grant.offer.digest(),
        answer: Reply::Withdraw,
    };
    other.reply = Signed::sign(&answer, &key(2)).unwrap();
    assert!(
        joint
            .transfer
            .countersignature(&other, &prior, &accepted, joined, place)
            .is_none()
    );
}

#[test]
fn a_grant_made_before_continuation_cannot_jump_to_a_second_term() {
    use crate::moderation::{ChannelState, NextRoster};
    use ed25519_dalek::Signer;
    let kim = owner();
    let room = crate::to_b64(&[7; 32]);
    let mut start = head();
    start.transition = Some(Digest([9; 32]));
    start.channel.origin_hash = crate::moderation::first_link(&room);
    let next = NextRoster {
        origin: room,
        index: 3,
        prev: start.roster.0,
    }
    .roster(vec![Admin {
        address: kim.owner.address.clone(),
        key: kim.owner.identity.to_vec(),
        level: Level::Owner,
    }]);
    let roster = serde_json::to_vec(&next).unwrap();
    let link = SignedRoster {
        by: kim.owner.identity.to_vec(),
        signature: key(1)
            .sign(&SignedRoster::signed_message(&roster))
            .to_bytes()
            .to_vec(),
        roster,
    };
    let mut end = start.clone();
    end.revision += 4;
    end.transition = None;
    end.roster = Digest(link.hash());
    let state = ChannelState {
        rosters: vec![link],
        ..Default::default()
    };
    let request = OwnerChange {
        assignment: kim.clone(),
        authority: Authority {
            revision: start.revision + 2,
            ..start.clone()
        },
        actor: kim.owner.clone(),
        operation: Id::fresh(),
        change: Change::ContinueRoster {
            next_roster: end.roster,
            carried_rules: None,
        },
    };
    let proof = Signed::sign(&request, &key(1)).unwrap();
    let mut other = kim.clone();
    other.holding = Id::fresh();
    let mut earlier = start.clone();
    earlier.transition = Some(Digest([3; 32]));
    let valid = |who, from, mut record| {
        super::succession::replay::continuous(&state, who, from, &end, &mut record).is_some()
    };
    assert!(valid(&kim, &start, Some(&proof)));
    assert!(!valid(&kim, &start, None));
    assert!(!valid(&other, &start, Some(&proof)));
    assert!(!valid(&kim, &earlier, Some(&proof)));
}

#[test]
fn replay_checks_every_executed_change_before_advancing_the_private_pin() {
    use crate::moderation::{ChannelState, NextRoster};
    use ed25519_dalek::Signer;
    use succession::{
        ConditionalTransfer, Countersignature, Joint,
        replay::{Claim, Continuation, Evidence, Executed, Grant, Review},
    };
    use transfer::{Carried, ContinueRoster};
    let room = crate::to_b64(&[7; 32]);
    let admin = |a: &Account| Admin {
        address: a.address.clone(),
        key: a.identity.to_vec(),
        level: Level::Owner,
    };
    let roster = |n, body| {
        let roster = serde_json::to_vec(&body).unwrap();
        SignedRoster {
            signature: key(n)
                .sign(&SignedRoster::signed_message(&roster))
                .to_bytes()
                .to_vec(),
            roster,
            by: key(n).verifying_key().to_bytes().to_vec(),
        }
    };
    let original = owner();
    let mut authority = head();
    let first = roster(
        1,
        NextRoster::first(&room).roster(vec![admin(&original.owner)]),
    );
    authority.roster = Digest(first.hash());
    authority.channel.origin_hash = crate::moderation::first_link(&room);
    let prior = ChannelState::start(&room, first).unwrap();
    let admins = prior.admins(None).unwrap();
    let pin = admins.pin.clone();
    let mut executed = vec![];
    let mut saved = vec![];
    let mut cancelled = vec![];
    let mut leaving = original;
    for (n, who) in [(2, "bo"), (3, "ana")] {
        let to = person(who, n);
        let grant = Signed::sign(
            &OwnerChange {
                authority: authority.clone(),
                assignment: leaving.clone(),
                actor: leaving.owner.clone(),
                operation: Id::fresh(),
                change: Change::SuccessorOffer {
                    candidate: to.clone(),
                },
            },
            &key(n - 1),
        )
        .unwrap();
        let permit = ConditionalTransfer {
            from: leaving.clone(),
            to: to.clone(),
            authority: authority.clone(),
            offer: grant.digest(),
            place: Digest([11; 32]),
        };
        let transfer = Signed::sign(&permit, &key(n - 1)).unwrap();
        authority.revision += 1;
        let accept = Signed::sign(
            &OwnerChange {
                authority: authority.clone(),
                assignment: leaving.clone(),
                actor: to.clone(),
                operation: Id::fresh(),
                change: Change::SuccessorReply {
                    offer: grant.digest(),
                    answer: Reply::Accept,
                },
            },
            &key(n),
        )
        .unwrap();
        let reply = Countersignature {
            transfer: transfer.digest(),
            accepted: authority.clone(),
            reply: accept.digest(),
        };
        assert_eq!(
            transfer.countersignature(
                &Consent {
                    offer: grant,
                    reply: accept
                },
                &leaving,
                &authority,
                CurrentMember {
                    channel: &authority.channel,
                    account: &to
                },
                Digest([11; 32])
            ),
            Some(reply.clone())
        );
        let acceptance = Signed::sign(&reply, &key(n)).unwrap();
        authority.revision += 1;
        saved.push(Evidence {
            channel: authority.channel.clone(),
            owner: leaving.owner.clone(),
            member: to.clone(),
            place: Digest([11; 32]),
            since: 2,
            standing: None,
            grant: Grant::Unobserved,
        });
        for (actor, signer, change) in [
            (
                leaving.owner.clone(),
                n - 1,
                Change::SuccessorClear {
                    offer: permit.offer,
                },
            ),
            (
                to.clone(),
                n,
                Change::SuccessorReply {
                    offer: permit.offer,
                    answer: Reply::Withdraw,
                },
            ),
        ] {
            let change = Signed::sign(
                &OwnerChange {
                    authority: authority.clone(),
                    actor,
                    assignment: leaving.clone(),
                    operation: Id::fresh(),
                    change,
                },
                &key(signer),
            )
            .unwrap();
            cancelled.push((authority.clone(), change));
        }
        // A private change took this revision. Only a party may have its receipt.
        authority.revision += 1;
        let mut end = event(Standing::Closed, 1);
        end.account = leaving.owner.clone();
        let event = Signed::sign(&end, &key(7)).unwrap();
        let decision = Signed::sign(
            &OwnershipDecision {
                issuer: issuer(),
                authority: authority.clone(),
                holding: leaving.holding,
                event: event.digest(),
                suspension: None,
                grant: Some(Consent::binding(permit.offer, reply.reply)),
                operation: Id::fresh(),
            },
            &key(7),
        )
        .unwrap();
        authority.revision += 1;
        authority.transition = Some(decision.digest());
        executed.push(Executed {
            continued: None,
            joint: Joint {
                transfer,
                acceptance,
            },
            event,
            decision,
            previous: None,
        });
        leaving = Assignment {
            owner: to,
            holding: Id::fresh(),
        };
    }
    let next = Carried {
        roster: roster(
            3,
            admins.next().unwrap().roster(vec![admin(&leaving.owner)]),
        ),
        rules: None,
    };
    let signature = Signed::sign(
        &OwnerChange {
            authority: authority.clone(),
            actor: leaving.owner.clone(),
            assignment: leaving,
            operation: Id::fresh(),
            change: Change::ContinueRoster {
                next_roster: Digest(next.roster.hash()),
                carried_rules: None,
            },
        },
        &key(3),
    )
    .unwrap();
    let page = Continuation {
        room,
        prior,
        executed,
        link: succession::replay::Link::Owner {
            link: ContinueRoster {
                authority: signature,
                next,
            },
        },
    };
    let keys = [server()];
    let check = Review {
        pin: &pin,
        channel: &authority.channel,
        keys: &keys,
        now: 101,
    };
    let bytes = serde_json::to_vec(&page).unwrap();
    let page: Continuation = serde_json::from_slice(&bytes).unwrap();
    let local = |c: &Claim<'_>| saved.iter().find(|f| f.owner == c.closure.account).cloned();
    // Neither grant was visible to the returning member. With both
    // dispositions and the independent places, the chain is complete.
    let verified = page.verify(&check, local).unwrap();
    for (head, record) in &cancelled {
        let mut found = false;
        assert!(
            page.verify(&check, |c| {
                let mut evidence = local(c)?;
                if c.cancelled(head, record) {
                    found = true;
                    evidence.grant = Grant::Ended;
                }
                Some(evidence)
            })
            .is_none()
        );
        assert!(found);
    }
    assert_eq!(
        page.verify(&check, |c| Some(Evidence {
            grant: Grant::Accepted(c.grant),
            ..local(c)?
        })),
        Some(verified.clone())
    );
    for change in 0..7 {
        assert!(
            page.verify(&check, |c| {
                let mut evidence = local(c)?;
                if c.transfer.to == person("ana", 3) {
                    match change {
                        0 => evidence.grant = Grant::Accepted(Digest([45; 32])),
                        1 => evidence.since = c.accepted.revision,
                        2 => evidence.place = Digest([142; 32]),
                        3 => evidence.channel.creation = Id::fresh(),
                        4 => evidence.member.incarnation = Id::fresh(),
                        5 => evidence.standing = Some(Digest([12; 32])),
                        _ => return None,
                    }
                }
                Some(evidence)
            })
            .is_none(),
            "incorrect local evidence {change}"
        );
    }
    let succession::replay::Link::Owner { link } = &page.link else {
        panic!()
    };
    assert_eq!(
        verified.rosters.as_slice(),
        std::slice::from_ref(&link.next.roster)
    );
    // The inheriting Owner can link a replacement identity before
    // continuing. Only the identity renewal signed by both keys may do it.
    {
        use crate::identity::{
            Change as Replace, Continuation as RenewalLink, Mode, Proof, Renewal,
        };
        use succession::replay::Link;
        let mut linked = page.clone();
        let body = link
            .authority
            .open(&key(3).verifying_key().to_bytes())
            .unwrap();
        let account = body.actor;
        let change = Replace {
            account: account.clone(),
            next: key(4).verifying_key().to_bytes(),
            revision: 2,
            operation: Id::fresh(),
            mode: Mode::Linked,
            last: None,
            first: Digest([5; 32]),
            published: Digest([6; 32]),
            review: Digest([7; 32]),
        };
        let proof = Proof {
            next: change.next,
            consent: Signed::sign(&change, &key(4)).unwrap(),
            previous: Signed::sign(&change, &key(3)),
        };
        let next = Carried {
            roster: roster(
                3,
                admins.next().unwrap().roster(vec![admin(&Account {
                    identity: change.next,
                    ..account.clone()
                })]),
            ),
            rules: None,
        };
        let approval = Signed::sign(
            &Renewal {
                consent: proof.consent.digest(),
                holding: body.assignment.holding,
                authority: body.authority,
                roster: Digest(next.roster.hash()),
                rules: None,
            },
            &key(3),
        )
        .unwrap();
        let renewal = RenewalLink { approval, next };
        let mut retired = event(
            Standing::Retired {
                proof: Box::new(proof.clone()),
            },
            1,
        );
        retired.account = account;
        retired.event = change.operation;
        linked.link = Link::Linked {
            event: Signed::sign(&retired, &key(7)).unwrap(),
            renewal: renewal.clone(),
        };
        let current = linked.verify(&check, local).unwrap();
        assert_eq!(
            current.admins(None).unwrap().roster.admins[0].key,
            change.next
        );
        retired.standing = Standing::Retired {
            proof: Box::new(Proof {
                previous: None,
                ..proof
            }),
        };
        linked.link = Link::Linked {
            event: Signed::sign(&retired, &key(7)).unwrap(),
            renewal,
        };
        assert!(linked.verify(&check, local).is_none());
    }
    assert!(
        page.verify(&check, |c| local(c).filter(|e| e.member != person("bo", 2)))
            .is_none()
    );
    let mut wrong = pin.clone();
    wrong.hash[0] ^= 1;
    assert!(
        page.verify(
            &Review {
                pin: &wrong,
                ..check
            },
            local
        )
        .is_none()
    );
    for change in 0..7 {
        let mut bad = page.clone();
        let step = &mut bad.executed[0];
        let mut order = step.decision.open(&keys[0].key).unwrap();
        match change {
            0 => {
                bad.executed.remove(0);
            }
            1 => bad.executed.reverse(),
            2 => {
                order.grant = None;
                step.decision = Signed::sign(&order, &key(7)).unwrap();
            }
            3 => {
                order.suspension = Some(Id::fresh());
                step.decision = Signed::sign(&order, &key(7)).unwrap();
            }
            4 => {
                order.authority.channel.creation = Id::fresh();
                step.decision = Signed::sign(&order, &key(7)).unwrap();
            }
            5 => {
                let succession::replay::Link::Owner { link } = &mut bad.link else {
                    panic!()
                };
                link.next.roster.signature[0] ^= 1;
            }
            _ => step.joint.acceptance = page.executed[1].joint.acceptance.clone(),
        }
        assert!(
            bad.verify(&check, local).is_none(),
            "accepted alteration {change}"
        );
    }
}

fn closed(standing: Standing, grant: Option<Digest>) -> Option<FinalClosure> {
    let k = server();
    let at = origin(&k);
    let event = Signed::sign(&event(standing, 1), &key(7)).unwrap();
    let instruction = OwnershipDecision {
        suspension: None,
        issuer: issuer(),
        authority: head(),
        holding: owner().holding,
        event: event.digest(),
        grant,
        operation: Id::fresh(),
    };
    let signed = Signed::sign(&instruction, &key(7)).unwrap();
    let mut state = Holding {
        suspension: None,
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
    let channel = head().channel;
    let member = Some(CurrentMember {
        channel: &channel,
        account: &candidate,
    });
    let check = |c: &Consent| c.check(&owner(), &candidate, &head(), &head(), member);
    assert!(
        ok.check(&owner(), &candidate, &head(), &head(), None)
            .is_none()
    );
    let mut wrong = channel.clone();
    wrong.creation = Id::fresh();
    assert!(
        ok.check(
            &owner(),
            &candidate,
            &head(),
            &head(),
            Some(CurrentMember {
                channel: &wrong,
                account: &candidate
            })
        )
        .is_none()
    );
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
    reassigned.holding = Id::fresh();
    assert!(
        ok.check(&reassigned, &candidate, &head(), &head(), member)
            .is_none()
    );
    let mut other = head();
    other.channel.creation = Id::fresh();
    assert!(
        ok.check(&owner(), &candidate, &head(), &other, member)
            .is_none()
    );
    let mut recycled = candidate.clone();
    recycled.incarnation = Id::fresh();
    assert!(
        ok.check(
            &owner(),
            &recycled,
            &head(),
            &head(),
            Some(CurrentMember {
                channel: &channel,
                account: &recycled
            })
        )
        .is_none()
    );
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
fn a_verified_closure_carries_only_the_accepted_role_delta_and_binds_the_next_one() {
    use closure::{Before, ClosureProof, Designation, Resolution};
    let k = server();
    let at = origin(&k);
    let signed = |a: &Assignment, h: &Authority, grant: Option<Consent>| {
        let mut closed = event(Standing::Closed, 1);
        closed.account = a.owner.clone();
        let event = Signed::sign(&closed, &key(7)).unwrap();
        let decision = Signed::sign(
            &OwnershipDecision {
                suspension: None,
                issuer: issuer(),
                authority: h.clone(),
                holding: a.holding,
                event: event.digest(),
                grant: grant.as_ref().map(Consent::digest),
                operation: Id::fresh(),
            },
            &key(7),
        )
        .unwrap();
        ClosureProof {
            event,
            decision,
            consent: grant,
        }
    };
    let kim = owner();
    let sam = Assignment {
        owner: person("sam", 2),
        holding: Id::fresh(),
    };
    let staff = |a: &Account, level| Admin {
        key: a.identity.to_vec(),
        address: a.address.clone(),
        level,
    };
    let moderator = staff(&person("rae", 3), Level::Moderator);
    let prior = [staff(&kim.owner, Level::Owner), moderator.clone()];
    let h = head();
    let accepted = consent(Reply::Accept);
    let grant = accepted.digest();
    let proof = signed(&kim, &h, Some(accepted));
    let bytes = serde_json::to_vec(&proof).unwrap();
    let proof: ClosureProof = serde_json::from_slice(&bytes).unwrap();
    assert!(!format!("{proof:?}").contains("example.org"));
    let before = || Before {
        holding: Holding {
            suspension: None,
            assignment: &kim,
            head: &h,
            grant: Some(grant),
        },
        effective: &prior,
        standing: None,
        resolved: true,
        successor: Some(Designation {
            member: CurrentMember {
                channel: &h.channel,
                account: &sam.owner,
            },
            offered: &h,
            accepted: &h,
        }),
    };
    let apply = |p: &ClosureProof, b| p.resolve(b, &at, &at, 101);
    assert!(
        apply(
            &proof,
            Before {
                resolved: false,
                ..before()
            }
        )
        .is_none()
    );
    assert!(
        apply(
            &proof,
            Before {
                successor: None,
                ..before()
            }
        )
        .is_none()
    );
    let mut revoked = before();
    revoked.holding.grant = None;
    assert!(apply(&proof, revoked).is_none());
    // Even a correctly signed host instruction cannot name a substitute.
    let mut forged = proof.clone();
    forged.consent = Some(consent(Reply::Decline));
    assert!(apply(&forged, before()).is_none());
    let declined = consent(Reply::Decline);
    let mut b = before();
    b.holding.grant = Some(declined.digest());
    assert!(apply(&signed(&kim, &h, Some(declined)), b).is_none());
    let mut skipped = proof.clone();
    skipped.event = Signed::sign(&event(Standing::Closed, 2), &key(7)).unwrap();
    assert!(apply(&skipped, before()).is_none());
    let mut instruction = skipped.decision.open(&k.key).unwrap();
    instruction.event = skipped.event.digest();
    skipped.decision = Signed::sign(&instruction, &key(7)).unwrap();
    assert!(apply(&skipped, before()).is_none());
    let prior_hold = event(Standing::Disabled, 1);
    let mut ordered = before();
    ordered.standing = Some(&prior_hold);
    assert!(matches!(
        apply(&skipped, ordered),
        Some(Resolution::Inherit { .. })
    ));
    let Some(Resolution::Inherit {
        head: next,
        effective,
    }) = apply(&proof, before())
    else {
        panic!()
    };
    assert_eq!(effective, [moderator, staff(&sam.owner, Level::Owner)]);
    assert_eq!(next.revision, h.revision + 1);
    assert_eq!(next.transition, Some(proof.decision.digest()));
    assert_eq!((next.roster, next.policy), (h.roster, h.policy));
    let last = signed(&sam, &next, None);
    let follow = |current: &Authority| {
        last.resolve(
            Before {
                holding: Holding {
                    suspension: None,
                    assignment: &sam,
                    head: current,
                    grant: None,
                },
                effective: &effective,
                standing: None,
                resolved: true,
                successor: None,
            },
            &at,
            &at,
            101,
        )
    };
    assert_eq!(follow(&next), Some(Resolution::End));
    let mut missing = next;
    missing.transition = None;
    assert!(follow(&missing).is_none());
    let public = Authority {
        private: false,
        ..h.clone()
    };
    let nominate = |actor: Account, n, change| {
        Signed::sign(
            &OwnerChange {
                actor,
                assignment: kim.clone(),
                authority: public.clone(),
                operation: Id::fresh(),
                change,
            },
            &key(n),
        )
        .unwrap()
    };
    let offer = nominate(
        kim.owner.clone(),
        1,
        Change::SuccessorOffer {
            candidate: sam.owner.clone(),
        },
    );
    let reply = nominate(
        sam.owner.clone(),
        2,
        Change::SuccessorReply {
            offer: offer.digest(),
            answer: Reply::Accept,
        },
    );
    let designation = Consent { offer, reply };
    assert!(
        designation
            .check(&kim, &sam.owner, &public, &public, None)
            .is_none()
    );
    assert_eq!(
        designation.check(
            &kim,
            &sam.owner,
            &public,
            &public,
            Some(CurrentMember {
                channel: &public.channel,
                account: &sam.owner,
            })
        ),
        Some(Accepted::Successor)
    );
    let coowners = [
        staff(&kim.owner, Level::Owner),
        staff(&sam.owner, Level::Owner),
    ];
    let co = signed(&kim, &public, None);
    let result = co.resolve(
        Before {
            holding: Holding {
                suspension: None,
                assignment: &kim,
                head: &public,
                grant: None,
            },
            effective: &coowners,
            standing: None,
            resolved: true,
            successor: None,
        },
        &at,
        &at,
        101,
    );
    assert!(
        matches!(result, Some(Resolution::Inherit{effective,..}) if effective == coowners[1..])
    );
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
        member: Some(CurrentMember {
            channel: &expected.channel,
            account: &candidate,
        }),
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
        Disposition::Wait
    );
    let public = FinalClosure {
        private: false,
        ..final_event
    };
    assert_eq!(
        on_closure(&public, &admins, true, Successor::None),
        Disposition::Continue(admins[1..].to_vec())
    );
}

#[test]
fn suspension_is_checked_at_final_closure_against_the_closing_private_owner() {
    let k = server();
    let at = origin(&k);
    let hold = event(Standing::Suspended { until: Some(105) }, 1);
    let disable = event(Standing::Disabled, 2);
    let released = event(Standing::Resumed { hold: hold.event }, 2);
    let mut last = event(Standing::Closed, 3);
    let grant = consent(Reply::Accept).digest();
    let check = |last: &AccountStanding,
                 previous: &AccountStanding,
                 active: Option<&AccountStanding>,
                 suspension: Option<Id>,
                 private: bool| {
        let authority = Authority { private, ..head() };
        let signed = Signed::sign(last, &key(7)).unwrap();
        let decision = OwnershipDecision {
            authority: authority.clone(),
            holding: owner().holding,
            issuer: last.issuer.clone(),
            event: signed.digest(),
            suspension,
            grant: suspension.is_none().then_some(grant),
            operation: Id::fresh(),
        };
        let current = Holding {
            assignment: &owner(),
            head: &authority,
            grant: Some(grant),
            suspension: active,
        };
        Signed::sign(&decision, &key(7)).unwrap().final_closure(
            &at,
            &signed,
            &at,
            Some(previous),
            &current,
            110,
        )
    };
    let active = Some(hold.event);
    let end = check(&last, &disable, Some(&hold), active, true).unwrap();
    let roster = [Admin {
        address: owner().owner.address,
        key: owner().owner.identity.to_vec(),
        level: Level::Owner,
    }];
    assert_eq!(
        on_closure(&end, &roster, true, Successor::Unknown),
        Disposition::Delete
    );
    assert!(check(&last, &disable, Some(&hold), None, true).is_none());
    assert!(check(&last, &disable, Some(&hold), Some(Id::fresh()), true).is_none());
    assert!(check(&last, &disable, Some(&disable), Some(disable.event), true).is_none());
    assert!(check(&last, &released, Some(&hold), active, true).is_none());
    assert!(!check(&last, &released, None, None, true).unwrap().suspended);
    assert!(
        !check(&last, &disable, Some(&hold), None, false)
            .unwrap()
            .suspended
    );
    last.issuer.at = 105;
    assert!(check(&last, &disable, Some(&hold), active, true).is_none());
    assert!(!check(&last, &disable, None, None, true).unwrap().suspended);
}

#[test]
fn status_is_scoped_ordered_and_terminal() {
    let k = server();
    let at = origin(&k);
    let account = owner().owner;
    let disabled = event(Standing::Disabled, 1);
    let signed = Signed::sign(&disabled, &key(7)).unwrap();
    assert_eq!(
        signed.advance(&at, &account, None, None, 100),
        Progress::Next(disabled.clone())
    );
    assert_eq!(
        signed.advance(&at, &account, Some(&disabled), None, 102),
        Progress::Duplicate
    );
    // A server clock a little ahead of the device's is accepted; one far
    // ahead is not.
    assert_eq!(
        signed.advance(&at, &account, None, None, 99),
        Progress::Next(disabled.clone())
    );
    assert_eq!(
        signed.advance(
            &at,
            &account,
            None,
            None,
            100 - crate::CLOCK_SKEW_SECONDS - 1
        ),
        Progress::Reject
    );
    let foreign = Origin {
        domain: "example.net",
        ..origin(&k)
    };
    assert_eq!(
        signed.advance(&foreign, &account, None, None, 101),
        Progress::Reject
    );
    let mut replacement = k.clone();
    replacement.generation += 1;
    let spoof = Origin {
        generation: at.generation,
        ..replacement.origin(at.domain)
    };
    assert_eq!(
        signed.advance(&spoof, &account, None, None, 101),
        Progress::Reject
    );
    replacement.generation = k.generation;
    replacement.since = 101;
    let early = Origin {
        since: 0,
        ..replacement.origin(at.domain)
    };
    assert_eq!(
        signed.advance(&early, &account, None, None, 101),
        Progress::Reject
    );
    assert_eq!(
        signed.advance(&k.origin(at.domain), &account, None, None, 101),
        Progress::Next(disabled.clone())
    );
    let late = Origin {
        since: 101,
        ..origin(&k)
    };
    assert_eq!(
        signed.advance(&late, &account, None, None, 101),
        Progress::Reject
    );
    let resumed = event(
        Standing::Resumed {
            hold: disabled.event,
        },
        2,
    );
    let signed = Signed::sign(&resumed, &key(7)).unwrap();
    assert_eq!(
        signed.advance(&at, &account, None, None, 101),
        Progress::Missing(1)
    );
    assert_eq!(
        signed.advance(
            &at,
            &account,
            Some(&event(Standing::Disabled, 1)),
            Some(&disabled),
            101
        ),
        Progress::Reject
    );
    assert_eq!(
        signed.advance(&at, &account, Some(&disabled), Some(&disabled), 101),
        Progress::Next(resumed)
    );
    assert_eq!(
        signed.advance(
            &at,
            &account,
            Some(&event(Standing::Closed, 1)),
            Some(&disabled),
            101
        ),
        Progress::Reject
    );
}

#[test]
fn releasing_an_earlier_suspension_while_disabled_checks_both_events() {
    let k = server();
    let home = origin(&k);
    let who = owner().owner;
    let first = event(Standing::Suspended { until: Some(160) }, 1);
    let second = event(Standing::Disabled, 2);
    let resume = event(Standing::Resumed { hold: first.event }, 3);
    let signed = Signed::sign(&resume, &key(7)).unwrap();
    assert_eq!(
        signed.advance(&home, &who, Some(&second), Some(&first), 101),
        Progress::Next(resume.clone())
    );
    assert_eq!(
        signed.advance(&home, &who, Some(&first), Some(&first), 101),
        Progress::Missing(2)
    );
    assert_eq!(
        signed.advance(&home, &who, Some(&second), Some(&second), 101),
        Progress::Reject
    );
    assert_eq!(
        signed.advance(&home, &who, Some(&second), None, 101),
        Progress::Reject
    );
    let mut reused = first.clone();
    reused.account.incarnation = Id::fresh();
    assert_eq!(
        signed.advance(&home, &who, Some(&second), Some(&reused), 101),
        Progress::Reject
    );
    let release = event(Standing::Resumed { hold: second.event }, 4);
    let release = Signed::sign(&release, &key(7)).unwrap();
    assert!(matches!(
        release.advance(&home, &who, Some(&resume), Some(&second), 101),
        Progress::Next(_)
    ));
    let repeated = event(Standing::Resumed { hold: first.event }, 4);
    assert_eq!(
        Signed::sign(&repeated, &key(7))
            .unwrap()
            .advance(&home, &who, Some(&resume), None, 101),
        Progress::Reject
    );
}

#[test]
fn only_the_destination_can_receipt_the_exact_event() {
    use super::settlement::*;
    let sender = server();
    let remote_key = key(9).verifying_key().to_bytes();
    let receiver = ServerKey {
        id: key_id(&remote_key),
        key: remote_key.to_vec(),
        generation: 3,
        since: 10,
        expires: 500,
    };
    let from = origin(&sender);
    let to = Origin {
        domain: "example.net",
        key: &receiver,
        since: 10,
        generation: 3,
    };
    let mut req = Delivery {
        issuer: issuer(),
        purpose: Purpose::Case,
        destination: to.domain.into(),
        id: Id::fresh(),
        body: Delivery::body(b"reviewed"),
    };
    let signed = Signed::sign(&req, &key(7)).unwrap();
    assert!(
        signed
            .received(&from, to.domain, Purpose::Case, b"reviewed", 100)
            .is_some()
    );
    assert!(
        signed
            .received(&from, to.domain, Purpose::Withdrawal, b"reviewed", 100)
            .is_none()
    );
    assert!(
        signed
            .received(&from, to.domain, Purpose::Case, b"edited", 100)
            .is_none()
    );
    assert!(
        signed
            .received(&from, "hermod.test", Purpose::Case, b"reviewed", 100)
            .is_none()
    );
    let mut answer = ControlReceipt {
        issuer: Issuance {
            at: 102,
            key: receiver.id.clone(),
            generation: 3,
            domain: to.domain.into(),
        },
        id: req.id,
        destination: from.domain.into(),
        request: signed.digest(),
        result: Receipt::Stored,
    };
    let receipt = Signed::sign(&answer, &key(9)).unwrap();
    assert_eq!(
        receipt.acknowledges(&to, &from, &signed, 103),
        Some(Receipt::Stored)
    );
    assert_eq!(receipt.acknowledges(&from, &to, &signed, 103), None);
    req.body = Delivery::body(b"different");
    assert_eq!(
        receipt.acknowledges(&to, &from, &Signed::sign(&req, &key(7)).unwrap(), 103),
        None
    );
    answer.result = Receipt::Conflict { revision: 2 };
    assert_eq!(
        Signed::sign(&answer, &key(9))
            .unwrap()
            .acknowledges(&to, &from, &signed, 103),
        None
    );
}

#[test]
fn deletion_is_fenced_by_the_complete_settled_index_and_fresh_step_up() {
    use super::settlement::*;
    let challenge = Id::fresh();
    let mut row = OwnedChannel {
        holding: owner().holding,
        channel: head().channel,
        revision: 5,
        public_name: None,
        other_owners: vec![],
        state: AssignmentState::Settled {
            receipt: Digest([7; 32]),
        },
    };
    let make = |r: &OwnedChannel, done| {
        AccountDeletionPlan::from_index(
            owner().owner,
            Id([4; 16]),
            12,
            done,
            std::slice::from_ref(r),
        )
        .unwrap()
    };
    let current = make(&row, true);
    let request = Id::fresh();
    let confirm = |reviewed| {
        Signed::sign(
            &DeleteAccount {
                reviewed,
                request,
                challenge,
                confirmed: true,
            },
            &key(1),
        )
        .unwrap()
    };
    let signed = confirm(current.clone());
    let mut changed = row.clone();
    changed.channel.creation = Id::fresh();
    assert_ne!(make(&changed, true).snapshot, current.snapshot);
    changed = row.clone();
    changed.channel.origin_hash[0] ^= 1;
    assert_ne!(make(&changed, true).snapshot, current.snapshot);
    assert_eq!(
        signed.confirmed(&current, challenge, std::slice::from_ref(&row)),
        Some(request)
    );
    assert_eq!(
        signed.confirmed(&current, Id::fresh(), std::slice::from_ref(&row)),
        None
    );
    assert_eq!(signed.confirmed(&current, challenge, &[]), None);
    let unknown = make(&row, false);
    assert_eq!(
        confirm(unknown.clone()).confirmed(&unknown, challenge, std::slice::from_ref(&row)),
        None
    );
    for state in [
        AssignmentState::Pending,
        AssignmentState::Active,
        AssignmentState::AwaitingConsent,
        AssignmentState::Unknown,
        AssignmentState::Disputed,
    ] {
        row.state = state;
        let next = make(&row, true);
        assert_eq!(
            signed.confirmed(&next, challenge, std::slice::from_ref(&row)),
            None
        );
        assert_eq!(
            confirm(next.clone()).confirmed(&next, challenge, std::slice::from_ref(&row)),
            None
        );
    }
    let query = OwnedChannels {
        plan: current.plan,
        snapshot: current.snapshot,
        offset: 0,
    };
    let mut page = OwnedPage {
        query: query.clone(),
        rows: vec![row],
        total: 2,
    };
    assert_eq!(page.next(&query, "example.org").unwrap().unwrap().offset, 1);
    page.query.snapshot = Digest([0; 32]);
    assert!(page.next(&query, "example.org").is_err());
}

#[test]
fn even_a_willing_pair_cannot_edit_rules_or_staff_during_a_handover() {
    use super::transfer::{Carried, ContinueRoster, Current, TransferComplete};
    use crate::moderation::{Policy, Roster};
    use ed25519_dalek::Signer;

    let kim = owner();
    let sam = person("sam", 2);
    let admin = |a: &Account| Admin {
        address: a.address.clone(),
        key: a.identity.to_vec(),
        level: Level::Owner,
    };
    let roster = |by: u8, r: Roster| {
        let roster = serde_json::to_vec(&r).unwrap();
        SignedRoster {
            signature: key(by)
                .sign(&SignedRoster::signed_message(&roster))
                .to_bytes()
                .to_vec(),
            roster,
            by: key(by).verifying_key().to_bytes().to_vec(),
        }
    };
    let rules = |by: u8, r: Policy| {
        let policy = serde_json::to_vec(&r).unwrap();
        SignedPolicy {
            signature: key(by)
                .sign(&SignedPolicy::signed_message(&policy))
                .to_bytes()
                .to_vec(),
            policy,
            by: key(by).verifying_key().to_bytes().to_vec(),
        }
    };
    let room = crate::to_b64(&[7; 32]);
    let effective = vec![admin(&kim.owner)];
    let old = roster(
        1,
        Roster {
            origin: room.clone(),
            index: 1,
            prev: crate::moderation::first_link(&room).to_vec(),
            admins: effective.clone(),
        },
    );
    let original = Policy {
        room: room.clone(),
        roster: 1,
        version: 12,
        banned: vec!["ana@example.org".into()],
        ..Policy::default()
    };
    let old_rules = rules(1, original.clone());
    let mut head = head();
    head.roster = Digest(old.hash());
    head.policy = Some(rules_hash(&old_rules));
    let current = Current {
        authority: &head,
        room: &room,
        roster: &old,
        policy: Some(&old_rules),
        effective: &effective,
        assignment: &kim,
    };
    let sign = |who: u8, actor: &Account, a: &Assignment, h: &Authority, change: Change| {
        Signed::sign(
            &OwnerChange {
                authority: h.clone(),
                assignment: a.clone(),
                actor: actor.clone(),
                operation: Id::fresh(),
                change,
            },
            &key(who),
        )
        .unwrap()
    };
    let new = Roster {
        origin: room.clone(),
        index: 2,
        prev: old.hash().to_vec(),
        admins: vec![admin(&sam)],
    };
    let carried = Policy {
        roster: 2,
        ..original
    };
    {
        use crate::identity::{Continuation, Mode, Renewal};
        let (operation, proof) = changed_keys(Mode::Linked);
        let incoming = Account {
            identity: proof.next,
            ..kim.owner.clone()
        };
        let mut rotated = new.clone();
        rotated.admins = vec![admin(&incoming)];
        for field in 0..7 {
            let mut r = rotated.clone();
            let mut p = carried.clone();
            match field {
                1 => r.admins.push(admin(&sam)),
                2 => p.banned.clear(),
                3 => p.version += 1,
                4 => r.prev[0] ^= 1,
                _ => (),
            }
            let next = Carried {
                roster: roster(1, r),
                rules: Some(rules(4, p)),
            };
            let mut binding = Renewal {
                consent: proof.consent.digest(),
                authority: head.clone(),
                holding: kim.holding,
                roster: Digest(next.roster.hash()),
                rules: next.rules.as_ref().map(rules_hash),
            };
            if field == 5 {
                binding.holding = Id::fresh();
            }
            if field == 6 {
                binding.authority.revision += 1;
            }
            let renewal = Continuation {
                approval: Signed::sign(&binding, &key(1)).unwrap(),
                next,
            };
            assert_eq!(current.renews(&proof, operation, &renewal), field == 0);
            assert!(!current.renews(&proof, Id::fresh(), &renewal));
        }
    }
    for change in 0..6 {
        let mut next = new.clone();
        let mut r = carried.clone();
        match change {
            1 => r.banned.clear(),
            2 => next.admins.push(admin(&kim.owner)),
            3 => next.admins.push(admin(&person("ana", 3))),
            4 => next.prev[0] ^= 1,
            _ => {}
        }
        let next = Carried {
            roster: roster(1, next),
            rules: Some(rules(2, r)),
        };
        let offer = sign(
            1,
            &kim.owner,
            &kim,
            &head,
            Change::HandoverOffer {
                candidate: sam.clone(),
                next_roster: next.roster.clone(),
            },
        );
        let reply = sign(
            2,
            &sam,
            &kim,
            &head,
            Change::HandoverReply {
                offer: offer.digest(),
                answer: if change == 5 {
                    Reply::Decline
                } else {
                    Reply::Accept
                },
                carried_rules: next.rules.as_ref().map(rules_hash),
            },
        );
        let done = TransferComplete {
            consent: Consent { offer, reply },
            next,
        };
        assert!(!done.valid(&current, &head, &sam, None));
        if change == 0 {
            let signed = done.consent.offer.open(&kim.owner.identity).unwrap();
            let Change::HandoverOffer { next_roster, .. } = signed.change else {
                panic!("expected a handover");
            };
            assert_eq!(next_roster, done.next.roster);
            let public = Authority {
                private: false,
                ..head.clone()
            };
            let offer = sign(
                1,
                &kim.owner,
                &kim,
                &public,
                Change::HandoverOffer {
                    candidate: sam.clone(),
                    next_roster,
                },
            );
            let reply = sign(
                2,
                &sam,
                &kim,
                &public,
                Change::HandoverReply {
                    offer: offer.digest(),
                    answer: Reply::Accept,
                    carried_rules: done.next.rules.as_ref().map(rules_hash),
                },
            );
            let consent = Consent { offer, reply };
            assert!(consent.check(&kim, &sam, &public, &public, None).is_none());
            assert!(
                consent
                    .check(
                        &kim,
                        &sam,
                        &public,
                        &public,
                        Some(CurrentMember {
                            account: &sam,
                            channel: &public.channel,
                        })
                    )
                    .is_some()
            );
        }
        assert_eq!(
            done.valid(
                &current,
                &head,
                &sam,
                Some(CurrentMember {
                    channel: &head.channel,
                    account: &sam
                })
            ),
            change == 0,
            "change {change}"
        );
    }

    // A promotion keeps all current Owners, and the new one signs
    // both the exact offer and any rules carried to the new index.
    let public = Authority {
        private: false,
        ..head.clone()
    };
    let public_current = Current {
        authority: &public,
        ..current
    };
    for change in 0..5 {
        let mut promoted = new.clone();
        if change != 1 {
            promoted.admins.push(admin(&kim.owner));
        }
        if change == 2 {
            promoted.admins.push(admin(&person("ana", 3)));
        }
        let next = Carried {
            roster: roster(1, promoted),
            rules: Some(rules(2, carried.clone())),
        };
        let offer = sign(
            1,
            &kim.owner,
            &kim,
            &public,
            Change::PromoteOwner {
                candidate: sam.clone(),
                next_roster: next.roster.clone(),
            },
        );
        let reply = sign(
            2,
            &sam,
            &kim,
            &public,
            Change::AcceptPromotion {
                offer: offer.digest(),
                answer: if change == 3 {
                    Reply::Decline
                } else {
                    Reply::Accept
                },
                carried_rules: next.rules.as_ref().map(rules_hash).filter(|_| change != 4),
            },
        );
        let done = TransferComplete {
            consent: Consent { offer, reply },
            next,
        };
        assert_eq!(
            done.valid(&public_current, &public, &sam, None),
            change == 0
        );
        assert!(!done.valid(&current, &head, &sam, None));
    }
    let incoming = Assignment {
        owner: sam.clone(),
        holding: Id::fresh(),
    };
    let mut source = public;
    source.channel.origin_hash = crate::moderation::first_link(&room);
    let mut state = crate::moderation::ChannelState::start_with(
        &room,
        old.clone(),
        Some(old_rules.clone()),
        false,
    )
    .unwrap();
    let offer = sign(
        1,
        &kim.owner,
        &kim,
        &source,
        Change::SuccessorOffer {
            candidate: sam.clone(),
        },
    );
    let reply = sign(
        2,
        &sam,
        &kim,
        &source,
        Change::SuccessorReply {
            offer: offer.digest(),
            answer: Reply::Accept,
        },
    );
    let grant = Consent { offer, reply };
    let active = Some(grant.digest());
    let event = Signed::sign(&event(Standing::Closed, 1), &key(7)).unwrap();
    let decision = Signed::sign(
        &OwnershipDecision {
            suspension: None,
            issuer: issuer(),
            authority: source.clone(),
            holding: kim.holding,
            event: event.digest(),
            grant: active,
            operation: Id::fresh(),
        },
        &key(7),
    )
    .unwrap();
    let proof = closure::ClosureProof {
        event,
        decision,
        consent: Some(grant),
    };
    let before = || closure::Before {
        holding: Holding {
            suspension: None,
            assignment: &kim,
            head: &source,
            grant: active,
        },
        effective: &effective,
        standing: None,
        resolved: true,
        successor: Some(closure::Designation {
            member: CurrentMember {
                account: &sam,
                channel: &source.channel,
            },
            offered: &source,
            accepted: &source,
        }),
    };
    let k = server();
    let at = origin(&k);
    let Some(closure::Resolution::Inherit { head: after, .. }) =
        state.apply_closure(&room, &proof, before(), &at, &at, 101)
    else {
        panic!()
    };
    assert_eq!(state.rosters.as_slice(), std::slice::from_ref(&old));
    assert_eq!(state.policy.as_ref(), Some(&old_rules));
    assert_eq!(state.admins(None).unwrap().roster.admins, new.admins);
    assert!(
        !state
            .rules_for(&room, None)
            .unwrap()
            .allows("ana@example.org")
    );
    assert!(!state.extend(roster(1, new.clone())));
    assert!(
        state
            .apply_closure(&room, &proof, before(), &at, &at, 101)
            .is_none()
    );
    let mut unverified: crate::moderation::ChannelState =
        serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    assert_eq!(
        unverified.inheritance.as_ref().unwrap().digest(),
        proof.decision.digest()
    );
    assert!(unverified.admins(None).is_none());
    assert!(unverified.rules_for(&room, None).is_none());
    assert!(!unverified.extend(roster(1, new.clone())));
    let mut tampered = state.clone();
    tampered.policy = None;
    assert!(tampered.admins(None).is_none());
    let next = Carried {
        roster: roster(2, new.clone()),
        rules: Some(rules(2, carried)),
    };
    let authority = sign(
        2,
        &sam,
        &incoming,
        &after,
        Change::ContinueRoster {
            next_roster: Digest(next.roster.hash()),
            carried_rules: next.rules.as_ref().map(rules_hash),
        },
    );
    let link = ContinueRoster { authority, next };
    let now = Current {
        authority: &after,
        effective: &new.admins,
        assignment: &incoming,
        ..current
    };
    assert!(link.valid(&now));
    assert!(
        unverified
            .continued(&room, &after, &incoming, &link)
            .is_none()
    );
    let continued = state.continued(&room, &after, &incoming, &link).unwrap();
    assert!(continued.inheritance.is_none());
    assert_eq!(continued.admins(None).unwrap().roster, new);
    assert!(
        !continued
            .rules_for(&room, None)
            .unwrap()
            .allows("ana@example.org")
    );
    let mut changed = after.clone();
    changed.transition = Some(Digest([2; 32]));
    assert!(state.continued(&room, &changed, &incoming, &link).is_none());
    assert!(!link.valid(&Current {
        authority: &changed,
        ..now
    }));
}

#[test]
fn an_owner_can_leave_only_the_exact_survivors_and_never_delete_their_channel() {
    use crate::moderation::{ChannelState, NextRoster, first_link};
    use ed25519_dalek::Signer;
    let room = crate::to_b64(&[7; 32]);
    let kim = owner();
    let sam = person("sam", 2);
    let ana = person("ana", 3);
    let admin = |a: &Account| Admin {
        address: a.address.clone(),
        level: Level::Owner,
        key: a.identity.to_vec(),
    };
    let mut moderator = admin(&person("bo", 4));
    moderator.level = Level::Moderator;
    moderator.address = "bo@hermod.test".into();
    let start = |admins| {
        let roster = serde_json::to_vec(&NextRoster::first(&room).roster(admins)).unwrap();
        let signed = SignedRoster {
            signature: key(1)
                .sign(&SignedRoster::signed_message(&roster))
                .to_bytes()
                .to_vec(),
            roster,
            by: kim.owner.identity.to_vec(),
        };
        let mut h = head();
        h.private = false;
        h.policy = None;
        h.channel.origin_hash = first_link(&room);
        h.roster = Digest(signed.hash());
        (ChannelState::start(&room, signed).unwrap(), h)
    };
    let sign = |h: &Authority, change| {
        Signed::sign(
            &OwnerChange {
                authority: h.clone(),
                actor: kim.owner.clone(),
                assignment: kim.clone(),
                operation: Id::fresh(),
                change,
            },
            &key(1),
        )
        .unwrap()
    };
    let (mut state, h) = start(vec![
        admin(&kim.owner),
        admin(&sam),
        moderator.clone(),
        admin(&ana),
    ]);
    let end = |h: &Authority, confirmed| {
        sign(
            h,
            Change::DeleteChannel {
                confirmed,
                scope: leave::Deletion::Everyone,
            },
        )
    };
    assert!(!state.can_end_channel(&room, &h, &kim, &end(&h, true), None));
    let survivors = vec![sam.clone(), ana.clone()];
    let leave = |remaining| sign(&h, Change::LeaveWithOwners { remaining });
    for wrong in [
        vec![],
        vec![sam.clone()],
        vec![sam.clone(), person("bo", 4)],
        vec![sam.clone(), sam.clone()],
    ] {
        assert!(
            state
                .leave_with_owners(&room, &h, &kim, &survivors, &leave(wrong))
                .is_none()
        );
    }
    let proof = leave(survivors.clone());
    let mut replaced = survivors.clone();
    replaced[0].incarnation = Id::fresh();
    assert!(
        state
            .leave_with_owners(&room, &h, &kim, &replaced, &proof)
            .is_none()
    );
    let previous = state.clone();
    let next = state
        .leave_with_owners(&room, &h, &kim, &survivors, &proof)
        .unwrap();
    assert_eq!(next.transition, Some(proof.digest()));
    assert_eq!(state.rosters, previous.rosters);
    assert_eq!(
        state.admins(None).unwrap().roster.admins,
        [admin(&sam), moderator, admin(&ana)]
    );
    assert!(
        state
            .leave_with_owners(&room, &h, &kim, &survivors, &proof)
            .is_none()
    );
    let (state, h) = start(vec![admin(&kim.owner)]);
    assert!(state.can_end_channel(&room, &h, &kim, &end(&h, true), None));
    assert!(!state.can_end_channel(&room, &h, &kim, &end(&h, false), None));
    let mut stale = h.clone();
    stale.revision += 1;
    assert!(!state.can_end_channel(&room, &stale, &kim, &end(&h, true), None));
}

#[test]
fn two_devices_do_not_make_a_second_account_or_a_successor() {
    use super::leave::*;
    use crate::{
        binding::{Admission, Group},
        proposed::Position,
    };
    let authority = head();
    let room = crate::keys::room_id(&[1; 32]);
    let group = Group {
        group: [room.as_bytes(), b"\0", &[4; 16]].concat(),
        room,
        generation: 1,
    };
    let viewer = Admission {
        group: group.clone(),
        account: owner().owner,
        leaf: 1,
        admitted: Some(1),
        device: "phone_01".into(),
        device_key: [1; 32],
        membership_key: [2; 32],
    };
    let mut tablet = Admission {
        leaf: 2,
        device: "tablet_2".into(),
        device_key: [3; 32],
        membership_key: [4; 32],
        ..viewer.clone()
    };
    let at = Position {
        group,
        epoch: 7,
        revision: 3,
        control_revision: authority.revision,
    };
    let mut observed = Observation {
        position: at.clone(),
        viewer: viewer.clone(),
        version: 1,
        checked_at: 100,
        leaves: 2,
        accounts: 1,
        agreement: Agreement::Current,
    };
    let tree = [viewer.clone(), tablet.clone()];
    assert!(observed.matches(&at, &viewer, &tree, 100));
    assert!(observed.last(&viewer.account, &authority));
    let limited = Deletion::Last {
        observed: Box::new(observed.clone()),
    };
    assert!(limited.allows(Some(&observed)));
    assert!(!limited.allows(None));
    // Checked by a server clock a little ahead of the viewer's: fresh.
    assert!(observed.matches(&at, &viewer, &tree, 99));
    assert!(!observed.matches(&at, &viewer, &tree, 100 - crate::CLOCK_SKEW_SECONDS - 1));
    assert!(!observed.matches(&at, &viewer, &tree, 100 + FRESH_SECONDS));
    assert!(!observed.matches(&at, &tablet, &tree, 100));
    let mut info = LeaveInfo {
        observed: observed.clone(),
        offset: 0,
        more: false,
        candidates: vec![tablet.account.clone()],
    };
    assert!(!info.valid_page(&authority, true, &tree, None));
    observed.version += 1;
    assert!(!limited.allows(Some(&observed)));
    for state in [Agreement::Disputed, Agreement::Pending] {
        observed.agreement = state;
        assert!(!observed.last(&viewer.account, &authority));
    }
    tablet.account = person("bo", 2);
    let tree = [viewer.clone(), tablet.clone()];
    assert!(!info.observed.matches(&at, &viewer, &tree, 100));
    info.observed.accounts = 2;
    info.candidates = vec![tablet.account];
    assert!(info.observed.matches(&at, &viewer, &tree, 100));
    assert!(!info.observed.last(&viewer.account, &authority));
    assert!(info.valid_page(&authority, true, &tree, None));
    assert!(!info.valid_page(&authority, false, &tree, None));
    info.candidates[0].address = "bo@example.net".into();
    assert!(!info.valid_page(&authority, true, &tree, None));
}

#[test]
fn owners_are_local_even_when_moderators_are_remote() {
    let mut foreign = person("sam", 2);
    foreign.address = "sam@hermod.test".into();
    let mut admins = vec![
        Admin {
            key: owner().owner.identity.to_vec(),
            address: owner().owner.address,
            level: Level::Owner,
        },
        Admin {
            key: foreign.identity.to_vec(),
            address: foreign.address.clone(),
            level: Level::Moderator,
        },
    ];
    assert!(valid_owners(&admins, "example.org", true));
    admins[1].level = Level::Owner;
    for private in [false, true] {
        assert!(!valid_owners(&admins, "example.org", private));
        let h = Authority { private, ..head() };
        assert!(!h.eligible(
            &foreign,
            Some(CurrentMember {
                channel: &h.channel,
                account: &foreign
            })
        ));
        for change in [
            Change::HandoverOffer {
                candidate: foreign.clone(),
                next_roster: SignedRoster {
                    roster: Vec::new(),
                    by: Vec::new(),
                    signature: Vec::new(),
                },
            },
            Change::SuccessorOffer {
                candidate: foreign.clone(),
            },
            Change::PromoteOwner {
                candidate: foreign.clone(),
                next_roster: SignedRoster {
                    roster: Vec::new(),
                    by: Vec::new(),
                    signature: Vec::new(),
                },
            },
        ] {
            let op = OwnerChange {
                authority: h.clone(),
                assignment: owner(),
                actor: owner().owner,
                operation: Id::fresh(),
                change,
            };
            assert!(
                Signed::sign(&op, &key(1))
                    .unwrap()
                    .decision(&owner().owner, &h, &owner())
                    .is_none()
            );
        }
    }
    admins[1].address = person("sam", 2).address;
    assert!(valid_owners(&admins, "example.org", false));
    assert!(!valid_owners(&admins, "example.org", true));
    assert!(!valid_owners(&[], "example.org", true));
}

#[test]
fn an_issuance_a_little_ahead_of_the_device_clock_is_accepted() {
    // Servers stamp whole seconds, and a synchronized server clock can be
    // a fraction of a second ahead of the device's.
    let k = server();
    let o = origin(&k);
    let i = issuer();
    assert!(o.issued(&i, i.at));
    assert!(o.issued(&i, i.at - 1));
    assert!(o.issued(&i, i.at - crate::CLOCK_SKEW_SECONDS));
    // Far ahead of the device's clock is still refused.
    assert!(!o.issued(&i, i.at - crate::CLOCK_SKEW_SECONDS - 1));
}
