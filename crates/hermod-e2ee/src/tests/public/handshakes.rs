use super::*;
use crate::{
    RoomKey,
    handshake::{Connection as Link, Replay},
};
use hermod_proto::{
    binding::{Binding, Pending},
    keys::DeviceEntry,
    proposed::ReplayEvidence,
    record::Digest,
    restart::{
        Restarted,
        handshake::{Delivery, Handshake},
    },
    wire::{Event, Request},
};

fn session(kim: &mut Device, hub: &Hub) -> Binding {
    let who = &hub.roster[0];
    let slot = kim.retained(who).unwrap();
    let list = kim.secret().unwrap().sign_device_list(
        &who.account.address,
        1,
        vec![DeviceEntry {
            device: kim.id.clone(),
            key: kim.device_key(),
        }],
    );
    let pending = Pending::issue(
        "example.org".into(),
        "example.org".into(),
        who.account.clone(),
        hub.at.group.room.clone(),
        Id::fresh(),
        kim.now(),
    )
    .unwrap();
    slot.proof(kim, "example.org", pending.challenge(), &list)
        .unwrap()
        .binding
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_snapshot_bridges_two_missing_changes_but_never_a_substitution()
-> anyhow::Result<()> {
    let mut people = Accounts::default();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("prior.db");
    let mut kim = people.open(Some(&path), "kim@example.org").await;
    let mut bo = people.device("bo@example.org").await;
    let room = RoomKey::random();
    let mut hub = Hub::create_in(&mut kim, &room).await;
    kim.close().await?;
    let mut kim = people.open(Some(&path), "kim@example.org").await;
    assert!(!kim.is_ready(&room.id()));
    let own = kim.checkpoint(&room.id())?.unwrap();
    assert_eq!(own.own(), &hub.roster[0]);
    assert_eq!(own.base().at, &hub.at);
    assert_eq!(
        own.base().previous.unwrap().0,
        &hub.head.as_ref().unwrap().0
    );
    let binding = session(&mut kim, &hub);
    let old = hub.head.clone().unwrap();
    let at = hub.at.clone();
    let occupied = hub.roster.clone();
    let tree = hub.tree.clone();
    let info = hub.info.clone();
    let (server, key, state) = announcement(&hub.base());
    let keys = &[key];
    let enrollment = bo.enroll(&account(&bo), &hub.at.group)?;
    let join = hub.join_in(&room, &mut bo, &enrollment, b"test admission")?;
    hub.accept(&mut bo, &join, None);
    let (issuer, current, clear) = announcement(&hub.base());
    bo.synchronize(
        &hub.base(),
        &origin(&current),
        &Signed::sign(&clear, &issuer).unwrap(),
        |_, _| false,
    )?;
    let renew = bo.renew_group(&room, &hub.base(), join.actor())?;
    hub.accept(&mut bo, &renew, None);
    let last = renew.head().digest();
    let mut attempt = hub.base().attempt(Operation::StartOver);
    attempt.group = kim.fresh_group(&RoomKey::random(), 2)?;
    attempt.base = 0;
    let receipt = Signed::sign(
        &Restarted {
            issuer: state.issuer,
            channel: hub.channel.clone(),
            previous: last,
            accepted: Digest([1; 32]),
            next: Digest([2; 32]),
            approval: None,
            attempt,
        },
        &server,
    )
    .unwrap();
    let prior = Base {
        channel: &hub.channel,
        at: &at,
        occupied: &occupied,
        installed: Some(&hub.key),
        previous: Some((&old.0, &old.1)),
    };
    let mut replay = kim.replay_retired(&room, &receipt, keys)?;
    assert_eq!(replay.base().previous.unwrap().0, &old.0);
    let begin = || {
        Replay::begin(
            &room,
            &prior,
            Snapshot {
                info: &info,
                tree: &tree,
            },
            &receipt,
            keys,
            kim.now(),
        )
    };
    let peer = room.handshake_recipient(&kim, last)?;
    let seal = |draft: &Draft, before: Digest| {
        let item = Handshake {
            head: draft.head().clone(),
            evidence: ReplayEvidence {
                actor: draft.actor().clone(),
                installed: Some(hub.key.clone()),
                successor: None,
                proposals: vec![],
                rosters: vec![],
            },
            commit: draft.object(Object::Commit).unwrap().to_vec(),
            sealed_join: draft.object(Object::SealedJoin).map(<[u8]>::to_vec),
        };
        hermod_mls::handshake::retain(
            &peer,
            &hub.channel,
            &hub.at.group,
            receipt.digest(),
            before,
            &item,
        )
    };
    let first = seal(&join, old.0.digest())?;
    let second = seal(&renew, join.head().digest())?;
    assert!(seal(&renew, old.0.digest()).is_err());
    let request = |replay: &Replay, bytes: &[u8]| -> anyhow::Result<_> {
        let pending = replay.request(&kim, &binding)?;
        let Request::RetiredHandshake { request } = pending.request() else {
            unreachable!()
        };
        let mut wrong = binding.clone();
        wrong.challenge.nonce = Id::fresh();
        assert!(hermod_mls::handshake::deliver(&request, &wrong, kim.now(), bytes).is_err());
        let ciphertext = hermod_mls::handshake::deliver(&request, &binding, kim.now(), bytes)?;
        let delivery = Signed::sign(&Delivery::new(&request, &ciphertext), &server).unwrap();
        Ok((
            pending,
            Event::RetiredHandshake {
                delivery,
                ciphertext,
            },
        ))
    };
    let connection = || Link {
        device: &kim,
        binding: &binding,
        keys,
        room: &room,
    };
    let (pending, swapped) = request(&begin()?, &second)?;
    assert!(
        begin()?
            .receive(connection(), pending, &swapped, |_, _, _| true)
            .is_err()
    );
    let (pending, mut changed) = request(&begin()?, &first)?;
    if let Event::RetiredHandshake { ciphertext, .. } = &mut changed {
        ciphertext[0] ^= 1;
    }
    assert!(
        begin()?
            .receive(connection(), pending, &changed, |_, _, _| true)
            .is_err()
    );
    for (sealed, draft) in [(&first, &join), (&second, &renew)] {
        assert!(!replay.complete());
        let mut checked = false;
        while !checked {
            let (pending, reply) = request(&replay, sealed)?;
            replay = replay.receive(connection(), pending, &reply, |_, ev, proof| {
                checked = true;
                assert_eq!(ev.actor, *draft.actor());
                if ev.actor == *join.actor() && draft.attempt().operation == Operation::Join {
                    assert_eq!(proof, hub.last_join.as_ref());
                } else {
                    assert!(proof.is_none());
                }
                true
            })?;
        }
    }
    assert!(replay.complete());
    assert_eq!(replay.base().previous.unwrap().0, renew.head());
    assert_eq!(replay.base().occupied, hub.roster);
    assert!(replay.request(&kim, &binding).is_err());
    assert_eq!(kim.group_epoch(&room.id()).unwrap().1, at.epoch);
    assert_eq!(kim.checkpoint(&room.id())?.unwrap().base().at, &at);
    assert!(!kim.is_ready(&room.id()));
    // A correctly signed head from the right actor still needs to
    // match the locally held tree. Never repair this from the host.
    let mut wrong = old.1.clone();
    wrong.tree = Digest([42; 32]);
    let different = Signed::sign(&wrong, &kim.device_key).unwrap();
    crate::set(
        &mut kim.conn,
        &format!("head:{}", room.id()),
        &serde_json::to_string(&different)?,
    )
    .await?;
    assert!(kim.replay_retired(&room, &receipt, keys).is_err());
    assert!(kim.checkpoint(&room.id()).is_err());
    assert!(!kim.is_ready(&room.id()));
    kim.forget(&room.id());
    assert!(kim.checkpoint(&room.id())?.is_none());
    Ok(())
}
