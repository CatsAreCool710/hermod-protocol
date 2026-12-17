use super::*;
use hermod_proto::{
    JoinNote, JoinTicket, TicketTerms,
    control::Authority,
    guest::History,
    moderation::{Admin, ChannelState, Level, Listed, NextRoster, Policy},
    record::Digest,
    wire::Change,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_late_guest_removal_requires_the_exact_continuing_admission() -> anyhow::Result<()> {
    for moved in [false, true] {
        let mut accounts = Accounts::default();
        let mut kim = accounts.device("kim@example.org").await;
        let mut bo = accounts.device("bo@example.org").await;
        let room = lobby();
        let old = if moved {
            crate::RoomKey::random().id()
        } else {
            room.id()
        };
        let mut hub = Hub::create_in(&mut kim, &room).await;
        let owner = kim.secret.as_ref().unwrap();
        let staff = owner.sign_roster(&NextRoster::first(&room.id()).roster(vec![Admin {
            address: kim.address.clone(),
            key: owner.identity_key(),
            level: Level::Owner,
        }]));
        let current = ChannelState::start(&room.id(), staff.clone()).unwrap();
        let mut kept = current.clone();
        kept.policy = Some(owner.sign_policy(&Policy {
            room: room.id(),
            private: true,
            roster: 1,
            version: 1,
            kept: vec![Listed {
                address: bo.address.clone(),
                since: 1200,
            }],
            ..Default::default()
        }));
        let ticket = JoinTicket::random();
        let terms = TicketTerms {
            guest: Some(3600),
            label: moved.then(|| "private label".into()),
            ..Default::default()
        };
        let record = owner.sign_ticket(
            &old,
            &kim.address,
            (&ticket.hash(), &ticket.key()),
            &terms,
            900,
        );
        let accept = bo.secret.as_ref().unwrap().sign_join_accept(
            &old,
            &bo.address,
            &ticket,
            3600,
            false,
            1000,
        );
        let later = bo.secret.as_ref().unwrap().sign_join_accept(
            &old,
            &bo.address,
            &ticket,
            3600,
            false,
            1500,
        );
        let note = JoinNote {
            ticket: Some(record),
            accept: Some(accept.clone()),
        };
        let mut slot = bo.enroll(&account(&bo), &hub.at.group)?;
        let bytes = if moved {
            slot.carry_guest(note.clone())?;
            vec![]
        } else {
            note.to_bytes()
        };
        let join = hub.join_with(&mut bo, &slot, &bytes)?;
        let Change::Advance {
            guest: Some(admission),
            ..
        } = join.change()?
        else {
            panic!("missing signed pass")
        };
        hub.accept(&mut bo, &join, None);
        let authority = Authority {
            channel: hub.channel.clone(),
            private: true,
            revision: 1,
            roster: Digest(staff.hash()),
            policy: None,
            transition: None,
        };
        let cause = Cause::GuestEnded {
            admission: admission.clone(),
            authority: authority.clone(),
        };
        let encoded = serde_json::to_string(&cause)?;
        assert!(!encoded.contains("private label"));
        let replay = serde_json::from_str(&encoded)?;
        let mut history = History {
            place: join.actor(),
            head: join.head().digest(),
            room_at_issue: &old,
            authority: &authority,
            roster: &staff,
            current: &current,
            member_issuer: None,
            effective: Some(&accept),
        };
        let week = accept.until() + 7 * 86400;
        assert!(!accept.ended(week));
        assert!(!room.guest_ended(&cause, &history, 4299));
        assert!(room.guest_ended(&cause, &history, 4300));
        assert!(room.guest_ended(&replay, &history, week));
        assert!(!crate::RoomKey::random().guest_ended(&cause, &history, week));
        let link = admission.open(&join.actor().device_key).unwrap();
        let fake = Signed::sign(&link, &kim.device_key).unwrap();
        assert!(!room.guest_ended(
            &Cause::GuestEnded {
                admission: fake,
                authority: authority.clone()
            },
            &history,
            week
        ));
        let mut forged = note.clone();
        forged.ticket.as_mut().unwrap().label = Some("altered".into());
        assert!(!cause.covers_guest(&history, &forged, week));
        history.current = &kept;
        assert!(!room.guest_ended(&cause, &history, week));
        history.current = &current;
        for evidence in [None, Some(&later)] {
            history.effective = evidence;
            assert!(!room.guest_ended(&cause, &history, week));
        }
        history.effective = Some(&accept);
        let rejoin = hub.join_with(&mut bo, &slot, &bytes)?;
        hub.accept(&mut bo, &rejoin, None);
        history.head = rejoin.head().digest();
        assert!(!room.guest_ended(&cause, &history, week));
        history.place = rejoin.actor();
        assert!(!room.guest_ended(&cause, &history, week));
        history.head = join.head().digest();
        assert!(!room.guest_ended(&cause, &history, week));
    }
    Ok(())
}
