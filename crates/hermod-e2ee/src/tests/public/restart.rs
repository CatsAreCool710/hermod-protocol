use super::*;
use crate::{
    RoomKey,
    round::restart::{Proof, Recovery, Right},
};
use hermod_mls::coverage::{Frozen, Review};
use hermod_proto::{
    control::{Assignment, Authority},
    keys::{DeviceEntry, SignedDeviceList},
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
    let mut accounts = Accounts::default();
    let mut old = accounts.device("kim@example.org").await;
    let mut phone = accounts.device("kim@example.org").await;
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
    let (server, key, state) = announcement(&hub.base());
    let origin = origin(&key);
    let snapshot = Id::fresh();
    let authority = Authority {
        private: true,
        channel: hub.channel.clone(),
        revision: hub.at.control_revision,
        roster: Digest([9; 32]),
        policy: None,
        transition: None,
    };
    let place = Place {
        account: account.clone(),
        authority: authority.clone(),
        listener: false,
        guest_until: None,
        basis: Basis::Owner {
            assignment: Assignment {
                owner: account.clone(),
                holding: Id::fresh(),
            },
            acceptance: Digest([7; 32]),
        },
    };
    let owner = Signed::sign(&place, &old.device_key).unwrap();
    let issuer = old_place.device_key;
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

    let (room, draft) = phone
        .start_over(&recovery, &right, &hub.key, true, &mut check)
        .unwrap();
    assert_ne!(room, old_key);
    assert_eq!(phone.restart_room(draft.attempt()).unwrap(), room);
    assert!(!phone.is_ready(&room.id()));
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
    let proof = Proof::open(&room, &req, draft.restart_pages()).unwrap();
    assert_eq!(proof.tree, hub.tree);
    assert_eq!(proof.info, hub.info);
    assert_eq!(proof.pages, pages);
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
    assert!(phone.settle(&accepted).unwrap());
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
    let mut sibling = accounts.device("kim@example.org").await;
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
        attempt: draft.attempt().clone(),
    };
    let receipt = Signed::sign(&receipt, &server).unwrap();
    let transition = Transition {
        verified: &verified,
        origin: &origin,
        receipt: &receipt,
        start: &request,
        next: draft.head(),
        starter: draft.actor(),
    };
    assert!(old.request_restart_key(&transition, &old_right).is_err());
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
    assert!(
        old.open_restart_key(&transition, &old_right, &ask, draft.actor(), &grant)
            .is_err()
    );
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &ask, &old_place, &grant)
            .is_err()
    );
    assert_eq!(
        sibling
            .open_restart_key(&transition, &allowed, &ask, draft.actor(), &grant)
            .unwrap(),
        room
    );
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &ask, draft.actor(), &grant)
            .is_err()
    );
    assert!(!sibling.is_ready(&room.id()));
    let other = sibling.request_restart_key(&transition, &allowed).unwrap();
    assert_ne!(other, ask);
    let another = phone
        .grant_restart_key(&transition, &live, &room, &other, &recipient, &allowed)
        .unwrap();
    sibling.skew = GRANT_SECONDS + 1;
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &other, draft.actor(), &another)
            .is_err()
    );
    sibling.skew = 0;
    assert!(
        sibling
            .open_restart_key(&transition, &allowed, &other, draft.actor(), &another)
            .is_err()
    );
    phone.restart_saved(draft.attempt()).unwrap();
    assert!(phone.restart_room(draft.attempt()).is_err());
}
