//! Room keys: what a conversation's members share and the server does not.

use ed25519_dalek::{Signer, SigningKey};
use hermod_proto::keys::{RoomKind, remote_room_proof_message, room_proof_message};
use hermod_proto::{
    binding::Id,
    control::Assignment,
    publication::{EndPass, GuestPass, PassEnd, Publication},
    record::{Digest, Signed},
};
use zeroize::Zeroizing;

use crate::account::{SEAL_BYTES, derive, open, random32, seal};

/// What a room's wrapping key is derived with.
const WRAP_LABEL: &str = "hermod room wrap v1";

/// A room's key. Its id, its auth key and its wrapping key all come from it.
/// Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RoomKey([u8; 32], #[zeroize(skip)] RoomKind);

impl std::fmt::Debug for RoomKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoomKey(<redacted>)")
    }
}

impl RoomKey {
    /// A fresh room, for two contacts.
    pub fn random() -> RoomKey {
        RoomKey(random32(), RoomKind::Private)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> RoomKey {
        RoomKey(bytes, RoomKind::Private)
    }

    /// Recover the derivation from a previously authenticated room id.
    /// Public directory entries use `for_channel` with the verified name.
    pub fn for_id(bytes: [u8; 32], id: &str) -> Option<Self> {
        let mut key = Self::from_bytes(bytes);
        key.1 = RoomKind::identify(&key.auth_key(), id)?;
        Some(key)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// A public channel's room key: anyone who knows the name can work it out.
    /// A channel on one server only and one that other servers can reach
    /// have different keys for the same name.
    pub fn for_channel(name: &str, domain: &str, reach: hermod_proto::Reach) -> RoomKey {
        RoomKey(
            hermod_proto::channel_room_key(name, domain, reach),
            RoomKind::Public,
        )
    }

    fn part(&self, label: &str) -> Zeroizing<[u8; 32]> {
        derive(&self.0, label)
    }

    /// The id the server knows the room by: a hash of its auth key.
    pub fn id(&self) -> String {
        self.1.id(&self.auth_key())
    }

    fn auth(&self) -> SigningKey {
        SigningKey::from_bytes(&self.part("hermod room auth v1"))
    }

    /// The public auth key, kept by the server.
    pub fn auth_key(&self) -> Vec<u8> {
        self.auth().verifying_key().to_bytes().to_vec()
    }

    /// Prove possession for a read-only retirement check.
    pub fn retirement(
        &self,
        pending: &hermod_proto::retirement::Pending,
    ) -> Option<hermod_proto::retirement::Query> {
        if self.id() != pending.request().room {
            return None;
        }
        hermod_proto::retirement::Query::prove(pending.request().clone(), &self.auth())
    }

    /// Signs the server's challenge, to open the room.
    pub fn prove(&self, challenge: &[u8]) -> Vec<u8> {
        self.auth()
            .sign(&room_proof_message(challenge, &self.id()))
            .to_bytes()
            .to_vec()
    }

    /// Signs to open the room on the server that hosts it, `hub`, through
    /// this account's own server, whose `challenge` it is: bound to the
    /// account's `address` and to the time `at`, so the server passing it
    /// on cannot use it for anyone or anything else.
    pub fn prove_remote(&self, challenge: &[u8], hub: &str, address: &str, at: u64) -> Vec<u8> {
        self.auth()
            .sign(&remote_room_proof_message(
                challenge,
                &self.id(),
                hub,
                address,
                at,
            ))
            .to_bytes()
            .to_vec()
    }

    fn pass_scope(&self, plan: &Publication, confirmation: Id) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            self.1 == RoomKind::Private
                && plan.authority.private
                && plan.at.group.room == self.id()
                && plan.at.group.valid(),
            "pass belongs to another private room"
        );
        Ok(hermod_proto::keys::signed(
            "publication pass evidence",
            &[&serde_json::to_vec(plan)?, &confirmation.0],
        ))
    }

    /// Call after reviewing the complete preview and confirming its
    /// count and destination. Sign one cause for each exact pass.
    pub fn end_guest_pass(
        &self,
        owner: &crate::AccountSecret,
        plan: &Publication,
        confirmation: Id,
        pass: &GuestPass,
    ) -> anyhow::Result<PassEnd> {
        use hermod_proto::proposed::SEALED_JOIN_NOTE;
        anyhow::ensure!(
            pass.valid()
                && pass.account != plan.owner.owner
                && owner.identity_key() == plan.owner.owner.identity
                && plan.count > 0,
            "invalid guest decision"
        );
        let aad = self.pass_scope(plan, confirmation)?;
        let bytes = Zeroizing::new(serde_json::to_vec(pass)?);
        let padded = pad_group_message(&bytes, SEALED_JOIN_NOTE);
        let sealed = seal(&self.part(WRAP_LABEL), &aad, &padded);
        anyhow::ensure!(sealed.len() == SEALED_JOIN_NOTE, "guest proof too large");
        let end = EndPass {
            plan: plan.clone(),
            confirmation,
            account: pass.account.clone(),
            pass: pass.digest(),
            seal: Digest::of("sealed publication pass", &[&sealed]),
        };
        let signed = Signed::sign(&end, &owner.identity())
            .ok_or_else(|| anyhow::anyhow!("invalid guest decision"))?;
        Ok(PassEnd { signed, sealed })
    }

    /// Match against independently verified authority, issuer, guest
    /// status and admission before accepting an early end.
    pub fn open_guest_pass(
        &self,
        owner: &Assignment,
        proof: &PassEnd,
    ) -> anyhow::Result<(EndPass, GuestPass)> {
        let end = proof
            .verify(owner)
            .ok_or_else(|| anyhow::anyhow!("invalid guest decision"))?;
        let aad = self.pass_scope(&end.plan, end.confirmation)?;
        let bytes = Zeroizing::new(unpadded(open(
            &self.part(WRAP_LABEL),
            &aad,
            &proof.sealed,
        )?)?);
        let pass = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(end.matches(&pass), "wrong guest pass");
        Ok((end, pass))
    }

    /// Keep signed invitation labels and acceptances under a separate
    /// purpose. The exact sealed note is authenticated in the MLS commit.
    pub fn seal_join_note(
        &self,
        attempt: &hermod_proto::binding::Attempt,
        note: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            note.len() <= hermod_proto::MAX_JOIN_NOTE
                && (self.1 == RoomKind::Private || note.is_empty()),
            "invalid join note for this room"
        );
        let aad = self.join_scope(attempt)?;
        let padded = pad_group_message(note, hermod_proto::proposed::SEALED_JOIN_NOTE);
        Ok(seal(&self.part(WRAP_LABEL), &aad, &padded))
    }

    fn join_scope(&self, attempt: &hermod_proto::binding::Attempt) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            attempt.operation == hermod_proto::binding::Operation::Join
                && attempt.group.valid()
                && attempt.group.room == self.id(),
            "wrong join scope"
        );
        Ok(hermod_proto::keys::signed(
            "room join note",
            &[&serde_json::to_vec(attempt)?],
        ))
    }

    pub fn open_join_note(
        &self,
        attempt: &hermod_proto::binding::Attempt,
        sealed: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            sealed.len() == hermod_proto::proposed::SEALED_JOIN_NOTE,
            "invalid join note length"
        );
        let aad = self.join_scope(attempt)?;
        let note = unpadded(open(&self.part(WRAP_LABEL), &aad, sealed)?)?;
        anyhow::ensure!(
            note.len() <= hermod_proto::MAX_JOIN_NOTE
                && (self.1 == RoomKind::Private || note.is_empty()),
            "invalid join note for this room"
        );
        Ok(note)
    }

    /// Recover the original note from a current admission, even after a
    /// replay gap. The caller must still verify the signed facts in it
    /// against the pre-join rules and the current entitlement.
    pub fn admission_note(
        &self,
        base: &crate::round::Base<'_>,
        place: &hermod_proto::binding::Admission,
        proof: &hermod_proto::restart::AdmissionProof,
    ) -> anyhow::Result<Vec<u8>> {
        use hermod_proto::restart::Head;
        anyhow::ensure!(
            base.at.contains(place) && base.occupied.contains(place),
            "admission no longer occupied"
        );
        let Some(head) = proof.scope(base.channel, place) else {
            anyhow::bail!("invalid admission proof")
        };
        if head.epoch == base.at.epoch {
            anyhow::ensure!(
                base.previous
                    .is_some_and(|(signed, _)| signed == &proof.head),
                "admission disagrees with current head"
            );
        }
        let wire = self.unwrap(&proof.sealed_join)?;
        anyhow::ensure!(
            Head::commitment(head.attempt.operation, &wire, Some(&proof.sealed_note))
                == Some(head.commit),
            "unmatched admission copy"
        );
        self.open_join_note(&head.attempt, &proof.sealed_note)
    }

    /// Check the entire external commit copy before merging, including
    /// on replay. An openable copy from a different commit is insufficient.
    pub fn matches_join(&self, commit: &[u8], sealed: &[u8]) -> bool {
        !commit.is_empty()
            && sealed.len() <= hermod_proto::MAX_GROUP_MESSAGE
            && self.unwrap(sealed).is_ok_and(|bytes| bytes == commit)
    }

    /// Seals a second copy of the exact public self-join commit.
    pub fn wrap(&self, plaintext: &[u8]) -> Vec<u8> {
        let padded = pad_group_message(plaintext, hermod_proto::MAX_GROUP_MESSAGE);
        seal(&self.part(WRAP_LABEL), self.id().as_bytes(), &padded)
    }

    /// Opens what [`RoomKey::wrap`] sealed.
    pub fn unwrap(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        unpadded(open(&self.part(WRAP_LABEL), self.id().as_bytes(), sealed)?)
    }

    /// Seals a GroupInfo together with the epoch it is for, so the server
    /// cannot pass an old one off under a newer epoch. It can still offer
    /// an old one along with its own older epoch; [`crate::Device::join_group`]
    /// refuses epochs older than the device has seen. Padded as a commit
    /// is ([`RoomKey::wrap`]).
    pub fn wrap_info(&self, epoch: u64, info: &[u8]) -> Vec<u8> {
        let padded = pad_group_message(info, hermod_proto::MAX_GROUP_MESSAGE);
        seal(&self.part(WRAP_LABEL), &self.info_aad(epoch), &padded)
    }

    pub fn unwrap_info(&self, epoch: u64, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        unpadded(open(&self.part(WRAP_LABEL), &self.info_aad(epoch), sealed)?)
    }

    /// Seals an epoch mark, padded already ([`crate::Device::seal_epoch_mark`]).
    pub(crate) fn wrap_mark(&self, mark: &[u8]) -> Vec<u8> {
        seal(&self.part(WRAP_LABEL), &self.mark_aad(), mark)
    }

    pub(crate) fn unwrap_mark(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        open(&self.part(WRAP_LABEL), &self.mark_aad(), sealed)
    }

    fn mark_aad(&self) -> Vec<u8> {
        hermod_proto::keys::signed("epoch mark", &[self.id().as_bytes()])
    }

    fn info_aad(&self, epoch: u64) -> Vec<u8> {
        hermod_proto::keys::signed("group info", &[self.id().as_bytes(), &epoch.to_be_bytes()])
    }
}

/// Pads a self-join or GroupInfo to the next power of two,
/// at least 4 KiB, its length first: the number of devices in a group
/// then shows only roughly. Never past what fits in `most` bytes once
/// sealed; one longer than that is left as it is, for the server to
/// refuse.
fn pad_group_message(data: &[u8], most: usize) -> Zeroizing<Vec<u8>> {
    let most = most - SEAL_BYTES;
    let len = data.len().saturating_add(4);
    let size = if len <= most {
        len.next_power_of_two().max(GROUP_MESSAGE_PADDING).min(most)
    } else {
        len
    };
    Zeroizing::new(crate::padded_to(data, size))
}

/// The least a self-join or GroupInfo is padded to.
const GROUP_MESSAGE_PADDING: usize = 4096;

/// What [`pad_group_message`] padded.
fn unpadded(padded: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    let padded = Zeroizing::new(padded);
    crate::unpad(&padded)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| anyhow::anyhow!("not padded as it should be"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_key_cannot_cross_room_kinds_on_open_federation_or_retirement() {
        use hermod_proto::{
            Reach, retirement::CopyState, verify_remote_room_proof, verify_room_proof,
        };
        let host = "example.org";
        let who = "sam@example.net";
        let challenge = [7; 32];
        for reach in [Reach::Local, Reach::Federated] {
            let public = RoomKey::for_channel("Lobby", host, reach);
            let private = RoomKey::from_bytes(public.to_bytes());
            let auth = public.auth_key();
            assert_eq!(auth, private.auth_key());
            assert_ne!(public.id(), private.id());
            assert_eq!(
                private.id(),
                hermod_proto::to_b64(&hermod_proto::keys::hashed("room id", &[&auth]))
            );
            assert!(!RoomKind::Private.matches(&auth, &public.id()));
            assert!(!RoomKind::Public.matches(&auth, &private.id()));
            assert!(!RoomKind::Private.matches(&[], &hermod_proto::room_id(&[])));
            for (room, other) in [(&public, &private), (&private, &public)] {
                let id = room.id();
                assert_eq!(&RoomKey::for_id(room.to_bytes(), &id).unwrap(), room);
                assert!(RoomKey::for_id([9; 32], &id).is_none());
                let proof = room.prove(&challenge);
                assert!(verify_room_proof(&auth, &challenge, &id, &proof));
                assert!(!verify_room_proof(&auth, &challenge, &other.id(), &proof));
                let remote = room.prove_remote(&challenge, host, who, 321);
                assert!(verify_remote_room_proof(
                    &auth, &challenge, &id, host, who, 321, &remote
                ));
                assert!(!verify_remote_room_proof(
                    &auth,
                    &challenge,
                    &other.id(),
                    host,
                    who,
                    321,
                    &remote
                ));
                let pending = CopyState::new(None).check(host, &id);
                let mut query = room.retirement(&pending).unwrap();
                assert!(query.valid_for(host));
                assert!(other.retirement(&pending).is_none());
                query.check.room = other.id();
                assert!(!query.valid_for(host));
            }
        }
    }

    #[test]
    fn a_join_needs_its_own_room_copy_and_a_note_bound_to_the_attempt() {
        use hermod_proto::binding::{Attempt, Group, Id, Operation};
        let key = RoomKey::random();
        let room = key.id();
        let group = Group {
            group: [room.as_bytes(), b"\0", &[0; 16]].concat(),
            generation: 1,
            room,
        };
        let mut a = Attempt {
            group,
            base: 1,
            revision: 2,
            control_revision: 3,
            attempt: Id::fresh(),
            operation: Operation::Join,
        };
        let note = vec![1; hermod_proto::MAX_JOIN_NOTE];
        let sealed = key.seal_join_note(&a, &note).unwrap();
        assert_eq!(key.open_join_note(&a, &sealed).unwrap(), note);
        assert_eq!(key.seal_join_note(&a, &[]).unwrap().len(), sealed.len());
        assert!(
            key.seal_join_note(&a, &[0; hermod_proto::MAX_JOIN_NOTE + 1])
                .is_err()
        );
        a.attempt = Id::fresh();
        assert!(key.open_join_note(&a, &sealed).is_err());
        assert!(key.unwrap(&sealed).is_err());
        let copy = key.wrap(b"commit");
        assert!(key.matches_join(b"commit", &copy));
        assert!(!key.matches_join(b"commit!", &copy));
        assert!(!key.matches_join(b"commit", &[]));
        assert!(!RoomKey::random().matches_join(b"commit", &copy));
        assert!(!format!("{key:?}").contains(&key.id()));
    }

    #[test]
    fn group_messages_are_padded_and_open_only_padded() {
        let key = RoomKey::random();
        let small = key.wrap(b"commit");
        assert_eq!(small.len(), 4096 + SEAL_BYTES);
        assert_eq!(key.unwrap(&small).unwrap(), b"commit");
        // The next power of two past 4 KiB.
        assert_eq!(key.wrap(&[0; 5000]).len(), 8192 + SEAL_BYTES);
        // At most what the server takes.
        let big = key.wrap_info(1, &[0; 200 * 1024]);
        assert_eq!(big.len(), hermod_proto::MAX_GROUP_MESSAGE);
        // One sealed unpadded does not open.
        let unpadded = seal(&key.part(WRAP_LABEL), key.id().as_bytes(), b"commit");
        assert!(key.unwrap(&unpadded).is_err());
    }

    #[test]
    fn a_proof_for_a_room_on_another_server_is_bound_to_everything_it_names() {
        use hermod_proto::verify_remote_room_proof as verify;
        let key = RoomKey::random();
        let (auth, id) = (key.auth_key(), key.id());
        let challenge = [7u8; 32];
        let proof = key.prove_remote(&challenge, "example.org", "kim@example.net", 1_000);
        assert!(verify(
            &auth,
            &challenge,
            &id,
            "example.org",
            "kim@example.net",
            1_000,
            &proof
        ));
        // Not for another hub, another account, another time, another
        // connection or another room.
        assert!(!verify(
            &auth,
            &challenge,
            &id,
            "example.com",
            "kim@example.net",
            1_000,
            &proof
        ));
        assert!(!verify(
            &auth,
            &challenge,
            &id,
            "example.org",
            "sam@example.net",
            1_000,
            &proof
        ));
        assert!(!verify(
            &auth,
            &challenge,
            &id,
            "example.org",
            "kim@example.net",
            1_001,
            &proof
        ));
        assert!(!verify(
            &auth,
            &[8u8; 32],
            &id,
            "example.org",
            "kim@example.net",
            1_000,
            &proof
        ));
        let other = RoomKey::random();
        assert!(!verify(
            &other.auth_key(),
            &challenge,
            &other.id(),
            "example.org",
            "kim@example.net",
            1_000,
            &proof
        ));
        // Nor is it a proof for the device's own server, or the other
        // way around.
        assert!(!hermod_proto::verify_room_proof(
            &auth, &challenge, &id, &proof
        ));
        assert!(!verify(
            &auth,
            &challenge,
            &id,
            "example.org",
            "kim@example.net",
            1_000,
            &key.prove(&challenge)
        ));
    }

    #[test]
    fn publication_ends_only_the_reviewed_private_pass() -> anyhow::Result<()> {
        use crate::AccountSecret;
        use hermod_proto::{
            JoinTicket, Reach, TicketTerms,
            binding::{Account, Admission, Attempt, Channel, Group, Operation},
            control::Authority,
            proposed::{Position, SEALED_JOIN_NOTE},
            publication::Destination,
        };
        let account = |name: &str, key: &AccountSecret| Account {
            address: format!("{name}@example.org"),
            incarnation: Id::fresh(),
            identity: key.identity_key().try_into().unwrap(),
        };
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let owner = Assignment {
            owner: account("kim", &kim),
            holding: Id::fresh(),
        };
        let guest = account("sam", &sam);
        let private = RoomKey::random();
        let issued = RoomKey::random().id();
        let head = Authority {
            channel: Channel {
                host: "example.org".into(),
                creation: Id::fresh(),
                origin_hash: [1; 32],
            },
            private: true,
            revision: 7,
            roster: Digest([4; 32]),
            policy: None,
            transition: None,
        };
        let group = |room: String| Group {
            group: [room.as_bytes(), &[0; 17]].concat(),
            room,
            generation: 2,
        };
        let at = Position {
            group: group(private.id()),
            epoch: 14,
            revision: 22,
            control_revision: 7,
        };
        let mut leaf = Admission {
            group: at.group.clone(),
            account: guest.clone(),
            leaf: 5,
            admitted: Some(14),
            device: "samphone".into(),
            device_key: [3; 32],
            membership_key: [4; 32],
        };
        for reach in [Reach::Local, Reach::Federated] {
            let destination = Destination {
                name: "Den".into(),
                reach,
            };
            let public = RoomKey::for_channel("Den", "example.org", reach);
            for label in [Some("Private invitation".into()), None] {
                let ticket = JoinTicket::random();
                let terms = TicketTerms {
                    guest: Some(3600),
                    label,
                    listener: true,
                    ..Default::default()
                };
                let pass = GuestPass {
                    account: guest.clone(),
                    issued_in: issued.clone(),
                    issuer: owner.owner.identity,
                    ticket: kim.sign_ticket(
                        &issued,
                        &owner.owner.address,
                        (&ticket.hash(), &ticket.key()),
                        &terms,
                        10,
                    ),
                    accept: sam.sign_join_accept(&issued, &guest.address, &ticket, 3600, true, 12),
                };
                let review = |passes: &[GuestPass]| {
                    Publication::review(
                        head.clone(),
                        owner.clone(),
                        at.clone(),
                        &destination,
                        passes,
                    )
                };
                let plan = review(std::slice::from_ref(&pass)).unwrap();
                assert_eq!(plan.destination, public.id());
                assert_eq!(plan.count, 1);
                assert!(review(&[pass.clone(), pass.clone()]).is_none());
                let proof = private.end_guest_pass(&kim, &plan, Id::fresh(), &pass)?;
                assert!(
                    private
                        .end_guest_pass(&sam, &plan, Id::fresh(), &pass)
                        .is_err()
                );
                let replay: PassEnd = serde_json::from_slice(&serde_json::to_vec(&proof)?)?;
                let (end, decoded) = private.open_guest_pass(&owner, &replay)?;
                assert_eq!(pass, decoded);
                assert!(end.covers(&leaf, &at));
                leaf.admitted = Some(15);
                assert!(!end.covers(
                    &leaf,
                    &Position {
                        epoch: 15,
                        ..at.clone()
                    }
                ));
                leaf.admitted = Some(14);
                let mut renewed = pass.clone();
                renewed.accept =
                    sam.sign_join_accept(&issued, &guest.address, &ticket, 3600, true, 13);
                assert_ne!(review(std::slice::from_ref(&renewed)).unwrap(), plan);
                assert!(!end.matches(&renewed));
                let mut edited = replay.clone();
                edited.sealed[10] ^= 1;
                assert!(edited.verify(&owner).is_none());
                assert!(public.open_guest_pass(&owner, &replay).is_err());
                assert!(RoomKey::random().open_guest_pass(&owner, &replay).is_err());
                let join = Attempt {
                    group: group(public.id()),
                    base: 1,
                    revision: 1,
                    control_revision: 8,
                    operation: Operation::Join,
                    attempt: Id::fresh(),
                };
                let note = hermod_proto::JoinNote {
                    ticket: Some(pass.ticket),
                    accept: None,
                }
                .to_bytes();
                assert!(public.seal_join_note(&join, &note).is_err());
                // A hostile sender can derive the public key and bypass
                // the sending API. Exercise the receiver independently.
                let forged = seal(
                    &public.part(WRAP_LABEL),
                    &public.join_scope(&join)?,
                    &pad_group_message(&note, SEALED_JOIN_NOTE),
                );
                assert!(public.open_join_note(&join, &forged).is_err());
                let ordinary = public.seal_join_note(&join, &[])?;
                assert!(public.open_join_note(&join, &ordinary)?.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn room_keys() {
        use hermod_proto::Reach;
        let general = RoomKey::for_channel(" General ", "Example.org", Reach::Local);
        assert_eq!(
            general,
            RoomKey::for_channel("general", "example.org", Reach::Local)
        );
        assert_ne!(
            general,
            RoomKey::for_channel("general", "other.example", Reach::Local)
        );
        // The same name, open to other servers, is another room.
        let open = RoomKey::for_channel("General", "example.org", Reach::Federated);
        assert_ne!(general, open);
        assert_ne!(general.id(), open.id());
        // The server works the id out the same way.
        assert_eq!(
            general.id(),
            hermod_proto::channel_room_id("General", "example.org", Reach::Local)
        );
        assert_eq!(
            open.id(),
            hermod_proto::channel_room_id("General", "example.org", Reach::Federated)
        );
        assert_eq!(
            general.auth_key(),
            hermod_proto::keys::room_auth_key(&general.to_bytes())
        );
        assert!(hermod_proto::valid_room(&general.id()));
        assert_eq!(general.id(), RoomKind::Public.id(&general.auth_key()));
        let challenge = [4; 32];
        assert!(hermod_proto::verify_room_proof(
            &general.auth_key(),
            &challenge,
            &general.id(),
            &general.prove(&challenge)
        ));
        let other = RoomKey::random();
        assert!(!hermod_proto::verify_room_proof(
            &general.auth_key(),
            &challenge,
            &general.id(),
            &other.prove(&challenge)
        ));
        let info = general.wrap_info(3, b"info");
        assert_eq!(general.unwrap_info(3, &info).unwrap(), b"info");
        assert!(general.unwrap_info(2, &info).is_err());
        assert!(general.unwrap(&info).is_err());
        let sealed = general.wrap(b"commit");
        assert_eq!(general.unwrap(&sealed).unwrap(), b"commit");
        assert!(other.unwrap(&sealed).is_err());
    }
}
