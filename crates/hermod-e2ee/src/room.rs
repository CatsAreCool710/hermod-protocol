//! Room keys: what a conversation's members share and the server does not.

use ed25519_dalek::{Signer, SigningKey};
use hermod_proto::keys::{remote_room_proof_message, room_proof_message};
use zeroize::Zeroizing;

use crate::account::{SEAL_BYTES, derive, open, random32, seal};

/// What a room's wrapping key is derived with.
const WRAP_LABEL: &str = "hermod room wrap v1";

/// A room's key. Its id, its auth key and its wrapping key all come from it.
/// Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RoomKey([u8; 32]);

impl std::fmt::Debug for RoomKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoomKey(<redacted>)")
    }
}

impl RoomKey {
    /// A fresh room, for two contacts.
    pub fn random() -> RoomKey {
        RoomKey(random32())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> RoomKey {
        RoomKey(bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// A public channel's room key: anyone who knows the name can work it out.
    /// A channel on one server only and one that other servers can reach
    /// have different keys for the same name.
    pub fn for_channel(name: &str, domain: &str, reach: hermod_proto::Reach) -> RoomKey {
        RoomKey(hermod_proto::channel_room_key(name, domain, reach))
    }

    fn part(&self, label: &str) -> Zeroizing<[u8; 32]> {
        derive(&self.0, label)
    }

    /// The id the server knows the room by: a hash of its auth key.
    pub fn id(&self) -> String {
        hermod_proto::room_id(&self.auth_key())
    }

    fn auth(&self) -> SigningKey {
        SigningKey::from_bytes(&self.part("hermod room auth v1"))
    }

    /// The public auth key, kept by the server.
    pub fn auth_key(&self) -> Vec<u8> {
        self.auth().verifying_key().to_bytes().to_vec()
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

    /// Keep signed invitation labels and acceptances under a separate
    /// purpose. The exact sealed note is authenticated in the MLS commit.
    pub fn seal_join_note(
        &self,
        attempt: &hermod_proto::binding::Attempt,
        note: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(
            note.len() <= hermod_proto::MAX_JOIN_NOTE,
            "join note too large"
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
            note.len() <= hermod_proto::MAX_JOIN_NOTE,
            "join note too large"
        );
        Ok(note)
    }

    /// Check the entire external commit copy before merging, including
    /// on replay. An openable copy from a different commit is insufficient.
    pub fn matches_join(&self, commit: &[u8], sealed: &[u8]) -> bool {
        !commit.is_empty()
            && sealed.len() <= hermod_proto::MAX_GROUP_MESSAGE
            && self.unwrap(sealed).is_ok_and(|bytes| bytes == commit)
    }

    /// Seals an MLS commit the server will keep or pass on, padded
    /// ([`pad_group_message`]) so that its size says little of how many
    /// devices are in the group.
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
    /// an old one along with its own older epoch; [`crate::Device::join`]
    /// refuses epochs older than the device has seen. Padded as a commit
    /// is ([`RoomKey::wrap`]).
    pub fn wrap_info(&self, epoch: u64, info: &[u8]) -> Vec<u8> {
        let padded = pad_group_message(info, hermod_proto::MAX_GROUP_MESSAGE);
        seal(&self.part(WRAP_LABEL), &self.info_aad(epoch), &padded)
    }

    pub fn unwrap_info(&self, epoch: u64, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        unpadded(open(&self.part(WRAP_LABEL), &self.info_aad(epoch), sealed)?)
    }

    /// Seals a group's ratchet tree together with the epoch it is for, as
    /// [`RoomKey::wrap_info`] a GroupInfo. A joiner gets the two apart
    /// ([`crate::Device::join`]), and MLS checks that they match. Padded
    /// as a commit is, within [`hermod_proto::MAX_TREE`].
    pub fn wrap_tree(&self, epoch: u64, tree: &[u8]) -> Vec<u8> {
        let padded = pad_group_message(tree, hermod_proto::MAX_TREE);
        seal(&self.part(WRAP_LABEL), &self.tree_aad(epoch), &padded)
    }

    pub fn unwrap_tree(&self, epoch: u64, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        unpadded(open(&self.part(WRAP_LABEL), &self.tree_aad(epoch), sealed)?)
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

    fn tree_aad(&self, epoch: u64) -> Vec<u8> {
        hermod_proto::keys::signed(
            "ratchet tree",
            &[self.id().as_bytes(), &epoch.to_be_bytes()],
        )
    }

    fn info_aad(&self, epoch: u64) -> Vec<u8> {
        hermod_proto::keys::signed("group info", &[self.id().as_bytes(), &epoch.to_be_bytes()])
    }
}

/// Pads a commit, a GroupInfo or a ratchet tree to the next power of two,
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

/// The least a commit, GroupInfo or tree is padded to.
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
        let tree = key.wrap_tree(1, &[0; 3 * 1024 * 1024]);
        assert_eq!(tree.len(), hermod_proto::MAX_TREE);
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
        assert_eq!(general.id(), hermod_proto::room_id(&general.auth_key()));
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
