//! Public keys the server keeps and passes on, and the signatures that tie
//! them together. Making them is for clients (`hermod-e2ee`); checking
//! them is here so the server can refuse what does not check out.
//!
//! # What is signed
//!
//! Every signature, and every hash that stands for several values, is made
//! over one layout ([`signed`]), the one MLS uses for `SignWithLabel` (RFC
//! 9420 section 5.1.2), written with `tls_codec`:
//!
//! ```text
//! struct {
//!     opaque label<V>;    // "Hermod 1.0 " and what is signed
//!     opaque content<V>;  // the values, each as opaque<V>, one after another
//! } SignContent;
//! ```
//!
//! Every value carries its length, so no two different lists of values
//! give the same bytes, and the label keeps a signature made for one
//! purpose from being taken for another.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use tls_codec::{Serialize as _, VLByteSlice};

/// What goes in front of every label.
const LABEL_PREFIX: &str = "Hermod 1.0 ";

/// The bytes to sign, or to hash, for `label` and `fields`: see the
/// [module documentation](self).
pub fn signed(label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for field in fields {
        VLByteSlice(field)
            .tls_serialize(&mut content)
            .expect("writing to memory cannot fail");
    }
    let label = [LABEL_PREFIX, label].concat();
    let mut out = Vec::with_capacity(label.len() + content.len() + 8);
    VLByteSlice(label.as_bytes())
        .tls_serialize(&mut out)
        .expect("writing to memory cannot fail");
    VLByteSlice(&content)
        .tls_serialize(&mut out)
        .expect("writing to memory cannot fail");
    out
}

/// The SHA-256 of [`signed`] for `label` and `fields`.
pub fn hashed(label: &str, fields: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(signed(label, fields)).into()
}

/// An account's published keys: the identity key (Ed25519), which signs its
/// devices, and the inbox key (X25519), which invitations are sealed to,
/// signed by the identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInfo {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub identity_key: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub inbox_key: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl IdentityInfo {
    /// What the identity key signs to vouch for the inbox key.
    pub fn signed_message(inbox_key: &[u8]) -> Vec<u8> {
        signed("inbox key", &[inbox_key])
    }

    /// Whether the inbox key is signed by the identity key.
    pub fn verify(&self) -> bool {
        self.inbox_key.len() == 32
            && verify(
                &self.identity_key,
                &Self::signed_message(&self.inbox_key),
                &self.signature,
            )
    }
}

/// A device's certificate: "device `device`, with signing key `key`,
/// belongs to `address`", signed by the account's identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    /// `name@domain`, as [`crate::address_key`] spells it.
    pub address: String,
    pub device: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl DeviceCert {
    /// What the identity key signs.
    pub fn signed_message(address: &str, device: &str, key: &[u8]) -> Vec<u8> {
        signed("device", &[address.as_bytes(), device.as_bytes(), key])
    }

    /// Whether `identity_key` signed this certificate.
    pub fn verify(&self, identity_key: &[u8]) -> bool {
        self.key.len() == 32
            && verify(
                identity_key,
                &Self::signed_message(&self.address, &self.device, &self.key),
                &self.signature,
            )
    }
}

/// One device on an account's [`DeviceList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    /// The device's id.
    pub device: String,
    /// Its signing key, as in its certificate.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
}

/// All of an account's devices, as the account itself says: the list its
/// identity key signs. A device that is not on the newest list is not the
/// account's any more, whatever certificate it holds and whatever the
/// server says, so taking a device off does not depend on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    /// `name@domain`, as [`crate::address_key`] spells it.
    pub address: String,
    /// Goes up by one with every change, so an older list cannot be put
    /// back: nobody takes a list older than one they have seen.
    pub version: u64,
    pub devices: Vec<DeviceEntry>,
}

impl DeviceList {
    /// Whether device `device` with signing key `key` is on the list.
    pub fn has(&self, device: &str, key: &[u8]) -> bool {
        self.devices
            .iter()
            .any(|d| d.device == device && d.key == key)
    }
}

/// Most devices on one list.
pub const MAX_DEVICES: usize = 64;

/// Largest signed device list, in bytes.
pub const MAX_DEVICE_LIST: usize = 16 * 1024;

/// A [`DeviceList`] as signed: the JSON bytes exactly as signed, and the
/// identity key's signature over them. The server keeps and hands on these
/// bytes as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDeviceList {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub list: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedDeviceList {
    /// What the identity key signs.
    pub fn signed_message(list: &[u8]) -> Vec<u8> {
        signed("device list", &[list])
    }

    /// The list, if `identity_key` signed it and it is well formed: every
    /// device once, with a key of the right size, and not too many.
    pub fn open(&self, identity_key: &[u8]) -> Option<DeviceList> {
        if !verify(
            identity_key,
            &Self::signed_message(&self.list),
            &self.signature,
        ) {
            return None;
        }
        let list: DeviceList = serde_json::from_slice(&self.list).ok()?;
        let mut seen = std::collections::HashSet::new();
        let well_formed = list.devices.len() <= MAX_DEVICES
            && list
                .devices
                .iter()
                .all(|d| d.key.len() == 32 && seen.insert(d.device.as_str()));
        well_formed.then_some(list)
    }
}

/// What a connection signs with a room's auth key to open it.
pub fn room_proof_message(challenge: &[u8], room: &str) -> Vec<u8> {
    signed("open room", &[challenge, room.as_bytes()])
}

/// Whether `signature` proves knowledge of the room key behind `auth_key`.
pub fn verify_room_proof(auth_key: &[u8], challenge: &[u8], room: &str, signature: &[u8]) -> bool {
    RoomKind::identify(auth_key, room).is_some()
        && verify(auth_key, &room_proof_message(challenge, room), signature)
}

/// What a connection signs with a room's auth key to open a room that
/// another server hosts: its own server's challenge, the room, the domain
/// of the server that hosts it (the hub), the account's own address, and
/// when (seconds since 1970). The device's own server passes it on, so
/// it is bound to all of these: that server cannot use it for another
/// account, at another hub, or later.
pub fn remote_room_proof_message(
    challenge: &[u8],
    room: &str,
    hub: &str,
    address: &str,
    at: u64,
) -> Vec<u8> {
    signed(
        "open room on another server",
        &[
            challenge,
            room.as_bytes(),
            hub.as_bytes(),
            address.as_bytes(),
            &at.to_be_bytes(),
        ],
    )
}

/// How far from the hub's clock the time in a proof for a room on
/// another server may be, in seconds, either way. The hub remembers each
/// proof for as long, so none is taken twice.
pub const REMOTE_PROOF_SECONDS: u64 = 120;

/// Whether `signature` proves knowledge of the room key behind `auth_key`
/// to the hub `hub`, for `address`, at `at`. The caller checks that `at`
/// is near its own clock and that the proof is new.
pub fn verify_remote_room_proof(
    auth_key: &[u8],
    challenge: &[u8],
    room: &str,
    hub: &str,
    address: &str,
    at: u64,
    signature: &[u8],
) -> bool {
    RoomKind::identify(auth_key, room).is_some()
        && verify(
            auth_key,
            &remote_room_proof_message(challenge, room, hub, address, at),
            signature,
        )
}

/// 32 fresh random bytes from the operating system: a challenge for a
/// connection to sign, or a new key.
pub fn random_challenge() -> [u8; 32] {
    use rand::RngCore;
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// Checks an Ed25519 signature, refusing malformed keys and signatures.
pub fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = <[u8; 32]>::try_from(key) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}

/// Contacts and private channels share a derivation. Only named public
/// channels use the public label, including when they are local only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomKind {
    Private,
    Public,
}

impl RoomKind {
    /// Take the kind from the existing channel. A request cannot
    /// select the derivation by adding or omitting a public name.
    pub fn allows_move(
        self,
        name: Option<&str>,
        domain: &str,
        reach: crate::Reach,
        auth_key: &[u8],
        room: &str,
    ) -> bool {
        self.matches(auth_key, room)
            && match (self, name) {
                (Self::Private, None) => true,
                (Self::Public, Some(name)) => channel_room_id(name, domain, reach) == room,
                _ => false,
            }
    }

    pub fn id(self, auth_key: &[u8]) -> String {
        let label = match self {
            Self::Private => "room id",
            Self::Public => "public channel room id",
        };
        crate::to_b64(&hashed(label, &[auth_key]))
    }

    pub fn matches(self, auth_key: &[u8], room: &str) -> bool {
        auth_key.len() == 32 && self.id(auth_key) == room
    }

    /// For endpoints without a directory, such as a follower. A host
    /// additionally checks the authoritative channel kind and name.
    pub fn identify(auth_key: &[u8], room: &str) -> Option<Self> {
        [Self::Private, Self::Public]
            .into_iter()
            .find(|k| k.matches(auth_key, room))
    }
}

/// The id of a private channel or contact conversation.
pub fn room_id(auth_key: &[u8]) -> String {
    RoomKind::Private.id(auth_key)
}

/// A public channel's room key: anyone who knows the name can work it out,
/// the server included, so it can tell a channel's room from others. Names
/// that are the same channel ([`crate::channel_key`]) give the same key.
///
/// A channel on one server only and one that other servers can reach
/// have different keys for the same name, so opening a channel to other
/// servers moves it to another room.
pub fn channel_room_key(name: &str, domain: &str, reach: crate::Reach) -> [u8; 32] {
    let secret = signed(
        match reach {
            crate::Reach::Local => "public channel",
            crate::Reach::Federated => "federated public channel",
        },
        &[
            crate::channel_key(name).as_bytes(),
            domain.trim().to_ascii_lowercase().as_bytes(),
        ],
    );
    derive(&secret, "hermod channel room key v1")
}

/// The room auth key belonging to room key `key`: what the server keeps.
pub fn room_auth_key(key: &[u8; 32]) -> Vec<u8> {
    ed25519_dalek::SigningKey::from_bytes(&derive(key, "hermod room auth v1"))
        .verifying_key()
        .to_bytes()
        .to_vec()
}

/// The id of a public channel's room.
pub fn channel_room_id(name: &str, domain: &str, reach: crate::Reach) -> String {
    RoomKind::Public.id(&room_auth_key(&channel_room_key(name, domain, reach)))
}

/// What a channel admin signs with their own identity key to act as an
/// admin on a connection: the connection's challenge (sent with `Ready`
/// after login), so it cannot be replayed on another connection, the room,
/// and the action (`talk` to take the floor, `kick <account>`, and so on). The
/// server checks it against the identity keys of the channel's admins,
/// from its newest roster ([`crate::moderation::Roster`]).
pub fn channel_admin_message(challenge: &[u8], room: &str, action: &str) -> Vec<u8> {
    signed(
        "channel admin",
        &[challenge, room.as_bytes(), action.as_bytes()],
    )
}

/// What a channel admin signs with their own identity key to act as an
/// admin in a room that another server hosts. As
/// [`channel_admin_message`], and also the domain of the server that
/// hosts the room (the hub), the admin's own address, and when (seconds
/// since 1970): the admin's own server passes the request on, so it is
/// bound to all of these, and that server cannot use it for another
/// account, at another hub, or later. The hub checks that the address
/// is the connection's and one of the channel's staff, that the time is
/// within [`REMOTE_PROOF_SECONDS`] of its own clock, and that it has
/// not seen the signature before.
///
/// The actions are those of [`channel_admin_message`], but for deleting
/// a stored item, which is [`remote_remove_action`]: each server
/// numbers what it keeps itself, so the action names the item by its
/// hash, not by a number.
pub fn remote_channel_admin_message(
    challenge: &[u8],
    room: &str,
    hub: &str,
    address: &str,
    at: u64,
    action: &str,
) -> Vec<u8> {
    signed(
        "channel admin on another server",
        &[
            challenge,
            room.as_bytes(),
            hub.as_bytes(),
            address.as_bytes(),
            &at.to_be_bytes(),
            action.as_bytes(),
        ],
    )
}

/// The hash a stored item is named by where numbers will not do: the
/// SHA-256 of the item as every server keeps it and every device gets
/// it. That is the `data` of a message's history item
/// ([`crate::HistoryItem`]), or a voice message's sealed talk note.
pub fn item_hash(sealed: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(sealed).to_vec()
}

/// The action a channel's staff sign to delete a stored item of a room
/// that another server hosts: `remove` and the item's [`item_hash`] in
/// base64. The admin's own server passes the request on and gives the
/// hub its number for the item; the hub takes the signature only for
/// the item with this hash, so that server cannot point the deletion
/// at another item.
pub fn remote_remove_action(hash: &[u8]) -> String {
    format!("remove {}", crate::to_b64(hash))
}

/// What goes where a request carries a channel admin's signature
/// (`admin` or `signature`), for a room that another server hosts: the
/// time the admin signed at, 8 bytes big-endian, then the signature
/// over [`remote_channel_admin_message`].
pub fn remote_admin_field(at: u64, signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + signature.len());
    out.extend_from_slice(&at.to_be_bytes());
    out.extend_from_slice(signature);
    out
}

/// Splits what [`remote_admin_field`] made: the time and the signature.
pub fn split_remote_admin_field(field: &[u8]) -> Option<(u64, &[u8])> {
    let (at, signature) = field.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*at), signature))
}

/// What a channel admin signs with their identity key to move the channel
/// from room `from` to room `to`, for members to check wherever it reaches
/// them. `version` is the version of the channel's rules in the new room:
/// a member takes a move only if it is newer than the rules they have
/// seen, so an old move cannot be played again.
pub fn channel_move_message(from: &str, to: &str, version: u64) -> Vec<u8> {
    signed(
        "channel move",
        &[from.as_bytes(), to.as_bytes(), &version.to_be_bytes()],
    )
}

/// HKDF-SHA256 with no salt.
pub fn derive(secret: &[u8], label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    derive_into(secret, label, &mut out);
    out
}

/// [`derive`] into `out`, for a key kept where it is wiped after use.
pub fn derive_into(secret: &[u8], label: &str, out: &mut [u8; 32]) {
    hkdf::Hkdf::<sha2::Sha256>::new(None, secret)
        .expand(label.as_bytes(), out)
        .expect("32 bytes is a valid length");
}

/// Whether a room id looks like one: 32 bytes in base64url, 43 characters.
pub fn valid_room(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn an_admin_action_for_another_server_is_bound_to_where_who_and_when() {
        let challenge = [4u8; 32];
        let message = |hub: &str, address: &str, at: u64, action: &str| {
            remote_channel_admin_message(&challenge, "r", hub, address, at, action)
        };
        let signed = message("example.org", "kim@example.net", 1_000, "talk");
        assert_ne!(signed, channel_admin_message(&challenge, "r", "talk"));
        assert_ne!(
            signed,
            message("example.com", "kim@example.net", 1_000, "talk")
        );
        assert_ne!(
            signed,
            message("example.org", "sam@example.net", 1_000, "talk")
        );
        assert_ne!(
            signed,
            message("example.org", "kim@example.net", 1_001, "talk")
        );
        assert_ne!(
            signed,
            message("example.org", "kim@example.net", 1_000, "close")
        );
        // A deletion names the item by what is kept of it, so one
        // signed for an item is not one for another.
        let hash = item_hash(b"sealed message");
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, item_hash(b"sealed messagf"));
        let action = remote_remove_action(&hash);
        assert_eq!(action, format!("remove {}", crate::to_b64(&hash)));
        assert_ne!(action, remote_remove_action(&item_hash(b"another")));
        assert_ne!(
            message("example.org", "kim@example.net", 1_000, &action),
            message("example.org", "kim@example.net", 1_000, "remove")
        );
        let field = remote_admin_field(1_000, &[9; 64]);
        assert_eq!(
            split_remote_admin_field(&field),
            Some((1_000, &[9u8; 64][..]))
        );
        assert_eq!(split_remote_admin_field(&[1, 2, 3]), None);
    }

    #[test]
    fn signed_values_carry_their_lengths() {
        // Joined with a separator these two would be the same bytes.
        assert_ne!(signed("x", &[b"ab", b"c"]), signed("x", &[b"a", b"bc"]));
        assert_ne!(signed("x", &[b"a\0b"]), signed("x", &[b"a", b"b"]));
        assert_ne!(signed("x", &[b"a"]), signed("y", &[b"a"]));
        assert_ne!(signed("x", &[]), signed("x", &[b""]));
        // The layout: the label with its length, then the content with its.
        let bytes = signed("x", &[b"ab"]);
        let label = b"Hermod 1.0 x";
        assert_eq!(bytes[0] as usize, label.len());
        assert_eq!(&bytes[1..=label.len()], label);
        assert_eq!(&bytes[label.len() + 1..], &[3, 2, b'a', b'b']);
    }

    #[test]
    fn device_lists_open_only_for_their_key() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        let sign = |list: &DeviceList| {
            let bytes = serde_json::to_vec(list).unwrap();
            SignedDeviceList {
                signature: key
                    .sign(&SignedDeviceList::signed_message(&bytes))
                    .to_bytes()
                    .to_vec(),
                list: bytes,
            }
        };
        let list = DeviceList {
            address: "kim@example.org".into(),
            version: 3,
            devices: vec![DeviceEntry {
                device: "device01".into(),
                key: vec![1; 32],
            }],
        };
        let signed = sign(&list);
        let opened = signed.open(&public).unwrap();
        assert_eq!(opened, list);
        assert!(opened.has("device01", &[1; 32]));
        assert!(!opened.has("device01", &[2; 32]));
        assert!(!opened.has("device02", &[1; 32]));
        assert!(signed.open(&[9; 32]).is_none());
        // A list naming a device twice is not taken.
        let mut twice = list.clone();
        twice.devices.push(twice.devices[0].clone());
        assert!(sign(&twice).open(&public).is_none());
    }
}
