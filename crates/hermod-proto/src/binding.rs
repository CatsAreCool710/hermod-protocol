//! Identity and scope of a room change. A forwarded login identifies an
//! account. The certified device must also sign for this room and this hub.
//! MLS message parsing and membership signing stay in OpenMLS.

use crate::{
    account_of_server,
    keys::{self, DeviceCert, SignedDeviceList},
    valid_key_device, valid_room, validate_domain,
};
use ed25519_dalek::{Signer, SigningKey};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};

/// Opaque, independent random identifiers for one incarnation, challenge
/// or attempt. A new transport session does not change an attempt.
#[derive(derive_more::Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[debug("<id>")]
pub struct Id(#[serde(with = "serde_with::As::<crate::B64>")] pub [u8; 16]);

impl Id {
    pub fn fresh() -> Self {
        let mut bytes = [0; 16];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

/// The home assigns an incarnation at creation. Even the same name and
/// public key cannot restore an earlier account's ownership grants.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Account(<redacted>)")]
pub struct Account {
    pub address: String,
    pub incarnation: Id,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub identity: [u8; 32],
}

impl Account {
    pub fn at_home(&self, home: &str) -> bool {
        normalized(home) && account_of_server(&self.address, home).as_ref() == Some(&self.address)
    }
}

fn normalized(domain: &str) -> bool {
    validate_domain(domain).is_ok_and(|d| d == domain)
}

/// Login asserted on a link authenticated as the account's home.
/// The host still checks the signed directory and consumes its own
/// single-use challenge. Never accept this record as proof of possession.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("RemoteLogin(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct RemoteLogin {
    pub account: Account,
    pub device: String,
}
impl RemoteLogin {
    pub fn belongs_to(&self, home: &str, address: &str) -> bool {
        self.account.address == address
            && self.account.at_home(home)
            && valid_key_device(&self.device)
    }

    /// Compare with the login selected by the follower on this exact
    /// connection. A listed sibling cannot answer on its behalf.
    pub fn matches(&self, hub: &str, home: &str, b: &Binding) -> bool {
        let c = &b.challenge;
        self.belongs_to(home, &c.account.address)
            && c.account == self.account
            && c.home == home
            && c.hub == hub
            && b.membership.cert.device == self.device
    }
}

/// Stable through moves and fresh groups. Creation binds the nonce and
/// host to the signed origin. Never send this as a staff reference.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Channel(<redacted>)")]
pub struct Channel {
    pub host: String,
    pub creation: Id,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub origin_hash: [u8; 32],
}

/// A particular MLS group, including its room and generation.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[debug("Group(<redacted>)")]
pub struct Group {
    pub room: String,
    pub generation: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub group: Vec<u8>,
}

impl Group {
    pub fn valid(&self) -> bool {
        belongs_to_room(&self.room, &self.group)
    }
}

/// Hermod chooses the opaque group id, OpenMLS encodes it.
pub fn belongs_to_room(room: &str, group: &[u8]) -> bool {
    valid_room(room)
        && group.len() == room.len() + 17
        && group.starts_with(room.as_bytes())
        && group[room.len()] == 0
}

/// Hermod payload of a BasicCredential. Preserve the bytes of existing
/// credentials when inspecting a tree or replacing an admission.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Membership(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Membership {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub identity_key: Vec<u8>,
    pub cert: DeviceCert,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl Membership {
    pub fn signed_message(room: &str, leaf_key: &[u8]) -> Vec<u8> {
        keys::signed("group member", &[room.as_bytes(), leaf_key])
    }

    pub fn valid_for(&self, room: &str, leaf_key: &[u8]) -> bool {
        leaf_key.len() == 32
            && self.cert.verify(&self.identity_key)
            && keys::verify(
                &self.cert.key,
                &Self::signed_message(room, leaf_key),
                &self.signature,
            )
    }
}

/// A credential already present in a confirmed, frozen group. Only
/// its own home can resolve it. This is neither a directory request by
/// name nor proof of an active account or permission to send.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("CutoverMember(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct CutoverMember {
    pub room: String,
    pub membership: Membership,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub membership_key: [u8; 32],
}

impl CutoverMember {
    pub fn home(&self) -> Option<&str> {
        let address = &self.membership.cert.address;
        let domain = crate::split_address(address).1?;
        (valid_room(&self.room)
            && normalized(domain)
            && account_of_server(address, domain).as_ref() == Some(address)
            && self.membership.valid_for(&self.room, &self.membership_key))
        .then_some(domain)
    }

    /// The lifetime itself must come from the authenticated home and
    /// agree with any earlier answer. No value is encoded in old leaves.
    pub fn matches(&self, account: &Account) -> bool {
        self.home().is_some_and(|home| account.at_home(home))
            && self.membership.cert.address == account.address
            && self.membership.identity_key == account.identity
    }

    pub fn reference(&self) -> crate::record::Digest {
        crate::record::Digest::of(
            "adoption member lookup",
            &[
                self.room.as_bytes(),
                &self.membership_key,
                self.membership.cert.address.as_bytes(),
                &self.membership.identity_key,
                self.membership.cert.device.as_bytes(),
                &self.membership.cert.key,
                &self.membership.cert.signature,
                &self.membership.signature,
            ],
        )
    }
}

/// One occupied leaf. A path refresh preserves this record. Replacing
/// even the same key at the same index starts another admission.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Admission(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub group: Group,
    pub leaf: u32,
    /// Unknown before adoption is different from epoch zero.
    pub admitted: Option<u64>,
    pub account: Account,
    pub device: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub device_key: [u8; 32],
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub membership_key: [u8; 32],
}

/// A status answer must identify the *whole* attempt. Changing evidence
/// without advancing the MLS epoch still invalidates the old revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub group: Group,
    pub base: u64,
    pub revision: u64,
    pub control_revision: u64,
    pub operation: Operation,
    pub attempt: Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Create,
    Adopt,
    Join,
    Remove,
    Renew,
    Rotate,
    StartOver,
    Repair,
    Control,
}

/// Bound by the authenticated login at the home and checked independently
/// by the hub. The hub retains the challenge for at most one minute.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Challenge(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub hub: String,
    pub home: String,
    pub account: Account,
    pub room: String,
    pub session: Id,
    pub nonce: Id,
    pub expires: i64,
}

pub const CHALLENGE_SECONDS: i64 = 60;

/// Mint only at the room's host. Keep the pending challenge in the
/// authenticated session. Take it out before checking the answer.
pub struct Pending(Challenge);

impl Pending {
    pub fn issue(
        hub: String,
        home: String,
        account: Account,
        room: String,
        session: Id,
        now: i64,
    ) -> Option<Self> {
        if !normalized(&hub) || !account.at_home(&home) || !valid_room(&room) {
            return None;
        }
        Some(Self(Challenge {
            hub,
            home,
            account,
            room,
            session,
            nonce: Id::fresh(),
            expires: now.checked_add(CHALLENGE_SECONDS)?,
        }))
    }

    pub fn challenge(&self) -> &Challenge {
        &self.0
    }
}

/// A claim from a device with an earlier confirmed MLS state. A fresh
/// enrollment can prove possession too, so that proof alone must never
/// stop the unopened-room timer. Check independent records at the host.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Opening(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Opening {
    pub group: Group,
    pub epoch: u64,
    pub leaf: u32,
    pub cutover: i64,
    pub frozen_epoch: u64,
}

impl Opening {
    pub fn matches(&self, frozen: &crate::wire::Adoption) -> bool {
        self.group.valid()
            && self.group.room == frozen.room
            && self.group.generation == frozen.generation
            && self.cutover == frozen.cutover
            && self.frozen_epoch == frozen.epoch
            && self.epoch <= frozen.epoch
    }
}

/// The exact fields vouched for by this device. The host obtains the
/// current list through the authenticated directory, never from the proof.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Binding(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub challenge: Challenge,
    pub opening: Option<Opening>,
    pub membership: Membership,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub membership_key: [u8; 32],
    pub list_version: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub list_hash: [u8; 32],
}

impl Binding {
    fn message(&self) -> Vec<u8> {
        let c = &self.challenge;
        let cert = &self.membership.cert;
        let proof = keys::signed(
            "room device binding",
            &[
                c.hub.as_bytes(),
                c.home.as_bytes(),
                c.account.address.as_bytes(),
                &c.account.incarnation.0,
                &c.account.identity,
                c.room.as_bytes(),
                &c.session.0,
                &c.nonce.0,
                &c.expires.to_be_bytes(),
                cert.device.as_bytes(),
                &cert.key,
                &self.membership_key,
                &self.list_version.to_be_bytes(),
                &self.list_hash,
            ],
        );
        let Some(open) = &self.opening else {
            return proof;
        };
        keys::signed(
            "existing room opening",
            &[
                &proof,
                &open.group.group,
                &open.group.generation.to_be_bytes(),
                &open.epoch.to_be_bytes(),
                &open.leaf.to_be_bytes(),
                &open.cutover.to_be_bytes(),
                &open.frozen_epoch.to_be_bytes(),
            ],
        )
    }

    /// Stale members can prove possession even before the host has a
    /// public tree. The credential itself is public and can be copied.
    pub fn possession(&self) -> Vec<u8> {
        keys::signed("room membership possession", &[&self.message()])
    }

    /// Sign only after matching the challenge to the expected hub, login
    /// and local membership. The host repeats these checks independently.
    pub fn prove(&self, key: &SigningKey, possession: [u8; 64]) -> Option<Proof> {
        (key.verifying_key().as_bytes().as_slice() == self.membership.cert.key).then(|| Proof {
            binding: self.clone(),
            signature: key.sign(&self.message()).to_bytes(),
            possession,
        })
    }

    pub fn current(&self, list: &SignedDeviceList) -> bool {
        let account = &self.challenge.account;
        let cert = &self.membership.cert;
        cert.address == account.address
            && self.opening.as_ref().is_none_or(|o| {
                o.group.room == self.challenge.room && o.group.valid() && o.epoch <= o.frozen_epoch
            })
            && valid_key_device(&cert.device)
            && self.membership.identity_key == account.identity
            && self
                .membership
                .valid_for(&self.challenge.room, &self.membership_key)
            && list.list.len() <= keys::MAX_DEVICE_LIST
            && crate::keylog::device_list_hash(list) == self.list_hash
            && list.open(&account.identity).is_some_and(|l| {
                l.version == self.list_version
                    && l.address == account.address
                    && l.has(&cert.device, &cert.key)
            })
    }

    fn mutation(&self, attempt: &Attempt, body: &[u8]) -> Option<Vec<u8>> {
        if !attempt.group.valid()
            || attempt.group.room != self.challenge.room
            || body.is_empty()
            || body.len() > crate::MAX_FRAME
        {
            return None;
        }
        let fields = serde_json::to_vec(attempt).ok()?;
        Some(keys::signed(
            "room device mutation",
            &[
                &self.message(),
                &fields,
                &keys::hashed("room mutation body", &[body]),
            ],
        ))
    }

    /// Body is the exact submitted bytes, including the part manifest.
    pub fn authorize(
        &self,
        key: &SigningKey,
        attempt: &Attempt,
        body: &[u8],
    ) -> Option<Authorization> {
        if key.verifying_key().as_bytes().as_slice() != self.membership.cert.key {
            return None;
        }
        Some(Authorization(
            key.sign(&self.mutation(attempt, body)?).to_bytes(),
        ))
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Proof(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub binding: Binding,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub possession: [u8; 64],
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: [u8; 64],
}

/// An authenticated session. Drop it on disconnect, reauthentication,
/// changed identity or changed list. It supplies no room entitlement.
pub struct Session(Binding);

impl Pending {
    pub fn accept(self, proof: Proof, current: &SignedDeviceList, now: i64) -> Option<Session> {
        let b = proof.binding;
        (self.0 == b.challenge
            && now < self.0.expires
            && b.current(current)
            && keys::verify(&b.membership_key, &b.possession(), &proof.possession)
            && keys::verify(&b.membership.cert.key, &b.message(), &proof.signature))
        .then_some(Session(b))
    }
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Authorization(<redacted>)")]
pub struct Authorization(#[serde(with = "serde_with::As::<crate::B64>")] pub [u8; 64]);

impl Session {
    pub fn binding(&self) -> &Binding {
        &self.0
    }

    /// Check the live directory again inside the write. The caller also
    /// checks session ownership, room access and the current state revision.
    pub fn verifies(
        &self,
        current: &SignedDeviceList,
        now: i64,
        attempt: &Attempt,
        body: &[u8],
        signature: &Authorization,
    ) -> bool {
        now < self.0.challenge.expires
            && self.0.current(current)
            && self.0.mutation(attempt, body).is_some_and(|message| {
                keys::verify(&self.0.membership.cert.key, &message, &signature.0)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{DeviceEntry, DeviceList};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn issue() -> Pending {
        Pending::issue(
            "hub.hermod.test".into(),
            "example.org".into(),
            Account {
                address: "kim@example.org".into(),
                incarnation: Id([3; 16]),
                identity: key(4).verifying_key().to_bytes(),
            },
            crate::to_b64(&[5; 32]),
            Id([7; 16]),
            100,
        )
        .unwrap()
    }

    fn binding(c: &Challenge) -> Binding {
        let mut cert = DeviceCert {
            address: c.account.address.clone(),
            device: "device_1".into(),
            key: key(8).verifying_key().to_bytes().to_vec(),
            signature: vec![],
        };
        cert.signature = key(4)
            .sign(&DeviceCert::signed_message(
                &cert.address,
                &cert.device,
                &cert.key,
            ))
            .to_bytes()
            .to_vec();
        let membership_key = key(9).verifying_key().to_bytes();
        let signature = key(8)
            .sign(&Membership::signed_message(&c.room, &membership_key))
            .to_bytes()
            .to_vec();
        Binding {
            challenge: c.clone(),
            opening: None,
            membership: Membership {
                identity_key: c.account.identity.to_vec(),
                cert,
                signature,
            },
            membership_key,
            list_version: 5,
            list_hash: crate::keylog::device_list_hash(&list(5, 8)),
        }
    }

    fn list(version: u64, seed: u8) -> SignedDeviceList {
        let list = serde_json::to_vec(&DeviceList {
            address: "kim@example.org".into(),
            version,
            devices: vec![DeviceEntry {
                device: "device_1".into(),
                key: key(seed).verifying_key().to_bytes().to_vec(),
            }],
        })
        .unwrap();
        let signature = key(4)
            .sign(&SignedDeviceList::signed_message(&list))
            .to_bytes()
            .to_vec();
        SignedDeviceList { list, signature }
    }

    fn attempt(room: &str) -> Attempt {
        let group = [room.as_bytes(), b"\0", &[1; 16]].concat();
        Attempt {
            group: Group {
                room: room.into(),
                generation: 5,
                group,
            },
            base: 23,
            revision: 5,
            control_revision: 6,
            operation: Operation::Adopt,
            attempt: Id::fresh(),
        }
    }

    #[test]
    fn forwarded_logins_select_one_device_on_one_account_lifetime() {
        let pending = issue();
        let b = binding(pending.challenge());
        let hub = "hub.hermod.test";
        let home = "example.org";
        let login = RemoteLogin {
            account: b.challenge.account.clone(),
            device: "device_1".into(),
        };
        assert!(login.matches(hub, home, &b));
        assert!(!login.matches(home, hub, &b));
        assert!(!login.matches("example.net", home, &b));
        assert!(!login.matches(hub, "example.net", &b));
        assert!(!login.belongs_to(home, "sam@example.org"));
        assert!(!format!("{login:?}").contains("device_1"));
        let mut other = login.clone();
        other.account.incarnation = Id::fresh();
        assert!(!other.matches(hub, home, &b));
        other = login.clone();
        other.account.identity[0] ^= 1;
        assert!(!other.matches(hub, home, &b));
        other = login;
        other.device = "device_2".into();
        assert!(!other.matches(hub, home, &b));
        other.device.clear();
        assert!(!other.belongs_to(home, "kim@example.org"));
    }

    #[test]
    fn the_home_link_alone_cannot_bind_an_account_to_a_leaf() {
        let current = list(5, 8);
        let pending = issue();
        let b = binding(pending.challenge());
        let proof = b
            .prove(&key(8), key(9).sign(&b.possession()).to_bytes())
            .unwrap();
        assert!(
            b.prove(&key(9), key(9).sign(&b.possession()).to_bytes())
                .is_none()
        );
        assert!(issue().accept(proof.clone(), &current, 110).is_none());
        assert!(pending.accept(proof, &current, 160).is_none());
        let pending = issue();
        let b = binding(pending.challenge());
        let copied = b
            .prove(&key(8), key(8).sign(&b.possession()).to_bytes())
            .unwrap();
        assert!(pending.accept(copied, &current, 110).is_none());
        for change in 0..9 {
            let pending = issue();
            let mut b = binding(pending.challenge());
            match change {
                0 => b.challenge.hub = "example.net".into(),
                1 => b.challenge.session = Id::fresh(),
                2 => b.challenge.home = "example.net".into(),
                3 => b.challenge.account.incarnation = Id::fresh(),
                4 => b.challenge.room = crate::to_b64(&[6; 32]),
                5 => b.membership.cert.device = "device_2".into(),
                6 => b.membership_key[0] ^= 1,
                7 => b.membership.signature[0] ^= 1,
                _ => b.membership.cert.signature[0] ^= 1,
            }
            let proof = b
                .prove(&key(8), key(9).sign(&b.possession()).to_bytes())
                .unwrap();
            assert!(
                pending.accept(proof, &current, 110).is_none(),
                "change {change}"
            );
        }
    }

    #[test]
    fn both_signers_bind_an_existing_open_to_the_exact_frozen_state() {
        let current = list(5, 8);
        for change in 0..10 {
            let pending = issue();
            let mut b = binding(pending.challenge());
            let frozen = crate::wire::Adoption {
                room: b.challenge.room.clone(),
                generation: 5,
                epoch: 9,
                cutover: 70,
                opened: None,
            };
            let open = Opening {
                group: attempt(&frozen.room).group,
                epoch: 8,
                leaf: 2,
                cutover: 70,
                frozen_epoch: 9,
            };
            assert!(open.matches(&frozen));
            let ordinary = b
                .prove(&key(8), key(9).sign(&b.possession()).to_bytes())
                .unwrap();
            b.opening = Some(open);
            let mut proof = b
                .prove(&key(8), key(9).sign(&b.possession()).to_bytes())
                .unwrap();
            let claim = proof.binding.opening.as_mut().unwrap();
            match change {
                0 => (),
                1 => proof.possession = ordinary.possession,
                2 => proof.signature = ordinary.signature,
                3 => claim.group.group[51] ^= 1,
                4 => claim.group.generation += 1,
                5 => claim.epoch += 1,
                6 => claim.leaf += 1,
                7 => claim.cutover += 1,
                8 => claim.frozen_epoch += 1,
                _ => proof.binding.opening = None,
            }
            assert_eq!(
                pending.accept(proof, &current, 110).is_some(),
                change == 0,
                "change {change}"
            );
        }
    }

    #[test]
    fn a_private_case_route_needs_the_device_on_that_host_and_attempt() {
        use crate::wire::{Change, Mutation};
        let pending = issue();
        let b = binding(pending.challenge());
        let current = list(5, 8);
        let proof = b
            .prove(&key(8), key(9).sign(&b.possession()).to_bytes())
            .unwrap();
        let session = pending.accept(proof, &current, 110).unwrap();
        let mut a = attempt(&b.challenge.room);
        a.operation = Operation::Control;
        let ask = |case, host: &str, a: &Attempt| {
            let channel = Channel {
                host: host.into(),
                creation: Id::fresh(),
                origin_hash: [4; 32],
            };
            let body = serde_json::to_vec(&Change::CaseRoute { channel, case }).unwrap();
            let signature = b.authorize(&key(8), a, &body).unwrap();
            Mutation {
                attempt: a.clone(),
                signature,
                body,
            }
        };
        let hub = &b.challenge.hub;
        let mut valid = ask(a.attempt, hub, &a);
        assert!(
            matches!(valid.verified(&session,&current,110),Some(Change::CaseRoute{case,..}) if case==a.attempt)
        );
        assert!(valid.verified(&session, &current, 160).is_none());
        assert!(valid.verified(&session, &list(6, 8), 110).is_none());
        valid.attempt.group.generation += 1;
        assert!(valid.verified(&session, &current, 110).is_none());
        assert!(
            ask(Id::fresh(), hub, &a)
                .verified(&session, &current, 110)
                .is_none()
        );
        assert!(
            ask(a.attempt, "other.hermod.test", &a)
                .verified(&session, &current, 110)
                .is_none()
        );
        a.operation = Operation::Remove;
        assert!(
            ask(a.attempt, hub, &a)
                .verified(&session, &current, 110)
                .is_none()
        );
    }

    #[test]
    fn an_answer_only_authorizes_the_exact_current_attempt_and_bytes() {
        let pending = issue();
        let b = binding(pending.challenge());
        let proof = b
            .prove(&key(8), key(9).sign(&b.possession()).to_bytes())
            .unwrap();
        let wire = serde_json::to_vec(&proof).unwrap();
        let proof = serde_json::from_slice(&wire).unwrap();
        let current = list(5, 8);
        let session = pending.accept(proof, &current, 110).unwrap();
        let a = attempt(&b.challenge.room);
        let body = b"submitted bytes";
        let signature = b.authorize(&key(8), &a, body).unwrap();
        assert!(session.verifies(&current, 111, &a, body, &signature));
        assert!(!session.verifies(&current, 160, &a, body, &signature));
        assert!(!session.verifies(&current, 111, &a, b"submitted byte!", &signature));
        assert!(!session.verifies(&list(6, 8), 111, &a, body, &signature));
        assert!(!session.verifies(&list(5, 9), 111, &a, body, &signature));
        // Same version and same device, but a different signed list.
        let mut changed = current.clone();
        changed.list.push(b' ');
        changed.signature = key(4)
            .sign(&SignedDeviceList::signed_message(&changed.list))
            .to_bytes()
            .to_vec();
        assert!(changed.open(&b.challenge.account.identity).is_some());
        assert!(!session.verifies(&changed, 111, &a, body, &signature));
        for change in 0..8 {
            let mut other = a.clone();
            match change {
                0 => other.base += 1,
                1 => other.revision += 1,
                2 => other.control_revision += 1,
                3 => other.operation = Operation::Remove,
                4 => other.attempt = Id::fresh(),
                5 => other.group.generation += 1,
                6 => other.group.group[50] ^= 1,
                _ => other.group.room = crate::to_b64(&[6; 32]),
            }
            assert!(
                !session.verifies(&current, 111, &other, body, &signature),
                "change {change}"
            );
        }
        let retry = issue();
        let again = binding(retry.challenge());
        let session = retry
            .accept(
                again
                    .prove(&key(8), key(9).sign(&again.possession()).to_bytes())
                    .unwrap(),
                &current,
                111,
            )
            .unwrap();
        assert!(!session.verifies(&current, 112, &a, body, &signature));
        assert!(session.verifies(
            &current,
            112,
            &a,
            body,
            &again.authorize(&key(8), &a, body).unwrap()
        ));
        let invalid = vec![0; crate::MAX_FRAME + 1];
        assert!(again.authorize(&key(8), &a, &invalid).is_none());
        assert!(!format!("{session:?}", session = session.binding()).contains(&b.challenge.room));
    }
}
