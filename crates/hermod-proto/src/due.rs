//! Changes to a room's encrypted group that its server says are due, and
//! what backs each of them.
//!
//! The server handles logistics: policy, timing and order. It holds none
//! of a group's keys and makes no change itself. It says a change is due
//! ([`Due`], sent as [`crate::RoomEvent::Due`]), with the signed backing
//! that calls for it, and asks one member's device to carry it out
//! (`carry`). That device checks the backing for itself and makes an
//! ordinary commit: removals by value, or an update of its own keys. It
//! puts the backing of every removal into the commit's authenticated
//! data ([`CommitBacking`]), which it signs and every member sees with
//! the commit. So every member checks, from the commit alone, why each
//! place was taken out, with no lookup and no trust in the server.
//!
//! A removal is called for only by one of these, each checked by the
//! member's device itself:
//!
//! | Backing | Signed by | Covers |
//! |---------|-----------|--------|
//! | The channel's rules, at a version | An Admin or Owner, under the newest staff list | Bans |
//! | A [`SignedChannelAction`] | One of the channel's staff, above the account | Kicks |
//! | A guest's [`crate::JoinAccept`] | The guest | A guest pass that ended |
//! | A [`crate::keys::SignedDeviceList`] | The account | A device that is no longer the account's |
//! | A [`SignedLeave`] | The leaving device | A device that left |
//! | A [`ServerAccountClosure`] | The account's own server | An account its server deleted or banned |
//! | Nobody: a claim of idleness | The device's own clock | A device idle past the limit |
//!
//! A server can hold a change back, say it late, say it again or not at
//! all, and send it to the device it likes: it can always keep a room
//! from working. It cannot take anyone out, or let anyone in, that no
//! signature calls for.

use serde::{Deserialize, Serialize};

use crate::federation::ServerKey;
use crate::keys::{self, DeviceList, SignedDeviceList};
use crate::{JoinAccept, JoinNote, account_key, same_domain, split_address};

/// Least seconds between two refreshes of a room's keys that one device
/// carries out ([`Due::Refresh`]): a server that asks over and over
/// makes no more work than that.
pub const REFRESH_FLOOR_SECONDS: u64 = 4 * 3600;

/// Fewest days a device may be idle in a group before it is taken out
/// ([`Due::Idle`]): a device renews its keys at least weekly while it is
/// used, so one that is used is never idle by this measure.
pub const LEAST_IDLE_DAYS: u32 = 30;

/// Most days a server may let a device be idle before it is taken out
/// ([`crate::ServerSettings::idle_days`]).
pub const MOST_IDLE_DAYS: u32 = 365;

/// Fewest and most hours between refreshes of a room's keys a server
/// may ask for ([`crate::ServerSettings::refresh_hours`]): from
/// [`REFRESH_FLOOR_SECONDS`] to a week.
pub const LEAST_REFRESH_HOURS: u32 = (REFRESH_FLOOR_SECONDS / 3600) as u32;
pub const MOST_REFRESH_HOURS: u32 = 7 * 24;

/// Most seconds between the time one of a channel's staff signs an
/// action ([`ChannelAction::at`]) and the clock of the server that takes
/// it. Members' devices take an action whenever it reaches them: it is
/// bound to the group's epoch, not to the clock.
pub const ACTION_SKEW_SECONDS: u64 = 300;

/// Largest signed channel action, leave or closure, in bytes of JSON.
pub const MAX_CHANNEL_ACTION: usize = 2048;

/// Most bytes of a group's id: a room id and 16 random bytes.
pub const MAX_GROUP_ID: usize = 64;

/// Most places one commit takes out ([`CommitBacking`]); more dues are
/// carried out in more commits.
pub const MOST_REMOVALS: usize = 64;

/// Seconds a server waits for the commit that carries a due out before
/// it asks another device ([`Due`]).
pub const CARRY_SECONDS: u64 = 30;

/// What a [`ChannelAction`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Out of the room and of its encrypted group: the devices the
    /// account had in the group at the action's epoch are taken out, and
    /// a join on a ticket made before it is refused. Anyone on the
    /// channel's staff may sign one, for an account below their level.
    Kick,
    /// A guest made a member whose time does not end. Signed by an Admin
    /// or Owner.
    KeepGuest,
    /// Forget that the account joined with a listen-only ticket, so that
    /// only the channel's rules say whether it is a Listener. Signed by
    /// an Admin or Owner.
    ClearListener,
}

impl ActionKind {
    fn label(self) -> &'static [u8] {
        match self {
            ActionKind::Kick => b"kick",
            ActionKind::KeepGuest => b"keep guest",
            ActionKind::ClearListener => b"clear listener",
        }
    }
}

/// What one of a channel's staff did, for anyone to check: a portable
/// channel action, not tied to the connection it was sent on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAction {
    /// The channel's room id.
    pub room: String,
    /// The id of the room's encrypted group, as the signer had it.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub group: Vec<u8>,
    /// The signer's epoch of that group when it signed.
    pub epoch: u64,
    /// The account acted on, `name@domain` as [`crate::account_key`]
    /// spells it.
    pub account: String,
    pub kind: ActionKind,
    /// Unix time it was signed.
    pub at: u64,
}

impl ChannelAction {
    /// What the signer's identity key signs, in the [`keys::signed`]
    /// layout, under the label `channel action`.
    pub fn signed_message(&self) -> Vec<u8> {
        keys::signed(
            "channel action",
            &[
                self.room.as_bytes(),
                &self.group,
                &self.epoch.to_be_bytes(),
                self.account.as_bytes(),
                self.kind.label(),
                &self.at.to_be_bytes(),
            ],
        )
    }
}

/// A [`ChannelAction`] with its signer's identity key and signature.
/// Whether that key is on the channel's staff, and above the account
/// acted on, whoever checks it looks up in the channel's signed staff
/// list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedChannelAction {
    pub action: ChannelAction,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub by: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedChannelAction {
    /// The action, if the key it names signed it, for `room`, and it is
    /// well formed: an account with a domain, and a group id of a
    /// group's size.
    pub fn open(&self, room: &str) -> Option<&ChannelAction> {
        let a = &self.action;
        (a.room == room
            && !a.group.is_empty()
            && a.group.len() <= MAX_GROUP_ID
            && split_address(&a.account).1.is_some()
            && keys::verify(&self.by, &a.signed_message(), &self.signature))
        .then_some(a)
    }
}

/// What a device signs before it leaves a conversation, with its own
/// device key, so that any member can take its place out of the group.
/// A server cannot make one up, and one for a group the device joined
/// again since names a place that is not its own any more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLeave {
    pub room: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub group: Vec<u8>,
    /// The device's place in the group.
    pub leaf: u32,
    /// Unix time it was signed.
    pub at: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedLeave {
    /// What the device key signs, under the label `leave`.
    pub fn signed_message(room: &str, group: &[u8], leaf: u32, at: u64) -> Vec<u8> {
        keys::signed(
            "leave",
            &[
                room.as_bytes(),
                group,
                &leaf.to_be_bytes(),
                &at.to_be_bytes(),
            ],
        )
    }

    /// Whether the device whose signing key is `device_key` signed this
    /// leave of `room`'s group `group`.
    pub fn holds(&self, room: &str, group: &[u8], device_key: &[u8]) -> bool {
        self.room == room
            && self.group == group
            && keys::verify(
                device_key,
                &Self::signed_message(&self.room, &self.group, self.leaf, self.at),
                &self.signature,
            )
    }
}

/// Why a server closed an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosureKind {
    /// Its staff deleted the account.
    Deleted,
    /// Its staff banned the account from the server.
    Banned,
}

impl ClosureKind {
    fn label(self) -> &'static [u8] {
        match self {
            ClosureKind::Deleted => b"deleted",
            ClosureKind::Banned => b"banned",
        }
    }
}

/// A server's word, signed with its server key, that one of its own
/// accounts is closed: its devices leave every group. Taken only for an
/// account on the domain whose key signed it, so it gives a server
/// nothing over anyone else's account. A suspension, which ends, is no
/// closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerAccountClosure {
    /// `name@domain`, as [`crate::account_key`] spells it.
    pub account: String,
    pub kind: ClosureKind,
    /// Unix time it was signed.
    pub at: u64,
    /// The id of the server key that signed it
    /// ([`crate::federation::key_id`]).
    pub key: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl ServerAccountClosure {
    /// What the server key signs, under the label `account closed`.
    pub fn signed_message(account: &str, kind: ClosureKind, at: u64) -> Vec<u8> {
        keys::signed(
            "account closed",
            &[account.as_bytes(), kind.label(), &at.to_be_bytes()],
        )
    }

    /// Whether `domain`'s server signed this closure with one of `keys`,
    /// the keys it publishes, before that key expired, and the account
    /// is on `domain`: a closure of another server's account counts for
    /// nothing.
    pub fn holds(&self, domain: &str, keys: &[ServerKey]) -> bool {
        split_address(&self.account)
            .1
            .is_some_and(|d| same_domain(d, domain))
            && keys.iter().any(|k| {
                k.id == self.key
                    && i64::try_from(self.at).is_ok_and(|at| at < k.expires)
                    && keys::verify(
                        &k.key,
                        &Self::signed_message(&self.account, self.kind, self.at),
                        &self.signature,
                    )
            })
    }
}

/// A change to a room's encrypted group that its server says is due
/// ([`crate::RoomEvent::Due`]). See the [module documentation](self).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Due {
    /// A guest pass ended: the guest's own signature for it. Its devices
    /// that joined with it come out, if its time is over by the device's
    /// own clock, by no more than [`crate::GUEST_ENDED_SECONDS`], the
    /// rules do not keep the guest, and the guest is not on the
    /// channel's staff.
    GuestEnded {
        account: String,
        accept: Box<JoinAccept>,
    },
    /// The channel's rules at `version` ban someone in the group.
    Banned { version: u64 },
    /// New rules or a new staff list: every device fetches them before
    /// it acts on any due with a higher id.
    Rules,
    /// One of the channel's staff kicked an account.
    Kicked { action: Box<SignedChannelAction> },
    /// An account's newest list of its devices: its devices not on it
    /// come out.
    Devices {
        address: String,
        list: SignedDeviceList,
    },
    /// A device left.
    Left { leave: SignedLeave },
    /// An account's own server closed it.
    Closed { closure: ServerAccountClosure },
    /// Devices whose keys a member's device has itself seen unchanged
    /// for `days` by its own clock come out (no fewer than
    /// [`LEAST_IDLE_DAYS`]). The server names nobody: it could name
    /// anyone, so its word would add nothing to what each member sees.
    Idle { days: u32 },
    /// Time for fresh keys: one device updates its own keys in the room,
    /// no more often than [`REFRESH_FLOOR_SECONDS`].
    Refresh,
    /// A device joined the group, or a member's new device appeared:
    /// the device asked hands it the keys of the history the rules let
    /// it have ([`crate::handoff::window`]), sealed to the key it made
    /// for that ([`crate::RoomRequest::HistoryBundle`]). No commit
    /// carries it. `address` and `device` say whose device it is, and
    /// `epoch` the epoch its join made: the carrier finds its place by
    /// its own copy of the group. `key` is the joiner's hand-off key, as
    /// it came ([`crate::RoomRequest::HistoryKey`]): the carrier checks
    /// it against the device key in that place. `keep` is the most
    /// history the joiner keeps, as its device said when it opened the
    /// room ([`crate::RoomRequest::Open`]) and lowered by its account's
    /// setting on its server: it is handed no more.
    History {
        address: String,
        device: String,
        epoch: u64,
        key: Box<crate::handoff::SignedHandoffKey>,
        keep: crate::Retention,
    },
}

/// Why a device will not carry a due out ([`crate::RoomRequest::DueRefused`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DueRefusal {
    /// What backs it does not check out.
    BadBacking,
    /// This device is not in the group, or was not when it was called
    /// for.
    NotInGroup,
    /// It is too old to act on, or what it calls for is done already.
    TooOld,
    /// Not yet: a refresh within [`REFRESH_FLOOR_SECONDS`], or rules this
    /// device has not fetched.
    NotYet,
}

/// Why a device that came into a group on backing already used is taken
/// out again ([`used_backing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsedBacking {
    /// It joined with a guest pass whose time is over.
    GuestEnded,
    /// It joined on a ticket made before a kick of the account.
    Kicked,
    /// It is not on the newest list of its account's devices.
    OffList,
}

/// Whether a device of `account`, `device` with signing key
/// `device_key`, that came into a group with `note` at `now` by this
/// device's clock, came in on backing already used: a guest acceptance
/// whose time is over, a ticket made before one of `kicks` (those of the
/// account this device holds), or while not on `newest`, its account's
/// newest list of devices this device has seen. `None` for a join that
/// uses nothing up.
pub fn used_backing(
    (account, device, device_key): (&str, &str, &[u8]),
    note: &JoinNote,
    now: u64,
    kicks: &[ChannelAction],
    newest: Option<&DeviceList>,
) -> Option<UsedBacking> {
    let account = account_key(account);
    if note
        .accept
        .as_ref()
        .is_some_and(|a| a.is_guest() && a.until() <= now)
    {
        return Some(UsedBacking::GuestEnded);
    }
    if let Some(ticket) = &note.ticket
        && kicks.iter().any(|k| {
            k.kind == ActionKind::Kick && account_key(&k.account) == account && ticket.made < k.at
        })
    {
        return Some(UsedBacking::Kicked);
    }
    if newest.is_some_and(|l| account_key(&l.address) == account && !l.has(device, device_key)) {
        return Some(UsedBacking::OffList);
    }
    None
}

/// What backs one removal in a commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backing {
    /// The channel's rules at `version` or later ban the account.
    Rules {
        version: u64,
    },
    Kick {
        action: Box<SignedChannelAction>,
    },
    GuestEnded {
        accept: Box<JoinAccept>,
    },
    Devices {
        address: String,
        list: SignedDeviceList,
    },
    Left {
        leave: SignedLeave,
    },
    Closed {
        closure: ServerAccountClosure,
    },
    /// The committer saw the place's keys unchanged for `days`.
    Idle {
        days: u32,
    },
    /// The committer turned down the join that brought the place in: in
    /// an invite-only channel, a join with no ticket, a ticket that does
    /// not check out, or backing already used ([`used_backing`]). Every
    /// member checks it against its own record of that join; no server
    /// is asked.
    Refused,
}

/// One place a commit takes out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    pub leaf: u32,
    pub backing: Backing,
}

/// What a commit carries out, in its authenticated data: the backing of
/// every place it takes out, and whether it is a scheduled refresh. The
/// committer signs it with the commit; every member checks each removal
/// by it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitBacking {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dues: Vec<Removal>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refresh: bool,
}

impl CommitBacking {
    /// The bytes that go in the commit's authenticated data; empty for a
    /// commit that carries nothing out.
    pub fn to_bytes(&self) -> Vec<u8> {
        if *self == CommitBacking::default() {
            return Vec::new();
        }
        serde_json::to_vec(self).expect("backing always serializes")
    }

    /// Reads a commit's authenticated data: empty is nothing carried
    /// out, and anything that does not read, or has more than
    /// [`MOST_REMOVALS`] removals or one place twice, is `None`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(CommitBacking::default());
        }
        if bytes.len() > crate::MAX_GROUP_MESSAGE {
            return None;
        }
        let backing: CommitBacking = serde_json::from_slice(bytes).ok()?;
        let mut leaves: Vec<u32> = backing.dues.iter().map(|d| d.leaf).collect();
        leaves.sort_unstable();
        leaves.dedup();
        (backing.dues.len() <= MOST_REMOVALS && leaves.len() == backing.dues.len())
            .then_some(backing)
    }

    /// The backing of the removal of `leaf`, if the commit carries one.
    pub fn of(&self, leaf: u32) -> Option<&Backing> {
        self.dues
            .iter()
            .find(|d| d.leaf == leaf)
            .map(|d| &d.backing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn action(kind: ActionKind) -> ChannelAction {
        ChannelAction {
            room: "r".into(),
            group: vec![1; 48],
            epoch: 7,
            account: "sam@example.org".into(),
            kind,
            at: 1000,
        }
    }

    fn signed(key: &SigningKey, action: ChannelAction) -> SignedChannelAction {
        SignedChannelAction {
            signature: key.sign(&action.signed_message()).to_bytes().to_vec(),
            by: key.verifying_key().to_bytes().to_vec(),
            action,
        }
    }

    /// An action opens only as signed, for its own room, with every
    /// field as signed and the key it names.
    #[test]
    fn a_channel_action_opens_only_as_signed() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let good = signed(&key, action(ActionKind::Kick));
        assert_eq!(good.open("r"), Some(&action(ActionKind::Kick)));
        assert_eq!(good.open("s"), None, "another room");
        for changed in [
            ChannelAction {
                epoch: 8,
                ..action(ActionKind::Kick)
            },
            ChannelAction {
                group: vec![2; 48],
                ..action(ActionKind::Kick)
            },
            ChannelAction {
                account: "kim@example.org".into(),
                ..action(ActionKind::Kick)
            },
            ChannelAction {
                at: 1001,
                ..action(ActionKind::Kick)
            },
            action(ActionKind::KeepGuest),
        ] {
            let mut forged = good.clone();
            forged.action = changed;
            assert_eq!(forged.open("r"), None);
        }
        let mut other = good.clone();
        other.by = SigningKey::from_bytes(&[8; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        assert_eq!(other.open("r"), None, "another key named");
        let bare = signed(
            &key,
            ChannelAction {
                account: "sam".into(),
                ..action(ActionKind::Kick)
            },
        );
        assert_eq!(bare.open("r"), None, "an address with no domain");
        // The label is the channel action's own: the same fields signed
        // as a leave do not open.
        let leave = SignedLeave {
            room: "r".into(),
            group: vec![1; 48],
            leaf: 3,
            at: 1000,
            signature: Vec::new(),
        };
        let mut as_action = good.clone();
        as_action.signature = key
            .sign(&SignedLeave::signed_message(
                &leave.room,
                &leave.group,
                leave.leaf,
                leave.at,
            ))
            .to_bytes()
            .to_vec();
        assert_eq!(as_action.open("r"), None);
    }

    /// A leave holds only for its own room and group, by the device key
    /// that signed it.
    #[test]
    fn a_leave_holds_only_as_signed() {
        let device = SigningKey::from_bytes(&[3; 32]);
        let public = device.verifying_key().to_bytes();
        let group = vec![1; 48];
        let leave = SignedLeave {
            room: "r".into(),
            group: group.clone(),
            leaf: 3,
            at: 1000,
            signature: device
                .sign(&SignedLeave::signed_message("r", &group, 3, 1000))
                .to_bytes()
                .to_vec(),
        };
        assert!(leave.holds("r", &group, &public));
        assert!(!leave.holds("s", &group, &public));
        assert!(!leave.holds("r", &[2; 48], &public));
        let other = SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes();
        assert!(!leave.holds("r", &group, &other));
        let moved = SignedLeave {
            leaf: 4,
            ..leave.clone()
        };
        assert!(!moved.holds("r", &group, &public));
    }

    /// A closure holds only for an account on the domain whose key
    /// signed it.
    #[test]
    fn a_closure_holds_only_for_the_servers_own_accounts() {
        let server = SigningKey::from_bytes(&[5; 32]);
        let keys = [ServerKey {
            id: "k1".into(),
            key: server.verifying_key().to_bytes().to_vec(),
            expires: i64::MAX,
        }];
        let closure = |account: &str| ServerAccountClosure {
            account: account.into(),
            kind: ClosureKind::Deleted,
            at: 1000,
            key: "k1".into(),
            signature: server
                .sign(&ServerAccountClosure::signed_message(
                    account,
                    ClosureKind::Deleted,
                    1000,
                ))
                .to_bytes()
                .to_vec(),
        };
        let ours = closure("sam@example.org");
        assert!(ours.holds("example.org", &keys));
        assert!(ours.holds("Example.org", &keys));
        // Another server's account, though this server signed it.
        assert!(!closure("sam@example.net").holds("example.org", &keys));
        assert!(!closure("sam").holds("example.org", &keys));
        // Signed by a key the server does not publish.
        assert!(!ours.holds("example.org", &[]));
        let expired = [ServerKey {
            expires: 1000,
            ..keys[0].clone()
        }];
        assert!(
            !ours.holds("example.org", &expired),
            "signed once its key expired"
        );
        let banned = ServerAccountClosure {
            kind: ClosureKind::Banned,
            ..ours.clone()
        };
        assert!(!banned.holds("example.org", &keys));
    }

    /// The backing in a commit reads back as written; nothing at all is
    /// empty, and too many removals or one place twice do not read.
    #[test]
    fn commit_backing_reads_back() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let backing = CommitBacking {
            dues: vec![
                Removal {
                    leaf: 2,
                    backing: Backing::Kick {
                        action: Box::new(signed(&key, action(ActionKind::Kick))),
                    },
                },
                Removal {
                    leaf: 5,
                    backing: Backing::Idle { days: 90 },
                },
                Removal {
                    leaf: 6,
                    backing: Backing::Refused,
                },
            ],
            refresh: true,
        };
        assert_eq!(
            serde_json::to_string(&Backing::Refused).unwrap(),
            r#""refused""#
        );
        let bytes = backing.to_bytes();
        assert_eq!(CommitBacking::from_bytes(&bytes), Some(backing.clone()));
        assert_eq!(backing.of(5), Some(&Backing::Idle { days: 90 }));
        assert_eq!(backing.of(3), None);
        assert!(CommitBacking::default().to_bytes().is_empty());
        assert_eq!(
            CommitBacking::from_bytes(&[]),
            Some(CommitBacking::default())
        );
        assert_eq!(CommitBacking::from_bytes(b"{"), None);
        let twice = CommitBacking {
            dues: vec![
                Removal {
                    leaf: 2,
                    backing: Backing::Idle { days: 90 },
                },
                Removal {
                    leaf: 2,
                    backing: Backing::Idle { days: 90 },
                },
            ],
            refresh: false,
        };
        assert_eq!(CommitBacking::from_bytes(&twice.to_bytes()), None);
        let many = CommitBacking {
            dues: (0..=MOST_REMOVALS as u32)
                .map(|leaf| Removal {
                    leaf,
                    backing: Backing::Idle { days: 90 },
                })
                .collect(),
            refresh: false,
        };
        assert_eq!(CommitBacking::from_bytes(&many.to_bytes()), None);
    }

    /// A join on a pass that is over, a ticket from before a kick, or a
    /// device off its account's list uses backing up; others do not.
    #[test]
    fn a_join_on_used_backing_is_refused() {
        use crate::keys::DeviceEntry;
        let accept = |seconds, at| JoinAccept {
            address: "sam@example.org".into(),
            ticket: vec![1],
            seconds,
            listener: false,
            at,
            signature: Vec::new(),
            proof: Vec::new(),
        };
        let note = |accept, made: Option<u64>| JoinNote {
            ticket: made.map(|made| crate::TicketRecord {
                hash: vec![1],
                key: vec![2],
                label: None,
                expires_in: None,
                uses: None,
                guest: None,
                listener: false,
                by: "kim@example.org".into(),
                made,
                signature: Vec::new(),
            }),
            accept,
        };
        let sam = ("Sam@example.org", "d1", &[3; 32][..]);
        let used = |note: &JoinNote, kicks: &[ChannelAction], list| {
            used_backing(sam, note, 10_000, kicks, list)
        };
        // A guest pass: in its time, and after.
        assert_eq!(
            used(&note(Some(accept(3600, 9_000)), None), &[], None),
            None
        );
        assert_eq!(
            used(&note(Some(accept(3600, 5_000)), None), &[], None),
            Some(UsedBacking::GuestEnded)
        );
        // Not a guest pass at all.
        assert_eq!(used(&note(Some(accept(0, 5_000)), None), &[], None), None);
        // A ticket made before a kick of the account, and after one.
        let kick = |at, account: &str| ChannelAction {
            account: account.into(),
            at,
            ..action(ActionKind::Kick)
        };
        assert_eq!(
            used(
                &note(None, Some(100)),
                &[kick(200, "sam@example.org")],
                None
            ),
            Some(UsedBacking::Kicked)
        );
        assert_eq!(
            used(
                &note(None, Some(300)),
                &[kick(200, "sam@example.org")],
                None
            ),
            None
        );
        assert_eq!(
            used(
                &note(None, Some(100)),
                &[kick(200, "kim@example.org")],
                None
            ),
            None
        );
        let keep = ChannelAction {
            kind: ActionKind::KeepGuest,
            ..kick(200, "sam@example.org")
        };
        assert_eq!(used(&note(None, Some(100)), &[keep], None), None);
        // The account's newest list, with this device and without.
        let list = |devices: Vec<DeviceEntry>| DeviceList {
            address: "sam@example.org".into(),
            version: 2,
            devices,
        };
        let on = list(vec![DeviceEntry {
            device: "d1".into(),
            key: vec![3; 32],
        }]);
        assert_eq!(used(&JoinNote::default(), &[], Some(&on)), None);
        assert_eq!(
            used(&JoinNote::default(), &[], Some(&list(Vec::new()))),
            Some(UsedBacking::OffList)
        );
    }

    /// Every due is JSON the apps read.
    #[test]
    fn dues_are_json_the_apps_read() {
        let json = |due: &Due| serde_json::to_string(due).unwrap();
        assert_eq!(json(&Due::Refresh), r#""refresh""#);
        let history = Due::History {
            address: "sam@example.org".into(),
            device: "d-9f2c".into(),
            epoch: 4411,
            key: Box::new(crate::handoff::SignedHandoffKey {
                room: "r".into(),
                group: vec![1],
                epoch: 4411,
                address: "sam@example.org".into(),
                device: "d-9f2c".into(),
                key: vec![2],
                at: 5,
                signature: vec![3],
            }),
            keep: crate::Retention {
                text_days: 1,
                text_count: 100,
                voice_hours: 1,
                voice_count: 10,
            },
        };
        assert_eq!(
            json(&history),
            r#"{"history":{"address":"sam@example.org","device":"d-9f2c","epoch":4411,"key":{"room":"r","group":"AQ","epoch":4411,"address":"sam@example.org","device":"d-9f2c","key":"Ag","at":5,"signature":"Aw"},"keep":{"text_days":1,"text_count":100,"voice_hours":1,"voice_count":10}}}"#
        );
        assert_eq!(
            serde_json::from_str::<Due>(&json(&history)).unwrap(),
            history
        );
        assert_eq!(json(&Due::Rules), r#""rules""#);
        assert_eq!(json(&Due::Idle { days: 90 }), r#"{"idle":{"days":90}}"#);
        assert_eq!(
            json(&Due::Banned { version: 41 }),
            r#"{"banned":{"version":41}}"#
        );
        let key = SigningKey::from_bytes(&[7; 32]);
        let kicked = Due::Kicked {
            action: Box::new(signed(&key, action(ActionKind::Kick))),
        };
        let text = json(&kicked);
        assert!(
            text.starts_with(r#"{"kicked":{"action":{"action":{"room":"r","group":""#),
            "{text}"
        );
        assert!(text.contains(r#""kind":"kick""#), "{text}");
        assert_eq!(serde_json::from_str::<Due>(&text).unwrap(), kicked);
        let accept = JoinAccept {
            address: "sam@example.org".into(),
            ticket: vec![255; 2],
            seconds: 3600,
            listener: false,
            at: 1_700_000_000,
            signature: vec![255; 2],
            proof: vec![254; 2],
        };
        assert_eq!(
            json(&Due::GuestEnded {
                account: "sam@example.org".into(),
                accept: Box::new(accept),
            }),
            r#"{"guest_ended":{"account":"sam@example.org","accept":{"address":"sam@example.org","ticket":"__8","seconds":3600,"at":1700000000,"signature":"__8","proof":"_v4"}}}"#
        );
        let leave = SignedLeave {
            room: "r".into(),
            group: vec![255],
            leaf: 3,
            at: 1000,
            signature: vec![255],
        };
        assert_eq!(
            json(&Due::Left { leave }),
            r#"{"left":{"leave":{"room":"r","group":"_w","leaf":3,"at":1000,"signature":"_w"}}}"#
        );
        let closure = ServerAccountClosure {
            account: "sam@example.org".into(),
            kind: ClosureKind::Banned,
            at: 1000,
            key: "k1".into(),
            signature: vec![255],
        };
        assert_eq!(
            json(&Due::Closed { closure }),
            r#"{"closed":{"closure":{"account":"sam@example.org","kind":"banned","at":1000,"key":"k1","signature":"_w"}}}"#
        );
        let list = SignedDeviceList {
            list: vec![255],
            signature: vec![255],
        };
        assert_eq!(
            json(&Due::Devices {
                address: "sam@example.org".into(),
                list,
            }),
            r#"{"devices":{"address":"sam@example.org","list":{"list":"_w","signature":"_w"}}}"#
        );
        assert_eq!(
            serde_json::to_string(&DueRefusal::BadBacking).unwrap(),
            r#""bad_backing""#
        );
    }
}
