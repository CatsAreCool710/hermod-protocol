//! Handing history to a device that joins.
//!
//! When a device joins a room's group, or a member's new device appears,
//! the server asks one member's device to hand it the keys of the
//! history it may have ([`crate::due::Due::History`]). The joining device
//! makes a fresh X25519 key pair for the hand-off and signs its public
//! half with its device key ([`SignedHandoffKey`]); the server carries
//! that to the member's device, which seals the keys to it
//! (`hermod_e2ee::Device::seal_history_bundle`). The server cannot make
//! or change the key: the member's device checks its signature against
//! the device key in the joiner's place in the group.
//!
//! How far back the joiner may read and hear is [`window`]: worked out
//! by each device from the rules it holds, never from the server's word.

use serde::{Deserialize, Serialize};

use crate::moderation::Policy;
use crate::{Retention, keys};

/// How long a hand-off key, and the bundles sealed to it, are kept: as
/// long as the server keeps a bundle.
pub const HANDOFF_SECONDS: u64 = 7 * 86_400;

/// The key a joining device makes for one hand-off of history: a fresh
/// X25519 public key, signed with the device key in its place in the
/// group. It names the room, the group, the epoch the join made and the
/// device, so it is taken for no other. The private half stays on the
/// device, at most [`HANDOFF_SECONDS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHandoffKey {
    pub room: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub group: Vec<u8>,
    pub epoch: u64,
    /// `name@domain`.
    pub address: String,
    pub device: String,
    /// The X25519 public key.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    /// When it was made, seconds since 1970 by the joiner's clock.
    pub at: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedHandoffKey {
    /// The bytes the joiner's device key signs.
    pub fn signed_message(&self) -> Vec<u8> {
        keys::signed(
            "history hand-off key",
            &[
                self.room.as_bytes(),
                &self.group,
                &self.epoch.to_be_bytes(),
                self.address.as_bytes(),
                self.device.as_bytes(),
                &self.key,
                &self.at.to_be_bytes(),
            ],
        )
    }

    /// Whether `device_key`, the key in the joiner's place in the group,
    /// signed it.
    pub fn verify(&self, device_key: &[u8]) -> bool {
        self.key.len() == 32 && keys::verify(device_key, &self.signed_message(), &self.signature)
    }

    /// The SHA-256 of the key as it came, its signed bytes and then its
    /// signature: a bundle sealed to it is bound to this.
    pub fn hash(&self) -> Vec<u8> {
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        hash.update(self.signed_message());
        hash.update(&self.signature);
        hash.finalize().to_vec()
    }
}

/// Who a hand-off is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Joiner {
    /// Someone new to the conversation, a guest or not. Someone who comes
    /// back after a kick or a ban is new too.
    Newcomer { guest: bool },
    /// A new device of an account that has been in the conversation since
    /// `since`, seconds since 1970: it gets what the account's other
    /// devices could read.
    OwnDevice { since: u64 },
}

/// Where the history handed to a joiner starts, for text and for voice,
/// in seconds since 1970: `None` for none. It ends at the join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub text_from: Option<u64>,
    pub voice_from: Option<u64>,
}

impl Window {
    pub const NONE: Window = Window {
        text_from: None,
        voice_from: None,
    };

    /// Whether anything is handed.
    pub fn is_empty(&self) -> bool {
        self.text_from.is_none() && self.voice_from.is_none()
    }
}

/// How far back a device that joined at `joined` may read and hear, at
/// `now` (seconds since 1970). The smallest of:
///
/// 1. for a newcomer, the channel's `history_for_newcomers`, back from
///    the join, and nothing before the join for a guest unless the rules
///    say `guest_history`; nothing at all in a conversation without
///    rules, a contact conversation, which nobody new joins;
/// 2. for an account's own new device, from when the account joined;
/// 3. what the conversation keeps: the rules' history setting within the
///    server's, `server`;
/// 4. what the joiner keeps, its **Keep my history for**, `keep`.
///
/// What the member handing it holds caps it again: it hands only keys it
/// has.
pub fn window(
    rules: Option<&Policy>,
    server: Retention,
    keep: Retention,
    joiner: Joiner,
    joined: u64,
    now: u64,
) -> Window {
    let start = match joiner {
        Joiner::OwnDevice { since } => since,
        Joiner::Newcomer { guest } => {
            let Some(rules) = rules else {
                return Window::NONE;
            };
            if guest && !rules.guest_history {
                return Window::NONE;
            }
            match rules.newcomer_history().reach() {
                Some(reach) => joined.saturating_sub(reach.as_secs()),
                None => 0,
            }
        }
    };
    let kept = rules
        .and_then(|r| r.history)
        .map_or(server, |h| h.min(server))
        .min(keep);
    let from = |keeps: bool, seconds: u64| {
        let from = start.max(now.saturating_sub(seconds));
        (keeps && from < joined).then_some(from)
    };
    Window {
        text_from: from(
            kept.keeps_text(),
            u64::from(kept.text_days).saturating_mul(86_400),
        ),
        voice_from: from(
            kept.keeps_voice(),
            u64::from(kept.voice_hours).saturating_mul(3600),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::moderation::NewcomerHistory;

    const DAY: u64 = 86_400;
    const HOUR: u64 = 3600;
    /// A join at noon on some day; asked an hour later.
    const JOINED: u64 = 1_700_000_000;
    const NOW: u64 = JOINED + HOUR;

    fn server() -> Retention {
        Retention {
            text_days: 30,
            text_count: 1000,
            voice_hours: 48,
            voice_count: 100,
        }
    }

    fn rules(setting: Option<NewcomerHistory>, private: bool) -> Policy {
        Policy {
            history_for_newcomers: setting,
            private,
            ..Policy::default()
        }
    }

    fn newcomer(rules: &Policy, keep: Retention) -> Window {
        window(
            Some(rules),
            server(),
            keep,
            Joiner::Newcomer { guest: false },
            JOINED,
            NOW,
        )
    }

    /// Each row of "Who gets what" in the design.
    #[test]
    fn a_joiner_gets_the_smallest_of_what_the_rules_and_keeping_allow() {
        // A public channel: a day back from the join, by default.
        let day = Window {
            text_from: Some(JOINED - DAY),
            voice_from: Some(JOINED - DAY),
        };
        assert_eq!(newcomer(&rules(None, false), Retention::ANY), day);
        // An invite-only channel: nothing, by default.
        assert_eq!(newcomer(&rules(None, true), Retention::ANY), Window::NONE);
        // Set to none, an hour, a week, all.
        assert_eq!(
            newcomer(&rules(Some(NewcomerHistory::None), false), Retention::ANY),
            Window::NONE
        );
        assert_eq!(
            newcomer(&rules(Some(NewcomerHistory::Hour), true), Retention::ANY),
            Window {
                text_from: Some(JOINED - HOUR),
                voice_from: Some(JOINED - HOUR),
            }
        );
        // A week of text; voice only as far as the server keeps it, 48
        // hours back from now.
        assert_eq!(
            newcomer(&rules(Some(NewcomerHistory::Week), false), Retention::ANY),
            Window {
                text_from: Some(JOINED - 7 * DAY),
                voice_from: Some(NOW - 48 * HOUR),
            }
        );
        assert_eq!(
            newcomer(&rules(Some(NewcomerHistory::All), false), Retention::ANY),
            Window {
                text_from: Some(NOW - 30 * DAY),
                voice_from: Some(NOW - 48 * HOUR),
            }
        );
        // The channel's own history setting caps it.
        let short = Policy {
            history: Some(Retention {
                voice_hours: 2,
                ..Retention::ANY
            }),
            ..rules(Some(NewcomerHistory::Week), false)
        };
        assert_eq!(
            newcomer(&short, Retention::ANY).voice_from,
            Some(NOW - 2 * HOUR)
        );
    }

    #[test]
    fn a_joiner_who_keeps_little_is_handed_little() {
        let all = rules(Some(NewcomerHistory::All), false);
        assert_eq!(newcomer(&all, Retention::NONE), Window::NONE);
        let little = Retention {
            text_days: 1,
            text_count: 100,
            voice_hours: 2,
            voice_count: 10,
        };
        assert_eq!(
            newcomer(&all, little),
            Window {
                text_from: Some(NOW - DAY),
                voice_from: Some(NOW - 2 * HOUR),
            }
        );
        // An hour of voice an hour after the join: nothing from before.
        let joined_an_hour_ago = Retention {
            voice_hours: 1,
            ..little
        };
        assert_eq!(newcomer(&all, joined_an_hour_ago).voice_from, None);
    }

    #[test]
    fn a_guest_gets_history_only_where_the_rules_say_so() {
        let public = rules(None, false);
        let guest = |rules: &Policy| {
            window(
                Some(rules),
                server(),
                Retention::ANY,
                Joiner::Newcomer { guest: true },
                JOINED,
                NOW,
            )
        };
        assert_eq!(guest(&public), Window::NONE);
        let open = Policy {
            guest_history: true,
            ..public
        };
        assert_eq!(guest(&open), newcomer(&open, Retention::ANY));
    }

    #[test]
    fn an_accounts_new_device_gets_what_its_account_could_read() {
        let since = JOINED - 3 * DAY;
        let own = |rules: Option<&Policy>| {
            window(
                rules,
                server(),
                Retention::ANY,
                Joiner::OwnDevice { since },
                JOINED,
                NOW,
            )
        };
        // Whatever the channel hands newcomers.
        assert_eq!(
            own(Some(&rules(Some(NewcomerHistory::None), true))),
            Window {
                text_from: Some(since),
                voice_from: Some(NOW - 48 * HOUR),
            }
        );
        // And in a contact conversation, which has no rules.
        assert_eq!(own(None).text_from, Some(since));
        // Nobody new joins a contact conversation.
        assert_eq!(
            window(
                None,
                server(),
                Retention::ANY,
                Joiner::Newcomer { guest: false },
                JOINED,
                NOW
            ),
            Window::NONE
        );
    }

    #[test]
    fn a_hand_off_key_is_taken_only_as_signed() {
        use ed25519_dalek::Signer;
        let device = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut key = SignedHandoffKey {
            room: "r".into(),
            group: vec![1; 16],
            epoch: 9,
            address: "sam@example.org".into(),
            device: "d-9f2c".into(),
            key: vec![2; 32],
            at: JOINED,
            signature: Vec::new(),
        };
        key.signature = device.sign(&key.signed_message()).to_bytes().to_vec();
        let public = device.verifying_key().to_bytes();
        assert!(key.verify(&public));
        let hash = key.hash();
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(
            serde_json::from_str::<SignedHandoffKey>(&json).unwrap(),
            key
        );
        // Another key, epoch or device, or a key that is no X25519 key,
        // does not check out; nor does another device's signature.
        for changed in [
            SignedHandoffKey {
                key: vec![3; 32],
                ..key.clone()
            },
            SignedHandoffKey {
                epoch: 10,
                ..key.clone()
            },
            SignedHandoffKey {
                device: "d-0000".into(),
                ..key.clone()
            },
        ] {
            assert!(!changed.verify(&public));
            assert_ne!(changed.hash(), hash);
        }
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        assert!(!key.verify(&other.verifying_key().to_bytes()));
        let mut short = key.clone();
        short.key = vec![2; 31];
        short.signature = device.sign(&short.signed_message()).to_bytes().to_vec();
        assert!(!short.verify(&public));
    }
}
