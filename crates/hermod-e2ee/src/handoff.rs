//! Handing the keys of history to a device that joined
//! ([`hermod_proto::handoff`]).
//!
//! The joining device makes a key for the hand-off
//! ([`Device::make_handoff_key`]). A member's device seals the keys of the
//! epochs the window allows to it ([`Device::seal_history_bundle`]), and
//! the joining device opens them and keeps them with its own
//! ([`Device::open_history_bundle`]), where stored text and voice of those
//! epochs then open as for epochs it was in.

use anyhow::{anyhow, bail};
use ed25519_dalek::Signer;
use hermod_proto::handoff::{HANDOFF_SECONDS, SignedHandoffKey, Window};
use hermod_proto::keys;
use hermod_proto::{MAX_HISTORY_BUNDLE, MAX_HISTORY_PARTS};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::account::random32;
use crate::{CIPHERSUITE, Device, HISTORY_KEY_LEN, Member, NOTES_KEY_LEN, block, now_secs};

/// What a bundle's HPKE `info` starts with, after the protocol's own
/// prefix ([`keys::signed`]).
const SEAL_LABEL: &str = "history bundle v1";

/// What the carrier's signature over a bundle is made with.
const SIGN_LABEL: &str = "history bundle";

/// The most a part's plain JSON may be: what HPKE and its framing add
/// keeps the sealed part under [`MAX_HISTORY_BUNDLE`].
const PART_BUDGET: usize = MAX_HISTORY_BUNDLE - 4 * 1024;

pub(crate) fn hpke() -> HpkeConfig {
    HpkeConfig(
        CIPHERSUITE.hpke_kem_algorithm(),
        CIPHERSUITE.hpke_kdf_algorithm(),
        CIPHERSUITE.hpke_aead_algorithm(),
    )
}

/// What a bundle is sealed to: the hand-off key, and where it was made
/// for. The joiner's place is its place in the group now.
fn seal_info(key: &SignedHandoffKey, leaf: u32) -> Vec<u8> {
    keys::signed(
        SEAL_LABEL,
        &[
            key.room.as_bytes(),
            &key.group,
            &key.epoch.to_be_bytes(),
            &leaf.to_be_bytes(),
            &key.hash(),
        ],
    )
}

/// A device in a bundle's list of who was where, without its place.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct Who {
    address: String,
    device: String,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    identity_key: Vec<u8>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    device_key: Vec<u8>,
}

/// One epoch's keys in a bundle.
#[derive(Serialize, Deserialize)]
struct Handed {
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    group: Vec<u8>,
    epoch: u64,
    /// When the carrier saw it end; `None` for the group's epoch.
    ended: Option<i64>,
    /// The notes key, then the text history key, if text is handed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_with::As::<Option<hermod_proto::B64>>"
    )]
    text: Option<Vec<u8>>,
    /// The SFrame base key, then the wrap key, if voice is handed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_with::As::<Option<hermod_proto::B64>>"
    )]
    voice: Option<Vec<u8>>,
    /// Who was where: each place with its index in the part's `who`.
    places: Vec<(u32, u32)>,
}

/// What a part of a bundle holds.
#[derive(Serialize, Deserialize)]
struct Body {
    room: String,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    group: Vec<u8>,
    /// The joiner's place in the group.
    leaf: u32,
    /// The epoch the joiner's join made.
    joined: u64,
    /// The carrier's epoch when it sealed this.
    epoch: u64,
    part: u32,
    parts: u32,
    /// The window the carrier used.
    text_from: Option<u64>,
    voice_from: Option<u64>,
    carrier: String,
    carrier_device: String,
    who: Vec<Who>,
    epochs: Vec<Handed>,
}

/// A part as sealed: its body and the carrier's signature over it.
#[derive(Serialize, Deserialize)]
struct Signed {
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    body: Vec<u8>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    signature: Vec<u8>,
}

/// A part as sent: HPKE's output.
#[derive(Serialize, Deserialize)]
struct Sealed {
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    kem: Vec<u8>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    data: Vec<u8>,
}

/// The parts of a bundle, for [`Device::seal_history_bundle`].
pub struct SealedBundle {
    /// The joiner's place in the group, which the bundle is bound to.
    pub leaf: u32,
    /// The parts, in order: each its own `history_bundle` request.
    pub parts: Vec<Vec<u8>>,
    /// How many epochs it hands.
    pub epochs: usize,
}

/// What a part of a bundle handed, for [`Device::open_history_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedBundle {
    pub part: u32,
    pub parts: u32,
    /// The epochs whose text keys were kept, oldest first: the window
    /// the rules allow, of what the carrier handed. Each is to open the
    /// stored text of its epoch; one that opens none, where there is
    /// some, makes the bundle bad ([`Device::forget_handed`]).
    pub text: Vec<u64>,
    /// The same for voice keys, which open the stored voice of their
    /// epochs, starting with each talk's note.
    pub voice: Vec<u64>,
    /// From when text and voice were handed: the later of what the
    /// carrier handed and what `allowed` let in.
    pub window: Window,
    /// The member who handed it.
    pub carrier: Member,
}

/// A past epoch's keys as this device holds them.
struct Held {
    group: Vec<u8>,
    epoch: u64,
    text: Option<Vec<u8>>,
    voice: Option<Vec<u8>>,
    members: Vec<Member>,
    ended: Option<i64>,
}

/// Whether an epoch that ended at `ended` (`None` for one that goes on)
/// lies in a window that starts at `from`.
fn in_window(from: Option<u64>, ended: Option<i64>) -> bool {
    from.is_some_and(|from| ended.is_none_or(|ended| ended >= from as i64))
}

impl Device {
    /// Makes this device's key for a hand-off of history in `room`, which
    /// it joined: a fresh X25519 key pair, its public half signed with the
    /// device key and sent to the server (`history_key`). The private
    /// half is kept for [`HANDOFF_SECONDS`] at most.
    pub fn make_handoff_key(&mut self, room: &str) -> anyhow::Result<SignedHandoffKey> {
        self.forget_old_handoff_keys();
        let address = self.address.clone();
        let device = self.id.clone();
        let (group, epoch) = {
            let g = self
                .group(room)
                .filter(|g| g.ready())
                .ok_or_else(|| anyhow!("not in the room"))?;
            (g.mls.group_id().as_slice().to_vec(), g.mls.epoch().as_u64())
        };
        let ikm = Zeroizing::new(random32());
        let pair = self
            .crypto
            .derive_hpke_keypair(hpke(), ikm.as_slice())
            .map_err(|e| anyhow!("could not make a key: {e:?}"))?;
        let mut key = SignedHandoffKey {
            room: room.to_string(),
            group,
            epoch,
            address,
            device,
            key: pair.public,
            at: u64::try_from(now_secs()).unwrap_or(0),
            signature: Vec::new(),
        };
        key.signature = self
            .device_key
            .sign(&key.signed_message())
            .to_bytes()
            .to_vec();
        let secret = Zeroizing::new(pair.private.to_vec());
        block(
            sqlx::query(
                "INSERT OR REPLACE INTO hermod_handoff (key, room, secret, signed, made) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(key.key.as_slice())
            .bind(room)
            .bind(secret.as_slice())
            .bind(serde_json::to_string(&key)?)
            .bind(now_secs())
            .execute(&mut self.conn),
        )?;
        Ok(key)
    }

    /// The hand-off keys this device made for `room` and still holds,
    /// oldest first: a bundle that comes is opened with whichever it was
    /// sealed to.
    pub fn handoff_keys(&mut self, room: &str) -> Vec<SignedHandoffKey> {
        self.forget_old_handoff_keys();
        let rows: Vec<String> = block(
            sqlx::query_scalar("SELECT signed FROM hermod_handoff WHERE room = ? ORDER BY made")
                .bind(room)
                .fetch_all(&mut self.conn),
        )
        .unwrap_or_default();
        rows.iter()
            .filter_map(|s| serde_json::from_str(s).ok())
            .collect()
    }

    /// Deletes the private half of a hand-off key: its bundles are all
    /// opened, or will not come.
    pub fn forget_handoff_key(&mut self, key: &SignedHandoffKey) {
        if let Err(e) = block(
            sqlx::query("DELETE FROM hermod_handoff WHERE key = ?")
                .bind(key.key.as_slice())
                .execute(&mut self.conn),
        ) {
            tracing::warn!("could not delete a hand-off key: {e}");
        }
    }

    /// Deletes the text keys of `text` and the voice keys of `voice`,
    /// epochs of `room` that a hand-off gave this device, when they
    /// opened none of the stored items of their epochs: the next
    /// hand-off's keys for them are taken in their place. Keys of its own
    /// are kept.
    pub fn forget_handed(&mut self, room: &str, text: &[u64], voice: &[u64]) {
        let mut done = Ok(());
        for (column, epochs) in [("text", text), ("voice", voice)] {
            let sql = format!(
                "UPDATE hermod_epochs SET {column} = NULL \
                 WHERE room = ? AND epoch = ? AND handed = 1"
            );
            for epoch in epochs {
                done = done.and(
                    block(
                        sqlx::query(&sql)
                            .bind(room)
                            .bind(*epoch as i64)
                            .execute(&mut self.conn),
                    )
                    .map(|_| ()),
                );
            }
        }
        done = done.and(
            block(
                sqlx::query(
                    "DELETE FROM hermod_epochs WHERE room = ? AND handed = 1 \
                     AND text IS NULL AND voice IS NULL",
                )
                .bind(room)
                .execute(&mut self.conn),
            )
            .map(|_| ()),
        );
        if let Err(e) = done {
            tracing::warn!("could not delete handed keys: {e}");
        }
    }

    /// Deletes hand-off keys older than [`HANDOFF_SECONDS`].
    pub(crate) fn forget_old_handoff_keys(&mut self) {
        let before = now_secs().saturating_sub(HANDOFF_SECONDS as i64);
        if let Err(e) = block(
            sqlx::query("DELETE FROM hermod_handoff WHERE made < ?")
                .bind(before)
                .execute(&mut self.conn),
        ) {
            tracing::warn!("could not delete old hand-off keys: {e}");
        }
    }

    /// Seals for the device that made `key` the keys of `room`'s history
    /// that this device holds, in parts that each fit a
    /// `history_bundle` request, the newest first if they do not all
    /// fit. The device must be in the group now, with the key signed by
    /// the device key in its place.
    ///
    /// When it joined is this device's own word, not the key's: the epoch
    /// after the newest one this device holds without it. A key that names
    /// an earlier epoch is refused. A join this device did not see is
    /// taken to be as late as it can tell: its oldest epoch with the
    /// device in it. `window` gives, for the time of that join (seconds
    /// since 1970), what may be handed: [`hermod_proto::handoff::window`]
    /// by the rules this device holds. Only epochs before the join are
    /// handed.
    pub fn seal_history_bundle(
        &mut self,
        room: &str,
        key: &SignedHandoffKey,
        window: impl FnOnce(u64) -> Window,
    ) -> anyhow::Result<SealedBundle> {
        let carrier = self.address.clone();
        let carrier_device = self.id.clone();
        let (group, epoch, joiner) = {
            let g = self
                .group(room)
                .filter(|g| g.ready())
                .ok_or_else(|| anyhow!("the room is not ready"))?;
            let group = g.mls.group_id().as_slice().to_vec();
            let epoch = g.mls.epoch().as_u64();
            let joiner = g
                .mls
                .members()
                .filter_map(|m| Member::check(room, &m))
                .find(|m| {
                    hermod_proto::same_address(&m.address, &key.address) && m.device == key.device
                });
            (group, epoch, joiner)
        };
        if key.room != room || key.group != group || key.epoch > epoch {
            bail!("the hand-off key is for another room, group or epoch");
        }
        let Some(joiner) = joiner else {
            bail!("the device is not in the group");
        };
        if !key.verify(&joiner.device_key) {
            bail!("the hand-off key is not signed by the device in the group");
        }
        let all = self.held_epochs(room);
        let there = |h: &Held| {
            h.members.iter().any(|m| {
                hermod_proto::same_address(&m.address, &key.address) && m.device == key.device
            })
        };
        // This group's epochs, newest first: the join made the one after
        // the newest without the device.
        let mut ours: Vec<&Held> = all.iter().filter(|h| h.group == group).collect();
        ours.sort_by_key(|h| std::cmp::Reverse(h.epoch));
        let (joined, joined_at) = match ours.iter().find(|h| !there(h)) {
            Some(before) => (before.epoch + 1, before.ended.unwrap_or_else(now_secs)),
            None => match ours.last() {
                Some(first) => (first.epoch, first.ended.unwrap_or_else(now_secs)),
                None => (epoch, now_secs()),
            },
        };
        if key.epoch < joined {
            bail!("the hand-off key names an epoch before the device joined");
        }
        let window = window(u64::try_from(joined_at).unwrap_or(0));
        let held: Vec<Held> = all
            .into_iter()
            // The joiner holds its own from its join on.
            .filter(|h| h.group != group || h.epoch < joined)
            .filter_map(|h| {
                let text = h.text.filter(|_| in_window(window.text_from, h.ended));
                let voice = h.voice.filter(|_| in_window(window.voice_from, h.ended));
                (text.is_some() || voice.is_some()).then_some(Held { text, voice, ..h })
            })
            .collect();
        let pk = key.key.clone();
        let info = seal_info(key, joiner.leaf);
        let empty = || Body {
            room: room.to_string(),
            group: group.clone(),
            leaf: joiner.leaf,
            joined: key.epoch,
            epoch,
            part: 0,
            parts: 0,
            text_from: window.text_from,
            voice_from: window.voice_from,
            carrier: carrier.clone(),
            carrier_device: carrier_device.clone(),
            who: Vec::new(),
            epochs: Vec::new(),
        };
        let mut parts: Vec<Body> = Vec::new();
        let mut size = 0;
        // The newest first, so what is left out is the oldest.
        for h in held.into_iter().rev() {
            let cost = 200
                + h.text.as_ref().map_or(0, Vec::len) * 2
                + h.voice.as_ref().map_or(0, Vec::len) * 2
                + h.members.len() * 24;
            let new_part = match parts.last() {
                None => true,
                Some(_) => size + cost + 300 * h.members.len() > PART_BUDGET,
            };
            if new_part {
                if parts.len() as u32 >= MAX_HISTORY_PARTS {
                    break;
                }
                parts.push(empty());
                size = 0;
            }
            let body = parts.last_mut().expect("a part was just made");
            let mut places = Vec::with_capacity(h.members.len());
            for m in &h.members {
                let who = Who {
                    address: m.address.clone(),
                    device: m.device.clone(),
                    identity_key: m.identity_key.clone(),
                    device_key: m.device_key.clone(),
                };
                let at = match body.who.iter().position(|w| *w == who) {
                    Some(at) => at,
                    None => {
                        size += 300;
                        body.who.push(who);
                        body.who.len() - 1
                    }
                };
                places.push((m.leaf, at as u32));
            }
            size += cost;
            body.epochs.push(Handed {
                group: h.group,
                epoch: h.epoch,
                ended: h.ended,
                text: h.text,
                voice: h.voice,
                places,
            });
        }
        // With nothing to hand, one part says so: the joiner learns the
        // hand-off is done.
        if parts.is_empty() {
            parts.push(empty());
        }
        let count = parts.len() as u32;
        let epochs = parts.iter().map(|p| p.epochs.len()).sum();
        let mut sealed = Vec::with_capacity(parts.len());
        for (i, mut body) in parts.into_iter().enumerate() {
            body.part = i as u32;
            body.parts = count;
            let body = Zeroizing::new(serde_json::to_vec(&body)?);
            let signature = self
                .device_key
                .sign(&keys::signed(SIGN_LABEL, &[&body]))
                .to_bytes()
                .to_vec();
            let plain = Zeroizing::new(serde_json::to_vec(&Signed {
                body: body.to_vec(),
                signature,
            })?);
            let out = self
                .crypto
                .hpke_seal(hpke(), &pk, &info, &[], &plain)
                .map_err(|e| anyhow!("could not seal a bundle: {e:?}"))?;
            let part = serde_json::to_vec(&Sealed {
                kem: out.kem_output.as_slice().to_vec(),
                data: out.ciphertext.as_slice().to_vec(),
            })?;
            if part.len() > MAX_HISTORY_BUNDLE {
                bail!("a part of the bundle came out too large");
            }
            sealed.push(part);
        }
        Ok(SealedBundle {
            leaf: joiner.leaf,
            parts: sealed,
            epochs,
        })
    }

    /// Opens a part of a bundle a member's device sealed to `key`, this
    /// device's hand-off key for `room`, and keeps the keys in it that
    /// `allowed` takes (the window by the rules this device holds). The
    /// carrier must be in the group now, and have signed it.
    pub fn open_history_bundle(
        &mut self,
        room: &str,
        key: &SignedHandoffKey,
        allowed: Window,
        data: &[u8],
    ) -> anyhow::Result<OpenedBundle> {
        let secret: Option<Vec<u8>> = block(
            sqlx::query_scalar("SELECT secret FROM hermod_handoff WHERE key = ? AND room = ?")
                .bind(key.key.as_slice())
                .bind(room)
                .fetch_optional(&mut self.conn),
        )?;
        let secret = Zeroizing::new(secret.ok_or_else(|| anyhow!("no such hand-off key"))?);
        let (group, leaf, members) = {
            let g = self
                .group(room)
                .filter(|g| g.mls.is_active())
                .ok_or_else(|| anyhow!("not in the room"))?;
            let members: Vec<Member> = g
                .mls
                .members()
                .filter_map(|m| Member::check(room, &m))
                .collect();
            (
                g.mls.group_id().as_slice().to_vec(),
                g.mls.own_leaf_index().u32(),
                members,
            )
        };
        if key.room != room || key.group != group {
            bail!("the hand-off key is for another room or group");
        }
        let sealed: Sealed = serde_json::from_slice(data)?;
        let plain = Zeroizing::new(
            self.crypto
                .hpke_open(
                    hpke(),
                    &HpkeCiphertext {
                        kem_output: sealed.kem.into(),
                        ciphertext: sealed.data.into(),
                    },
                    &secret,
                    &seal_info(key, leaf),
                    &[],
                )
                .map_err(|_| anyhow!("the bundle does not open with this device's key"))?,
        );
        let signed: Signed = serde_json::from_slice(&plain)?;
        let body: Body = serde_json::from_slice(&signed.body)?;
        let carrier = members
            .into_iter()
            .find(|m| {
                hermod_proto::same_address(&m.address, &body.carrier)
                    && m.device == body.carrier_device
            })
            .ok_or_else(|| anyhow!("the bundle's sender is not in the group"))?;
        if !keys::verify(
            &carrier.device_key,
            &keys::signed(SIGN_LABEL, &[&signed.body]),
            &signed.signature,
        ) {
            bail!("the bundle's signature does not check out");
        }
        if body.room != room || body.group != group || body.leaf != leaf || body.joined != key.epoch
        {
            bail!("the bundle is for another room, group, place or join");
        }
        let (mut kept_text, mut kept_voice) = (Vec::new(), Vec::new());
        for handed in body.epochs {
            // The joiner holds its own from its join on.
            if handed.group == group && handed.epoch >= key.epoch {
                continue;
            }
            let text = handed
                .text
                .filter(|t| t.len() == NOTES_KEY_LEN + HISTORY_KEY_LEN)
                .filter(|_| in_window(allowed.text_from, handed.ended));
            let voice = handed
                .voice
                .filter(|_| in_window(allowed.voice_from, handed.ended));
            if text.is_none() && voice.is_none() {
                continue;
            }
            let members: Vec<Member> = handed
                .places
                .iter()
                .filter_map(|(place, at)| {
                    let who = body.who.get(*at as usize)?;
                    Some(Member {
                        address: who.address.clone(),
                        device: who.device.clone(),
                        identity_key: who.identity_key.clone(),
                        device_key: who.device_key.clone(),
                        leaf: *place,
                    })
                })
                .collect();
            if text.is_some() {
                kept_text.push(handed.epoch);
            }
            if voice.is_some() {
                kept_voice.push(handed.epoch);
            }
            let members = serde_json::to_string(&members)?;
            let grp = base16ct::lower::encode_string(&handed.group);
            let text = text.map(Zeroizing::new);
            let voice = voice.map(Zeroizing::new);
            block(
                sqlx::query(
                    // Handed keys of a kind that were forgotten, as they
                    // opened nothing, are filled again; no other key is
                    // ever replaced.
                    "INSERT INTO hermod_epochs \
                     (room, grp, epoch, text, voice, members, ended, handed) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, 1) \
                     ON CONFLICT (room, grp, epoch) DO UPDATE SET \
                     text = COALESCE(hermod_epochs.text, excluded.text), \
                     voice = COALESCE(hermod_epochs.voice, excluded.voice) \
                     WHERE hermod_epochs.handed = 1",
                )
                .bind(room)
                .bind(&grp)
                .bind(handed.epoch as i64)
                .bind(text.as_ref().map(|t| t.as_slice()))
                .bind(voice.as_ref().map(|v| v.as_slice()))
                .bind(members)
                // An epoch the carrier was still in had not ended when
                // the joiner's began.
                .bind(handed.ended.unwrap_or_else(now_secs))
                .execute(&mut self.conn),
            )?;
        }
        for kept in [&mut kept_text, &mut kept_voice] {
            kept.sort_unstable();
            kept.dedup();
        }
        let later = |a: Option<u64>, b: Option<u64>| Some(a?.max(b?));
        Ok(OpenedBundle {
            part: body.part,
            parts: body.parts,
            text: kept_text,
            voice: kept_voice,
            window: Window {
                text_from: later(allowed.text_from, body.text_from),
                voice_from: later(allowed.voice_from, body.voice_from),
            },
            carrier,
        })
    }

    /// The epochs of `room` this device holds keys of, oldest first.
    fn held_epochs(&mut self, room: &str) -> Vec<Held> {
        type Row = (
            String,
            i64,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            String,
            Option<i64>,
        );
        let rows: Vec<Row> = block(
            sqlx::query_as(
                "SELECT grp, epoch, text, voice, members, ended FROM hermod_epochs \
                 WHERE room = ? AND (text IS NOT NULL OR voice IS NOT NULL) \
                 ORDER BY ended IS NULL, ended, epoch",
            )
            .bind(room)
            .fetch_all(&mut self.conn),
        )
        .unwrap_or_default();
        rows.into_iter()
            .filter_map(|(grp, epoch, text, voice, members, ended)| {
                Some(Held {
                    group: base16ct::lower::decode_vec(&grp).ok()?,
                    epoch: epoch as u64,
                    text,
                    voice,
                    members: serde_json::from_str(&members).ok()?,
                    ended,
                })
            })
            .collect()
    }
}
