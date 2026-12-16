//! End-to-end encryption for Hermod.
//!
//! * [`account`]: the account secret its devices share, and what comes
//!   from it: the identity key that certifies devices, the inbox key that
//!   invitations are sealed to, the vault key, linking new devices, and
//!   safety words.
//! * [`audience`]: who can hear a conversation, counted from its group.
//! * [`profile`]: display names and status messages, sealed with a
//!   profile key the account shares with its contacts and fellow members.
//! * [`room`]: room keys, which name a conversation to the server, prove
//!   membership, and seal what the server keeps.
//! * [`Device`]: this install's keys and its MLS groups, one per room, with
//!   SFrame audio and MLS text.
//!
//! Every conversation is an MLS group (RFC 9420) and every app install is a
//! member of it. Text messages are MLS application messages
//! (`PrivateMessage`), which hide their sender and are padded. Talk audio
//! is encrypted frame by frame with SFrame (RFC 9605), with keys taken
//! from the group, and each frame is then wrapped once more (AES-SIV, RFC
//! 5297) so that the SFrame header, which names the sender's place in the
//! group, is not readable either. The server only orders group changes,
//! and sees them sealed with the room key.
//!
//! # How groups are kept
//!
//! * The first device to need a group creates it ([`Device::create`]).
//! * Any other device joins with an *external commit* ([`Device::join`]).
//! * Each commit goes to the server, which accepts the first one for an
//!   epoch and turns away the rest; the losers catch up and try again.
//!   Only once the server has accepted a commit is it applied
//!   ([`Device::accepted`]). Everyone applies every commit the server
//!   ordered ([`Device::apply`]), so nobody falls out of step.
//! * Every member's credential carries its device certificate and the
//!   identity key that signed it ([`Member`]). Members that do not check
//!   out, or that the app says should go, are taken out by whoever notices
//!   first ([`Device::tidy`]).
//! * Every device renews its own keys in each group now and then
//!   ([`Device::update`]), so that someone who once copied a device's keys
//!   is shut out again.
//!
//! # Storage and threads
//!
//! Group state lives in a SQLite file per account through
//! `openmls_sqlx_storage`. That runs its database calls by blocking in
//! place, so a [`Device`] must be used from a multi-threaded Tokio runtime.

pub mod account;
pub mod audience;
pub mod handoff;
pub mod profile;
pub mod room;

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use account::random32;
pub use account::{
    AccountSecret, Invite, Link, SafetyWords, link_code, recovery_key, safety_words,
    seal_channel_report,
};
use aes_siv::KeyInit as _;
use aes_siv::siv::Aes128Siv;
use anyhow::{Context, anyhow, bail};
use ed25519_dalek::{Signer, SigningKey};
pub use handoff::{OpenedBundle, SealedBundle};
use hermod_proto::DeviceCert;
use hermod_proto::due::{Backing, CommitBacking, Due, DueRefusal, SignedLeave};
use hermod_proto::keylog::{MAX_MARK_HEADS, TreeHead};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlx_storage::{Codec, SqliteStorageProvider};
pub use profile::{Profile, ProfileShare, open_profile};
pub use room::RoomKey;
use serde::{Deserialize, Serialize};
use sframe::error::SframeError;
use sframe::frame::validation::{
    FrameValidation, ReplayAttackProtection, Tolerance, UnvalidatedFrame,
};
use sframe::frame::{EncryptedFrame, MediaFrame, MonotonicCounter};
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::mls::{MlsExporter, MlsKeyId, MlsKeyIdBitRange};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqliteLockingMode, SqliteSynchronous,
};
use sqlx::{ConnectOptions, Connection};
use zeroize::Zeroizing;

/// X25519, AES-128-GCM, SHA-256 and Ed25519: MLS's mandatory suite.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Audio frames are sealed with AES-128-GCM.
const SFRAME: sframe::CipherSuite = sframe::CipherSuite::AesGcm128Sha256;
const SFRAME_KEY_LEN: usize = 16;
const SFRAME_LABEL: &str = "SFrame 1.0 Base Key";

/// What sealing adds to an audio frame at most, in bytes: the epoch
/// byte, the wrap's SIV tag, SFrame's header and its GCM tag. It adds
/// [`AUDIO_SEAL_LEAST`] at first. SFrame's counter takes a byte more
/// from the 8th frame a device seals in a run, from the 256th and from
/// the 65,536th, and the key id a byte more once the key store has run
/// 256 times. (A 16 millionth frame in one run would take one more
/// still: some 46 hours of talk in the shortest packets.) What is
/// added follows those counts only, never the sound. For working out
/// what each quality costs on the wire.
pub const AUDIO_SEAL_BYTES: usize = 45;

/// The least that sealing adds to an audio frame, in bytes.
pub const AUDIO_SEAL_LEAST: usize = 41;

/// How long a turn's id is, in bytes.
pub const TURN_LEN: usize = 16;

/// A turn's id: random, chosen by the talker and named in the signed note
/// that starts the turn. Each audio frame is bound to it (as associated
/// data, never sent), so a frame opens only in the turn it was recorded
/// in: audio kept from an old turn cannot be passed off as part of a new
/// one, even to a device that never heard it.
pub type Turn = [u8; TURN_LEN];

/// A new turn's id.
pub fn new_turn() -> Turn {
    rand::random()
}

/// What a sealed note is bound to, so it cannot be taken for audio.
const NOTE_BINDING: &[u8] = b"hermod note";

/// What a channel's sealed welcome message is bound to.
const WELCOME_BINDING: &str = "welcome";
/// What a channel's sealed move note is bound to.
const MOVE_BINDING: &str = "move";

/// The label the key for a channel's welcome and move notes is exported
/// from each epoch with. These notes are kept by the server for anyone who
/// was in the group then, so their key is kept as long as stored text is.
const NOTES_LABEL: &str = "hermod notes v1";
const NOTES_KEY_LEN: usize = 32;

/// The label the text history key is exported from each epoch with:
/// stored text is sealed with it ([`Device::seal_history_item`]), so
/// that it opens as often as needed, and on devices handed the key
/// later. It is kept as long as stored text is, with the notes key.
const HISTORY_LABEL: &str = "hermod history v1";
const HISTORY_KEY_LEN: usize = 32;

/// What a history item is bound to, sealed and signed.
const HISTORY_BINDING: &str = "history item";

/// The label the key that wraps SFrame frames is exported from each epoch
/// with: AES-SIV with AES-128 takes a key of 32 bytes.
const WRAP_LABEL: &str = "hermod frame wrap v1";
const WRAP_KEY_LEN: usize = 32;

/// Text messages are padded to a multiple of this many bytes (by MLS), so
/// their size says little about what they say.
const TEXT_PADDING: usize = 256;

/// Notes (presence, talk, nudges and the rest) and epoch marks are padded
/// to this many bytes, or past it to steps of [`NOTE_STEP`]: a status
/// message's length, or which kind of note it is, does not show.
const NOTE_PADDING: usize = 256;
const NOTE_STEP: usize = 1024;
/// What a note's frame adds to it, at most: the wrap's epoch byte and tag,
/// the SFrame header and tag. A padded note is never longer than fits in
/// [`hermod_proto::MAX_NOTE`] once sealed.
const NOTE_FRAME_OVERHEAD: usize = 64;
/// Welcome and move notes, which the server keeps, are padded to steps of
/// this many bytes.
const KEPT_NOTE_STEP: usize = 1024;
const MAX_PADDED_NOTE: usize = hermod_proto::MAX_NOTE - NOTE_FRAME_OVERHEAD;

/// Past epochs whose live text MLS still opens: for messages that were
/// on their way when the group changed. Within an epoch every message
/// has a key of its own, deleted once it is used. Stored text opens with
/// the text history key instead ([`Device::open_history_item`]), kept by
/// time, not by count.
const MLS_PAST_EPOCHS: usize = 2;

/// Text messages of one sender that may come out of order, or be missing
/// (deleted, or no longer kept), before older ones no longer open; and how
/// far ahead of the last one opened a message may be.
const TEXT_OUT_OF_ORDER: u32 = 1024;
const TEXT_AHEAD: u32 = 100_000;

/// The layout of the key store. A store with another one is not opened:
/// nothing is carried over from older versions.
const STORE_FORMAT: &str = "2";

/// What an audio frame is bound to: its kind and its turn.
fn audio_binding(turn: &Turn) -> Vec<u8> {
    [b"hermod audio ".as_slice(), turn].concat()
}

/// How an SFrame key id is split (RFC 9605 section 5.2): the low 8 bits
/// are the epoch, the next 16 the sender's place in the group, and the
/// other [`CONTEXT_BITS`] the context, which is new every time the app
/// starts (RFC 9605 section 9.1): a count of this key store's runs, kept
/// in the store and raised before it is used ([`RUN_BITS`] bits), random
/// bits drawn at start, and the kind of frame in the lowest bit. The key
/// comes from the key id, so a key is never used twice with the same frame
/// counter: the count makes sure of it from one run to the next, and the
/// random bits cover a key store put back from a backup.
fn key_id_bits() -> MlsKeyIdBitRange {
    MlsKeyIdBitRange::new(8, 16)
}

/// Bits of a key id left for its context.
const CONTEXT_BITS: u32 = 64 - 8 - 16;

/// Bits of the context that count the key store's runs. Keys change with
/// every epoch, so a repeat would take this many restarts within one.
const RUN_BITS: u32 = 16;

/// The context of this run's key ids, with the kind's bit clear.
fn run_context(runs: u64, random: u64) -> u64 {
    let random_bits = CONTEXT_BITS - RUN_BITS - 1;
    let runs = runs & ((1 << RUN_BITS) - 1);
    let random = random & ((1 << random_bits) - 1);
    (runs << (random_bits + 1)) | (random << 1)
}

/// What a frame holds. Each kind has its own frame counter, so audio
/// frames of a turn are numbered without gaps for notes in between, and
/// its own key ids (the lowest bit of the context).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Audio = 0,
    Note = 1,
}

impl Kind {
    /// The lowest bit of the key id's context.
    fn bit(self) -> u64 {
        match self {
            Kind::Audio => 0,
            Kind::Note => 1,
        }
    }
}

/// A frame counter that has gone this far back from the newest one heard
/// with its key is refused, even if it was never heard: datagrams can come
/// out of order, but not by more than this many frames (1.28 s of audio
/// in the shortest packets).
const REPLAY_WINDOW: usize = 128;

/// Seconds the live audio keys of an epoch are kept after this device
/// moved past it, for frames still on the way: a voice message keeps
/// playing through changes of the group, however many come during it.
/// A talker always seals with the newest epoch.
pub const PAST_EPOCH_SECONDS: i64 = 30;

/// Most past epochs whose live audio keys are kept at once, however
/// recent: a server that orders many changes in a moment makes a device
/// keep no more than this.
pub const MOST_PAST_EPOCHS: usize = 16;

/// Most audio keys kept in memory per group: two per sender and app run,
/// so plenty. The highest frame counter heard with each key is kept in the
/// key store as well, so dropping one from memory lets nothing replay.
const MAX_RECEIVE_KEYS: usize = 256;

/// Most audio keys one place in the group is heard with in one epoch. A
/// device has one for audio and one for notes in each run of its app, so
/// this is many restarts; without a limit, any member could send frames
/// under made-up key ids, each one a new row in the key store.
const MAX_KEYS_PER_SENDER: usize = 64;

/// How long a member's place in a group is valid without being renewed.
/// Long, because devices join without anyone online to renew them, and
/// joins skip the check anyway.
const LEAF_LIFETIME_SECONDS: u64 = 10 * 365 * 24 * 3600;

/// What [`Device::join`], [`Device::tidy`] hand the server, sealed with
/// the room key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The epoch the commit was made in; the group moves to the next.
    pub epoch: u64,
    pub commit: Vec<u8>,
    /// The GroupInfo for the next epoch, for devices that join later.
    pub group_info: Vec<u8>,
    /// The group's ratchet tree in the next epoch, for devices that join
    /// later ([`RoomKey::wrap_tree`]).
    pub tree: Vec<u8>,
}

/// What [`Device::create`] hands the server for a new group: its
/// GroupInfo and its ratchet tree at epoch 0, sealed with the room key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    pub group_info: Vec<u8>,
    pub tree: Vec<u8>,
}

/// A member taken out of a group by another account's device, for the app
/// to look into ([`Device::take_removals`]): both credentials checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub room: String,
    /// Who was taken out.
    pub target: Member,
    /// Whose device made the commit.
    pub by: Member,
    /// What the commit said backs it, if anything
    /// ([`hermod_proto::due::CommitBacking`]).
    pub backing: Option<Backing>,
    /// Whether that backing calls for it, as far as this device can tell.
    pub verdict: Verdict,
}

/// Whether what backs a removal calls for it ([`Removal::verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It does, by what this device checked alone: a device's own leave,
    /// or a place it saw idle for that long itself.
    Called,
    /// Its signatures check out for this room, this group and this
    /// member. Whether it calls for the removal also takes what the app
    /// knows, and the app checks it: the rules at that version ban the
    /// account; the kick's signer is on the channel's staff, above the
    /// account; the guest is not kept by the rules nor on the staff; the
    /// device list is as new as any the app has seen of the account; the
    /// closure is signed by a key of the account's own server.
    Check,
    /// It does not: the removal is not called for.
    Uncalled(Uncalled),
}

/// Why a removal is not called for ([`Verdict::Uncalled`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uncalled {
    /// The commit gives nothing that backs it.
    NoBacking,
    /// What backs it does not check out, or is for another member, room
    /// or group.
    BadBacking,
    /// A kick of a place that came into the group after the kick's
    /// epoch: the account joined again since.
    AfterKick,
    /// A claim of idleness for a place whose keys this device saw change
    /// more recently than that.
    NotIdle,
}

/// Where a leave not yet sent is kept in the key store, before the room.
const LEAVE_PREFIX: &str = "leave:";

/// Most leaves not yet sent that a device keeps: a server that never
/// takes them does not fill the key store.
pub const MOST_LEAVES_KEPT: usize = 64;

/// Most bytes of backing one commit carries: the rest of the commit, and
/// the GroupInfo beside it, stay well within [`hermod_proto::MAX_GROUP_MESSAGE`].
const MOST_BACKING: usize = hermod_proto::MAX_GROUP_MESSAGE / 4;

/// Which members a due names ([`Device::carry`]).
type Whom = Box<dyn Fn(&Member) -> bool>;

/// What [`Device::carry`] made of the dues it was given.
#[derive(Debug, Default)]
pub struct Carried {
    /// The commit to send, if there is anything to do now.
    pub commit: Option<Commit>,
    /// The ids of the dues the commit carries out, for the server
    /// ([`hermod_proto::RoomRequest::Commit`]).
    pub dues: Vec<u64>,
    /// Dues this device will not carry out, and why
    /// ([`hermod_proto::RoomRequest::DueRefused`]).
    pub refused: Vec<(u64, DueRefusal)>,
    /// Dues that did not fit in this commit, or not wholly: carry them
    /// again once the server takes it.
    pub later: Vec<u64>,
}

/// A device that came into a group by a commit of its own, for the app
/// to look into ([`Device::take_joins`]): its credential checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    pub room: String,
    /// Who came in. Its place in the group is not known here, and reads
    /// 0.
    pub member: Member,
    /// What the device said in its commit, in the part its signature
    /// covers ([`Device::join`]): for the app to read.
    pub note: Vec<u8>,
    /// The members whose credentials checked out just before the commit:
    /// the group as it was when the device came in.
    pub before: Vec<Member>,
}

impl Joined {
    /// Whether the account had a device in the group already, whatever
    /// identity key it shows now: an account that changed its keys comes
    /// back into its own groups. The app says that its key changed, from
    /// the key it pinned for the account.
    pub fn had_place(&self) -> bool {
        self.before
            .iter()
            .any(|m| hermod_proto::same_address(&m.address, &self.member.address))
    }
}

/// What became of a commit passed to [`Device::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Applied; the group is in the next epoch.
    Merged,
    /// For an epoch already past, or a group we are still waiting on the
    /// server about: nothing to do.
    Stale,
    /// Commits were missed: fetch them from the server.
    Behind,
    /// We are not in this group (yet).
    NotInGroup,
    /// The commit took this device out of the group.
    Removed,
}

/// Where our own change to a group stands with the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// We made the group and asked the server to keep it.
    Create,
    /// We joined; until the server accepts, the group may not be real.
    Join,
    /// We committed a change that waits to be applied.
    Commit,
    /// We committed a change, and another for the same epoch came
    /// first: this device applied that one and dropped its own. The
    /// server's answer to ours, which turns it away, is still to come.
    /// The server answers a connection's requests in the order they
    /// came, so until that answer is here no other change of ours may
    /// wait for one: the answer would be taken for the later change's,
    /// which this device would then drop, or merge though the server
    /// took another, and its group would split from everyone else's.
    Superseded,
}

/// The audio keys of one epoch, and who was where in the group then.
struct EpochKeys {
    epoch: u64,
    /// The SFrame base key exported from the epoch.
    base: Zeroizing<Vec<u8>>,
    /// The key that wraps SFrame frames ([`WRAP_LABEL`]).
    wrap: Zeroizing<Vec<u8>>,
    /// The key for welcome and move notes ([`NOTES_LABEL`]).
    notes: Zeroizing<Vec<u8>>,
    /// The key stored text is sealed with ([`HISTORY_LABEL`]).
    history: Zeroizing<Vec<u8>>,
    /// The members whose credentials check out, by place in the group.
    members: HashMap<u32, Member>,
    /// When this device moved past the epoch, by its clock; `None` while
    /// it is the group's epoch.
    left: Option<i64>,
}

impl EpochKeys {
    /// Whether a live frame of this epoch still opens at `now`: the
    /// group's epoch, or one this device moved past at most
    /// [`PAST_EPOCH_SECONDS`] ago.
    fn live(&self, now: i64) -> bool {
        self.left
            .is_none_or(|left| now.saturating_sub(left) <= PAST_EPOCH_SECONDS)
    }
}

/// A sender's key, and which of its frame counters have been heard:
/// SFrame's own replay window (RFC 9605 section 9.3), and below it what
/// the key store says was heard before this run.
struct Received {
    key: DecryptionKey,
    replay: ReplayAttackProtection,
    /// The highest counter heard, kept in the key store.
    high: Option<u64>,
    /// Counters at or below this were heard before this run (which ones
    /// is not kept), so none of them plays.
    floor: Option<u64>,
}

impl Received {
    fn new(key: DecryptionKey, key_id: u64, floor: Option<u64>) -> Self {
        Received {
            key,
            replay: ReplayAttackProtection::new(key_id, Tolerance::new(REPLAY_WINDOW)),
            high: floor,
            floor,
        }
    }

    /// Opens a frame unless it was heard before. Returns it and whether
    /// its counter is the highest heard yet.
    ///
    /// The frame counts as heard only once `accept` has said, of what
    /// it holds, that its sender made it. Any member can work out any
    /// other member's key, which is what makes voice deniable. So a
    /// frame that opens proves only that a member made it, and one
    /// made under another member's key with a counter far ahead would
    /// otherwise move that member's window past everything they really
    /// send, and nobody would hear them for the rest of the epoch.
    fn open(
        &mut self,
        frame: &EncryptedFrame,
        accept: impl FnOnce(&MediaFrame) -> bool,
    ) -> Result<(MediaFrame, bool), OpenError> {
        let counter = frame.header().counter();
        if self.floor.is_some_and(|floor| counter <= floor) {
            return Err(OpenError::Replayed);
        }
        // Screened, opened, accepted, and only then recorded.
        let token = self
            .replay
            .screen(UnvalidatedFrame::new(frame.header(), frame.meta_data()))
            .map_err(|_| OpenError::Replayed)?;
        let media = frame.decrypt(&self.key).map_err(|e| match e {
            SframeError::FrameValidationFailed(_) => OpenError::Replayed,
            other => OpenError::Failed(anyhow!("{other}")),
        })?;
        if !accept(&media) {
            return Err(OpenError::NotTheirs);
        }
        self.replay.record(token);
        let newest = self.high.is_none_or(|high| counter > high);
        if newest {
            self.high = Some(counter);
        }
        Ok((media, newest))
    }
}

/// One group, as this device holds it.
struct Group {
    mls: MlsGroup,
    pending: Option<Pending>,
    /// Audio keys of recent epochs, oldest first.
    epochs: VecDeque<EpochKeys>,
    /// This device's sending keys of the current epoch: audio and notes.
    send_keys: [Option<(u64, EncryptionKey)>; 2],
    /// Keys of senders heard from, with the frame counters heard, so a
    /// frame cannot be played twice. The highest counter of each is also
    /// kept in the key store (`hermod_frames`), which is what counts
    /// after a restart or once a key is dropped from here.
    receive: HashMap<(u64, u64), Received>,
    /// The members whose credentials check out, as of an epoch: who is
    /// in a group changes only with its epoch, and checking a member
    /// means checking two signatures.
    checked: Option<(u64, Vec<Member>)>,
}

impl Group {
    fn new(
        room: &str,
        mls: MlsGroup,
        pending: Option<Pending>,
        crypto: &RustCrypto,
        now: i64,
    ) -> Group {
        let mut group = Group {
            mls,
            pending,
            epochs: VecDeque::new(),
            send_keys: [None, None],
            receive: HashMap::new(),
            checked: None,
        };
        group.refresh_keys(room, crypto, now);
        group
    }

    /// Takes the audio base key and the members of a new epoch, notes
    /// that this device moved past the one before at `now`, and forgets
    /// past ones that are no longer live ([`EpochKeys::live`]), keeping
    /// at most [`MOST_PAST_EPOCHS`].
    fn refresh_keys(&mut self, room: &str, crypto: &RustCrypto, now: i64) {
        if !self.mls.is_active() {
            return;
        }
        let epoch = self.mls.epoch().as_u64();
        if self.epochs.back().is_some_and(|e| e.epoch == epoch) {
            return;
        }
        let exported = self
            .mls
            .export_secret(crypto, SFRAME_LABEL, b"", SFRAME_KEY_LEN)
            .and_then(|base| {
                let wrap = self
                    .mls
                    .export_secret(crypto, WRAP_LABEL, b"", WRAP_KEY_LEN)?;
                let notes = self
                    .mls
                    .export_secret(crypto, NOTES_LABEL, b"", NOTES_KEY_LEN)?;
                let history =
                    self.mls
                        .export_secret(crypto, HISTORY_LABEL, b"", HISTORY_KEY_LEN)?;
                Ok((base, wrap, notes, history))
            });
        match exported {
            Ok((base, wrap, notes, history)) => {
                let members = self
                    .mls
                    .members()
                    .filter_map(|m| Member::check(room, &m))
                    .map(|m| (m.leaf, m))
                    .collect();
                if let Some(last) = self.epochs.back_mut() {
                    last.left.get_or_insert(now);
                }
                self.epochs.push_back(EpochKeys {
                    epoch,
                    base: Zeroizing::new(base),
                    wrap: Zeroizing::new(wrap),
                    notes: Zeroizing::new(notes),
                    history: Zeroizing::new(history),
                    members,
                    left: None,
                });
            }
            Err(e) => {
                // Only fails for groups that are no longer active.
                tracing::warn!("no audio key for epoch {epoch}: {e}");
                return;
            }
        }
        self.epochs.retain(|e| e.live(now));
        while self.epochs.len() > MOST_PAST_EPOCHS + 1 {
            self.epochs.pop_front();
        }
        self.send_keys = [None, None];
        let kept: Vec<u64> = self.epochs.iter().map(|e| e.epoch).collect();
        self.receive.retain(|(e, _), _| kept.contains(e));
    }

    /// Whether this is a group we made or joined that the server has not
    /// taken yet.
    fn unconfirmed(&self) -> bool {
        matches!(self.pending, Some(Pending::Create | Pending::Join))
    }

    /// Whether audio can go out: in the group, and the server agrees.
    fn ready(&self) -> bool {
        self.mls.is_active() && !self.unconfirmed()
    }
}

async fn set(conn: &mut SqliteConnection, key: &str, value: &str) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO hermod_device (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(conn)
        .await?;
    Ok(())
}

async fn get(conn: &mut SqliteConnection, key: &str) -> anyhow::Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT value FROM hermod_device WHERE key = ?")
            .bind(key)
            .fetch_optional(conn)
            .await?,
    )
}

/// Runs a database call from code that is not async, by blocking in place
/// as `openmls_sqlx_storage` does.
fn block<F: std::future::Future>(task: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(task))
}

/// The id of the group a room uses now, as this device last joined or made
/// it, if any.
fn current_group_id(conn: &mut SqliteConnection, room: &str) -> Option<GroupId> {
    block(get(conn, &format!("group:{room}")))
        .ok()
        .flatten()
        .and_then(|text| unhex(&text))
        .map(|id| GroupId::from_slice(&id))
}

/// Notes that the room now uses group `id`, which the server took.
fn set_current_group(conn: &mut SqliteConnection, room: &str, id: &GroupId) -> anyhow::Result<()> {
    block(set(
        conn,
        &format!("group:{room}"),
        &base16ct::lower::encode_string(id.as_slice()),
    ))
}

/// Notes that the room's group `id` was left behind: the room was started
/// over, and the group is never joined again.
fn set_left(conn: &mut SqliteConnection, id: &GroupId) -> anyhow::Result<()> {
    block(set(
        conn,
        &format!("seen:{}", base16ct::lower::encode_string(id.as_slice())),
        LEFT,
    ))
}

/// Notes that group `id` was made or joined for the room and waits for the
/// server. If the app stops first, it is dropped when the room is next
/// loaded: the server never said it took it.
fn set_unconfirmed(conn: &mut SqliteConnection, room: &str, id: &GroupId) -> anyhow::Result<()> {
    block(set(
        conn,
        &format!("pending:{room}"),
        &base16ct::lower::encode_string(id.as_slice()),
    ))
}

fn clear_unconfirmed(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<()> {
    block(
        sqlx::query("DELETE FROM hermod_device WHERE key = ?")
            .bind(format!("pending:{room}"))
            .execute(conn),
    )?;
    Ok(())
}

/// Drops a group made or joined in an earlier run that the server never
/// confirmed, so it is not taken for the room's group.
fn drop_unconfirmed(conn: &mut SqliteConnection, room: &str) {
    let Some(id) = block(get(conn, &format!("pending:{room}")))
        .ok()
        .flatten()
        .and_then(|text| unhex(&text))
    else {
        return;
    };
    let stored = MlsGroup::load(&Storage::new(conn), &GroupId::from_slice(&id))
        .ok()
        .flatten();
    if let Some(mut mls) = stored {
        delete_group(conn, &mut mls);
    }
    let _ = clear_unconfirmed(conn, room);
    scrub(conn);
}

/// Deletes a group from the key store: its state and secrets, this
/// device's signing key in it, and the frame counters heard in it.
fn delete_group(conn: &mut SqliteConnection, mls: &mut MlsGroup) {
    let grp = base16ct::lower::encode_string(mls.group_id().as_slice());
    for table in ["hermod_frames", "hermod_places"] {
        let _ = block(
            sqlx::query(&format!("DELETE FROM {table} WHERE grp = ?"))
                .bind(&grp)
                .execute(&mut *conn),
        );
    }
    let storage = Storage::new(conn);
    if let Some(leaf) = mls.own_leaf_node() {
        let _ = SignatureKeyPair::delete(
            &storage,
            leaf.signature_key().as_slice(),
            CIPHERSUITE.signature_algorithm(),
        );
    }
    let _ = mls.delete(&storage);
}

/// After secrets were deleted or replaced: `secure_delete` has zeroed
/// them in the database pages, and this writes the write-ahead log back
/// and empties it, as it still holds the pages as they were.
fn scrub(conn: &mut SqliteConnection) {
    if let Err(e) = block(sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(conn)) {
        tracing::warn!("could not empty the key store's log: {e}");
    }
}

/// Marks a group that was left behind, in place of the highest epoch seen.
const LEFT: &str = "left";

/// What this device knows of a group's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Never,
    /// The highest epoch it has been in, or been offered.
    Epoch(u64),
    /// The room was started over with another group since.
    Left,
}

fn seen(conn: &mut SqliteConnection, id: &GroupId) -> anyhow::Result<Seen> {
    Ok(
        match block(get(
            conn,
            &format!("seen:{}", base16ct::lower::encode_string(id.as_slice())),
        ))? {
            None => Seen::Never,
            Some(text) if text == LEFT => Seen::Left,
            Some(text) => Seen::Epoch(u64::from_str(&text).unwrap_or(0)),
        },
    )
}

/// Raises the highest epoch seen for a group to `epoch`.
fn raise_seen(conn: &mut SqliteConnection, id: &GroupId, epoch: u64) -> anyhow::Result<()> {
    match seen(conn, id)? {
        Seen::Left => Ok(()),
        Seen::Epoch(e) if e >= epoch => Ok(()),
        _ => block(set(
            conn,
            &format!("seen:{}", base16ct::lower::encode_string(id.as_slice())),
            &epoch.to_string(),
        )),
    }
}

/// The highest frame counter opened with an audio key, from the key store.
fn heard(
    conn: &mut SqliteConnection,
    group: &str,
    epoch: u64,
    key_id: u64,
) -> anyhow::Result<Option<u64>> {
    let counter: Option<i64> = block(
        sqlx::query_scalar(
            "SELECT counter FROM hermod_frames WHERE grp = ? AND epoch = ? AND key_id = ?",
        )
        .bind(group)
        .bind(epoch as i64)
        .bind(key_id as i64)
        .fetch_optional(conn),
    )?;
    Ok(counter.map(|c| c as u64))
}

/// How many audio keys of place `leaf` in the group frames were opened
/// with in `epoch`, from the key store.
fn keys_heard_from(
    conn: &mut SqliteConnection,
    group: &str,
    epoch: u64,
    leaf: u64,
) -> anyhow::Result<usize> {
    let ids: Vec<i64> = block(
        sqlx::query_scalar("SELECT key_id FROM hermod_frames WHERE grp = ? AND epoch = ?")
            .bind(group)
            .bind(epoch as i64)
            .fetch_all(conn),
    )?;
    Ok(ids
        .into_iter()
        .filter(|id| MlsKeyId::from_key_id(*id as u64, key_id_bits()).member_index() == leaf)
        .count())
}

/// Keeps the highest frame counter opened with an audio key; it never goes
/// down. SQLite has signed integers only, so the bits are kept as they
/// are, and counters are below 2^63.
fn keep_heard(
    conn: &mut SqliteConnection,
    group: &str,
    epoch: u64,
    key_id: u64,
    counter: u64,
) -> anyhow::Result<()> {
    block(
        sqlx::query(
            "INSERT INTO hermod_frames (grp, epoch, key_id, counter) VALUES (?, ?, ?, ?) \
             ON CONFLICT (grp, epoch, key_id) DO UPDATE SET counter = MAX(counter, excluded.counter)",
        )
        .bind(group)
        .bind(epoch as i64)
        .bind(key_id as i64)
        .bind(counter as i64)
        .execute(conn),
    )?;
    Ok(())
}

/// Forgets frame counters of epochs whose audio keys are gone, so they can
/// no longer open anything anyway.
fn prune_heard(conn: &mut SqliteConnection, g: &Group) {
    let Some(oldest) = g.epochs.front().map(|e| e.epoch) else {
        return;
    };
    let _ = block(
        sqlx::query("DELETE FROM hermod_frames WHERE grp = ? AND epoch < ?")
            .bind(base16ct::lower::encode_string(g.mls.group_id().as_slice()))
            .bind(oldest as i64)
            .execute(conn),
    );
}

/// How many epochs a stored turn may run past the one the server noted at
/// its start: people joining or leaving while someone talks.
const MAX_EPOCHS_IN_TURN: u64 = 16;

/// Wraps an SFrame frame of `epoch` for the wire and for storage: the
/// epoch's low 8 bits in the clear, to find the key, then the whole frame,
/// header and all, under AES-SIV (RFC 5297) with the epoch's wrap key. The
/// SFrame header would otherwise show the sender's place in the group and
/// their frame counter to the server. AES-SIV needs no nonce, so it adds
/// 16 bytes and nothing to keep count of; no two frames are the same, as
/// each has its own SFrame counter.
fn wrap_frame(key: &[u8], epoch: u64, frame: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut siv =
        Aes128Siv::new_from_slice(key).map_err(|_| anyhow!("a wrap key of the wrong size"))?;
    let sealed = siv
        .encrypt([[epoch as u8]], frame)
        .map_err(|_| anyhow!("could not wrap a frame"))?;
    Ok([&[epoch as u8][..], &sealed].concat())
}

/// The low 8 bits of the epoch a wrapped frame says it is from.
fn frame_epoch(data: &[u8]) -> Option<u8> {
    data.first().copied()
}

/// The SFrame frame inside a wrapped one, if `key` is its epoch's.
fn unwrap_frame(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (epoch, sealed) = data.split_first()?;
    Aes128Siv::new_from_slice(key)
        .ok()?
        .decrypt([[*epoch]], sealed)
        .ok()
}

/// What a welcome or move note of `room` sealed in `epoch` is bound to.
fn note_aad(binding: &str, room: &str, epoch: u64) -> Vec<u8> {
    hermod_proto::keys::signed(binding, &[room.as_bytes(), &epoch.to_be_bytes()])
}

/// What a history item's seal is bound to: the room, the group and the
/// epoch whose text history key seals it.
fn history_aad(room: &str, group: &[u8], epoch: u64) -> Vec<u8> {
    hermod_proto::keys::signed(
        HISTORY_BINDING,
        &[room.as_bytes(), group, &epoch.to_be_bytes()],
    )
}

/// Pads `data` to a multiple of [`TEXT_PADDING`] bytes, its length first,
/// so the sealed size says only roughly how long it is.
fn pad(data: &[u8]) -> Vec<u8> {
    padded_to(
        data,
        data.len().saturating_add(4).div_ceil(TEXT_PADDING) * TEXT_PADDING,
    )
}

/// `data` with its length first, and zeros after it to `size` bytes in
/// all. [`unpad`] gives it back.
fn padded_to(data: &[u8], size: usize) -> Vec<u8> {
    let len = data.len() as u32;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    out.resize(size.max(out.len()), 0);
    out
}

/// Pads a note or an epoch mark: to [`NOTE_PADDING`] bytes, or past it
/// to steps of [`NOTE_STEP`], never past [`MAX_PADDED_NOTE`]. One that
/// does not fit there is refused: sealed, it would be too long to send.
fn pad_note(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let len = data.len().saturating_add(4);
    if len > MAX_PADDED_NOTE {
        bail!("a note of {} bytes is too long", data.len());
    }
    let size = if len <= NOTE_PADDING {
        NOTE_PADDING
    } else {
        (len.div_ceil(NOTE_STEP) * NOTE_STEP).min(MAX_PADDED_NOTE)
    };
    Ok(padded_to(data, size))
}

/// What [`pad`], [`pad_note`] or [`padded_to`] padded.
fn unpad(padded: &[u8]) -> Option<&[u8]> {
    let len = u32::from_be_bytes(padded.get(..4)?.try_into().ok()?) as usize;
    padded.get(4..4usize.checked_add(len)?)
}

/// One group's text history key of an epoch, with who was in the group
/// then and when this device saw the epoch end.
type HeldHistoryKey = (Vec<u8>, Zeroizing<Vec<u8>>, Vec<Member>, Option<i64>);

/// A history item as sealed: the note and who sent it, signed by the
/// sending device ([`Device::seal_history_item`]).
#[derive(Serialize, Deserialize)]
struct SignedHistoryItem {
    id: String,
    address: String,
    device: String,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    note: Vec<u8>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    signature: Vec<u8>,
}

impl SignedHistoryItem {
    /// What the sending device signs: the item, where and when it was
    /// sent, under [`HISTORY_BINDING`].
    fn signed(&self, room: &str, group: &[u8], epoch: u64) -> Vec<u8> {
        hermod_proto::keys::signed(
            HISTORY_BINDING,
            &[
                room.as_bytes(),
                group,
                &epoch.to_be_bytes(),
                self.id.as_bytes(),
                self.address.as_bytes(),
                self.device.as_bytes(),
                &self.note,
            ],
        )
    }
}

/// A stored text message, opened ([`Device::open_history_item`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryItem {
    /// The message's id, as the sender signed it: check it is the note's.
    pub id: String,
    /// The JSON note.
    pub note: Vec<u8>,
    /// The device that sent it, which was in the group in its epoch.
    pub sender: Member,
    /// When this device saw the epoch end, if it has: a message signed
    /// later than that, give or take, was not sent in it.
    pub ended: Option<i64>,
}

/// Seconds since 1970, by this device's clock.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        .saturating_add(test_clock_ahead())
}

/// Seconds a debug build adds to the clock of every device in this
/// program ([`move_test_clock`]).
#[cfg(debug_assertions)]
static TEST_CLOCK_AHEAD: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

#[cfg(debug_assertions)]
fn test_clock_ahead() -> i64 {
    TEST_CLOCK_AHEAD.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(not(debug_assertions))]
fn test_clock_ahead() -> i64 {
    0
}

/// Moves the clock of every device in this program `seconds` ahead of
/// the system's, for tests of what takes days, such as idle places.
/// Only a debug build has it: a release build's clock is the system's.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn move_test_clock(seconds: i64) {
    TEST_CLOCK_AHEAD.store(seconds, std::sync::atomic::Ordering::Relaxed);
}

/// One place in a group as this device saw it ([`note_places`]).
#[derive(Debug, Clone, Copy)]
struct Place {
    /// The epoch this device first saw it in; 0 if it was there when this
    /// device came in.
    epoch: u64,
    /// When this device first saw its current keys, by its own clock.
    seen: i64,
    /// This device saw the place come in or its keys change. A place
    /// that was there when this device came in, unchanged since, is
    /// not: this device has no word of when it last renewed its keys.
    heard: bool,
}

fn place_of(m: &openmls::group::Member) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::new()
        .chain_update(m.index.u32().to_be_bytes())
        .chain_update(&m.signature_key)
        .finalize()
        .to_vec()
}

fn keys_of(m: &openmls::group::Member) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(&m.encryption_key).to_vec()
}

/// What this device noted of each place in the group, by [`place_of`].
fn places(conn: &mut SqliteConnection, mls: &MlsGroup) -> HashMap<Vec<u8>, Place> {
    let grp = base16ct::lower::encode_string(mls.group_id().as_slice());
    block(
        sqlx::query_as::<_, (Vec<u8>, i64, i64, bool)>(
            "SELECT place, epoch, seen, heard FROM hermod_places WHERE grp = ?",
        )
        .bind(&grp)
        .fetch_all(&mut *conn),
    )
    .unwrap_or_default()
    .into_iter()
    .map(|(place, epoch, seen, heard)| {
        let epoch = u64::try_from(epoch).unwrap_or(0);
        (place, Place { epoch, seen, heard })
    })
    .collect()
}

/// Notes each place in the group as it is now, at `now` by this device's
/// clock: a new place with the epoch, a place whose keys changed with the
/// time, both as heard of. Places that left are forgotten. In a group
/// this device noted nothing of yet, every place counts as there from
/// before, and as not heard of.
fn note_places(conn: &mut SqliteConnection, mls: &MlsGroup, now: i64) {
    let grp = base16ct::lower::encode_string(mls.group_id().as_slice());
    let held = places(conn, mls);
    let (epoch, heard) = if held.is_empty() {
        (0, false)
    } else {
        (mls.epoch().as_u64(), true)
    };
    let now_keys: Vec<(Vec<u8>, Vec<u8>)> =
        mls.members().map(|m| (place_of(&m), keys_of(&m))).collect();
    for (place, keys) in &now_keys {
        let noted = block(
            sqlx::query(
                "INSERT INTO hermod_places (grp, place, keys, epoch, seen, heard) \
                 VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (grp, place) DO UPDATE SET keys = excluded.keys, \
                 seen = excluded.seen, heard = 1 \
                 WHERE hermod_places.keys != excluded.keys",
            )
            .bind(&grp)
            .bind(place.as_slice())
            .bind(keys.as_slice())
            .bind(i64::try_from(epoch).unwrap_or(i64::MAX))
            .bind(now)
            .bind(heard)
            .execute(&mut *conn),
        );
        if let Err(e) = noted {
            tracing::warn!("could not note a place in a group: {e}");
        }
    }
    for gone in held
        .keys()
        .filter(|p| !now_keys.iter().any(|(k, _)| k == *p))
    {
        let _ = block(
            sqlx::query("DELETE FROM hermod_places WHERE grp = ? AND place = ?")
                .bind(&grp)
                .bind(gone.as_slice())
                .execute(&mut *conn),
        );
    }
}

/// Whether what backs the removal of `target`, at `place` as this device
/// noted it, calls for it, in group `group` of `room` at `now` by this
/// device's clock. See [`Verdict`].
fn judge(
    (room, group): (&str, &[u8]),
    target: &Member,
    place: Option<&Place>,
    backing: Option<&Backing>,
    now: i64,
) -> Verdict {
    use hermod_proto::due::{ActionKind, LEAST_IDLE_DAYS};
    let Some(backing) = backing else {
        return Verdict::Uncalled(Uncalled::NoBacking);
    };
    let account = hermod_proto::account_key(&target.address);
    let theirs = |address: &str| hermod_proto::account_key(address) == account;
    let now_secs = u64::try_from(now).unwrap_or(0);
    let holds = match backing {
        Backing::Rules { .. } => true,
        Backing::Kick { action } => match action.open(room) {
            Some(a) if a.group == group && a.kind == ActionKind::Kick && theirs(&a.account) => {
                if place.is_some_and(|p| p.epoch > a.epoch) {
                    return Verdict::Uncalled(Uncalled::AfterKick);
                }
                true
            }
            _ => false,
        },
        Backing::GuestEnded { accept } => {
            theirs(&accept.address)
                && accept.holds(room, &target.identity_key)
                && accept.ended(now_secs)
        }
        // A list under the place's own identity key must leave the place
        // out. One under another key is the account's after a change of
        // keys: the app checks it against the key it holds for them.
        Backing::Devices { address, list } => match list.open(&target.identity_key) {
            Some(l) => {
                theirs(address) && theirs(&l.address) && !l.has(&target.device, &target.device_key)
            }
            None => theirs(address),
        },
        Backing::Left { leave } => {
            return if leave.leaf == target.leaf && leave.holds(room, group, &target.device_key) {
                Verdict::Called
            } else {
                Verdict::Uncalled(Uncalled::BadBacking)
            };
        }
        Backing::Closed { closure } => theirs(&closure.account),
        // Only the app has its record of the join.
        Backing::Refused => true,
        Backing::Idle { days } => {
            if *days < LEAST_IDLE_DAYS {
                return Verdict::Uncalled(Uncalled::BadBacking);
            }
            // Not called for only if this device saw the place come in
            // or renew its keys within the limit. One that was there when
            // this device came in, unchanged since, it has no word of.
            let since = now.saturating_sub(i64::from(*days) * 86_400);
            return if place.is_some_and(|p| p.heard && p.seen > since) {
                Verdict::Uncalled(Uncalled::NotIdle)
            } else {
                Verdict::Called
            };
        }
    };
    if holds {
        Verdict::Check
    } else {
        Verdict::Uncalled(Uncalled::BadBacking)
    }
}

/// Keeps the newest epoch's keys of a group for stored history, and notes
/// that every other epoch of the room has ended.
fn archive(conn: &mut SqliteConnection, room: &str, g: &Group) {
    let Some(keys) = g.epochs.back() else {
        return;
    };
    let grp = base16ct::lower::encode_string(g.mls.group_id().as_slice());
    let members: Vec<&Member> = keys.members.values().collect();
    let Ok(members) = serde_json::to_string(&members) else {
        return;
    };
    let kept = block(
        sqlx::query(
            "INSERT OR IGNORE INTO hermod_epochs (room, grp, epoch, text, voice, members) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(room)
        .bind(&grp)
        .bind(keys.epoch as i64)
        .bind(Zeroizing::new([keys.notes.as_slice(), keys.history.as_slice()].concat()).as_slice())
        .bind(Zeroizing::new([keys.base.as_slice(), keys.wrap.as_slice()].concat()).as_slice())
        .bind(members)
        .execute(&mut *conn),
    )
    .and_then(|_| {
        block(
            sqlx::query(
                "UPDATE hermod_epochs SET ended = ? WHERE room = ? AND ended IS NULL \
                 AND NOT (grp = ? AND epoch = ?)",
            )
            .bind(now_secs())
            .bind(room)
            .bind(&grp)
            .bind(keys.epoch as i64)
            .execute(&mut *conn),
        )
    });
    if let Err(e) = kept {
        tracing::warn!("could not keep an epoch's keys for history: {e}");
    }
}

/// Deletes keys of epochs that ended longer ago than their windows.
fn prune_archive(conn: &mut SqliteConnection, windows: (Duration, Duration)) {
    let now = now_secs();
    let text = now - windows.0.as_secs().min(i64::MAX as u64 / 2) as i64;
    let voice = now - windows.1.as_secs().min(i64::MAX as u64 / 2) as i64;
    let pruned = block(
        sqlx::query("UPDATE hermod_epochs SET text = NULL WHERE ended IS NOT NULL AND ended <= ?")
            .bind(text)
            .execute(&mut *conn),
    )
    .and_then(|_| {
        block(
            sqlx::query(
                "UPDATE hermod_epochs SET voice = NULL WHERE ended IS NOT NULL AND ended <= ?",
            )
            .bind(voice)
            .execute(&mut *conn),
        )
    })
    .and_then(|_| {
        // Who was in an epoch is kept a little longer than its keys, for
        // as many epochs back as live text still opens: it says who sent
        // what.
        block(
            sqlx::query(
                "DELETE FROM hermod_epochs WHERE text IS NULL AND voice IS NULL AND epoch + ? < \
                 (SELECT MAX(e.epoch) FROM hermod_epochs e \
                  WHERE e.room = hermod_epochs.room AND e.grp = hermod_epochs.grp)",
            )
            .bind(MLS_PAST_EPOCHS as i64)
            .execute(&mut *conn),
        )
    });
    if let Err(e) = pruned {
        tracing::warn!("could not delete old epochs' keys: {e}");
    }
}

/// One past epoch's keys, from the key store.
struct Archived {
    /// The group's id.
    group: Vec<u8>,
    /// The key for welcome and move notes.
    notes: Option<Zeroizing<Vec<u8>>>,
    /// The text history key.
    history: Option<Zeroizing<Vec<u8>>>,
    /// The SFrame base key and the wrap key, one after the other.
    voice: Option<Zeroizing<Vec<u8>>>,
    members: Vec<Member>,
    ended: Option<i64>,
}

/// The kept keys of a room's epoch: usually one, more if the room was
/// started over with a new group that reached the same epoch.
fn archived(conn: &mut SqliteConnection, room: &str, epoch: u64) -> Vec<Archived> {
    type Row = (
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        String,
        Option<i64>,
    );
    let rows: Vec<Row> = block(
        sqlx::query_as(
            "SELECT grp, text, voice, members, ended FROM hermod_epochs \
             WHERE room = ? AND epoch = ?",
        )
        .bind(room)
        .bind(epoch as i64)
        .fetch_all(conn),
    )
    .unwrap_or_default();
    rows.into_iter()
        .map(|(group, text, voice, members, ended)| {
            // The notes key, then the text history key.
            let text = text.map(Zeroizing::new);
            let part = |from: usize, len: usize| {
                text.as_ref()
                    .and_then(|t| t.get(from..from + len))
                    .map(|k| Zeroizing::new(k.to_vec()))
            };
            (
                group,
                part(0, NOTES_KEY_LEN),
                part(NOTES_KEY_LEN, HISTORY_KEY_LEN),
                voice,
                members,
                ended,
            )
        })
        .map(|(group, notes, history, voice, members, ended)| Archived {
            group: base16ct::lower::decode_vec(&group).unwrap_or_default(),
            notes,
            history,
            voice: voice.map(Zeroizing::new),
            members: serde_json::from_str(&members).unwrap_or_default(),
            ended,
        })
        .collect()
}

/// Who was in the room's group `group` in `epoch`, and when this device
/// saw that epoch end, from the key store.
fn archived_members(
    conn: &mut SqliteConnection,
    room: &str,
    group: &str,
    epoch: u64,
) -> (Vec<Member>, Option<i64>) {
    let row: Option<(String, Option<i64>)> = block(
        sqlx::query_as(
            "SELECT members, ended FROM hermod_epochs WHERE room = ? AND grp = ? AND epoch = ?",
        )
        .bind(room)
        .bind(group)
        .bind(epoch as i64)
        .fetch_optional(conn),
    )
    .ok()
    .flatten();
    match row {
        Some((members, ended)) => (serde_json::from_str(&members).unwrap_or_default(), ended),
        None => (Vec::new(), None),
    }
}

/// Opens a wrapped frame sealed with a key from `base` without the live
/// replay checks: for stored history, which is old on purpose. The caller
/// tells copies apart, by the turn's id, and checks the signed time
/// against the window the server keeps.
fn open_with(
    base: &[u8],
    wrap: &[u8],
    kind: Kind,
    epoch: u64,
    binding: &[u8],
    data: &[u8],
    members: &dyn Fn(u32) -> Option<Member>,
) -> Option<Opened> {
    if frame_epoch(data)? != epoch as u8 {
        return None;
    }
    let inner = unwrap_frame(wrap, data)?;
    let frame = EncryptedFrame::try_with_meta_data(&inner, binding).ok()?;
    let key_id = frame.header().key_id();
    let mls_id = MlsKeyId::from_key_id(key_id, key_id_bits());
    if mls_id.context_id() & 1 != kind.bit() || mls_id.epoch_lsb() != epoch & 0xff {
        return None;
    }
    let key = DecryptionKey::derive_from_mls(SFRAME, &BaseKey(base), mls_id).ok()?;
    let counter = frame.header().counter();
    let media = frame.decrypt(&key).ok()?;
    let sender = u32::try_from(mls_id.member_index()).ok().and_then(members);
    Some(Opened {
        payload: media.payload().to_vec(),
        sender,
        ended: None,
        counter,
    })
}

/// Hands SFrame a base key taken from the group earlier.
struct BaseKey<'a>(&'a [u8]);

impl MlsExporter for BaseKey<'_> {
    type BaseKey = Vec<u8>;
    type Error = Infallible;

    fn export_secret(
        &self,
        _label: &str,
        _context: &[u8],
        _len: usize,
    ) -> Result<Vec<u8>, Infallible> {
        Ok(self.0.to_vec())
    }
}

/// Joins a group from its GroupInfo with an external commit, kept in
/// `provider`'s storage. A group in which nobody else's credential checks
/// out is not worth joining, and is deleted again.
fn external_join<P: OpenMlsProvider>(
    room: &str,
    provider: &P,
    info: openmls::messages::group_info::VerifiableGroupInfo,
    tree: RatchetTreeIn,
    credential: CredentialWithKey,
    signer: &SignatureKeyPair,
    note: &[u8],
) -> anyhow::Result<(MlsGroup, CommitMessageBundle)> {
    // The storage's errors differ by provider: said with Debug.
    let (mut mls, bundle) = MlsGroup::external_commit_builder()
        .with_config(join_config())
        .with_aad(note.to_vec())
        .with_ratchet_tree(tree)
        .skip_lifetime_validation()
        .build_group(provider, info, credential)
        .map_err(|e| anyhow!("the GroupInfo does not do: {e:?}"))?
        .load_psks(provider.storage())
        .map_err(|e| anyhow!("could not join: {e:?}"))?
        .build(provider.rand(), provider.crypto(), signer, |_| true)
        .map_err(|e| anyhow!("could not join: {e:?}"))?
        .finalize(provider)
        .map_err(|e| anyhow!("could not join: {e:?}"))?;
    let own = mls.own_leaf_index();
    if !mls
        .members()
        .any(|m| m.index != own && Member::check(room, &m).is_some())
    {
        let _ = mls.delete(provider.storage());
        bail!("the GroupInfo is for a group with no member whose certificate checks out");
    }
    Ok((mls, bundle))
}

/// Stored OpenMLS values are JSON.
#[derive(Default)]
struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

type Storage<'a> = SqliteStorageProvider<'a, JsonCodec>;

/// Crypto plus storage on our connection, for one operation.
struct Provider<'a> {
    crypto: &'a RustCrypto,
    storage: Storage<'a>,
}

impl<'a> Provider<'a> {
    fn new(conn: &'a mut SqliteConnection, crypto: &'a RustCrypto) -> Provider<'a> {
        Provider {
            crypto,
            storage: Storage::new(conn),
        }
    }
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = Storage<'a>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

/// Exactly 32 bytes of lower-case hex, decoded in constant time (these are
/// keys).
fn unhex32(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    match base16ct::lower::decode(text, &mut out) {
        Ok(decoded) if decoded.len() == 32 => Some(out),
        _ => None,
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    base16ct::lower::decode_vec(text).ok()
}

/// A new group's id: the room id, a zero byte and 16 random bytes. A room
/// that is started over gets a new group, and the new id tells the two
/// apart, so the server cannot pass an old group off as the current one.
fn new_group_id(room: &str, crypto: &RustCrypto) -> anyhow::Result<GroupId> {
    let nonce = crypto
        .random_vec(16)
        .map_err(|e| anyhow!("no randomness: {e:?}"))?;
    Ok(GroupId::from_slice(
        &[room.as_bytes(), b"\0", &nonce].concat(),
    ))
}

/// Whether `id` is one of the room's groups, made by [`new_group_id`].
fn is_room_group(room: &str, id: &GroupId) -> bool {
    let (id, room) = (id.as_slice(), room.as_bytes());
    id.len() == room.len() + 17 && id.starts_with(room) && id[room.len()] == 0
}

/// The ratchet tree of the commit `mls` has pending, as of the epoch it
/// makes.
fn next_tree(mls: &MlsGroup, crypto: &RustCrypto) -> anyhow::Result<Vec<u8>> {
    let staged = mls
        .pending_commit()
        .ok_or_else(|| anyhow!("no commit waiting"))?;
    let tree = staged
        .export_ratchet_tree(crypto, mls.export_ratchet_tree())
        .map_err(|e| anyhow!("could not export the next ratchet tree: {e:?}"))?
        .ok_or_else(|| anyhow!("no ratchet tree for the next epoch"))?;
    Ok(tree.tls_serialize_detached()?)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(false)
        // Handshakes are sealed with the room key before the server sees
        // them (`RoomKey::wrap`); text goes as application messages, which
        // MLS always encrypts; audio is SFrame.
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(TEXT_PADDING)
        .max_past_epochs(MLS_PAST_EPOCHS)
        .sender_ratchet_configuration(text_ratchet())
        .lifetime(Lifetime::new(LEAF_LIFETIME_SECONDS))
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(false)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(TEXT_PADDING)
        .max_past_epochs(MLS_PAST_EPOCHS)
        .sender_ratchet_configuration(text_ratchet())
        .build()
}

fn text_ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(TEXT_OUT_OF_ORDER, TEXT_AHEAD)
}

/// What a group member's credential holds: the device's certificate, the
/// identity key that signed it, and the device's signature on this one
/// membership's signing key in this one room.
#[derive(Serialize, Deserialize)]
struct Membership {
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    identity_key: Vec<u8>,
    cert: DeviceCert,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    signature: Vec<u8>,
}

impl Membership {
    fn signed_message(room: &str, leaf_key: &[u8]) -> Vec<u8> {
        hermod_proto::keys::signed("group member", &[room.as_bytes(), leaf_key])
    }
}

/// A device in a group, its credential checked: the certificate is signed
/// by `identity_key`, and the device vouched for its place in this room.
/// Whether `identity_key` really is `address`'s is for the app to decide,
/// from what it remembers or what the directory says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// `name@domain`, lower case.
    pub address: String,
    pub device: String,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub identity_key: Vec<u8>,
    /// The device's own signing key, from its certificate.
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    pub device_key: Vec<u8>,
    /// Its place in the group.
    pub leaf: u32,
}

impl Member {
    /// Whether `other` is a device of the same account: the same address,
    /// vouched for by the same identity key.
    pub fn same_account(&self, other: &Member) -> bool {
        self.address == other.address && self.identity_key == other.identity_key
    }

    /// Checks a note this member's device signed for `room` with
    /// [`Device::sign`].
    pub fn verify(&self, room: &str, message: &[u8], signature: &[u8]) -> bool {
        hermod_proto::keys::verify(&self.device_key, &signed_note(room, message), signature)
    }

    /// Reads and checks a group member. `None` if anything does not check out.
    fn check(room: &str, member: &openmls::group::Member) -> Option<Member> {
        Self::check_credential(
            room,
            &member.credential,
            &member.signature_key,
            member.index.u32(),
        )
    }

    /// Reads and checks a credential with the signing key it goes with, at
    /// place `leaf` in the group.
    fn check_credential(
        room: &str,
        credential: &Credential,
        leaf_key: &[u8],
        leaf: u32,
    ) -> Option<Member> {
        let membership: Membership =
            serde_json::from_slice(credential.serialized_content()).ok()?;
        let cert = &membership.cert;
        if !cert.verify(&membership.identity_key)
            || !hermod_proto::keys::verify(
                &cert.key,
                &Membership::signed_message(room, leaf_key),
                &membership.signature,
            )
        {
            return None;
        }
        Some(Member {
            address: account::address_form(&cert.address),
            device: cert.device.clone(),
            identity_key: membership.identity_key,
            device_key: cert.key.clone(),
            leaf,
        })
    }
}

/// Checks a commit before it is applied: see [`Device::apply`]. Returns
/// the members it takes out that another account's device removed, for
/// the app to look into.
fn check_commit(
    room: &str,
    mls: &MlsGroup,
    (sender, backing): (&Sender, &CommitBacking),
    staged: &StagedCommit,
    judged: &dyn Fn(&openmls::group::Member, &Member, Option<&Backing>) -> Verdict,
) -> anyhow::Result<Vec<Removal>> {
    // Devices join only by themselves, with an external commit; any other
    // commit only takes members out, or only renews its maker's own keys
    // (no proposals at all). Nobody is ever added by someone else.
    for proposal in staged.queued_proposals() {
        match (proposal.proposal(), sender) {
            (Proposal::Remove(_), Sender::Member(_))
            | (Proposal::ExternalInit(_), Sender::NewMemberCommit) => {}
            (other, _) => bail!(
                "a commit with a {:?} proposal, which Hermod devices never make",
                other.proposal_type()
            ),
        }
    }
    let by = match sender {
        Sender::Member(leaf) => {
            let member = mls
                .member_at(*leaf)
                .ok_or_else(|| anyhow!("a commit from an empty place in the group"))?;
            // A member's commit renews the keys of its maker's place.
            // It never changes whose place that is: MLS lets a commit
            // put another credential and signing key there, which
            // would bring a device into the group that never joined,
            // under any account, with no join for the members' devices
            // to judge.
            if let Some(after) = staged.update_path_leaf_node()
                && (*after.credential() != member.credential
                    || after.signature_key().as_slice() != member.signature_key.as_slice())
            {
                bail!("a commit that hands its maker's place in the group to another device");
            }
            Some(Member::check(room, &member).ok_or_else(|| {
                anyhow!("a commit from a member whose certificate does not check out")
            })?)
        }
        // A joining device's credential is its new place's.
        Sender::NewMemberCommit if staged.update_path_leaf_node().is_some() => None,
        _ => bail!("a commit from outside the group"),
    };
    // The committer's place as the commit leaves it, credential and all.
    if let Some(leaf) = staged.update_path_leaf_node()
        && Member::check_credential(room, leaf.credential(), leaf.signature_key().as_slice(), 0)
            .is_none()
    {
        bail!("a commit whose maker's certificate does not check out");
    }
    // Who it takes out. A member whose credential does not check out may
    // be removed by anyone, and an account may always remove its own
    // devices; every other removal is judged by what backs it, and
    // reported. The same account means the same address and the same
    // identity key: anyone can claim an address with a certificate of
    // their own, and must not pass for its owner.
    let mut removals = Vec::new();
    if let Some(by) = by {
        for remove in staged.remove_proposals() {
            let leaf = remove.remove_proposal().removed();
            let Some(place) = mls.member_at(leaf) else {
                continue;
            };
            if let Some(target) = Member::check(room, &place)
                && !target.same_account(&by)
            {
                let backing = backing.of(leaf.u32()).cloned();
                let verdict = judged(&place, &target, backing.as_ref());
                removals.push(Removal {
                    room: room.to_string(),
                    target,
                    by: by.clone(),
                    backing,
                    verdict,
                });
            }
        }
    }
    Ok(removals)
}

fn signed_note(room: &str, message: &[u8]) -> Vec<u8> {
    hermod_proto::keys::signed("note", &[room.as_bytes(), message])
}

/// What an epoch mark starts with, before what the room's key seals
/// ([`Device::seal_epoch_mark`]).
const EPOCH_MARK: &[u8] = b"HEM1";

/// How old an epoch mark may be, in seconds, either way.
pub const EPOCH_MARK_SECONDS: u64 = 300;

/// What a device sees of a room's group, as it tells the other members.
#[derive(Serialize, Deserialize)]
struct EpochMark {
    epoch: u64,
    /// A hash of the epoch's authenticator, not the authenticator: a
    /// public channel's room key is known to its server.
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    authenticator: Vec<u8>,
    /// When it was made, seconds since 1970.
    at: u64,
    /// The signing key of the device that made it.
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    device_key: Vec<u8>,
    /// The newest heads of key logs the device has, at most
    /// [`MAX_MARK_HEADS`]: for the members to compare with theirs, so a
    /// server that shows two people two logs is found out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    heads: Vec<TreeHead>,
    #[serde(with = "serde_with::As::<hermod_proto::B64>")]
    signature: Vec<u8>,
}

impl EpochMark {
    fn signed_message(
        room: &str,
        epoch: u64,
        authenticator: &[u8],
        at: u64,
        heads: &[TreeHead],
    ) -> Vec<u8> {
        let heads = serde_json::to_vec(heads).unwrap_or_default();
        hermod_proto::keys::signed(
            "epoch mark",
            &[
                room.as_bytes(),
                &epoch.to_be_bytes(),
                authenticator,
                &at.to_be_bytes(),
                &heads,
            ],
        )
    }
}

/// Another member's epoch mark, opened ([`Device::open_epoch_mark`]).
#[derive(Debug, Clone)]
pub struct OpenedMark {
    /// The member whose device made it.
    pub member: Member,
    /// What it says of the group, against this device's.
    pub view: GroupView,
    /// When it was signed, by that device's clock, seconds since 1970.
    pub at: u64,
    /// The newest heads of key logs that device has. Checked by nobody
    /// yet: each is a server's word, to check against its keys.
    pub heads: Vec<TreeHead>,
}

/// What another member's epoch mark says, against this device's own
/// group ([`Device::open_epoch_mark`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupView {
    /// The same epoch and the same group.
    Same,
    /// The same epoch number, and another group: the two were given
    /// different changes for it. Each epoch's keys come from the one
    /// before, so they no longer understand each other.
    Split,
    /// Another epoch: one of the two has not caught up yet, which says
    /// nothing.
    OtherEpoch,
}

/// This app install's encryption state for one account.
pub struct Device {
    conn: SqliteConnection,
    path: Option<std::path::PathBuf>,
    crypto: RustCrypto,
    /// The account, once [`Device::bind`] has said which.
    address: String,
    id: String,
    /// The device's own signing key, which the account certifies.
    device_key: SigningKey,
    /// The account secret, once this device is the account's first or has
    /// been linked.
    secret: Option<AccountSecret>,
    /// The context of this run's SFrame key ids ([`key_id_bits`]), with
    /// its lowest bit clear for the kind.
    session: u64,
    /// Frame counters of this run: audio and notes. One of each for all
    /// groups and epochs, so it never repeats under one key, whatever
    /// happens to the groups.
    counters: [MonotonicCounter; 2],
    groups: HashMap<String, Group>,
    /// Removals by other accounts' devices, for the app to look into.
    removals: Vec<Removal>,
    /// Devices that came into a group, for the app to look into.
    joins: Vec<Joined>,
    /// How long keys of past epochs are kept for stored history: text,
    /// then voice ([`Device::keep_history_keys`]).
    windows: (Duration, Duration),
    /// Seconds added to the clock: tests move time on with it.
    skew: i64,
}

/// The key store is open in another app (or another copy of this one):
/// two at once would reuse each other's keys and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyStoreInUse;

impl std::fmt::Display for KeyStoreInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this account is open in another Hermod app")
    }
}

impl std::error::Error for KeyStoreInUse {}

/// The key store was asked to be encrypted, but this build's SQLite cannot
/// encrypt (it is not SQLCipher).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoCipher;

impl std::fmt::Display for NoCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this build cannot encrypt the key store (it was built without SQLCipher)")
    }
}

impl std::error::Error for NoCipher {}

/// Whether this build's SQLite is SQLCipher, so that key stores (and any
/// other database of the app) can be encrypted with a key.
pub async fn cipher_available() -> bool {
    let Ok(mut conn) = SqliteConnection::connect("sqlite::memory:").await else {
        return false;
    };
    has_cipher(&mut conn).await
}

async fn has_cipher(conn: &mut SqliteConnection) -> bool {
    sqlx::query_scalar::<_, String>("PRAGMA cipher_version")
        .fetch_optional(conn)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// The value of SQLCipher's `key` pragma for a raw 32-byte key: for the
/// app's other databases, which are opened with the same key.
pub fn cipher_pragma(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!("\"x'{}'\"", base16ct::lower::encode_string(key)))
}

/// How long opening the key store waits for another app to let go of it.
pub const IN_USE_WAIT: Duration = Duration::from_secs(2);

/// How often opening the key store tries again meanwhile.
const IN_USE_RETRY: Duration = Duration::from_millis(25);

/// One try at opening the key store at `path` and taking its lock: `None`
/// while another connection holds it.
async fn take(
    options: &SqliteConnectOptions,
    path: &Path,
    keyed: bool,
) -> anyhow::Result<Option<SqliteConnection>> {
    let mut conn = match options.connect().await {
        Err(e) if locked(&e) => return Ok(None),
        other => other.with_context(|| format!("opening the key store {}", path.display()))?,
    };
    if keyed && !has_cipher(&mut conn).await {
        return Err(NoCipher.into());
    }
    // Takes the lock now, so a second app is told at once.
    match sqlx::query("BEGIN EXCLUSIVE").execute(&mut conn).await {
        Err(e) if locked(&e) => {
            let _ = conn.close().await;
            return Ok(None);
        }
        other => other.with_context(|| {
            format!(
                "the key store {} does not open with this device's key: it was made by an older Hermod, or its key was lost",
                path.display()
            )
        })?,
    };
    sqlx::query("COMMIT").execute(&mut conn).await?;
    Ok(Some(conn))
}

/// Whether a database error means another connection holds the lock.
fn locked(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Database(e) => e
            .code()
            .and_then(|c| c.parse::<i32>().ok())
            // SQLITE_BUSY, SQLITE_LOCKED and their extended codes.
            .is_some_and(|c| matches!(c & 0xff, 5 | 6)),
        _ => false,
    }
}

/// A frame or note, opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub payload: Vec<u8>,
    /// Which member's place in the group sealed it, while this device
    /// still holds that epoch's keys. Any member could claim another's
    /// place, so this is a hint; signed notes say who is talking.
    pub sender: Option<Member>,
    /// For a frame or message of a past epoch, live or stored: when this
    /// device saw that epoch end (seconds since 1970). A message signed later than
    /// that, give or take clock drift, was not sent in that epoch: someone
    /// who kept its keys made it. `None` for the current epoch.
    pub ended: Option<i64>,
    /// The frame's counter, which is sealed with it, unlike the server's
    /// `seq`. A sender counts its audio frames and its notes apart, each
    /// up by one per frame, so a turn's audio frames have consecutive
    /// counters: use them to put frames in order and to notice lost ones.
    pub counter: u64,
}

/// Why a frame or note was not opened.
#[derive(Debug)]
pub enum OpenError {
    /// It was opened before, or it is too far behind the newest one from
    /// its sender to tell. Expected when datagrams come late or twice: drop
    /// it without a word.
    Replayed,
    /// A text message this device sent itself. MLS does not let a device
    /// open its own messages: it knows what it sent.
    Own,
    /// A note or audio frame that opened, and that the app then said its
    /// sender did not make: a note that the member whose place sealed it
    /// did not sign, or audio from a member who is not the one talking.
    /// Another member made it. It does not count as heard.
    NotTheirs,
    /// It does not open: not for this room, turn or kind, from an epoch
    /// whose keys are gone, or tampered with.
    Failed(anyhow::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Replayed => f.write_str("a frame that was already played, or came too late"),
            OpenError::Own => f.write_str("a message this device sent itself"),
            OpenError::NotTheirs => f.write_str("a frame that its sender did not make"),
            OpenError::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OpenError::Replayed | OpenError::Own | OpenError::NotTheirs => None,
            OpenError::Failed(e) => Some(e.as_ref()),
        }
    }
}

impl From<anyhow::Error> for OpenError {
    fn from(e: anyhow::Error) -> OpenError {
        OpenError::Failed(e)
    }
}

/// `OpenError::Failed` from anything that converts to `anyhow::Error`.
fn failed(e: impl Into<anyhow::Error>) -> OpenError {
    OpenError::Failed(e.into())
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("identity", &self.identity())
            .finish_non_exhaustive()
    }
}

/// Where the copy of a key store made before migration `first` goes:
/// beside it, `keys.db.before-NUMBER`.
fn store_copy_path(path: &Path, first: i64) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".before-{first}"));
    path.with_file_name(name)
}

/// The copies made before migrations beside the key store at `path`.
fn store_copies(path: &Path) -> Vec<std::path::PathBuf> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let prefix = format!("{name}.before-");
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                .is_some_and(|n| n.parse::<i64>().is_ok())
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

/// The migrations of the MLS storage that `conn` has run.
async fn applied_store_migrations(conn: &mut SqliteConnection) -> anyhow::Result<Vec<i64>> {
    let known: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_openmls_sqlx_migrations'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    if known.is_none() {
        return Ok(Vec::new());
    }
    Ok(
        sqlx::query_scalar("SELECT version FROM _openmls_sqlx_migrations WHERE success")
            .fetch_all(&mut *conn)
            .await?,
    )
}

/// Copies a key store whose layout is about to change, so that a failed
/// update loses no keys: with `VACUUM INTO`, which seals the copy with the
/// store's own key under SQLCipher, to `keys.db.before-NUMBER` beside it.
/// The copy holds secrets the store has since deleted, so it is deleted
/// as soon as the store has opened after the update
/// ([`Device::open_with_key`]); one that is still there is from an update
/// that did not finish, and is kept as it is rather than replaced by a
/// copy of the half-updated store. A new store has nothing to copy.
///
/// The layout changes when the MLS storage library has migrations the
/// store has not run. The library does not list them, so they are learned
/// by running them on a store in memory.
async fn copy_before_migrating(conn: &mut SqliteConnection, path: &Path) -> anyhow::Result<()> {
    let applied = applied_store_migrations(conn).await?;
    if applied.is_empty() {
        return Ok(());
    }
    let mut scratch = SqliteConnection::connect("sqlite::memory:").await?;
    Storage::new(&mut scratch)
        .run_migrations()
        .context("listing the key store's migrations")?;
    let known = applied_store_migrations(&mut scratch).await?;
    let _ = scratch.close().await;
    let Some(first) = known.into_iter().filter(|v| !applied.contains(v)).min() else {
        return Ok(());
    };
    if !store_copies(path).is_empty() {
        tracing::warn!("keeping the key store's copy from an update that did not finish");
        return Ok(());
    }
    let copy = store_copy_path(path, first);
    sqlx::query("VACUUM INTO ?")
        .bind(copy.to_string_lossy().into_owned())
        .execute(&mut *conn)
        .await
        .with_context(|| {
            format!(
                "copying the key store to {} before updating it",
                copy.display()
            )
        })?;
    tracing::info!("copied the key store before updating its layout");
    Ok(())
}

/// Deletes the copies made before an update, which hold secrets deleted
/// from the store since.
fn delete_store_copies(path: &Path) -> anyhow::Result<()> {
    for copy in store_copies(path) {
        std::fs::remove_file(&copy).with_context(|| format!("deleting {}", copy.display()))?;
    }
    Ok(())
}

impl Device {
    /// Opens the key store at `path`, making it on first use, or a
    /// throwaway one in memory with `None`. Its device id is ready at once,
    /// for logging in; [`Device::bind`] then says whose it is. The file is
    /// not encrypted: see [`Device::open_with_key`].
    pub async fn open(path: Option<&Path>) -> anyhow::Result<Device> {
        Self::open_with_key(path, None).await
    }

    /// As [`Device::open`], with the whole file encrypted under `key` by
    /// SQLCipher. Fails with [`NoCipher`] if this build has none
    /// ([`cipher_available`]). A store made without a key, or with another
    /// one, does not open.
    pub async fn open_with_key(
        path: Option<&Path>,
        key: Option<&[u8; 32]>,
    ) -> anyhow::Result<Device> {
        let mut conn = match path {
            Some(path) => {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)
                        .with_context(|| format!("making {}", dir.display()))?;
                    // Keys are for this user's eyes only.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
                    }
                }
                let mut options = SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true);
                if let Some(key) = key {
                    // Before anything else is read or written.
                    options = options.pragma("key", cipher_pragma(key).to_string());
                }
                let options = options
                    // The key is a statement too, and sqlx logs
                    // statements: each one at debug level, and one
                    // that takes over a second as a warning. The key
                    // never goes into a log, so none of this
                    // connection's statements do. (sqlx keeps the key
                    // as text for as long as the options live: it
                    // takes a pragma no other way.)
                    .disable_statement_logging()
                    // One app at a time: the lock is taken at the first
                    // write below and held until the store is closed.
                    .locking_mode(SqliteLockingMode::Exclusive)
                    // Another app holding the store is waited for below,
                    // not by SQLite.
                    .busy_timeout(Duration::ZERO)
                    // Deleted secrets are overwritten with zeros, not just
                    // marked free ([`scrub`] empties the log as well).
                    .pragma("secure_delete", "ON")
                    // Every audio frame heard writes its counter, so writes
                    // must be cheap: a write-ahead log, synced at checkpoints.
                    // A crash of the app loses nothing; a power cut may lose
                    // the last moments.
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal);
                // An app closing lets go of the store in a moment: it is
                // waited for, as long as IN_USE_WAIT by the clock.
                // SQLite's own wait counts the pauses it means to take,
                // not the time that passes, and in a write-ahead log
                // each try costs more: its two seconds took over three
                // on Windows.
                let deadline = std::time::Instant::now() + IN_USE_WAIT;
                let mut conn = loop {
                    match take(&options, path, key.is_some()).await? {
                        Some(conn) => break conn,
                        None if std::time::Instant::now() < deadline => {
                            tokio::time::sleep(IN_USE_RETRY).await;
                        }
                        None => return Err(KeyStoreInUse.into()),
                    }
                };
                // Held from here on; a statement that does find the
                // store busy waits as it did.
                sqlx::query(&format!(
                    "PRAGMA busy_timeout = {}",
                    IN_USE_WAIT.as_millis()
                ))
                .execute(&mut conn)
                .await?;
                conn
            }
            None => SqliteConnection::connect("sqlite::memory:").await?,
        };
        if let Some(path) = path {
            copy_before_migrating(&mut conn, path).await?;
        }
        Storage::new(&mut conn)
            .run_migrations()
            .context("preparing the key store")?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS hermod_device (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        )
        .execute(&mut conn)
        .await?;
        match get(&mut conn, "format").await? {
            Some(format) if format == STORE_FORMAT => {}
            None if get(&mut conn, "id").await?.is_none() => {
                set(&mut conn, "format", STORE_FORMAT).await?;
            }
            _ => bail!(
                "this key store was made by an older Hermod and cannot be used: delete it and link this device again"
            ),
        }
        // The highest frame counter opened with each audio key, by group,
        // epoch and SFrame key id, so a frame never plays twice, not even
        // after a restart.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS hermod_frames (grp TEXT NOT NULL, epoch INTEGER NOT NULL, \
             key_id INTEGER NOT NULL, counter INTEGER NOT NULL, PRIMARY KEY (grp, epoch, key_id))",
        )
        .execute(&mut conn)
        .await?;
        // Keys of past epochs, kept for reading stored history after the
        // group has moved on: the key for welcome and move notes (`text`)
        // and the voice keys (`voice`: the SFrame base key and the wrap
        // key) apart, each deleted once its window has passed since the
        // epoch ended. With the members of the epoch, to say who sealed
        // what. See [`Device::keep_history_keys`].
        // Each place in each group as this device saw it: the epoch it
        // first saw the place in (0 for those there when it came in
        // itself), and when it first saw the place's current keys (seconds
        // since 1970). A place is the SHA-256 of its index and signing key,
        // `keys` that of its encryption key. See [`Device::quiet_members`]
        // and [`Verdict`].
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS hermod_places (grp TEXT NOT NULL, place BLOB NOT NULL, \
             keys BLOB NOT NULL, epoch INTEGER NOT NULL, seen INTEGER NOT NULL, \
             heard INTEGER NOT NULL, PRIMARY KEY (grp, place))",
        )
        .execute(&mut conn)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS hermod_epochs (room TEXT NOT NULL, grp TEXT NOT NULL, \
             epoch INTEGER NOT NULL, text BLOB, voice BLOB, members TEXT NOT NULL, \
             ended INTEGER, handed INTEGER NOT NULL DEFAULT 0, \
             PRIMARY KEY (room, grp, epoch))",
        )
        .execute(&mut conn)
        .await?;
        // The private halves of hand-off keys this device made
        // ([`Device::make_handoff_key`]), each for one hand-off of history.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS hermod_handoff (key BLOB PRIMARY KEY, room TEXT NOT NULL, \
             secret BLOB NOT NULL, signed TEXT NOT NULL, made INTEGER NOT NULL)",
        )
        .execute(&mut conn)
        .await?;

        let crypto = RustCrypto::default();
        let address = get(&mut conn, "address").await?.unwrap_or_default();
        let id = match get(&mut conn, "id").await? {
            Some(id) => id,
            None => base16ct::lower::encode_string(
                &crypto
                    .random_vec(16)
                    .map_err(|e| anyhow!("no randomness: {e:?}"))?,
            ),
        };
        let device_key = Zeroizing::new(
            get(&mut conn, "device_key")
                .await?
                .map(Zeroizing::new)
                .and_then(|k| unhex32(&k))
                .unwrap_or_else(random32),
        );
        let secret = get(&mut conn, "secret")
            .await?
            .map(Zeroizing::new)
            .and_then(|k| unhex32(&k))
            .map(|k| AccountSecret::from_bytes(*Zeroizing::new(k)));
        // New for every run: the count of runs, raised and kept before it
        // is used, and fresh random bits from the operating system, in
        // case the key store was put back from a backup or a snapshot.
        let runs = get(&mut conn, "runs")
            .await?
            .and_then(|r| r.parse::<u64>().ok())
            .unwrap_or(0)
            .wrapping_add(1);
        set(&mut conn, "runs", &runs.to_string()).await?;
        let session = {
            use rand::RngCore;
            run_context(runs, rand::rngs::OsRng.next_u64())
        };
        set(&mut conn, "id", &id).await?;
        set(
            &mut conn,
            "device_key",
            &Zeroizing::new(base16ct::lower::encode_string(&*device_key)),
        )
        .await?;
        // How long past epochs' keys are kept, as last set; what ran out
        // while the app was closed goes now.
        let windows = get(&mut conn, "history_windows")
            .await?
            .and_then(|w| {
                let (text, voice) = w.split_once(' ')?;
                Some((
                    Duration::from_secs(text.parse().ok()?),
                    Duration::from_secs(voice.parse().ok()?),
                ))
            })
            .unwrap_or((Duration::ZERO, Duration::ZERO));
        prune_archive(&mut conn, windows);
        scrub(&mut conn);
        // The store opened after any update: a copy from before it is no
        // longer needed.
        if let Some(path) = path {
            delete_store_copies(path)?;
        }
        Ok(Device {
            conn,
            path: path.map(Path::to_path_buf),
            crypto,
            address,
            id,
            device_key: SigningKey::from_bytes(&device_key),
            secret,
            session,
            counters: [MonotonicCounter::default(), MonotonicCounter::default()],
            groups: HashMap::new(),
            removals: Vec::new(),
            joins: Vec::new(),
            windows,
            skew: 0,
        })
    }

    /// Says which account (`name@domain`) this device belongs to, as the
    /// server spelled it at login. A key store serves one account only.
    pub async fn bind(&mut self, address: &str) -> anyhow::Result<()> {
        let address = account::address_form(address);
        if !self.address.is_empty() && self.address != address {
            bail!(
                "this device's keys belong to {}, not {address}",
                self.address
            );
        }
        set(&mut self.conn, "address", &address).await?;
        self.address = address;
        Ok(())
    }

    /// Keeps the account secret: this is the account's first device, it was
    /// linked, or the account started over.
    pub async fn set_secret(&mut self, secret: AccountSecret) -> anyhow::Result<()> {
        set(
            &mut self.conn,
            "secret",
            &Zeroizing::new(base16ct::lower::encode_string(secret.as_bytes())),
        )
        .await?;
        self.secret = Some(secret);
        // Any secret before it is gone from the log too.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut self.conn)
            .await?;
        Ok(())
    }

    /// Forgets the account secret: the account started over elsewhere, so
    /// this device has to be linked again.
    pub async fn clear_secret(&mut self) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM hermod_device WHERE key = 'secret'")
            .execute(&mut self.conn)
            .await?;
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut self.conn)
            .await?;
        self.secret = None;
        Ok(())
    }

    /// The account secret, if this device has it.
    pub fn secret(&self) -> Option<&AccountSecret> {
        self.secret.as_ref()
    }

    /// Closes the key store: its log is written back into it and its lock
    /// let go before this returns, so another session, or another app, can
    /// open it at once. Dropping a `Device` closes the store as well, but
    /// later, on a thread of sqlx's own.
    pub async fn close(self) -> anyhow::Result<()> {
        let Device { conn, .. } = self;
        conn.close().await.context("closing the key store")
    }

    /// Deletes this device's keys for good, for logging out. The server is
    /// told separately; afterwards this install is a new device.
    pub async fn destroy(self) -> anyhow::Result<()> {
        let Device { conn, path, .. } = self;
        conn.close().await?;
        if let Some(path) = path {
            delete_store_copies(&path)?;
            let name = path.to_string_lossy().into_owned();
            for file in [
                name.clone(),
                format!("{name}-wal"),
                format!("{name}-shm"),
                format!("{name}-journal"),
            ] {
                match std::fs::remove_file(&file) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e).with_context(|| format!("deleting {file}")),
                }
            }
        }
        Ok(())
    }

    /// Keeps a small value on this device, under `key`, such as a copy of
    /// what the server holds, to notice if it is handed back older.
    pub async fn remember(&mut self, key: &str, value: &str) -> anyhow::Result<()> {
        set(&mut self.conn, &format!("app:{key}"), value).await
    }

    /// A value kept with [`Device::remember`].
    pub async fn recall(&mut self, key: &str) -> anyhow::Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM hermod_device WHERE key = ?")
                .bind(format!("app:{key}"))
                .fetch_optional(&mut self.conn)
                .await?,
        )
    }

    /// This install's id, registered with the server at login.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The account this device is bound to, `name@domain` in lower case.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// `name@domain#id`. Only meaningful once bound.
    pub fn identity(&self) -> String {
        format!("{}#{}", self.address, self.id)
    }

    /// Signs a note for `room` with this device's key, so members can tell
    /// it came from this device and no other ([`Member::verify`]).
    pub fn sign(&self, room: &str, message: &[u8]) -> Vec<u8> {
        self.device_key
            .sign(&signed_note(room, message))
            .to_bytes()
            .to_vec()
    }

    /// The device's public signing key.
    pub fn device_key(&self) -> Vec<u8> {
        self.device_key.verifying_key().to_bytes().to_vec()
    }

    /// This device's certificate, once bound and holding the account secret.
    pub fn cert(&self) -> Option<DeviceCert> {
        let secret = self.secret.as_ref()?;
        (!self.address.is_empty())
            .then(|| secret.certify(&self.address, &self.id, &self.device_key()))
    }

    fn ready_to_join(&self) -> anyhow::Result<(DeviceCert, Vec<u8>)> {
        let cert = self
            .cert()
            .ok_or_else(|| anyhow!("this device is not linked to its account yet"))?;
        Ok((
            cert,
            self.secret.as_ref().expect("cert needs it").identity_key(),
        ))
    }

    /// The group, loaded from storage if need be.
    fn load<'g>(
        groups: &'g mut HashMap<String, Group>,
        conn: &mut SqliteConnection,
        crypto: &RustCrypto,
        room: &str,
    ) -> Option<&'g mut Group> {
        if !groups.contains_key(room) {
            // A group made or joined in an earlier run that the server never
            // confirmed is not the room's: the room keeps the group it had.
            drop_unconfirmed(conn, room);
            let id = current_group_id(conn, room)?;
            let provider = Provider::new(conn, crypto);
            let mut mls = MlsGroup::load(&provider.storage, &id).ok().flatten()?;
            // A change of ours that was never answered (the app stopped):
            // the server will tell us what happened.
            if mls.pending_commit().is_some() {
                let _ = mls.clear_pending_commit(&provider.storage);
            }
            let group = Group::new(room, mls, None, crypto, now_secs());
            archive(conn, room, &group);
            groups.insert(room.to_string(), group);
        }
        groups.get_mut(room)
    }

    fn group(&mut self, room: &str) -> Option<&mut Group> {
        Self::load(&mut self.groups, &mut self.conn, &self.crypto, room)
    }

    /// The epoch we are in, if we are in the room's group.
    pub fn epoch(&mut self, room: &str) -> Option<u64> {
        self.group(room)
            .filter(|g| g.mls.is_active())
            .map(|g| g.mls.epoch().as_u64())
    }

    /// The group's id and the epoch we are in, if we are in the room's
    /// group: what a staff member's [`hermod_proto::due::SignedChannelAction`]
    /// is bound to ([`crate::AccountSecret::sign_channel_action`]).
    pub fn group_epoch(&mut self, room: &str) -> Option<(Vec<u8>, u64)> {
        self.group(room)
            .filter(|g| g.mls.is_active())
            .map(|g| (g.mls.group_id().as_slice().to_vec(), g.mls.epoch().as_u64()))
    }

    /// Whether we are in the group and the server agrees, so audio can go
    /// out to it.
    pub fn is_ready(&mut self, room: &str) -> bool {
        self.group(room).is_some_and(|g| g.ready())
    }

    /// Whether a change of ours to the group waits for the server.
    pub fn is_waiting(&mut self, room: &str) -> bool {
        self.group(room).is_some_and(|g| g.pending.is_some())
    }

    /// What this device sees of the room's group, for the other members
    /// to compare with what they see: the epoch, and a hash of that
    /// epoch's MLS epoch authenticator (RFC 9420, section 8.7), which
    /// members share only if every change to the group reached them in
    /// the same order. Signed by this device at `at` (seconds since
    /// 1970) and sealed with the room's key, not the epoch's: members
    /// whose groups went different ways no longer share an epoch's keys,
    /// and they are the ones who must read it.
    ///
    /// With it go `heads`, the newest heads of key logs this device has,
    /// at most [`MAX_MARK_HEADS`]; more are left out.
    pub fn seal_epoch_mark(
        &mut self,
        key: &RoomKey,
        at: u64,
        heads: &[TreeHead],
    ) -> Option<Vec<u8>> {
        let room = key.id();
        let (epoch, authenticator) = self.epoch_view(&room)?;
        let heads = heads[..heads.len().min(MAX_MARK_HEADS)].to_vec();
        let signature = self
            .device_key
            .sign(&EpochMark::signed_message(
                &room,
                epoch,
                &authenticator,
                at,
                &heads,
            ))
            .to_bytes()
            .to_vec();
        let mark = EpochMark {
            epoch,
            authenticator: authenticator.to_vec(),
            at,
            device_key: self.device_key(),
            heads,
            signature,
        };
        let mut sealed = EPOCH_MARK.to_vec();
        let padded = pad_note(&serde_json::to_vec(&mark).ok()?).ok()?;
        sealed.extend(key.wrap_mark(&padded));
        Some(sealed)
    }

    /// Whether `data`, posted to a room, is shaped like an epoch mark
    /// ([`Device::seal_epoch_mark`]) and not a sealed note.
    pub fn is_epoch_mark(data: &[u8]) -> bool {
        data.starts_with(EPOCH_MARK)
    }

    /// Opens another member's epoch mark, at `now` (seconds since 1970):
    /// who made it, whether they see the same group as this device
    /// does, when they signed it, by their clock, and the heads of key
    /// logs they have. `None` for one that does not open, is not signed
    /// by a member of the group as this device has it, is older than
    /// [`EPOCH_MARK_SECONDS`], or carries more than [`MAX_MARK_HEADS`]
    /// heads.
    ///
    /// A mark for another group is a claim that this device cannot
    /// check: it is not in that group. What it can check is the reverse.
    /// A text message is signed over the group as its sender has it
    /// (RFC 9420, section 6.1), so one that opens here with the keys of
    /// this device's epoch, signed after the mark, shows that its sender
    /// is in this group, and that the mark was false.
    pub fn open_epoch_mark(&mut self, key: &RoomKey, data: &[u8], now: u64) -> Option<OpenedMark> {
        let room = key.id();
        let padded = key.unwrap_mark(data.strip_prefix(EPOCH_MARK)?).ok()?;
        let mark: EpochMark = serde_json::from_slice(unpad(&padded)?).ok()?;
        if mark.at.abs_diff(now) > EPOCH_MARK_SECONDS || mark.heads.len() > MAX_MARK_HEADS {
            return None;
        }
        let member = self
            .members(&room)
            .into_iter()
            .find(|m| m.device_key == mark.device_key)?;
        let message =
            EpochMark::signed_message(&room, mark.epoch, &mark.authenticator, mark.at, &mark.heads);
        if !hermod_proto::keys::verify(&member.device_key, &message, &mark.signature) {
            return None;
        }
        let (epoch, authenticator) = self.epoch_view(&room)?;
        let view = if mark.epoch != epoch {
            GroupView::OtherEpoch
        } else if mark.authenticator == authenticator {
            GroupView::Same
        } else {
            GroupView::Split
        };
        Some(OpenedMark {
            member,
            view,
            at: mark.at,
            heads: mark.heads,
        })
    }

    /// The epoch this device is in and the hash of its authenticator.
    fn epoch_view(&mut self, room: &str) -> Option<(u64, [u8; 32])> {
        let g = self.group(room).filter(|g| g.ready())?;
        let epoch = g.mls.epoch().as_u64();
        let authenticator = hermod_proto::keys::hashed(
            "epoch authenticator",
            &[
                room.as_bytes(),
                &epoch.to_be_bytes(),
                g.mls.epoch_authenticator().as_slice(),
            ],
        );
        Some((epoch, authenticator))
    }

    /// The group's members whose credentials check out. They are checked
    /// once an epoch: an app asks at every talk who can hear it, and
    /// must not keep the talk waiting while it checks a large channel's
    /// members again.
    pub fn members(&mut self, room: &str) -> Vec<Member> {
        let Some(g) = self.group(room).filter(|g| g.mls.is_active()) else {
            return Vec::new();
        };
        let epoch = g.mls.epoch().as_u64();
        match &g.checked {
            Some((of, members)) if *of == epoch => members.clone(),
            _ => {
                let members: Vec<Member> = g
                    .mls
                    .members()
                    .filter_map(|m| Member::check(room, &m))
                    .collect();
                g.checked = Some((epoch, members.clone()));
                members
            }
        }
    }

    /// Forgets the room's group: we left it, or our copy is no good. A
    /// group made or joined that waits for the server goes too.
    pub fn forget(&mut self, room: &str) {
        // The unconfirmed group first, if any, then the one before it.
        for _ in 0..2 {
            if Self::load(&mut self.groups, &mut self.conn, &self.crypto, room).is_none() {
                break;
            }
            let mut g = self.groups.remove(room).expect("just loaded");
            if g.unconfirmed() {
                let _ = clear_unconfirmed(&mut self.conn, room);
            } else {
                // Remember how far the group got, so the server cannot have
                // this device join it again at an older epoch.
                let _ = raise_seen(&mut self.conn, g.mls.group_id(), g.mls.epoch().as_u64());
            }
            delete_group(&mut self.conn, &mut g.mls);
        }
        // The room's last epochs end now: their kept keys go once their
        // windows are over, like any other's.
        let _ = block(
            sqlx::query("UPDATE hermod_epochs SET ended = ? WHERE room = ? AND ended IS NULL")
                .bind(now_secs())
                .bind(room)
                .execute(&mut self.conn),
        );
        prune_archive(&mut self.conn, self.windows);
        // Who was in its epochs is of no more use without the group.
        let _ = block(
            sqlx::query(
                "DELETE FROM hermod_epochs WHERE room = ? AND text IS NULL AND voice IS NULL",
            )
            .bind(room)
            .execute(&mut self.conn),
        );
        scrub(&mut self.conn);
    }

    /// Drops a group made or joined that the server has not taken (yet),
    /// leaving the room with the group it had before, if any.
    fn discard_unconfirmed(&mut self, room: &str) {
        if !self.groups.get(room).is_some_and(Group::unconfirmed) {
            return;
        }
        let mut g = self.groups.remove(room).expect("just checked");
        delete_group(&mut self.conn, &mut g.mls);
        let _ = clear_unconfirmed(&mut self.conn, room);
        scrub(&mut self.conn);
    }

    /// A new signing key for one group membership, vouched for by this
    /// device. Each membership gets its own, so a device that joins again
    /// never clashes with its old place in the group, which is taken out
    /// afterwards.
    fn new_signer(&mut self, room: &str) -> anyhow::Result<(SignatureKeyPair, CredentialWithKey)> {
        let (signer, credential) = self.membership(room)?;
        signer.store(&Storage::new(&mut self.conn))?;
        Ok((signer, credential))
    }

    /// A signing key and credential for one group membership, as
    /// [`Device::new_signer`], not kept.
    fn membership(&self, room: &str) -> anyhow::Result<(SignatureKeyPair, CredentialWithKey)> {
        let (cert, identity_key) = self.ready_to_join()?;
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())?;
        let signature = self
            .device_key
            .sign(&Membership::signed_message(room, signer.public()))
            .to_bytes()
            .to_vec();
        let membership = Membership {
            identity_key,
            cert,
            signature,
        };
        let credential = BasicCredential::new(serde_json::to_vec(&membership)?);
        let with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        Ok((signer, with_key))
    }

    fn signer(conn: &mut SqliteConnection, mls: &MlsGroup) -> anyhow::Result<SignatureKeyPair> {
        let leaf = mls
            .own_leaf_node()
            .ok_or_else(|| anyhow!("not in the group"))?;
        SignatureKeyPair::read(
            &Storage::new(conn),
            leaf.signature_key().as_slice(),
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| anyhow!("the signing key for this group is missing"))
    }

    /// Makes a new group for the room with only this device in it. Returns
    /// its GroupInfo and its ratchet tree, sealed with the room key, for
    /// the server to keep.
    /// Until [`Device::accepted`], the group is not used, and the group the
    /// room had before is kept: if the server turns this one away, or the
    /// app stops before it answers, the room still has it.
    pub fn create(&mut self, room: &RoomKey) -> anyhow::Result<Started> {
        let id = room.id();
        self.discard_unconfirmed(&id);
        let (signer, credential) = self.new_signer(&id)?;
        let group = new_group_id(&id, &self.crypto)?;
        set_unconfirmed(&mut self.conn, &id, &group)?;
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let mls =
            MlsGroup::new_with_group_id(&provider, &signer, &create_config(), group, credential)?;
        let info = mls
            .export_group_info(provider.crypto(), &signer, false)?
            .tls_serialize_detached()?;
        let epoch = mls.epoch().as_u64();
        let tree = room.wrap_tree(epoch, &mls.export_ratchet_tree().tls_serialize_detached()?);
        self.groups.insert(
            id.clone(),
            Group::new(&id, mls, Some(Pending::Create), &self.crypto, self.now()),
        );
        Ok(Started {
            group_info: room.wrap_info(epoch, &info),
            tree,
        })
    }

    /// Joins a room's group from the sealed GroupInfo and ratchet tree the
    /// server keeps for `epoch`, the epoch the server says the room is at.
    /// The tree comes apart from the GroupInfo, which would not hold it in
    /// a large group; MLS checks that it is the tree the GroupInfo names. The seal only
    /// shows that some member made the GroupInfo for that epoch; the server
    /// could still offer an older one along with its older epoch. So this
    /// device remembers the highest epoch it has been in of each group, as
    /// the server took it, and the groups a room left behind when it was
    /// started over, and refuses to join any of those again.
    ///
    /// Everything about the GroupInfo is checked before anything changes.
    /// Joining another group than the room's current one keeps the current
    /// one until [`Device::accepted`]; only then is it left behind.
    ///
    /// `note` goes into the commit as its authenticated data: this
    /// device's signature on the commit covers it, and every member reads
    /// it when it applies the commit ([`Device::take_joins`]). It is
    /// sealed with the room key like the rest.
    pub fn join(
        &mut self,
        room: &RoomKey,
        epoch: u64,
        group_info: &[u8],
        tree: &[u8],
        note: &[u8],
    ) -> anyhow::Result<Commit> {
        let id = room.id();
        let info = room
            .unwrap_info(epoch, group_info)
            .context("the room's GroupInfo does not open with its key for this epoch")?;
        let tree = room
            .unwrap_tree(epoch, tree)
            .context("the room's ratchet tree does not open with its key for this epoch")?;
        let tree =
            RatchetTreeIn::tls_deserialize_exact(&tree).context("unreadable ratchet tree")?;
        let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(&info)
            .context("unreadable GroupInfo")?
            .extract()
        else {
            bail!("not a GroupInfo");
        };
        if !is_room_group(&id, info.group_id()) {
            bail!("the GroupInfo is for another group");
        }
        if info.epoch().as_u64() != epoch {
            bail!("the GroupInfo is for another epoch than the server says");
        }
        let group = info.group_id().clone();
        match seen(&mut self.conn, &group)? {
            Seen::Left => {
                bail!("the server offered the group this room had before it was started over")
            }
            Seen::Epoch(highest) if epoch < highest => bail!(
                "the server offered the room's group at epoch {epoch}, older than epoch {highest} this device has seen"
            ),
            _ => {}
        }
        self.ready_to_join()?;
        self.discard_unconfirmed(&id);
        if current_group_id(&mut self.conn, &id).as_ref() == Some(&group) {
            // Our copy of this same group is no good and is replaced, as
            // the two share the group's place in the key store: but only
            // by one that works, so it is tried on a throwaway store first.
            let (signer, credential) = self.membership(&id)?;
            let scratch = openmls_rust_crypto::OpenMlsRustCrypto::default();
            external_join(
                &id,
                &scratch,
                info.clone(),
                tree.clone(),
                credential,
                &signer,
                note,
            )?;
            self.forget(&id);
        }
        let (signer, credential) = self.new_signer(&id)?;
        set_unconfirmed(&mut self.conn, &id, &group)?;
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let (mls, bundle) =
            match external_join(&id, &provider, info, tree, credential, &signer, note) {
                Ok(done) => done,
                Err(e) => {
                    let _ = SignatureKeyPair::delete(
                        &Storage::new(&mut self.conn),
                        signer.public(),
                        CIPHERSUITE.signature_algorithm(),
                    );
                    let _ = clear_unconfirmed(&mut self.conn, &id);
                    scrub(&mut self.conn);
                    return Err(e);
                }
            };
        // The epoch is only counted as seen once the server takes the
        // join (`accepted`): anyone with the room key can seal a GroupInfo
        // of this group at a made-up epoch, and counting that would bar
        // the real group's.
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let commit = room.wrap(&bundle.commit().tls_serialize_detached()?);
        let group_info = room.wrap_info(
            mls.epoch().as_u64(),
            &mls.export_group_info(provider.crypto(), &signer, false)?
                .tls_serialize_detached()?,
        );
        let tree = room.wrap_tree(
            mls.epoch().as_u64(),
            &mls.export_ratchet_tree().tls_serialize_detached()?,
        );
        self.groups.insert(
            id.clone(),
            Group::new(&id, mls, Some(Pending::Join), &self.crypto, self.now()),
        );
        Ok(Commit {
            epoch,
            commit,
            group_info,
            tree,
        })
    }

    /// Takes out members that should not be in the group: those whose
    /// credentials do not check out, those `keep` turns down, and old
    /// places of this device. Returns the commit to send, or `None` when
    /// nothing needs doing (or a change of ours is already waiting).
    pub fn tidy(
        &mut self,
        room: &RoomKey,
        keep: &dyn Fn(&Member) -> bool,
    ) -> anyhow::Result<Option<Commit>> {
        let id = room.id();
        let (address, me) = (self.address.clone(), self.id.clone());
        let identity_key = self.secret.as_ref().map(AccountSecret::identity_key);
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(None);
        };
        if g.pending.is_some() || !g.mls.is_active() {
            return Ok(None);
        }
        let own = g.mls.own_leaf_index();
        let stale: Vec<LeafNodeIndex> = g
            .mls
            .members()
            .filter(|m| m.index != own)
            .filter(|m| match Member::check(&id, m) {
                // An old place of this device: its own address, identity
                // key and device id. One that only claims them is for
                // `keep` to judge.
                Some(member) => {
                    (member.address == address
                        && Some(&member.identity_key) == identity_key.as_ref()
                        && member.device == me)
                        || !keep(&member)
                }
                None => true,
            })
            .map(|m| m.index)
            .collect();
        if stale.is_empty() {
            return Ok(None);
        }
        let signer = Self::signer(conn, &g.mls)?;
        let epoch = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .propose_removals(stale)
            .load_psks(provider.storage())?
            .create_group_info(true)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(&provider)?;
        let tree = next_tree(&g.mls, crypto)?;
        let (commit, _, info) = bundle.into_messages();
        let info = info.ok_or_else(|| anyhow!("no GroupInfo for the next epoch"))?;
        g.pending = Some(Pending::Commit);
        Ok(Some(Commit {
            epoch,
            commit: room.wrap(&commit.tls_serialize_detached()?),
            group_info: room.wrap_info(epoch + 1, &info.tls_serialize_detached()?),
            tree: room.wrap_tree(epoch + 1, &tree),
        }))
    }

    /// Renews this device's own keys in the room's group: a commit with
    /// nothing in it but a new path of keys from this device's place up.
    /// Whoever copied this device's group keys before cannot read on after
    /// it (post-compromise security), unless they also hold its signing
    /// keys. Returns the commit to send, or `None` when it cannot be made
    /// now (not in the group, or a change of ours is already waiting).
    pub fn update(&mut self, room: &RoomKey) -> anyhow::Result<Option<Commit>> {
        let id = room.id();
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(None);
        };
        if g.pending.is_some() || !g.mls.is_active() {
            return Ok(None);
        }
        let signer = Self::signer(conn, &g.mls)?;
        let epoch = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .force_self_update(true)
            .load_psks(provider.storage())?
            .create_group_info(true)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(&provider)?;
        let tree = next_tree(&g.mls, crypto)?;
        let (commit, _, info) = bundle.into_messages();
        let info = info.ok_or_else(|| anyhow!("no GroupInfo for the next epoch"))?;
        g.pending = Some(Pending::Commit);
        Ok(Some(Commit {
            epoch,
            commit: room.wrap(&commit.tls_serialize_detached()?),
            group_info: room.wrap_info(epoch + 1, &info.tls_serialize_detached()?),
            tree: room.wrap_tree(epoch + 1, &tree),
        }))
    }

    /// Takes out the places `backing` names, with that backing in the
    /// commit's authenticated data for every member to judge each removal
    /// by ([`Verdict`]); with `refresh` and nothing to take out, renews
    /// this device's own keys. Returns the commit to send, or `None` when
    /// there is nothing to do, or it cannot be made now (not in the group,
    /// or a change of ours is already waiting).
    pub fn remove(
        &mut self,
        room: &RoomKey,
        backing: &CommitBacking,
    ) -> anyhow::Result<Option<Commit>> {
        let id = room.id();
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(None);
        };
        if g.pending.is_some() || !g.mls.is_active() {
            return Ok(None);
        }
        let own = g.mls.own_leaf_index();
        let leaves: Vec<LeafNodeIndex> = backing
            .dues
            .iter()
            .map(|d| LeafNodeIndex::new(d.leaf))
            .filter(|l| *l != own && g.mls.member_at(*l).is_some())
            .collect();
        if leaves.is_empty() && !backing.refresh {
            return Ok(None);
        }
        let signer = Self::signer(conn, &g.mls)?;
        let epoch = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        g.mls.set_aad(backing.to_bytes());
        let bundle = g
            .mls
            .commit_builder()
            .propose_removals(leaves)
            .force_self_update(true)
            .load_psks(provider.storage())?
            .create_group_info(true)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(&provider)?;
        let tree = next_tree(&g.mls, crypto)?;
        let (commit, _, info) = bundle.into_messages();
        let info = info.ok_or_else(|| anyhow!("no GroupInfo for the next epoch"))?;
        g.pending = Some(Pending::Commit);
        Ok(Some(Commit {
            epoch,
            commit: room.wrap(&commit.tls_serialize_detached()?),
            group_info: room.wrap_info(epoch + 1, &info.tls_serialize_detached()?),
            tree: room.wrap_tree(epoch + 1, &tree),
        }))
    }

    /// Carries out the dues the server asked this device to carry
    /// ([`hermod_proto::RoomEvent::Due`]), in one commit: the places they
    /// call for go, each with its backing, and a due for a refresh renews
    /// this device's keys, no more than once in
    /// [`hermod_proto::due::REFRESH_FLOOR_SECONDS`]. A place is taken out
    /// only on backing this device judges calls for it ([`Verdict`]); for
    /// what only the app can tell, `check` says whether it does. Dues
    /// with nothing to take out, or whose backing does not hold, are
    /// refused with the reason. A commit takes out at most
    /// [`hermod_proto::due::MOST_REMOVALS`] places, with backing of a size
    /// a commit holds; what does not fit is left for later.
    pub fn carry(
        &mut self,
        room: &RoomKey,
        dues: &[(u64, Due)],
        check: &dyn Fn(&Member, &Backing) -> bool,
    ) -> anyhow::Result<Carried> {
        use hermod_proto::due::{
            LEAST_IDLE_DAYS, MOST_REMOVALS, REFRESH_FLOOR_SECONDS, Removal as Out,
        };
        let id = room.id();
        let now = self.now();
        let now_secs = u64::try_from(now).unwrap_or(0);
        let mut carried = Carried::default();
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id).filter(|g| g.mls.is_active()) else {
            carried.refused = dues
                .iter()
                .map(|(n, _)| (*n, DueRefusal::NotInGroup))
                .collect();
            return Ok(carried);
        };
        if g.pending.is_some() {
            carried.later = dues.iter().map(|(n, _)| *n).collect();
            return Ok(carried);
        }
        let group = g.mls.group_id().as_slice().to_vec();
        let grp = base16ct::lower::encode_string(&group);
        let own = g.mls.own_leaf_index();
        let noted = places(conn, &g.mls);
        let members: Vec<(Member, Option<Place>)> = g
            .mls
            .members()
            .filter(|m| m.index != own)
            .filter_map(|m| Member::check(&id, &m).map(|c| (c, noted.get(&place_of(&m)).copied())))
            .collect();
        let me = g.mls.own_leaf_node().and_then(|l| {
            Member::check_credential(&id, l.credential(), l.signature_key().as_slice(), own.u32())
        });
        let refreshed_key = format!("refresh {grp}");
        let refreshed: Option<i64> = block(get(conn, &refreshed_key))
            .ok()
            .flatten()
            .and_then(|t| t.parse().ok());
        let floor = i64::try_from(REFRESH_FLOOR_SECONDS).unwrap_or(i64::MAX);
        let mut refresh = Vec::new();
        let mut out: Vec<Out> = Vec::new();
        let mut size: usize = 0;
        for (n, due) in dues {
            let account_of = |address: &str| {
                let account = hermod_proto::account_key(address);
                move |m: &Member| hermod_proto::account_key(&m.address) == account
            };
            let (whom, backing): (Whom, Backing) = match due {
                // Neither changes the group: the app fetches the rules,
                // and hands history over apart.
                Due::Rules | Due::History { .. } => continue,
                Due::Refresh => {
                    if refreshed.is_some_and(|t| now < t.saturating_add(floor)) {
                        carried.refused.push((*n, DueRefusal::NotYet));
                    } else {
                        refresh.push(*n);
                    }
                    continue;
                }
                Due::GuestEnded { account, accept } => {
                    if !accept.ended(now_secs) {
                        let reason = if accept.until() > now_secs {
                            DueRefusal::NotYet
                        } else {
                            DueRefusal::TooOld
                        };
                        carried.refused.push((*n, reason));
                        continue;
                    }
                    (
                        Box::new(account_of(account)),
                        Backing::GuestEnded {
                            accept: accept.clone(),
                        },
                    )
                }
                Due::Banned { version } => {
                    let me = me.clone();
                    (
                        Box::new(move |m: &Member| {
                            me.as_ref().is_none_or(|me| !m.same_account(me))
                        }),
                        Backing::Rules { version: *version },
                    )
                }
                Due::Kicked { action } => (
                    Box::new(account_of(&action.action.account)),
                    Backing::Kick {
                        action: action.clone(),
                    },
                ),
                Due::Devices { address, list } => (
                    Box::new(account_of(address)),
                    Backing::Devices {
                        address: address.clone(),
                        list: list.clone(),
                    },
                ),
                Due::Left { leave } => {
                    let leaf = leave.leaf;
                    (
                        Box::new(move |m: &Member| m.leaf == leaf),
                        Backing::Left {
                            leave: leave.clone(),
                        },
                    )
                }
                Due::Closed { closure } => (
                    Box::new(account_of(&closure.account)),
                    Backing::Closed {
                        closure: closure.clone(),
                    },
                ),
                Due::Idle { days } => {
                    if *days < LEAST_IDLE_DAYS {
                        carried.refused.push((*n, DueRefusal::BadBacking));
                        continue;
                    }
                    (Box::new(|_: &Member| true), Backing::Idle { days: *days })
                }
            };
            let candidates: Vec<&(Member, Option<Place>)> =
                members.iter().filter(|(m, _)| whom(m)).collect();
            if candidates.is_empty() {
                carried.refused.push((*n, DueRefusal::TooOld));
                continue;
            }
            // A carrier takes out as idle only the places it has itself
            // seen unchanged for as long: one that came in later than
            // that finds nobody, whatever another member would accept.
            let quiet_since = match due {
                Due::Idle { days } => Some(now.saturating_sub(i64::from(*days) * 86_400)),
                _ => None,
            };
            let called: Vec<u32> = candidates
                .iter()
                .filter(|(_, place)| {
                    quiet_since.is_none_or(|since| place.as_ref().is_some_and(|p| p.seen <= since))
                })
                .filter(|(m, place)| {
                    match judge((&id, &group), m, place.as_ref(), Some(&backing), now) {
                        Verdict::Called => true,
                        Verdict::Check => check(m, &backing),
                        Verdict::Uncalled(_) => false,
                    }
                })
                .map(|(m, _)| m.leaf)
                .filter(|leaf| !out.iter().any(|o| o.leaf == *leaf))
                .collect();
            if called.is_empty() {
                let reason = if matches!(due, Due::Idle { .. }) {
                    DueRefusal::NotYet
                } else {
                    DueRefusal::BadBacking
                };
                carried.refused.push((*n, reason));
                continue;
            }
            let each = serde_json::to_vec(&backing)
                .map(|b| b.len())
                .unwrap_or(usize::MAX);
            let mut whole = true;
            for leaf in called {
                if out.len() >= MOST_REMOVALS || size.saturating_add(each) > MOST_BACKING {
                    whole = false;
                    break;
                }
                size += each;
                out.push(Out {
                    leaf,
                    backing: backing.clone(),
                });
            }
            if whole {
                carried.dues.push(*n);
            } else {
                carried.later.push(*n);
            }
        }
        if out.is_empty() && refresh.is_empty() {
            carried.dues.clear();
            return Ok(carried);
        }
        let backing = CommitBacking {
            dues: out,
            refresh: !refresh.is_empty(),
        };
        if backing.refresh {
            block(set(conn, &refreshed_key, &now.to_string()))?;
        }
        carried.commit = self.remove(room, &backing)?;
        if carried.commit.is_some() {
            carried.dues.extend(refresh);
        } else {
            carried.later.append(&mut carried.dues);
            carried.later.extend(refresh);
        }
        Ok(carried)
    }

    /// What this device signs to leave the room's group, for any member to
    /// take its place out at once ([`hermod_proto::due::Due::Left`]):
    /// bound to the group and this device's place in it. `None` when it is
    /// not in the group. It is kept in the key store, so that one not sent
    /// before the app stopped goes the next time ([`Device::unsent_leaves`]),
    /// until [`Device::leave_sent`].
    pub fn sign_leave(&mut self, room: &str) -> Option<SignedLeave> {
        let at = u64::try_from(self.now()).unwrap_or(0);
        let g = self.group(room)?;
        if !g.mls.is_active() {
            return None;
        }
        let group = g.mls.group_id().as_slice().to_vec();
        let leaf = g.mls.own_leaf_index().u32();
        let message = SignedLeave::signed_message(room, &group, leaf, at);
        let leave = SignedLeave {
            room: room.to_string(),
            group,
            leaf,
            at,
            signature: self.device_key.sign(&message).to_bytes().to_vec(),
        };
        if let Ok(json) = serde_json::to_string(&leave) {
            let _ = block(set(&mut self.conn, &format!("{LEAVE_PREFIX}{room}"), &json));
        }
        Some(leave)
    }

    /// The leaves this device signed and did not mark as sent, at most
    /// [`MOST_LEAVES_KEPT`], newest first.
    pub fn unsent_leaves(&mut self) -> Vec<SignedLeave> {
        let kept: Vec<String> = block(
            sqlx::query_scalar("SELECT value FROM hermod_device WHERE key LIKE ?")
                .bind(format!("{LEAVE_PREFIX}%"))
                .fetch_all(&mut self.conn),
        )
        .unwrap_or_default();
        let mut leaves: Vec<SignedLeave> = kept
            .iter()
            .filter_map(|json| serde_json::from_str(json).ok())
            .collect();
        leaves.sort_by_key(|l| std::cmp::Reverse(l.at));
        for old in leaves.split_off(leaves.len().min(MOST_LEAVES_KEPT)) {
            self.leave_sent(&old.room);
        }
        leaves
    }

    /// The leave of `room` reached the server: it is not kept any more.
    pub fn leave_sent(&mut self, room: &str) {
        let _ = block(
            sqlx::query("DELETE FROM hermod_device WHERE key = ?")
                .bind(format!("{LEAVE_PREFIX}{room}"))
                .execute(&mut self.conn),
        );
    }

    /// The other members of the room's group whose keys this device has
    /// seen unchanged for at least `days` by its own clock: their devices
    /// made no change in the group for as long, not even a renewal of
    /// their own keys. What a server says about a device being idle takes
    /// nobody out on its own; this is what a member's device checks it
    /// against ([`hermod_proto::due::Due::Idle`]). A device that has
    /// itself been in the group for less than `days` finds nobody.
    pub fn quiet_members(&mut self, room: &str, days: u32) -> Vec<Member> {
        let since = self.now().saturating_sub(i64::from(days) * 86_400);
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, room) else {
            return Vec::new();
        };
        if g.pending.is_some() || !g.mls.is_active() {
            return Vec::new();
        }
        let noted = places(conn, &g.mls);
        let own = g.mls.own_leaf_index();
        g.mls
            .members()
            .filter(|m| m.index != own)
            .filter(|m| noted.get(&place_of(m)).is_some_and(|p| p.seen <= since))
            .filter_map(|m| Member::check(room, &m))
            .collect()
    }

    /// Seconds since 1970, by this device's clock.
    fn now(&self) -> i64 {
        now_secs().saturating_add(self.skew)
    }

    /// Members that other accounts' devices took out of groups since this
    /// was last asked: both the member and whoever removed it held
    /// credentials that check out. Every member merges such a commit, as
    /// the server has ordered it and refusing would only split the group;
    /// whether the removal was right (a ban, a device its account took
    /// off) is for the app to judge afterwards, from data every member
    /// has.
    pub fn take_removals(&mut self) -> Vec<Removal> {
        std::mem::take(&mut self.removals)
    }

    /// The devices that came into groups by the commits applied since
    /// the last call, each with what it said in its commit and the
    /// group as it was just before. Every member merges such a commit,
    /// as with a removal; whether the device should be there (a join
    /// ticket nobody made, say) is for the app to judge, and
    /// [`Device::tidy`] takes out whom it turns down.
    pub fn take_joins(&mut self) -> Vec<Joined> {
        std::mem::take(&mut self.joins)
    }

    /// The server took our change: the group is now in `epoch`. For a
    /// group we made or joined, it is now the room's group, and the one
    /// the room had before, if another, is left behind for good.
    pub fn accepted(&mut self, room: &str, epoch: u64) -> anyhow::Result<()> {
        let now = self.now();
        let Device {
            groups,
            conn,
            crypto,
            windows,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if g.pending == Some(Pending::Superseded) {
            g.pending = None;
            bail!("the server took a change of ours after another for the same epoch");
        }
        // A commit takes the group one epoch on; a join is already there.
        let ours = g.mls.epoch().as_u64() + (g.pending == Some(Pending::Commit)) as u64;
        if ours != epoch {
            bail!("the server has the room at epoch {epoch}, and this device at {ours}");
        }
        match g.pending.take() {
            Some(Pending::Commit) => {
                let provider = Provider::new(conn, crypto);
                g.mls.merge_pending_commit(&provider)?;
            }
            Some(Pending::Create | Pending::Join) => {
                let new = g.mls.group_id().clone();
                if let Some(old) = current_group_id(conn, room)
                    && old != new
                {
                    let stored = MlsGroup::load(&Storage::new(conn), &old).ok().flatten();
                    if let Some(mut before) = stored {
                        delete_group(conn, &mut before);
                    }
                    set_left(conn, &old)?;
                }
                set_current_group(conn, room, &new)?;
                clear_unconfirmed(conn, room)?;
            }
            Some(Pending::Superseded) | None => {}
        }
        g.refresh_keys(room, crypto, now);
        note_places(conn, &g.mls, now);
        archive(conn, room, g);
        prune_archive(conn, *windows);
        prune_heard(conn, g);
        raise_seen(conn, g.mls.group_id(), g.mls.epoch().as_u64())?;
        scrub(conn);
        Ok(())
    }

    /// The server turned our change away: someone else's came first. A
    /// group we made or joined is dropped, and the room keeps the group it
    /// had before, if any.
    pub fn rejected(&mut self, room: &str) {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, room) else {
            return;
        };
        match g.pending {
            Some(Pending::Commit) => {
                g.pending = None;
                let _ = g.mls.clear_pending_commit(&Storage::new(conn));
            }
            Some(Pending::Superseded) => g.pending = None,
            Some(Pending::Create | Pending::Join) => self.discard_unconfirmed(room),
            None => {}
        }
    }

    /// Applies a sealed commit the server passed on, made in `epoch`.
    ///
    /// The commit is checked first, and refused with an error if it does
    /// more than Hermod devices ever do: a member's commit may only take
    /// members out or renew its own keys, and a device joining (an
    /// external commit) may only add itself. Whoever made it must hold a credential that checks out
    /// ([`Member`]). Whether that member *should* be there is for the app to
    /// say; such members are taken out afterwards by [`Device::tidy`].
    /// After a refused commit this device is out of step with the others,
    /// so the app joins the group afresh.
    pub fn apply(&mut self, room: &RoomKey, epoch: u64, commit: &[u8]) -> anyhow::Result<Applied> {
        let id = room.id();
        let now = self.now();
        let Device {
            groups,
            conn,
            crypto,
            windows,
            removals,
            joins,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(Applied::NotInGroup);
        };
        if g.unconfirmed() || !g.mls.is_active() {
            return Ok(Applied::Stale);
        }
        let local = g.mls.epoch().as_u64();
        if epoch < local {
            return Ok(Applied::Stale);
        }
        if epoch > local {
            return Ok(Applied::Behind);
        }
        // The places as this device saw them before the commit.
        let noted = places(conn, &g.mls);
        let provider = Provider::new(conn, crypto);
        if g.pending == Some(Pending::Commit) {
            // Someone else's change won; ours is turned away, and the
            // server says so next.
            g.mls.clear_pending_commit(&provider.storage)?;
            g.pending = Some(Pending::Superseded);
        }
        let commit = room
            .unwrap(commit)
            .context("a commit that does not open with the room key")?;
        let message = MlsMessageIn::tls_deserialize_exact(&commit)
            .context("unreadable commit")?
            .try_into_protocol_message()
            .map_err(|e| anyhow!("not a group message: {e:?}"))?;
        let processed = g.mls.process_message(&provider, message)?;
        let sender = processed.sender().clone();
        let note = processed.aad().to_vec();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            bail!("expected a commit");
        };
        // A member's commit says what backs each place it takes out, in
        // what its signature covers. What does not read backs nothing.
        let backing = match sender {
            Sender::Member(_) => CommitBacking::from_bytes(&note).unwrap_or_default(),
            _ => CommitBacking::default(),
        };
        let group = g.mls.group_id().as_slice().to_vec();
        let judged =
            |place: &openmls::group::Member, target: &Member, backing: Option<&Backing>| {
                judge(
                    (&id, &group),
                    target,
                    noted.get(&place_of(place)),
                    backing,
                    now,
                )
            };
        let removed = check_commit(&id, &g.mls, (&sender, &backing), &staged, &judged)?;
        // A device that comes in: who it is, what it said, and the group
        // as it is before it does.
        let joined = match (&sender, staged.update_path_leaf_node()) {
            (Sender::NewMemberCommit, Some(leaf)) => {
                Member::check_credential(&id, leaf.credential(), leaf.signature_key().as_slice(), 0)
                    .map(|member| Joined {
                        room: id.clone(),
                        member,
                        note,
                        before: g
                            .mls
                            .members()
                            .filter_map(|m| Member::check(&id, &m))
                            .collect(),
                    })
            }
            _ => None,
        };
        g.mls.merge_staged_commit(&provider, *staged)?;
        removals.extend(removed);
        joins.extend(joined);
        if g.mls.is_active() {
            g.refresh_keys(&id, crypto, now);
            note_places(conn, &g.mls, now);
            archive(conn, &id, g);
            prune_archive(conn, *windows);
            prune_heard(conn, g);
            raise_seen(conn, g.mls.group_id(), g.mls.epoch().as_u64())?;
            scrub(conn);
            return Ok(Applied::Merged);
        }
        self.forget(&id);
        Ok(Applied::Removed)
    }

    /// Seals a note for the room, padded ([`NOTE_PADDING`]) so that its
    /// size says little of what it says.
    pub fn encrypt(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let padded = Zeroizing::new(pad_note(payload)?);
        self.seal_frame(room, Kind::Note, NOTE_BINDING, &padded)
    }

    /// Seals one audio frame of a turn for the room.
    pub fn encrypt_audio(
        &mut self,
        room: &str,
        turn: &Turn,
        payload: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        self.seal_frame(room, Kind::Audio, &audio_binding(turn), payload)
    }

    /// Opens a note from the room, if `accept` says that the member
    /// whose place sealed it made it: a note is signed, so that is a
    /// check of its signature against [`Opened::sender`].
    ///
    /// Any member can seal a frame under another member's place. One
    /// that `accept` turns down does not open
    /// ([`OpenError::NotTheirs`]), and does not count as heard: it leaves
    /// no trace in the replay window or in the key store, so the real
    /// member's notes go on opening.
    pub fn decrypt(
        &mut self,
        room: &str,
        data: &[u8],
        accept: impl FnOnce(&Opened) -> bool,
    ) -> Result<Opened, OpenError> {
        self.open_frame(room, Kind::Note, NOTE_BINDING, data, accept)
    }

    /// Opens one audio frame of a turn from the room. A frame from any
    /// other turn does not open. Nor does one that `accept` turns down:
    /// audio is not signed, so that is a check that
    /// [`Opened::sender`] is the member whose signed note started the
    /// turn. Such a frame does not count as heard
    /// ([`Device::decrypt`]).
    pub fn decrypt_audio(
        &mut self,
        room: &str,
        turn: &Turn,
        data: &[u8],
        accept: impl FnOnce(&Opened) -> bool,
    ) -> Result<Opened, OpenError> {
        self.open_frame(room, Kind::Audio, &audio_binding(turn), data, accept)
    }

    /// Whether an audio frame for the room was sealed in the epoch after
    /// the one this device is in: by a talker that took in a change to
    /// the group before this device did. Over federation the audio and
    /// the change come different ways, so the first frames of the new
    /// epoch can come first. The app keeps such a frame a moment and
    /// opens it once it has taken in the change.
    pub fn audio_ahead(&mut self, room: &str, data: &[u8]) -> bool {
        let Some(lsb) = frame_epoch(data) else {
            return false;
        };
        self.group(room)
            .filter(|g| g.mls.is_active())
            .is_some_and(|g| (g.mls.epoch().as_u64().wrapping_add(1) & 0xff) as u8 == lsb)
    }

    /// Seals a text message for the room as an MLS application message
    /// (RFC 9420 section 6.3): encrypted with a key used once, signed by
    /// this device's place in the group, padded, and with the sender
    /// encrypted too. What stays readable to the server is the group's id
    /// and the epoch. This device cannot open it again itself
    /// ([`OpenError::Own`]).
    pub fn seal_text(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if !g.ready() {
            bail!("the room is not ready");
        }
        let signer = Self::signer(conn, &g.mls)?;
        let provider = Provider::new(conn, crypto);
        let message = g
            .mls
            .create_message(&provider, &signer, payload)
            .map_err(|e| anyhow!("could not seal a message: {e}"))?;
        Ok(message.tls_serialize_detached()?)
    }

    /// Opens a text message sealed with [`Device::seal_text`], live: from
    /// this epoch or one of the last [`MLS_PAST_EPOCHS`] this device was
    /// in. Stored text opens with [`Device::open_history_item`]. MLS
    /// checks the sender's
    /// signature and gives each message a key of its own, deleted once
    /// used: a message opens once, so a copy played again does not open
    /// ([`OpenError::Replayed`]). Keep what was opened. For a message of a
    /// past epoch, check the signed time against [`Opened::ended`].
    pub fn open_text(&mut self, room: &str, data: &[u8]) -> Result<Opened, OpenError> {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if g.unconfirmed() || !g.mls.is_active() {
            return Err(anyhow!("the room is not ready").into());
        }
        let message = MlsMessageIn::tls_deserialize_exact(data)
            .map_err(|e| anyhow!("unreadable message: {e}"))?
            .try_into_protocol_message()
            .map_err(|e| anyhow!("not a group message: {e:?}"))?;
        if message.content_type() != ContentType::Application
            || !matches!(message, ProtocolMessage::PrivateMessage(_))
        {
            return Err(anyhow!("not a text message").into());
        }
        let epoch = message.epoch().as_u64();
        let current = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        let processed = g.mls.process_message(&provider, message).map_err(|e| {
            let text = format!("{e:?}");
            if text.contains("SecretReuseError") || text.contains("TooDistantInThePast") {
                OpenError::Replayed
            } else {
                OpenError::Failed(anyhow!(
                    "a message that does not open (from an epoch too long over, or tampered with): {e}"
                ))
            }
        })?;
        let leaf = match processed.sender() {
            Sender::Member(leaf) => leaf.u32(),
            _ => return Err(anyhow!("a message from outside the group").into()),
        };
        let payload = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => message.into_bytes(),
            ProcessedMessageContent::OwnPrivateMessage => return Err(OpenError::Own),
            _ => return Err(anyhow!("not a text message").into()),
        };
        // Who sent it: whoever held that place in the group in the
        // message's epoch, with a credential that checked out.
        let mut sender = g
            .epochs
            .iter()
            .find(|k| k.epoch == epoch)
            .and_then(|k| k.members.get(&leaf).cloned());
        let mut ended = None;
        if epoch != current {
            let group = base16ct::lower::encode_string(g.mls.group_id().as_slice());
            let (members, when) = archived_members(conn, room, &group, epoch);
            sender = sender.or_else(|| members.into_iter().find(|m| m.leaf == leaf));
            ended = Some(when.unwrap_or_else(now_secs));
        }
        Ok(Opened {
            payload,
            sender,
            ended,
            counter: 0,
        })
    }

    /// Seals a channel's welcome message ([`hermod_proto::WelcomeNote`])
    /// with the room's notes key of this epoch. Returns the epoch it is
    /// sealed in and the sealed bytes, which name no sender.
    pub fn seal_welcome(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<(u64, Vec<u8>)> {
        self.seal_kept_note(
            room,
            WELCOME_BINDING,
            payload,
            hermod_proto::MAX_SEALED_WELCOME,
        )
    }

    /// Opens a welcome message sealed in `epoch`, with keys in memory or
    /// kept for history. The caller checks it against the hash in the
    /// channel's signed rules.
    pub fn open_welcome(&mut self, room: &str, epoch: u64, data: &[u8]) -> Option<Vec<u8>> {
        self.open_kept_note(room, epoch, WELCOME_BINDING, data)
    }

    /// Seals a channel's move note ([`hermod_proto::MoveNote`]) with the
    /// room's notes key of this epoch, for the group as it is now. Returns
    /// the epoch and the sealed bytes.
    pub fn seal_move(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<(u64, Vec<u8>)> {
        self.seal_kept_note(room, MOVE_BINDING, payload, hermod_proto::MAX_MOVE_NOTE)
    }

    /// Opens a move note sealed in `epoch`, if this device was in the group
    /// then. The caller checks the move's signature.
    pub fn open_move(&mut self, room: &str, epoch: u64, data: &[u8]) -> Option<Vec<u8>> {
        self.open_kept_note(room, epoch, MOVE_BINDING, data)
    }

    /// Seals a note the server keeps for the group of this epoch, under
    /// the epoch's notes key (XChaCha20-Poly1305 with a random nonce),
    /// padded to steps of [`KEPT_NOTE_STEP`] within `most` bytes sealed,
    /// so a welcome message's length shows only roughly. One that does
    /// not fit is refused.
    fn seal_kept_note(
        &mut self,
        room: &str,
        binding: &str,
        payload: &[u8],
        most: usize,
    ) -> anyhow::Result<(u64, Vec<u8>)> {
        let most = most - account::SEAL_BYTES;
        let len = payload.len().saturating_add(4);
        if len > most {
            bail!("a note of {} bytes is too long", payload.len());
        }
        let padded = Zeroizing::new(padded_to(
            payload,
            (len.div_ceil(KEPT_NOTE_STEP) * KEPT_NOTE_STEP).min(most),
        ));
        let g = self
            .group(room)
            .filter(|g| g.ready())
            .ok_or_else(|| anyhow!("the room is not ready"))?;
        let epoch = g.mls.epoch().as_u64();
        let keys = g
            .epochs
            .iter()
            .find(|k| k.epoch == epoch)
            .ok_or_else(|| anyhow!("no key for this epoch"))?;
        let key: &[u8; 32] = keys
            .notes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("a notes key of the wrong size"))?;
        Ok((
            epoch,
            account::seal(key, &note_aad(binding, room, epoch), &padded),
        ))
    }

    fn open_kept_note(
        &mut self,
        room: &str,
        epoch: u64,
        binding: &str,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        let aad = note_aad(binding, room, epoch);
        let open = |key: &[u8]| {
            let key: &[u8; 32] = key.try_into().ok()?;
            let padded = Zeroizing::new(account::open(key, &aad, data).ok()?);
            Some(unpad(&padded)?.to_vec())
        };
        if let Some(g) = self.group(room)
            && let Some(keys) = g.epochs.iter().find(|k| k.epoch == epoch)
            && let Some(note) = open(&keys.notes)
        {
            return Some(note);
        }
        archived(&mut self.conn, room, epoch)
            .into_iter()
            .filter_map(|kept| kept.notes)
            .find_map(|key| open(&key))
    }

    /// Seals `note`, the JSON note of a text message whose `id` it holds,
    /// as a history item: the copy the server stores. It is signed by
    /// this device with the room, the group, the epoch, the id, and this
    /// device's address and id; padded to a multiple of 256 bytes; and
    /// sealed (XChaCha20-Poly1305) under the epoch's text history key,
    /// bound to the room, the group and the epoch. Returns the epoch.
    pub fn seal_history_item(
        &mut self,
        room: &str,
        id: &str,
        note: &[u8],
    ) -> anyhow::Result<(u64, Vec<u8>)> {
        let address = self.address.clone();
        let device = self.id.clone();
        let g = self
            .group(room)
            .filter(|g| g.ready())
            .ok_or_else(|| anyhow!("the room is not ready"))?;
        let epoch = g.mls.epoch().as_u64();
        let group = g.mls.group_id().as_slice().to_vec();
        let key: [u8; 32] = g
            .epochs
            .iter()
            .find(|k| k.epoch == epoch)
            .ok_or_else(|| anyhow!("no key for this epoch"))?
            .history
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("a history key of the wrong size"))?;
        let key = Zeroizing::new(key);
        let item = SignedHistoryItem {
            id: id.to_string(),
            address,
            device,
            note: note.to_vec(),
            signature: Vec::new(),
        };
        let signature = self
            .device_key
            .sign(&item.signed(room, &group, epoch))
            .to_bytes()
            .to_vec();
        let item = SignedHistoryItem { signature, ..item };
        let plain = Zeroizing::new(pad(&serde_json::to_vec(&item)?));
        Ok((
            epoch,
            account::seal(&key, &history_aad(room, &group, epoch), &plain),
        ))
    }

    /// Opens a history item sealed in `epoch` ([`Device::seal_history_item`])
    /// with the text history key of that epoch, as this device holds it:
    /// in memory, or kept for history. Its signature must be by a device
    /// that was in the group then. For a message of a past epoch, check
    /// the note's time against [`HistoryItem::ended`], and its id against
    /// [`HistoryItem::id`].
    pub fn open_history_item(
        &mut self,
        room: &str,
        epoch: u64,
        data: &[u8],
    ) -> Option<HistoryItem> {
        // The keys of the epoch, from each group the room had in it.
        let mut held: Vec<HeldHistoryKey> = Vec::new();
        if let Some(g) = self.group(room)
            && let Some(keys) = g.epochs.iter().find(|k| k.epoch == epoch)
        {
            held.push((
                g.mls.group_id().as_slice().to_vec(),
                keys.history.clone(),
                keys.members.values().cloned().collect(),
                keys.left,
            ));
        }
        for kept in archived(&mut self.conn, room, epoch) {
            if let Some(history) = kept.history
                && !held.iter().any(|(group, ..)| *group == kept.group)
            {
                held.push((kept.group, history, kept.members, kept.ended));
            }
        }
        held.into_iter().find_map(|(group, key, members, ended)| {
            let key: &[u8; 32] = key.as_slice().try_into().ok()?;
            let plain =
                Zeroizing::new(account::open(key, &history_aad(room, &group, epoch), data).ok()?);
            let item: SignedHistoryItem = serde_json::from_slice(unpad(&plain)?).ok()?;
            let sender = members
                .into_iter()
                .find(|m| m.address == item.address && m.device == item.device)?;
            hermod_proto::keys::verify(
                &sender.device_key,
                &item.signed(room, &group, epoch),
                &item.signature,
            )
            .then_some(HistoryItem {
                id: item.id,
                note: item.note,
                sender,
                ended,
            })
        })
    }

    /// Opens the talk note of a stored turn. `epoch` is the group's epoch
    /// when the turn started, as the server knew it: the talker may still
    /// have been an epoch or so behind, which the frame's key id tells.
    pub fn open_stored_note(&mut self, room: &str, epoch: u64, data: &[u8]) -> Option<Opened> {
        let mut opened = self.open_stored(room, epoch, Kind::Note, NOTE_BINDING, data)?;
        opened.payload = unpad(&opened.payload)?.to_vec();
        Some(opened)
    }

    /// Opens one frame of a stored turn, recorded around `epoch` (see
    /// [`Device::open_stored_note`]). As live
    /// audio, it opens only for its own turn; unlike live audio, frames may
    /// be opened again (the turn played twice).
    pub fn open_stored_audio(
        &mut self,
        room: &str,
        epoch: u64,
        turn: &Turn,
        data: &[u8],
    ) -> Option<Opened> {
        self.open_stored(room, epoch, Kind::Audio, &audio_binding(turn), data)
    }

    fn open_stored(
        &mut self,
        room: &str,
        epoch: u64,
        kind: Kind,
        binding: &[u8],
        data: &[u8],
    ) -> Option<Opened> {
        // The epoch the frame names, near the one the server gave: the
        // talker may have been behind when the turn started, or moved on
        // during it (someone joined mid-turn).
        let lsb = frame_epoch(data)?;
        let before = epoch.checked_sub(u64::from((epoch as u8).wrapping_sub(lsb)));
        let ahead = u64::from(lsb.wrapping_sub(epoch as u8));
        let after = (ahead > 0 && ahead <= MAX_EPOCHS_IN_TURN)
            .then(|| epoch.checked_add(ahead))
            .flatten();
        [before, after]
            .into_iter()
            .flatten()
            .find_map(|e| self.open_kept(room, e, kind, binding, data, true))
    }

    /// Opens a frame with the keys of exactly `epoch`: from memory, and if
    /// `kept`, from those kept for history.
    fn open_kept(
        &mut self,
        room: &str,
        epoch: u64,
        kind: Kind,
        binding: &[u8],
        data: &[u8],
        kept: bool,
    ) -> Option<Opened> {
        // The epoch's keys in memory first, then those kept on disk.
        let mut in_memory = None;
        if let Some(g) = self.group(room)
            && let Some(keys) = g.epochs.iter().find(|k| k.epoch == epoch)
        {
            let members = &keys.members;
            let current = g.mls.epoch().as_u64() == epoch;
            in_memory = open_with(
                &keys.base,
                &keys.wrap,
                kind,
                epoch,
                binding,
                data,
                &|leaf| members.get(&leaf).cloned(),
            )
            .map(|o| (o, current));
        }
        if let Some((mut opened, current)) = in_memory {
            if !current {
                // Over, but recently: when this device saw it end.
                opened.ended = Some(
                    archived(&mut self.conn, room, epoch)
                        .iter()
                        .filter_map(|a| a.ended)
                        .max()
                        .unwrap_or_else(now_secs),
                );
            }
            return Some(opened);
        }
        if !kept {
            return None;
        }
        for kept in archived(&mut self.conn, room, epoch) {
            let Some(voice) = kept.voice else { continue };
            if voice.len() != SFRAME_KEY_LEN + WRAP_KEY_LEN {
                continue;
            }
            let (base, wrap) = voice.split_at(SFRAME_KEY_LEN);
            let members = &kept.members;
            let found = open_with(base, wrap, kind, epoch, binding, data, &|leaf| {
                members.iter().find(|m| m.leaf == leaf).cloned()
            });
            if let Some(mut opened) = found {
                // Kept but not over: the group itself is gone from here
                // (left), so it ended no later than now.
                opened.ended = Some(kept.ended.unwrap_or_else(now_secs));
                return Some(opened);
            }
        }
        None
    }

    /// How long to keep the keys of past epochs, for reading stored history
    /// after the group has moved on: the text history key and the key of
    /// welcome and move notes for `text`, voice keys for `voice`, counted
    /// from when the epoch ended. Set it to how long the server keeps
    /// each, at most. Someone who steals this device's key
    /// store can read what was sent within those windows, which is why
    /// they are kept no longer. Zero keeps only the epochs live audio
    /// needs.
    pub fn keep_history_keys(&mut self, text: Duration, voice: Duration) {
        self.windows = (text, voice);
        // Kept, so that after a restart keys are neither dropped before the
        // app says again nor kept longer.
        let _ = block(set(
            &mut self.conn,
            "history_windows",
            &format!("{} {}", text.as_secs(), voice.as_secs()),
        ));
        prune_archive(&mut self.conn, self.windows);
        scrub(&mut self.conn);
    }

    /// Deletes the kept keys of a room's past epochs: the conversation is
    /// gone from this device.
    pub fn drop_history_keys(&mut self, room: &str) {
        let _ = block(
            sqlx::query("DELETE FROM hermod_epochs WHERE room = ?")
                .bind(room)
                .execute(&mut self.conn),
        );
        scrub(&mut self.conn);
    }

    fn seal_frame(
        &mut self,
        room: &str,
        kind: Kind,
        binding: &[u8],
        payload: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let context = self.session | kind.bit();
        let Device {
            groups,
            conn,
            crypto,
            counters,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if !g.ready() {
            bail!("the room is not ready");
        }
        let epoch = g.mls.epoch().as_u64();
        let slot = &mut g.send_keys[kind as usize];
        if slot.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let keys = g
                .epochs
                .iter()
                .find(|e| e.epoch == epoch)
                .ok_or_else(|| anyhow!("no key for this epoch"))?;
            let index = u64::from(g.mls.own_leaf_index().u32());
            let key_id = MlsKeyId::try_new(context, epoch, index, key_id_bits())?;
            *slot = Some((
                epoch,
                EncryptionKey::derive_from_mls(SFRAME, &BaseKey(&keys.base), key_id)?,
            ));
        }
        let (_, key) = slot.as_ref().expect("just made");
        let frame = MediaFrame::try_with_meta_data(&mut counters[kind as usize], payload, binding)?
            .encrypt(key)?;
        let wrap = &g
            .epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .ok_or_else(|| anyhow!("no key for this epoch"))?
            .wrap;
        // The binding is not sent: the receiver supplies it.
        wrap_frame(wrap, epoch, frame.sframe_cipher_text())
    }

    fn open_frame(
        &mut self,
        room: &str,
        kind: Kind,
        binding: &[u8],
        data: &[u8],
        accept: impl FnOnce(&Opened) -> bool,
    ) -> Result<Opened, OpenError> {
        let now = self.now();
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        let lsb = u64::from(frame_epoch(data).ok_or_else(|| anyhow!("an empty frame"))?);
        let keys = g
            .epochs
            .iter()
            .rev()
            .find(|e| e.epoch & 0xff == lsb)
            .filter(|e| e.live(now))
            .ok_or_else(|| anyhow!("audio from an epoch this device does not have"))?;
        let epoch = keys.epoch;
        let inner = unwrap_frame(&keys.wrap, data)
            .ok_or_else(|| anyhow!("a frame that does not open with this epoch's keys"))?;
        let frame = EncryptedFrame::try_with_meta_data(&inner, binding).map_err(failed)?;
        let key_id = frame.header().key_id();
        let mls_id = MlsKeyId::from_key_id(key_id, key_id_bits());
        if mls_id.context_id() & 1 != kind.bit() || mls_id.epoch_lsb() != lsb {
            return Err(anyhow!("a frame of another kind").into());
        }
        let counter = frame.header().counter();
        if counter >= 1 << 63 {
            return Err(anyhow!("a frame counter out of range").into());
        }
        let group = base16ct::lower::encode_string(g.mls.group_id().as_slice());
        // Who sent it, from its place in the group in the frame's epoch.
        let sender = u32::try_from(mls_id.member_index())
            .ok()
            .and_then(|leaf| keys.members.get(&leaf))
            .cloned();
        // A frame of an epoch that is over is marked so, as stored ones
        // are: whoever kept that epoch's keys could have sealed it since.
        let ended = (epoch != g.mls.epoch().as_u64()).then(|| {
            archived(conn, room, epoch)
                .iter()
                .filter_map(|a| a.ended)
                .max()
                .unwrap_or_else(now_secs)
        });
        // What the frame holds, once it opens: handed to `accept`
        // before anything counts it as heard.
        let mut opened = None;
        let accept = |media: &MediaFrame| {
            // A note comes padded: one that is not, no member's device
            // made, and it is not taken.
            let payload = match kind {
                Kind::Note => match unpad(media.payload()) {
                    Some(note) => note.to_vec(),
                    None => return false,
                },
                Kind::Audio => media.payload().to_vec(),
            };
            let frame = Opened {
                payload,
                sender,
                ended,
                counter,
            };
            let accepted = accept(&frame);
            opened = Some(frame);
            accepted
        };
        // A key is kept only once a frame opened with it and was
        // accepted, so frames with made-up key ids cannot fill the
        // cache.
        let (_, newest) = match g.receive.get_mut(&(epoch, key_id)) {
            Some(known) => known.open(&frame, accept)?,
            None => {
                // Not heard from in this run, or dropped from memory: the
                // key store has the highest counter heard with this key
                // before, if any, and nothing at or below it plays, as
                // which of those were heard is not kept.
                let floor = heard(conn, &group, epoch, key_id)?;
                if floor.is_none()
                    && keys_heard_from(conn, &group, epoch, mls_id.member_index())?
                        >= MAX_KEYS_PER_SENDER
                {
                    return Err(anyhow!("too many keys from one place in the group").into());
                }
                let mut known = Received::new(
                    DecryptionKey::derive_from_mls(SFRAME, &BaseKey(&keys.base), mls_id)
                        .map_err(failed)?,
                    key_id,
                    floor,
                );
                let (media, newest) = known.open(&frame, accept)?;
                if g.receive.len() >= MAX_RECEIVE_KEYS {
                    // Drop the oldest epoch's first key from memory. Its
                    // highest counter stays in the key store, so its frames
                    // after this are refused unless newer than any seen.
                    if let Some(oldest) = g.receive.keys().min().copied() {
                        g.receive.remove(&oldest);
                    }
                }
                g.receive.insert((epoch, key_id), known);
                (media, newest)
            }
        };
        // Kept before the frame is played, so a restart cannot play it again.
        if newest {
            keep_heard(conn, &group, epoch, key_id, counter)?;
        }
        opened.ok_or_else(|| anyhow!("a frame that opened was not looked at").into())
    }
}

/// A key that never leaves this device, for audio that only comes back to
/// it: the Echo test contact. The server plays the frames back as they
/// came, and only this app can open them.
pub struct LocalKey {
    encrypt: EncryptionKey,
    decrypt: DecryptionKey,
    counter: MonotonicCounter,
}

impl LocalKey {
    pub fn new() -> anyhow::Result<LocalKey> {
        let material = Zeroizing::new(
            RustCrypto::default()
                .random_vec(32)
                .map_err(|e| anyhow!("no randomness: {e:?}"))?,
        );
        Ok(LocalKey {
            encrypt: EncryptionKey::derive_from(SFRAME, 0u64, &material)?,
            decrypt: DecryptionKey::derive_from(SFRAME, 0u64, &material)?,
            counter: MonotonicCounter::default(),
        })
    }

    /// Seals one frame of a turn: it opens only with the same turn, so
    /// the server cannot play back an older recording instead.
    pub fn encrypt(&mut self, turn: &Turn, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(
            MediaFrame::try_with_meta_data(&mut self.counter, payload, audio_binding(turn))?
                .encrypt(&self.encrypt)?
                .sframe_cipher_text()
                .to_vec(),
        )
    }

    pub fn decrypt(&self, turn: &Turn, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(
            EncryptedFrame::try_with_meta_data(data, audio_binding(turn))?
                .decrypt(&self.decrypt)?
                .payload()
                .to_vec(),
        )
    }
}

#[cfg(test)]
mod tests;
