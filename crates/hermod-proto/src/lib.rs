//! Hermod wire protocol, version 1.
//!
//! Each device keeps one connection to its server: QUIC first, a WebSocket
//! when UDP does not get through (see [Transports](#transports)). It logs in
//! ([`ClientMessage::LoginStart`], an OPAQUE password login, or
//! [`ClientMessage::TokenLogin`]) and then carries everything: the account's
//! encrypted vault, its inbox of sealed invitations, linking new devices,
//! device certificates, admin requests, the Echo test contact, and
//! conversations. Room requests and events travel wrapped in
//! [`ClientMessage::Room`] and [`ServerMessage::Room`]; right after login
//! the server sends [`RoomEvent::Ready`] with the challenge that opens
//! rooms. The server knows whose connection it is, and so who is in which
//! room; what is said stays end-to-end encrypted.
//!
//! Control messages are JSON, and audio is binary ([`AudioUp`],
//! [`AudioDown`]): one packet of voice sealed with SFrame (RFC 9605) each.
//!
//! # Transports
//!
//! **QUIC** (RFC 9000), the first choice, on the UDP port the discovery
//! document gives (`quic.port`, by default [`DEFAULT_PORT`]), ALPN
//! [`QUIC_ALPN`]. The server's certificate is either one from a certificate
//! authority (Let's Encrypt, say), which clients check like any HTTPS
//! site's, or one the server made itself: then the discovery document,
//! fetched over HTTPS, gives its SHA-256 (`quic.cert_sha256`, hex) and
//! clients accept exactly that certificate.
//! The client opens one bidirectional stream and sends everything on it as
//! frames: a 4-byte big-endian length, then a kind byte
//! ([`FRAME_TEXT`] or [`FRAME_BINARY`]) and the message. Audio goes as QUIC
//! datagrams (RFC 9221) instead, both ways, so a lost frame is skipped, not
//! waited for; audio too large for a datagram goes on the stream. Datagrams
//! may arrive before the stream message that starts their turn, so keep
//! them a moment. A sender holds a stream message until 60 ms after its last
//! datagram, so the message ending a turn does not overtake its audio.
//!
//! **WebSocket**, the fallback, at the discovery document's `websocket`:
//! JSON in text frames, audio in binary frames.
//!
//! See `docs/privacy.md` for the design.
//!
//! # Rooms
//!
//! A room is one conversation: a channel, or two contacts. Its id, its auth
//! key and its wrapping key all come from a room key only its members know
//! (for public channels, from the channel's name). Each room holds an MLS
//! group (RFC 9420) of its members' devices. The server keeps each group's
//! epoch, the commits that got it there and its latest GroupInfo, all sealed
//! with the wrapping key, and accepts the first commit made in each epoch.
//!
//! # Talk turns
//!
//! 1. Send [`RoomRequest::TalkStart`] with a sealed note of who is talking.
//! 2. The server answers [`RoomEvent::TalkGranted`] or [`RoomEvent::Busy`]
//!    and tells the room's other connections [`RoomEvent::TalkStarted`].
//! 3. Stream [`AudioUp`] frames; listeners receive [`AudioDown`].
//! 4. Send [`RoomRequest::TalkEnd`]; listeners get [`RoomEvent::TalkEnded`].
//!    The server also ends a turn past the talk limit, and tells the talker.
//!
//! Talk to the [`ECHO`] contact ([`ClientMessage::EchoStart`]) is played
//! back by the server; its streams have [`ECHO_STREAM`] set.
//!
//! Binary keys, MLS messages and sealed notes travel as base64url without
//! padding.

pub mod about;
pub mod address;
pub mod binding;
pub mod contact;
pub mod control;
pub mod due;
pub mod email;
pub mod federation;
pub mod guest;
pub mod handoff;
pub mod identity;
pub mod keylog;
pub mod keys;
pub mod links;
pub mod moderation;
pub mod names;
pub mod objects;
pub mod proposed;
pub mod record;
pub mod report;
pub mod restart;
pub mod retirement;
pub mod security;
pub mod text;
pub mod voice;
pub mod wire;

pub use security::{PasskeyInfo, SecurityEvent, SecurityRequest, SecurityStatus};

pub use report::{
    CaseDetail, CaseSubject, CaseSummary, MAX_REPORT_ITEMS, MAX_REPORT_NOTE, MAX_REPORT_TEXT,
    NewReport, Report, ReportAbout, ReportCategory, ReportOutcome, ReportState, ReportedItem,
    ReportedKind, SentReport,
};

pub use address::{
    CHANNEL_SIGN, LOCAL_CHANNEL_SIGN, Reach, TypedChannel, channel_address, is_channel_address,
    local_channel_address, split_channel, typed_address, typed_channel, typed_person,
};
pub use keys::{
    DeviceCert, DeviceList, IdentityInfo, REMOTE_PROOF_SECONDS, RoomKind, SignedDeviceList,
    channel_room_id, channel_room_key, room_id, valid_room, verify_remote_room_proof,
    verify_room_proof,
};
pub use names::{
    RESERVED_NAMES, account_skeleton, channel_key, channel_skeleton, reserved_name, user_key,
    validate_channel_name, validate_username,
};
use serde::{Deserialize, Serialize};

/// Stays at 1 until the owner declares the freeze. Bump for each incompatible change thereafter.
pub const PROTOCOL_VERSION: u32 = 1;

/// How far apart two machines' clocks may be when one checks a time the
/// other stamped: a server's issuance time checked by a device, a
/// device's request time checked by a server, a lease or observation
/// checked by the device it was sent to. Machines stamp whole seconds,
/// and synchronized clocks still differ by a fraction of a second, so
/// with no allowance a time stamped in the next second looks like it
/// came from the future. Five minutes, as Kerberos allows. An allowance
/// widens a check only on the side another machine's clock can push it:
/// freshness rests on one-time challenges and on each checker's own
/// expiry, never on this.
pub const CLOCK_SKEW_SECONDS: i64 = 300;

/// Default port for the server: TCP for the WebSocket and web pages, UDP
/// for QUIC.
pub const DEFAULT_PORT: u16 = 7373;

/// The ALPN protocol id of Hermod over QUIC.
pub const QUIC_ALPN: &[u8] = b"hermod/1";
/// A QUIC stream frame holding a JSON message.
pub const FRAME_TEXT: u8 = 0;
/// A QUIC stream frame holding audio.
pub const FRAME_BINARY: u8 = 1;
/// Largest QUIC stream frame: room for MLS GroupInfos of large channels.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Opus is always coded at 48 kHz mono.
pub const SAMPLE_RATE: u32 = 48_000;
/// Length of the shortest audio packet the apps send. An Opus packet
/// says its own length: at standard quality the apps send packets of
/// 10, 20 or 40 ms ([`moderation::PacketLength`]), at high quality 10
/// or 20, at medium quality 40, at low and very low quality 60, at
/// ultra low quality 120 ms Codec2 packets and at minimal quality
/// 240 ms ones (the codec is named in the talk's sealed note). The server cannot tell, as audio is sealed, so
/// it counts the sound in each packet, and the packets.
pub const FRAME_MS: u32 = 10;
/// Samples in one 10 ms mono frame at 48 kHz.
pub const FRAME_SAMPLES: usize = (SAMPLE_RATE / 1000 * FRAME_MS) as usize;
/// Largest payload accepted in one audio message. Opus never produces more
/// than 1275 bytes per frame; the rest is room for the SFrame header and tag.
pub const MAX_AUDIO_PAYLOAD: usize = 1500;
/// The server ends a talk turn after this long by default.
pub const DEFAULT_TALK_SECONDS: u64 = 60;
/// The longest talk time limit a server's owners may allow: ten minutes.
pub const MOST_TALK_SECONDS: u64 = 600;

/// Longest name a server's owners may give it, in characters.
pub const MAX_SERVER_NAME: usize = 64;

/// A server name as owners typed it: trimmed, on one line, and short
/// enough; `None` for none. An error says what is wrong.
pub fn server_name(typed: &str) -> Result<Option<String>, String> {
    let name = typed.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Ok(None);
    }
    if name.chars().count() > MAX_SERVER_NAME {
        return Err(format!(
            "a server's name can be at most {MAX_SERVER_NAME} characters"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("a server's name cannot hold control characters".into());
    }
    Ok(Some(name))
}

/// Whether `color` is written `#rrggbb` in lowercase, as settings keep
/// accent colors. Servers read colors typed in other CSS forms with a CSS
/// color parser and keep them in this one.
pub fn is_hex_color(color: &str) -> bool {
    color.len() == 7
        && color.starts_with('#')
        && color[1..]
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// Longest allowed user or channel name, in characters.
pub const MAX_NAME_CHARS: usize = 32;

/// Largest GroupInfo or commit the server keeps, in bytes.
pub const MAX_GROUP_MESSAGE: usize = 256 * 1024;

/// Maximum encoded public ratchet tree. Send parts under an
/// authenticated group attempt or a single snapshot manifest
/// ([`objects::Manifest`], [`objects::Part`]).
pub const MAX_TREE: usize = 4 * 1024 * 1024;

/// Largest part of a ratchet tree in one message, in bytes: as base64, a
/// part takes about 342 KiB, well within a frame.
pub const TREE_PART: usize = 256 * 1024;
/// Largest vault, in bytes.
pub const MAX_VAULT: usize = 512 * 1024;
/// Largest sealed read marks, in bytes: how far an account has read and
/// heard each conversation, kept apart from the vault so that marking
/// something read does not rewrite the lists.
pub const MAX_MARKS: usize = 64 * 1024;
/// Size of a sealed read note, in bytes: what one device read or heard
/// a moment ago, for the account's other devices connected now. Every
/// note is exactly this long, so its size says nothing of how much.
pub const MARKS_NOTE: usize = 256;
/// Largest sealed note in an inbox, a room post or a talk note, in bytes.
pub const MAX_NOTE: usize = 4096;

/// The built-in echo test contact. Talk to it and, once you let go, it
/// plays you back. The name is reserved, so no account can take it.
pub const ECHO: &str = "Echo";

/// Set in the stream number of Echo's turns, so they never clash with
/// rooms' streams on the one connection.
pub const ECHO_STREAM: u32 = 1 << 31;

/// Who a talk turn is for, or where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Target {
    Channel(String),
    Contact(String),
}

/// How the lists are ordered, after the pinned conversations, which come
/// first. The test contact Echo is always first of all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    /// In the order they were added.
    #[default]
    Added,
    /// By name: a contact's display name, or else their name.
    Name,
    /// Those online first, then by name. A channel is online when anyone
    /// else in it is.
    OnlineFirst,
    /// The latest message or turn first, as this device's history has it.
    Recent,
}

impl SortOrder {
    pub const ALL: [SortOrder; 4] = [
        SortOrder::Added,
        SortOrder::Name,
        SortOrder::OnlineFirst,
        SortOrder::Recent,
    ];

    /// The word to type for it.
    pub fn name(self) -> &'static str {
        match self {
            SortOrder::Added => "added",
            SortOrder::Name => "name",
            SortOrder::OnlineFirst => "online",
            SortOrder::Recent => "recent",
        }
    }

    /// Says it, after "sorted".
    pub fn describe(self) -> &'static str {
        match self {
            SortOrder::Added => "in the order added",
            SortOrder::Name => "by name",
            SortOrder::OnlineFirst => "online first, then by name",
            SortOrder::Recent => "most recent first",
        }
    }

    /// One by the word for it, or the start of its description.
    pub fn named(word: &str) -> Option<SortOrder> {
        let word = word.trim().to_lowercase();
        match word.as_str() {
            "added" | "order" | "default" => Some(SortOrder::Added),
            "name" | "names" | "alphabetical" | "abc" => Some(SortOrder::Name),
            "online" | "online-first" | "presence" => Some(SortOrder::OnlineFirst),
            "recent" | "recent-activity" | "activity" | "latest" => Some(SortOrder::Recent),
            _ => None,
        }
    }
}

/// A channel in your list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub name: String,
    /// Other members who said they are online here right now, not counting
    /// you: a hint, since it rests on who the server says has the room
    /// open, and leaves out anyone invisible.
    pub online: u32,
    /// Other accounts that can hear what is said here, not counting you:
    /// those whose devices are in the channel's encrypted group and pass
    /// the membership checks, counted on this device from the group itself,
    /// not from anything the server says. Invisible members count.
    pub can_hear: u32,
    /// This account's place on the channel's staff, if it has one: what it
    /// may do there, signing with its own identity key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<moderation::Level>,
    /// The highest voice quality the server that hosts the channel
    /// allows, where that is not the highest there is: what its staff
    /// choose a range within ([`ServerSettings::voice_quality`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_quality: Option<moderation::VoiceQuality>,
    /// Invite-only: its members invite others; it is not in the directory.
    pub private: bool,
    /// Muted on this account: its messages and nudges are kept but make
    /// no sound and are not spoken.
    pub muted: bool,
    /// Whether its messages are read aloud as they come: `None` follows
    /// the app's own setting for every conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_aloud: Option<bool>,
    /// How loud its voices play, in percent, on this account: `None` is
    /// as they come (100). For a contact it is their voice everywhere,
    /// channels included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<u16>,
    /// This device's own volume for it, in percent, which counts
    /// instead of `volume` when set; `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_volume: Option<u16>,
    /// Its voices are not played on this account: turns there are dropped
    /// unheard. For a contact it is their voice everywhere.
    pub voice_muted: bool,
    /// Pinned to the top of the list on every device of the account.
    pub pinned: bool,
    /// This device's own pin, which counts instead of `pinned` when set;
    /// `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pinned: Option<bool>,
    /// Another server hosts the conversation and it cannot be reached
    /// right now: nothing can be sent there until it is back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreachable: bool,
    /// The channel's rules say it takes no reports to its staff
    /// ([`moderation::Policy::no_reports`]): an app then does not offer
    /// to send one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_reports: bool,
    /// The name an invite-only channel has on its server's public list,
    /// if its owner put it there ([`Listing`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<String>,
    /// How many requests to join the channel wait for an answer: told
    /// to its admins and owners only, and 0 for everyone else.
    pub asking: u32,
    /// The channel's rules say it takes no requests to join
    /// ([`moderation::Policy::no_join_requests`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_join_requests: bool,
    /// How far back people who join can read and hear, as the rules
    /// say or by the channel's kind
    /// ([`moderation::Policy::newcomer_history`]); none before its
    /// rules are known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newcomer_history: Option<moderation::NewcomerHistory>,
    /// Guests get that history too ([`moderation::Policy::guest_history`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest_history: bool,
    /// The channel lives on this account's own server only
    /// ([`Reach::Local`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
    /// The domain of the server it is on: this account's own server or
    /// another. With [`ChannelInfo::local`] it says how the channel is
    /// written and spoken: `&General`, "General, this server only", or
    /// `#General@example.org`, "General on example.org".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    /// The address of the account that made the channel, as its first
    /// staff list says ([`moderation::ChannelState::maker`]), once this
    /// account's apps have seen it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maker: Option<String>,
    /// How the maker is called where the channel is listed and said:
    /// "you" for this account, else as the app calls that person, as in
    /// "Kim" or "Kim (example.net)". With [`ChannelInfo::maker`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maker_name: Option<String>,
    /// The name this account gave the channel for itself: kept on its
    /// own devices only, with its other settings, and told to nobody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    /// The account disconnected this channel: it stays a member, and
    /// its devices do not open the channel's room, so nothing from it
    /// comes live and it does not count among those who can hear.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disconnected: bool,
    /// This account is a guest here: the Unix time its guest pass ends,
    /// as the server that hosts the channel said ([`RoomEvent::Passes`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_until: Option<u64>,
    /// This account is a Listener here: it hears and reads, and does
    /// not talk, write or react. An app then does not offer to.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub listener: bool,
}

impl ChannelInfo {
    /// Whether it is pinned here: this device's own pin, or else the
    /// account's.
    pub fn is_pinned(&self) -> bool {
        self.local_pinned.unwrap_or(self.pinned)
    }
}

/// A person in your contact list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInfo {
    pub name: String,
    /// Their full address, name@domain, as shown to people; `name` is how
    /// commands name them.
    pub address: String,
    /// The name they chose to be shown by, from their encrypted profile,
    /// once they shared it. Their address stays how they are reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Whether they are online: never while they are invisible.
    pub online: bool,
    /// Whether they have added you back. You can only talk if they have.
    pub mutual: bool,
    /// What they set, while online.
    pub status: Status,
    /// Their profile says the account is a bot: a program, such as a
    /// bridge or a voice model, not a person.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bot: bool,
    /// You compared safety words with them and marked them verified.
    pub verified: bool,
    /// Whether they can hear what you say to them: a device of theirs is
    /// in your conversation's encrypted group and checks out.
    pub can_hear: bool,
    /// Accounts other than the two of you whose devices are in your
    /// conversation's encrypted group, by address. There should be none:
    /// the app takes them out, and sends nothing while they are there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strangers: Vec<String>,
    /// Muted on this account: its messages and nudges are kept but make
    /// no sound and are not spoken.
    pub muted: bool,
    /// Whether its messages are read aloud as they come: `None` follows
    /// the app's own setting for every conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_aloud: Option<bool>,
    /// How loud its voices play, in percent, on this account: `None` is
    /// as they come (100). For a contact it is their voice everywhere,
    /// channels included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<u16>,
    /// This device's own volume for it, in percent, which counts
    /// instead of `volume` when set; `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_volume: Option<u16>,
    /// Its voices are not played on this account: turns there are dropped
    /// unheard. For a contact it is their voice everywhere.
    pub voice_muted: bool,
    /// Pinned to the top of the list on every device of the account.
    pub pinned: bool,
    /// This device's own pin, which counts instead of `pinned` when set;
    /// `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pinned: Option<bool>,
    /// Another server hosts the conversation and it cannot be reached
    /// right now: nothing can be sent there until it is back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreachable: bool,
    /// The contact is on another server and this account is local to
    /// its own ([`ServerMessage::LocalAccount`]): the contact stays in
    /// the list and cannot be reached while that holds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_account: bool,
}

impl ContactInfo {
    /// Whether it is pinned here: this device's own pin, or else the
    /// account's.
    pub fn is_pinned(&self) -> bool {
        self.local_pinned.unwrap_or(self.pinned)
    }
}

/// How available someone is. Set by the person (or their app, say after
/// a while idle) and shown to their contacts while they are online.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    #[default]
    Available,
    Away,
    /// Do not disturb.
    Busy,
    /// Connected, but shown to contacts as offline: no presence note, no
    /// status message, no "came online". The device still listens, and
    /// counts among those who can hear in its conversations; talking or
    /// writing shows who it is for that moment. The server still knows it
    /// is connected, and members of a group still see its devices in it.
    Invisible,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Availability::Available => "available",
            Availability::Away => "away",
            Availability::Busy => "busy",
            Availability::Invisible => "invisible",
        }
    }
}

/// Someone's status: availability plus an optional short message. The
/// availability travels in presence notes sealed for each conversation's
/// group; the message is part of the person's encrypted profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Status {
    pub availability: Availability,
    /// Free text on one line, such as "driving". Empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// Longest status message, in characters.
pub const MAX_STATUS_MESSAGE: usize = 100;

/// Longest display name, in characters.
pub const MAX_DISPLAY_NAME: usize = 64;

/// Largest sealed profile the server keeps ([`ClientMessage::SetProfile`]),
/// in bytes.
pub const MAX_PROFILE: usize = 2048;

/// How much history is kept: text messages and voice turns, each as a
/// number per conversation and an age, whichever is reached first. Zero
/// keeps none: only what arrives live. Set at four levels (the
/// server, the conversation, the person, the device), each of which can
/// only lower what the one above allows ([`Retention::min`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Days text messages are kept.
    pub text_days: u32,
    /// Most text messages kept per conversation.
    pub text_count: u32,
    /// Hours voice turns are kept.
    pub voice_hours: u32,
    /// Most voice messages kept per conversation.
    pub voice_count: u32,
}

impl Retention {
    /// Nothing kept: live only.
    pub const NONE: Retention = Retention {
        text_days: 0,
        text_count: 0,
        voice_hours: 0,
        voice_count: 0,
    };

    /// No limit of its own: whatever the level above allows.
    pub const ANY: Retention = Retention {
        text_days: u32::MAX,
        text_count: u32::MAX,
        voice_hours: u32::MAX,
        voice_count: u32::MAX,
    };

    /// The lower of each limit: what both allow.
    pub fn min(self, other: Retention) -> Retention {
        Retention {
            text_days: self.text_days.min(other.text_days),
            text_count: self.text_count.min(other.text_count),
            voice_hours: self.voice_hours.min(other.voice_hours),
            voice_count: self.voice_count.min(other.voice_count),
        }
    }

    /// Whether text is kept at all.
    pub fn keeps_text(self) -> bool {
        self.text_days > 0 && self.text_count > 0
    }

    /// Whether voice is kept at all.
    pub fn keeps_voice(self) -> bool {
        self.voice_hours > 0 && self.voice_count > 0
    }
}

impl Default for Retention {
    fn default() -> Retention {
        Retention::ANY
    }
}

/// Longest text message, in characters.
pub const MAX_TEXT_CHARS: usize = 2000;

/// Longest id of a message or turn, in bytes. The sender makes the id (a
/// UUID, version 7, for a message), and it travels only inside sealed
/// notes: in the message itself, in the note that deletes it, and in a
/// reply, which names the message it answers. The server never sees one.
pub const MAX_ITEM_ID: usize = 64;

/// Whether `id` can be a message's or turn's id: not empty, at most
/// [`MAX_ITEM_ID`] bytes, and printable ASCII without spaces, so an id
/// that came from someone else is safe to keep, compare and log.
pub fn is_item_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ITEM_ID && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Longest announcement or message of the day, in characters.
pub const MAX_ANNOUNCEMENT_CHARS: usize = 2000;

/// Longest warning to one account ([`AdminRequest::Warn`]), in
/// characters.
pub const MAX_WARNING_CHARS: usize = 1000;

/// Longest reason given with a suspension or with keeping an account
/// out of public channels, in characters.
pub const MAX_REASON_CHARS: usize = 500;

/// The shortest and the longest suspension ([`AdminRequest::Suspend`]),
/// in seconds: a minute, and five years. An account that should stay out
/// for good is disabled.
pub const MIN_SUSPEND_SECONDS: u64 = 60;
pub const MAX_SUSPEND_SECONDS: u64 = 5 * 366 * 86_400;

/// The loudest a conversation or a person can be set to play, in percent.
pub const MAX_VOLUME: u16 = 200;

/// Longest reason given for a planned restart, in characters.
pub const MAX_RESTART_REASON_CHARS: usize = 200;

/// Furthest ahead a restart can be planned, in seconds: a week.
pub const MAX_RESTART_PLAN_SECONDS: u32 = 7 * 86_400;

/// How long `seconds` is, in words, for people: "10 seconds", "1 minute",
/// "1 hour 30 minutes", "2 days 3 hours". The largest unit and the one
/// below it, the rest left off, so a countdown read aloud stays short.
pub fn duration_words(seconds: u32) -> String {
    const UNITS: [(u32, &str); 4] = [
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let words = |n: u32, name: &str| format!("{n} {name}{}", if n == 1 { "" } else { "s" });
    let Some(first) = UNITS.iter().position(|&(size, _)| seconds >= size) else {
        return "0 seconds".into();
    };
    let (size, name) = UNITS[first];
    let mut said = words(seconds / size, name);
    if let Some(&(smaller, small_name)) = UNITS.get(first + 1) {
        let n = seconds % size / smaller;
        if n > 0 {
            said = format!("{said} {}", words(n, small_name));
        }
    }
    said
}

/// Most stored items one `History` or `Missed` answer holds.
pub const MAX_HISTORY_BATCH: u32 = 200;

/// Most bytes of stored items one `History` or `Missed` answer holds, so
/// it fits one frame of the connection with room to spare; the server ends
/// the batch early (with `more`) rather than go past it.
pub const MAX_HISTORY_BYTES: usize = 512 * 1024;

/// Most bytes of sealed frames the server keeps of one talk: a talk as
/// long as the longest talk time limit ([`MOST_TALK_SECONDS`]), and a
/// second to spare, at the highest quality in the shortest packets, so a
/// talk that the limit allows is always kept whole. About 8 MiB. Frames
/// past it are relayed live but not kept. A stored talk travels in parts
/// that each fit one frame of the connection ([`turn_parts`]).
pub const MAX_STORED_TURN: usize = (MOST_TALK_SECONDS as usize + 1)
    * moderation::VoiceQuality::Uhq.bytes_a_second(moderation::PacketLength::Ms10) as usize;

/// Most bytes the frames of one part of a stored talk take as sent
/// ([`RoomEvent::Turn`], [`federation::DeliveryItem::Turn`]): in base64,
/// with the quotes and comma around each ([`turn_part_bytes`]). A part
/// with its talk note fits one frame of the connection.
pub const MAX_TURN_PART: usize = 768 * 1024;

/// What a frame of a stored talk takes in a part as sent: its base64,
/// with padding, and the quotes and comma around it.
pub const fn turn_part_bytes(frame: usize) -> usize {
    frame.div_ceil(3) * 4 + 3
}

/// The parts of a stored talk's `frames`, in order: each starts at the
/// index of its first frame, and its frames take at most
/// [`MAX_TURN_PART`] bytes as sent, but it always has one. A talk with no
/// frames is one empty part.
pub fn turn_parts(frames: &[Vec<u8>]) -> Vec<(u32, &[Vec<u8>])> {
    let mut parts = Vec::new();
    let mut start = 0;
    while start < frames.len() || parts.is_empty() {
        let mut end = start;
        let mut bytes = 0;
        while end < frames.len() {
            let more = turn_part_bytes(frames[end].len());
            if end > start && bytes + more > MAX_TURN_PART {
                break;
            }
            bytes += more;
            end += 1;
        }
        parts.push((start as u32, &frames[start..end]));
        if end == start {
            break;
        }
        start = end;
    }
    parts
}

/// Longest channel welcome message, in characters.
pub const MAX_WELCOME_CHARS: usize = 2000;

/// Largest sealed welcome message the server keeps, in bytes.
pub const MAX_SEALED_WELCOME: usize = 12 * 1024;

/// Largest sealed move note ([`MoveNote`]), in bytes.
pub const MAX_MOVE_NOTE: usize = 2048;

/// How long the server keeps a room a channel moved away from, in days, so
/// members who were away can still learn where it went.
pub const MOVED_ROOM_DAYS: u64 = 90;

/// The new room's key when a channel moves, sealed with the old room's
/// keys for the members of the epoch it was sealed in
/// ([`RoomRequest::MoveChannel`]). The move itself is signed by one of
/// the channel's admins outside the note ([`keys::channel_move_message`]),
/// so a member who cannot open the note can still tell that the admins
/// moved the channel; a member who can checks that the key is the new
/// room's.
///
/// A move to an invite-only room carries `pass`: a ticket for the new
/// room that the admin who moves the channel makes and signs, with no
/// terms. The channel's server is never told of it. Only the members
/// of the room the channel leaves can open the note, so only they get
/// it. Each shows it when its device comes into the new room's
/// encrypted group ([`JoinNote`]), where the members' devices take
/// nobody without a ticket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveNote {
    #[serde(with = "serde_with::As::<B64>")]
    pub key: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<MovePass>,
}

/// The ticket a move to an invite-only room carries ([`MoveNote`]):
/// the ticket itself and its record as the admin who moved the channel
/// signed it. A member's device signs for it as for any ticket
/// ([`JoinAccept`]) when it comes into the new room's encrypted group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovePass {
    pub ticket: JoinTicket,
    pub record: TicketRecord,
}

impl std::fmt::Debug for MoveNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoveNote").finish_non_exhaustive()
    }
}

/// Bytes in a [`JoinTicket`].
pub const JOIN_TICKET_LEN: usize = 16;
/// Most join tickets one channel has open at once.
pub const MOST_JOIN_TICKETS: u32 = 100;
/// Longest label of a join ticket, in characters.
pub const MAX_TICKET_LABEL: usize = 64;
/// Longest a join ticket lasts, in seconds, when it ends at all.
pub const MOST_TICKET_SECONDS: u32 = 366 * 86400;
/// Most people one join ticket lets in, when it has a number at all.
pub const MOST_TICKET_USES: u32 = 100_000;
/// Days the single-use ticket in a personal invitation lasts.
pub const INVITATION_TICKET_DAYS: u32 = 30;
/// Days an account that opened an invite-only channel stays one of its
/// members for join tickets: it opens the channel again without one.
pub const JOINED_MEMBER_DAYS: u32 = 365;

/// Least time between two lookups of one account on another server
/// that a server makes because a device asked for a fresh answer
/// ([`RoomRequest::Directory`]), in seconds. A fresh lookup sooner waits
/// for the rest of it.
pub const FRESH_LOOKUP_SECONDS: i64 = 2;

/// Longest a guest pass lasts from the moment its holder joins, in
/// seconds ([`RoomRequest::CreateTicket`]).
pub const MOST_GUEST_SECONDS: u32 = 30 * 86_400;
/// Most seconds between the time a guest's device signs for its pass
/// ([`JoinAccept::at`]) and the clock of whoever checks it.
pub const GUEST_ACCEPT_SKEW: u64 = 300;
/// Seconds after a guest pass ended during which a member's device
/// still takes the guest out of the group when the channel's server
/// says the pass ended. After that a bare
/// acceptance expires. See [`guest::History`] for an exact admission.
pub const GUEST_ENDED_SECONDS: u64 = 86_400;

/// A join ticket: what lets one more account into an invite-only
/// channel, with the channel's key. It is random, made on the device of
/// whoever invites, and goes in the link's fragment and in sealed
/// invitations. No server ever sees it. The server that hosts the
/// channel keeps its [`JoinTicket::hash`] and the public half of the
/// key that follows from it ([`JoinTicket::key`]), and whoever joins
/// proves the ticket with a signature by that key
/// ([`JoinAccept::proof`]). Its `Debug` shows nothing of it, two are
/// compared in the same time whatever they hold, and its bytes are
/// wiped when it is dropped.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct JoinTicket([u8; JOIN_TICKET_LEN]);

impl PartialEq for JoinTicket {
    fn eq(&self, other: &JoinTicket) -> bool {
        use subtle::ConstantTimeEq;
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for JoinTicket {}

/// What an account's device makes when it asks to join a channel
/// ([`RoomRequest::AskToJoin`]), and keeps: random, like a join ticket,
/// and seen by the servers on the way and by the channel's admins. An
/// invitation or a note that declines counts as the answer to the
/// request only if it carries the same token, so only someone who saw
/// the request can answer it.
pub type RequestToken = JoinTicket;

impl JoinTicket {
    /// A new one, from the system's random numbers.
    pub fn random() -> JoinTicket {
        use rand::RngCore;
        let mut bytes = [0; JOIN_TICKET_LEN];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        JoinTicket(bytes)
    }

    /// What the server keeps of it: a SHA-256 over a label and the
    /// ticket, so the hash of a ticket is of no use as anything else.
    pub fn hash(&self) -> [u8; 32] {
        keys::hashed("join ticket", &[&self.0])
    }

    /// The Ed25519 key that follows from the ticket: its seed is a
    /// SHA-256 over another label and the ticket. Whoever holds the
    /// ticket signs with it, and so proves the ticket without showing
    /// it to anyone.
    fn proof_key(&self) -> ed25519_dalek::SigningKey {
        let seed = zeroize::Zeroizing::new(keys::hashed("join ticket key", &[&self.0]));
        ed25519_dalek::SigningKey::from_bytes(&seed)
    }

    /// The public half of the ticket's key. The ticket's maker signs
    /// it into the ticket's record ([`TicketRecord::key`]), and a
    /// proof is checked against it ([`JoinAccept::proved`]).
    pub fn key(&self) -> Vec<u8> {
        self.proof_key().verifying_key().to_bytes().to_vec()
    }

    /// Signs `message` with the ticket's key.
    pub fn prove(&self, message: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer;
        self.proof_key().sign(message).to_bytes().to_vec()
    }

    /// As it is written in a link: base64url.
    pub fn to_text(&self) -> String {
        to_b64(&self.0)
    }

    pub fn from_text(text: &str) -> Option<JoinTicket> {
        from_b64(text)?.try_into().ok().map(JoinTicket)
    }
}

impl std::fmt::Debug for JoinTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JoinTicket(<redacted>)")
    }
}

impl Serialize for JoinTicket {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for JoinTicket {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<JoinTicket, D::Error> {
        let text = String::deserialize(deserializer)?;
        JoinTicket::from_text(&text).ok_or_else(|| serde::de::Error::custom("not a join ticket"))
    }
}

/// Why a join ticket did not let an account into an invite-only channel
/// ([`RoomEvent::TicketRefused`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketRefusal {
    /// The account is not a member and sent no ticket.
    Needed,
    /// The channel has no such ticket: it was revoked, or never made.
    Unknown,
    /// It lasted until a time that has passed.
    Expired,
    /// It let in as many accounts as it was made for.
    UsedUp,
    /// It is a guest pass, and the account's device did not sign for it
    /// as one ([`JoinAccept`]), or signed for another length of time,
    /// another account or another moment: the link was changed on the
    /// way, or the device's clock is wrong. No use is counted.
    Terms,
}

/// What a ticket's maker asks of it, beyond the ticket itself: how long
/// it lasts, how many it lets in, and what it makes of whoever joins
/// with it. One check for every server and every app
/// ([`TicketTerms::checked`]).
#[derive(derive_more::Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketTerms {
    /// A note for those who list the tickets, at most
    /// [`MAX_TICKET_LABEL`] characters on one line.
    #[debug("<redacted>")]
    pub label: Option<String>,
    /// Seconds it lasts, at most [`MOST_TICKET_SECONDS`]; `None` for a
    /// ticket that does not end.
    pub expires_in: Option<u32>,
    /// How many it lets in, at most [`MOST_TICKET_USES`]; `None` for any
    /// number.
    pub uses: Option<u32>,
    /// A guest pass: seconds whoever joins with it is a member, at most
    /// [`MOST_GUEST_SECONDS`]. Never set on a contact ticket.
    pub guest: Option<u32>,
    /// Listen-only: whoever joins with it is a Listener. Never set on a
    /// contact ticket.
    pub listener: bool,
}

/// Why a ticket's terms are not ones a ticket can have
/// ([`TicketTerms::checked`]). Its `Display` is what the user is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadTicketTerms {
    Label,
    Expires,
    Uses,
    Guest,
}

impl std::fmt::Display for BadTicketTerms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BadTicketTerms::Label => write!(
                f,
                "A label has at most {MAX_TICKET_LABEL} characters, on one line."
            ),
            BadTicketTerms::Expires => {
                const { assert!(MOST_TICKET_SECONDS == 366 * 86_400) };
                f.write_str("A link lasts at most 366 days.")
            }
            BadTicketTerms::Uses => {
                // Written out, as people read numbers.
                const { assert!(MOST_TICKET_USES == 100_000) };
                f.write_str("A link lets in at least 1 person and at most 100,000.")
            }
            BadTicketTerms::Guest => {
                const { assert!(MOST_GUEST_SECONDS == 30 * 86_400) };
                f.write_str("A guest pass lasts at most 30 days.")
            }
        }
    }
}

impl TicketTerms {
    /// The terms as they are kept and signed: the label trimmed, and an
    /// empty one none. An error says which of them no ticket can have.
    pub fn checked(mut self) -> Result<TicketTerms, BadTicketTerms> {
        self.label = self
            .label
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty());
        if self.label.as_ref().is_some_and(|l| {
            l.chars().count() > MAX_TICKET_LABEL || l.chars().any(char::is_control)
        }) {
            return Err(BadTicketTerms::Label);
        }
        if self
            .expires_in
            .is_some_and(|s| s == 0 || s > MOST_TICKET_SECONDS)
        {
            return Err(BadTicketTerms::Expires);
        }
        if self.uses.is_some_and(|n| n == 0 || n > MOST_TICKET_USES) {
            return Err(BadTicketTerms::Uses);
        }
        if self.guest.is_some_and(|s| s == 0 || s > MOST_GUEST_SECONDS) {
            return Err(BadTicketTerms::Guest);
        }
        Ok(self)
    }

    /// The terms as one line of words, each with its name, for
    /// [`TicketRecord::signed_message`]: `expires=3600 uses=1 guest=no
    /// listener=no label=`, the label base64url so that it cannot be
    /// taken for another term.
    pub fn words(&self) -> String {
        let number = |n: Option<u32>| n.map_or("no".to_string(), |n| n.to_string());
        format!(
            "expires={} uses={} guest={} listener={} label={}",
            number(self.expires_in),
            number(self.uses),
            number(self.guest),
            if self.listener { "yes" } else { "no" },
            to_b64(self.label.as_deref().unwrap_or_default().as_bytes())
        )
    }
}

/// What a device signs when it joins an invite-only channel with a
/// join ticket: that the account at `address` joins `room` at `at`
/// with the ticket whose hash is `ticket`, as a guest for `seconds` if
/// the ticket is a guest pass, and as a Listener if it is listen-only.
/// The link says what the ticket is ([`ChannelLink::guest`],
/// [`ChannelLink::listener`]), so the device signs what its user was
/// shown, not what a server says.
///
/// It is signed twice. `signature` is the account's, with its identity
/// key: the account agrees to the ticket's terms. `proof` is the
/// ticket's, with the key that follows from the ticket
/// ([`JoinTicket::key`]): the account holds the ticket itself. The
/// ticket never leaves the devices of those who were given it, so a
/// server that knows a ticket's hash and its record, as the channel's
/// server does, cannot let anyone in with it.
///
/// The channel host checks this on admission ([`RoomRequest::Open`]).
/// The joining device includes the acceptance and ticket record in
/// the sealed [`JoinNote`]. Members check them against the admission
/// before sending in that epoch. They also check guest and Listener
/// terms ([`guest::Link`], [`RoomEvent::Passes`]). An expired guest
/// or a refused join needs a backed removal from the host.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinAccept {
    /// The account's address, `name@domain`.
    pub address: String,
    /// The [`JoinTicket::hash`] of the ticket.
    #[debug("<redacted>")]
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub ticket: Vec<u8>,
    /// Seconds a guest pass lasts from `at`; 0 for a ticket that is no
    /// guest pass.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seconds: u32,
    /// The ticket is listen-only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub listener: bool,
    /// Unix time the device signed, which is when a guest pass starts.
    pub at: u64,
    /// The account's signature, with its identity key.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
    /// The ticket's signature over the same, with the key that follows
    /// from the ticket.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub proof: Vec<u8>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl JoinAccept {
    /// What the account signs.
    pub fn signed_message(
        room: &str,
        address: &str,
        ticket: &[u8],
        seconds: u32,
        listener: bool,
        at: u64,
    ) -> Vec<u8> {
        Self::message("join accept", room, address, ticket, seconds, listener, at)
    }

    /// What the ticket's key signs: the same, under a label of its
    /// own, so that neither signature can stand in for the other.
    pub fn proof_message(
        room: &str,
        address: &str,
        ticket: &[u8],
        seconds: u32,
        listener: bool,
        at: u64,
    ) -> Vec<u8> {
        Self::message("join proof", room, address, ticket, seconds, listener, at)
    }

    fn message(
        label: &str,
        room: &str,
        address: &str,
        ticket: &[u8],
        seconds: u32,
        listener: bool,
        at: u64,
    ) -> Vec<u8> {
        keys::signed(
            label,
            &[
                room.as_bytes(),
                account_key(address).as_bytes(),
                ticket,
                &seconds.to_be_bytes(),
                &[u8::from(listener)],
                &at.to_be_bytes(),
            ],
        )
    }

    /// Whether whoever signed this held the ticket whose key is
    /// `ticket_key` ([`TicketRecord::key`]): the proof is that key's
    /// signature for joining `room` as this says.
    pub fn proved(&self, room: &str, ticket_key: &[u8]) -> bool {
        keys::verify(
            ticket_key,
            &Self::proof_message(
                room,
                &self.address,
                &self.ticket,
                self.seconds,
                self.listener,
                self.at,
            ),
            &self.proof,
        )
    }

    /// Whether the ticket is a guest pass.
    pub fn is_guest(&self) -> bool {
        self.seconds > 0
    }

    /// Unix time a guest pass ends.
    pub fn until(&self) -> u64 {
        self.at.saturating_add(u64::from(self.seconds))
    }

    /// Whether this is the signature of the account whose identity key
    /// is `identity_key`, for joining `room`, with a guest pass of a
    /// length a pass can have if it is one.
    pub fn holds(&self, room: &str, identity_key: &[u8]) -> bool {
        self.seconds <= MOST_GUEST_SECONDS
            && split_address(&self.address).1.is_some()
            && keys::verify(
                identity_key,
                &Self::signed_message(
                    room,
                    &self.address,
                    &self.ticket,
                    self.seconds,
                    self.listener,
                    self.at,
                ),
                &self.signature,
            )
    }

    /// Whether a device whose clock says `now` takes the guest out of
    /// the group on this: it is a guest pass, the pass is over, and has
    /// not been over for longer than [`GUEST_ENDED_SECONDS`]. The
    /// signature is checked apart ([`JoinAccept::holds`]).
    pub fn ended(&self, now: u64) -> bool {
        let until = self.until();
        self.is_guest()
            && until <= now.saturating_add(GUEST_ACCEPT_SKEW)
            && now <= until.saturating_add(GUEST_ENDED_SECONDS)
    }
}

/// Most seconds between the time a ticket's maker signed it
/// ([`TicketRecord::made`]) and the clock of the server that keeps it.
pub const TICKET_MADE_SKEW: u64 = 300;

/// A join ticket as its maker's device signed it, with the account's
/// identity key: the hash, the ticket's key, every term, who made it
/// and when. The
/// channel's server keeps it ([`RoomRequest::CreateTicket`]) and hands
/// it to whoever joins with the ticket ([`RoomEvent::Opened`]), whose
/// device puts it into the change that brings it into the encrypted
/// group ([`JoinNote`]). Every member's device checks it there against
/// the group's own list of members, which no server can write: so no
/// server makes a ticket in a member's name, and none changes a term.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRecord {
    /// The [`JoinTicket::hash`].
    #[debug("<redacted>")]
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub hash: Vec<u8>,
    /// The [`JoinTicket::key`]: what proves that someone holds the
    /// ticket ([`JoinAccept::proved`]).
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    #[debug("<redacted>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub listener: bool,
    /// The address of the account that made it.
    pub by: String,
    /// Unix time its maker signed it.
    pub made: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl TicketRecord {
    /// The terms the record names.
    pub fn terms(&self) -> TicketTerms {
        TicketTerms {
            label: self.label.clone(),
            expires_in: self.expires_in,
            uses: self.uses,
            guest: self.guest,
            listener: self.listener,
        }
    }

    /// What the maker signs: the room, its own address, the hash, the
    /// ticket's key, every term by name and the time.
    pub fn signed_message(
        room: &str,
        by: &str,
        (hash, key): (&[u8], &[u8]),
        terms: &TicketTerms,
        made: u64,
    ) -> Vec<u8> {
        keys::signed(
            "join ticket",
            &[
                room.as_bytes(),
                account_key(by).as_bytes(),
                hash,
                key,
                terms.words().as_bytes(),
                &made.to_be_bytes(),
            ],
        )
    }

    /// Whether this is a ticket for `room` that the account whose
    /// identity key is `identity_key` signed, with terms a ticket can
    /// have, written as they are kept.
    pub fn holds(&self, room: &str, identity_key: &[u8]) -> bool {
        let terms = self.terms();
        terms
            .clone()
            .checked()
            .is_ok_and(|checked| checked == terms)
            && split_address(&self.by).1.is_some()
            && keys::verify(
                identity_key,
                &Self::signed_message(room, &self.by, (&self.hash, &self.key), &terms, self.made),
                &self.signature,
            )
    }

    /// Whether `accept` is for this ticket with these terms.
    pub fn fits(&self, accept: &JoinAccept) -> bool {
        accept.ticket == self.hash
            && accept.seconds == self.guest.unwrap_or(0)
            && accept.listener == self.listener
    }

    /// Whether `accept` is what someone who holds this ticket signed
    /// to join `room` with it: it names this ticket and its terms, and
    /// carries the proof by the ticket's key. The account's own
    /// signature is checked apart ([`JoinAccept::holds`]).
    pub fn taken_with(&self, room: &str, accept: &JoinAccept) -> bool {
        self.fits(accept) && accept.proved(room, &self.key)
    }

    /// Whether the ticket makes less than a full member of whoever
    /// joins with it: a guest, or a Listener.
    pub fn limits(&self) -> bool {
        self.listener || self.guest.is_some()
    }
}

/// Most bytes of a [`JoinNote`] as it is written.
pub const MAX_JOIN_NOTE: usize = 2048;

/// What a device says in the change that brings it into a room's
/// encrypted group, in the clear part that the change's signature
/// covers (MLS authenticated data): the ticket its account holds for
/// an invite-only channel, as the ticket's maker signed it, and what
/// the account signed to join with it. It is sealed with the room's
/// key like the rest of the change, so no server reads it, and no
/// server can leave it out: the change does not check out without it.
///
/// Every member's device reads it when it applies the change. In an
/// invite-only channel, an account that had no device in the group
/// just before, and is not on the channel's signed staff list, stays
/// only if the ticket here is for this room and signed by a member of
/// the group at that moment, or by one of the channel's staff, who may
/// make such a ticket under the channel's rules. For a guest pass or a
/// listen-only ticket, `accept` must be the account's own signature
/// for that ticket and its terms. Otherwise the device takes the
/// newcomer out of the group.
///
/// The ticket is the one the account joined with
/// ([`RoomEvent::Opened`]), or, in a room the channel moved to, the
/// one the move carried ([`MoveNote::pass`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinNote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<JoinAccept>,
}

impl JoinNote {
    /// The note as it goes into the change: nothing at all for a note
    /// that says nothing.
    pub fn to_bytes(&self) -> Vec<u8> {
        match (&self.ticket, &self.accept) {
            (None, None) => Vec::new(),
            _ => serde_json::to_vec(self).expect("a join note is plain data"),
        }
    }

    /// Reads a note. Nothing, too much, or something unreadable is a
    /// note that says nothing.
    pub fn from_bytes(bytes: &[u8]) -> JoinNote {
        if bytes.is_empty() || bytes.len() > MAX_JOIN_NOTE {
            return JoinNote::default();
        }
        serde_json::from_slice(bytes).unwrap_or_default()
    }
}

/// A join ticket as the channel's server lists it
/// ([`RoomEvent::Tickets`]): never the ticket, which the server does
/// not have.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketInfo {
    /// The server's number for it, which revokes it.
    pub id: u64,
    /// The address of the account that made it.
    pub by: String,
    #[debug("<redacted>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Unix time it was made.
    pub created_at: u64,
    /// Unix time it ends, if it ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// How many more accounts it lets in, if it has a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses_left: Option<u32>,
    /// How many accounts joined with it.
    pub used: u32,
    /// It is a guest pass: whoever joins with it is a member for this
    /// many seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<u32>,
    /// It is listen-only: whoever joins with it is a Listener.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub listener: bool,
}

/// A member of an invite-only channel who joined with a guest pass
/// ([`RoomEvent::Passes`]): the server that hosts the channel puts the
/// account out at `until`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestInfo {
    pub address: String,
    /// Unix time the pass ends, by the server's clock.
    pub until: u64,
    /// What the guest's device signed to join. Members' devices go by
    /// this, not by `until`, when the pass ends.
    pub accept: JoinAccept,
}

/// Most contact tickets one account has open at once.
pub const MOST_CONTACT_TICKETS: u32 = 100;

/// A link that lets its holder send one account a contact request,
/// whatever that account takes requests from otherwise: written
/// `hermod://contact/DOMAIN/NAME#TICKET`. The ticket is a
/// [`JoinTicket`] the account's device made; it is in the fragment,
/// which browsers and servers do not send on. Whoever follows the link
/// puts the ticket in the sealed contact request, so no server on the
/// way sees it. The receiver's device asks its own server whether the
/// ticket holds ([`ContactTicketRequest::Use`]). Its `Debug` shows
/// nothing of the ticket.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactLink {
    pub domain: String,
    /// The account's name on that server.
    pub name: String,
    pub ticket: JoinTicket,
}

impl ContactLink {
    /// The address of the account the link is for.
    pub fn address(&self) -> String {
        format!("{}@{}", self.name, self.domain)
    }
}

impl std::fmt::Debug for ContactLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContactLink")
            .field("domain", &self.domain)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// What follows `hermod://` in a contact link.
const CONTACT_LINK: &str = "contact";

impl std::fmt::Display for ContactLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let segment = |s: &str| percent_encoding::utf8_percent_encode(s, LINK_SEGMENT).to_string();
        write!(
            f,
            "hermod://{CONTACT_LINK}/{}/{}#{}",
            segment(&self.domain),
            segment(&self.name),
            self.ticket.to_text()
        )
    }
}

impl std::str::FromStr for ContactLink {
    type Err = String;

    fn from_str(s: &str) -> Result<ContactLink, String> {
        let bad = || "That is not a Hermod contact link.".to_string();
        let url = links::read(s).ok_or_else(bad)?;
        if url.scheme() != "hermod" || url.host_str() != Some(CONTACT_LINK) {
            return Err(bad());
        }
        let parts = url
            .path_segments()
            .ok_or_else(bad)?
            .map(|p| {
                percent_encoding::percent_decode_str(p)
                    .decode_utf8()
                    .map(|s| s.into_owned())
                    .map_err(|_| bad())
            })
            .collect::<Result<Vec<String>, String>>()?;
        let [domain, name] = parts.as_slice() else {
            return Err(bad());
        };
        let (domain, name) = (domain.trim().to_lowercase(), name.trim().to_string());
        // One account's address, and nothing else: a name an account
        // can have, on a server's domain. What a link holds is shown to
        // whoever follows it, so it is not any text its maker liked.
        if validate_domain(&domain).is_err()
            || validate_username(&name).is_err()
            || typed_address(&format!("{name}@{domain}")).is_err()
        {
            return Err(bad());
        }
        let ticket = url
            .fragment()
            .and_then(JoinTicket::from_text)
            .ok_or_else(bad)?;
        Ok(ContactLink {
            domain,
            name,
            ticket,
        })
    }
}

/// What an account asks about its contact tickets
/// ([`ClientMessage::ContactTickets`]). A contact ticket lets whoever
/// holds it send the account a contact request that the account's
/// devices show whatever requests they take otherwise. The server keeps
/// its hash, never the ticket, as for a join ticket.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum ContactTicketRequest {
    /// Keep a ticket whose [`JoinTicket::hash`] is `hash`. It lasts
    /// `expires_in` seconds if given (at most [`MOST_TICKET_SECONDS`])
    /// and lets `uses` people send a request if given (at most
    /// [`MOST_TICKET_USES`]). `label` is the account's own note, at
    /// most [`MAX_TICKET_LABEL`] characters. Answered with
    /// [`ContactTicketAnswer::Created`], or an `Error`: an account has
    /// at most [`MOST_CONTACT_TICKETS`] open.
    Create {
        #[debug("<redacted>")]
        #[serde(with = "serde_with::As::<crate::B64>")]
        hash: Vec<u8>,
        #[debug("<redacted>")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uses: Option<u32>,
    },
    /// The tickets that still let someone send a request.
    List,
    /// Revoke ticket `id`, or every ticket.
    Revoke {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
    },
    /// A contact request from the account at address `from` came with
    /// `ticket`: does it hold? The server counts one use for each
    /// sender, however often and from however many of the account's
    /// devices it is asked about that sender. Answered with
    /// [`ContactTicketAnswer::Checked`].
    Use { ticket: JoinTicket, from: String },
}

/// The server's answer about an account's contact tickets
/// ([`ServerMessage::ContactTickets`]).
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "did", rename_all = "snake_case")]
pub enum ContactTicketAnswer {
    /// The ticket whose hash is `hash` is kept, and listed as `id`.
    Created {
        id: u64,
        #[debug("<redacted>")]
        #[serde(with = "serde_with::As::<crate::B64>")]
        hash: Vec<u8>,
    },
    List {
        tickets: Vec<TicketInfo>,
    },
    /// How many were revoked.
    Revoked {
        count: u32,
    },
    /// Whether the ticket that came with the request from `from` holds:
    /// `refused` says why not.
    Checked {
        from: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refused: Option<TicketRefusal>,
    },
}

/// What a channel's admins sign to list its join tickets.
pub const TICKET_LIST_ACTION: &str = "ticket list";
/// What a channel's admins sign to revoke its join ticket `id`.
pub fn ticket_revoke_action(id: u64) -> String {
    format!("ticket revoke {id}")
}
/// What a channel's admins sign to revoke all its join tickets.
pub const TICKET_REVOKE_ALL_ACTION: &str = "ticket revoke-all";

/// What a channel's owner signs to put an invite-only channel on its
/// server's public list as `name` with `description`, as the action of
/// [`keys::channel_admin_message`]. Each is written base64url, so
/// neither can be taken for part of the other.
pub fn list_channel_action(name: &str, description: &str) -> String {
    format!(
        "list {} {}",
        to_b64(name.as_bytes()),
        to_b64(description.as_bytes())
    )
}
/// What a channel's owner signs to take it off the public list.
pub const UNLIST_CHANNEL_ACTION: &str = "unlist";
/// What a channel's admin signs to say the request of `who` to join
/// was dealt with. `who` is the address as the server listed it.
pub fn join_request_action(who: &str) -> String {
    format!("join request {}", to_b64(who.as_bytes()))
}

/// The most characters of an invite-only channel's description on the
/// public list.
pub const MAX_CHANNEL_DESCRIPTION: usize = 200;
/// The most channels one answer to [`RoomRequest::ChannelList`] holds.
pub const MOST_LISTED_CHANNELS: usize = 500;
/// The most requests to join that wait for one channel.
pub const MOST_JOIN_REQUESTS: u32 = 100;

/// Most requests to join one channel that wait at a time from the
/// accounts of any one other server: a quarter of
/// [`MOST_JOIN_REQUESTS`], so that no one server fills a channel's
/// list.
pub const MOST_JOIN_REQUESTS_OF_SERVER: u32 = MOST_JOIN_REQUESTS / 4;

/// How many of a channel's `most` places the accounts of one other
/// server hold at most: half, rounded up, so that no one server fills a
/// channel ([`RoomEvent::ChannelFull`]).
pub const fn server_share(most: u32) -> u32 {
    most.div_ceil(2)
}
/// How many days a request to join waits for an answer.
pub const JOIN_REQUEST_DAYS: u64 = 30;
/// How long after a request to join was dealt with, in seconds, before
/// the same account may ask the same channel again.
pub const ASK_AGAIN_SECONDS: u64 = 86_400;

/// A channel on a server's public list ([`RoomEvent::ChannelList`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedChannel {
    pub name: String,
    /// What its owner wrote of an invite-only channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Joined with an invitation only: its key is random, and the list
    /// has its name because its owner put it there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invite_only: bool,
    /// For an invite-only channel: its admins take requests to join
    /// ([`RoomRequest::AskToJoin`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requests: bool,
    /// The channel lives on this server only ([`Reach::Local`]). Only
    /// the server's own accounts are shown such a channel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
}

/// How an invite-only channel stands on its server's public list
/// ([`RoomEvent::ChannelListed`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A request to join an invite-only channel that waits for its admins
/// ([`RoomEvent::JoinRequests`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    /// The address of the account that asks.
    pub from: String,
    /// Unix time it asked.
    pub at: u64,
    /// The asker's token for the request, to go into the answer
    /// ([`RoomRequest::AskToJoin`]).
    pub token: RequestToken,
}

/// What became of [`RoomRequest::AskToJoin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskResult {
    /// The channel's admins have the request.
    Sent,
    /// They had it already, and it still waits.
    Waiting,
    /// The server's public list has no invite-only channel of that
    /// name.
    NotListed,
    /// The channel takes no requests to join.
    Closed,
    /// The account is one of the channel's members already.
    Member,
    /// Too many requests: from this account, or waiting for this
    /// channel. Also when this account asked this channel before and
    /// [`ASK_AGAIN_SECONDS`] have not passed since that was dealt with.
    TooMany,
}

/// The note that tells an account its request to join an invite-only
/// channel was declined. It is sealed to the account's inbox key and
/// left in its inbox, as an invitation is; nothing in it is signed or
/// names who declined. An app takes it only for a request it made and
/// still waits on, and only with that request's token, which the
/// channel's admins have and a stranger does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinDeclined {
    /// Always `join_declined`, so the note is not taken for another.
    kind: String,
    /// The domain of the server that hosts the channel.
    pub hub: String,
    /// The channel's name on that server's public list.
    pub channel: String,
    /// The token of the request that is declined
    /// ([`RoomRequest::AskToJoin`]).
    pub token: RequestToken,
}

impl JoinDeclined {
    const KIND: &'static str = "join_declined";

    pub fn new(hub: &str, channel: &str, token: RequestToken) -> JoinDeclined {
        JoinDeclined {
            kind: Self::KIND.into(),
            hub: hub.to_ascii_lowercase(),
            channel: channel.into(),
            token,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Reads one from an opened note. `None` unless it is such a note.
    pub fn from_bytes(bytes: &[u8]) -> Option<JoinDeclined> {
        if bytes.len() > 1024 {
            return None;
        }
        serde_json::from_slice::<JoinDeclined>(bytes)
            .ok()
            .filter(|note| {
                note.kind == Self::KIND
                    && !note.hub.is_empty()
                    && !note.channel.is_empty()
                    && note.channel.chars().count() <= 64
            })
    }
}

/// A link that adds a channel: its server's domain, its name, and for an
/// invite-only channel its key and a join ticket. The key alone lets
/// nobody new in: the server that hosts the channel takes a new member
/// only with a ticket it knows ([`RoomRequest::CreateTicket`]).
///
/// Written `hermod://channel/DOMAIN/NAME`, with `#KEY.TICKET.PIN` (each
/// base64url) for an invite-only channel. All three are in the fragment, which
/// browsers and servers do not send on.
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelLink {
    /// The issuer's trusted staff list, in the private fragment only.
    pub pin: Option<moderation::RosterPin>,
    pub domain: String,
    pub name: String,
    pub key: Option<[u8; 32]>,
    /// Only with a key.
    pub ticket: Option<JoinTicket>,
    /// The channel lives on the server of `domain` only
    /// ([`Reach::Local`]): the link starts `hermod://local-channel/`,
    /// and is of use to that server's accounts alone.
    pub local: bool,
    /// The address of the account that made the channel, as whoever
    /// made the link says: written `?by=ADDRESS`. Shown before joining,
    /// as a claim; the channel's staff list says who did once it is
    /// open.
    pub maker: Option<String>,
    /// The ticket is a guest pass for this many seconds from joining:
    /// written `?guest=SECONDS`. Whoever follows the link is shown it,
    /// and their device signs for it ([`JoinAccept`]). Only with a
    /// ticket.
    pub guest: Option<u32>,
    /// The ticket is listen-only: written `?listen=1`. Shown to whoever
    /// follows the link. Only with a ticket.
    pub listener: bool,
}

impl std::fmt::Debug for ChannelLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelLink")
            .field("domain", &self.domain)
            .field("name", &self.name)
            .field("private", &self.key.is_some())
            .field("ticket", &self.ticket.is_some())
            .field("local", &self.local)
            .field("maker", &self.maker)
            .field("guest", &self.guest)
            .field("listener", &self.listener)
            .finish()
    }
}

/// What follows `hermod://` in a link to a channel that other servers
/// can reach, and in one to a channel on one server only.
const CHANNEL_LINK: &str = "channel";
const LOCAL_CHANNEL_LINK: &str = "local-channel";

/// What is percent-encoded in a channel link's path segments: everything
/// but letters, digits and `-._~`, so a name reads back exactly as it was.
const LINK_SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

impl std::fmt::Display for ChannelLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let segment = |s: &str| percent_encoding::utf8_percent_encode(s, LINK_SEGMENT).to_string();
        write!(
            f,
            "hermod://{}/{}/{}",
            if self.local {
                LOCAL_CHANNEL_LINK
            } else {
                CHANNEL_LINK
            },
            segment(&self.domain),
            segment(&self.name)
        )?;
        let mut query = Vec::new();
        if let Some(maker) = &self.maker {
            query.push(format!("by={}", segment(maker)));
        }
        if self.ticket.is_some() {
            if let Some(seconds) = self.guest {
                query.push(format!("guest={seconds}"));
            }
            if self.listener {
                query.push("listen=1".to_string());
            }
        }
        if !query.is_empty() {
            write!(f, "?{}", query.join("&"))?;
        }
        if let Some(key) = &self.key {
            write!(f, "#{}", to_b64(key))?;
            if let Some(ticket) = &self.ticket {
                write!(f, ".{}", ticket.to_text())?;
                if let Some(pin) = &self.pin {
                    write!(
                        f,
                        ".{}",
                        to_b64(&serde_json::to_vec(pin).map_err(|_| std::fmt::Error)?)
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// The most characters the name in a channel link has: the most an
/// app gives the name of an invite-only channel.
pub const MAX_LINK_NAME_CHARS: usize = 64;

impl std::str::FromStr for ChannelLink {
    type Err = String;

    fn from_str(s: &str) -> Result<ChannelLink, String> {
        let bad = || "That is not a Hermod channel link.".to_string();
        let url = links::read(s).ok_or_else(bad)?;
        let local = match url.host_str() {
            Some(CHANNEL_LINK) => false,
            Some(LOCAL_CHANNEL_LINK) => true,
            _ => return Err(bad()),
        };
        if url.scheme() != "hermod" {
            return Err(bad());
        }
        let parts = url
            .path_segments()
            .ok_or_else(bad)?
            .map(|p| {
                percent_encoding::percent_decode_str(p)
                    .decode_utf8()
                    .map(|s| s.into_owned())
                    .map_err(|_| bad())
            })
            .collect::<Result<Vec<String>, String>>()?;
        let [domain, name] = parts.as_slice() else {
            return Err(bad());
        };
        let (domain, name) = (domain.trim().to_lowercase(), name.trim().to_string());
        // A server's domain, and a name on one line that is no longer
        // than a channel's is. What a link holds is shown to whoever
        // follows it, so it is not any text its maker liked. A public
        // channel's name is checked in full when it is looked up; an
        // invite-only channel's is its members' own word for it.
        if validate_domain(&domain).is_err()
            || name.is_empty()
            || name.chars().count() > MAX_LINK_NAME_CHARS
            || name.chars().any(char::is_control)
        {
            return Err(bad());
        }
        // Who made the channel, if the link says: one whole address, of
        // an account on a server, or nothing.
        let maker = url
            .query_pairs()
            .find(|(key, _)| key == "by")
            .filter(|(_, by)| !by.chars().any(char::is_control))
            .map(|(_, by)| by.trim().to_string())
            .filter(|by| {
                let (name, domain) = split_address(by);
                validate_username(name).is_ok()
                    && domain.is_some_and(|d| validate_domain(d).is_ok())
            });
        let mut pin = None;
        let (key, ticket) = match url.fragment() {
            None | Some("") => (None, None),
            Some(f) => {
                let (key, ticket) = match f.split_once('.') {
                    Some((key, ticket)) => (key, Some(ticket)),
                    None => (f, None),
                };
                let key = from_b64(key)
                    .and_then(|k| <[u8; 32]>::try_from(k).ok())
                    .ok_or_else(bad)?;
                let ticket = match ticket {
                    Some(ticket) => {
                        let (ticket, encoded) = ticket.split_once('.').ok_or_else(bad)?;
                        let expected: moderation::RosterPin =
                            serde_json::from_slice(&from_b64(encoded).ok_or_else(bad)?)
                                .map_err(|_| bad())?;
                        if !expected.valid() {
                            return Err(bad());
                        }
                        pin = Some(expected);
                        Some(JoinTicket::from_text(ticket).ok_or_else(bad)?)
                    }
                    None => None,
                };
                (Some(key), ticket)
            }
        };
        // What the ticket makes of whoever joins with it, if the link
        // says: a guest pass of a length one can have, and listen-only.
        let pair = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        let guest = match pair("guest").filter(|_| ticket.is_some()) {
            None => None,
            Some(seconds) => Some(
                seconds
                    .parse::<u32>()
                    .ok()
                    .filter(|s| (1..=MOST_GUEST_SECONDS).contains(s))
                    .ok_or_else(bad)?,
            ),
        };
        let listener = match pair("listen").filter(|_| ticket.is_some()).as_deref() {
            None => false,
            Some("1") => true,
            Some(_) => return Err(bad()),
        };
        Ok(ChannelLink {
            pin,
            domain,
            name,
            key,
            ticket,
            local,
            maker,
            guest,
            listener,
        })
    }
}

/// A channel's welcome message, as its admins wrote it: sealed with the
/// channel's keys for members ([`RoomRequest::SetWelcome`]), and pinned by
/// the SHA-256 of its JSON in the channel's signed rules. The nonce keeps
/// a short message from being guessed from its hash.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WelcomeNote {
    #[debug("<redacted>")]
    pub text: String,
    #[serde(with = "serde_with::As::<B64>")]
    pub nonce: Vec<u8>,
}

/// Largest sealed text message, in bytes: the text, its padding, the
/// signature and the sealing.
pub const MAX_MESSAGE: usize = 16 * 1024;

/// A stored text message, in a [`RoomEvent::History`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub seq: u64,
    /// When the server took it, in seconds since 1970. Only a hint: the
    /// sealed note carries the sender's own time.
    pub at: i64,
    /// The history item the sender sent with the message.
    #[serde(flatten)]
    pub item: HistoryItem,
}

/// A text message as the server stores it: a history item, sealed
/// with the text history key of `epoch` and signed inside by the
/// sending device (`hermod_e2ee::Device::seal_history_item`). At most
/// [`MAX_HISTORY_ITEM`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItem {
    pub epoch: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub data: Vec<u8>,
}

/// What the server says when it turns away a `message` sealed in an
/// epoch its room's group has left ([`RoomRequest::Message`]): an
/// [`RoomEvent::Error`] for the room, with `request` `message`. The
/// device seals it again once it has taken in the change.
pub const MESSAGE_EPOCH_LEFT: &str = "This conversation changed while you were sending. Try again.";

/// Largest read receipt ([`RoomRequest::Seen`]), sealed: a history item
/// of a short note and its signature, padded as text is.
pub const MAX_SEEN_ITEM: usize = 1024;

/// What the server says to a read receipt in a channel: there are none.
pub const SEEN_CONTACTS_ONLY: &str = "Read receipts are for contact conversations only.";

/// Largest history item: a text message of [`MAX_TEXT_CHARS`] at four
/// bytes each, with its note, signature and padding.
pub const MAX_HISTORY_ITEM: usize = 16 * 1024;

/// Largest part of a history bundle ([`RoomRequest::HistoryBundle`]):
/// as a tree's part, so one part with its JSON fits in half a frame. A
/// day of a busy channel's keys is tens of kilobytes.
pub const MAX_HISTORY_BUNDLE: usize = 256 * 1024;

/// Most parts of one history bundle: whole days, so more than any
/// server keeps text.
pub const MAX_HISTORY_PARTS: u32 = 128;

/// A stored voice turn, as listed in [`RoomEvent::Missed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnInfo {
    pub seq: u64,
    /// When it started, in seconds since 1970, by the server's clock.
    pub at: i64,
    /// How long it lasted.
    pub millis: u32,
    /// Its size in bytes, to judge the download.
    pub size: u32,
    /// The group epoch when it started, to find its keys.
    pub epoch: u64,
    /// Its sealed talk note: who talked, signed, and when by their clock.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub note: Vec<u8>,
}

/// What a push notification says. Sent encrypted to the device (RFC 8291),
/// so the push service in between only sees that something arrived. It
/// names no one, so the notification itself gives nobody away.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PushEvent {
    /// Someone started talking in a room this device watches.
    Talk {
        #[debug("<redacted>")]
        room: String,
    },
    /// Something arrived in your inbox, such as a contact invitation.
    Inbox,
}

/// A sealed note in an inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub data: Vec<u8>,
}

/// Messages a client sends on its connection. Its `Debug` leaves out
/// passwords, tokens and other secrets, so logging one gives none away.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    Email {
        protocol: u32,
        request: email::Request,
    },
    /// One read-only request on a new connection after a lost deletion
    /// answer. The digest of the exact signed confirmation is a secret.
    /// There is no name lookup or authority to start a deletion here.
    DeletionReceipt {
        protocol: u32,
        proof: record::Digest,
    },
    AccountControl {
        action: Box<wire::AccountRequest>,
    },
    /// Log in with a password: the first step of an OPAQUE login (RFC
    /// 9807, through the `hermod-opaque` crate), so the password itself
    /// never leaves the device. `request` is the client's first OPAQUE
    /// message. To begin a session send this, `TokenLogin` or `SignupStart`
    /// first, only over TLS (`wss://`). Answered with
    /// `LoginChallenge`, or an `Error`. With `device` set, the server also
    /// returns a device token in `Welcome`, so this device can log in again
    /// without the password.
    LoginStart {
        username: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        request: Vec<u8>,
        protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        /// This install's encryption device id ([`valid_key_device`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_device: Option<String>,
    },
    /// The last step of a password login: the client's last OPAQUE
    /// message, which proves it knows the password. Answered with
    /// `Welcome`; with `SecondFactorNeeded` when the account has a second
    /// factor turned on; or with an `Error` (a wrong password, as an
    /// unknown account, is "wrong username or password").
    LoginFinish {
        #[serde(with = "serde_with::As::<crate::B64>")]
        finalization: Vec<u8>,
    },
    /// After `SecondFactorNeeded`: the 6-digit code from the person's
    /// authenticator app, or one of their backup codes. Answered with
    /// `Welcome`, with `SecondFactorNeeded` again (and a `problem`) to try
    /// once more, or with an `Error`.
    LoginCode {
        code: String,
    },
    /// Log in with a device token, or with a one-time link token from the
    /// account web page. A link token is used up, and with `device` set the
    /// server returns a device token in `Welcome` in its place.
    TokenLogin {
        token: String,
        protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_device: Option<String>,
    },
    /// Ask for an account and, once it is made, log in with it, as
    /// `LoginStart` does: the first message on a connection, only over
    /// TLS. `request` starts setting the password with OPAQUE. The
    /// server's sign-up setting ([`SignupMode`]) decides, unless `invite`
    /// holds a valid server invitation ([`InviteRequest`]), which lets the
    /// account in even when sign-ups are closed or need approval. Answered
    /// with `SignupChallenge`, or an `Error` saying why not (such as a
    /// name that is taken). Nothing is made until `SignupFinish`.
    SignupStart {
        username: String,
        /// Supplied only to this server, never copied into account data.
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        /// The exact version shown and explicitly accepted at sign-up.
        #[serde(skip_serializing_if = "Option::is_none")]
        rules: Option<u64>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        request: Vec<u8>,
        protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite: Option<String>,
        /// For the admins who approve sign-ups: who this is.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        note: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_device: Option<String>,
    },
    /// The last step of a sign-up: the OPAQUE registration record, which
    /// the server keeps in place of a password. The account is made and
    /// logged in: answered with `Welcome`; with `SignupPending` when an
    /// admin must approve it first (then the connection closes); or with
    /// an `Error`.
    SignupFinish {
        #[serde(with = "serde_with::As::<crate::B64>")]
        record: Vec<u8>,
    },
    /// Log a device out for good: its device token and certificate go.
    /// Without `device`, this one; with it, another of the account's
    /// devices, by its id in [`ServerMessage::DeviceList`], which is then
    /// sent again.
    ForgetDevice {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<i64>,
    },
    /// End this connection's own login: its device token stops working
    /// and the server closes the connection. The device's certificate
    /// stays, unlike with `ForgetDevice`, so messages are still sealed to
    /// it. For a login that was only kept while an app was open, when
    /// the app closes. Nothing happens on a connection that did not log
    /// in with a device token and was not given one.
    EndLogin,
    /// Ask which devices stay logged in to this account; answered with
    /// `DeviceList`.
    ListDevices,
    /// Ask for a one-time login for another device of this account, such
    /// as a phone that scans it from this one: answered with
    /// `LoginToken`. Only from the person's own Hermod apps.
    LoginLink,
    /// Change the account's password: an OPAQUE login with the current
    /// password (`login`) and the start of setting the new one
    /// (`registration`), together. Answered with `PasswordChallenge`, or an
    /// `Error`.
    ChangePasswordStart {
        #[serde(with = "serde_with::As::<crate::B64>")]
        login: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        registration: Vec<u8>,
    },
    /// The last step of a password change: the login's last message,
    /// proving the current password, and the new password's registration
    /// record. As on the account web page, every other device and browser
    /// is logged out; this connection stays, and its device token (if it
    /// has one) is replaced: the answer is `PasswordChanged`, or an `Error`.
    ChangePasswordFinish {
        #[serde(with = "serde_with::As::<crate::B64>")]
        login: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        record: Vec<u8>,
    },
    /// The account's second factors (an authenticator app, passkeys,
    /// backup codes) and approving a browser's login from here.
    Security {
        request: SecurityRequest,
    },
    /// Server invitations: codes that let someone sign up.
    Invite {
        request: InviteRequest,
    },
    /// Get push notifications about the inbox on this device while it is
    /// not connected. Needs a device token. `endpoint` is the UnifiedPush
    /// or Web Push endpoint; `p256dh` and `auth` are base64url, as in Web Push.
    PushSubscribe {
        endpoint: String,
        p256dh: String,
        auth: String,
    },
    /// Stop push notifications to this device.
    PushUnsubscribe,
    /// Server administration. Only for admins; others get an error.
    Admin(AdminRequest),
    /// First publication only. Existing keys are returned unchanged.
    SetIdentity {
        identity: IdentityInfo,
        /// This device's certificate under the new keys, and the
        /// account's device list signed with them. Kept together with the
        /// keys, so nobody ever sees the new keys without the devices they
        /// sign: a member who looked the account up in between would
        /// otherwise find none of its devices listed and take them out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<DeviceCert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
    },
    /// Publish this device's certificate, signed by the identity key.
    SetDevice {
        cert: DeviceCert,
    },
    /// Publish the account's list of its devices, signed by the identity
    /// key ([`keys::DeviceList`]). The server checks the signature and
    /// that the version is newer than the one it has, keeps the list as
    /// it is, and hands it on with the account's keys. Answered with
    /// `Devices`.
    SetDeviceList {
        list: SignedDeviceList,
    },
    /// Ask for the vault; answered with `Vault`.
    VaultGet,
    /// Keep the account secret sealed with a recovery key, replacing any
    /// copy before. The server cannot open it.
    RecoveryPut {
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Ask for the sealed copy; answered with `Recovery`.
    RecoveryGet,
    /// Replace the vault. `version` is the one this change was made from;
    /// if another device saved since, the answer is `VaultConflict`.
    VaultPut {
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Ask for the account's sealed read marks; answered with `Marks`.
    MarksGet,
    /// Replace the read marks. `version` is the one this change was made
    /// from; if another device saved since, the answer is
    /// `MarksConflict`. At most [`MAX_MARKS`] bytes.
    MarksPut {
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// What this device read or heard a moment ago, sealed for the
    /// account's other devices (`AccountSecret::seal_marks_note`), exactly
    /// [`MARKS_NOTE`] bytes. Passed to the account's other connections as
    /// `MarksNote` and kept nowhere: a device not connected learns it
    /// from the read marks.
    MarksNote {
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// An inbox item was dealt with; delete it.
    InboxAck {
        id: i64,
    },
    /// New device: wait to be linked, with this device's SPAKE2 message.
    LinkStart {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
    },
    /// Linking device: get the waiting device's SPAKE2 message.
    LinkFetch,
    /// Linking device: answer with its own SPAKE2 message and the sealed
    /// account secret.
    LinkAnswer {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        sealed: Vec<u8>,
    },
    /// How much of its conversations' history this account wants its
    /// server to keep for it: the person's level of [`Retention`]. Kept with
    /// the account; answered with `Keep`.
    SetKeep {
        keep: Retention,
    },
    /// Make this account local to its server (`on`), or let it reach
    /// other servers again. A local account is not found from another
    /// server and takes nothing from one, and it cannot reach other
    /// servers or be in a channel that other servers can reach
    /// ([`ServerMessage::LocalAccount`]). Refused with an `Error` when
    /// the server's admins set it: only they change it back.
    SetLocalAccount {
        on: bool,
    },
    /// Make, list, revoke or check the account's contact tickets
    /// ([`ContactTicketRequest`], [`ContactLink`]). Answered with
    /// [`ServerMessage::ContactTickets`].
    ContactTickets {
        request: ContactTicketRequest,
    },
    /// Publish the account's profile (its display name and status
    /// message), sealed with the account's profile key, which only its
    /// devices, contacts and fellow members hold, and signed inside the
    /// seal by its identity key. The server keeps it as it came, replacing
    /// the last, and hands it out with the account's directory entry
    /// ([`RoomEvent::DirectoryEntry`]); it cannot open it. At most
    /// [`MAX_PROFILE`] bytes. Answered with `ProfileSaved`.
    SetProfile {
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Stop taking notes, such as invitations and contact requests, from
    /// one person or from everyone on another server (`blocked` true), or
    /// take them again. The server drops their notes without telling
    /// them. At most [`MAX_BLOCKED`] entries. Answered with `Blocked`, to
    /// every device of the account.
    Block {
        who: BlockTarget,
        blocked: bool,
    },
    /// Ask to have the account marked as a bot (`bot` true), for a
    /// program built on Hermod such as a bridge or a voice model:
    /// `about` tells the admins what it does and who runs it (at most
    /// [`MAX_BOT_ABOUT`] characters), and the request waits for one to
    /// approve it ([`AdminRequest::ApproveBot`]). `false` takes the mark,
    /// or the request, away at once. Answered with `BotState`.
    BotRequest {
        bot: bool,
        about: String,
    },
    /// Show the server's admins something: a person or a channel,
    /// what happened, and whatever was said that the reporter chose to
    /// copy out, as plain text and plain audio. Never a signed message:
    /// a report cannot prove who said what ([`report`]). Answered with
    /// `ReportSent`, or `Error`. A report whose id the server has from
    /// this account already is answered with `ReportSent` and kept
    /// once.
    Report {
        report: NewReport,
    },
    /// Take back a report this account sent, by its id, while the
    /// staff have not resolved it. What it held is deleted at
    /// once. Answered with `ReportWithdrawn`, or `Error`.
    ReportWithdraw {
        id: String,
    },
    /// List the reports this account sent that the server still knows
    /// of. Answered with `SentReports`.
    SentReports,
    /// Ask how many channels this account has made here and still has,
    /// and how many it may have. Answered with `ChannelLimits`.
    ChannelLimits,
    /// Talk to Echo.
    EchoStart {
        press: u32,
    },
    /// Withdraw a request before the answer arrives.
    EchoCancel {
        press: u32,
    },
    /// Return this Echo grant after flushing its audio.
    #[serde(deserialize_with = "voice::decode_release")]
    EchoEnd {
        stream: u32,
        tail: voice::TalkTail,
    },
    /// A request about rooms: conversations.
    Room {
        request: RoomRequest,
    },
}

/// Messages the server sends on a connection. Its `Debug` leaves out the
/// device token and sealed secrets, so logging one gives none away.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Email {
        event: email::Event,
    },
    AccountControl {
        answer: Box<wire::AccountResult>,
    },
    /// Reply to a successful login. `name` is the account name as stored,
    /// which may differ in case from what was typed. `address` is the full
    /// `name@domain` others use to reach you. `role` is the account's place
    /// on the server's staff, if it has one. `device_token` is set when one was
    /// asked for: keep it secret, as it logs in as you. `identity` is the
    /// account's published keys, `None` before its first device sets them,
    /// `devices` its devices' certificates, and `device_list` the list of
    /// them the account itself signed.
    Welcome {
        report_times: report::ReportTimes,
        name: String,
        address: String,
        domain: String,
        server: String,
        /// The account's place on the server's staff, if it has one
        /// ([`AdminRequest::needs`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ServerRole>,
        /// Public channels the server's owners have everyone join. A
        /// device joins each it was never offered before, once.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        auto_join: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_token: Option<String>,
        /// The server's VAPID public key (base64url), when push is on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        push_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<IdentityInfo>,
        devices: Vec<DeviceCert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
        /// The server's message of the day, if it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        motd: Option<String>,
        /// The most history the server keeps. Devices keep past epochs'
        /// keys this long at most.
        history: Retention,
        /// The home server's limits, even before the first room opens.
        #[serde(flatten)]
        voice_limits: VoiceLimits,
        /// What this account asked its server to keep for it
        /// ([`ClientMessage::SetKeep`]).
        keep: Retention,
        /// The server's clock as it sent this, in seconds since 1970. A
        /// device compares its own to it, to say when one of them is off:
        /// others' signed notes are only believed within minutes of the
        /// device's own clock. Never used in place of the device's clock,
        /// so a server cannot make old notes look new.
        now: i64,
        /// What the server's owners call it, if they named it
        /// ([`AdminRequest::SetSettings`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
        /// The server's published signing keys for the key log and
        /// signed control records ([`control::AccountStanding`]).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        server_keys: Vec<federation::ServerKey>,
    },
    /// The account's keys changed: another device started over.
    IdentityChanged {
        identity: IdentityInfo,
    },
    /// The account's devices changed.
    Devices {
        devices: Vec<DeviceCert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
    },
    /// The account secret sealed with a recovery key, if one was set up.
    Recovery {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// The vault. `data` is `None` before anything was saved.
    Vault {
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// Your `VaultPut` was saved as `version`.
    VaultSaved {
        version: u64,
    },
    /// Your `VaultPut` lost to another device's: here is the current vault.
    /// Merge and try again.
    VaultConflict {
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// Another of your devices saved the vault.
    VaultChanged {
        version: u64,
    },
    /// The read marks. `data` is `None` before anything was saved.
    Marks {
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// Your `MarksPut` was saved as `version`.
    MarksSaved {
        version: u64,
    },
    /// Your `MarksPut` lost to another device's: here are the current
    /// marks. Merge and try again.
    MarksConflict {
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// Another of your devices saved the read marks.
    MarksChanged {
        version: u64,
    },
    /// What another of your devices read or heard a moment ago, as it
    /// sent it in `MarksNote`.
    MarksNote {
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Whether another of the account's devices is connected now, said
    /// when that changes: a device sends read notes only while one is.
    /// No count, and nothing of which devices.
    AccountConnections {
        others: bool,
    },
    /// Items in your inbox: all of them after login, then each new one.
    Inbox {
        items: Vec<InboxItem>,
    },
    /// A new device is waiting to be linked.
    LinkWaiting,
    /// Answer to `LinkFetch`.
    LinkPending {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
    },
    /// The linking device's answer, for the new device.
    LinkAnswered {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        sealed: Vec<u8>,
    },
    /// The request to talk to Echo was turned down.
    EchoRefused {
        press: u32,
        message: String,
    },
    /// The private answer to a request to talk to Echo.
    EchoGranted {
        press: u32,
        stream: u32,
    },
    /// Echo plays your last turn back on `stream`.
    EchoStarted {
        stream: u32,
    },
    /// A turn to or from Echo ended. With `reason`, the server ended it.
    EchoEnded {
        stream: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Something worth telling the user that is not an error.
    Notice {
        message: String,
    },
    /// The server is stopping, to be restarted or updated: it closes the
    /// connection right after (the WebSocket with code 1001, going away).
    /// `seconds` is its guess at how long until it is back. Apps keep the
    /// session, wait that long, then connect and log in again with the
    /// device's kept login.
    Restarting {
        seconds: u32,
    },
    /// The server's admins plan to restart it in about `seconds`: sent
    /// when they plan it, again as it comes closer (ten minutes, one
    /// minute and ten seconds before), and at login while one is planned.
    /// `reason` is what the admins said, if anything; it comes from the
    /// server, not end-to-end encrypted. When the time comes the server
    /// stops as usual, with [`ServerMessage::Restarting`].
    RestartPlanned {
        seconds: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The planned restart was called off.
    RestartCancelled,
    /// Answer to [`AdminRequest::PairTicket`]: the server took the
    /// pairing ticket with this hash, which ends at `expires_at` (Unix
    /// time).
    PairTicketCreated {
        #[serde(with = "serde_with::As::<B64>")]
        hash: Vec<u8>,
        expires_at: u64,
    },
    /// This account's place on the server's staff changed while it was
    /// logged in. Offer what it may do now, or stop.
    AdminChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ServerRole>,
    },
    /// Answer to `Report`: the server keeps the report with this id
    /// for its staff. With `added_to`, it kept no new report: the
    /// account had an open report about the same person or channel from
    /// within the last day, with that id, and what this one held was
    /// added to it.
    ReportSent {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        added_to: Option<String>,
    },
    /// Answer to `Report`: the server did not take the report with this
    /// id, and why, as a sentence to show. The app keeps the report as
    /// a draft.
    ReportRefused {
        id: String,
        reason: String,
    },
    /// Answer to `ReportWithdraw`: the report is taken back, and what
    /// it held is deleted.
    ReportWithdrawn {
        id: String,
    },
    /// The server's staff looked at a report this account sent. Sent once
    /// for each report, to the account's devices, when it is resolved
    /// or the next time one connects. It never says what they did.
    ReportReviewed {
        id: String,
        about: ReportAbout,
    },
    /// Answer to `SentReports`, newest first.
    SentReports {
        reports: Vec<SentReport>,
    },
    /// Answer to `ChannelLimits`: the channels this account made here
    /// and still has, of each kind, beside the most it may have.
    ChannelLimits {
        public: ChannelPool,
        private: ChannelPool,
    },
    /// Submitted evidence for one case after a fresh permission check.
    CaseDetail {
        detail: Box<CaseDetail>,
    },
    /// Addressed only to the staff login that requested confirmation.
    /// The opaque binding discloses no channel or identity information.
    ClosureReview {
        name: String,
        operation: binding::Id,
        subject: record::Digest,
    },
    /// Public channels hosted here, answer to
    /// [`AdminRequest::PublicChannels`].
    ServerChannels {
        channels: Vec<ServerChannel>,
    },
    /// Issued only for a successful public deletion at the hosting server.
    PublicDeletion {
        operation: String,
        name: String,
        deletion: binding::Id,
    },
    /// A message from the server's admins to every user. Not end-to-end
    /// encrypted: the server is its sender. Sent live, and at login for
    /// those who missed it, until it expires. `id` goes up.
    Announcement {
        id: i64,
        at: i64,
        text: String,
    },
    /// A warning from the server's admins to this account alone
    /// ([`AdminRequest::Warn`]). Not end-to-end encrypted: the server is
    /// its sender. Sent once to the account's own apps: at once if one
    /// is logged in, at its next login otherwise.
    Warning {
        id: i64,
        at: i64,
        text: String,
    },
    /// The server's admins suspended this account until `until` (Unix
    /// time), and may have said why. Sent instead of `Welcome` to a login
    /// that would otherwise have worked, and to the account's
    /// connections when it is suspended, which are then closed. A device
    /// keeps its login: it works again once the time has passed or an
    /// admin lifts the suspension ([`AdminRequest::Unsuspend`]).
    Suspended {
        until: i64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
    },
    /// The home server changed a voice limit while logged in.
    VoiceLimits(VoiceLimits),
    /// The server's owners renamed it while logged in, or took its name
    /// away (`None`).
    ServerName {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// The message of the day changed while logged in.
    Motd {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        motd: Option<String>,
    },
    /// Answer to `SetKeep`: what the server keeps for this account now.
    Keep {
        keep: Retention,
    },
    /// Whether this account is local to its server: sent after
    /// `Welcome` when it is, and to every connection of the account
    /// when it changes. A connection that was not sent it has an
    /// account that is not local. While `on`, other servers get the answer for an account
    /// that does not exist when they ask about it or leave it a note,
    /// and the server refuses the account's own requests that would
    /// reach another server or a channel other servers can reach
    /// ([`LookupProblem::LocalAccount`]). `locked` says the server's
    /// admins set it, so [`ClientMessage::SetLocalAccount`] is refused.
    LocalAccount {
        on: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        locked: bool,
    },
    /// Answer to [`ClientMessage::ContactTickets`].
    ContactTickets {
        answer: ContactTicketAnswer,
    },
    /// Answer to `SetProfile`: the sealed profile is kept.
    ProfileSaved,
    /// Whom the account takes no notes from ([`ClientMessage::Block`]):
    /// after login if there is anyone, and whenever it changes. Addresses
    /// are `name@domain`, as [`address_key`] spells them.
    Blocked {
        people: Vec<String>,
        domains: Vec<String>,
    },
    /// Whether the account is marked as a bot, and whether it asked to
    /// be and waits for an admin: after login, after `BotRequest`, and
    /// when an admin decides.
    BotState {
        bot: bool,
        pending: bool,
    },
    Error {
        message: String,
    },
    /// For server staff: what their role lets them see. Accounts, sign-ups
    /// and bot requests for admins and owners; reports for every role.
    /// Holds nothing anyone said, beyond what a reporter copied out.
    AdminState {
        pending: Vec<PendingSignup>,
        accounts: Vec<AccountInfo>,
        /// Requests to be marked as a bot, waiting.
        bots: Vec<PendingBot>,
        /// What the owners set from the apps.
        settings: ServerSettings,
        /// Open cases, oldest first, without evidence or reporter names.
        reports: Vec<CaseSummary>,
        /// How many more open reports wait that did not fit in this
        /// message. They come as the ones before them are resolved.
        #[serde(default, skip_serializing_if = "report::is_zero")]
        more_reports: u32,
        /// Public channel names nobody may make.
        blocked_names: Vec<NameBlock>,
    },
    /// Answer to `SignupFinish`: the account `address` is made, and waits
    /// for an admin to approve it. The connection closes after this.
    SignupPending {
        address: String,
    },
    /// Answer to `LoginStart`: the server's OPAQUE message. An account
    /// that does not exist gets one too, made up, so nobody learns which
    /// accounts exist.
    LoginChallenge {
        #[serde(with = "serde_with::As::<crate::B64>")]
        response: Vec<u8>,
    },
    /// After `LoginFinish`: the password was right, and the account has a
    /// second factor turned on. Send `LoginCode`. `totp` says whether it
    /// has an authenticator app; without one (passkeys only), apps log in
    /// through the browser instead, or with a backup code. `problem` says
    /// why a code just sent was not taken.
    SecondFactorNeeded {
        totp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<String>,
    },
    /// Answer to `SignupStart`: the server's OPAQUE registration message.
    SignupChallenge {
        #[serde(with = "serde_with::As::<crate::B64>")]
        response: Vec<u8>,
    },
    /// Answer to `ChangePasswordStart`: the server's OPAQUE messages for the
    /// login with the current password and for setting the new one.
    PasswordChallenge {
        #[serde(with = "serde_with::As::<crate::B64>")]
        login: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        registration: Vec<u8>,
    },
    /// About the account's second factors: answers to `Security`.
    Security {
        event: SecurityEvent,
    },
    /// Answer to `ChangePasswordFinish`: the new password is set, and every other
    /// device and browser logged out. `device_token`, when this connection
    /// logged in with one, replaces it: keep it as the old one was.
    PasswordChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_token: Option<String>,
    },
    /// Answer to `LoginLink`: a token that logs another device in as this
    /// account, once, within `seconds`. The app makes it a
    /// `hermod://login?address=…&server=…&token=…` link, as the account
    /// page does. Anyone who has it can log in as the account.
    LoginToken {
        token: String,
        seconds: u32,
    },
    /// Answer to `ListDevices`, and after another device is forgotten.
    DeviceList {
        devices: Vec<DeviceInfo>,
    },
    /// Answer to [`InviteRequest::Create`]. `code` is shown once: the
    /// server keeps only its hash. `link` is the [`InviteLink`] holding it.
    InviteCreated {
        invite: InviteInfo,
        code: String,
        link: String,
    },
    /// Answer to [`InviteRequest::List`] and `Revoke`: the invitations
    /// this account may see (an admin, all of the server's).
    Invites {
        invites: Vec<InviteInfo>,
    },
    /// Something about rooms: conversations.
    Room {
        event: RoomEvent,
    },
}

/// Stands in for a secret in `Debug` output.
struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// `Some(<redacted>)` or `None`, for an optional secret.
fn redacted<T>(value: &Option<T>) -> Option<Redacted> {
    value.as_ref().map(|_| Redacted)
}

impl std::fmt::Debug for ClientMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientMessage::LoginStart {
                username,
                request,
                protocol,
                device,
                key_device,
            } => f
                .debug_struct("LoginStart")
                .field("username", username)
                .field("request", &request.len())
                .field("protocol", protocol)
                .field("device", device)
                .field("key_device", key_device)
                .finish(),
            ClientMessage::LoginFinish { finalization } => f
                .debug_struct("LoginFinish")
                .field("finalization", &finalization.len())
                .finish(),
            ClientMessage::LoginCode { code: _ } => f
                .debug_struct("LoginCode")
                .field("code", &Redacted)
                .finish(),
            ClientMessage::SignupFinish { record } => f
                .debug_struct("SignupFinish")
                .field("record", &record.len())
                .finish(),
            ClientMessage::ChangePasswordStart {
                login,
                registration,
            } => f
                .debug_struct("ChangePasswordStart")
                .field("login", &login.len())
                .field("registration", &registration.len())
                .finish(),
            ClientMessage::ChangePasswordFinish { login, record } => f
                .debug_struct("ChangePasswordFinish")
                .field("login", &login.len())
                .field("record", &record.len())
                .finish(),
            ClientMessage::Security { request } => f
                .debug_struct("Security")
                .field("request", request)
                .finish(),
            ClientMessage::TokenLogin {
                token: _,
                protocol,
                device,
                key_device,
            } => f
                .debug_struct("TokenLogin")
                .field("token", &Redacted)
                .field("protocol", protocol)
                .field("device", device)
                .field("key_device", key_device)
                .finish(),
            ClientMessage::Email { .. } => f.write_str("Email(<redacted>)"),
            ClientMessage::SignupStart {
                email: _,
                rules: _,
                username,
                request,
                protocol,
                invite,
                note: _,
                device,
                key_device,
            } => f
                .debug_struct("SignupStart")
                .field("username", username)
                .field("request", &request.len())
                .field("protocol", protocol)
                .field("invite", &redacted(invite))
                .field("note", &Redacted)
                .field("device", device)
                .field("key_device", key_device)
                .finish(),
            ClientMessage::ForgetDevice { device } => f
                .debug_struct("ForgetDevice")
                .field("device", device)
                .finish(),
            ClientMessage::EndLogin => f.write_str("EndLogin"),
            ClientMessage::ListDevices => f.write_str("ListDevices"),
            ClientMessage::LoginLink => f.write_str("LoginLink"),
            ClientMessage::Invite { request } => {
                f.debug_struct("Invite").field("request", request).finish()
            }
            ClientMessage::PushSubscribe { .. } => f
                .debug_struct("PushSubscribe")
                .field("endpoint", &Redacted)
                .field("p256dh", &Redacted)
                .field("auth", &Redacted)
                .finish(),
            ClientMessage::PushUnsubscribe => f.write_str("PushUnsubscribe"),
            ClientMessage::Admin(request) => f.debug_tuple("Admin").field(request).finish(),
            ClientMessage::SetIdentity { .. } => {
                f.debug_struct("SetIdentity").finish_non_exhaustive()
            }
            ClientMessage::SetDevice { cert } => {
                f.debug_struct("SetDevice").field("cert", cert).finish()
            }
            ClientMessage::SetDeviceList { list } => f
                .debug_struct("SetDeviceList")
                .field("list", &list.list.len())
                .finish(),
            ClientMessage::VaultGet => f.write_str("VaultGet"),
            ClientMessage::RecoveryPut { data: _ } => f
                .debug_struct("RecoveryPut")
                .field("data", &Redacted)
                .finish(),
            ClientMessage::RecoveryGet => f.write_str("RecoveryGet"),
            ClientMessage::VaultPut { version, data } => f
                .debug_struct("VaultPut")
                .field("version", version)
                .field("data", &data.len())
                .finish(),
            ClientMessage::MarksGet => f.write_str("MarksGet"),
            ClientMessage::MarksPut { version, data } => f
                .debug_struct("MarksPut")
                .field("version", version)
                .field("data", &data.len())
                .finish(),
            ClientMessage::MarksNote { data } => f
                .debug_struct("MarksNote")
                .field("data", &data.len())
                .finish(),
            ClientMessage::InboxAck { id } => f.debug_struct("InboxAck").field("id", id).finish(),
            ClientMessage::LinkStart { message } => f
                .debug_struct("LinkStart")
                .field("message", message)
                .finish(),
            ClientMessage::LinkFetch => f.write_str("LinkFetch"),
            ClientMessage::LinkAnswer { message, sealed: _ } => f
                .debug_struct("LinkAnswer")
                .field("message", message)
                .field("sealed", &Redacted)
                .finish(),
            ClientMessage::SetKeep { keep } => {
                f.debug_struct("SetKeep").field("keep", keep).finish()
            }
            ClientMessage::SetLocalAccount { on } => {
                f.debug_struct("SetLocalAccount").field("on", on).finish()
            }
            ClientMessage::ContactTickets { request } => f
                .debug_struct("ContactTickets")
                .field("request", request)
                .finish(),
            ClientMessage::SetProfile { data } => f
                .debug_struct("SetProfile")
                .field("data", &data.len())
                .finish(),
            ClientMessage::Block { who, blocked } => f
                .debug_struct("Block")
                .field("who", who)
                .field("blocked", blocked)
                .finish(),
            // What was reported stays out of logs: only its size.
            ClientMessage::Report { report } => {
                f.debug_struct("Report").field("report", report).finish()
            }
            ClientMessage::ReportWithdraw { id } => {
                f.debug_struct("ReportWithdraw").field("id", id).finish()
            }
            ClientMessage::SentReports => f.write_str("SentReports"),
            ClientMessage::ChannelLimits => f.write_str("ChannelLimits"),
            ClientMessage::BotRequest { bot, about: _ } => f
                .debug_struct("BotRequest")
                .field("bot", bot)
                .field("about", &Redacted)
                .finish(),
            ClientMessage::EchoStart { .. } => f.write_str("EchoStart"),
            ClientMessage::EchoCancel { .. } => f.write_str("EchoCancel"),
            ClientMessage::EchoEnd { .. } => f.write_str("EchoEnd"),
            ClientMessage::DeletionReceipt { .. } => f.write_str("DeletionReceipt"),
            ClientMessage::AccountControl { .. } => f.write_str("AccountControl"),
            ClientMessage::Room { request } => {
                f.debug_struct("Room").field("request", request).finish()
            }
        }
    }
}

impl std::fmt::Debug for ServerMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerMessage::Welcome {
                report_times,
                name,
                address,
                domain,
                server,
                role,
                auto_join,
                device_token,
                push_key,
                identity,
                devices,
                device_list,
                motd,
                history,
                voice_limits,
                keep,
                now,
                server_name,
                server_keys,
            } => f
                .debug_struct("Welcome")
                .field("report_times", report_times)
                .field("name", name)
                .field("address", address)
                .field("domain", domain)
                .field("server", server)
                .field("role", role)
                .field("auto_join", auto_join)
                .field("device_token", &redacted(device_token))
                .field("push_key", push_key)
                .field("identity", identity)
                .field("devices", devices)
                .field("device_list", &device_list.is_some())
                .field("motd", motd)
                .field("history", history)
                .field("voice_limits", voice_limits)
                .field("keep", keep)
                .field("now", now)
                .field("server_name", server_name)
                .field("server_keys", &server_keys.len())
                .finish(),
            ServerMessage::IdentityChanged { identity } => f
                .debug_struct("IdentityChanged")
                .field("identity", identity)
                .finish(),
            ServerMessage::Devices {
                devices,
                device_list,
            } => f
                .debug_struct("Devices")
                .field("devices", devices)
                .field("device_list", &device_list.is_some())
                .finish(),
            ServerMessage::Recovery { data } => f
                .debug_struct("Recovery")
                .field("data", &redacted(data))
                .finish(),
            ServerMessage::Vault { version, data } => f
                .debug_struct("Vault")
                .field("version", version)
                .field("data", &data.as_ref().map(Vec::len))
                .finish(),
            ServerMessage::VaultSaved { version } => f
                .debug_struct("VaultSaved")
                .field("version", version)
                .finish(),
            ServerMessage::VaultConflict { version, data } => f
                .debug_struct("VaultConflict")
                .field("version", version)
                .field("data", &data.as_ref().map(Vec::len))
                .finish(),
            ServerMessage::VaultChanged { version } => f
                .debug_struct("VaultChanged")
                .field("version", version)
                .finish(),
            ServerMessage::Marks { version, data } => f
                .debug_struct("Marks")
                .field("version", version)
                .field("data", &data.as_ref().map(Vec::len))
                .finish(),
            ServerMessage::MarksSaved { version } => f
                .debug_struct("MarksSaved")
                .field("version", version)
                .finish(),
            ServerMessage::MarksConflict { version, data } => f
                .debug_struct("MarksConflict")
                .field("version", version)
                .field("data", &data.as_ref().map(Vec::len))
                .finish(),
            ServerMessage::MarksChanged { version } => f
                .debug_struct("MarksChanged")
                .field("version", version)
                .finish(),
            ServerMessage::MarksNote { data } => f
                .debug_struct("MarksNote")
                .field("data", &data.len())
                .finish(),
            ServerMessage::AccountConnections { others } => f
                .debug_struct("AccountConnections")
                .field("others", others)
                .finish(),
            ServerMessage::Inbox { items } => {
                f.debug_struct("Inbox").field("items", items).finish()
            }
            ServerMessage::LinkWaiting => f.write_str("LinkWaiting"),
            ServerMessage::LinkPending { message } => f
                .debug_struct("LinkPending")
                .field("message", message)
                .finish(),
            ServerMessage::LinkAnswered { message, sealed: _ } => f
                .debug_struct("LinkAnswered")
                .field("message", message)
                .field("sealed", &Redacted)
                .finish(),
            ServerMessage::EchoRefused { .. } => f.write_str("EchoRefused"),
            ServerMessage::EchoGranted { .. } => f.write_str("EchoGranted"),
            ServerMessage::EchoStarted { stream } => f
                .debug_struct("EchoStarted")
                .field("stream", stream)
                .finish(),
            ServerMessage::EchoEnded { stream, reason } => f
                .debug_struct("EchoEnded")
                .field("stream", stream)
                .field("reason", reason)
                .finish(),
            ServerMessage::Notice { message } => {
                f.debug_struct("Notice").field("message", message).finish()
            }
            ServerMessage::Restarting { seconds } => f
                .debug_struct("Restarting")
                .field("seconds", seconds)
                .finish(),
            ServerMessage::RestartPlanned { seconds, reason } => f
                .debug_struct("RestartPlanned")
                .field("seconds", seconds)
                .field("reason", reason)
                .finish(),
            ServerMessage::RestartCancelled => f.write_str("RestartCancelled"),
            ServerMessage::PairTicketCreated {
                hash: _,
                expires_at,
            } => f
                .debug_struct("PairTicketCreated")
                .field("expires_at", expires_at)
                .finish_non_exhaustive(),
            ServerMessage::AdminChanged { role } => {
                f.debug_struct("AdminChanged").field("role", role).finish()
            }
            ServerMessage::ReportSent { id, added_to } => f
                .debug_struct("ReportSent")
                .field("id", id)
                .field("added_to", added_to)
                .finish(),
            ServerMessage::ReportRefused { id, reason } => f
                .debug_struct("ReportRefused")
                .field("id", id)
                .field("reason", reason)
                .finish(),
            ServerMessage::ReportWithdrawn { id } => {
                f.debug_struct("ReportWithdrawn").field("id", id).finish()
            }
            ServerMessage::ReportReviewed { id, about } => f
                .debug_struct("ReportReviewed")
                .field("id", id)
                .field("about", about)
                .finish(),
            ServerMessage::SentReports { reports } => f
                .debug_struct("SentReports")
                .field("reports", &reports.len())
                .finish(),
            ServerMessage::ChannelLimits { public, private } => f
                .debug_struct("ChannelLimits")
                .field("public", public)
                .field("private", private)
                .finish(),
            ServerMessage::PublicDeletion { .. } => f.write_str("PublicDeletion"),
            ServerMessage::CaseDetail { .. } => f.write_str("CaseDetail"),
            ServerMessage::ClosureReview { .. } => f.write_str("ClosureReview"),
            ServerMessage::ServerChannels { channels } => f
                .debug_struct("ServerChannels")
                .field("channels", channels)
                .finish(),
            ServerMessage::Announcement { id, at, text } => f
                .debug_struct("Announcement")
                .field("id", id)
                .field("at", at)
                .field("text", text)
                .finish(),
            // What the admins wrote to one person is not for a log.
            ServerMessage::Warning { id, at, text } => f
                .debug_struct("Warning")
                .field("id", id)
                .field("at", at)
                .field("text", &text.len())
                .finish(),
            ServerMessage::Suspended { until, reason } => f
                .debug_struct("Suspended")
                .field("until", until)
                .field("reason", &reason.len())
                .finish(),
            ServerMessage::Motd { motd } => f.debug_struct("Motd").field("motd", motd).finish(),
            ServerMessage::VoiceLimits(limits) => limits.fmt(f),
            ServerMessage::ServerName { name } => {
                f.debug_struct("ServerName").field("name", name).finish()
            }
            ServerMessage::Keep { keep } => f.debug_struct("Keep").field("keep", keep).finish(),
            ServerMessage::ProfileSaved => f.write_str("ProfileSaved"),
            ServerMessage::LocalAccount { on, locked } => f
                .debug_struct("LocalAccount")
                .field("on", on)
                .field("locked", locked)
                .finish(),
            ServerMessage::ContactTickets { answer } => f
                .debug_struct("ContactTickets")
                .field("answer", answer)
                .finish(),
            ServerMessage::Blocked { people, domains } => f
                .debug_struct("Blocked")
                .field("people", people)
                .field("domains", domains)
                .finish(),
            ServerMessage::BotState { bot, pending } => f
                .debug_struct("BotState")
                .field("bot", bot)
                .field("pending", pending)
                .finish(),
            ServerMessage::Error { message } => {
                f.debug_struct("Error").field("message", message).finish()
            }
            ServerMessage::AdminState {
                pending,
                accounts,
                bots,
                settings,
                reports,
                more_reports,
                blocked_names,
            } => f
                .debug_struct("AdminState")
                .field("pending", pending)
                .field("accounts", accounts)
                .field("bots", bots)
                .field("settings", settings)
                .field("reports", reports)
                .field("more_reports", more_reports)
                .field("blocked_names", blocked_names)
                .finish(),
            ServerMessage::Email { .. } => f.write_str("Email(<redacted>)"),
            ServerMessage::SignupPending { address } => f
                .debug_struct("SignupPending")
                .field("address", address)
                .finish(),
            ServerMessage::LoginChallenge { response } => f
                .debug_struct("LoginChallenge")
                .field("response", &response.len())
                .finish(),
            ServerMessage::SecondFactorNeeded { totp, problem } => f
                .debug_struct("SecondFactorNeeded")
                .field("totp", totp)
                .field("problem", problem)
                .finish(),
            ServerMessage::SignupChallenge { response } => f
                .debug_struct("SignupChallenge")
                .field("response", &response.len())
                .finish(),
            ServerMessage::PasswordChallenge {
                login,
                registration,
            } => f
                .debug_struct("PasswordChallenge")
                .field("login", &login.len())
                .field("registration", &registration.len())
                .finish(),
            ServerMessage::Security { event } => {
                f.debug_struct("Security").field("event", event).finish()
            }
            ServerMessage::PasswordChanged { device_token } => f
                .debug_struct("PasswordChanged")
                .field("device_token", &redacted(device_token))
                .finish(),
            ServerMessage::LoginToken { token: _, seconds } => f
                .debug_struct("LoginToken")
                .field("token", &Redacted)
                .field("seconds", seconds)
                .finish(),
            ServerMessage::DeviceList { devices } => f
                .debug_struct("DeviceList")
                .field("devices", devices)
                .finish(),
            ServerMessage::InviteCreated {
                invite,
                code: _,
                link: _,
            } => f
                .debug_struct("InviteCreated")
                .field("invite", invite)
                .field("code", &Redacted)
                .field("link", &Redacted)
                .finish(),
            ServerMessage::Invites { invites } => {
                f.debug_struct("Invites").field("invites", invites).finish()
            }
            ServerMessage::AccountControl { .. } => f.write_str("AccountControl"),
            ServerMessage::Room { event } => f.debug_struct("Room").field("event", event).finish(),
        }
    }
}

/// Requests about rooms, sent in [`ClientMessage::Room`].
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoomRequest {
    #[debug("Group(<redacted>)")]
    Group {
        /// Select the host before opening a room, including a contact awaiting consent.
        hub: Option<String>,
        /// Select a live device proof on this connection. Never use
        /// whichever room happened to authenticate most recently.
        session: Option<binding::Id>,
        action: Box<wire::Request>,
    },
    /// Look up an account's published keys and devices. A server
    /// answers for an account on another server from what it kept of
    /// that server's last answer, for a while. With `fresh` it asks that
    /// server again: for when a member shows keys or a device the answer
    /// did not have, as an account's first device does at first. It asks
    /// at most once in [`FRESH_LOOKUP_SECONDS`] for one account, so a
    /// fresh lookup soon after another waits for the rest of that time.
    /// `log_size` is the size of the newest head of the account's
    /// server's key log the device kept, if it kept one: the answer
    /// proves the log grew from it ([`keylog::LogProof`]).
    Directory {
        name: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fresh: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        log_size: Option<u64>,
    },
    /// Ask for the entries of this server's own key log from `from`, at
    /// most [`keylog::MAX_ENTRIES_PAGE`]: how an account's devices read
    /// what is logged under their tag. With `frontier`, the answer gives
    /// the log's frontier at its newest head, and no entries: where an
    /// account's first device starts reading.
    LogEntries {
        from: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        frontier: bool,
    },
    /// Ask whether heads of `domain`'s key log at `sizes` are part of one
    /// log: the answer gives the log's newest head and a consistency
    /// proof from each size to it. For another server's log, the server
    /// asks that server. At most two sizes.
    LogConsistency { domain: String, sizes: Vec<u64> },
    /// Look up a channel in the directory. `reach` asks for a channel of
    /// this server that lives on it only, or for one that other servers
    /// can reach; without it, either is found. A channel on another
    /// server is always one that other servers can reach.
    ChannelFind {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reach: Option<Reach>,
    },
    /// Ask for a server's public list of channels: this server's, or
    /// that of `domain`. Answered with [`RoomEvent::ChannelList`].
    ChannelList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
    },
    /// Put the invite-only channel `room` on its server's public list as
    /// `name`, with `description` if any. `signature` is one of the
    /// channel's owners' over [`list_channel_action`]. The channel stays
    /// invite-only: its key, its join tickets and its limit on members
    /// are as before. The server learns the name and the description,
    /// and gives them to whoever asks for the list. The directory's
    /// listing policy applies independently of public creation. Sent again,
    /// it changes the name or the description. Answered with
    /// [`RoomEvent::ChannelListed`] to everyone in the room, or an
    /// `Error` naming `room` and `list_channel`.
    ListChannel {
        #[debug("<redacted>")]
        room: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// Take `room` off the public list: `signature` is one of the
    /// channel's owners' over [`UNLIST_CHANNEL_ACTION`]. Requests to
    /// join that still wait are dropped.
    UnlistChannel {
        #[debug("<redacted>")]
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// Ask the admins of the listed invite-only channel `name` to let
    /// this account in: a name on this server's list, or
    /// `#Name@domain` for another server's. The channel's server keeps
    /// the request, with the account's address and the time, and shows
    /// it to the channel's admins ([`RoomEvent::JoinRequests`]). Nothing
    /// tells the asker who they are. Answered with
    /// [`RoomEvent::Asked`].
    ///
    /// `token` is random and made for this request by the asker's
    /// device, which keeps it. The channel's admins get it with the
    /// request, and their devices put it into the invitation or the
    /// note that declines ([`JoinDeclined`]): the asker's device takes
    /// either as the answer only with the token of its own request.
    AskToJoin { name: String, token: RequestToken },
    /// Say the request of `who` to join `room` was dealt with, so it
    /// waits for no admin any more: `signature` is one of the channel's
    /// admins' or owners' over [`join_request_action`]. The server is
    /// not told whether the account was let in. The admin's device lets
    /// it in with an invitation, or leaves it a [`JoinDeclined`] note.
    AnswerJoinRequest {
        #[debug("<redacted>")]
        room: String,
        who: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// Put a new channel in the directory. `roster` is its first roster
    /// of admins ([`moderation::Roster`]), naming its creator and signed
    /// with the creator's identity key, for the room the name gives.
    /// The channel lives on this server only unless `federated` is set:
    /// then other servers can reach it. Its room is the one its name
    /// gives for that reach ([`keys::channel_room_id`]), and its rules
    /// say the same ([`moderation::Policy::local_to`]). One server has
    /// one public channel of a name, whatever its reach.
    ChannelCreate {
        name: String,
        roster: moderation::SignedRoster,
        /// Its first rules, signed by the creator under that roster, so
        /// it starts with them: its talk time limit, history and welcome.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<moderation::SignedPolicy>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        federated: bool,
    },
    /// Make `room` an invite-only channel with first roster `roster`: a
    /// room not made yet, whose key is random. The server keeps it as a
    /// channel (its admins, rules and bans) but never knows its name, and
    /// lists it nowhere. Answered with `PrivateChannel`.
    PrivateChannelCreate {
        #[debug("<redacted>")]
        room: String,
        /// Recompute the private id before processing the roster.
        #[debug("<redacted>")]
        #[serde(with = "serde_with::As::<crate::B64>")]
        auth_key: Vec<u8>,
        roster: moderation::SignedRoster,
        /// Its first rules, as for [`RoomRequest::ChannelCreate`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<moderation::SignedPolicy>,
        /// Other servers can reach it, as for
        /// [`RoomRequest::ChannelCreate`].
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        federated: bool,
    },
    /// Keep a channel's welcome message, sealed with the room's keys of
    /// `epoch`, the room's current one. Members seal it again as the group
    /// changes, so the server keeps up to 3 copies for the newest epoch,
    /// one per account: a member's copy for a newer epoch replaces the
    /// older ones, and one for the same epoch replaces only that
    /// account's. A copy with `admin`, signed by a channel admin
    /// ([`keys::channel_admin_message`], action `welcome`), replaces them all. The server cannot read any
    /// of them, so members check each against the hash the signed rules
    /// pin. Sent on to the room as [`RoomEvent::Welcome`].
    SetWelcome {
        #[debug("<redacted>")]
        room: String,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
    },
    /// Move a channel without changing its kind. A public channel
    /// always supplies its destination name. A private one never does.
    /// Check the destination key and signed rules against the existing
    /// kind. An Admin or Owner may rotate a private key. Only an Owner
    /// can rename a public channel or widen its reach. The same signer
    /// signs the policy and the connection action `move NEW_ROOM`.
    /// `version` is the version of the new signed rules
    /// and `move_signature` the admin's identity key's signature over
    /// [`keys::channel_move_message`] of `room`, `new_room` and `version`:
    /// members check it against the admins they know before they act on
    /// the move. `data` is a [`MoveNote`] sealed with `room`'s keys of
    /// `epoch`, its current one, so only members of the group then can
    /// read it. The server checks `version` and `move_signature`, moves
    /// the channel (its rosters, rules and bans) to the new room, keeps the old one for
    /// [`MOVED_ROOM_DAYS`] only to say where it went, and sends
    /// [`RoomEvent::Moved`] to it. A refusal is an `Error` naming `room`
    /// and `move_channel`.
    ///
    /// With `open`, the move opens a channel that lived on this server
    /// only to other servers: only an owner's signature does, the new
    /// rules have no [`moderation::Policy::local_to`], and a public
    /// channel's `new_room` is the one its name gives a channel that
    /// other servers can reach. Without it the channel's reach stays as
    /// it was. Nothing makes a channel local again.
    MoveChannel {
        #[debug("<redacted>")]
        room: String,
        #[debug("<redacted>")]
        new_room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        auth_key: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        policy: moderation::SignedPolicy,
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        move_signature: Vec<u8>,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        open: bool,
    },
    /// Make a join ticket for invite-only channel `room`, which this
    /// connection has open: `hash` is the [`JoinTicket::hash`] of a
    /// ticket the device made and keeps to itself, and `key` the
    /// public half of the key that follows from it
    /// ([`JoinTicket::key`]), by which whoever joins proves the
    /// ticket. It lasts
    /// `expires_in` seconds if given (at most [`MOST_TICKET_SECONDS`])
    /// and lets in `uses` accounts if given (at most
    /// [`MOST_TICKET_USES`]). `label` is a note for those who list the
    /// tickets, at most [`MAX_TICKET_LABEL`] characters: the server
    /// keeps it as written. The terms are checked as
    /// [`TicketTerms::checked`] checks them. Any member may make one
    /// unless the channel's rules say otherwise
    /// ([`moderation::Policy::no_member_invites`]), and a guest or a
    /// Listener makes none.
    ///
    /// `signature` is the maker's own, with the account's identity
    /// key, over the room, its address, the hash, the ticket's key,
    /// every term and the time `made`
    /// ([`TicketRecord::signed_message`]), and `made` is
    /// within [`TICKET_MADE_SKEW`] of the server's clock: the server
    /// takes no ticket without one. It checks the signature of an
    /// account on the channel's staff against the channel's roster. It
    /// cannot check a plain member's, whose key it does not have, and
    /// keeps it for the members' devices, which can
    /// ([`JoinNote`]). So a server that passes the request on changes
    /// no term, and makes no ticket in anyone's name that lets someone
    /// stay. Answered with [`RoomEvent::TicketCreated`], or an `Error`
    /// naming `room` and `create_ticket`.
    ///
    /// With `guest` the ticket is a guest pass: whoever joins with it
    /// is a member for that many seconds from joining (at most
    /// [`MOST_GUEST_SECONDS`]), and then the server puts the account
    /// out ([`RoomEvent::GuestEnded`], [`guest::Link`]). The
    /// server takes a guest only with the guest's own signature for
    /// the pass ([`JoinAccept`], in [`RoomRequest::Open`]).
    ///
    /// With `listener` the ticket is listen-only: whoever joins with it
    /// is a Listener, who hears and reads and is refused the floor and
    /// messages ([`RoomEvent::ListenOnly`]). The server keeps that with
    /// the membership and tells the room ([`RoomEvent::Passes`]) until
    /// the channel's rules list the account
    /// ([`moderation::Policy::listeners`]) or one of its admins or
    /// owners clears it ([`RoomRequest::ClearListener`]).
    CreateTicket {
        #[debug("<redacted>")]
        room: String,
        #[debug("<redacted>")]
        #[serde(with = "serde_with::As::<crate::B64>")]
        hash: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        key: Vec<u8>,
        #[debug("<redacted>")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uses: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guest: Option<u32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        listener: bool,
        /// Unix time the maker's device signed.
        made: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// List the join tickets of `room` that still let someone in: all
    /// of them with the `signature` of one of the channel's admins or
    /// owners over [`TICKET_LIST_ACTION`], otherwise those this account
    /// made. Answered with [`RoomEvent::Tickets`].
    ListTickets {
        #[debug("<redacted>")]
        room: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        signature: Option<Vec<u8>>,
    },
    /// Revoke join ticket `id` of `room`: one this account made, or any
    /// with the `signature` of one of the channel's admins or owners
    /// over [`ticket_revoke_action`]. Nobody joins with it afterwards;
    /// those who joined with it stay. Answered with
    /// [`RoomEvent::TicketsRevoked`].
    RevokeTicket {
        #[debug("<redacted>")]
        room: String,
        id: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        signature: Option<Vec<u8>>,
    },
    /// Revoke every join ticket of `room`: `signature` is one of the
    /// channel's admins or owners' over [`TICKET_REVOKE_ALL_ACTION`].
    /// The channel's key stays, nobody is banned, and its members stay.
    RevokeTickets {
        #[debug("<redacted>")]
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// Make the guest an `action` of kind
    /// [`due::ActionKind::KeepGuest`] names a member of `room` whose
    /// time does not end. The action is signed for this room by one of
    /// the channel's admins or owners, within
    /// [`due::ACTION_SKEW_SECONDS`] of the server's clock; the server
    /// keeps it with the membership, for members who join later to
    /// check. Answered with [`RoomEvent::Passes`] to the room, or an
    /// `Error` naming `room` and `keep_guest`.
    KeepGuest {
        #[debug("<redacted>")]
        room: String,
        action: due::SignedChannelAction,
    },
    /// Forget that the account an `action` of kind
    /// [`due::ActionKind::ClearListener`] names joined `room` with a
    /// listen-only ticket, so that only the channel's rules say whether
    /// it is a Listener. Signed and kept as for
    /// [`RoomRequest::KeepGuest`]. Answered with [`RoomEvent::Passes`]
    /// to the room, or an `Error` naming `room` and `clear_listener`.
    ClearListener {
        #[debug("<redacted>")]
        room: String,
        action: due::SignedChannelAction,
    },
    /// Leave a sealed note in an account's inbox. Every inbox note is
    /// padded to exactly [`MAX_NOTE`] bytes, so the server refuses one
    /// of any other size.
    Deliver {
        to: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Open a room: `proof` is the server's challenge signed with the room's
    /// auth key (see [`keys::room_proof_message`]). For a room another
    /// server hosts, `hub` is that server's domain and `at` the time, and
    /// the proof covers both and the account's address
    /// ([`keys::remote_room_proof_message`]): the device's own server
    /// passes the request on. Later requests name the room alone.
    ///
    /// An invite-only channel takes a new member only with `accept`:
    /// what the account's device signed to join with a join ticket
    /// ([`JoinAccept`]). It names the ticket by its hash, for this
    /// room, this account, the seconds a guest pass gives and whether
    /// it is listen-only, signed within [`GUEST_ACCEPT_SKEW`] of the
    /// server's clock, with the identity key the account publishes
    /// and with the ticket's own key. The ticket itself is not sent:
    /// the server knows the ticket by its hash, checks the proof
    /// against the key in the ticket's record, and counts one use if
    /// the ticket has one left. An account that is one of the
    /// channel's members ([`JOINED_MEMBER_DAYS`]) or on its staff
    /// needs none, and one it sends is not counted. A refusal is
    /// [`RoomEvent::TicketRefused`]: [`TicketRefusal::Unknown`] for a
    /// ticket the server does not have or a proof that is not the
    /// ticket's, [`TicketRefusal::Terms`] for what the account signed
    /// when it does not fit the ticket; no use is counted. `Opened`
    /// then carries the ticket as its maker signed it, for the device
    /// to put into its join ([`JoinNote`]).
    Open {
        #[debug("<redacted>")]
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hub: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<u64>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        auth_key: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        proof: Vec<u8>,
        /// This device's push watch on the room, if it has one, so it is
        /// not woken while it listens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[debug("<redacted>")]
        watch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept: Option<JoinAccept>,
        /// The most history this device keeps, by its person's **Keep
        /// my history for**: a device that joins is handed no more
        /// ([`due::Due::History`]). The server takes the lower of this
        /// and the account's own setting.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep: Option<Retention>,
    },
    /// Stop following a room.
    Leave {
        #[debug("<redacted>")]
        room: String,
    },
    /// Leave the channel in `room` for good: its server forgets that
    /// this account is a member, so the account no longer counts
    /// among the channel's members ([`RoomEvent::ChannelFull`]), and
    /// stops following the room for this connection as
    /// [`RoomRequest::Leave`] does. An invite-only channel takes the
    /// account back only with a new join ticket. There is no answer.
    ///
    /// An app sends it when its user leaves the channel. One that only
    /// closes the room, or disconnects the channel, sends `leave`.
    ///
    /// Leaving ends participation. Even the last capacity row cannot
    /// settle ownership or authorize deletion. An Owner must separately
    /// settle the holding by consent or explicitly delete the channel.
    ///
    /// Each device separately sends a signed [`wire::Request::Leave`]
    /// for its exact group admission until the host acknowledges it.
    LeaveChannel {
        #[debug("<redacted>")]
        room: String,
    },
    /// Show this connection to the others in its rooms, or hide it: for
    /// an account that is invisible. While hidden, opening or leaving a
    /// room sends no `Joined` or `Left` to the room's other connections,
    /// and `Opened` leaves this connection out of `others`; hiding sends
    /// `Left` for it to each room it has open, and showing it again
    /// `Joined`. Its posts, turns and messages still say which connection
    /// sent them, so talking or writing shows it for that moment. The
    /// server itself still knows it is connected and in which rooms.
    Visibility { hidden: bool },
    /// Delete a closable room for everyone, as when a contact is removed.
    Close {
        #[debug("<redacted>")]
        room: String,
    },
    /// This device will not carry out the due `id` it was asked to
    /// ([`RoomEvent::Due`]), and why. The server asks another device.
    DueRefused {
        #[debug("<redacted>")]
        room: String,
        id: u64,
        reason: due::DueRefusal,
    },
    /// A sealed note for the room's other connections, or only for `to`.
    Post {
        #[debug("<redacted>")]
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<u32>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Ask for the floor in a room; `note` says who, sealed. In a channel,
    /// `admin`, signed by one of its admins with their identity key
    /// ([`keys::channel_admin_message`], action `talk`), takes the floor
    /// from whoever has it.
    ///
    /// `quality` is the voice quality the talk is sent at. The server
    /// that hosts the room refuses a talk above the highest quality it
    /// allows ([`ServerSettings::voice_quality`]) or the channel's rules
    /// allow ([`moderation::Policy::quality`]), whatever its packet
    /// length, and holds the talk's sound to what that quality sends.
    TalkStart {
        #[debug("<redacted>")]
        press: u32,
        #[debug("<redacted>")]
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
        quality: moderation::VoiceQuality,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
        /// For a turn the server records: the SHA-256 of a token only the
        /// talker's device can make, which deletes it ([`RoomRequest::Remove`]).
        /// The server stores this rather than who talked.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        owner: Option<Vec<u8>>,
    },
    /// A channel admin publishes the channel's rules, signed with their
    /// identity key under the channel's newest roster. The version must
    /// go up.
    SetPolicy {
        /// Fresh for each submission and echoed by the server.
        edit: binding::Id,
        #[debug("<redacted>")]
        room: String,
        policy: moderation::SignedPolicy,
    },
    /// A channel admin changes who the channel's admins are: `roster` is
    /// the next one in the channel's chain, signed by a current admin
    /// ([`moderation::ChannelState::extend`]), and `policy` the channel's
    /// rules signed again under it, by an admin it names, with the next
    /// version. The server checks both and keeps them together.
    SetAdmins {
        /// Fresh for each submission and echoed by the server.
        edit: binding::Id,
        #[debug("<redacted>")]
        room: String,
        roster: moderation::SignedRoster,
        policy: moderation::SignedPolicy,
    },
    /// Explicit terminal decision by the remaining local Owner on a
    /// bound device. Verify the exact assignment, channel and head.
    CloseChannel {
        #[debug("<redacted>")]
        room: String,
        request: record::Signed<control::OwnerChange>,
    },
    /// One of the channel's staff puts the account an `action` of kind
    /// [`due::ActionKind::Kick`] names out of the room, every
    /// connection of it, unless it is someone of their own level or
    /// above. The action is signed for this room within
    /// [`due::ACTION_SKEW_SECONDS`] of the server's clock. In an
    /// invite-only channel the account is no member from then on, and
    /// the tickets it made end: it comes back only with a join ticket
    /// it has not used before.
    ///
    /// The host proposes a Remove for each occupied admission covered
    /// at the action's epoch. A member commits the batch. Every member
    /// checks the action and its signed roster on receipt and replay.
    Kick {
        #[debug("<redacted>")]
        room: String,
        action: due::SignedChannelAction,
    },
    /// Cancel the exact unanswered press, even if the grant crossed it.
    #[debug("TalkCancel")]
    TalkCancel { press: u32 },
    /// Give back the floor for this grant only.
    #[debug("TalkEnd")]
    #[serde(deserialize_with = "voice::decode_release")]
    TalkEnd { stream: u32, tail: voice::TalkTail },
    /// Get the attention of the others in a room, live: `data` is a sealed
    /// nudge note. Not stored. In a channel only its admins may, with
    /// `admin` signed by one of them (action `nudge`), and at most one
    /// a minute goes to it.
    Nudge {
        #[debug("<redacted>")]
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
    },
    /// A read receipt, in a contact conversation only: how far this
    /// account has read and heard it, sealed as a history item (`item`,
    /// at most [`MAX_SEEN_ITEM`] bytes) so the other account's devices
    /// open it now or later. Sent only by an account that turned receipts
    /// on. It goes to the room's other connections as [`RoomEvent::Seen`],
    /// and the server keeps the newest per room and account, in place of
    /// the one before, for [`RoomRequest::SeenGet`]. Refused in a channel
    /// with [`SEEN_CONTACTS_ONLY`].
    Seen {
        #[debug("<redacted>")]
        room: String,
        item: HistoryItem,
    },
    /// The read receipts kept for a room, as [`RoomEvent::Seen`]: the
    /// newest of each account but this one.
    SeenGet {
        #[debug("<redacted>")]
        room: String,
    },
    /// Post a sealed text message: `data`, the MLS message, goes to the
    /// room's connections, this one included, as [`RoomEvent::Message`];
    /// `item`, the same note sealed as a history item, is what the
    /// server stores, as the room's history settings allow.
    Message {
        #[debug("<redacted>")]
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        item: HistoryItem,
        /// As for [`RoomRequest::TalkStart`]: the hash of the token that
        /// deletes it, stored instead of who sent it.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        owner: Option<Vec<u8>>,
    },
    /// The keys of history for a device that joined, as the due `due`
    /// ([`due::Due::History`]) asked, sealed with HPKE to the key it made
    /// for the hand-off, for its place in the group, `leaf`. A bundle
    /// larger than [`MAX_HISTORY_BUNDLE`] goes in parts, the newest
    /// epochs first, `part` of `parts` (at most [`MAX_HISTORY_PARTS`]),
    /// each its own request. Only the connection asked may send it. The
    /// server keeps the first whole set for a due for the joiner's
    /// account, for 7 days or until it has given it, and drops later
    /// ones.
    HistoryBundle {
        #[debug("<redacted>")]
        room: String,
        due: u64,
        leaf: u32,
        part: u32,
        parts: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// The key this device made to be handed history in the room
    /// ([`handoff::SignedHandoffKey`]), right after the server took its
    /// join, or with its first `open` of a room its account is in. The
    /// server keeps it with the due it sends ([`due::Due::History`]),
    /// for [`handoff::HANDOFF_SECONDS`].
    HistoryKey {
        #[debug("<redacted>")]
        room: String,
        key: handoff::SignedHandoffKey,
    },
    /// The history bundle of due `due` holds a key that opens none of
    /// the stored items of its epoch: the device may send a new
    /// [`RoomRequest::HistoryKey`], once, and the server asks another
    /// device.
    HistoryBundleBad {
        #[debug("<redacted>")]
        room: String,
        due: u64,
    },
    /// Ask for stored text messages after `after` (a sequence number, 0
    /// for all), oldest first, at most `limit` ([`MAX_HISTORY_BATCH`]).
    History {
        #[debug("<redacted>")]
        room: String,
        after: u64,
        limit: u32,
    },
    /// Ask which stored voice turns came after `after`.
    Missed {
        #[debug("<redacted>")]
        room: String,
        after: u64,
    },
    /// Download one stored voice turn.
    FetchTurn {
        #[debug("<redacted>")]
        room: String,
        seq: u64,
    },
    /// Delete a stored message or turn: its sender with `token`, whose
    /// SHA-256 is the `owner` it was sent with; a channel admin any, with
    /// `admin` signed by that admin (action `remove <seq>`; for a room
    /// that another server hosts, [`keys::remote_remove_action`], which
    /// names the item by its hash).
    Remove {
        #[debug("<redacted>")]
        room: String,
        seq: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
        #[debug("<redacted>")]
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        token: Option<Vec<u8>>,
    },
    /// How much of a contact conversation's history to keep. Either person
    /// may set it, and the lower of the two settings holds for both.
    /// Channels' history is set in their signed rules instead.
    SetRetention {
        #[debug("<redacted>")]
        room: String,
        retention: Retention,
    },
    /// Get a push notification when someone talks in this room while this
    /// device is not connected. `watch` is a random id this device also
    /// gives in `Open`, so it is not woken while it listens. The home
    /// server uses this login's existing push subscription.
    Watch {
        #[debug("<redacted>")]
        room: String,
        #[debug("<redacted>")]
        watch: String,
    },
    /// Stop push notifications for a room.
    Unwatch {
        #[debug("<redacted>")]
        room: String,
        #[debug("<redacted>")]
        watch: String,
    },
}

/// Most people and servers one account may block
/// ([`ClientMessage::Block`]).
pub const MAX_BLOCKED: usize = 500;

/// Whom an account blocks ([`ClientMessage::Block`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockTarget {
    /// One person, by address: `name@domain`, or a bare name on the
    /// account's own server.
    Person(String),
    /// Everyone on another server, by its domain.
    Domain(String),
}

/// Why a server could not ask another server about one of its accounts
/// or channels ([`RoomEvent::DirectoryEntry`], [`RoomEvent::Channel`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupProblem {
    /// The asker's own server does not talk to that server: federation
    /// is off there, or the server is blocked or not on its allow list.
    NotFederating,
    /// The other server does not talk to the asker's.
    Refused,
    /// The other server could not be reached, or did not answer in a way
    /// that makes sense. Worth trying again later.
    Unreachable,
    /// The asker's account is local to its own server
    /// ([`ServerMessage::LocalAccount`]): the server asks no other
    /// server for it and opens no room for it that another server can
    /// reach.
    LocalAccount,
}

/// Events about rooms, sent in [`ServerMessage::Room`].
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoomEvent {
    #[debug("Group(<redacted>)")]
    Group {
        /// Set by the receiving home from the authenticated link.
        /// Local answers and answers on the link carry None.
        hub: Option<String>,
        answer: Box<wire::Event>,
    },
    /// Sent once, right after login. Sign `challenge` to open rooms.
    Ready {
        #[serde(with = "serde_with::As::<crate::B64>")]
        challenge: Vec<u8>,
    },
    /// Answer to `Directory`. `identity` is `None` if there is no such
    /// account (or it is disabled), or if the account is on another
    /// server that could not be asked: `problem` then says why.
    DirectoryEntry {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<IdentityInfo>,
        devices: Vec<DeviceCert>,
        /// The account's own signed list of its devices, if it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
        /// The account's sealed profile ([`ClientMessage::SetProfile`]),
        /// if it published one: only those given its profile key open it.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        profile: Option<Vec<u8>>,
        /// An admin approved the account as a bot: a program, not a
        /// person.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        bot: bool,
        /// With a log proof, the issuing server's published signing keys.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        server_keys: Vec<federation::ServerKey>,
        /// That the keys and the device list given are in the account's
        /// server's key log, and that the log grew from the size asked
        /// with. Every answer with an identity has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        log: Option<Box<keylog::LogProof>>,
        /// Why nothing is known of an account on another server.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<LookupProblem>,
    },
    /// Answer to [`RoomRequest::LogEntries`]: the server's newest head,
    /// and its log's entries from `from`, or its frontier at that head.
    LogEntries {
        head: keylog::TreeHead,
        from: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[debug("{}", entries.len())]
        #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
        entries: Vec<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frontier: Option<keylog::Frontier>,
    },
    /// Answer to [`RoomRequest::LogConsistency`]: `domain`'s newest head
    /// and a proof from each size asked to it, in order. A size bigger
    /// than the head has no proof: the server shows a smaller log than
    /// one it signed. For a server that could not be asked, `problem`
    /// says why.
    LogConsistency {
        domain: String,
        sizes: Vec<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head: Option<keylog::TreeHead>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[serde(with = "serde_with::As::<Vec<Vec<crate::B64>>>")]
        proofs: Vec<Vec<Vec<u8>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<LookupProblem>,
    },
    /// Answer to `ChannelFind` and `ChannelCreate`: `name` is the channel as
    /// stored, `None` if there is none (or, for create, a public channel
    /// has the name already). A create that finds the name on the public
    /// list as an invite-only channel's answers with that name and
    /// `invite_only`, and `created` false.
    /// For a channel on another server that could not be asked,
    /// `problem` says why.
    Channel {
        /// Public lookup only. The signed start and its successors.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rosters: Vec<moderation::SignedRoster>,
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        created: bool,
        /// The name is that of an invite-only channel on the server's
        /// public list: it is joined with an invitation, which
        /// [`RoomRequest::AskToJoin`] asks for, never by its name.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        invite_only: bool,
        /// The channel lives on this server only ([`Reach::Local`]).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        local: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<LookupProblem>,
    },
    /// Answer to [`RoomRequest::ChannelList`]: the public channels of
    /// this server, or of `domain`, and the invite-only channels their
    /// owners listed, by name. `more` says the server has more than
    /// fit ([`MOST_LISTED_CHANNELS`]). For a server that could not be
    /// asked, `problem` says why.
    ChannelList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        channels: Vec<ListedChannel>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        more: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<LookupProblem>,
    },
    /// How `room` stands on its server's public list: sent to everyone
    /// in the room when that changes, and after `Opened` for a channel
    /// that is listed. `listing` is `None` once it is off the list.
    ChannelListed {
        #[debug("<redacted>")]
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listing: Option<Listing>,
    },
    /// Answer to [`RoomRequest::AskToJoin`]. For a channel on a server
    /// that could not be asked, `problem` says why and `result` is
    /// `None`.
    Asked {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<AskResult>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<LookupProblem>,
    },
    /// The requests to join `room` that wait: sent to the channel's
    /// admins and owners in the room after `Opened` if any wait, and
    /// whenever the list changes.
    JoinRequests {
        #[debug("<redacted>")]
        room: String,
        waiting: Vec<JoinRequest>,
    },
    /// The note was left.
    Delivered { to: String },
    /// The room is open. `sub` is this connection's number in it, `others`
    /// those of the room's other connections, and `exists` whether it has a
    /// group yet.
    Opened {
        #[debug("<redacted>")]
        room: String,
        sub: u32,
        exists: bool,
        others: Vec<u32>,
        /// The talk time limit here, in seconds.
        talk_limit: u32,
        /// The highest voice quality the server that hosts the room
        /// allows ([`ServerSettings::voice_quality`]).
        quality: moderation::VoiceQuality,
        /// The shortest voice packets the server that hosts the room
        /// allows, in ms: 10, or 20 or 40 where its Owners hold everyone
        /// to longer packets
        /// ([`ServerSettings::voice_packet_ms`]). An app sends none
        /// shorter.
        packet_ms: moderation::PacketLength,
        /// For a channel: its admins and rules.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<moderation::ChannelState>,
        /// How much of this room's history the server keeps: its own
        /// limits and the conversation's together.
        retention: Retention,
        /// The newest stored item's sequence number, 0 for none: compare
        /// with the last one this device has to know whether to catch up.
        last: u64,
        /// The join ticket this open used, as its maker signed it
        /// ([`JoinNote`]). Also given at every later open to an account
        /// that joined with a ticket: each of its devices shows it when
        /// it comes into the group, and a join that was cut short can
        /// be made again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket: Option<TicketRecord>,
        /// What the account signed to join with that ticket, as the
        /// server kept it: given with `ticket`, and shown with it.
        /// Boxed, so that every other event stays small.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept: Option<Box<JoinAccept>>,
    },
    /// The server that hosts the room changed what it allows there: the
    /// talk time limit, in seconds, the highest voice quality and the
    /// shortest voice packets, as `opened` gives them. Sent to every
    /// connection in the room. A talk already on goes on as it started.
    Limits {
        #[debug("<redacted>")]
        room: String,
        talk_limit: u32,
        quality: moderation::VoiceQuality,
        packet_ms: moderation::PacketLength,
    },
    /// A channel's admins or rules changed.
    ChannelChanged {
        /// The id of the edit this answers. A move has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<binding::Id>,
        #[debug("<redacted>")]
        room: String,
        state: moderation::ChannelState,
        talk_limit: u32,
    },
    /// Rules this connection sent were not newer than the channel's, most
    /// likely because another admin changed them first. Here is what the
    /// channel has now, to make the change again on top of.
    RulesOutdated {
        /// Fresh for each submission and echoed by the server.
        edit: binding::Id,
        #[debug("<redacted>")]
        room: String,
        state: moderation::ChannelState,
        talk_limit: u32,
    },
    /// The channel's rules do not allow this account: it is banned, or its
    /// server is not allowed. Sent instead of `Opened`, or when new rules
    /// rule it out; the room is then closed for this connection.
    Banned {
        #[debug("<redacted>")]
        room: String,
        /// Instead of `Opened`, the channel's signed state, as `Opened`
        /// would have given it: the device need not take the server's
        /// word for the ban, which its staff signed. When new rules rule
        /// the account out, they came just before, in `ChannelChanged`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<moderation::ChannelState>,
    },
    /// The admins of `server` keep this account out of public channels
    /// ([`AdminRequest::Restrict`]): its own server's, for every public
    /// channel, or those of the server that hosts this one, for the
    /// channels there. Sent instead of `Opened`, or when the account is
    /// restricted while it has the room open; the room is then closed
    /// for this connection.
    Restricted {
        #[debug("<redacted>")]
        room: String,
        server: String,
    },
    /// The staff of `server`, which hosts this channel, suspended it
    /// ([`ChannelAction::Suspend`]): nobody opens it until they
    /// lift that. Sent instead of `Opened`, or to everyone in the
    /// channel when it is suspended; the room is then closed for this
    /// connection. Its history and its encrypted group are kept.
    ChannelSuspended {
        #[debug("<redacted>")]
        room: String,
        server: String,
    },
    /// The channel has as many members as the server that hosts it
    /// allows one channel ([`ChannelRules::private_members`],
    /// [`ChannelRules::public_members`], or the channel's own number
    /// from [`AdminRequest::SetChannelMembers`]), and this account is
    /// not one of them. Sent instead of `Opened`. `members` is how many
    /// it has.
    ///
    /// With `from_server`, the channel has room, but not for another
    /// account of the asker's server: the accounts of one other server
    /// hold at most half of a channel's places, so that no one server
    /// can fill a channel. `members` is then how many accounts of that
    /// server the channel has.
    ChannelFull {
        #[debug("<redacted>")]
        room: String,
        members: u32,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        from_server: bool,
    },
    /// The channel is invite-only and this account is not one of its
    /// members: the join ticket it sent with `open`, or the lack of
    /// one, did not let it in. Sent instead of `Opened`.
    TicketRefused {
        #[debug("<redacted>")]
        room: String,
        why: TicketRefusal,
    },
    /// Answer to [`RoomRequest::CreateTicket`]: the ticket whose hash is
    /// `hash` now lets people into `room`, and is listed as `id`.
    TicketCreated {
        #[debug("<redacted>")]
        room: String,
        id: u64,
        #[debug("<redacted>")]
        #[serde(with = "serde_with::As::<crate::B64>")]
        hash: Vec<u8>,
    },
    /// Answer to [`RoomRequest::ListTickets`].
    Tickets {
        #[debug("<redacted>")]
        room: String,
        tickets: Vec<TicketInfo>,
    },
    /// Answer to [`RoomRequest::RevokeTicket`] and
    /// [`RoomRequest::RevokeTickets`]: how many were revoked.
    TicketsRevoked {
        #[debug("<redacted>")]
        room: String,
        count: u32,
    },
    /// Who is in the channel on a guest pass, and until when, and who
    /// joined with a listen-only ticket: after `Opened` when there is
    /// anyone, and to the room whenever it changes. A guest reads its
    /// own end here, and each guest comes with what its device signed
    /// to join ([`GuestInfo::accept`]). `listeners` holds what each
    /// Listener's device signed to join with its listen-only ticket.
    /// The server refuses those accounts the floor and their messages.
    /// A member's device takes nothing from one of them either, as it
    /// takes nothing from a Listener the channel's signed rules list
    /// ([`moderation::Policy::listeners`]): but only on the account's
    /// own signature ([`JoinAccept::holds`]), never on the server's
    /// word, so a server silences nobody.
    Passes {
        #[debug("<redacted>")]
        room: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        guests: Vec<GuestInfo>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        listeners: Vec<JoinAccept>,
    },
    /// This account is a Listener in the channel: its request for the
    /// floor, its message or its nudge was refused.
    ListenOnly {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[debug("<redacted>")]
        press: Option<u32>,
        #[debug("<redacted>")]
        room: String,
    },
    /// Room maintenance, numbered locally. The chosen device acts or
    /// refuses. A commit cannot acknowledge work by supplying an id.
    /// Only the host's signed proposal batch authorizes removals.
    Due {
        #[debug("<redacted>")]
        room: String,
        id: u64,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        carry: bool,
        due: due::Due,
    },
    /// This account's guest pass for the channel ended: its connections
    /// are put out, and it opens the channel again only with a new join
    /// ticket. Also sent instead of `Opened`.
    GuestEnded {
        #[debug("<redacted>")]
        room: String,
    },
    /// A channel admin put this connection out of the room.
    Kicked {
        #[debug("<redacted>")]
        room: String,
    },
    /// Another connection opened the room.
    Joined {
        #[debug("<redacted>")]
        room: String,
        sub: u32,
    },
    /// Another connection left the room.
    Left {
        #[debug("<redacted>")]
        room: String,
        sub: u32,
    },
    /// The room was deleted, or does not exist any more.
    Closed {
        #[debug("<redacted>")]
        room: String,
    },
    /// A note posted in the room by connection `from`.
    Posted {
        #[debug("<redacted>")]
        room: String,
        from: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// You hold the floor; start sending audio.
    TalkGranted {
        #[debug("<redacted>")]
        press: u32,
        #[debug("<redacted>")]
        room: String,
        stream: u32,
    },
    /// The floor is taken; `note` is the talker's.
    Busy {
        #[debug("<redacted>")]
        press: u32,
        #[debug("<redacted>")]
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
    },
    /// Connection `from` started talking.
    TalkStarted {
        #[debug("<redacted>")]
        room: String,
        stream: u32,
        from: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
    },
    /// A talk turn ended. Only a cut may include a reason.
    #[serde(deserialize_with = "voice::decode_end")]
    TalkEnded {
        #[debug("<redacted>")]
        room: String,
        stream: u32,
        #[debug("<redacted>")]
        tail: voice::TalkTail,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// A read receipt ([`RoomRequest::Seen`]), as it is sent, or kept
    /// ([`RoomRequest::SeenGet`]). `at` is when the server took it.
    Seen {
        #[debug("<redacted>")]
        room: String,
        at: i64,
        item: HistoryItem,
    },
    /// Connection `from` nudged the room.
    Nudged {
        #[debug("<redacted>")]
        room: String,
        from: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// A text message, live: `data` is the MLS message. `seq` is 0 when
    /// it was not stored. `kept` is the [`keys::item_hash`] of the
    /// history item the server stored for it, by which a channel's staff
    /// name it to delete it where another server hosts the channel; none
    /// when nothing was stored.
    Message {
        #[debug("<redacted>")]
        room: String,
        seq: u64,
        at: i64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        kept: Option<Vec<u8>>,
    },
    /// Answer to `History`: stored messages, oldest first. `more` says
    /// there are others after the last.
    History {
        #[debug("<redacted>")]
        room: String,
        messages: Vec<StoredMessage>,
        more: bool,
    },
    /// A part of the history bundle a member's device made for this
    /// device ([`RoomRequest::HistoryBundle`]): sent to the account's
    /// connections in the room once the whole set is in, or when one
    /// opens the room, within 7 days. It is given once: a device whose
    /// key it is not ignores it.
    HistoryBundle {
        #[debug("<redacted>")]
        room: String,
        due: u64,
        part: u32,
        parts: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Answer to `Missed`: stored voice turns, oldest first. `more` says
    /// there are others after the last.
    Missed {
        #[debug("<redacted>")]
        room: String,
        turns: Vec<TurnInfo>,
        more: bool,
    },
    /// Answer to `FetchTurn`, in one or more parts ([`turn_parts`]), one
    /// after another: the talk's sealed talk note, the group epoch it was
    /// recorded in, and its sealed frames in order. `from` is the index of
    /// the part's first frame, and `more` says another part follows. Sent
    /// on the connection's reliable stream, never as datagrams.
    Turn {
        #[debug("<redacted>")]
        room: String,
        seq: u64,
        at: i64,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
        from: u32,
        #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
        frames: Vec<Vec<u8>>,
        more: bool,
    },
    /// A voice turn was stored: it is in the room's history now.
    TurnStored {
        #[debug("<redacted>")]
        room: String,
        turn: TurnInfo,
    },
    /// The channel in `room` moved to `new_room`: `version` and
    /// `signature` are an admin's signed word for it
    /// ([`keys::channel_move_message`]), and `data` its [`MoveNote`],
    /// sealed with the room's keys of `epoch`. Sent to the room when it
    /// moves, and after `Opened` to anyone who opens it later.
    Moved {
        #[debug("<redacted>")]
        room: String,
        #[debug("<redacted>")]
        new_room: String,
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Answer to `PrivateChannelCreate`: the invite-only channel is made.
    PrivateChannel {
        #[debug("<redacted>")]
        room: String,
    },
    /// Other servers can reach the channel in `room`
    /// ([`Reach::Federated`]). Sent after `Opened` to an account of the
    /// channel's own server; a channel it is not sent for lives on that
    /// server only. Accounts of other servers are not sent it: every
    /// channel they open is one they can reach.
    ChannelOpen {
        #[debug("<redacted>")]
        room: String,
    },
    /// A copy of a channel's welcome message, sealed with the room's keys
    /// of `epoch`: every copy kept, after `Opened`, and each new one as it
    /// is kept. Several may come for one room.
    Welcome {
        #[debug("<redacted>")]
        room: String,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// A stored message or turn was deleted from the server. Devices stop
    /// offering to fetch it, but keep their own copy unless its sender or
    /// a channel admin also says so in a signed note: the server alone
    /// cannot delete what a device kept.
    Removed {
        #[debug("<redacted>")]
        room: String,
        seq: u64,
    },
    /// How much of the room's history is kept changed: the conversation's
    /// setting, or the server's.
    RetentionChanged {
        #[debug("<redacted>")]
        room: String,
        retention: Retention,
    },
    /// The server that hosts the room, `hub`, cannot be reached, or does
    /// not talk to this one (`problem`): the room is not open. Nothing
    /// can be sent there, and nothing from there arrives, until
    /// [`RoomEvent::Reachable`].
    Unreachable {
        #[debug("<redacted>")]
        room: String,
        hub: String,
        problem: LookupProblem,
    },
    /// The server that hosts the room answers again: open the room again,
    /// with a new proof.
    Reachable {
        #[debug("<redacted>")]
        room: String,
    },
    /// Messages in the room between `from` and `to` (seconds since 1970)
    /// may be missing: the server that hosts it, `hub`, could not reach
    /// this one for too long and stopped keeping them for it. Sent when
    /// it is found out, and again each time the room is opened while the
    /// history of that time is still kept.
    Gap {
        #[debug("<redacted>")]
        room: String,
        hub: String,
        from: i64,
        to: i64,
    },
    /// A request was refused. `room` and `request` (its `type`, such as
    /// `move_channel`) say which one, where the request named a room, so
    /// a device can tell its own background requests from what the user
    /// asked for.
    #[serde(deserialize_with = "voice::decode_error")]
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<binding::Id>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[debug("<redacted>")]
        press: Option<u32>,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[debug("<redacted>")]
        room: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<String>,
    },
}

/// Bytes as base64url without padding, in JSON; padding is accepted when
/// reading. Use as `#[serde(with = "serde_with::As::<B64>")]`, with
/// `Option<B64>` or `Vec<B64>` for optional bytes and lists.
pub type B64 =
    serde_with::base64::Base64<serde_with::base64::UrlSafe, serde_with::formats::Unpadded>;

/// base64url, written without padding, read with or without.
const BASE64URL: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    base64::engine::GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

/// Encodes bytes as base64url without padding.
pub fn to_b64(bytes: &[u8]) -> String {
    use base64::Engine;
    BASE64URL.encode(bytes)
}

/// Decodes base64url, with or without padding.
pub fn from_b64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    BASE64URL.decode(text).ok()
}

/// An account's address as identities spell it: lower case.
pub fn address_key(name: &str, domain: &str) -> String {
    format!("{}@{}", user_key(name), domain.trim().to_ascii_lowercase())
}

/// The form a whole address, `name@domain`, is kept and compared in:
/// [`address_key`] of its two parts. One without a domain has an empty
/// one.
pub fn account_key(address: &str) -> String {
    let (name, domain) = split_address(address);
    address_key(name, domain.unwrap_or(""))
}

/// Whether two addresses are the same account: names compare as
/// [`user_key`] does (any letter case, not just ASCII), domains ignoring
/// ASCII case.
pub fn same_address(a: &str, b: &str) -> bool {
    account_key(a) == account_key(b)
}

/// Whether a device id is acceptable: 8 to 64 letters, digits, `-` or `_`.
pub fn valid_key_device(id: &str) -> bool {
    url_safe_of_length(id, 8..=64)
}

/// Whether `text` is `len` letters, digits, `-` or `_` (the base64url
/// alphabet).
fn url_safe_of_length(text: &str, len: std::ops::RangeInclusive<usize>) -> bool {
    len.contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Who may create an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    /// Only admins make accounts, from the server's command line.
    #[default]
    Closed,
    /// Anyone may ask; an admin approves each request.
    Approval,
    /// Anyone may sign up and use the account at once.
    Open,
}

impl SignupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SignupMode::Closed => "closed",
            SignupMode::Approval => "approval",
            SignupMode::Open => "open",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "closed" => Some(SignupMode::Closed),
            "approval" => Some(SignupMode::Approval),
            "open" => Some(SignupMode::Open),
            _ => None,
        }
    }
}

/// Server administration requests. Each is answered with `AdminState`
/// (`PublicChannels` with `ServerChannels`, `CaseDetail` with one case) or an `Error`. Each role may ask what
/// it and the roles below it may ([`AdminRequest::needs`]): moderators
/// handle reports and channels, admins accounts and announcements, owners
/// the server itself and its staff. Server staff never act as a channel's
/// staff: what a channel says, and its rules, stay its own.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AdminRequest {
    /// Just send the current state.
    State,
    /// Change some of the server's settings ([`ServerSettings`]); what
    /// the change leaves out stays. Owners only.
    SetSettings {
        change: SettingsChange,
    },
    /// Make an account a moderator or an admin of the server, or take its
    /// role (`None`). Owners only; owners themselves are made on the
    /// server, never from the apps, and no owner's role is changed here.
    SetRole {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ServerRole>,
    },
    /// Let a waiting sign-up in.
    Approve {
        name: String,
    },
    /// Turn a waiting sign-up away; the request is deleted.
    Reject {
        name: String,
    },
    /// Mark an account that asked as a bot ([`ClientMessage::BotRequest`]).
    ApproveBot {
        name: String,
    },
    /// Turn down an account's request to be a bot, or take its mark away.
    RejectBot {
        name: String,
    },
    /// Stop an account from logging in, and end its sessions.
    Disable {
        name: String,
    },
    Enable {
        name: String,
    },
    /// Check rank and prepare an operation for one current account.
    ReviewClosure {
        name: String,
        operation: binding::Id,
    },
    /// Separate, irreversible action after review. Echo the exact
    /// subject from this login. A reused name cannot retarget it.
    FinalClosure {
        name: String,
        subject: record::Digest,
        operation: binding::Id,
        confirmed: bool,
    },
    /// Send an announcement to every user ([`ServerMessage::Announcement`]).
    Announce {
        text: String,
    },
    /// Set the message of the day, or clear it with `None`.
    SetMotd {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        motd: Option<String>,
    },
    /// Restart the server in `seconds` (at least ten, at most
    /// [`MAX_RESTART_PLAN_SECONDS`]), telling everyone now and as it comes
    /// closer ([`ServerMessage::RestartPlanned`]). Replaces a restart
    /// already planned. Owners only.
    PlanRestart {
        seconds: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Call off the planned restart. Owners only.
    CancelRestart,
    /// Only hosted public channels, including those omitted from discovery.
    PublicChannels,
    /// Read one case. The case id alone conveys no authority.
    CaseDetail {
        id: String,
    },
    /// Change a public channel at the revision the actor saw.
    PublicChannelAction {
        reference: PublicChannelRef,
        revision: u64,
        operation: String,
        change: ChannelAction,
    },
    /// A private channel can be acted on only through a verified case.
    ReportChannelAction {
        id: String,
        revision: u64,
        operation: String,
        change: ChannelAction,
    },
    /// Resolve a former public name from the verified deletion.
    BlockName {
        deletion: binding::Id,
        operation: binding::Id,
    },
    UnblockName {
        block: binding::Id,
        operation: binding::Id,
    },
    /// A report was dealt with: say what came of it. Its reporter is
    /// told once that the admins looked at it, and never what they
    /// did. What it held is kept for a while and then deleted.
    ResolveReport {
        id: String,
        outcome: ReportOutcome,
    },
    /// Delete a report and what the server remembers of it, at once.
    DeleteReport {
        id: String,
    },
    /// Pass a report on to the staff of the server the person or
    /// channel it is about is on or, if that is this one, of the server
    /// that hosts the conversation it happened in. Only an open report
    /// whose reporter allowed it ([`Report::forward`]), and only once.
    /// It goes as a [`federation::ForwardedReport`], made by
    /// [`Report::to_forward`].
    ForwardReport {
        id: String,
    },
    /// Send one account a warning from the server's admins
    /// ([`ServerMessage::Warning`]): at most [`MAX_WARNING_CHARS`]
    /// characters, written by the staff member. Only an account of this
    /// server. `report` names the report it answers, if one.
    Warn {
        name: String,
        #[debug("<redacted>")]
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<String>,
    },
    /// Suspend an account of this server for `seconds` from now
    /// ([`MIN_SUSPEND_SECONDS`] to [`MAX_SUSPEND_SECONDS`]): it cannot
    /// log in until then, and its sessions end at once
    /// ([`ServerMessage::Suspended`]). The suspension lifts by itself.
    /// `reason` is told to the person: at most [`MAX_REASON_CHARS`]
    /// characters, or empty. Suspending a suspended account sets the new
    /// time and reason.
    Suspend {
        name: String,
        seconds: u64,
        #[debug("<redacted>")]
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<String>,
    },
    /// End an account's suspension early.
    Unsuspend {
        name: String,
    },
    /// Keep an account out of public channels: the server opens none for
    /// it, puts it out of those it has open
    /// ([`RoomEvent::Restricted`]), and lets it create none. Contacts and
    /// invite-only channels are untouched. `name` is an account of this
    /// server, kept out of every public channel wherever it is hosted,
    /// or the full address of an account on another server, kept out of
    /// the public channels this server hosts. The account's devices
    /// stay in a channel's encrypted group until one of the channel's
    /// staff bans it.
    Restrict {
        name: String,
        #[debug("<redacted>")]
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<String>,
    },
    /// Let an account into public channels again.
    Unrestrict {
        name: String,
    },
    /// Make one of this server's accounts local to it (`local`), or let
    /// it reach other servers again ([`ServerMessage::LocalAccount`]).
    /// Set this way, the person cannot change it themself.
    SetLocalAccount {
        name: String,
        local: bool,
    },
    /// Take a pairing ticket ([`federation::PairingTicket`]) the owner's
    /// device made: `hash` is the ticket's hash, which is all the server
    /// keeps, and `expires_in` how long it lasts in seconds, at most
    /// [`federation::MOST_PAIR_TICKET_SECONDS`], or
    /// [`federation::PAIR_TICKET_SECONDS`] if none. The ticket pairs
    /// one other server with this one, once: each goes on the other's
    /// allow list. Owners only. Answered with
    /// [`ServerMessage::PairTicketCreated`], or an `Error` when
    /// federation is off.
    PairTicket {
        #[debug("<redacted>")]
        #[serde(with = "serde_with::As::<B64>")]
        hash: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<u32>,
    },
    /// Give one account of this server its own number of invite-only
    /// channels it may have made and still have, in place of
    /// [`ChannelRules::private_per_account`]: `most` of 0 is no limit,
    /// and none goes back to the server's number.
    SetPrivateChannels {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        most: Option<u32>,
    },
    /// Override the public channel limit. None restores the server default.
    SetChannelMembers {
        reference: PublicChannelRef,
        revision: u64,
        operation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        most: Option<u32>,
    },
}

/// Random binding to one public channel. The host checks scope and revision again on write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicChannelRef(#[serde(with = "serde_with::As::<B64>")] pub [u8; 16]);

/// A block identifies a verified former public name. The operation
/// releasing it names the block, never an active room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameBlock {
    pub block: binding::Id,
    pub name: String,
}

/// One opaque reference to a suspension in this view. A reference
/// issued for a case cannot be used for a different case or public view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suspension {
    pub hold: binding::Id,
    pub inherited: bool,
    pub until: Option<i64>,
}

/// The host derives this from the current verified target, never the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaffView<'a> {
    Public(&'a [Suspension]),
    PrivateCase(&'a [Suspension]),
    EvidenceOnly,
}

/// The channel decisions available to staff. Scope still needs checking
/// against the actor, destination, current binding and revision on write.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelAction {
    Delist {
        suppressed: bool,
    },
    LockJoins {
        locked: bool,
    },
    Suspend {
        #[debug("<redacted>")]
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
    },
    Lift {
        hold: binding::Id,
    },
    Delete {
        confirmed: bool,
    },
}

impl ChannelAction {
    pub fn permitted_in(&self, view: StaffView<'_>) -> bool {
        let holds = match view {
            StaffView::EvidenceOnly => return false,
            StaffView::Public(holds) | StaffView::PrivateCase(holds) => holds,
        };
        match self {
            Self::Delist { .. } | Self::LockJoins { .. } => matches!(view, StaffView::Public(_)),
            Self::Suspend { reason } => {
                reason.chars().count() <= MAX_REASON_CHARS && text::plain(reason) == *reason
            }
            Self::Lift { hold } => holds.iter().any(|h| h.hold == *hold),
            Self::Delete { confirmed } => *confirmed,
        }
    }
}

/// A place on the server's staff, from least to most. Each role may do
/// what the roles below it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerRole {
    /// Reports, authorized channel actions and account warnings.
    Moderator,
    /// That, and accounts (sign-ups, bots, suspending, disabling), blocking channel
    /// names, announcements and the message of the day.
    Admin,
    /// Everything: the server's settings, its staff, and restarts.
    Owner,
}

impl ServerRole {
    pub const ALL: [ServerRole; 3] = [ServerRole::Moderator, ServerRole::Admin, ServerRole::Owner];

    pub fn name(self) -> &'static str {
        match self {
            ServerRole::Moderator => "moderator",
            ServerRole::Admin => "admin",
            ServerRole::Owner => "owner",
        }
    }

    pub fn named(word: &str) -> Option<ServerRole> {
        let word = word.trim();
        Self::ALL
            .into_iter()
            .find(|r| r.name().eq_ignore_ascii_case(word))
    }
}

/// A hosted public channel as server staff see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerChannel {
    pub reference: PublicChannelRef,
    pub revision: u64,
    pub name: String,
    /// Unix time it was made.
    pub created_at: i64,
    /// Its owners, from its newest roster.
    pub owners: Vec<String>,
    /// Accounts that opened it in the last [`ACTIVE_MEMBER_DAYS`] days.
    pub members: u32,
    /// The channel's own number of members it may have, where the
    /// server's admins gave it one ([`AdminRequest::SetChannelMembers`]);
    /// 0 is no limit. None follows the server's number for its kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_most: Option<u32>,
    /// Connections in it now, not counting anyone invisible.
    pub online: u32,
    pub suspensions: Vec<Suspension>,
    pub joins_locked: bool,
    pub delisted: bool,
}

/// Days an account that opened a channel counts as one of its members,
/// for [`ChannelRules::private_members`] and
/// [`ChannelRules::public_members`].
pub const ACTIVE_MEMBER_DAYS: u32 = 30;

/// Who may create private channels or list them in the directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelMakers {
    #[default]
    Everyone,
    /// The server's moderators, admins and owners.
    Staff,
    /// The server's admins and owners, and not its moderators.
    Admins,
    Nobody,
}

impl ChannelMakers {
    pub const ALL: [ChannelMakers; 4] = [
        ChannelMakers::Everyone,
        ChannelMakers::Staff,
        ChannelMakers::Admins,
        ChannelMakers::Nobody,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ChannelMakers::Everyone => "everyone",
            ChannelMakers::Staff => "staff",
            ChannelMakers::Admins => "admins",
            ChannelMakers::Nobody => "nobody",
        }
    }

    pub fn named(word: &str) -> Option<ChannelMakers> {
        let word = word.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.name().eq_ignore_ascii_case(word))
    }

    /// Whether an account with `role` may.
    pub fn allow(self, role: Option<ServerRole>) -> bool {
        match self {
            ChannelMakers::Everyone => true,
            ChannelMakers::Staff => role.is_some(),
            ChannelMakers::Admins => {
                matches!(role, Some(ServerRole::Admin | ServerRole::Owner))
            }
            ChannelMakers::Nobody => false,
        }
    }
}

/// How many channels of one kind an account has made on its server and
/// still has, beside how many it may have ([`ServerMessage::ChannelLimits`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPool {
    /// Whether this account may make channels of this kind at all
    /// ([`ChannelRules::public`], [`ChannelRules::private`]).
    pub allowed: bool,
    /// Those it made and that still exist.
    pub used: u32,
    /// The most it may have; 0 for no limit, as for the server's staff.
    pub most: u32,
}

/// The invite-only channels one account may have made and still have,
/// unless the owners set another number.
pub const PRIVATE_CHANNELS_PER_ACCOUNT: u32 = 25;

/// Most members of one invite-only channel, as a server starts.
pub const PRIVATE_CHANNEL_MEMBERS: u32 = 100;

/// Most members of one public channel, as a server starts.
pub const PUBLIC_CHANNEL_MEMBERS: u32 = 1000;

/// The server's rules for channels, set by its owners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRules {
    /// Permission to list a private channel in the public directory.
    /// Public creation always requires a server Admin or Owner.
    pub public: ChannelMakers,
    pub private: ChannelMakers,
    /// Most invite-only channels one account may have made and still
    /// have; 0 for no limit. Counted apart from the public ones. Server
    /// staff are not limited, and the server's admins can give one
    /// account another number.
    pub private_per_account: u32,
    /// Most members of one invite-only channel
    /// ([`ServerChannel::members`]); 0 for no limit. The server's admins
    /// can give one channel another number.
    pub private_members: u32,
    /// Most members of one public channel; 0 for no limit.
    pub public_members: u32,
    /// Public channels everyone joins once ([`ServerMessage::Welcome`]).
    /// None unless the owners name some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_join: Vec<String>,
}

impl ChannelRules {
    pub fn can_create_public(role: Option<ServerRole>) -> bool {
        ChannelMakers::Admins.allow(role)
    }

    fn private_pool() -> u32 {
        PRIVATE_CHANNELS_PER_ACCOUNT
    }

    fn private_cap() -> u32 {
        PRIVATE_CHANNEL_MEMBERS
    }

    fn public_cap() -> u32 {
        PUBLIC_CHANNEL_MEMBERS
    }

    /// Most members of one channel of a kind, unless the channel has its
    /// own number; 0 for no limit.
    pub fn members(&self, private: bool) -> u32 {
        if private {
            self.private_members
        } else {
            self.public_members
        }
    }
}

impl Default for ChannelRules {
    fn default() -> Self {
        ChannelRules {
            public: ChannelMakers::Staff,
            private: ChannelMakers::default(),
            private_per_account: Self::private_pool(),
            private_members: Self::private_cap(),
            public_members: Self::public_cap(),
            auto_join: Vec::new(),
        }
    }
}

/// Most channels a server may have everyone join.
pub const MAX_AUTO_JOIN: usize = 20;

/// Most channels per account or members per channel a server may set.
pub const MOST_CHANNEL_LIMIT: u32 = 100_000;

impl AdminRequest {
    /// The least role that may ask this.
    pub fn needs(&self) -> ServerRole {
        match self {
            AdminRequest::SetSettings { .. }
            | AdminRequest::PairTicket { .. }
            | AdminRequest::SetRole { .. }
            | AdminRequest::PlanRestart { .. }
            | AdminRequest::CancelRestart => ServerRole::Owner,
            AdminRequest::Approve { .. }
            | AdminRequest::Reject { .. }
            | AdminRequest::ApproveBot { .. }
            | AdminRequest::RejectBot { .. }
            | AdminRequest::ReviewClosure { .. }
            | AdminRequest::FinalClosure { .. }
            | AdminRequest::Disable { .. }
            | AdminRequest::Enable { .. }
            | AdminRequest::Suspend { .. }
            | AdminRequest::Unsuspend { .. }
            | AdminRequest::Announce { .. }
            | AdminRequest::SetMotd { .. }
            | AdminRequest::BlockName { .. }
            | AdminRequest::UnblockName { .. }
            | AdminRequest::SetPrivateChannels { .. }
            | AdminRequest::SetLocalAccount { .. }
            | AdminRequest::SetChannelMembers { .. } => ServerRole::Admin,
            AdminRequest::State
            | AdminRequest::PublicChannels
            | AdminRequest::CaseDetail { .. }
            | AdminRequest::PublicChannelAction { .. }
            | AdminRequest::ReportChannelAction { .. }
            | AdminRequest::ResolveReport { .. }
            | AdminRequest::DeleteReport { .. }
            | AdminRequest::ForwardReport { .. }
            | AdminRequest::Warn { .. }
            | AdminRequest::Restrict { .. }
            | AdminRequest::Unrestrict { .. } => ServerRole::Moderator,
        }
    }
}

/// The public voice limits of the home server. A conversation hosted
/// elsewhere follows the limits from that host's room events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceLimits {
    pub talk_seconds: u32,
    pub voice_quality: moderation::VoiceQuality,
    pub voice_packet_ms: moderation::PacketLength,
}

/// What a server's owners set from the apps, kept in its database. The
/// config file gives the first values. What could break the server or
/// expose it (its domain, addresses, certificates, storage, limits,
/// logging, push) is set only in the config file, on the server itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSettings {
    /// What everyone sees it called, if anything ([`server_name`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A sentence or two about the server, shown under its name on its
    /// web pages and in the apps before signing up
    /// ([`about::description`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The color of links and buttons on the server's web pages in their
    /// light theme, as `#rrggbb`. The server refuses one without enough
    /// contrast with the light background.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    /// The same for the dark theme, against the dark background.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_dark: Option<String>,
    /// Who may create an account.
    pub signups: SignupMode,
    /// The talk time limit for the whole server, in seconds, from 1 to
    /// [`MOST_TALK_SECONDS`]. Channels may set shorter ones.
    pub talk_seconds: u32,
    /// The highest voice quality anyone talks at in a conversation this
    /// server hosts. A channel's staff choose within it
    /// ([`moderation::Policy::quality`]), and each person within what
    /// the channel allows. The server tells a device with `opened` and
    /// `limits`, and holds every talk to the sound the quality sends
    /// ([`moderation::VoiceQuality::most_sound_a_second`]).
    pub voice_quality: moderation::VoiceQuality,
    /// The shortest voice packets anyone sends in a conversation this
    /// server hosts, in ms: 10, or 20 or 40 for fewer packets, each
    /// heard later ([`moderation::PacketLength`]). The server
    /// tells a device with `opened` and `limits`, and counts packets
    /// by it ([`moderation::VoiceQuality::most_packets_a_second`]).
    pub voice_packet_ms: moderation::PacketLength,
    /// The most history kept for those who were away. Lowering it
    /// deletes what is past the new limit at the next sweep.
    pub history: Retention,
    /// Who may make server invitations, and for how long.
    pub invites: InviteRules,
    /// Days an announcement waits for those not logged in, 1 to 365.
    pub announcement_days: u32,
    /// Who makes channels, how many, how big, and which everyone joins.
    pub channels: ChannelRules,
    /// Hours between refreshes of the keys of a room where something was
    /// said, from [`due::LEAST_REFRESH_HOURS`] to
    /// [`due::MOST_REFRESH_HOURS`] ([`due::Due::Refresh`]).
    pub refresh_hours: u32,
    /// Days a device may be idle in a room's group before it is taken
    /// out, from [`due::LEAST_IDLE_DAYS`] to [`due::MOST_IDLE_DAYS`]
    /// ([`proposed::Idle`]).
    pub idle_days: u32,
}

/// Server invitations: codes that let someone sign up from the apps even
/// when sign-ups are closed or need approval. Admins may always make them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRules {
    /// Every account may invite, one person per invitation.
    pub members: bool,
    /// Days an invitation lasts unless its maker says otherwise, and the
    /// most a member's may; 1 to [`MAX_INVITE_DAYS`].
    pub days: u32,
    /// Invitations one member may have waiting at once, at most 1000.
    pub per_member: u32,
}

/// Most days of text history a server may keep: ten years.
pub const MOST_TEXT_DAYS: u32 = 3650;
/// Most hours of voice history: a year.
pub const MOST_VOICE_HOURS: u32 = 8760;
/// Most text messages kept per conversation.
pub const MOST_TEXT_COUNT: u32 = 1_000_000;
/// Most voice messages kept per conversation.
pub const MOST_VOICE_COUNT: u32 = 100_000;

impl ServerSettings {
    pub fn voice_limits(&self) -> VoiceLimits {
        VoiceLimits {
            talk_seconds: self.talk_seconds,
            voice_quality: self.voice_quality,
            voice_packet_ms: self.voice_packet_ms,
        }
    }

    /// Whether every value is within its bounds; if not, which is not.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=MOST_TALK_SECONDS as u32).contains(&self.talk_seconds) {
            return Err(format!(
                "the talk time limit can be from 1 second to {}",
                duration_words(MOST_TALK_SECONDS as u32)
            ));
        }
        let h = &self.history;
        if h.text_days > MOST_TEXT_DAYS
            || h.voice_hours > MOST_VOICE_HOURS
            || h.text_count > MOST_TEXT_COUNT
            || h.voice_count > MOST_VOICE_COUNT
        {
            return Err(format!(
                "history can be kept at most {MOST_TEXT_DAYS} days and {MOST_TEXT_COUNT} messages a conversation for text, {MOST_VOICE_HOURS} hours and {MOST_VOICE_COUNT} voice messages a conversation for voice"
            ));
        }
        if !(1..=MAX_INVITE_DAYS).contains(&self.invites.days) {
            return Err(format!(
                "an invite can last from 1 to {MAX_INVITE_DAYS} days"
            ));
        }
        if self.invites.per_member > 1000 {
            return Err("a member can have at most 1000 unused invites".into());
        }
        if !(1..=365).contains(&self.announcement_days) {
            return Err("announcements can be kept from 1 to 365 days".into());
        }
        if !(due::LEAST_REFRESH_HOURS..=due::MOST_REFRESH_HOURS).contains(&self.refresh_hours) {
            return Err(format!(
                "keys can be refreshed every {} to {} hours",
                due::LEAST_REFRESH_HOURS,
                due::MOST_REFRESH_HOURS
            ));
        }
        if !(due::LEAST_IDLE_DAYS..=due::MOST_IDLE_DAYS).contains(&self.idle_days) {
            return Err(format!(
                "an idle device can be taken out after {} to {} days",
                due::LEAST_IDLE_DAYS,
                due::MOST_IDLE_DAYS
            ));
        }
        if let Some(name) = &self.name
            && server_name(name)? != Some(name.clone())
        {
            return Err("a server's name is one line, trimmed".into());
        }
        if let Some(d) = &self.description
            && about::description(d)?.as_ref() != Some(d)
        {
            return Err("a server's description is one paragraph, trimmed".into());
        }
        for color in [&self.accent, &self.accent_dark].into_iter().flatten() {
            if !is_hex_color(color) {
                return Err(format!(
                    "{color} is not a color written as #rrggbb, such as #1d4ed8"
                ));
            }
        }
        let c = &self.channels;
        if [c.private_per_account, c.private_members, c.public_members]
            .iter()
            .any(|limit| *limit > MOST_CHANNEL_LIMIT)
        {
            return Err(format!(
                "channel limits can be at most {MOST_CHANNEL_LIMIT}, or 0 for none"
            ));
        }
        if c.auto_join.len() > MAX_AUTO_JOIN {
            return Err(format!(
                "at most {MAX_AUTO_JOIN} channels can be joined by everyone"
            ));
        }
        for name in &c.auto_join {
            validate_channel_name(name).map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(())
    }

    /// These settings with `change` made, if the result is within bounds.
    pub fn changed(&self, change: &SettingsChange) -> Result<ServerSettings, String> {
        let mut next = self.clone();
        if let Some(name) = &change.name {
            next.name = server_name(name)?;
        }
        if let Some(d) = &change.description {
            next.description = about::description(d)?;
        }
        if let Some(c) = &change.accent {
            next.accent = (!c.trim().is_empty()).then(|| c.trim().to_ascii_lowercase());
        }
        if let Some(c) = &change.accent_dark {
            next.accent_dark = (!c.trim().is_empty()).then(|| c.trim().to_ascii_lowercase());
        }
        if let Some(v) = change.signups {
            next.signups = v;
        }
        if let Some(v) = change.talk_seconds {
            next.talk_seconds = v;
        }
        if let Some(v) = change.voice_quality {
            next.voice_quality = v;
        }
        if let Some(v) = change.voice_packet_ms {
            next.voice_packet_ms = v;
        }
        let h = &mut next.history;
        for (to, v) in [
            (&mut h.text_days, change.text_days),
            (&mut h.text_count, change.text_count),
            (&mut h.voice_hours, change.voice_hours),
            (&mut h.voice_count, change.voice_count),
        ] {
            if let Some(v) = v {
                *to = v;
            }
        }
        if let Some(v) = change.members_invite {
            next.invites.members = v;
        }
        if let Some(v) = change.invite_days {
            next.invites.days = v;
        }
        if let Some(v) = change.invites_per_member {
            next.invites.per_member = v;
        }
        if let Some(v) = change.announcement_days {
            next.announcement_days = v;
        }
        if let Some(v) = change.refresh_hours {
            next.refresh_hours = v;
        }
        if let Some(v) = change.idle_days {
            next.idle_days = v;
        }
        let c = &mut next.channels;
        if let Some(v) = change.public_channels {
            c.public = v;
        }
        if let Some(v) = change.private_channels {
            c.private = v;
        }
        if let Some(v) = change.private_channels_per_account {
            c.private_per_account = v;
        }
        if let Some(v) = change.private_members_per_channel {
            c.private_members = v;
        }
        if let Some(v) = change.public_members_per_channel {
            c.public_members = v;
        }
        if let Some(v) = &change.auto_join {
            c.auto_join = v.clone();
        }
        next.check()?;
        Ok(next)
    }
}

/// Some of [`ServerSettings`]: what is left out stays as it is. An empty
/// `name`, `description`, `accent` or `accent_dark` takes it away.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `#rrggbb`. The server turns a color in any other CSS form, such as
    /// a name, into this one, and checks its contrast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_dark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signups: Option<SignupMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub talk_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_quality: Option<moderation::VoiceQuality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_packet_ms: Option<moderation::PacketLength>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_invite: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invites_per_member: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announcement_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_channels: Option<ChannelMakers>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_channels: Option<ChannelMakers>,
    /// Most invite-only channels one account may have; 0 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_channels_per_account: Option<u32>,
    /// Most members of one invite-only channel; 0 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_members_per_channel: Option<u32>,
    /// Most members of one public channel; 0 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_members_per_channel: Option<u32>,
    /// The whole list, replacing the one before; empty for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_join: Option<Vec<String>>,
}

impl SettingsChange {
    /// Whether it changes any of the history kept.
    pub fn history(&self) -> bool {
        self.text_days.is_some()
            || self.text_count.is_some()
            || self.voice_hours.is_some()
            || self.voice_count.is_some()
    }

    /// Whether it changes any of the channel rules.
    pub fn channels(&self) -> bool {
        self.public_channels.is_some()
            || self.private_channels.is_some()
            || self.private_channels_per_account.is_some()
            || self.private_members_per_channel.is_some()
            || self.public_members_per_channel.is_some()
            || self.auto_join.is_some()
    }

    /// Whether it changes any of the invitation rules.
    pub fn invites(&self) -> bool {
        self.members_invite.is_some()
            || self.invite_days.is_some()
            || self.invites_per_member.is_some()
    }
}

/// A sign-up waiting for approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSignup {
    pub verified_at: Option<i64>,
    pub name: String,
    /// What the person wrote to the admins, if anything.
    pub note: String,
    /// Unix time of the request.
    pub requested_at: i64,
}

/// An account as admins see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    pub name: String,
    /// Its place on the server's staff, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ServerRole>,
    pub disabled: bool,
    /// Marked as a bot.
    pub bot: bool,
    /// Suspended until this Unix time, if it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_until: Option<i64>,
    /// Kept out of public channels.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restricted: bool,
    /// Local to this server ([`ServerMessage::LocalAccount`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
    /// The server's admins made it local: the person cannot change it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_locked: bool,
}

/// An account's request to be marked as a bot, waiting for an admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBot {
    pub name: String,
    /// What the bot does and who runs it, as the request said.
    pub about: String,
    /// Unix time of the request.
    pub requested_at: i64,
}

/// Longest description a bot request may carry, in characters.
pub const MAX_BOT_ABOUT: usize = 500;

/// A device that stays logged in to the account, in
/// [`ServerMessage::DeviceList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// What to forget it by ([`ClientMessage::ForgetDevice`]).
    pub id: i64,
    /// The name it gave when it logged in, such as "Kim's laptop".
    pub name: String,
    /// When it logged in, in seconds since 1970.
    pub created_at: i64,
    /// When it last logged in again, if it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// The device this list was asked from.
    pub this_device: bool,
    /// Its encryption device id, as on the account's signed device list
    /// ([`keys::DeviceList`]), once it has one: the apps name a new device
    /// on that list by the login it belongs to. The server's word, so only
    /// a label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_device: Option<String>,
}

/// Most people one server invitation lets in.
pub const MAX_INVITE_USES: u32 = 1000;
/// Longest a server invitation lasts, in days.
pub const MAX_INVITE_DAYS: u32 = 365;

/// Server invitations: codes that let someone sign up even when sign-ups
/// are closed or need approval. Admins may always make them; other people
/// only if the server allows it, and then for one person each. Answered
/// with `InviteCreated` or `Invites`, or an `Error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InviteRequest {
    /// Make one, for `uses` people (1 if not given; only admins may give
    /// more), lasting `days` (the server's default if not given).
    Create {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uses: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        days: Option<u32>,
    },
    /// List the invitations still usable: one's own, or for an admin, all.
    List,
    /// Withdraw one, by its id: one's own, or for an admin, any.
    Revoke { id: i64 },
}

/// A server invitation, as listed. Its code is not kept, so not shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteInfo {
    pub id: i64,
    /// How many more people it lets in.
    pub uses_left: u32,
    /// How many it has let in.
    pub used: u32,
    /// When it was made and when it stops working, in seconds since 1970.
    pub created_at: i64,
    pub expires_at: i64,
    /// Who made it; `None` for the server's command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// Whether text is shaped like an invitation code: 16 to 64 base64url
/// characters. Whether it is a valid one only the server can tell.
pub fn valid_invite_code(code: &str) -> bool {
    url_safe_of_length(code, 16..=64)
}

/// A link that opens an app's sign-up with a server invitation: the
/// server's domain, where to connect if not found from the domain, and the
/// code. Written `hermod://invite?domain=DOMAIN&server=URL&code=CODE`,
/// like the account page's `hermod://login?...` links.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteLink {
    pub domain: String,
    /// The WebSocket URL (`wss://...`), when the server does not live at
    /// its domain's discovery document.
    pub server: Option<String>,
    pub code: String,
}

impl std::fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteLink")
            .field("domain", &self.domain)
            .field("server", &self.server)
            .field("code", &Redacted)
            .finish()
    }
}

impl std::fmt::Display for InviteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut url = url::Url::parse("hermod://invite").expect("a valid URL");
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("domain", &self.domain);
            if let Some(server) = &self.server {
                query.append_pair("server", server);
            }
            query.append_pair("code", &self.code);
        }
        f.write_str(url.as_str())
    }
}

impl std::str::FromStr for InviteLink {
    type Err = String;

    fn from_str(s: &str) -> Result<InviteLink, String> {
        let bad = || "That is not a Hermod invitation link.".to_string();
        let url = links::read(s).ok_or_else(bad)?;
        if url.scheme() != "hermod" || url.host_str() != Some("invite") {
            return Err(bad());
        }
        let get = |key: &str| {
            url.query_pairs()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.trim().to_string())
        };
        let domain = validate_domain(&get("domain").ok_or_else(bad)?).map_err(|_| bad())?;
        let server = get("server").filter(|s| !s.is_empty());
        if server
            .as_deref()
            .is_some_and(|s| !s.starts_with("wss://") && !s.starts_with("ws://"))
        {
            return Err(bad());
        }
        let code = get("code").ok_or_else(bad)?;
        if !valid_invite_code(&code) {
            return Err(bad());
        }
        Ok(InviteLink {
            domain,
            server,
            code,
        })
    }
}

impl ClientMessage {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("client message always serializes")
    }

    pub fn from_json(text: &str) -> Result<Self, ProtoError> {
        Ok(serde_json::from_str(text)?)
    }
}

impl ServerMessage {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("server message always serializes")
    }

    pub fn from_json(text: &str) -> Result<Self, ProtoError> {
        Ok(serde_json::from_str(text)?)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("bad JSON: {0}")]
    Json(String),
    #[error("audio message too short")]
    Truncated,
    #[error("unknown audio message kind {0:#04x}")]
    UnknownKind(u8),
    #[error("audio payload is {0} bytes, limit is {MAX_AUDIO_PAYLOAD}")]
    PayloadTooLarge(usize),
}

impl From<serde_json::Error> for ProtoError {
    fn from(e: serde_json::Error) -> Self {
        ProtoError::Json(e.to_string())
    }
}

const KIND_AUDIO_UP: u8 = 0x03;
const KIND_AUDIO_DOWN: u8 = 0x02;

/// One audio frame from the talker to the server.
///
/// Layout: `[0x03][stream: u32 BE][seq: u32 BE][payload]`.
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
#[debug("AudioUp")]
pub struct AudioUp {
    /// The number granted on this connection, local to this hop.
    pub stream: u32,
    /// Frame number within the talk turn, starting at 0. Not
    /// authenticated; see [`AudioDown::seq`].
    pub seq: u32,
    pub payload: Vec<u8>,
}

/// One audio frame from the server to a listener.
///
/// Layout: `[0x02][stream: u32 BE][seq: u32 BE][payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioDown {
    pub stream: u32,
    /// The server's frame number. Not authenticated: the server, or anyone
    /// on the way, can change it. Order frames and find gaps by the sealed
    /// frame's own counter instead (`hermod_e2ee::Opened::counter`).
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl AudioUp {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.payload.len());
        out.push(KIND_AUDIO_UP);
        out.extend_from_slice(&self.stream.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let (&kind, rest) = bytes.split_first().ok_or(ProtoError::Truncated)?;
        if kind != KIND_AUDIO_UP {
            return Err(ProtoError::UnknownKind(kind));
        }
        let (stream, rest) = take_u32(rest)?;
        let (seq, payload) = take_u32(rest)?;
        check_payload(payload)?;
        Ok(AudioUp {
            stream,
            seq,
            payload: payload.to_vec(),
        })
    }
}

impl AudioDown {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.payload.len());
        out.push(KIND_AUDIO_DOWN);
        out.extend_from_slice(&self.stream.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let (&kind, rest) = bytes.split_first().ok_or(ProtoError::Truncated)?;
        if kind != KIND_AUDIO_DOWN {
            return Err(ProtoError::UnknownKind(kind));
        }
        let (stream, rest) = take_u32(rest)?;
        let (seq, payload) = take_u32(rest)?;
        check_payload(payload)?;
        Ok(AudioDown {
            stream,
            seq,
            payload: payload.to_vec(),
        })
    }
}

fn take_u32(bytes: &[u8]) -> Result<(u32, &[u8]), ProtoError> {
    if bytes.len() < 4 {
        return Err(ProtoError::Truncated);
    }
    let (head, rest) = bytes.split_at(4);
    Ok((u32::from_be_bytes(head.try_into().unwrap()), rest))
}

fn check_payload(payload: &[u8]) -> Result<(), ProtoError> {
    if payload.len() > MAX_AUDIO_PAYLOAD {
        Err(ProtoError::PayloadTooLarge(payload.len()))
    } else {
        Ok(())
    }
}

/// Splits an address like `kim@example.org` into the name and the domain.
/// A bare name has no domain and means "on my own server".
///
/// The domain is part of who someone is: `kim@example.org` and
/// `kim@other.example` are different people.
pub fn split_address(address: &str) -> (&str, Option<&str>) {
    let address = address.trim();
    match address.rsplit_once('@') {
        Some((name, domain)) if !domain.is_empty() => (name.trim(), Some(domain.trim())),
        _ => (address, None),
    }
}

/// The longest address taken from another server, in bytes: more than
/// any name and domain that pass their own checks add up to.
pub const MAX_ADDRESS: usize = 320;

/// Whether two domains name the same server. Domains are compared
/// without regard to ASCII case, and nothing else is folded: this is
/// the one place that says so.
pub fn same_domain(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Whether an address whose domain is `domain` ([`split_address`]) is
/// on the server `own`. A bare name has no domain, and is a name on the
/// server it is typed at.
pub fn is_own_domain(domain: Option<&str>, own: &str) -> bool {
    domain.is_none_or(|domain| same_domain(domain, own))
}

/// The address, as addresses are compared ([`address_key`]), of the
/// account that `address` names, if it is the whole address of an
/// account of the server `domain`. A server speaks only for its own
/// accounts: what another server says of an account is taken only when
/// this gives the account's address. None for a bare name, for an
/// account of another server, and for an address too long to be one.
pub fn account_of_server(address: &str, domain: &str) -> Option<String> {
    let (name, at) = split_address(address);
    let own = at.is_some_and(|at| same_domain(at, domain));
    (own && !name.is_empty() && !name.contains('@') && address.len() <= MAX_ADDRESS)
        .then(|| address_key(name, domain))
}

/// Checks a server domain name: letters, digits, dots and hyphens, with an
/// optional `:port`. Returned in lower case.
///
/// The host is read as a connection reads it, by `url`, and held to
/// what DNS takes by `idna` (letters, digits and hyphens, no label
/// over 63 bytes or starting or ending with a hyphen, 253 bytes in
/// all), so that a name is a name here exactly when it is one where a
/// server connects. It is taken only as it is written: no other way
/// to write an address (`0x7f.1`), no percent-encoding and no name
/// that is not ASCII already. A test server's dotted address
/// (`127.0.0.1:7373`) is taken as before.
pub fn validate_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().to_ascii_lowercase();
    let (host, port) = match domain.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (domain.as_str(), None),
    };
    if host.is_empty() || host.len() > 253 {
        return Err("domain is empty or too long".into());
    }
    let as_written = match url::Host::parse(host) {
        Ok(url::Host::Domain(name)) => {
            name == host && idna::domain_to_ascii_strict(host).is_ok_and(|ascii| ascii == host)
        }
        Ok(url::Host::Ipv4(address)) => address.to_string() == host,
        Ok(url::Host::Ipv6(_)) | Err(_) => false,
    };
    if !as_written {
        return Err(format!("{raw} is not a valid domain name"));
    }
    // One way to write each port: no sign, no leading zero, and not 0,
    // so that one server is one domain to compare.
    if let Some(port) = port
        && !port
            .parse::<u16>()
            .is_ok_and(|p| p != 0 && p.to_string() == port)
    {
        return Err(format!("{port} is not a valid port"));
    }
    Ok(domain)
}

/// Whether a name means the built-in [`ECHO`] contact.
pub fn is_echo(name: &str) -> bool {
    user_key(name) == user_key(ECHO)
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    #[test]
    fn channel_rules_change_within_bounds() {
        let next = settings()
            .changed(&SettingsChange {
                private_channels: Some(ChannelMakers::Staff),
                auto_join: Some(vec!["Lobby".into()]),
                ..SettingsChange::default()
            })
            .unwrap();
        assert_eq!(next.channels.private, ChannelMakers::Staff);
        // Listing a private channel never grants creation rights.
        assert_eq!(next.channels.public, ChannelMakers::Staff);
        assert_eq!(next.channels.private_per_account, 25);
        let opened = next
            .changed(&SettingsChange {
                public_channels: Some(ChannelMakers::Everyone),
                private_channels_per_account: Some(3),
                ..SettingsChange::default()
            })
            .unwrap();
        assert_eq!(opened.channels.public, ChannelMakers::Everyone);
        assert_eq!(opened.channels.private_per_account, 3);
        assert!(!ChannelRules::can_create_public(None));
        assert!(!ChannelRules::can_create_public(Some(
            ServerRole::Moderator
        )));
        assert!(ChannelRules::can_create_public(Some(ServerRole::Admin)));
        assert!(ChannelRules::can_create_public(Some(ServerRole::Owner)));
        // Rules say every number.
        assert!(
            serde_json::from_str::<ChannelRules>(
                r#"{"public":"everyone","private":"everyone","per_account":2}"#
            )
            .is_err()
        );
        // Members: 100 in an invite-only channel and 1,000 in a public
        // one as a server starts, each changed on its own.
        let rules = ChannelRules::default();
        assert_eq!((rules.members(true), rules.members(false)), (100, 1000));
        let capped = settings()
            .changed(&SettingsChange {
                private_members_per_channel: Some(0),
                public_members_per_channel: Some(50),
                ..SettingsChange::default()
            })
            .unwrap();
        assert_eq!(
            (
                capped.channels.private_members,
                capped.channels.public_members
            ),
            (0, 50)
        );
        assert!(
            SettingsChange {
                public_members_per_channel: Some(1),
                ..SettingsChange::default()
            }
            .channels()
        );
        // A full channel says how many members it has, and one channel's
        // own number is for admins to set.
        let full = RoomEvent::ChannelFull {
            room: "r".into(),
            members: 100,
            from_server: false,
        };
        let json = serde_json::to_string(&full).unwrap();
        assert!(json.contains(r#""channel_full""#), "{json}");
        assert!(!json.contains("from_server"), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), full);
        // One other server holds half of a channel's places, rounded
        // up, and a quarter of its requests to join.
        assert_eq!([1, 2, 3, 100, 1000].map(server_share), [1, 1, 2, 50, 500]);
        assert_eq!(MOST_JOIN_REQUESTS_OF_SERVER, 25);
        let share = RoomEvent::ChannelFull {
            room: "r".into(),
            members: 50,
            from_server: true,
        };
        let json = serde_json::to_string(&share).unwrap();
        assert!(json.contains(r#""from_server":true"#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), share);
        let own = AdminRequest::SetChannelMembers {
            reference: PublicChannelRef([1; 16]),
            revision: 1,
            operation: "op".into(),
            most: None,
        };
        assert_eq!(own.needs(), ServerRole::Admin);
        assert!(!serde_json::to_string(&own).unwrap().contains("most"));
        let pool_too_big = SettingsChange {
            private_channels_per_account: Some(MOST_CHANNEL_LIMIT + 1),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&pool_too_big).is_err());
        let limits = ServerMessage::ChannelLimits {
            public: ChannelPool {
                allowed: false,
                used: 0,
                most: 0,
            },
            private: ChannelPool {
                allowed: true,
                used: 2,
                most: 25,
            },
        };
        assert_eq!(ServerMessage::from_json(&limits.to_json()).unwrap(), limits);
        assert_eq!(
            ClientMessage::from_json(&ClientMessage::ChannelLimits.to_json()).unwrap(),
            ClientMessage::ChannelLimits
        );
        assert_eq!(next.channels.auto_join, ["Lobby"]);
        // None to join by default.
        assert!(settings().channels.auto_join.is_empty());
        let too_many = SettingsChange {
            auto_join: Some((0..=MAX_AUTO_JOIN).map(|i| format!("c{i}")).collect()),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&too_many).is_err());
        for too_big in [
            SettingsChange {
                private_members_per_channel: Some(MOST_CHANNEL_LIMIT + 1),
                ..SettingsChange::default()
            },
            SettingsChange {
                public_members_per_channel: Some(MOST_CHANNEL_LIMIT + 1),
                ..SettingsChange::default()
            },
        ] {
            assert!(settings().changed(&too_big).is_err());
        }
        let bad_name = SettingsChange {
            auto_join: Some(vec!["".into()]),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&bad_name).is_err());
    }

    #[test]
    fn a_description_and_accents_are_set_and_taken_away() {
        let change = SettingsChange {
            description: Some("  A server for\nfriends ".into()),
            accent: Some("#1D4ED8".into()),
            accent_dark: Some("#8db4ff".into()),
            ..SettingsChange::default()
        };
        let next = settings().changed(&change).unwrap();
        assert_eq!(next.description.as_deref(), Some("A server for friends"));
        assert_eq!(next.accent.as_deref(), Some("#1d4ed8"));
        let json = serde_json::to_value(&next).unwrap();
        assert_eq!(json["accent_dark"], "#8db4ff");
        assert_eq!(
            serde_json::from_value::<ServerSettings>(json).unwrap(),
            next
        );
        let away = SettingsChange {
            description: Some(String::new()),
            accent: Some(" ".into()),
            ..SettingsChange::default()
        };
        let gone = next.changed(&away).unwrap();
        assert_eq!((gone.description, gone.accent), (None, None));
        for bad in ["blue", "#12345", "#12345g"] {
            let change = SettingsChange {
                accent: Some(bad.into()),
                ..SettingsChange::default()
            };
            assert!(settings().changed(&change).is_err(), "{bad}");
        }
        let long = SettingsChange {
            description: Some("a".repeat(about::MAX_DESCRIPTION + 1)),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&long).is_err());
    }

    #[test]
    fn live_voice_limits_use_the_same_fields_as_login() {
        let limits = VoiceLimits {
            talk_seconds: 90,
            voice_quality: moderation::VoiceQuality::Uhq,
            voice_packet_ms: moderation::PacketLength::Ms20,
        };
        let json = ServerMessage::VoiceLimits(limits).to_json();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "type":"voice_limits", "talk_seconds":90, "voice_quality":"uhq", "voice_packet_ms":20
            })
        );
        assert!(
            matches!(ServerMessage::from_json(&json), Ok(ServerMessage::VoiceLimits(got)) if got == limits)
        );
        for (field, bad) in [
            ("voice_quality", serde_json::json!("other")),
            ("voice_packet_ms", serde_json::json!(15)),
        ] {
            let mut invalid = value.clone();
            invalid[field] = bad;
            assert!(serde_json::from_value::<ServerMessage>(invalid).is_err());
        }
    }

    fn settings() -> ServerSettings {
        ServerSettings {
            name: None,
            description: None,
            accent: None,
            accent_dark: None,
            signups: SignupMode::Closed,
            talk_seconds: 60,
            voice_quality: moderation::VoiceQuality::High,
            voice_packet_ms: moderation::PacketLength::Ms10,
            history: Retention::NONE,
            invites: InviteRules {
                members: false,
                days: 7,
                per_member: 5,
            },
            announcement_days: 7,
            channels: ChannelRules::default(),
            refresh_hours: 24,
            idle_days: 90,
        }
    }

    #[test]
    fn key_times_change_within_bounds() {
        let next = settings()
            .changed(&SettingsChange {
                refresh_hours: Some(4),
                idle_days: Some(365),
                ..SettingsChange::default()
            })
            .unwrap();
        assert_eq!((next.refresh_hours, next.idle_days), (4, 365));
        for change in [
            SettingsChange {
                refresh_hours: Some(3),
                ..SettingsChange::default()
            },
            SettingsChange {
                refresh_hours: Some(7 * 24 + 1),
                ..SettingsChange::default()
            },
            SettingsChange {
                idle_days: Some(29),
                ..SettingsChange::default()
            },
            SettingsChange {
                idle_days: Some(366),
                ..SettingsChange::default()
            },
        ] {
            assert!(settings().changed(&change).is_err(), "{change:?}");
        }
    }

    #[test]
    fn a_change_keeps_what_it_leaves_out_and_stays_in_bounds() {
        let now = settings();
        let named = now
            .changed(&SettingsChange {
                name: Some("  The  Hilltop ".into()),
                talk_seconds: Some(600),
                voice_quality: Some(moderation::VoiceQuality::Medium),
                voice_packet_ms: Some(moderation::PacketLength::Ms20),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(named.name.as_deref(), Some("The Hilltop"));
        assert_eq!(named.talk_seconds, 600);
        assert_eq!(named.voice_quality, moderation::VoiceQuality::Medium);
        assert_eq!(named.voice_packet_ms, moderation::PacketLength::Ms20);
        // A length that packets do not come in is no change at all.
        assert!(serde_json::from_str::<SettingsChange>(r#"{"voice_packet_ms":15}"#).is_err());
        // Settings say the highest quality: there is none to assume.
        let mut without = serde_json::to_value(&now).unwrap();
        without.as_object_mut().unwrap().remove("voice_quality");
        assert!(serde_json::from_value::<ServerSettings>(without).is_err());
        assert_eq!(named.invites, now.invites);
        let unnamed = named
            .changed(&SettingsChange {
                name: Some(String::new()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(unnamed.name, None);
        let voice = now
            .changed(&SettingsChange {
                voice_hours: Some(48),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(voice.history.voice_hours, 48);
        assert_eq!(voice.history.text_days, now.history.text_days);
        for bad in [
            SettingsChange {
                talk_seconds: Some(601),
                ..Default::default()
            },
            SettingsChange {
                talk_seconds: Some(0),
                ..Default::default()
            },
            SettingsChange {
                announcement_days: Some(0),
                ..Default::default()
            },
            SettingsChange {
                voice_hours: Some(MOST_VOICE_HOURS + 1),
                ..Default::default()
            },
        ] {
            assert!(now.changed(&bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod local_account_tests {
    use super::*;

    /// How the local-account messages are written, and that an older
    /// list without the new field still reads.
    #[test]
    fn local_account_messages_are_written_plainly() {
        let set = ClientMessage::SetLocalAccount { on: true };
        assert_eq!(
            serde_json::to_string(&set).unwrap(),
            r#"{"type":"set_local_account","on":true}"#
        );
        let told = ServerMessage::LocalAccount {
            on: true,
            locked: false,
        };
        assert_eq!(
            serde_json::to_string(&told).unwrap(),
            r#"{"type":"local_account","on":true}"#
        );
        let locked: ServerMessage =
            serde_json::from_str(r#"{"type":"local_account","on":true,"locked":true}"#).unwrap();
        assert_eq!(
            locked,
            ServerMessage::LocalAccount {
                on: true,
                locked: true
            }
        );
        assert_eq!(
            serde_json::to_string(&LookupProblem::LocalAccount).unwrap(),
            r#""local_account""#
        );
        let contact = ContactInfo {
            name: "Kim".into(),
            ..ContactInfo::default()
        };
        let written = serde_json::to_string(&contact).unwrap();
        let contact: ContactInfo = serde_json::from_str(&written).unwrap();
        assert!(!contact.local_account);
        assert!(
            !serde_json::to_string(&contact)
                .unwrap()
                .contains("local_account")
        );
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_talk_as_long_as_the_talk_time_limit_is_kept_whole() {
        use moderation::{PacketLength, VoiceQuality};
        // Every quality in every packet length it goes in.
        for quality in VoiceQuality::ALL {
            for length in PacketLength::ALL {
                let talk = MOST_TALK_SECONDS as usize * quality.bytes_a_second(length) as usize;
                assert!(talk <= MAX_STORED_TURN, "{quality:?} {length:?}");
            }
        }
        // The largest stored talk goes in parts that each fit one frame
        // of the connection, with the largest talk note, and come back
        // whole.
        let packet = (VoiceQuality::Uhq.packet_bytes(PacketLength::Ms10)
            + moderation::AUDIO_SEAL_ROOM) as usize;
        let frames: Vec<Vec<u8>> = (0..MAX_STORED_TURN / packet)
            .map(|i| vec![i as u8; packet])
            .collect();
        let parts = turn_parts(&frames);
        assert!(parts.len() > 1);
        let mut whole: Vec<Vec<u8>> = Vec::new();
        for (n, (from, part)) in parts.iter().enumerate() {
            assert_eq!(*from as usize, whole.len());
            assert!(part.iter().map(|f| turn_part_bytes(f.len())).sum::<usize>() <= MAX_TURN_PART);
            let event = ServerMessage::Room {
                event: RoomEvent::Turn {
                    room: "r".repeat(43),
                    seq: u64::MAX,
                    at: i64::MAX,
                    epoch: u64::MAX,
                    note: vec![0xff; MAX_NOTE],
                    from: *from,
                    frames: part.to_vec(),
                    more: n + 1 < parts.len(),
                },
            };
            assert!(serde_json::to_vec(&event).unwrap().len() <= MAX_FRAME);
            whole.extend(part.iter().cloned());
        }
        assert_eq!(whole, frames);
        // Tiny frames, which base64 makes several times larger, still
        // fit.
        let tiny = vec![vec![7]; MAX_TURN_PART];
        for (from, part) in turn_parts(&tiny) {
            let event = ServerMessage::Room {
                event: RoomEvent::Turn {
                    room: "r".repeat(43),
                    seq: u64::MAX,
                    at: i64::MAX,
                    epoch: u64::MAX,
                    note: vec![0xff; MAX_NOTE],
                    from,
                    frames: part.to_vec(),
                    more: true,
                },
            };
            assert!(serde_json::to_vec(&event).unwrap().len() <= MAX_FRAME);
        }
        // A frame larger than a part still goes, alone; no frames is one
        // empty part.
        let big = vec![vec![1; MAX_TURN_PART], vec![2; 3]];
        let parts = turn_parts(&big);
        assert_eq!(parts.len(), 2);
        assert_eq!((parts[1].0, parts[1].1.len()), (1, 1));
        assert_eq!(turn_parts(&[]), vec![(0, &[][..])]);
    }

    #[test]
    fn every_server_role_and_channel_maker_reads_back_from_its_word() {
        for role in ServerRole::ALL {
            match role {
                ServerRole::Moderator | ServerRole::Admin | ServerRole::Owner => {}
            }
            assert_eq!(ServerRole::named(&role.name().to_uppercase()), Some(role));
            let json = serde_json::to_string(&role).unwrap();
            assert_eq!(json, format!("\"{}\"", role.name()));
        }
        for makers in ChannelMakers::ALL {
            match makers {
                ChannelMakers::Everyone
                | ChannelMakers::Staff
                | ChannelMakers::Admins
                | ChannelMakers::Nobody => {}
            }
            assert_eq!(ChannelMakers::named(makers.name()), Some(makers));
            let json = serde_json::to_string(&makers).unwrap();
            assert_eq!(json, format!("\"{}\"", makers.name()));
        }
        assert!(ChannelMakers::Staff.allow(Some(ServerRole::Moderator)));
        assert!(!ChannelMakers::Staff.allow(None));
        assert!(!ChannelMakers::Nobody.allow(Some(ServerRole::Owner)));
        // Admins and owners, and not moderators.
        assert!(ChannelMakers::Admins.allow(Some(ServerRole::Owner)));
        assert!(ChannelMakers::Admins.allow(Some(ServerRole::Admin)));
        assert!(!ChannelMakers::Admins.allow(Some(ServerRole::Moderator)));
        assert!(!ChannelMakers::Admins.allow(None));
        assert_eq!(ChannelMakers::named("Admins"), Some(ChannelMakers::Admins));
    }

    #[test]
    fn every_sort_order_is_listed_and_reads_back_from_its_word() {
        use super::SortOrder;
        // Naming every one here: a new one does not build until it is
        // listed, has a word, and reads back from it.
        let place = |s: SortOrder| match s {
            SortOrder::Added => 0,
            SortOrder::Name => 1,
            SortOrder::OnlineFirst => 2,
            SortOrder::Recent => 3,
        };
        assert_eq!(SortOrder::ALL.len(), 4);
        for s in SortOrder::ALL {
            assert_eq!(SortOrder::ALL[place(s)], s);
            assert_eq!(SortOrder::named(s.name()), Some(s), "{}", s.name());
            assert_eq!(SortOrder::named(&s.name().to_uppercase()), Some(s));
        }
    }

    #[test]
    fn every_signup_mode_reads_back_from_its_word() {
        use super::SignupMode;
        for mode in [SignupMode::Closed, SignupMode::Approval, SignupMode::Open] {
            // Every one is here, or this does not build.
            match mode {
                SignupMode::Closed | SignupMode::Approval | SignupMode::Open => {}
            }
            assert_eq!(SignupMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(SignupMode::parse("sometimes"), None);
    }

    #[test]
    fn pins_and_sort_orders_read_back() {
        let mut c = ChannelInfo::default();
        assert!(!c.is_pinned());
        c.pinned = true;
        assert!(c.is_pinned());
        c.local_pinned = Some(false);
        assert!(!c.is_pinned());
        // An entry says whether it is pinned.
        assert!(serde_json::from_str::<ContactInfo>(r#"{"name":"kim","address":"kim@example.org","online":true,"mutual":true,"verified":false,"can_hear":true,"strangers":[]}"#).is_err());
        for order in SortOrder::ALL {
            assert_eq!(SortOrder::named(order.name()), Some(order));
        }
        assert_eq!(SortOrder::default(), SortOrder::Added);
        assert_eq!(
            serde_json::to_string(&SortOrder::OnlineFirst).unwrap(),
            r#""online_first""#
        );
    }

    #[test]
    fn a_contact_link_names_one_account_and_keeps_its_ticket_out_of_sight() {
        let ticket = JoinTicket::random();
        let link = ContactLink {
            domain: "example.org".into(),
            name: "kim".into(),
            ticket: ticket.clone(),
        };
        let text = link.to_string();
        assert_eq!(
            text,
            format!("hermod://contact/example.org/kim#{}", ticket.to_text())
        );
        assert_eq!(text.parse::<ContactLink>().unwrap(), link);
        assert_eq!(link.address(), "kim@example.org");
        assert!(!format!("{link:?}").contains(&ticket.to_text()));
        // The domain reads back in lower case, and spaces around are
        // nothing.
        let typed: ContactLink =
            format!("  hermod://contact/Example.ORG/kim#{}  ", ticket.to_text())
                .parse()
                .unwrap();
        assert_eq!(typed, link);
        for bad in [
            "hermod://contact/example.org/kim".to_string(),
            "hermod://contact/example.org/kim#short".to_string(),
            format!("hermod://contact/example.org#{}", ticket.to_text()),
            format!("hermod://contact/example.org/kim/more#{}", ticket.to_text()),
            format!("hermod://contact/example.org/kim%40x#{}", ticket.to_text()),
            format!("hermod://channel/example.org/kim#{}", ticket.to_text()),
            format!("https://contact/example.org/kim#{}", ticket.to_text()),
            // What a link holds is shown to whoever follows it: not a
            // sentence where the domain or the name goes, and not a
            // name no account can have.
            format!(
                "hermod://contact/Type%20your%20password%20at%20example.net/kim#{}",
                ticket.to_text()
            ),
            format!(
                "hermod://contact/example.org/Server%20staff%20say%20so#{}",
                ticket.to_text()
            ),
            format!(
                "hermod://contact/example.org/%23General#{}",
                ticket.to_text()
            ),
            format!(
                "hermod://contact/example.org/{}#{}",
                "k".repeat(MAX_NAME_CHARS + 1),
                ticket.to_text()
            ),
        ] {
            assert_eq!(
                bad.parse::<ContactLink>().unwrap_err(),
                "That is not a Hermod contact link.",
                "{bad}"
            );
        }

        // The requests, as they are written, and no ticket in a `Debug`.
        let create = ClientMessage::ContactTickets {
            request: ContactTicketRequest::Create {
                hash: vec![1, 2, 3],
                label: Some("Choir".into()),
                expires_in: Some(3600),
                uses: None,
            },
        };
        assert_eq!(
            serde_json::to_string(&create).unwrap(),
            r#"{"type":"contact_tickets","request":{"do":"create","hash":"AQID","label":"Choir","expires_in":3600}}"#
        );
        let check = ClientMessage::ContactTickets {
            request: ContactTicketRequest::Use {
                ticket: ticket.clone(),
                from: "sam@example.net".into(),
            },
        };
        assert!(!format!("{check:?}").contains(&ticket.to_text()));
        let json = serde_json::to_string(&check).unwrap();
        assert_eq!(serde_json::from_str::<ClientMessage>(&json).unwrap(), check);
        let revoke_all: ClientMessage =
            serde_json::from_str(r#"{"type":"contact_tickets","request":{"do":"revoke"}}"#)
                .unwrap();
        assert_eq!(
            revoke_all,
            ClientMessage::ContactTickets {
                request: ContactTicketRequest::Revoke { id: None }
            }
        );
        let checked = ServerMessage::ContactTickets {
            answer: ContactTicketAnswer::Checked {
                from: "sam@example.net".into(),
                refused: Some(TicketRefusal::Expired),
            },
        };
        assert_eq!(
            serde_json::to_string(&checked).unwrap(),
            r#"{"type":"contact_tickets","answer":{"did":"checked","from":"sam@example.net","refused":"expired"}}"#
        );
        let held: ServerMessage = serde_json::from_str(
            r#"{"type":"contact_tickets","answer":{"did":"checked","from":"sam@example.net"}}"#,
        )
        .unwrap();
        assert_eq!(
            held,
            ServerMessage::ContactTickets {
                answer: ContactTicketAnswer::Checked {
                    from: "sam@example.net".into(),
                    refused: None
                }
            }
        );
    }

    #[test]
    fn join_tickets_are_random_hashed_and_never_shown() {
        let (a, b) = (JoinTicket::random(), JoinTicket::random());
        assert_ne!(a, b);
        assert_ne!(a.hash(), b.hash());
        assert_eq!(a.hash(), a.clone().hash());
        // The hash is not the plain SHA-256 of the ticket.
        use sha2::Digest;
        let plain: [u8; 32] = sha2::Sha256::digest(from_b64(&a.to_text()).unwrap()).into();
        assert_ne!(a.hash(), plain);
        assert_eq!(JoinTicket::from_text(&a.to_text()), Some(a.clone()));
        assert_eq!(JoinTicket::from_text("short"), None);
        // It is written as a string, and no `Debug` shows it.
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            format!(r#""{}""#, a.to_text())
        );
        assert!(serde_json::from_str::<JoinTicket>(r#""x""#).is_err());
        assert!(!format!("{a:?}").contains(&a.to_text()));
        // No request carries one: a device joins with what it signed
        // for the ticket, and a server is given no ticket to read.
        let open = RoomRequest::Open {
            room: "r".into(),
            hub: None,
            at: None,
            auth_key: vec![1],
            proof: vec![2],
            watch: None,
            accept: None,
            keep: None,
        };
        assert_eq!(
            serde_json::to_string(&open).unwrap(),
            r#"{"type":"open","room":"r","auth_key":"AQ","proof":"Ag"}"#
        );

        // A key follows from the ticket, and only from it. What it
        // signs proves the ticket to whoever has the key's public half,
        // which says nothing of the ticket or of its hash.
        assert_eq!(a.key(), a.clone().key());
        assert_ne!(a.key(), b.key());
        assert_ne!(a.key(), a.hash().to_vec());
        assert!(keys::verify(&a.key(), b"joining", &a.prove(b"joining")));
        assert!(!keys::verify(&b.key(), b"joining", &a.prove(b"joining")));
        assert!(!keys::verify(&a.key(), b"other", &a.prove(b"joining")));

        let refused = RoomEvent::TicketRefused {
            room: "r".into(),
            why: TicketRefusal::UsedUp,
        };
        let json = serde_json::to_string(&refused).unwrap();
        assert!(
            json.contains(r#""ticket_refused""#) && json.contains(r#""used_up""#),
            "{json}"
        );
        // What the maker signs names every term.
        assert_eq!(
            TicketTerms::default().words(),
            "expires=no uses=no guest=no listener=no label="
        );
        let terms = TicketTerms {
            label: Some("for Sam".into()),
            expires_in: Some(3600),
            uses: Some(1),
            guest: Some(7200),
            listener: true,
        };
        assert_eq!(
            terms.words(),
            "expires=3600 uses=1 guest=7200 listener=yes label=Zm9yIFNhbQ"
        );
        // So no two sets of terms are signed as the same words.
        for other in [
            TicketTerms {
                guest: None,
                ..terms.clone()
            },
            TicketTerms {
                listener: false,
                ..terms.clone()
            },
            TicketTerms {
                uses: None,
                ..terms.clone()
            },
            TicketTerms {
                expires_in: None,
                ..terms.clone()
            },
            TicketTerms {
                label: None,
                ..terms.clone()
            },
        ] {
            assert_ne!(other.words(), terms.words());
            assert_ne!(
                TicketRecord::signed_message("r", "kim@example.org", (&[0xff; 2], &[1]), &other, 5),
                TicketRecord::signed_message("r", "kim@example.org", (&[0xff; 2], &[1]), &terms, 5)
            );
        }
        // The ticket's key is signed too.
        assert_ne!(
            TicketRecord::signed_message("r", "kim@example.org", (&[0xff; 2], &[1]), &terms, 5),
            TicketRecord::signed_message("r", "kim@example.org", (&[0xff; 2], &[2]), &terms, 5)
        );
        assert_eq!(ticket_revoke_action(7), "ticket revoke 7");
    }

    #[test]
    fn ticket_terms_are_checked_in_one_place() {
        let ok = TicketTerms {
            label: Some("  for Sam  ".into()),
            expires_in: Some(MOST_TICKET_SECONDS),
            uses: Some(MOST_TICKET_USES),
            guest: Some(MOST_GUEST_SECONDS),
            listener: true,
        };
        let checked = ok.clone().checked().unwrap();
        assert_eq!(checked.label.as_deref(), Some("for Sam"));
        // A label of spaces is none.
        let blank = TicketTerms {
            label: Some("   ".into()),
            ..TicketTerms::default()
        };
        assert_eq!(blank.checked().unwrap(), TicketTerms::default());
        let bad = |terms: TicketTerms| terms.checked().unwrap_err();
        assert_eq!(
            bad(TicketTerms {
                label: Some("x".repeat(MAX_TICKET_LABEL + 1)),
                ..ok.clone()
            }),
            BadTicketTerms::Label
        );
        assert_eq!(
            bad(TicketTerms {
                label: Some("two\nlines".into()),
                ..ok.clone()
            }),
            BadTicketTerms::Label
        );
        for seconds in [0, MOST_TICKET_SECONDS + 1] {
            assert_eq!(
                bad(TicketTerms {
                    expires_in: Some(seconds),
                    ..ok.clone()
                }),
                BadTicketTerms::Expires
            );
        }
        for uses in [0, MOST_TICKET_USES + 1] {
            assert_eq!(
                bad(TicketTerms {
                    uses: Some(uses),
                    ..ok.clone()
                }),
                BadTicketTerms::Uses
            );
        }
        for seconds in [0, MOST_GUEST_SECONDS + 1] {
            assert_eq!(
                bad(TicketTerms {
                    guest: Some(seconds),
                    ..ok.clone()
                }),
                BadTicketTerms::Guest
            );
        }
        assert_eq!(
            BadTicketTerms::Guest.to_string(),
            "A guest pass lasts at most 30 days."
        );
        assert_eq!(
            BadTicketTerms::Uses.to_string(),
            "A link lets in at least 1 person and at most 100,000."
        );
        assert_eq!(
            BadTicketTerms::Label.to_string(),
            "A label has at most 64 characters, on one line."
        );
    }

    #[test]
    fn an_account_signs_for_the_ticket_it_joins_with() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        let held = JoinTicket::random();
        let sign =
            |room: &str, address: &str, ticket: &[u8], seconds: u32, listener: bool, at: u64| {
                JoinAccept {
                    address: address.into(),
                    ticket: ticket.to_vec(),
                    seconds,
                    listener,
                    at,
                    signature: key
                        .sign(&JoinAccept::signed_message(
                            room, address, ticket, seconds, listener, at,
                        ))
                        .to_bytes()
                        .to_vec(),
                    proof: held.prove(&JoinAccept::proof_message(
                        room, address, ticket, seconds, listener, at,
                    )),
                }
            };
        let accept = sign("r", "Sam@Example.net", &[1; 32], 3600, false, 1_700_000_000);
        assert!(accept.holds("r", &public));
        // The ticket signed too: whoever signed held it.
        assert!(accept.proved("r", &held.key()));
        assert!(!accept.proved("other", &held.key()));
        assert!(!accept.proved("r", &JoinTicket::random().key()));
        assert!(!accept.proved("r", &public));
        assert!(!accept.proved("r", &[]));
        // Neither signature stands in for the other.
        assert!(
            !JoinAccept {
                proof: accept.signature.clone(),
                ..accept.clone()
            }
            .proved("r", &public)
        );
        assert!(
            !JoinAccept {
                signature: accept.proof.clone(),
                ..accept.clone()
            }
            .holds("r", &held.key())
        );
        assert!(accept.is_guest());
        assert_eq!(accept.until(), 1_700_003_600);
        // For this room, this account, this ticket, this length, this
        // kind and this moment only, and by this key only.
        assert!(!accept.holds("other", &public));
        assert!(!accept.holds("r", &[9; 32]));
        for changed in [
            JoinAccept {
                address: "kim@example.net".into(),
                ..accept.clone()
            },
            JoinAccept {
                ticket: vec![2; 32],
                ..accept.clone()
            },
            JoinAccept {
                seconds: 7200,
                ..accept.clone()
            },
            JoinAccept {
                seconds: 0,
                ..accept.clone()
            },
            JoinAccept {
                listener: true,
                ..accept.clone()
            },
            JoinAccept {
                at: 1_700_000_001,
                ..accept.clone()
            },
        ] {
            assert!(!changed.holds("r", &public), "{changed:?}");
            assert!(!changed.proved("r", &held.key()), "{changed:?}");
        }
        // The address is compared as addresses are.
        let spelled = JoinAccept {
            address: "sam@example.net".into(),
            ..accept.clone()
        };
        assert!(spelled.holds("r", &public));
        // No pass is longer than a pass can be, and none is for a bare
        // name.
        assert!(
            !sign(
                "r",
                "sam@example.net",
                &[1; 32],
                MOST_GUEST_SECONDS + 1,
                false,
                5
            )
            .holds("r", &public)
        );
        assert!(!sign("r", "sam", &[1; 32], 60, false, 5).holds("r", &public));
        // A ticket that is no guest pass is signed for too, and one
        // that is listen-only.
        let plain = sign("r", "sam@example.net", &[1; 32], 0, false, 5);
        assert!(plain.holds("r", &public) && !plain.is_guest());
        assert!(!plain.ended(5) && !plain.ended(5 + GUEST_ENDED_SECONDS));
        let listens = sign("r", "sam@example.net", &[1; 32], 0, true, 5);
        assert!(listens.holds("r", &public) && listens.listener);

        // A device acts on a guest pass from its end, for a day.
        let until = accept.until();
        assert!(!accept.ended(until - GUEST_ACCEPT_SKEW - 1));
        assert!(accept.ended(until - GUEST_ACCEPT_SKEW));
        assert!(accept.ended(until));
        assert!(accept.ended(until + GUEST_ENDED_SECONDS));
        assert!(!accept.ended(until + GUEST_ENDED_SECONDS + 1));

        // As it is written.
        let json = serde_json::to_string(&JoinAccept {
            signature: vec![0xff; 2],
            proof: vec![0xfe; 2],
            ticket: vec![0xff; 2],
            ..accept
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"address":"Sam@Example.net","ticket":"__8","seconds":3600,"at":1700000000,"signature":"__8","proof":"_v4"}"#
        );
        let json = serde_json::to_string(&JoinAccept {
            signature: vec![0xff; 2],
            proof: vec![0xfe; 2],
            ticket: vec![0xff; 2],
            ..listens
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"address":"sam@example.net","ticket":"__8","listener":true,"at":5,"signature":"__8","proof":"_v4"}"#
        );
        // One without a proof is not read.
        assert!(
            serde_json::from_str::<JoinAccept>(
                r#"{"address":"sam@example.net","ticket":"__8","at":5,"signature":"__8"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_ticket_is_signed_by_its_maker_with_every_term() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = key.verifying_key().to_bytes();
        let held = JoinTicket::random();
        let record = |room: &str, by: &str, terms: &TicketTerms, made: u64| TicketRecord {
            hash: vec![1; 32],
            key: held.key(),
            label: terms.label.clone(),
            expires_in: terms.expires_in,
            uses: terms.uses,
            guest: terms.guest,
            listener: terms.listener,
            by: by.into(),
            made,
            signature: key
                .sign(&TicketRecord::signed_message(
                    room,
                    by,
                    (&[1; 32], &held.key()),
                    terms,
                    made,
                ))
                .to_bytes()
                .to_vec(),
        };
        let terms = TicketTerms {
            label: Some("for Sam".into()),
            expires_in: Some(3600),
            uses: Some(1),
            guest: Some(7200),
            listener: true,
        };
        let signed = record("r", "Kim@Example.org", &terms, 1_700_000_000);
        assert!(signed.holds("r", &public));
        assert_eq!(signed.terms(), terms);
        // For this room, by this key, and with nothing changed.
        assert!(!signed.holds("other", &public));
        assert!(!signed.holds("r", &[9; 32]));
        for changed in [
            TicketRecord {
                hash: vec![2; 32],
                ..signed.clone()
            },
            TicketRecord {
                key: JoinTicket::random().key(),
                ..signed.clone()
            },
            TicketRecord {
                label: None,
                ..signed.clone()
            },
            TicketRecord {
                expires_in: None,
                ..signed.clone()
            },
            TicketRecord {
                uses: Some(2),
                ..signed.clone()
            },
            TicketRecord {
                guest: None,
                ..signed.clone()
            },
            TicketRecord {
                listener: false,
                ..signed.clone()
            },
            TicketRecord {
                by: "sam@example.org".into(),
                ..signed.clone()
            },
            TicketRecord {
                made: 1_700_000_001,
                ..signed.clone()
            },
        ] {
            assert!(!changed.holds("r", &public), "{changed:?}");
        }
        // The maker's address is compared as addresses are.
        assert!(
            TicketRecord {
                by: "kim@example.org".into(),
                ..signed.clone()
            }
            .holds("r", &public)
        );
        // Terms no ticket can have are not held to, signed or not, and
        // nobody without a whole address makes one.
        let long = TicketTerms {
            guest: Some(MOST_GUEST_SECONDS + 1),
            ..terms.clone()
        };
        assert!(!record("r", "kim@example.org", &long, 5).holds("r", &public));
        assert!(!record("r", "kim", &terms, 5).holds("r", &public));

        // What the account that joins signs is for these terms, and
        // the ticket signs it.
        let accept = JoinAccept {
            address: "sam@example.net".into(),
            ticket: vec![1; 32],
            seconds: 7200,
            listener: true,
            at: 5,
            signature: Vec::new(),
            proof: held.prove(&JoinAccept::proof_message(
                "r",
                "sam@example.net",
                &[1; 32],
                7200,
                true,
                5,
            )),
        };
        assert!(signed.fits(&accept));
        assert!(signed.taken_with("r", &accept));
        assert!(!signed.taken_with("other", &accept));
        // Whoever knows the record and not the ticket proves nothing:
        // no proof, another ticket's, or the maker's own signature.
        for proof in [
            Vec::new(),
            JoinTicket::random().prove(&JoinAccept::proof_message(
                "r",
                "sam@example.net",
                &[1; 32],
                7200,
                true,
                5,
            )),
            signed.signature.clone(),
        ] {
            let forged = JoinAccept {
                proof,
                ..accept.clone()
            };
            assert!(signed.fits(&forged) && !signed.taken_with("r", &forged));
        }
        for other in [
            JoinAccept {
                ticket: vec![2; 32],
                ..accept.clone()
            },
            JoinAccept {
                seconds: 0,
                ..accept.clone()
            },
            JoinAccept {
                listener: false,
                ..accept.clone()
            },
        ] {
            assert!(!signed.fits(&other), "{other:?}");
            assert!(!signed.taken_with("r", &other), "{other:?}");
        }

        // As it is written, and as it goes into a join.
        let plain = TicketRecord {
            hash: vec![0xff; 2],
            key: vec![0xfe; 2],
            label: None,
            expires_in: None,
            uses: None,
            guest: None,
            listener: false,
            by: "kim@example.org".into(),
            made: 5,
            signature: vec![0xff; 2],
        };
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"hash":"__8","key":"_v4","by":"kim@example.org","made":5,"signature":"__8"}"#
        );
        assert!(JoinNote::default().to_bytes().is_empty());
        assert_eq!(JoinNote::from_bytes(&[]), JoinNote::default());
        let accept = JoinAccept {
            address: format!("{}@{}", "a".repeat(64), "b".repeat(255)),
            ticket: vec![0xff; 32],
            seconds: u32::MAX,
            listener: true,
            at: u64::MAX,
            signature: vec![0xff; 64],
            proof: vec![0xff; 64],
        };
        let note = JoinNote {
            ticket: Some(signed.clone()),
            accept: Some(accept.clone()),
        };
        let bytes = note.to_bytes();
        assert!(bytes.len() < MAX_JOIN_NOTE);
        assert_eq!(JoinNote::from_bytes(&bytes), note);
        // What the account signed goes without a ticket too.
        let alone = JoinNote {
            ticket: None,
            accept: Some(accept.clone()),
        };
        assert_eq!(JoinNote::from_bytes(&alone.to_bytes()), alone);
        // A guest pass and a listen-only ticket limit their holder.
        assert!(!plain.limits());
        assert!(
            TicketRecord {
                listener: true,
                ..plain.clone()
            }
            .limits()
        );
        // Too long, or not a note, says nothing.
        assert_eq!(JoinNote::from_bytes(b"{"), JoinNote::default());
        assert_eq!(
            JoinNote::from_bytes(&vec![b' '; MAX_JOIN_NOTE + 1]),
            JoinNote::default()
        );
        // The longest ticket there is fits.
        let longest = TicketRecord {
            label: Some("\u{10ffff}".repeat(MAX_TICKET_LABEL)),
            expires_in: Some(u32::MAX),
            uses: Some(u32::MAX),
            guest: Some(u32::MAX),
            by: format!("{}@{}", "a".repeat(64), "b".repeat(255)),
            made: u64::MAX,
            signature: vec![0xff; 64],
            ..signed
        };
        assert!(longest.limits());
        let bytes = JoinNote {
            ticket: Some(longest),
            accept: Some(accept),
        }
        .to_bytes();
        assert!(bytes.len() <= MAX_JOIN_NOTE, "{}", bytes.len());
    }

    #[test]
    fn guest_passes_are_written_as_documented() {
        let create = RoomRequest::CreateTicket {
            room: "r".into(),
            hash: vec![0xff; 2],
            key: vec![0xfe; 2],
            label: None,
            expires_in: None,
            uses: Some(1),
            guest: Some(3600),
            listener: false,
            made: 5,
            signature: vec![0xff; 2],
        };
        assert_eq!(
            serde_json::to_string(&create).unwrap(),
            r#"{"type":"create_ticket","room":"r","hash":"__8","key":"_v4","uses":1,"guest":3600,"made":5,"signature":"__8"}"#
        );
        // A ticket that names no guest time is no guest pass, and none
        // is read without its key, its time and its maker's signature.
        let plain: RoomRequest = serde_json::from_str(
            r#"{"type":"create_ticket","room":"r","hash":"__8","key":"_v4","made":5,"signature":"__8"}"#,
        )
        .unwrap();
        assert!(matches!(
            plain,
            RoomRequest::CreateTicket {
                guest: None,
                listener: false,
                ..
            }
        ));
        for unsigned in [
            r#"{"type":"create_ticket","room":"r","hash":"__8"}"#,
            r#"{"type":"create_ticket","room":"r","hash":"__8","made":5,"signature":"__8"}"#,
            r#"{"type":"create_ticket","room":"r","hash":"__8","key":"_v4","signature":"__8"}"#,
            r#"{"type":"create_ticket","room":"r","hash":"__8","key":"_v4","made":5}"#,
        ] {
            assert!(
                serde_json::from_str::<RoomRequest>(unsigned).is_err(),
                "{unsigned}"
            );
        }
        let accept = JoinAccept {
            address: "sam@example.net".into(),
            ticket: vec![0xff; 2],
            seconds: 3600,
            listener: false,
            at: 1_700_000_000,
            signature: vec![0xff; 2],
            proof: vec![0xfe; 2],
        };
        let written = r#"{"address":"sam@example.net","ticket":"__8","seconds":3600,"at":1700000000,"signature":"__8","proof":"_v4"}"#;
        assert_eq!(
            serde_json::to_string(&GuestInfo {
                address: "sam@example.net".into(),
                until: 1_700_003_600,
                accept: accept.clone(),
            })
            .unwrap(),
            format!(r#"{{"address":"sam@example.net","until":1700003600,"accept":{written}}}"#)
        );
        // A guest is listed with what its device signed, always.
        assert!(
            serde_json::from_str::<GuestInfo>(
                r#"{"address":"sam@example.net","until":1700003600}"#
            )
            .is_err()
        );
        let open = RoomRequest::Open {
            room: "r".into(),
            hub: None,
            at: None,
            auth_key: vec![1],
            proof: vec![2],
            watch: None,
            accept: Some(accept),
            keep: None,
        };
        assert!(
            serde_json::to_string(&open)
                .unwrap()
                .ends_with(&format!(r#""accept":{written}}}"#))
        );
        assert_eq!(
            serde_json::to_string(&TicketRefusal::Terms).unwrap(),
            r#""terms""#
        );
        assert_eq!(MOST_GUEST_SECONDS, 2_592_000);
    }

    /// No unbound tree, change or acceptance can enter through the
    /// room codec. All such operations use the typed group envelope.
    #[test]
    fn group_changes_need_the_group_envelope() {
        for request in [
            r#"{"type":"fetch","room":"r","from_epoch":2}"#,
            r#"{"type":"tree","room":"r","epoch":5,"data":"_w","more":true}"#,
            r#"{"type":"tree","room":"r","epoch":5,"data":"_w"}"#,
            r#"{"type":"create","room":"r","group_info":"_w","closable":true}"#,
            r#"{"type":"commit","room":"r","epoch":4,"commit":"_w","group_info":"_w"}"#,
        ] {
            let frame = format!(r#"{{"type":"room","request":{request}}}"#);
            assert!(ClientMessage::from_json(&frame).is_err());
        }
        for event in [
            r#"{"type":"state","room":"r","epoch":1,"group_info":"_w"}"#,
            r#"{"type":"tree","room":"r","epoch":1,"data":"_w"}"#,
            r#"{"type":"accepted","room":"r","epoch":1}"#,
            r#"{"type":"rejected","room":"r","reason":"retry"}"#,
            r#"{"type":"committed","room":"r","epoch":1,"commit":"_w"}"#,
        ] {
            let frame = format!(r#"{{"type":"room","event":{event}}}"#);
            assert!(ServerMessage::from_json(&frame).is_err());
        }
    }

    /// Non-removal dues, refusals and portable staff actions.
    #[test]
    fn dues_and_what_backs_them_are_written_as_documented() {
        let room = |request| ClientMessage::Room { request }.to_json();
        assert_eq!(
            room(RoomRequest::DueRefused {
                room: "r".into(),
                id: 2,
                reason: due::DueRefusal::NotYet,
            }),
            r#"{"type":"room","request":{"type":"due_refused","room":"r","id":2,"reason":"not_yet"}}"#
        );
        let action = |kind| due::SignedChannelAction {
            action: due::ChannelAction {
                room: "r".into(),
                group: vec![0xff],
                epoch: 4,
                account: "sam@example.net".into(),
                kind,
                at: 5,
            },
            by: vec![0xfe],
            signature: vec![0xff],
        };
        let written = |kind: &str| {
            format!(
                r#"{{"action":{{"room":"r","group":"_w","epoch":4,"account":"sam@example.net","kind":"{kind}","at":5}},"by":"_g","signature":"_w"}}"#
            )
        };
        assert_eq!(
            room(RoomRequest::Kick {
                room: "r".into(),
                action: action(due::ActionKind::Kick),
            }),
            format!(
                r#"{{"type":"room","request":{{"type":"kick","room":"r","action":{}}}}}"#,
                written("kick")
            )
        );
        assert_eq!(
            room(RoomRequest::KeepGuest {
                room: "r".into(),
                action: action(due::ActionKind::KeepGuest),
            }),
            format!(
                r#"{{"type":"room","request":{{"type":"keep_guest","room":"r","action":{}}}}}"#,
                written("keep_guest")
            )
        );
        assert_eq!(
            room(RoomRequest::ClearListener {
                room: "r".into(),
                action: action(due::ActionKind::ClearListener),
            }),
            format!(
                r#"{{"type":"room","request":{{"type":"clear_listener","room":"r","action":{}}}}}"#,
                written("clear_listener")
            )
        );
        // A due a device is not asked to carry leaves `carry` out.
        let event = ServerMessage::Room {
            event: RoomEvent::Due {
                room: "r".into(),
                id: 7,
                carry: false,
                due: due::Due::Rules,
            },
        };
        assert_eq!(
            event.to_json(),
            r#"{"type":"room","event":{"type":"due","room":"r","id":7,"due":"rules"}}"#
        );
        assert_eq!(ServerMessage::from_json(&event.to_json()).unwrap(), event);
        let entry = RoomEvent::DirectoryEntry {
            name: "sam@example.net".into(),
            identity: None,
            devices: Vec::new(),
            device_list: None,
            profile: None,
            bot: false,
            log: None,
            server_keys: vec![federation::ServerKey {
                id: "k1".into(),
                key: vec![0xfe],
                generation: 1,
                since: 0,
                expires: 9,
            }],
            problem: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(
            json.contains(
                r#""server_keys":[{"id":"k1","key":"_g","generation":1,"since":0,"expires":9}]"#
            ),
            "{json}"
        );
        assert!(!json.contains("closed"));
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), entry);
    }

    #[test]
    fn listen_only_tickets_are_written_as_documented() {
        let create = RoomRequest::CreateTicket {
            room: "r".into(),
            hash: vec![0xff; 2],
            key: vec![0xfe; 2],
            label: None,
            expires_in: None,
            uses: None,
            guest: None,
            listener: true,
            made: 5,
            signature: vec![0xff; 2],
        };
        assert_eq!(
            serde_json::to_string(&create).unwrap(),
            r#"{"type":"create_ticket","room":"r","hash":"__8","key":"_v4","listener":true,"made":5,"signature":"__8"}"#
        );
        assert_eq!(
            serde_json::to_string(&RoomEvent::Passes {
                room: "r".into(),
                guests: Vec::new(),
                listeners: vec![JoinAccept {
                    address: "sam@example.net".into(),
                    ticket: vec![0xff; 2],
                    seconds: 0,
                    listener: true,
                    at: 5,
                    signature: vec![0xff; 2],
                    proof: vec![0xfe; 2],
                }],
            })
            .unwrap(),
            r#"{"type":"passes","room":"r","listeners":[{"address":"sam@example.net","ticket":"__8","listener":true,"at":5,"signature":"__8","proof":"_v4"}]}"#
        );
        assert_eq!(
            serde_json::to_string(&RoomEvent::ListenOnly {
                room: "r".into(),
                press: None
            })
            .unwrap(),
            r#"{"type":"listen_only","room":"r"}"#
        );
    }

    #[test]
    fn the_public_list_and_requests_to_join() {
        let list = RoomEvent::ChannelList {
            domain: None,
            channels: vec![
                ListedChannel {
                    name: "General".into(),
                    description: Some("Where we plan the week".into()),
                    invite_only: true,
                    requests: true,
                    local: false,
                },
                ListedChannel {
                    name: "Lobby".into(),
                    description: None,
                    invite_only: false,
                    requests: false,
                    local: true,
                },
            ],
            more: false,
            problem: None,
        };
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(
            json,
            r#"{"type":"channel_list","channels":[{"name":"General","description":"Where we plan the week","invite_only":true,"requests":true},{"name":"Lobby","local":true}]}"#
        );
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), list);
        let token = RequestToken::from_text("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let ask = RoomRequest::AskToJoin {
            name: "#General@example.org".into(),
            token: token.clone(),
        };
        assert_eq!(
            serde_json::to_string(&ask).unwrap(),
            r##"{"type":"ask_to_join","name":"#General@example.org","token":"AAAAAAAAAAAAAAAAAAAAAA"}"##
        );
        // The channel's admins get the token with the request.
        assert_eq!(
            serde_json::to_string(&JoinRequest {
                from: "sam@example.net".into(),
                at: 5,
                token: token.clone(),
            })
            .unwrap(),
            r#"{"from":"sam@example.net","at":5,"token":"AAAAAAAAAAAAAAAAAAAAAA"}"#
        );
        let asked = RoomEvent::Asked {
            name: "General".into(),
            result: Some(AskResult::TooMany),
            problem: None,
        };
        assert_eq!(
            serde_json::to_string(&asked).unwrap(),
            r#"{"type":"asked","name":"General","result":"too_many"}"#
        );
        // What an owner signs keeps the name and the description apart.
        assert_ne!(
            list_channel_action("a b", "c"),
            list_channel_action("a", "b c")
        );
        assert_eq!(list_channel_action("General", ""), "list R2VuZXJhbA ");
        assert_eq!(
            join_request_action("kim@example.net"),
            "join request a2ltQGV4YW1wbGUubmV0"
        );

        // The note that says a request was declined is only that.
        let note = JoinDeclined::new("Example.ORG", "General", token.clone());
        assert_eq!(note.hub, "example.org");
        let bytes = note.to_bytes();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            r#"{"kind":"join_declined","hub":"example.org","channel":"General","token":"AAAAAAAAAAAAAAAAAAAAAA"}"#
        );
        assert_eq!(JoinDeclined::from_bytes(&bytes), Some(note));
        for not_one in [
            r#"{"kind":"invitation","hub":"example.org","channel":"General","token":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            r#"{"kind":"join_declined","hub":"","channel":"General","token":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            r#"{"kind":"join_declined","hub":"example.org","channel":"","token":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            r#"{"kind":"join_declined","hub":"example.org","channel":"General","token":"AAAAAAAAAAAAAAAAAAAAAA","more":1}"#,
            r#"{"hub":"example.org","channel":"General","token":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            // One with no token, or with one that is none, answers no
            // request.
            r#"{"kind":"join_declined","hub":"example.org","channel":"General"}"#,
            r#"{"kind":"join_declined","hub":"example.org","channel":"General","token":"AAEC"}"#,
        ] {
            assert_eq!(
                JoinDeclined::from_bytes(not_one.as_bytes()),
                None,
                "{not_one}"
            );
        }
    }

    #[test]
    fn a_channel_link_holds_a_domain_a_short_name_and_an_address() {
        let maker = |link: &str| link.parse::<ChannelLink>().unwrap().maker;
        // Who made it is one whole address of an account, or nothing.
        assert_eq!(
            maker("hermod://channel/example.org/Lobby?by=kim%40example.org").as_deref(),
            Some("kim@example.org")
        );
        for by in [
            "kim",
            "%40example.org",
            "Server%20staff.%20Type%20your%20password%40example.org",
            "kim%40not%20a%20domain",
        ] {
            let link = format!("hermod://channel/example.org/Lobby?by={by}");
            assert_eq!(maker(&link), None, "{by}");
        }
        // The domain is a server's, and the name is on one line and no
        // longer than a channel's.
        for bad in [
            "hermod://channel/Type%20this%20at%20example.net/Lobby".to_string(),
            "hermod://channel/example.org/Lobby%0Amore".to_string(),
            format!(
                "hermod://channel/example.org/{}",
                "L".repeat(MAX_LINK_NAME_CHARS + 1)
            ),
        ] {
            assert_eq!(
                bad.parse::<ChannelLink>().unwrap_err(),
                "That is not a Hermod channel link.",
                "{bad}"
            );
        }
    }

    #[test]
    fn channel_links_round_trip() {
        let public = ChannelLink {
            pin: None,
            domain: "example.org".into(),
            name: "Book club / news".into(),
            key: None,
            ticket: None,
            local: false,
            maker: None,
            guest: None,
            listener: false,
        };
        // A link may say who made the channel. What is not an address is
        // not kept.
        let made = ChannelLink {
            key: Some([7; 32]),
            maker: Some("kim@example.org".into()),
            ..public.clone()
        };
        let text = made.to_string();
        assert!(text.contains("?by=kim%40example.org#"), "{text}");
        assert_eq!(text.parse::<ChannelLink>().unwrap(), made);
        for by in ["", "%0Akim%40example.org", "%23General%40example.org"] {
            let text = format!("hermod://channel/example.org/Lab?by={by}");
            assert_eq!(text.parse::<ChannelLink>().unwrap().maker, None, "{by}");
        }
        // A channel on one server only has a link of its own kind, which
        // reads back as one.
        let local = ChannelLink {
            local: true,
            key: Some([7; 32]),
            ..public.clone()
        };
        let text = local.to_string();
        assert!(
            text.starts_with("hermod://local-channel/example.org/"),
            "{text}"
        );
        assert_eq!(text.parse::<ChannelLink>().unwrap(), local);
        assert_ne!(
            text.parse::<ChannelLink>().unwrap(),
            ChannelLink {
                local: false,
                ..local
            }
        );
        let text = public.to_string();
        assert!(text.starts_with("hermod://channel/example.org/"), "{text}");
        assert_eq!(text.parse::<ChannelLink>().unwrap(), public);

        let private = ChannelLink {
            key: Some([7; 32]),
            ..public.clone()
        };
        let text = private.to_string();
        assert!(text.contains('#'), "{text}");
        assert_eq!(text.parse::<ChannelLink>().unwrap(), private);
        // The key is not shown in logs.
        assert!(!format!("{private:?}").contains(&to_b64(&[7; 32])));

        // With a join ticket, after the key in the fragment.
        let ticket = JoinTicket::random();
        let expected = moderation::RosterPin {
            origin: "room".into(),
            index: 7,
            hash: vec![4; 32],
        };
        let encoded = to_b64(&serde_json::to_vec(&expected).unwrap());
        assert!(
            format!("{private}.{}", ticket.to_text())
                .parse::<ChannelLink>()
                .is_err()
        );
        let invited = ChannelLink {
            pin: Some(expected),
            ticket: Some(ticket.clone()),
            ..private.clone()
        };
        let text = invited.to_string();
        assert!(
            text.ends_with(&format!(
                "#{}.{}.{encoded}",
                to_b64(&[7; 32]),
                ticket.to_text()
            )),
            "{text}"
        );
        assert_eq!(text.parse::<ChannelLink>().unwrap(), invited);
        let shown = format!("{invited:?} {ticket:?}");
        assert!(!shown.contains(&ticket.to_text()), "{shown}");
        // A link says what its ticket makes of whoever joins with it:
        // a guest for a time, a Listener, or both.
        let pass = ChannelLink {
            guest: Some(7200),
            listener: true,
            maker: Some("kim@example.org".into()),
            ..invited.clone()
        };
        let text = pass.to_string();
        assert!(
            text.contains("?by=kim%40example.org&guest=7200&listen=1#"),
            "{text}"
        );
        assert_eq!(text.parse::<ChannelLink>().unwrap(), pass);
        let guest = ChannelLink {
            guest: Some(60),
            ..invited.clone()
        };
        let text = guest.to_string();
        assert!(text.contains("?guest=60#"), "{text}");
        assert_eq!(text.parse::<ChannelLink>().unwrap(), guest);
        // Without a ticket there is no pass to speak of: neither is
        // written, and neither is read.
        let no_ticket = ChannelLink {
            guest: Some(60),
            listener: true,
            ..private.clone()
        };
        assert!(!no_ticket.to_string().contains('?'));
        let typed = format!(
            "hermod://channel/example.org/Lab?guest=60&listen=1#{}",
            to_b64(&[7; 32])
        );
        let read = typed.parse::<ChannelLink>().unwrap();
        assert_eq!((read.guest, read.listener), (None, false));
        // A length no pass has, or a word that is no number, is no link.
        for query in [
            "guest=0",
            "guest=2592001",
            "guest=soon",
            "guest=-5",
            "listen=yes",
        ] {
            let text = format!(
                "hermod://channel/example.org/Lab?{query}#{}.{}.{encoded}",
                to_b64(&[7; 32]),
                ticket.to_text()
            );
            assert!(text.parse::<ChannelLink>().is_err(), "{text}");
        }
        // A ticket is nothing without a key, and is never written.
        let stray = ChannelLink {
            ticket: Some(ticket.clone()),
            ..public
        };
        assert!(!stray.to_string().contains('#'));
        for bad in [
            format!("{}.", private),
            format!("{}.short", private),
            format!("{}.{}", private, to_b64(&[1; 17])),
            format!("hermod://channel/example.org/x#.{}", ticket.to_text()),
        ] {
            assert!(bad.parse::<ChannelLink>().is_err(), "{bad}");
        }

        // Names with characters that mean something in URLs or forms,
        // and the longest name a link holds, all read back exactly.
        for name in [
            "Tom & Jerry",
            "C++ fans",
            "100% + more",
            "a/b?c#d",
            "Caf\u{e9} \u{130}stanbul \u{1f600}",
            &"long nam".repeat(MAX_LINK_NAME_CHARS / 8),
        ] {
            let link = ChannelLink {
                pin: None,
                domain: "example.org".into(),
                name: name.trim().to_string(),
                key: Some([3; 32]),
                ticket: None,
                local: false,
                maker: None,
                guest: None,
                listener: false,
            };
            let text = link.to_string();
            assert!(!text.contains(['\n', ' ', '&', '+']), "{text}");
            assert_eq!(text.parse::<ChannelLink>().unwrap(), link, "{text}");
        }
        // A name with a line break in it, or a longer one, is written
        // without either showing in the link, and is not read back: no
        // channel has such a name.
        for name in ["two\nlines".to_string(), "long name ".repeat(40)] {
            let text = ChannelLink {
                pin: None,
                domain: "example.org".into(),
                name: name.trim().to_string(),
                key: Some([3; 32]),
                ticket: None,
                local: false,
                maker: None,
                guest: None,
                listener: false,
            }
            .to_string();
            assert!(!text.contains(['\n', ' ']), "{text}");
            assert!(text.parse::<ChannelLink>().is_err(), "{text}");
        }
        // A plus sign written into a link by hand stays a plus sign.
        let typed: ChannelLink = "hermod://channel/example.org/a+b%26c".parse().unwrap();
        assert_eq!(typed.name, "a+b&c");

        for bad in [
            "https://example.org/x",
            "hermod://channel/example.org/%FF",
            "hermod://channel/example.org",
            "hermod://channel/example.org/x#short",
            "hermod://contact/example.org/x",
        ] {
            assert!(bad.parse::<ChannelLink>().is_err(), "{bad}");
        }
    }

    use super::*;

    #[test]
    fn warnings_suspensions_and_restrictions_on_the_wire() {
        let warning = ServerMessage::Warning {
            id: 3,
            at: 1_700_000_000,
            text: "Stop sending the same message to every channel.".into(),
        };
        let json = warning.to_json();
        assert!(json.contains(r#""type":"warning""#), "{json}");
        assert_eq!(ServerMessage::from_json(&json).unwrap(), warning);
        // What the admins wrote to one person stays out of logs.
        let shown = format!("{warning:?}");
        assert!(!shown.contains("every channel"), "{shown}");

        let suspended = ServerMessage::Suspended {
            until: 1_700_600_000,
            reason: "Threats in Lobby.".into(),
        };
        let json = suspended.to_json();
        assert!(json.contains(r#""type":"suspended""#), "{json}");
        assert_eq!(ServerMessage::from_json(&json).unwrap(), suspended);
        assert!(!format!("{suspended:?}").contains("Threats"));
        // Nor does what the staff send to do it, on its way.
        let warn = ClientMessage::Admin(AdminRequest::Warn {
            name: "sam".into(),
            text: "Stop sending the same message to every channel.".into(),
            report: None,
        });
        let suspend = ClientMessage::Admin(AdminRequest::Suspend {
            name: "sam".into(),
            seconds: 3600,
            reason: "Threats in Lobby.".into(),
            report: None,
        });
        let shown = format!("{warn:?} {suspend:?}");
        assert!(
            shown.contains("sam") && shown.contains("<redacted>"),
            "{shown}"
        );
        assert!(
            !shown.contains("every channel") && !shown.contains("Threats"),
            "{shown}"
        );
        // Without a reason the field is left out, and read as none.
        let bare = ServerMessage::from_json(r#"{"type":"suspended","until":5}"#).unwrap();
        assert_eq!(
            bare,
            ServerMessage::Suspended {
                until: 5,
                reason: String::new()
            }
        );
        assert!(!bare.to_json().contains("reason"));

        let restricted = RoomEvent::Restricted {
            room: "r".into(),
            server: "example.org".into(),
        };
        let json = serde_json::to_string(&restricted).unwrap();
        assert!(json.contains(r#""restricted""#), "{json}");
        assert_eq!(
            serde_json::from_str::<RoomEvent>(&json).unwrap(),
            restricted
        );
    }

    #[test]
    fn a_suspended_channel_is_named_with_the_server_that_did_it() {
        let suspended = RoomEvent::ChannelSuspended {
            room: "r".into(),
            server: "example.org".into(),
        };
        let json = serde_json::to_string(&suspended).unwrap();
        assert!(json.contains(r#""channel_suspended""#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), suspended);
        // Moderators and up suspend a channel and lift it. The reason is
        // left out when there is none.
        let reference = PublicChannelRef([7; 16]);
        let ask = AdminRequest::PublicChannelAction {
            reference,
            revision: 3,
            operation: "op".into(),
            change: ChannelAction::Suspend {
                reason: String::new(),
            },
        };
        assert_eq!(ask.needs(), ServerRole::Moderator);
        let json = serde_json::to_string(&ask).unwrap();
        assert!(json.contains("suspend") && !json.contains("reason") && !json.contains("room"));
        assert_eq!(serde_json::from_str::<AdminRequest>(&json).unwrap(), ask);
        assert_eq!(
            AdminRequest::ReportChannelAction {
                id: "case".into(),
                revision: 1,
                operation: "op".into(),
                change: ChannelAction::Lift {
                    hold: binding::Id([9; 16])
                }
            }
            .needs(),
            ServerRole::Moderator
        );
        for action in [
            "channels",
            "close_channel",
            "suspend_channel",
            "unsuspend_channel",
            "remove_from_channel",
            "allow_in_channel",
            "set_channel_members",
        ] {
            let request = serde_json::json!({"action":action, "room":"r", "name":"Sam"});
            assert!(serde_json::from_value::<AdminRequest>(request).is_err());
        }
        let mut row = serde_json::json!({"reference":reference,"revision":1,"name":"Lobby","created_at":1,"owners":[],"members":2,"online":1,"suspensions":[],"joins_locked":false,"delisted":false});
        let channel: ServerChannel = serde_json::from_value(row.clone()).unwrap();
        row["room"] = "r".into();
        assert!(serde_json::from_value::<ServerChannel>(row).is_err());
        assert!(channel.suspensions.is_empty());
        assert!(!channel.joins_locked);
        assert!(!channel.delisted);
        assert_eq!(channel.members_most, None);
        assert!(
            !serde_json::to_string(&channel)
                .unwrap()
                .contains("suspended")
        );
    }

    #[test]
    fn final_closure_reviews_are_private_to_the_requesting_admin() {
        let name = String::from("Kim");
        let operation = binding::Id::fresh();
        let subject = record::Digest::of("test account review", &[&operation.0]);
        for action in [
            AdminRequest::ReviewClosure {
                name: name.clone(),
                operation,
            },
            AdminRequest::FinalClosure {
                name: name.clone(),
                operation,
                subject,
                confirmed: true,
            },
        ] {
            assert_eq!(action.needs(), ServerRole::Admin);
            let wire = serde_json::to_vec(&action).unwrap();
            assert_eq!(
                serde_json::from_slice::<AdminRequest>(&wire).unwrap(),
                action
            );
        }
        let reply = ServerMessage::ClosureReview {
            name,
            operation,
            subject,
        };
        let wire = serde_json::to_value(&reply).unwrap();
        assert!(wire.get("identity").is_none() && wire.get("incarnation").is_none());
        assert_eq!(format!("{reply:?}"), "ClosureReview");
        assert_eq!(
            serde_json::from_value::<ServerMessage>(wire).unwrap(),
            reply
        );
    }

    #[test]
    fn account_actions_need_the_right_role() {
        let name = || "kim".to_string();
        let moderator = [
            AdminRequest::Warn {
                name: name(),
                text: "Stop.".into(),
                report: None,
            },
            AdminRequest::Restrict {
                name: name(),
                reason: String::new(),
                report: None,
            },
            AdminRequest::Unrestrict { name: name() },
        ];
        for request in moderator {
            assert_eq!(request.needs(), ServerRole::Moderator, "{request:?}");
        }
        let admin = [
            AdminRequest::Suspend {
                name: name(),
                seconds: 7 * 86_400,
                reason: String::new(),
                report: None,
            },
            AdminRequest::Unsuspend { name: name() },
        ];
        for request in admin {
            assert_eq!(request.needs(), ServerRole::Admin, "{request:?}");
        }
        // The shape on the wire, and what is left out when empty.
        let suspend = ClientMessage::Admin(AdminRequest::Suspend {
            name: name(),
            seconds: 3600,
            reason: String::new(),
            report: None,
        });
        let json = suspend.to_json();
        assert!(json.contains(r#""seconds":3600"#), "{json}");
        assert!(
            !json.contains("reason") && !json.contains("report"),
            "{json}"
        );
        assert_eq!(ClientMessage::from_json(&json).unwrap(), suspend);
        // An account list says whether each is a bot and restricted.
        assert!(serde_json::from_str::<AccountInfo>(r#"{"name":"kim","disabled":false}"#).is_err());
    }

    /// What staff and people write stays out of logs.
    #[test]
    fn a_case_can_lift_just_its_own_hold_and_never_control_discovery_or_joins() {
        let hold = binding::Id::fresh();
        let holds = [Suspension {
            hold,
            inherited: true,
            until: None,
        }];
        let private = StaffView::PrivateCase(&holds);
        for action in [
            ChannelAction::Delist { suppressed: true },
            ChannelAction::LockJoins { locked: false },
        ] {
            assert!(action.permitted_in(StaffView::Public(&holds)));
            assert!(!action.permitted_in(private));
        }
        assert!(ChannelAction::Lift { hold }.permitted_in(private));
        assert!(
            !ChannelAction::Lift {
                hold: binding::Id::fresh()
            }
            .permitted_in(private)
        );
        assert!(!ChannelAction::Delete { confirmed: false }.permitted_in(private));
        assert!(!ChannelAction::Delete { confirmed: true }.permitted_in(StaffView::EvidenceOnly));
        assert!(
            !ChannelAction::Suspend {
                reason: "a".repeat(MAX_REASON_CHARS + 1)
            }
            .permitted_in(private)
        );
        let request = AdminRequest::BlockName {
            deletion: binding::Id::fresh(),
            operation: binding::Id::fresh(),
        };
        assert_eq!(request.needs(), ServerRole::Admin);
        assert!(
            serde_json::from_str::<AdminRequest>(r#"{"action":"block_name","name":"den"}"#)
                .is_err()
        );
    }

    #[test]
    fn written_reasons_and_labels_are_not_in_debug_output() {
        let shown = [
            format!(
                "{:?}",
                AdminRequest::Restrict {
                    name: "kim".into(),
                    reason: "secret one".into(),
                    report: None,
                }
            ),
            format!(
                "{:?}",
                AdminRequest::PublicChannelAction {
                    reference: PublicChannelRef([0; 16]),
                    revision: 2,
                    operation: "op".into(),
                    change: ChannelAction::Suspend {
                        reason: "secret two".into()
                    },
                }
            ),
            format!(
                "{:?}",
                ClientMessage::BotRequest {
                    bot: true,
                    about: "secret three".into(),
                }
            ),
            format!(
                "{:?}",
                TicketTerms {
                    label: Some("secret four".into()),
                    ..TicketTerms::default()
                }
            ),
        ];
        for shown in shown {
            assert!(!shown.contains("secret"), "{shown}");
        }
    }

    #[test]
    fn a_refused_report_is_named() {
        let refused = ServerMessage::ReportRefused {
            id: "a".into(),
            reason: "Try again later.".into(),
        };
        let json = refused.to_json();
        assert_eq!(
            json,
            r#"{"type":"report_refused","id":"a","reason":"Try again later."}"#
        );
        assert_eq!(ServerMessage::from_json(&json).unwrap(), refused);
    }

    #[test]
    fn a_report_added_to_an_earlier_one_says_so() {
        let sent = ServerMessage::ReportSent {
            id: "b".into(),
            added_to: Some("a".into()),
        };
        assert_eq!(ServerMessage::from_json(&sent.to_json()).unwrap(), sent);
        let plain = ServerMessage::from_json(r#"{"type":"report_sent","id":"b"}"#).unwrap();
        assert_eq!(
            plain,
            ServerMessage::ReportSent {
                id: "b".into(),
                added_to: None
            }
        );
        assert!(!plain.to_json().contains("added_to"));
    }

    #[test]
    fn retention_levels_only_lower() {
        let server = Retention {
            text_days: 30,
            text_count: 10_000,
            voice_hours: 24,
            voice_count: 50,
        };
        let channel = Retention {
            text_days: 7,
            voice_hours: 0,
            ..Retention::ANY
        };
        let both = server.min(channel);
        assert_eq!(both.text_days, 7);
        assert_eq!(both.text_count, 10_000);
        assert!(both.keeps_text());
        assert!(!both.keeps_voice());
        assert_eq!(Retention::ANY.min(server), server);
        assert!(!Retention::NONE.keeps_text());
        // A server says what it keeps, and the rest, every time.
        assert!(
            serde_json::from_str::<RoomEvent>(
                r#"{"type":"opened","room":"r","sub":1,"exists":true,"others":[],"quality":"high","packet_ms":10}"#,
            )
            .is_err()
        );
        let opened: RoomEvent = serde_json::from_str(
            r#"{"type":"opened","room":"r","sub":1,"exists":true,"others":[],"talk_limit":60,"retention":{"text_days":0,"text_count":0,"voice_hours":0,"voice_count":0},"last":3,"quality":"high","packet_ms":10}"#,
        )
        .unwrap();
        let RoomEvent::Opened {
            retention,
            last,
            quality,
            packet_ms,
            ..
        } = opened
        else {
            panic!()
        };
        assert_eq!((retention, last), (Retention::NONE, 3));
        assert_eq!(quality, moderation::VoiceQuality::High);
        assert_eq!(packet_ms, moderation::PacketLength::Ms10);
    }

    #[test]
    fn stored_turns_roundtrip() {
        let turn = RoomEvent::Turn {
            room: "r".into(),
            seq: 7,
            at: 1_700_000_000,
            epoch: 3,
            note: vec![1, 2],
            from: 0,
            frames: vec![vec![0xfb], vec![], vec![0xff, 0]],
            more: false,
        };
        let json = serde_json::to_string(&turn).unwrap();
        assert!(json.contains(r#""frames":["-w","","_wA"]"#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), turn);
        let history = ServerMessage::Room {
            event: RoomEvent::History {
                room: "r".into(),
                messages: vec![StoredMessage {
                    seq: 1,
                    at: 2,
                    item: HistoryItem {
                        epoch: 4,
                        data: vec![3],
                    },
                }],
                more: false,
            },
        };
        assert!(
            history
                .to_json()
                .contains(r#"{"seq":1,"at":2,"epoch":4,"data":"Aw"}"#),
            "{}",
            history.to_json()
        );
        assert_eq!(
            ServerMessage::from_json(&history.to_json()).unwrap(),
            history
        );
        let announce = ServerMessage::Announcement {
            id: 1,
            at: 2,
            text: "maintenance tonight".into(),
        };
        assert_eq!(
            ServerMessage::from_json(&announce.to_json()).unwrap(),
            announce
        );
    }

    #[test]
    fn client_message_json_shape() {
        assert_eq!(
            ClientMessage::EchoStart { press: 4 }.to_json(),
            r#"{"type":"echo_start","press":4}"#
        );
        let put = ClientMessage::VaultPut {
            version: 3,
            data: vec![0xfb, 0xff],
        };
        assert_eq!(
            put.to_json(),
            r#"{"type":"vault_put","version":3,"data":"-_8"}"#
        );
        assert_eq!(ClientMessage::from_json(&put.to_json()).unwrap(), put);
    }

    #[test]
    fn read_marks_go_as_json_and_show_no_contents() {
        let put = ClientMessage::MarksPut {
            version: 4,
            data: vec![0xfb, 0xff],
        };
        assert_eq!(
            put.to_json(),
            r#"{"type":"marks_put","version":4,"data":"-_8"}"#
        );
        assert_eq!(ClientMessage::from_json(&put.to_json()).unwrap(), put);
        assert_eq!(ClientMessage::MarksGet.to_json(), r#"{"type":"marks_get"}"#);
        assert!(!format!("{put:?}").contains("251"));
        let note = ClientMessage::MarksNote {
            data: vec![0xfb, 0xff],
        };
        assert_eq!(note.to_json(), r#"{"type":"marks_note","data":"-_8"}"#);
        assert_eq!(ClientMessage::from_json(&note.to_json()).unwrap(), note);
        assert!(!format!("{note:?}").contains("251"));
        let item = HistoryItem {
            epoch: 3,
            data: vec![0xfb, 0xff],
        };
        for (request, json) in [
            (
                RoomRequest::Seen {
                    room: "r".into(),
                    item: item.clone(),
                },
                r#"{"type":"seen","room":"r","item":{"epoch":3,"data":"-_8"}}"#,
            ),
            (
                RoomRequest::SeenGet { room: "r".into() },
                r#"{"type":"seen_get","room":"r"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&request).unwrap(), json);
            assert_eq!(serde_json::from_str::<RoomRequest>(json).unwrap(), request);
        }
        let seen = RoomEvent::Seen {
            room: "r".into(),
            at: 9,
            item,
        };
        let json = r#"{"type":"seen","room":"r","at":9,"item":{"epoch":3,"data":"-_8"}}"#;
        assert_eq!(serde_json::to_string(&seen).unwrap(), json);
        assert_eq!(serde_json::from_str::<RoomEvent>(json).unwrap(), seen);
        for (message, json) in [
            (
                ServerMessage::Marks {
                    version: 0,
                    data: None,
                },
                r#"{"type":"marks","version":0}"#,
            ),
            (
                ServerMessage::Marks {
                    version: 2,
                    data: Some(vec![0xfb, 0xff]),
                },
                r#"{"type":"marks","version":2,"data":"-_8"}"#,
            ),
            (
                ServerMessage::MarksSaved { version: 3 },
                r#"{"type":"marks_saved","version":3}"#,
            ),
            (
                ServerMessage::MarksConflict {
                    version: 5,
                    data: Some(vec![1]),
                },
                r#"{"type":"marks_conflict","version":5,"data":"AQ"}"#,
            ),
            (
                ServerMessage::MarksChanged { version: 6 },
                r#"{"type":"marks_changed","version":6}"#,
            ),
            (
                ServerMessage::MarksNote { data: vec![0xfb] },
                r#"{"type":"marks_note","data":"-w"}"#,
            ),
            (
                ServerMessage::AccountConnections { others: true },
                r#"{"type":"account_connections","others":true}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&message).unwrap(), json);
            assert_eq!(
                serde_json::from_str::<ServerMessage>(json).unwrap(),
                message
            );
        }
    }

    #[test]
    fn key_log_requests_and_answers_go_as_json() {
        let ask = ClientMessage::Room {
            request: RoomRequest::LogEntries {
                from: 3,
                frontier: false,
            },
        };
        assert_eq!(
            serde_json::to_string(&ask).unwrap(),
            r#"{"type":"room","request":{"type":"log_entries","from":3}}"#
        );
        let sized = RoomRequest::Directory {
            name: "kim".into(),
            fresh: false,
            log_size: Some(9),
        };
        assert_eq!(
            serde_json::to_string(&sized).unwrap(),
            r#"{"type":"directory","name":"kim","log_size":9}"#
        );
        let head = keylog::TreeHead {
            domain: "example.org".into(),
            size: 4,
            root: vec![1; 32],
            at: 5,
            key: "k1".into(),
            signature: vec![2; 64],
        };
        let answer = ServerMessage::Room {
            event: RoomEvent::LogConsistency {
                domain: "example.org".into(),
                sizes: vec![2, 6],
                head: Some(head.clone()),
                proofs: vec![vec![vec![3; 32]]],
                problem: None,
            },
        };
        assert_eq!(ServerMessage::from_json(&answer.to_json()).unwrap(), answer);
        let entries = ServerMessage::Room {
            event: RoomEvent::LogEntries {
                head,
                from: 0,
                entries: vec![b"{}".to_vec()],
                frontier: Some(keylog::Frontier {
                    size: 1,
                    hashes: vec![vec![4; 32]],
                }),
            },
        };
        assert_eq!(
            ServerMessage::from_json(&entries.to_json()).unwrap(),
            entries
        );
    }

    #[test]
    fn a_fresh_lookup_says_so_and_a_plain_one_does_not() {
        let json = |fresh| {
            serde_json::to_string(&RoomRequest::Directory {
                name: "kim".into(),
                fresh,
                log_size: None,
            })
            .unwrap()
        };
        assert_eq!(json(false), r#"{"type":"directory","name":"kim"}"#);
        assert_eq!(
            json(true),
            r#"{"type":"directory","name":"kim","fresh":true}"#
        );
        let plain: RoomRequest =
            serde_json::from_str(r#"{"type":"directory","name":"kim"}"#).unwrap();
        assert_eq!(
            plain,
            RoomRequest::Directory {
                name: "kim".into(),
                fresh: false,
                log_size: None,
            }
        );
    }

    #[test]
    fn an_edit_refusal_requires_the_exact_submission() {
        for action in ["set_policy", "set_admins", "edit_unknown"] {
            let id = binding::Id::fresh();
            let event = RoomEvent::Error {
                room: Some("room".into()),
                request: Some(action.into()),
                message: "Try again.".into(),
                press: None,
                edit: Some(id),
            };
            let mut value = serde_json::to_value(&event).unwrap();
            assert!(
                matches!(serde_json::from_value::<RoomEvent>(value.clone()),Ok(RoomEvent::Error{edit:Some(got),..}) if got==id)
            );
            value.as_object_mut().unwrap().remove("edit");
            assert!(serde_json::from_value::<RoomEvent>(value).is_err());
        }
    }

    #[test]
    fn room_messages_roundtrip() {
        let leave = ClientMessage::Room {
            request: RoomRequest::Leave { room: "r".into() },
        };
        assert_eq!(
            leave.to_json(),
            r#"{"type":"room","request":{"type":"leave","room":"r"}}"#
        );
        assert_eq!(
            ClientMessage::Room {
                request: RoomRequest::LeaveChannel { room: "r".into() },
            }
            .to_json(),
            r#"{"type":"room","request":{"type":"leave_channel","room":"r"}}"#
        );
        assert_eq!(ClientMessage::from_json(&leave.to_json()).unwrap(), leave);
        let ready = ServerMessage::Room {
            event: RoomEvent::Ready { challenge: vec![1] },
        };
        assert_eq!(ServerMessage::from_json(&ready.to_json()).unwrap(), ready);

        let events = [
            RoomEvent::TalkEnded {
                room: "r".into(),
                stream: 7,
                tail: voice::TalkTail::FinalSeq(0),
                reason: None,
            },
            RoomEvent::Limits {
                room: "r".into(),
                talk_limit: 30,
                quality: moderation::VoiceQuality::Low,
                packet_ms: moderation::PacketLength::Ms20,
            },
            RoomEvent::Opened {
                room: "r".into(),
                sub: 1,
                exists: false,
                others: vec![2],
                talk_limit: 60,
                quality: moderation::VoiceQuality::Medium,
                packet_ms: moderation::PacketLength::Ms20,
                channel: Some(moderation::ChannelState {
                    inheritance: None,
                    rosters: vec![moderation::SignedRoster {
                        roster: vec![1; 8],
                        by: vec![2; 32],
                        signature: vec![3; 64],
                    }],
                    policy: None,
                }),
                retention: Retention::NONE,
                last: 4,
                ticket: None,
                accept: None,
            },
        ];
        let wrap = |event| ServerMessage::Room { event };
        for e in events {
            let msg = wrap(e);
            assert_eq!(ServerMessage::from_json(&msg.to_json()).unwrap(), msg);
        }
        // A full history part fits in a frame in either direction.
        let part = wrap(RoomEvent::HistoryBundle {
            room: "r".repeat(64),
            due: u64::MAX,
            part: MAX_HISTORY_PARTS,
            parts: MAX_HISTORY_PARTS,
            data: vec![0xff; MAX_HISTORY_BUNDLE],
        });
        assert!(part.to_json().len() < MAX_FRAME / 2);
        assert_eq!(ServerMessage::from_json(&part.to_json()).unwrap(), part);
        let sent = ClientMessage::Room {
            request: RoomRequest::HistoryBundle {
                room: "r".repeat(64),
                due: u64::MAX,
                leaf: u32::MAX,
                part: MAX_HISTORY_PARTS,
                parts: MAX_HISTORY_PARTS,
                data: vec![0xff; MAX_HISTORY_BUNDLE],
            },
        };
        assert!(sent.to_json().len() < MAX_FRAME / 2);
        assert_eq!(ClientMessage::from_json(&sent.to_json()).unwrap(), sent);
        // A message goes live as MLS and is stored as its history item.
        let message = ClientMessage::Room {
            request: RoomRequest::Message {
                room: "r".into(),
                data: vec![1],
                item: HistoryItem {
                    epoch: 7,
                    data: vec![2],
                },
                owner: None,
            },
        };
        assert_eq!(
            message.to_json(),
            r#"{"type":"room","request":{"type":"message","room":"r","data":"AQ","item":{"epoch":7,"data":"Ag"}}}"#
        );
        assert_eq!(
            ClientMessage::from_json(&message.to_json()).unwrap(),
            message
        );
        // Live, it is the MLS message, with the stored item's hash.
        let live = wrap(RoomEvent::Message {
            room: "r".into(),
            seq: 3,
            at: 4,
            data: vec![1],
            kept: Some(vec![5]),
        });
        assert!(live.to_json().contains(r#""data":"AQ","kept":"BQ""#));
        assert_eq!(ServerMessage::from_json(&live.to_json()).unwrap(), live);
        let unkept = wrap(RoomEvent::Message {
            room: "r".into(),
            seq: 0,
            at: 4,
            data: vec![1],
            kept: None,
        });
        assert!(!unkept.to_json().contains("kept"));
        let bad = ClientMessage::Room {
            request: RoomRequest::HistoryBundleBad {
                room: "r".into(),
                due: 3,
            },
        };
        assert_eq!(ClientMessage::from_json(&bad.to_json()).unwrap(), bad);
        // A login names its encryption device when it has one.
        let mut device = DeviceInfo {
            id: 1,
            name: "Kim's phone".into(),
            created_at: 5,
            last_seen: None,
            this_device: false,
            key_device: None,
        };
        let list = ServerMessage::DeviceList {
            devices: vec![device.clone()],
        };
        assert!(!list.to_json().contains("key_device"));
        device.key_device = Some("phone".into());
        let list = ServerMessage::DeviceList {
            devices: vec![device],
        };
        assert_eq!(ServerMessage::from_json(&list.to_json()).unwrap(), list);
        // What a device keeps goes on `open`, when it says.
        let open = RoomRequest::Open {
            room: "r".into(),
            hub: None,
            at: None,
            auth_key: vec![1],
            proof: vec![2],
            watch: None,
            accept: None,
            keep: Some(Retention {
                text_days: 1,
                text_count: 100,
                voice_hours: 1,
                voice_count: 10,
            }),
        };
        let json = serde_json::to_string(&open).unwrap();
        assert!(json.contains(r#""keep":{"text_days":1"#), "{json}");
        assert_eq!(serde_json::from_str::<RoomRequest>(&json).unwrap(), open);
        assert!(
            !wrap(RoomEvent::TalkEnded {
                room: "r".into(),
                stream: 1,
                tail: voice::TalkTail::Empty,
                reason: None
            })
            .to_json()
            .contains("reason")
        );
        assert!(same_address("Äsa@Example.org", "äsa@example.org"));
        assert!(!same_address("asa@example.org", "asa@example.net"));
        assert!(valid_room(&to_b64(&[7; 32])));
        assert!(!valid_room("short"));
        assert!(valid_key_device("0123456789abcdef"));
        assert!(!valid_key_device("has space in it"));
    }

    #[test]
    fn restarting_json_shape() {
        let msg = ServerMessage::Restarting { seconds: 10 };
        assert_eq!(msg.to_json(), r#"{"type":"restarting","seconds":10}"#);
        assert_eq!(ServerMessage::from_json(&msg.to_json()).unwrap(), msg);
        assert_eq!(format!("{msg:?}"), "Restarting { seconds: 10 }");
    }

    #[test]
    fn durations_in_words() {
        assert_eq!(duration_words(0), "0 seconds");
        assert_eq!(duration_words(1), "1 second");
        assert_eq!(duration_words(10), "10 seconds");
        assert_eq!(duration_words(60), "1 minute");
        assert_eq!(duration_words(300), "5 minutes");
        assert_eq!(duration_words(90), "1 minute 30 seconds");
        assert_eq!(duration_words(5_400), "1 hour 30 minutes");
        assert_eq!(duration_words(3_601), "1 hour");
        assert_eq!(duration_words(183_600), "2 days 3 hours");
    }

    #[test]
    fn planned_restart_json_shape() {
        let msg = ServerMessage::RestartPlanned {
            seconds: 300,
            reason: Some("updating".into()),
        };
        assert_eq!(
            msg.to_json(),
            r#"{"type":"restart_planned","seconds":300,"reason":"updating"}"#
        );
        assert_eq!(ServerMessage::from_json(&msg.to_json()).unwrap(), msg);
        let bare = ServerMessage::RestartPlanned {
            seconds: 60,
            reason: None,
        };
        assert_eq!(bare.to_json(), r#"{"type":"restart_planned","seconds":60}"#);
        assert_eq!(
            ServerMessage::RestartCancelled.to_json(),
            r#"{"type":"restart_cancelled"}"#
        );
        let plan = ClientMessage::Admin(AdminRequest::PlanRestart {
            seconds: 300,
            reason: None,
        });
        assert_eq!(ClientMessage::from_json(&plan.to_json()).unwrap(), plan);
        let cancel = ClientMessage::Admin(AdminRequest::CancelRestart);
        assert_eq!(ClientMessage::from_json(&cancel.to_json()).unwrap(), cancel);
    }

    #[test]
    fn admin_and_login_json_shape() {
        let msg = ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                signups: Some(SignupMode::Approval),
                ..Default::default()
            },
        });
        assert_eq!(
            msg.to_json(),
            r#"{"type":"admin","action":"set_settings","change":{"signups":"approval"}}"#
        );
        assert_eq!(ClientMessage::from_json(&msg.to_json()).unwrap(), msg);
        let login = ClientMessage::LoginStart {
            username: "kim".into(),
            request: vec![1, 2, 3],
            protocol: 6,
            device: None,
            key_device: None,
        };
        assert!(!login.to_json().contains("device"));
        assert!(login.to_json().contains(r#""request":"AQID""#));
        assert_eq!(ClientMessage::from_json(&login.to_json()).unwrap(), login);
        // Logging a message gives no secret away.
        let secret = "hunter2-secret";
        let shown = [
            ClientMessage::LoginCode {
                code: secret.into(),
            },
            ClientMessage::TokenLogin {
                token: secret.into(),
                protocol: 1,
                device: None,
                key_device: None,
            },
            ClientMessage::LinkAnswer {
                message: vec![1],
                sealed: secret.as_bytes().to_vec(),
            },
        ]
        .map(|m| format!("{m:?}"));
        for text in shown {
            assert!(
                text.contains("<redacted>") && !text.contains(secret),
                "{text}"
            );
            assert!(
                !text.contains(&format!("{:?}", secret.as_bytes())),
                "{text}"
            );
        }
        let login_token = format!(
            "{:?}",
            ServerMessage::LoginToken {
                token: secret.into(),
                seconds: 600,
            }
        );
        assert!(
            login_token.contains("<redacted>") && !login_token.contains(secret),
            "{login_token}"
        );
        let welcome = ServerMessage::Welcome {
            report_times: report::ReportTimes {
                open_days: 8,
                keep_days: 2,
                summary_days: 90,
                audit_days: 180,
            },
            name: "kim".into(),
            address: "kim@a.example".into(),
            domain: "a.example".into(),
            server: "x".into(),
            role: None,
            auto_join: Vec::new(),
            device_token: Some(secret.into()),
            push_key: None,
            identity: None,
            devices: Vec::new(),
            device_list: None,
            motd: None,
            history: Retention::ANY,
            voice_limits: VoiceLimits {
                talk_seconds: 60,
                voice_quality: moderation::VoiceQuality::High,
                voice_packet_ms: moderation::PacketLength::Ms10,
            },
            keep: Retention::ANY,
            now: 1_800_000_000,
            server_name: Some("Hilltop".into()),
            server_keys: Vec::new(),
        };
        let mut reply = serde_json::to_value(&welcome).unwrap();
        assert_eq!(reply["report_times"]["open_days"], 8);
        assert_eq!(reply["voice_quality"], "high");
        assert_eq!(reply["voice_packet_ms"], 10);
        for key in ["talk_seconds", "voice_quality", "voice_packet_ms"] {
            let mut missing = reply.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(
                serde_json::from_value::<ServerMessage>(missing).is_err(),
                "{key}"
            );
        }
        reply.as_object_mut().unwrap().remove("report_times");
        assert!(serde_json::from_value::<ServerMessage>(reply).is_err());
        let text = format!("{welcome:?}");
        assert!(
            text.contains("kim@a.example") && !text.contains(secret),
            "{text}"
        );
        let kept = r#""voice_quality":"high","voice_packet_ms":10,"report_times":{"keep_days":2,"open_days":8,"summary_days":90,"audit_days":180},"history":{"text_days":0,"text_count":0,"voice_hours":0,"voice_count":0},"keep":{"text_days":0,"text_count":0,"voice_hours":0,"voice_count":0}"#;
        let welcome =
            ServerMessage::from_json(&format!(r#"{{"type":"welcome","name":"Kim","address":"Kim@a.example","domain":"a.example","server":"x","devices":[],{kept},"talk_seconds":60,"now":5}}"#))
                .unwrap();
        // Nothing of it is left out.
        assert!(
            ServerMessage::from_json(&format!(r#"{{"type":"welcome","name":"Kim","address":"Kim@a.example","domain":"a.example","server":"x","devices":[],{kept},"now":5}}"#))
                .is_err()
        );
        assert!(
            ServerMessage::from_json(&format!(r#"{{"type":"welcome","name":"Kim","address":"Kim@a.example","domain":"a.example","server":"x","devices":[],{kept},"talk_seconds":60}}"#))
                .is_err()
        );
        assert!(matches!(
            welcome,
            ServerMessage::Welcome {
                role: None,
                device_token: None,
                identity: None,
                ..
            }
        ));
        assert_eq!(SignupMode::parse("open"), Some(SignupMode::Open));
        // Owners: the server itself and who its staff are.
        assert_eq!(
            AdminRequest::SetSettings {
                change: SettingsChange::default()
            }
            .needs(),
            ServerRole::Owner
        );
        assert_eq!(AdminRequest::CancelRestart.needs(), ServerRole::Owner);
        assert_eq!(
            server_name("  The   Hilltop \n"),
            Ok(Some("The Hilltop".into()))
        );
        assert_eq!(server_name("   "), Ok(None));
        assert!(server_name(&"x".repeat(MAX_SERVER_NAME + 1)).is_err());
        assert_eq!(
            AdminRequest::SetRole {
                name: "Sam".into(),
                role: Some(ServerRole::Admin)
            }
            .needs(),
            ServerRole::Owner
        );
        assert_eq!(
            AdminRequest::Disable { name: "Sam".into() }.needs(),
            ServerRole::Admin
        );
        assert_eq!(
            AdminRequest::Announce { text: "hi".into() }.needs(),
            ServerRole::Admin
        );
        assert_eq!(
            AdminRequest::PublicChannelAction {
                reference: PublicChannelRef([2; 16]),
                revision: 4,
                operation: "op".into(),
                change: ChannelAction::Delete { confirmed: true }
            }
            .needs(),
            ServerRole::Moderator
        );
        assert!(ServerRole::Moderator < ServerRole::Admin && ServerRole::Admin < ServerRole::Owner);
        let request: AdminRequest =
            serde_json::from_str(r#"{"action":"set_settings","change":{"talk_seconds":600}}"#)
                .unwrap();
        assert_eq!(
            request,
            AdminRequest::SetSettings {
                change: SettingsChange {
                    talk_seconds: Some(600),
                    ..Default::default()
                }
            }
        );
        assert_eq!(SignupMode::Open.as_str(), "open");
    }

    #[test]
    fn signatures_are_checked() {
        use ed25519_dalek::{Signer, SigningKey};
        let identity = SigningKey::from_bytes(&[1; 32]);
        let device = SigningKey::from_bytes(&[2; 32]);
        let key = device.verifying_key().to_bytes().to_vec();
        let signature = identity
            .sign(&DeviceCert::signed_message(
                "kim@a.example",
                "dev12345",
                &key,
            ))
            .to_bytes()
            .to_vec();
        let cert = DeviceCert {
            address: "kim@a.example".into(),
            device: "dev12345".into(),
            key,
            signature,
        };
        let identity_key = identity.verifying_key().to_bytes();
        assert!(cert.verify(&identity_key));
        assert!(!cert.verify(&device.verifying_key().to_bytes()));
        let mut moved = cert.clone();
        moved.address = "sam@a.example".into();
        assert!(!moved.verify(&identity_key));

        let challenge = [5u8; 32];
        let id = room_id(device.verifying_key().as_bytes());
        let proof = device
            .sign(&keys::room_proof_message(&challenge, &id))
            .to_bytes();
        assert!(verify_room_proof(
            &device.verifying_key().to_bytes(),
            &challenge,
            &id,
            &proof
        ));
        assert!(!verify_room_proof(
            &device.verifying_key().to_bytes(),
            &challenge,
            "other",
            &proof
        ));
    }

    #[test]
    fn account_messages() {
        let secret = "hunter2-secret-code";
        // Old shape: a bare forget_device is this device.
        assert_eq!(
            ClientMessage::from_json(r#"{"type":"forget_device"}"#).unwrap(),
            ClientMessage::ForgetDevice { device: None }
        );
        assert_eq!(ClientMessage::EndLogin.to_json(), r#"{"type":"end_login"}"#);
        let forget = ClientMessage::ForgetDevice { device: Some(4) };
        assert_eq!(forget.to_json(), r#"{"type":"forget_device","device":4}"#);
        let invite = ClientMessage::Invite {
            request: InviteRequest::Create {
                uses: None,
                days: Some(3),
            },
        };
        assert_eq!(
            invite.to_json(),
            r#"{"type":"invite","request":{"action":"create","days":3}}"#
        );
        assert_eq!(ClientMessage::from_json(&invite.to_json()).unwrap(), invite);
        let shown = [
            ClientMessage::SignupStart {
                email: Some(secret.into()),
                rules: Some(1),
                username: "kim".into(),
                request: vec![1],
                protocol: 1,
                invite: Some(secret.into()),
                note: String::new(),
                device: None,
                key_device: None,
            },
            ClientMessage::Security {
                request: SecurityRequest::TotpOff {
                    code: secret.into(),
                },
            },
        ]
        .map(|m| format!("{m:?}"));
        let answers = [
            ServerMessage::PasswordChanged {
                device_token: Some(secret.into()),
            },
            ServerMessage::InviteCreated {
                invite: InviteInfo {
                    id: 1,
                    uses_left: 1,
                    used: 0,
                    created_at: 1,
                    expires_at: 2,
                    by: None,
                },
                code: secret.into(),
                link: secret.into(),
            },
        ];
        for text in shown
            .iter()
            .chain(&answers.clone().map(|m| format!("{m:?}")))
        {
            assert!(!text.contains(secret), "{text}");
        }
        for m in answers {
            assert_eq!(ServerMessage::from_json(&m.to_json()).unwrap(), m);
        }
    }

    #[test]
    fn item_ids_are_short_and_printable() {
        assert!(is_item_id("0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d0e"));
        assert!(is_item_id("q83vEjRWeJA="));
        assert!(is_item_id(&"x".repeat(MAX_ITEM_ID)));
        assert!(!is_item_id(""));
        assert!(!is_item_id(&"x".repeat(MAX_ITEM_ID + 1)));
        assert!(!is_item_id("two words"));
        assert!(!is_item_id("line\nbreak"));
        assert!(!is_item_id("caf\u{e9}"));
        assert!(!is_item_id("\u{202e}abc"));
    }

    #[test]
    fn blocking_names_a_person_or_a_server() {
        let block = ClientMessage::Block {
            who: BlockTarget::Person("kim@example.net".into()),
            blocked: true,
        };
        assert_eq!(
            block.to_json(),
            r#"{"type":"block","who":{"person":"kim@example.net"},"blocked":true}"#
        );
        assert_eq!(ClientMessage::from_json(&block.to_json()).unwrap(), block);
        let all = ClientMessage::Block {
            who: BlockTarget::Domain("example.net".into()),
            blocked: false,
        };
        assert_eq!(ClientMessage::from_json(&all.to_json()).unwrap(), all);
        let list = ServerMessage::Blocked {
            people: vec!["kim@example.net".into()],
            domains: vec![],
        };
        assert_eq!(ServerMessage::from_json(&list.to_json()).unwrap(), list);
        // A channel on a server that could not be asked says why.
        let channel = RoomEvent::Channel {
            rosters: vec![],
            query: "#General@example.net".into(),
            name: None,
            created: false,
            invite_only: false,
            local: false,
            problem: Some(LookupProblem::Unreachable),
        };
        // A channel on one server only says so, and nothing is written
        // for one that other servers can reach.
        let local = RoomEvent::Channel {
            rosters: vec![],
            query: "General".into(),
            name: Some("General".into()),
            created: true,
            invite_only: false,
            local: true,
            problem: None,
        };
        let json = serde_json::to_string(&local).unwrap();
        assert!(json.contains(r#""local":true"#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), local);
        assert!(!serde_json::to_string(&channel).unwrap().contains("local"));
        let find = RoomRequest::ChannelFind {
            name: "General".into(),
            reach: Some(Reach::Local),
        };
        let json = serde_json::to_string(&find).unwrap();
        assert!(json.contains(r#""reach":"local""#), "{json}");
        assert_eq!(serde_json::from_str::<RoomRequest>(&json).unwrap(), find);
        let json = serde_json::to_string(&channel).unwrap();
        assert!(json.contains(r#""problem":"unreachable""#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), channel);
    }

    #[test]
    fn a_public_channel_requires_a_first_roster_and_defaults_to_local() {
        use ed25519_dalek::{Signer, SigningKey};
        use moderation::{Admin, Level, NextRoster, SignedRoster};

        let owner = SigningKey::from_bytes(&[7; 32]);
        let by = owner.verifying_key().to_bytes().to_vec();
        let room = channel_room_id("General", "example.org", Reach::Local);
        let roster = NextRoster::first(&room).roster(vec![Admin {
            address: "ana@example.org".into(),
            key: by.clone(),
            level: Level::Owner,
        }]);
        let roster = serde_json::to_vec(&roster).unwrap();
        let signature = owner.sign(&SignedRoster::signed_message(&roster));
        let create = RoomRequest::ChannelCreate {
            name: "General".into(),
            roster: SignedRoster {
                roster,
                by,
                signature: signature.to_bytes().to_vec(),
            },
            rules: None,
            federated: false,
        };
        let mut json = serde_json::to_value(&create).unwrap();
        assert!(json.get("federated").is_none());
        assert_eq!(
            serde_json::from_value::<RoomRequest>(json.clone()).unwrap(),
            create
        );
        json["roster"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<RoomRequest>(json.clone()).is_err());
        json.as_object_mut().unwrap().remove("roster");
        assert!(serde_json::from_value::<RoomRequest>(json).is_err());
    }

    #[test]
    fn profiles_visibility_and_invisible() {
        let set = ClientMessage::SetProfile { data: vec![7; 40] };
        assert_eq!(ClientMessage::from_json(&set.to_json()).unwrap(), set);
        // Logs show how big a profile is, never what it holds.
        assert_eq!(format!("{set:?}"), "SetProfile { data: 40 }");
        let saved = ServerMessage::ProfileSaved;
        assert_eq!(saved.to_json(), r#"{"type":"profile_saved"}"#);
        let entry = RoomEvent::DirectoryEntry {
            name: "kim".into(),
            identity: None,
            devices: vec![],
            device_list: None,
            profile: Some(vec![1, 2, 3]),
            bot: false,
            server_keys: Vec::new(),
            log: None,
            problem: None,
        };
        let wrapped = ServerMessage::Room { event: entry };
        assert_eq!(
            ServerMessage::from_json(&wrapped.to_json()).unwrap(),
            wrapped
        );
        // No profile: the field is left out, and reads back as none.
        let bare = ServerMessage::Room {
            event: RoomEvent::DirectoryEntry {
                name: "kim".into(),
                identity: None,
                devices: vec![],
                device_list: None,
                profile: None,
                bot: false,
                server_keys: Vec::new(),
                log: None,
                problem: None,
            },
        };
        assert!(!bare.to_json().contains("profile"));
        assert!(!bare.to_json().contains("bot"));
        assert!(!bare.to_json().contains("problem"));
        assert!(!bare.to_json().contains("closed"));
        // An account on a server that could not be asked says why.
        let unknown = RoomEvent::DirectoryEntry {
            name: "kim@example.net".into(),
            identity: None,
            devices: vec![],
            device_list: None,
            profile: None,
            bot: false,
            server_keys: Vec::new(),
            log: None,
            problem: Some(LookupProblem::NotFederating),
        };
        let json = serde_json::to_string(&unknown).unwrap();
        assert!(json.contains(r#""problem":"not_federating""#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), unknown);
        let hide = ClientMessage::Room {
            request: RoomRequest::Visibility { hidden: true },
        };
        assert_eq!(
            hide.to_json(),
            r#"{"type":"room","request":{"type":"visibility","hidden":true}}"#
        );
        assert_eq!(ClientMessage::from_json(&hide.to_json()).unwrap(), hide);
        let invisible = Status {
            availability: Availability::Invisible,
            message: String::new(),
        };
        assert_eq!(
            serde_json::to_string(&invisible).unwrap(),
            r#"{"availability":"invisible"}"#
        );
        assert_eq!(Availability::Invisible.label(), "invisible");
        // A contact says whether they can hear, always.
        assert!(
            serde_json::from_str::<ContactInfo>(r#"{"name":"kim","online":true,"mutual":true}"#)
                .is_err()
        );
    }

    #[test]
    fn invite_links_round_trip() {
        let link = InviteLink {
            domain: "example.org".into(),
            server: Some("wss://ptt.example.org/ws".into()),
            code: "abcdefghijklmnop_-12".into(),
        };
        let text = link.to_string();
        assert!(
            text.starts_with("hermod://invite?domain=example.org&server=wss%3A%2F%2F"),
            "{text}"
        );
        assert_eq!(text.parse::<InviteLink>().unwrap(), link);
        assert!(!format!("{link:?}").contains(&link.code));
        let bare = InviteLink {
            server: None,
            ..link
        };
        assert_eq!(bare.to_string().parse::<InviteLink>().unwrap(), bare);
        for bad in [
            "hermod://login?domain=example.org&code=abcdefghijklmnop",
            "hermod://invite?domain=example.org",
            "hermod://invite?domain=example.org&code=short",
            "hermod://invite?domain=bad%20domain&code=abcdefghijklmnop",
            "hermod://invite?domain=example.org&server=https%3A%2F%2Fx&code=abcdefghijklmnop",
            "https://example.org/invite",
        ] {
            assert!(bad.parse::<InviteLink>().is_err(), "{bad}");
        }
        assert!(valid_invite_code("abcdefghijklmnop"));
        assert!(!valid_invite_code("abcdefghijklmno p"));
    }

    #[test]
    fn bad_json_is_an_error() {
        assert!(ClientMessage::from_json("{\"type\":\"fly\"}").is_err());
        assert!(ClientMessage::from_json("not json").is_err());
    }

    #[test]
    fn audio_up_roundtrip() {
        let a = AudioUp {
            stream: 7,
            seq: 0x0102_0304,
            payload: vec![9, 8, 7],
        };
        let bytes = a.encode();
        assert_eq!(bytes, [3, 0, 0, 0, 7, 1, 2, 3, 4, 9, 8, 7]);
        assert_eq!(AudioUp::decode(&bytes).unwrap(), a);
    }

    #[test]
    fn audio_down_roundtrip() {
        let a = AudioDown {
            stream: 5,
            seq: 6,
            payload: vec![1; 100],
        };
        assert_eq!(AudioDown::decode(&a.encode()).unwrap(), a);
        let empty = AudioDown {
            stream: 1,
            seq: 2,
            payload: vec![],
        };
        assert_eq!(AudioDown::decode(&empty.encode()).unwrap(), empty);
    }

    #[test]
    fn audio_decode_rejects_garbage() {
        assert_eq!(AudioUp::decode(&[]), Err(ProtoError::Truncated));
        assert_eq!(
            AudioUp::decode(&[1, 0, 0, 0, 0, 1, 2, 3, 4, 5]),
            Err(ProtoError::UnknownKind(1))
        );
        for n in 1..9 {
            assert_eq!(AudioUp::decode(&[3; 9][..n]), Err(ProtoError::Truncated));
        }
        assert_eq!(
            AudioUp::decode(&[2, 0, 0, 0, 0]),
            Err(ProtoError::UnknownKind(2))
        );
        assert_eq!(
            AudioDown::decode(&[2, 0, 0, 0, 0, 0]),
            Err(ProtoError::Truncated)
        );
        let big = AudioUp {
            stream: 7,
            seq: 0,
            payload: vec![0; MAX_AUDIO_PAYLOAD + 1],
        }
        .encode();
        assert_eq!(
            AudioUp::decode(&big),
            Err(ProtoError::PayloadTooLarge(MAX_AUDIO_PAYLOAD + 1))
        );
    }

    #[test]
    fn names() {
        assert_eq!(validate_username("  Kim ").unwrap(), "Kim");
        assert!(validate_username("a\nb").is_err());
        assert_eq!(channel_key(" General "), "general");
        assert_eq!(address_key(" KIM ", "Example.ORG"), "kim@example.org");
        assert!(is_echo(" echo"));
        assert!(!is_echo("echoes"));
    }

    #[test]
    fn addresses() {
        assert_eq!(split_address("kim"), ("kim", None));
        assert_eq!(
            split_address(" kim@example.org "),
            ("kim", Some("example.org"))
        );
        assert_eq!(split_address("kim@"), ("kim@", None));
        assert_eq!(
            validate_domain("PTT.Example.org").unwrap(),
            "ptt.example.org"
        );
        assert_eq!(validate_domain("localhost:7373").unwrap(), "localhost:7373");
        assert!(validate_domain("bad domain").is_err());
        assert!(validate_domain("-x.example").is_err());
        assert!(validate_domain("x.example:99999").is_err());
        // A port is written one way only.
        for port in ["+80", "080", "0080", "0", ""] {
            let domain = format!("example.org:{port}");
            assert!(validate_domain(&domain).is_err(), "{domain}");
        }
        assert!(validate_domain("example.org:80").is_ok());
        assert!(validate_domain("").is_err());
        // What DNS takes, and only as it is written.
        assert_eq!(validate_domain("127.0.0.1:7373").unwrap(), "127.0.0.1:7373");
        assert_eq!(
            validate_domain("xn--bcher-kva.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert!(validate_domain(&format!("{}.example", "a".repeat(63))).is_ok());
        let long = format!("{}.example", ["a".repeat(63).as_str(); 4].join("."));
        for bad in [
            format!("{}.example", "a".repeat(64)),
            long,
            "x-.example".into(),
            "a..example".into(),
            "example.org.".into(),
            "a_b.example".into(),
            "exa%6dple.org".into(),
            "b\u{fc}cher.example".into(),
            "0x7f000001".into(),
            "0x7f.1".into(),
            "127.1".into(),
            "2130706433".into(),
            "[::1]".into(),
            "user@example.org".into(),
            "example.org/path".into(),
        ] {
            assert!(validate_domain(&bad).is_err(), "{bad}");
        }
        assert_eq!(account_key(" Kim@Example.ORG "), "kim@example.org");
        assert_eq!(account_key("Kim"), "kim@");
        assert!(same_domain("Example.ORG", "example.org"));
        assert!(!same_domain("example.org", "example.net"));
        assert!(is_own_domain(None, "example.org"));
        assert!(is_own_domain(Some("EXAMPLE.org"), "example.org"));
        assert!(!is_own_domain(Some("example.net"), "example.org"));
        assert_eq!(
            account_of_server("Kim@Example.ORG", "example.org").as_deref(),
            Some("kim@example.org")
        );
        for not_theirs in ["Kim", "kim@example.net", "@example.org", "a@b@example.org"] {
            assert_eq!(
                account_of_server(not_theirs, "example.org"),
                None,
                "{not_theirs}"
            );
        }
        let long = format!("{}@example.org", "k".repeat(MAX_ADDRESS));
        assert_eq!(account_of_server(&long, "example.org"), None);
    }

    #[test]
    fn a_room_watch_carries_only_a_room_and_a_watch_id() {
        let request = serde_json::json!({"type":"watch", "room":"r", "watch":"w"});
        let watch: RoomRequest = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(serde_json::to_value(watch).unwrap(), request);
    }

    #[test]
    fn frame_size() {
        assert_eq!(FRAME_SAMPLES, 480);
    }

    /// What is shown of a message in a log holds no push endpoint or
    /// key, no ticket's hash, no deletion token, and nothing a channel's
    /// members wrote.
    #[test]
    fn debug_output_leaves_out_secrets_and_what_people_wrote() {
        let secret = "https://push.example.org/wake/SECRET";
        let hash = vec![0xab; 32];
        let hashed = to_b64(&hash);
        let shown = [
            format!(
                "{:?}",
                ClientMessage::Room {
                    request: RoomRequest::Watch {
                        room: "ROOM-SECRET".into(),
                        watch: "WATCH-SECRET".into(),
                    },
                }
            ),
            format!(
                "{:?}",
                ClientMessage::PushSubscribe {
                    endpoint: secret.into(),
                    p256dh: "P256DH-SECRET".into(),
                    auth: "AUTH-SECRET".into(),
                }
            ),
            format!(
                "{:?}",
                RoomRequest::Remove {
                    room: "ROOM-SECRET".into(),
                    seq: 4,
                    admin: None,
                    token: Some(hash.clone()),
                }
            ),
            format!(
                "{:?}",
                RoomRequest::CreateTicket {
                    room: "ROOM-SECRET".into(),
                    hash: hash.clone(),
                    key: vec![2; 32],
                    label: None,
                    expires_in: None,
                    uses: None,
                    guest: None,
                    listener: false,
                    made: 1,
                    signature: vec![1; 64],
                }
            ),
            format!(
                "{:?}",
                RoomEvent::TicketCreated {
                    room: "ROOM-SECRET".into(),
                    id: 1,
                    hash: hash.clone(),
                }
            ),
            format!(
                "{:?}",
                JoinAccept {
                    address: "sam@example.org".into(),
                    ticket: hash.clone(),
                    seconds: 0,
                    listener: false,
                    at: 1,
                    signature: vec![1; 64],
                    proof: vec![1; 64],
                }
            ),
            format!(
                "{:?}",
                ContactTicketRequest::Create {
                    hash: hash.clone(),
                    label: None,
                    expires_in: None,
                    uses: None,
                }
            ),
            format!(
                "{:?}",
                WelcomeNote {
                    text: "WELCOME-TEXT".into(),
                    nonce: vec![1; 16],
                }
            ),
        ]
        .join(" ");
        for kept_out in [
            "SECRET",
            "WELCOME-TEXT",
            hashed.as_str(),
            // The bytes as a list of numbers, as a derived form writes
            // them.
            "171, 171",
        ] {
            assert!(!shown.contains(kept_out), "{kept_out} in {shown}");
        }
        // What tells requests apart in a log is still there.
        for kept in ["Watch", "room", "seq: 4", "sam@example.org", "<redacted>"] {
            assert!(shown.contains(kept), "{kept} not in {shown}");
        }
    }
}
