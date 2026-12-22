//! A channel's admins and rules, made so any server and any member can
//! check them: they are signed by the admins' own identity keys, not
//! vouched for by the server that keeps them, and they name people by full
//! address (`name@domain`).
//!
//! * The **roster** says who the channel's admins are: their addresses and
//!   identity keys. The channel's creator signs the first one, naming
//!   themselves; every later one is signed by an admin of the one before,
//!   and carries its number and the hash of the one before. So the rosters
//!   form one chain from the creator on, what an admin did is signed with
//!   that admin's own key, and taking an admin off is one more roster:
//!   there is no shared admin key to replace.
//! * The **rules** ([`Policy`]) are signed by any admin of the newest
//!   roster, and say which roster that is. Their version goes up with
//!   every change.
//!
//! Each admin on a roster has a [`Level`]: owners do everything, admins
//! run the channel's settings and its moderators, moderators keep order.
//! The chain enforces it: a roster signed by an admin changes only
//! moderators, one signed by a moderator is not taken at all, and every
//! roster names at least one owner. Rules ([`Policy`]) are signed by an
//! admin or an owner, and never ban anyone above their signer.
//!
//! A member remembers the newest roster it accepted ([`RosterPin`]) and
//! follows the chain from there, so a server cannot put admins of its own
//! in. The first time a member sees a channel it takes the chain it is
//! given, as it takes a contact's key the first time.
//!
//! The server enforces what it can see: the talk time limit, a staff
//! member interrupting whoever is talking, and putting a connection out of a room. Bans are enforced by
//! the members: each takes anyone banned out of the encrypted group, so
//! they hear nothing more, and holds audio while such a member is in it.
//! A ban names a whole address, or a whole server as `@domain`
//! ([`ban_covers`]); a bare name is not a ban ([`valid_ban`]).
//!
//! The rules may also list the only servers whose people may be in the
//! channel ([`Policy::servers`]). Someone on a server that is not listed
//! is kept out exactly as someone banned is, by every server and every
//! member ([`Policy::allows`]).

use serde::{Deserialize, Serialize};

use crate::keys::{hashed, signed, verify};

/// A channel's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// The channel's room id, so rules cannot be moved to another channel.
    pub room: String,
    /// Goes up with every change, so older rules cannot be put back.
    pub version: u64,
    /// The number of the roster these rules were signed under: the
    /// channel's newest. Rules signed under an older roster no longer
    /// count, so an admin who was taken off cannot sign new ones.
    pub roster: u64,
    /// The talk time limit, in seconds; 0 for the server's.
    pub talk_limit: u32,
    /// Banned addresses.
    pub banned: Vec<String>,
    /// The only servers whose people may be in the channel, as domains;
    /// empty for any server. A list that is not empty names the server
    /// that hosts the channel too: its own people are held to the list
    /// like everyone else. At most [`MAX_SERVERS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
    /// The channel lives on one server only, the one with this domain,
    /// which hosts it: nobody on another server may be in it, whatever
    /// `servers` says. `None` for a channel that other servers can
    /// reach. Set when the channel is made, and taken away only by
    /// moving the channel to a new room ([`crate::RoomRequest::MoveChannel`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_to: Option<String>,
    /// How much of the channel's history is kept, below the server's
    /// limits; `None` for the server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<crate::Retention>,
    /// The SHA-256 of the channel's welcome message as sealed for members
    /// ([`crate::WelcomeNote`]), if it has one. The message itself is
    /// sealed with the channel's keys and kept by the server
    /// ([`crate::RoomRequest::SetWelcome`]); this pins which one an admin
    /// wrote, so the server cannot hand back another or an older one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_with::As::<Option<crate::B64>>"
    )]
    pub welcome: Option<Vec<u8>>,
    /// The least and most voice quality members send at here; `None`
    /// for any. Kept to by the members' apps: the server cannot see the
    /// audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<QualityRange>,
    /// Invite-only: the channel's key is random, not made from its name,
    /// so only those invited can join, and the server does not know its
    /// name. Set when the channel is made, never changed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// The channel's staff take no reports
    /// ([`crate::report::ChannelReport`]): members' apps then do not
    /// offer to send them one, and staff's apps drop any that come.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_reports: bool,
    /// Only the channel's staff make join tickets
    /// ([`crate::RoomRequest::CreateTicket`]): other members cannot
    /// invite anyone to an invite-only channel. Its server holds them
    /// to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_member_invites: bool,
    /// The channel takes no requests to join
    /// ([`crate::RoomRequest::AskToJoin`]) while it is on its server's
    /// public list. Its server holds askers to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_join_requests: bool,
    /// The channel's Listeners: members who hear and read here, and do
    /// not talk, write or react. Each is listed by its mark
    /// ([`listener_mark`]), not its address: 1,000 marks are 25
    /// kilobytes, however long the addresses are. The server that
    /// hosts the channel refuses them the floor and their messages
    /// ([`crate::RoomEvent::ListenOnly`]). Each member's device takes
    /// nothing from one all the same, live or kept by a server: what
    /// the device already has stays, and nothing more comes. A device
    /// cannot tell when something a server kept was sent, so it does
    /// not try to. Someone on the channel's staff is no Listener,
    /// whatever this says. At most [`MAX_LISTENERS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<String>,
    /// Guests the channel's admins made members whose time does not
    /// end ([`crate::RoomRequest::KeepGuest`]), each with the time it
    /// was done: a guest pass the account signed for before then
    /// ([`crate::JoinAccept`]) is over, and puts it out of nothing.
    /// The same goes for an account that joined with a listen-only
    /// ticket and that an admin made a full member
    /// ([`crate::RoomRequest::ClearListener`]): what it signed for
    /// before then holds it to nothing. What an account signed to
    /// listen never ends, so an entry stays for as long as there is
    /// room for it: whoever signs the rules when the list is full
    /// leaves out the oldest. At most [`MAX_KEPT`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<Listed>,
    /// How far back someone who joins may read and hear: what members'
    /// devices hand a joiner ([`crate::due::Due::History`]). `None` for
    /// the default: a day in a public channel, nothing in an invite-only
    /// one ([`Policy::newcomer_history`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_for_newcomers: Option<NewcomerHistory>,
    /// Guests get the history newcomers get. Off, a guest gets only what
    /// is said from its join on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guest_history: bool,
}

/// How far back someone who joins a channel may read and hear
/// ([`Policy::history_for_newcomers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewcomerHistory {
    None,
    Hour,
    Day,
    Week,
    /// All the channel and its server keep.
    All,
}

impl NewcomerHistory {
    /// How long back it reaches; `None` for all that is kept.
    pub fn reach(self) -> Option<std::time::Duration> {
        use std::time::Duration;
        match self {
            NewcomerHistory::None => Some(Duration::ZERO),
            NewcomerHistory::Hour => Some(Duration::from_secs(3600)),
            NewcomerHistory::Day => Some(Duration::from_secs(86_400)),
            NewcomerHistory::Week => Some(Duration::from_secs(7 * 86_400)),
            NewcomerHistory::All => None,
        }
    }
}

/// An account the rules list, and since when ([`Policy::kept`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    /// The whole address, `name@domain`.
    pub address: String,
    /// Unix time, by the clock of the admin's device that signed.
    pub since: u64,
}

/// Bytes that sealing adds to one packet of sound, at most
/// (`hermod_e2ee::AUDIO_SEAL_BYTES`, which a test there holds to
/// this).
pub const AUDIO_SEAL_ROOM: u32 = 45;

/// Bytes that sealing adds to one packet of sound, at least
/// (`hermod_e2ee::AUDIO_SEAL_LEAST`).
pub const AUDIO_SEAL_LEAST: u32 = 41;

/// The sound in a sealed packet of `sealed` bytes, as a server counts
/// it: what is left without the most that sealing adds. Sealing adds
/// 41 to 45 bytes, by how many packets the device has sealed and how
/// often its key store has started, and never by what is said. So this
/// is at most 4 bytes under.
pub const fn sound_in(sealed: usize) -> u32 {
    (sealed as u32).saturating_sub(AUDIO_SEAL_ROOM)
}

/// How clearly voice is sent, from least data to most. Every quality is
/// a constant bitrate, so the size of what is sent does not follow the
/// words.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VoiceQuality {
    /// Codec2 at 1,200 bit/s, in 240 ms packets: the least data there
    /// is, about 6 kbit/s with everything a packet carries, and a
    /// quarter of a second more delay. At so little sound it is the
    /// packets that cost, so this sends half as many as ultra low.
    Minimal,
    /// Codec2 at 1,600 bit/s, in 120 ms packets.
    UltraLow,
    /// Opus at 8 kbit/s, narrow band, in 60 ms packets.
    VeryLow,
    /// Opus at 12 kbit/s, in 60 ms packets.
    Low,
    /// Opus at 18 kbit/s, wide band, in 40 ms packets.
    Medium,
    /// Opus at 36 kbit/s, in packets of 10, 20 or 40 ms
    /// ([`PacketLength`]).
    #[default]
    Standard,
    /// Opus at 52 kbit/s, full band, in packets of 10 ms or 20.
    High,
    /// Ultra high quality. Full-band Opus at 72 kbit/s, in 10 or 20 ms.
    Uhq,
}

/// How much sound one packet of standard, high or UHQ voice
/// carries, in ms.
///
/// A short packet leaves the microphone sooner, so what is said is
/// heard sooner: at 10 ms, 10 ms less waits in the talker's app than at
/// 20. It costs more packets, and each packet carries about 111 bytes
/// besides the voice, so 10 ms packets cost about 44 kbit/s more than
/// 20 ms ones for the talker and for each listener, and 20 ms ones
/// about 22 more than 40 ms ones.
///
/// A person chooses a length, or leaves it to their app, which then
/// goes by how the connection does and may change the length in the
/// middle of a talk. A server may allow none shorter than one it names
/// ([`crate::RoomEvent::Opened`]). An app plays them all, and all in
/// one talk: an Opus packet says its own length.
///
/// Each quality goes in the length nearest the one asked for that it
/// has ([`VoiceQuality::packet_ms`]). Standard has all three. High and UHQ have
/// 10 and 20 ms: a 40 ms packet of it would be two Opus frames, and the
/// copy that rebuilds a lost packet from the next one (Opus's in-band
/// FEC) covers one frame only, so half of each lost packet would be
/// gone. A 40 ms packet of standard is one frame, and its copy covers
/// all of it. The lower qualities have one length each. Nothing is
/// 60 ms by choice: a lower quality takes less data than that would.
///
/// On the wire it is the number of milliseconds: 10, 20 or 40.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "u32", into = "u32")]
pub enum PacketLength {
    /// 10 ms: least delay.
    #[default]
    Ms10,
    /// 20 ms.
    Ms20,
    /// 40 ms: least data. Standard quality only; high and UHQ go in 20 ms.
    Ms40,
}

impl PacketLength {
    pub const ALL: [PacketLength; 3] = [PacketLength::Ms10, PacketLength::Ms20, PacketLength::Ms40];

    /// The sound in one packet, in ms.
    pub const fn ms(self) -> u32 {
        match self {
            PacketLength::Ms10 => 10,
            PacketLength::Ms20 => 20,
            PacketLength::Ms40 => 40,
        }
    }

    /// The length of that many ms, if packets come in it.
    pub fn of_ms(ms: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.ms() == ms)
    }

    /// Whether this is the shortest: the length a server allows when
    /// it says nothing, for leaving it out of a message.
    pub fn is_shortest(&self) -> bool {
        *self == PacketLength::Ms10
    }
}

impl TryFrom<u32> for PacketLength {
    type Error = String;

    fn try_from(ms: u32) -> Result<Self, Self::Error> {
        Self::of_ms(ms).ok_or_else(|| format!("voice packets are 10, 20 or 40 ms long, not {ms}"))
    }
}

impl From<PacketLength> for u32 {
    fn from(length: PacketLength) -> u32 {
        length.ms()
    }
}

impl VoiceQuality {
    pub const ALL: [VoiceQuality; 8] = [
        VoiceQuality::Minimal,
        VoiceQuality::UltraLow,
        VoiceQuality::VeryLow,
        VoiceQuality::Low,
        VoiceQuality::Medium,
        VoiceQuality::Standard,
        VoiceQuality::High,
        VoiceQuality::Uhq,
    ];

    /// Its name, as written: `minimal`, `ultra-low`, `very-low`, `low`,
    /// `medium`, `standard`, `high` or `uhq`.
    pub fn name(self) -> &'static str {
        match self {
            VoiceQuality::Minimal => "minimal",
            VoiceQuality::UltraLow => "ultra-low",
            VoiceQuality::VeryLow => "very-low",
            VoiceQuality::Low => "low",
            VoiceQuality::Medium => "medium",
            VoiceQuality::Standard => "standard",
            VoiceQuality::High => "high",
            VoiceQuality::Uhq => "uhq",
        }
    }

    /// The quality of a name, with any case, and a space or a dash.
    pub fn named(word: &str) -> Option<Self> {
        let word = word.trim().replace(' ', "-");
        Self::ALL
            .into_iter()
            .find(|q| q.name().eq_ignore_ascii_case(&word))
    }

    /// Bits of sound a second.
    pub const fn bitrate(self) -> u32 {
        match self {
            VoiceQuality::Minimal => 1_200,
            VoiceQuality::UltraLow => 1_600,
            VoiceQuality::VeryLow => 8_000,
            VoiceQuality::Low => 12_000,
            VoiceQuality::Medium => 18_000,
            VoiceQuality::Standard => 36_000,
            VoiceQuality::High => 52_000,
            VoiceQuality::Uhq => 72_000,
        }
    }

    /// The shortest packets this quality goes in, in ms: for all but
    /// standard, high and UHQ, the only ones. The less voice a second, the
    /// longer its packets, as each packet costs about 111 bytes
    /// besides the voice.
    pub const fn shortest_ms(self) -> u32 {
        match self {
            VoiceQuality::Minimal => 240,
            VoiceQuality::UltraLow => 120,
            VoiceQuality::VeryLow | VoiceQuality::Low => 60,
            VoiceQuality::Medium => 40,
            VoiceQuality::Standard | VoiceQuality::High | VoiceQuality::Uhq => 10,
        }
    }

    /// The longest packets this quality goes in, in ms: 40 at standard
    /// and 20 at high and UHQ ([`PacketLength`] says why), and otherwise the
    /// one length it has.
    pub const fn longest_ms(self) -> u32 {
        match self {
            VoiceQuality::Standard => 40,
            VoiceQuality::High | VoiceQuality::Uhq => 20,
            _ => self.shortest_ms(),
        }
    }

    /// How much sound one packet carries, in ms, for a talk in packets
    /// of `length`: that, brought within the lengths this quality has.
    pub const fn packet_ms(self, length: PacketLength) -> u32 {
        let (least, most, asked) = (self.shortest_ms(), self.longest_ms(), length.ms());
        if asked < least {
            least
        } else if asked > most {
            most
        } else {
            asked
        }
    }

    /// Whether each packet carries the packet before it too, so that
    /// one lost packet plays whole from the next. Standard, high and UHQ
    /// do not: Opus puts a smaller copy of its own in each of their
    /// packets (in-band FEC). Below about 18 kbit/s Opus leaves that
    /// copy out, so at medium, low and very low the app adds the whole
    /// packet, as it does at ultra low and minimal for Codec2, which
    /// has none.
    pub const fn sent_twice(self) -> bool {
        !matches!(
            self,
            VoiceQuality::Standard | VoiceQuality::High | VoiceQuality::Uhq
        )
    }

    /// The sound in one packet, in bytes, before it is sealed. Where
    /// a packet carries the one before it too
    /// ([`VoiceQuality::sent_twice`]), twice what its bitrate says. A
    /// talk's first packet has none before it and carries itself
    /// twice, so that every packet of a talk is one size.
    pub const fn packet_bytes(self, length: PacketLength) -> u32 {
        match self {
            // Six Codec2 frames of 6 bytes, and the six before.
            VoiceQuality::Minimal => 72,
            // Three Codec2 frames of 8 bytes, and the three before.
            VoiceQuality::UltraLow => 48,
            _ if self.sent_twice() => self.bitrate() * self.packet_ms(length) / 8_000 * 2,
            _ => self.bitrate() * self.packet_ms(length) / 8_000,
        }
    }

    /// What a talk at this quality sends in a second, in bytes of
    /// sealed sound: each packet's sound and what sealing adds to it.
    /// For working out what a choice costs.
    pub const fn bytes_a_second(self, length: PacketLength) -> u32 {
        (self.packet_bytes(length) + AUDIO_SEAL_ROOM) * 1000 / self.packet_ms(length)
    }

    /// The sound a talk at this quality sends in a second, in bytes,
    /// before it is sealed. The same in packets of any length: every
    /// quality is a constant bitrate. Twice the bitrate where each
    /// packet carries the one before it ([`VoiceQuality::sent_twice`]),
    /// so medium and standard each send 4,500 bytes per second.
    pub const fn sound_a_second(self) -> u32 {
        match self {
            // 72 bytes in each 240 ms packet.
            VoiceQuality::Minimal => 300,
            // 48 bytes in each 120 ms packet.
            VoiceQuality::UltraLow => 400,
            _ if self.sent_twice() => self.bitrate() / 4,
            _ => self.bitrate() / 8,
        }
    }

    /// The most sound a talk may send in a second where this is the
    /// highest quality a server allows
    /// ([`crate::ServerSettings::voice_quality`]): the most that this
    /// quality or any below it sends, and a quarter as much again. A
    /// server cannot see the quality itself, as sound is sealed. It
    /// counts the sound in each packet ([`sound_in`]), so the count
    /// does not depend on how long the talker's packets are, and a
    /// talk may change their length as it goes.
    ///
    /// So the limit is on data, which is what a server pays for. Where
    /// the highest quality is medium, a changed app could send
    /// standard quality sound within it: that is no more data than
    /// the limit allows. A server sees high quality above any lower
    /// limit, and medium above low.
    pub const fn most_sound_a_second(self) -> u32 {
        let mut most = 0;
        let mut i = 0;
        while i < Self::ALL.len() {
            let quality = Self::ALL[i];
            if quality as u8 <= self as u8 && quality.sound_a_second() > most {
                most = quality.sound_a_second();
            }
            i += 1;
        }
        most * 5 / 4
    }

    /// The most packets a talk may send in a second where this is the
    /// highest quality a server allows and `shortest` the shortest
    /// packets: what packets that short come to, and half as many
    /// again.
    pub const fn most_packets_a_second(self, shortest: PacketLength) -> u32 {
        1000 * 3 / 2 / self.packet_ms(shortest)
    }

    /// One step less data, if there is one.
    pub fn lower(self) -> Option<Self> {
        let i = Self::ALL.iter().position(|q| *q == self)?;
        i.checked_sub(1).map(|i| Self::ALL[i])
    }

    /// One step more, if there is one.
    pub fn higher(self) -> Option<Self> {
        let i = Self::ALL.iter().position(|q| *q == self)?;
        Self::ALL.get(i + 1).copied()
    }
}

/// The voice quality a channel allows ([`Policy::quality`]): from
/// `lowest` to `highest`, both included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityRange {
    pub lowest: VoiceQuality,
    pub highest: VoiceQuality,
}

impl QualityRange {
    /// `quality`, brought within the range. A range upside down allows
    /// only its `lowest`.
    pub fn keep(self, quality: VoiceQuality) -> VoiceQuality {
        quality.min(self.highest).max(self.lowest)
    }
}

impl Policy {
    /// The quality to send at here, for one wanted.
    /// How far back someone who joins may read and hear, the default for
    /// the channel's kind if the rules say nothing: a day in a public
    /// channel, nothing in an invite-only one.
    pub fn newcomer_history(&self) -> NewcomerHistory {
        self.history_for_newcomers.unwrap_or(if self.private {
            NewcomerHistory::None
        } else {
            NewcomerHistory::Day
        })
    }

    pub fn voice_quality(&self, wanted: VoiceQuality) -> VoiceQuality {
        self.quality.map_or(wanted, |r| r.keep(wanted))
    }

    /// Whether `address` may be in the channel: it is not banned, and
    /// its server is one the channel takes people from.
    ///
    /// An address with no domain names no server, so it is allowed only
    /// where the rules keep no list of servers and the channel is not
    /// on one server only.
    pub fn allows(&self, address: &str) -> bool {
        !self.banned.iter().any(|b| ban_covers(b, address))
            && match crate::split_address(address).1 {
                Some(domain) => self.lists_server(domain),
                None => self.servers.is_empty() && self.local_to.is_none(),
            }
    }

    /// Whether the channel takes people from the server of domain
    /// `domain` at all: it is on the list of servers, if there is one,
    /// and not banned as a whole.
    pub fn takes_server(&self, domain: &str) -> bool {
        self.lists_server(domain)
            && !self.banned.iter().any(|b| {
                b.trim()
                    .strip_prefix('@')
                    .is_some_and(|d| d.trim().eq_ignore_ascii_case(domain))
            })
    }

    /// Whether `domain` is on the list of servers, or there is no list;
    /// and, for a channel on one server only, is that server.
    fn lists_server(&self, domain: &str) -> bool {
        self.local_to
            .as_ref()
            .is_none_or(|own| own.trim().eq_ignore_ascii_case(domain.trim()))
            && (self.servers.is_empty()
                || self
                    .servers
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case(domain.trim())))
    }

    /// Whether the rules make the account at `address` a Listener.
    /// Its place on the channel's staff, if it has one, counts first.
    pub fn lists_listener(&self, address: &str) -> bool {
        let mark = listener_mark(address);
        self.listeners.contains(&mark)
    }

    /// Whether the rules make the account at `address` a full member
    /// whose time does not end, for a guest pass or a listen-only
    /// ticket it signed for at `at`: an admin kept it after that. The two times are by two
    /// devices' clocks, the guest's and the admin's, so the admin's may
    /// read up to [`crate::GUEST_ACCEPT_SKEW`] behind.
    pub fn keeps(&self, address: &str, at: u64) -> bool {
        self.kept.iter().any(|k| {
            crate::same_address(&k.address, address)
                && at <= k.since.saturating_add(crate::GUEST_ACCEPT_SKEW)
        })
    }

    /// Whether the lists of Listeners and of kept guests are ones a
    /// channel can have: marks as [`listener_mark`] makes them and
    /// whole addresses, no more than [`MAX_LISTENERS`] and
    /// [`MAX_KEPT`] of them.
    pub fn listeners_are_whole(&self) -> bool {
        self.listeners.len() <= MAX_LISTENERS
            && self.kept.len() <= MAX_KEPT
            && self.listeners.iter().all(|mark| {
                mark.len() == LISTENER_MARK_CHARS
                    && crate::from_b64(mark).is_some_and(|m| m.len() == LISTENER_MARK_BYTES)
            })
            && self
                .kept
                .iter()
                .all(|l| !l.address.trim().starts_with('@') && valid_ban(&l.address))
    }

    /// The rules without what their lists cannot hold: a Listener's
    /// mark that is none, a kept guest that is no whole address, and
    /// whatever is past the most a list takes. A ban or a server that
    /// is written wrong covers nobody, and stays as it is.
    #[must_use]
    pub fn whole(mut self) -> Policy {
        self.listeners.retain(|mark| {
            mark.len() == LISTENER_MARK_CHARS
                && crate::from_b64(mark).is_some_and(|m| m.len() == LISTENER_MARK_BYTES)
        });
        self.listeners.truncate(MAX_LISTENERS);
        self.kept
            .retain(|l| !l.address.trim().starts_with('@') && valid_ban(&l.address));
        self.kept.truncate(MAX_KEPT);
        self
    }

    /// Whether every ban is one a ban can be ([`valid_ban`]).
    pub fn bans_are_whole(&self) -> bool {
        self.banned.iter().all(|b| valid_ban(b))
    }

    /// Whether the list of servers is one a channel can have: domains,
    /// no more than [`MAX_SERVERS`] of them.
    pub fn servers_are_domains(&self) -> bool {
        self.servers.len() <= MAX_SERVERS
            && self
                .servers
                .iter()
                .all(|s| crate::validate_domain(s).is_ok())
    }
}

/// Most bytes a channel's rules take as they are signed
/// ([`SignedPolicy::policy`]). The server that hosts the channel
/// refuses longer ones.
pub const MAX_POLICY_BYTES: usize = 64 * 1024;

/// Most servers a channel's rules may list.
pub const MAX_SERVERS: usize = 64;

/// Most Listeners a channel's rules may list.
pub const MAX_LISTENERS: usize = 1000;

/// Bytes in a Listener's mark ([`listener_mark`]).
pub const LISTENER_MARK_BYTES: usize = 16;
/// Characters in a Listener's mark as it is written.
const LISTENER_MARK_CHARS: usize = 22;

/// How a channel's rules list the account at `address` as a Listener
/// ([`Policy::listeners`]): the first 16 bytes of a SHA-256 of the
/// address as addresses are compared ([`crate::account_key`]), in
/// base64url. A list of marks has one size whatever the addresses are,
/// so 1,000 Listeners fit a channel's rules. To make another account
/// with the mark of a given one takes 2^128 tries.
pub fn listener_mark(address: &str) -> String {
    let hash = hashed("listener", &[crate::account_key(address).as_bytes()]);
    crate::to_b64(&hash[..LISTENER_MARK_BYTES])
}

/// Most kept guests a channel's rules may list ([`Policy::kept`]).
pub const MAX_KEPT: usize = 200;

/// Whether the ban `entry` covers `address`: the address itself, or, for
/// an entry that is an at sign and a domain (`@example.net`), every
/// account on that server.
pub fn ban_covers(entry: &str, address: &str) -> bool {
    match entry.trim().strip_prefix('@') {
        Some(domain) => crate::split_address(address)
            .1
            .is_some_and(|d| d.eq_ignore_ascii_case(domain.trim())),
        None => crate::same_address(entry, address),
    }
}

/// Whether `entry` can be a ban: a whole address (`kim@example.net`), or
/// an at sign and a domain (`@example.net`) for everyone on that server.
/// A bare name is not one: it would mean a different person on every
/// server.
pub fn valid_ban(entry: &str) -> bool {
    let entry = entry.trim();
    match entry.strip_prefix('@') {
        Some(domain) => crate::validate_domain(domain).is_ok(),
        None => {
            let (name, domain) = crate::split_address(entry);
            !name.is_empty() && domain.is_some_and(|d| crate::validate_domain(d).is_ok())
        }
    }
}

/// [`Policy`] as signed: the JSON bytes exactly as signed, the identity
/// key of the admin who signed them, and that key's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicy {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub policy: Vec<u8>,
    /// The identity key of the admin who signed.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub by: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedPolicy {
    pub fn signed_message(policy: &[u8]) -> Vec<u8> {
        signed("channel rules", &[policy])
    }

    /// The rules, if one of `admins` at the level of admin or owner signed
    /// them, as rules under roster number `roster`, keeping nobody out
    /// who is above their signer, by a ban or by the list of servers.
    ///
    /// Rules longer than [`MAX_POLICY_BYTES`] are no rules, whoever
    /// signed them. What a list holds that it cannot hold is left out
    /// ([`Policy::whole`]): the server that hosts the channel refuses
    /// such rules ([`SignedPolicy::as_signed`]), and a device does not
    /// count on it. The rest of the rules stands, so a ban is never
    /// lost to an entry beside it.
    pub fn open(&self, admins: &[Admin], roster: u64) -> Option<Policy> {
        self.as_signed(admins, roster).map(Policy::whole)
    }

    /// As [`SignedPolicy::open`], with every list as it was signed:
    /// for the server that hosts the channel, which refuses rules whose
    /// lists are not whole where a device leaves the entries out.
    pub fn as_signed(&self, admins: &[Admin], roster: u64) -> Option<Policy> {
        if self.policy.len() > MAX_POLICY_BYTES {
            return None;
        }
        let signer = admins
            .iter()
            .find(|a| a.key == self.by)
            .filter(|a| a.level >= Level::Admin)?;
        if !verify(
            &self.by,
            &Self::signed_message(&self.policy),
            &self.signature,
        ) {
            return None;
        }
        serde_json::from_slice::<Policy>(&self.policy)
            .ok()
            .filter(|p| p.roster == roster)
            .filter(|p| {
                !admins
                    .iter()
                    .any(|a| a.level > signer.level && !p.allows(&a.address))
            })
    }

    /// The version these rules say they are, signed or not.
    pub fn version(&self) -> u64 {
        serde_json::from_slice::<Policy>(&self.policy).map_or(0, |p| p.version)
    }
}

/// What one of a channel's staff may do, from least to most. Nobody acts
/// on someone above them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Puts a connection out of the room, deletes a message or turn, and
    /// talks over someone.
    Moderator,
    /// That, and bans, the channel's settings (talk time limit, history,
    /// voice quality, welcome), and choosing its moderators.
    Admin,
    /// Chooses admins, signs ownership decisions and can close the
    /// channel. A move always preserves the channel kind.
    Owner,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Moderator, Level::Admin, Level::Owner];

    /// Its name, as written and as typed.
    pub fn name(self) -> &'static str {
        match self {
            Level::Moderator => "moderator",
            Level::Admin => "admin",
            Level::Owner => "owner",
        }
    }

    /// The level of a name, in any case.
    pub fn named(word: &str) -> Option<Level> {
        let word = word.trim();
        Self::ALL
            .into_iter()
            .find(|l| l.name().eq_ignore_ascii_case(word))
    }
}

/// One of a channel's staff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admin {
    /// `name@domain`.
    pub address: String,
    /// Their account's identity key: what they sign as staff with.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    pub level: Level,
}

/// Most admins a channel may have.
pub const MAX_ADMINS: usize = 64;

/// Most rosters a server keeps of a channel's chain, the newest ones.
pub const MAX_ROSTERS: usize = 128;

/// Who a channel's admins are, at one place in its chain of rosters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    /// The id of the room the channel was made in. It stays the same when
    /// the channel moves to another room, and keeps one channel's rosters
    /// from being used for another.
    pub origin: String,
    /// Its place in the chain, from 1.
    pub index: u64,
    /// The hash of the roster before it ([`SignedRoster::hash`]), or
    /// [`first_link`] for the first.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub prev: Vec<u8>,
    pub admins: Vec<Admin>,
}

impl Roster {
    /// The admin with identity key `key`, if there is one.
    pub fn admin(&self, key: &[u8]) -> Option<&Admin> {
        self.admins.iter().find(|a| a.key == key)
    }

    /// The level of the account at `address` here, if it is on the roster.
    pub fn level_of(&self, address: &str) -> Option<Level> {
        self.admins
            .iter()
            .find(|a| crate::same_address(&a.address, address))
            .map(|a| a.level)
    }

    /// Whether someone at `level` may sign `next`, the roster after this
    /// one: an owner any, an admin one that adds, takes off or changes
    /// only moderators, and a moderator none.
    pub fn may_become(&self, next: &Roster, level: Level) -> bool {
        match level {
            Level::Owner => true,
            Level::Moderator => false,
            Level::Admin => {
                let changed =
                    |a: &Admin, other: &Roster| other.admin(&a.key).is_none_or(|b| b != a);
                self.admins
                    .iter()
                    .filter(|a| changed(a, next))
                    .chain(next.admins.iter().filter(|a| changed(a, self)))
                    .all(|a| a.level == Level::Moderator)
            }
        }
    }

    /// An ordinary staff edit cannot promote anyone to Owner. Only a
    /// separately accepted ownership change can do that.
    pub fn keeps_owners_from(&self, before: &Roster) -> bool {
        self.admins
            .iter()
            .filter(|a| a.level == Level::Owner)
            .all(|a| before.admins.contains(a))
    }

    /// Not too many staff, each key and address once.
    fn well_formed(&self) -> bool {
        let mut keys = std::collections::HashSet::new();
        let mut addresses = std::collections::HashSet::new();
        self.prev.len() == 32
            && self.admins.len() <= MAX_ADMINS
            && self.admins.iter().all(|a| {
                let (name, domain) = crate::split_address(&a.address);
                a.key.len() == 32
                    && keys.insert(a.key.as_slice())
                    && addresses.insert(crate::address_key(name, domain.unwrap_or("")))
            })
    }
}

/// What the first roster of a channel names as the one before it.
pub fn first_link(origin: &str) -> [u8; 32] {
    hashed("channel roster start", &[origin.as_bytes()])
}

/// A [`Roster`] as signed: the JSON bytes exactly as signed, the identity
/// key of the admin who signed them, and that key's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRoster {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub roster: Vec<u8>,
    /// The identity key that signed: an admin of the roster before, or for
    /// the first roster the channel's creator, who is on it.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub by: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedRoster {
    pub fn signed_message(roster: &[u8]) -> Vec<u8> {
        signed("channel roster", &[roster])
    }

    /// What the next roster names as the one before it: the signed bytes
    /// and who signed them.
    pub fn hash(&self) -> [u8; 32] {
        hashed("channel roster link", &[&self.roster, &self.by])
    }

    /// The roster, if `by` signed it and it is well formed.
    pub(crate) fn read(&self) -> Option<Roster> {
        self.authenticated()
            .filter(|r| r.admins.iter().any(|a| a.level == Level::Owner))
    }

    fn authenticated(&self) -> Option<Roster> {
        if !verify(
            &self.by,
            &Self::signed_message(&self.roster),
            &self.signature,
        ) {
            return None;
        }
        serde_json::from_slice::<Roster>(&self.roster)
            .ok()
            .filter(Roster::well_formed)
    }
}

/// The newest roster a member accepted for a channel: enough to follow the
/// chain on from it. Kept in the account's vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterPin {
    pub origin: String,
    pub index: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub hash: Vec<u8>,
}

impl RosterPin {
    /// A usable reference. Only an authenticated chain establishes its authority.
    pub fn valid(&self) -> bool {
        self.index != 0 && !self.origin.is_empty() && self.hash.len() == 32
    }
}

/// Where the next roster of a channel goes in its chain: what an admin
/// puts in it and signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextRoster {
    pub origin: String,
    pub index: u64,
    pub prev: [u8; 32],
}

impl NextRoster {
    /// The first roster of a channel made in room `origin`.
    pub fn first(origin: &str) -> NextRoster {
        NextRoster {
            origin: origin.to_string(),
            index: 1,
            prev: first_link(origin),
        }
    }

    /// The roster at this place with `admins`.
    pub fn roster(&self, admins: Vec<Admin>) -> Roster {
        Roster {
            origin: self.origin.clone(),
            index: self.index,
            prev: self.prev.to_vec(),
            admins,
        }
    }
}

/// A channel's admins as someone who checked its chain of rosters takes
/// them: the newest roster, and what to remember of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admins {
    pub roster: Roster,
    pub pin: RosterPin,
}

impl Admins {
    /// Where the roster after this one goes.
    pub fn next(&self) -> Option<NextRoster> {
        Some(NextRoster {
            origin: self.roster.origin.clone(),
            index: self.roster.index.checked_add(1)?,
            prev: self.pin.hash.as_slice().try_into().ok()?,
        })
    }
}

/// What the server keeps for a channel's room.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelState {
    /// The channel's chain of rosters, oldest first: all of them, or the
    /// newest [`MAX_ROSTERS`]. Empty for a channel with no admins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rosters: Vec<SignedRoster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SignedPolicy>,
    /// A closure changes effective roles without changing either signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inheritance: Option<crate::control::closure::Inheritance>,
}

impl ChannelState {
    /// A new channel's state, from its first roster. `None` unless it is
    /// a first roster for `origin`, signed by an admin it names.
    pub fn start(origin: &str, first: SignedRoster) -> Option<ChannelState> {
        let roster = first.read()?;
        if roster.origin != origin || roster.index != 1 {
            return None;
        }
        let state = ChannelState {
            rosters: vec![first],
            policy: None,
            inheritance: None,
        };
        state.chain().map(|_| state)
    }

    /// A new channel's state, from its first roster and the first rules
    /// it was made with, if any: signed by an admin on that roster, under
    /// it, for `origin`, and invite-only or not as the channel is. `None`
    /// if the roster or the rules do not check out.
    pub fn start_with(
        origin: &str,
        first: SignedRoster,
        rules: Option<SignedPolicy>,
        private: bool,
    ) -> Option<ChannelState> {
        let mut state = Self::start(origin, first)?;
        if let Some(rules) = rules {
            let admins = state.admins(None)?;
            let policy = rules.open(&admins.roster.admins, admins.roster.index)?;
            if policy.room != origin || policy.private != private {
                return None;
            }
            state.policy = Some(rules);
        }
        Some(state)
    }

    /// The rosters kept, read and checked as one unbroken chain: each
    /// signed by an admin of the one before, at the next place, with the
    /// hash of the one before, all for one channel. A chain kept from its
    /// start begins with a roster its signer is on. `None` if anything
    /// does not check out: a broken chain is not followed at all, not even
    /// in part.
    ///
    /// Whether the oldest roster kept is to be trusted is not said here:
    /// see [`ChannelState::admins`].
    fn chain(&self) -> Option<Vec<(Roster, [u8; 32])>> {
        let mut chain: Vec<(Roster, [u8; 32])> = Vec::with_capacity(self.rosters.len());
        for signed in &self.rosters {
            let roster = signed.read()?;
            match chain.last() {
                Some((before, hash)) => {
                    if roster.origin != before.origin
                        || roster.index != before.index.checked_add(1)?
                        || roster.prev != hash
                        || !before
                            .admin(&signed.by)
                            .is_some_and(|a| before.may_become(&roster, a.level))
                    {
                        return None;
                    }
                }
                None => {
                    if roster.index == 0
                        || (roster.index == 1
                            && (roster.prev != first_link(&roster.origin)
                                || roster.admin(&signed.by).map(|a| a.level) != Some(Level::Owner)))
                    {
                        return None;
                    }
                }
            }
            chain.push((roster, signed.hash()));
        }
        Some(chain)
    }

    /// Trust a public lookup only from the Owner-signed record at creation.
    /// A returning member instead follows the pin already in the vault.
    pub fn public_start(&self, origin: &str, host: &str) -> Option<Admins> {
        let first = self.rosters.first()?.read()?;
        if first.origin != origin
            || first.index != 1
            || self.rosters.len() > MAX_ROSTERS
            || !crate::control::valid_owners(&first.admins, host, false)
        {
            return None;
        }
        self.admins_at(None, host, false)
    }

    /// The address of the account that made the channel: the owner who
    /// signed its first staff list. `None` when the chain kept does not
    /// check out, or no longer starts at the first list
    /// ([`MAX_ROSTERS`]). Like the rest of the chain, it is to be
    /// trusted as far as the chain is ([`ChannelState::admins`]).
    pub fn maker(&self) -> Option<String> {
        let chain = self.chain()?;
        let (first, _) = chain.first()?;
        if first.index != 1 {
            return None;
        }
        let by = &self.rosters.first()?.by;
        first.admin(by).map(|a| a.address.clone())
    }

    /// Check the current signed head against the independently known
    /// host and visibility. Earlier rosters may predate a channel move.
    pub fn admins_at(&self, pin: Option<&RosterPin>, host: &str, private: bool) -> Option<Admins> {
        self.admins(pin)
            .filter(|a| crate::control::valid_owners(&a.roster.admins, host, private))
    }

    /// A final link signed by a previous Owner can explicitly remove the
    /// last Owner. It can never grant authority. Missing or corrupt data,
    /// a broken chain and an untrusted signer do not prove this condition.
    pub fn ownerless_end(&self) -> Option<Roster> {
        if self.inheritance.is_some() {
            return None;
        }
        let (last, prior) = self.rosters.split_last()?;
        let next = last.authenticated()?;
        if next.admins.iter().any(|a| a.level == Level::Owner) {
            return None;
        }
        let previous = Self {
            rosters: prior.to_vec(),
            policy: None,
            inheritance: None,
        }
        .admins(None)?;
        (previous.roster.admin(&last.by)?.level == Level::Owner
            && next == previous.next()?.roster(next.admins.clone()))
        .then_some(next)
    }

    /// The channel's admins, as seen by someone who accepted the roster
    /// `pin` before: the newest roster, if the chain kept leads to it from
    /// the pinned one. `None` if it does not: the chain is broken, it is
    /// for another channel, it ends before the pinned roster (an old state
    /// handed back), or it starts after it (too many rosters since).
    ///
    /// With no pin only internal consistency is checked. A new member
    /// must use an invitation pin or [`ChannelState::public_start`].
    pub fn admins(&self, pin: Option<&RosterPin>) -> Option<Admins> {
        let chain = self.chain()?;
        if let Some(pin) = pin {
            let (known, hash) = chain.iter().find(|(r, _)| r.index == pin.index)?;
            if known.origin != pin.origin || hash.as_slice() != pin.hash.as_slice() {
                return None;
            }
        }
        let (mut roster, hash) = chain.into_iter().next_back()?;
        if let Some(proof) = &self.inheritance {
            roster.admins = proof
                .roles(self.rosters.last()?, self.policy.as_ref())?
                .to_vec();
        }
        Some(Admins {
            pin: RosterPin {
                origin: roster.origin.clone(),
                index: roster.index,
                hash: hash.to_vec(),
            },
            roster,
        })
    }

    /// The rules for the channel in `room`, as seen by someone who
    /// accepted the roster `pin` before (see [`ChannelState::admins`]):
    /// signed by an admin of the newest roster, under that roster, and
    /// naming this room.
    pub fn rules_for(&self, room: &str, pin: Option<&RosterPin>) -> Option<Policy> {
        let admins = self.admins(pin)?;
        // An inherited rule still bears the original signer's signature.
        let roster = if self.inheritance.is_some() {
            self.rosters.last()?.read()?
        } else {
            admins.roster
        };
        self.policy
            .as_ref()?
            .open(&roster.admins, roster.index)
            .filter(|p| p.room == room)
    }

    /// Adds the next roster to the chain, if it is the next: signed by one
    /// of the current admins, at the next place, with the hash of the
    /// current one. Returns whether it did; if not, nothing changed.
    pub fn extend(&mut self, next: SignedRoster) -> bool {
        if self.rosters.is_empty() || self.inheritance.is_some() {
            return false;
        }
        self.rosters.push(next);
        if self.chain().is_none() {
            self.rosters.pop();
            return false;
        }
        true
    }

    /// Drops the oldest rosters beyond [`MAX_ROSTERS`].
    pub fn trim(&mut self) {
        if self.inheritance.is_some() {
            return;
        }
        let excess = self.rosters.len().saturating_sub(MAX_ROSTERS);
        self.rosters.drain(..excess);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn fullband_voice_rates_and_uhq_are_explicit() {
        const RATES: [u32; 8] = [1200, 1600, 8000, 12000, 18000, 36000, 52000, 72000];
        assert_eq!(
            VoiceQuality::ALL
                .iter()
                .map(|q| q.bitrate())
                .collect::<Vec<_>>(),
            RATES
        );
        let top = VoiceQuality::named("UHQ").unwrap();
        assert_eq!(top.name(), "uhq");
        assert_eq!(serde_json::to_string(&top).unwrap(), r#""uhq""#);
        assert!(!top.sent_twice());
        assert_eq!(top.most_packets_a_second(PacketLength::Ms10), 150);
        assert_eq!(top.most_packets_a_second(PacketLength::Ms40), 75);
        assert_eq!(top.lower(), Some(VoiceQuality::High));
        assert_eq!(VoiceQuality::default(), VoiceQuality::Standard);
    }

    #[test]
    fn every_voice_quality_is_listed_in_order_and_reads_back_from_its_name() {
        use super::VoiceQuality;
        // Naming every one here: a new one does not build until it is
        // listed in its place, from least data to most.
        let place = |q: VoiceQuality| match q {
            VoiceQuality::Minimal => 0,
            VoiceQuality::UltraLow => 1,
            VoiceQuality::VeryLow => 2,
            VoiceQuality::Low => 3,
            VoiceQuality::Medium => 4,
            VoiceQuality::Standard => 5,
            VoiceQuality::High => 6,
            VoiceQuality::Uhq => 7,
        };
        assert_eq!(VoiceQuality::ALL.len(), 8);
        for q in VoiceQuality::ALL {
            assert_eq!(VoiceQuality::ALL[place(q)], q);
            assert_eq!(VoiceQuality::named(q.name()), Some(q), "{}", q.name());
            // As typed, with a space and capitals.
            let typed = q.name().replace('-', " ").to_uppercase();
            assert_eq!(VoiceQuality::named(&typed), Some(q), "{typed}");
            // The words go over the network as serde's names too.
            let json = serde_json::to_string(&q).unwrap();
            assert_eq!(serde_json::from_str::<VoiceQuality>(&json).unwrap(), q);
        }
    }

    #[test]
    fn a_server_lets_through_what_it_allows_and_sees_what_is_far_above() {
        let sends = |q: VoiceQuality| q.sound_a_second();
        let most = |q: VoiceQuality| q.most_sound_a_second();
        // Each packet carries the one before it at every quality that
        // Opus puts no copy of its own in: twice the bitrate.
        assert_eq!(
            VoiceQuality::ALL.map(sends),
            [300, 400, 2_000, 3_000, 4_500, 4_500, 6_500, 9_000]
        );
        assert_eq!(
            VoiceQuality::ALL.map(most),
            [375, 500, 2_500, 3_750, 5_625, 5_625, 8_125, 11_250]
        );
        for (n, highest) in VoiceQuality::ALL.into_iter().enumerate() {
            // Every quality a server allows goes through, and a fifth
            // more than it sends.
            for allowed in &VoiceQuality::ALL[..=n] {
                assert!(sends(*allowed) * 6 / 5 <= most(highest), "{allowed:?}");
            }
            // A server sees a talk that sends more than anything it
            // allows, in packets of any length, even where it takes
            // every packet for 4 bytes less sound than it holds (a
            // device that has sealed few packets), as many packets a
            // second as it lets through.
            for above in &VoiceQuality::ALL[n + 1..] {
                let more = VoiceQuality::ALL[..=n]
                    .iter()
                    .all(|q| sends(*q) < sends(*above));
                for shortest in PacketLength::ALL {
                    let unseen = (AUDIO_SEAL_ROOM - AUDIO_SEAL_LEAST)
                        * highest.most_packets_a_second(shortest);
                    let seen = sends(*above).saturating_sub(unseen) > most(highest);
                    assert_eq!(seen, more, "{highest:?} {above:?} {shortest:?}");
                }
            }
        }
        // Medium duplicates its packet, so its data rate equals Standard.
        assert_eq!(sends(VoiceQuality::Standard), sends(VoiceQuality::Medium));
        assert!(sends(VoiceQuality::Standard) > most(VoiceQuality::Low));
        assert!(sends(VoiceQuality::Uhq) > most(VoiceQuality::High));
        assert!(sends(VoiceQuality::High) > most(VoiceQuality::Standard));
        // Ultra low sends each Codec2 frame twice: 48 bytes a packet.
        assert_eq!(VoiceQuality::UltraLow.packet_bytes(PacketLength::Ms10), 48);
        // Minimal sends six smaller frames twice, half as often.
        assert_eq!(VoiceQuality::Minimal.packet_bytes(PacketLength::Ms10), 72);
        assert_eq!(
            VoiceQuality::Minimal.bytes_a_second(PacketLength::Ms10),
            487
        );
        assert_eq!(
            VoiceQuality::UltraLow.bytes_a_second(PacketLength::Ms10),
            775
        );
        assert_eq!(VoiceQuality::Low.packet_bytes(PacketLength::Ms10), 180);
        assert_eq!(VoiceQuality::Medium.packet_bytes(PacketLength::Ms10), 180);
        assert!(VoiceQuality::Medium.sent_twice() && !VoiceQuality::Standard.sent_twice());
        assert_eq!(sound_in(75), 30);
        assert_eq!(sound_in(40), 0);
    }

    #[test]
    fn a_quality_goes_in_packets_no_shorter_than_its_own() {
        use PacketLength::{Ms10, Ms20, Ms40};
        let ms = |q: VoiceQuality| PacketLength::ALL.map(|l| q.packet_ms(l));
        // High has no 40 ms packets: it goes in 20 ms ones.
        assert_eq!(ms(VoiceQuality::Uhq), [10, 20, 20]);
        assert_eq!(ms(VoiceQuality::High), [10, 20, 20]);
        assert_eq!(ms(VoiceQuality::Standard), [10, 20, 40]);
        assert_eq!(ms(VoiceQuality::Medium), [40, 40, 40]);
        assert_eq!(ms(VoiceQuality::Low), [60, 60, 60]);
        assert_eq!(ms(VoiceQuality::VeryLow), [60, 60, 60]);
        assert_eq!(ms(VoiceQuality::UltraLow), [120, 120, 120]);
        assert_eq!(ms(VoiceQuality::Minimal), [240, 240, 240]);
        // Every quality's packets hold the same sound a second at any
        // length: the bitrate is constant.
        for q in VoiceQuality::ALL {
            for l in PacketLength::ALL {
                assert_eq!(
                    q.packet_bytes(l) * 1000 / q.packet_ms(l),
                    q.sound_a_second(),
                    "{q:?} {l:?}"
                );
            }
        }
        assert_eq!(VoiceQuality::Standard.packet_bytes(Ms10), 45);
        assert_eq!(VoiceQuality::Standard.packet_bytes(Ms20), 90);
        assert_eq!(VoiceQuality::Standard.packet_bytes(Ms40), 180);
        assert_eq!(VoiceQuality::High.packet_bytes(Ms20), 130);
        assert_eq!(VoiceQuality::High.packet_bytes(Ms40), 130);
        assert_eq!(VoiceQuality::High.packet_bytes(Ms10), 65);
        assert_eq!(VoiceQuality::Uhq.packet_bytes(Ms10), 90);
        assert_eq!(VoiceQuality::Uhq.packet_bytes(Ms20), 180);
        assert_eq!(VoiceQuality::Uhq.packet_bytes(Ms40), 180);
        assert_eq!(VoiceQuality::Low.packet_bytes(Ms10), 180);
        // Short packets cost more: the sealing of each.
        assert_eq!(VoiceQuality::Standard.bytes_a_second(Ms10), 9_000);
        assert_eq!(VoiceQuality::Standard.bytes_a_second(Ms20), 6_750);
        assert_eq!(VoiceQuality::Standard.bytes_a_second(Ms40), 5_625);
        assert_eq!(VoiceQuality::Medium.bytes_a_second(Ms10), 5_625);
        assert_eq!(VoiceQuality::High.bytes_a_second(Ms10), 11_000);
        assert_eq!(VoiceQuality::Uhq.bytes_a_second(Ms10), 13_500);
        // Packets a second, and half as many again.
        assert_eq!(VoiceQuality::High.most_packets_a_second(Ms10), 150);
        assert_eq!(VoiceQuality::High.most_packets_a_second(Ms20), 75);
        assert_eq!(VoiceQuality::High.most_packets_a_second(Ms40), 75);
        assert_eq!(VoiceQuality::Standard.most_packets_a_second(Ms40), 37);
        assert_eq!(VoiceQuality::Medium.most_packets_a_second(Ms10), 37);
        assert_eq!(VoiceQuality::UltraLow.most_packets_a_second(Ms10), 12);
        assert_eq!(VoiceQuality::Minimal.most_packets_a_second(Ms10), 6);
    }

    #[test]
    fn a_packet_length_goes_over_the_network_as_its_milliseconds() {
        for (length, ms) in PacketLength::ALL.into_iter().zip(["10", "20", "40"]) {
            assert_eq!(serde_json::to_string(&length).unwrap(), ms);
            assert_eq!(serde_json::from_str::<PacketLength>(ms).unwrap(), length);
        }
        for other in ["0", "5", "15", "30", "60", "120", "\"10\"", "-10"] {
            assert!(
                serde_json::from_str::<PacketLength>(other).is_err(),
                "{other}"
            );
        }
        // The longer of two is the one both allow.
        assert_eq!(
            PacketLength::Ms10.max(PacketLength::Ms20),
            PacketLength::Ms20
        );
        assert_eq!(PacketLength::default(), PacketLength::Ms10);
        assert!(PacketLength::Ms10.is_shortest() && !PacketLength::Ms20.is_shortest());
        assert_eq!(PacketLength::of_ms(40), Some(PacketLength::Ms40));
        assert_eq!(PacketLength::of_ms(60), None);
    }

    #[test]
    fn a_channel_keeps_voice_quality_within_its_range() {
        let mut policy = Policy::default();
        assert_eq!(policy.voice_quality(VoiceQuality::High), VoiceQuality::High);
        policy.quality = Some(QualityRange {
            lowest: VoiceQuality::Low,
            highest: VoiceQuality::Standard,
        });
        assert_eq!(
            policy.voice_quality(VoiceQuality::High),
            VoiceQuality::Standard
        );
        assert_eq!(
            policy.voice_quality(VoiceQuality::VeryLow),
            VoiceQuality::Low
        );
        assert_eq!(policy.voice_quality(VoiceQuality::Low), VoiceQuality::Low);
        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains(r#""quality":{"lowest":"low","highest":"standard"}"#));
        assert_eq!(VoiceQuality::named("Very low"), Some(VoiceQuality::VeryLow));
        assert_eq!(VoiceQuality::High.higher(), Some(VoiceQuality::Uhq));
        assert_eq!(VoiceQuality::Uhq.higher(), None);
        assert_eq!(VoiceQuality::Low.lower(), Some(VoiceQuality::VeryLow));
        assert_eq!(VoiceQuality::UltraLow.lower(), Some(VoiceQuality::Minimal));
        assert_eq!(VoiceQuality::Minimal.lower(), None);
        assert_eq!(VoiceQuality::Medium.higher(), Some(VoiceQuality::Standard));
        assert_eq!(
            VoiceQuality::named("ultra low"),
            Some(VoiceQuality::UltraLow)
        );
    }
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_bytes().to_vec()
    }

    /// An Owner.
    fn admin(name: &str, k: &SigningKey) -> Admin {
        staff(name, k, Level::Owner)
    }

    fn staff(name: &str, k: &SigningKey, level: Level) -> Admin {
        Admin {
            address: format!("{name}@a.example"),
            key: public(k),
            level,
        }
    }

    #[test]
    fn every_level_is_listed_in_order_and_reads_back_from_its_name() {
        let place = |l: Level| match l {
            Level::Moderator => 0,
            Level::Admin => 1,
            Level::Owner => 2,
        };
        for l in Level::ALL {
            assert_eq!(Level::ALL[place(l)], l);
            assert_eq!(Level::named(&l.name().to_uppercase()), Some(l));
            let json = serde_json::to_string(&l).unwrap();
            assert_eq!(serde_json::from_str::<Level>(&json).unwrap(), l);
        }
        assert!(Level::Moderator < Level::Admin && Level::Admin < Level::Owner);
    }

    #[test]
    fn staff_without_a_level_are_refused() {
        let read = serde_json::from_str::<Admin>(r#"{"address":"kim@a.example","key":"AAAA"}"#);
        assert!(read.is_err());
    }

    #[test]
    fn rules_that_take_reports_are_written_as_before() {
        // Leaving the field out keeps the bytes of rules signed before
        // it existed, so their signatures still hold.
        let json = serde_json::to_string(&Policy::default()).unwrap();
        assert!(!json.contains("no_reports"), "{json}");
        assert!(!serde_json::from_str::<Policy>(&json).unwrap().no_reports);
        let closed = Policy {
            no_reports: true,
            ..Policy::default()
        };
        let json = serde_json::to_string(&closed).unwrap();
        assert!(json.contains(r#""no_reports":true"#), "{json}");
        assert!(serde_json::from_str::<Policy>(&json).unwrap().no_reports);
    }

    #[test]
    fn owners_change_anyone_admins_only_moderators_and_moderators_nobody() {
        let (kim, bo, mo, eve) = (key(1), key(2), key(3), key(4));
        let mut state = channel(&kim);
        // The owner makes Bo an admin and Mo a moderator.
        let team = vec![
            admin("kim", &kim),
            staff("bo", &bo, Level::Admin),
            staff("mo", &mo, Level::Moderator),
        ];
        assert!(state.extend(next(&state, &kim, team.clone())));

        // An admin adds a moderator, and takes one off.
        let mut more = team.clone();
        more.push(staff("eve", &eve, Level::Moderator));
        assert!(state.extend(next(&state, &bo, more)));
        assert!(state.extend(next(&state, &bo, team.clone())));
        // But never makes an admin or an owner, raises a moderator, or
        // takes off or lowers anyone above a moderator.
        let mut as_admin = team.clone();
        as_admin.push(staff("eve", &eve, Level::Admin));
        assert!(!state.extend(next(&state, &bo, as_admin)));
        let mut raised = team.clone();
        raised[2].level = Level::Admin;
        assert!(!state.extend(next(&state, &bo, raised)));
        assert!(!state.extend(next(&state, &bo, vec![team[0].clone(), team[2].clone()])));
        let mut lowered = team.clone();
        lowered[0].level = Level::Admin;
        assert!(!state.extend(next(&state, &bo, lowered)));

        // A moderator signs no roster at all, not even one taking
        // themselves off.
        assert!(!state.extend(next(&state, &mo, team[..2].to_vec())));

        // An owner takes an admin off.
        assert!(state.extend(next(&state, &kim, vec![team[0].clone(), team[2].clone()])));
        assert_eq!(
            state.admins(None).unwrap().roster.level_of("MO@a.example"),
            Some(Level::Moderator)
        );
    }

    #[test]
    fn a_channel_always_has_an_owner() {
        let (kim, bo) = (key(1), key(2));
        let mut state = channel(&kim);
        // The last owner cannot step down to admin, or leave only an admin.
        assert!(!state.extend(next(&state, &kim, vec![staff("kim", &kim, Level::Admin)])));
        assert!(!state.extend(next(&state, &kim, vec![staff("bo", &bo, Level::Admin)])));
        // With another owner first, they can.
        assert!(state.extend(next(
            &state,
            &kim,
            vec![admin("kim", &kim), admin("bo", &bo)]
        )));
        assert!(state.extend(next(&state, &kim, vec![admin("bo", &bo)])));
        // A channel cannot start without its creator as owner.
        let first = NextRoster::first("r").roster(vec![staff("kim", &kim, Level::Admin)]);
        assert!(ChannelState::start("r", sign_roster(&kim, &first)).is_none());
    }

    #[test]
    fn rules_are_signed_by_an_admin_or_owner_and_ban_nobody_above_them() {
        let (kim, bo, mo) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        let team = vec![
            admin("kim", &kim),
            staff("bo", &bo, Level::Admin),
            staff("mo", &mo, Level::Moderator),
        ];
        assert!(state.extend(next(&state, &kim, team)));
        let rules = |banned: &[&str]| Policy {
            room: "r".into(),
            version: 1,
            roster: 2,
            banned: banned.iter().map(|b| format!("{b}@a.example")).collect(),
            ..Policy::default()
        };
        // An admin bans a member, or a moderator.
        state.policy = Some(sign_rules(&bo, &rules(&["eve", "mo"])));
        assert!(state.rules_for("r", None).is_some());
        // Not an owner.
        state.policy = Some(sign_rules(&bo, &rules(&["kim"])));
        assert_eq!(state.rules_for("r", None), None);
        // A moderator signs no rules.
        state.policy = Some(sign_rules(&mo, &rules(&[])));
        assert_eq!(state.rules_for("r", None), None);
        // An owner may ban an admin.
        state.policy = Some(sign_rules(&kim, &rules(&["bo"])));
        assert!(state.rules_for("r", None).is_some());
    }

    /// A device reads signed rules without counting on the server to
    /// have refused what no rules can hold: an entry that is no
    /// Listener's mark or no kept guest's address is left out, and the
    /// rest stands, so the bans beside it hold. Rules past the size a
    /// channel's rules may take are no rules.
    #[test]
    fn a_device_reads_rules_without_what_their_lists_cannot_hold() {
        let kim = key(1);
        let mut state = channel(&kim);
        let mark = listener_mark("sam@a.example");
        let rules = Policy {
            room: "r".into(),
            version: 1,
            roster: 1,
            banned: vec!["eve@a.example".into()],
            listeners: vec!["sam@a.example".into(), mark.clone(), "AAAA".into()],
            kept: vec![
                Listed {
                    address: "@a.example".into(),
                    since: 1,
                },
                Listed {
                    address: "ana@a.example".into(),
                    since: 2,
                },
            ],
            ..Policy::default()
        };
        assert!(!rules.listeners_are_whole());
        state.policy = Some(sign_rules(&kim, &rules));
        let read = state.rules_for("r", None).expect("the rules stand");
        assert_eq!(read.listeners, [mark]);
        assert_eq!(read.kept.len(), 1);
        assert!(read.keeps("ana@a.example", 1));
        assert!(!read.allows("eve@a.example"));
        assert!(read.listeners_are_whole());
        // The server that hosts the channel reads them as they were
        // signed, and so can refuse them.
        let staff = state.admins(None).expect("the channel has staff");
        let signed = state.policy.as_ref().expect("rules");
        let as_signed = signed
            .as_signed(&staff.roster.admins, staff.roster.index)
            .expect("signed by an owner");
        assert_eq!(as_signed, rules);
        // More Listeners than a channel can have: the first thousand.
        let many = Policy {
            listeners: (0..=MAX_LISTENERS)
                .map(|n| listener_mark(&format!("p{n}@a.example")))
                .collect(),
            ..rules.clone()
        };
        state.policy = Some(sign_rules(&kim, &many));
        assert_eq!(
            state.rules_for("r", None).map(|p| p.listeners.len()),
            Some(MAX_LISTENERS)
        );
        // Rules too long to be a channel's are none, whoever signed.
        let long = Policy {
            banned: (0..3000)
                .map(|n| format!("{}{n}@a.example", "p".repeat(20)))
                .collect(),
            ..rules
        };
        let signed = sign_rules(&kim, &long);
        assert!(signed.policy.len() > MAX_POLICY_BYTES);
        state.policy = Some(signed);
        assert_eq!(state.rules_for("r", None), None);
    }

    /// An address with no domain names no server: it passes only where
    /// the rules keep no list of servers.
    #[test]
    fn an_address_with_no_domain_is_on_no_list_of_servers() {
        let open = Policy::default();
        assert!(open.allows("kim"));
        assert!(open.allows("kim@a.example"));
        let listed = Policy {
            servers: vec!["a.example".into()],
            ..Policy::default()
        };
        assert!(listed.allows("kim@a.example"));
        assert!(!listed.allows("kim@b.example"));
        assert!(!listed.allows("kim"));
        let local = Policy {
            local_to: Some("a.example".into()),
            ..Policy::default()
        };
        assert!(local.allows("kim@a.example"));
        assert!(!local.allows("kim"));
    }

    fn sign_roster(k: &SigningKey, roster: &Roster) -> SignedRoster {
        let bytes = serde_json::to_vec(roster).unwrap();
        SignedRoster {
            signature: k
                .sign(&SignedRoster::signed_message(&bytes))
                .to_bytes()
                .to_vec(),
            by: public(k),
            roster: bytes,
        }
    }

    fn sign_rules(k: &SigningKey, rules: &Policy) -> SignedPolicy {
        let bytes = serde_json::to_vec(rules).unwrap();
        SignedPolicy {
            signature: k
                .sign(&SignedPolicy::signed_message(&bytes))
                .to_bytes()
                .to_vec(),
            by: public(k),
            policy: bytes,
        }
    }

    /// A channel made in room "r" by Kim.
    fn channel(kim: &SigningKey) -> ChannelState {
        let first = NextRoster::first("r").roster(vec![admin("kim", kim)]);
        ChannelState::start("r", sign_roster(kim, &first)).unwrap()
    }

    /// `by` signs the next roster of `state`, with `admins`.
    fn next(state: &ChannelState, by: &SigningKey, admins: Vec<Admin>) -> SignedRoster {
        let at = state.admins(None).unwrap().next().unwrap();
        sign_roster(by, &at.roster(admins))
    }

    #[test]
    fn a_replayed_staff_action_needs_the_original_pinned_authority() {
        use crate::{
            binding::{Channel, Id},
            control::{Authority, rules_hash},
            due::{ActionKind, ChannelAction, SignedChannelAction},
            proposed::{Cause, Evidence, matches_authorities},
            record::Digest,
        };
        let (kim, bo, mo) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        assert!(state.extend(next(
            &state,
            &kim,
            vec![
                admin("kim", &kim),
                staff("bo", &bo, Level::Admin),
                staff("mo", &mo, Level::Moderator)
            ]
        )));
        let roster = &state.rosters[1];
        let rules = sign_rules(
            &bo,
            &Policy {
                room: "r".into(),
                version: 1,
                roster: 2,
                banned: vec!["sam@a.example".into()],
                ..Policy::default()
            },
        );
        let head = Authority {
            channel: Channel {
                host: "a.example".into(),
                creation: Id::fresh(),
                origin_hash: first_link("r"),
            },
            private: false,
            revision: 2,
            roster: Digest(roster.hash()),
            policy: Some(rules_hash(&rules)),
            transition: None,
        };
        let ban = Cause::Ban {
            rules,
            authority: head.clone(),
        };
        assert!(ban.authorized_action(&head, roster, "r", "sam@a.example"));
        assert!(!ban.authorized_action(&head, roster, "r", "kim@a.example"));
        let mut other = head.clone();
        other.channel.creation = Id::fresh();
        assert!(!ban.authorized_action(&other, roster, "r", "sam@a.example"));
        let kick = |actor: &SigningKey| {
            let action = ChannelAction {
                room: "r".into(),
                group: vec![1; 16],
                epoch: 2,
                account: "mo@a.example".into(),
                kind: ActionKind::Kick,
                at: 5,
            };
            Cause::Kick {
                authority: head.clone(),
                action: SignedChannelAction {
                    signature: actor.sign(&action.signed_message()).to_bytes().to_vec(),
                    by: public(actor),
                    action,
                },
            }
        };
        assert!(kick(&bo).authorized_action(&head, roster, "r", "mo@a.example"));
        assert!(!kick(&mo).authorized_action(&head, roster, "r", "mo@a.example"));
        assert!(!kick(&bo).authorized_action(&head, &state.rosters[0], "r", "mo@a.example"));
        let evidence = [ban, kick(&bo)].map(|source| Evidence {
            id: Id::fresh(),
            source,
        });
        assert!(matches_authorities(&evidence, std::slice::from_ref(roster)));
        assert!(!matches_authorities(&evidence, &[]));
        assert!(!matches_authorities(
            &evidence,
            &[roster.clone(), roster.clone()]
        ));
        let mut corrupted = roster.clone();
        corrupted.signature[0] ^= 1;
        assert!(!matches_authorities(&evidence, &[corrupted]));
    }

    #[test]
    fn signed_authority_uses_host_and_visibility_and_rejects_an_ownerless_end() {
        let (kim, sam) = (key(1), key(2));
        let original = channel(&kim);
        let head = original.admins_at(None, "a.example", true).unwrap();
        let mut foreign = staff("sam", &sam, Level::Moderator);
        foreign.address = "sam@b.example".into();
        for (member, public, private) in [
            (foreign.clone(), true, true),
            (
                Admin {
                    level: Level::Owner,
                    ..foreign
                },
                false,
                false,
            ),
            (admin("sam", &sam), true, false),
        ] {
            let mut state = original.clone();
            let signed = next(&state, &kim, vec![admin("kim", &kim), member]);
            assert!(state.extend(signed));
            assert_eq!(
                state
                    .admins_at(Some(&head.pin), "a.example", false)
                    .is_some(),
                public
            );
            assert_eq!(
                state
                    .admins_at(Some(&head.pin), "a.example", true)
                    .is_some(),
                private
            );
            assert_eq!(
                state
                    .admins(None)
                    .unwrap()
                    .roster
                    .keeps_owners_from(&head.roster),
                private
            );
            assert!(state.ownerless_end().is_none());
        }
        let mut state = original.clone();
        let empty = next(&state, &kim, vec![]);
        assert!(!state.extend(empty.clone()));
        state.rosters.push(empty);
        assert!(state.admins(None).is_none());
        assert!(state.ownerless_end().is_some());
        state.rosters.last_mut().unwrap().signature[0] ^= 1;
        assert!(state.ownerless_end().is_none());
        state.rosters.pop();
        state.rosters.push(next(&original, &sam, vec![]));
        assert!(state.ownerless_end().is_none());
    }

    #[test]
    fn rules_are_signed_by_an_admin_of_the_newest_roster() {
        let (kim, bo, eve) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        let rules = Policy {
            room: "r".into(),
            version: 1,
            roster: 1,
            banned: vec!["eve@a.example".into()],
            ..Policy::default()
        };
        state.policy = Some(sign_rules(&kim, &rules));
        assert_eq!(state.rules_for("r", None), Some(rules.clone()));
        // Rules for another channel do not count here.
        assert_eq!(state.rules_for("other", None), None);
        // Nor rules someone who is no admin signed.
        let mut forged = state.clone();
        forged.policy = Some(sign_rules(&eve, &rules));
        assert_eq!(forged.rules_for("r", None), None);

        // Kim makes Bo an admin: either may sign rules now, under the new
        // roster. Rules signed under the old one no longer count.
        let pin = state.admins(None).unwrap().pin;
        let both = vec![admin("kim", &kim), admin("bo", &bo)];
        assert!(state.extend(next(&state, &kim, both.clone())));
        assert_eq!(state.rules_for("r", Some(&pin)), None);
        let newer = Policy {
            version: 2,
            roster: 2,
            ..rules.clone()
        };
        state.policy = Some(sign_rules(&bo, &newer));
        assert_eq!(state.rules_for("r", Some(&pin)), Some(newer.clone()));
        let admins = state.admins(Some(&pin)).unwrap();
        assert_eq!(admins.roster.admins, both);
        assert_eq!(admins.pin.index, 2);

        // Bo takes Kim off. What Kim signs after that counts for nothing:
        // not rules under the new roster, nor under the old one.
        let pin = admins.pin;
        assert!(state.extend(next(&state, &bo, vec![admin("bo", &bo)])));
        let by_kim = Policy {
            version: 3,
            roster: 3,
            ..rules.clone()
        };
        state.policy = Some(sign_rules(&kim, &by_kim));
        assert_eq!(state.rules_for("r", Some(&pin)), None);
        state.policy = Some(sign_rules(
            &kim,
            &Policy {
                version: 3,
                roster: 2,
                ..rules
            },
        ));
        assert_eq!(state.rules_for("r", Some(&pin)), None);
        state.policy = Some(sign_rules(&bo, &by_kim));
        assert_eq!(state.rules_for("r", Some(&pin)), Some(by_kim));
    }

    #[test]
    fn only_an_admin_adds_the_next_roster() {
        let (kim, bo, eve) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        // Someone who is no admin cannot add one, not even naming Kim.
        let by_eve = next(&state, &eve, vec![admin("kim", &kim), admin("eve", &eve)]);
        assert!(!state.extend(by_eve));
        assert_eq!(state.rosters.len(), 1);
        // The same roster does not go in twice, nor at another place.
        let second = next(&state, &kim, vec![admin("kim", &kim), admin("bo", &bo)]);
        assert!(state.extend(second.clone()));
        assert!(!state.extend(second));
        // A roster with nobody on it, or the same person twice, is none.
        assert!(!state.clone().extend(next(&state, &bo, Vec::new())));
        let twice = next(&state, &bo, vec![admin("bo", &bo), admin("BO", &key(4))]);
        assert!(!state.clone().extend(twice));
        // A first roster must be signed by someone on it, for that room.
        let first = NextRoster::first("r").roster(vec![admin("kim", &kim)]);
        assert!(ChannelState::start("r", sign_roster(&eve, &first)).is_none());
        assert!(ChannelState::start("other", sign_roster(&kim, &first)).is_none());
    }

    #[test]
    fn a_channels_maker_is_who_signed_its_first_staff_list() {
        let (kim, bo) = (key(1), key(2));
        // Bo is named first on the list Kim signed: Kim made it.
        let first = NextRoster::first("r").roster(vec![admin("bo", &bo), admin("kim", &kim)]);
        let mut state = ChannelState::start("r", sign_roster(&kim, &first)).unwrap();
        assert_eq!(state.maker().as_deref(), Some("kim@a.example"));
        // Whoever signs later lists, and whoever is taken off them.
        assert!(state.extend(next(&state, &bo, vec![admin("bo", &bo)])));
        assert_eq!(state.maker().as_deref(), Some("kim@a.example"));
        // A chain that no longer starts at the first list does not say,
        // and one that does not check out says nothing.
        let mut later = state.clone();
        later.rosters.remove(0);
        assert_eq!(later.maker(), None);
        state.rosters[0].signature[0] ^= 1;
        assert_eq!(state.maker(), None);
        assert_eq!(ChannelState::default().maker(), None);
    }

    #[test]
    fn a_channel_starts_with_first_rules_only_its_admin_signed_for_it() {
        let (kim, eve) = (key(1), key(3));
        let first = NextRoster::first("r").roster(vec![admin("kim", &kim)]);
        let rules = |room: &str, private: bool| Policy {
            room: room.into(),
            version: 1,
            roster: 1,
            talk_limit: 30,
            private,
            ..Policy::default()
        };
        let start = |rules: SignedPolicy, private: bool| {
            ChannelState::start_with("r", sign_roster(&kim, &first), Some(rules), private)
        };
        let made = start(sign_rules(&kim, &rules("r", true)), true).unwrap();
        let admins = made.admins(None).unwrap();
        let taken = made
            .policy
            .unwrap()
            .open(&admins.roster.admins, admins.roster.index)
            .unwrap();
        assert_eq!(taken.talk_limit, 30);
        // Not by someone off the roster, nor for another room, nor public
        // rules for an invite-only channel.
        assert!(start(sign_rules(&eve, &rules("r", true)), true).is_none());
        assert!(start(sign_rules(&kim, &rules("other", true)), true).is_none());
        assert!(start(sign_rules(&kim, &rules("r", false)), true).is_none());
        // Without rules, as before.
        let plain = ChannelState::start_with("r", sign_roster(&kim, &first), None, false);
        assert!(plain.is_some_and(|s| s.policy.is_none()));
    }

    #[test]
    fn a_public_start_needs_the_owner_record_for_this_room() {
        let kim = key(1);
        let first = NextRoster::first("r").roster(vec![Admin {
            address: "kim@example.org".into(),
            ..admin("kim", &kim)
        }]);
        let mut state = ChannelState::start("r", sign_roster(&kim, &first)).unwrap();
        let start = state.public_start("r", "example.org").unwrap();
        let more = next(&state, &kim, start.roster.admins.clone());
        assert!(state.extend(more));
        assert!(state.public_start("r", "example.org").is_some());
        assert!(state.public_start("other", "example.org").is_none());
        assert!(state.public_start("r", "example.net").is_none());
        let pin = state.admins(Some(&start.pin)).unwrap().pin;
        state.rosters.remove(0);
        assert!(state.public_start("r", "example.org").is_none());
        assert!(state.admins(Some(&pin)).is_some());
        assert!(state.admins(Some(&start.pin)).is_none());
    }

    #[test]
    fn a_forged_chain_is_not_followed_from_a_pinned_roster() {
        // Eve, with the server, makes up a chain of her own for the
        // channel, with rules signed by her.
        let (kim, eve) = (key(1), key(3));
        let real = channel(&kim);
        let pin = real.admins(None).unwrap().pin;
        let first = NextRoster::first("r").roster(vec![admin("eve", &eve)]);
        let mut forged = ChannelState::start("r", sign_roster(&eve, &first)).unwrap();
        forged.policy = Some(sign_rules(
            &eve,
            &Policy {
                room: "r".into(),
                version: 9,
                roster: 1,
                banned: vec!["kim@a.example".into()],
                ..Policy::default()
            },
        ));
        // It checks out in itself, for someone who has never seen the
        // channel, but not for a member who pinned the real roster.
        assert!(forged.rules_for("r", None).is_some());
        assert_eq!(forged.admins(Some(&pin)), None);
        assert_eq!(forged.rules_for("r", Some(&pin)), None);
        // Nor does it help to put Eve's roster after the real one: Kim
        // did not sign it.
        let mut claimed = real.clone();
        let at = real.admins(None).unwrap().next().unwrap();
        claimed
            .rosters
            .push(sign_roster(&eve, &at.roster(vec![admin("eve", &eve)])));
        assert_eq!(claimed.admins(Some(&pin)), None);
        assert_eq!(claimed.admins(None), None);
    }

    #[test]
    fn a_removed_admin_cannot_fork_the_chain_for_those_who_moved_on() {
        // Kim makes Bo an admin, and Bo takes Kim off. Kim, removed, signs
        // a second roster at the place after the first.
        let (kim, bo) = (key(1), key(2));
        let mut state = channel(&kim);
        let fork_at = state.clone();
        assert!(state.extend(next(
            &state,
            &kim,
            vec![admin("kim", &kim), admin("bo", &bo)]
        )));
        assert!(state.extend(next(&state, &bo, vec![admin("bo", &bo)])));
        let seen = state.admins(None).unwrap().pin;
        assert_eq!(seen.index, 3);
        let mut fork = fork_at.clone();
        assert!(fork.extend(next(&fork_at, &kim, vec![admin("kim", &kim)])));
        // A member who saw the real chain does not follow the fork: it
        // ends before the roster they pinned, or has another one there.
        assert_eq!(fork.admins(Some(&seen)), None);
        let second = state.admins(None).map(|_| RosterPin {
            origin: "r".into(),
            index: 2,
            hash: state.rosters[1].hash().to_vec(),
        });
        assert_eq!(fork.admins(second.as_ref()), None);
        // Mixed into the kept chain it breaks it.
        let mut mixed = state.clone();
        mixed.rosters.insert(1, fork.rosters[1].clone());
        assert_eq!(mixed.admins(None), None);
        // A server that kept only the newest rosters still has a chain to
        // follow from a roster it kept, but not from one it dropped.
        let mut trimmed = state.clone();
        trimmed.rosters.remove(0);
        assert!(trimmed.admins(second.as_ref()).is_some());
        let first = fork_at.admins(None).unwrap().pin;
        assert_eq!(trimmed.admins(Some(&first)), None);
        assert!(state.admins(Some(&first)).is_some());
    }

    #[test]
    fn listeners_are_marks_of_addresses_as_addresses_are_compared() {
        let listed = |address: &str, since| Listed {
            address: address.into(),
            since,
        };
        let mut p = Policy::default();
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("listeners") && !json.contains("kept"));
        assert!(p.listeners_are_whole());
        let mark = listener_mark("Sam@B.example");
        assert_eq!(mark.len(), 22);
        assert_eq!(mark, listener_mark("sam@b.EXAMPLE"));
        assert_ne!(mark, listener_mark("sam@c.example"));
        p.listeners = vec![mark.clone()];
        assert!(
            serde_json::to_string(&p)
                .unwrap()
                .contains(&format!(r#""listeners":["{mark}"]"#))
        );
        assert!(p.lists_listener("sam@b.example"));
        assert!(p.lists_listener("SAM@b.EXAMPLE"));
        assert!(!p.lists_listener("sam@c.example"));
        assert!(!p.lists_listener("kim@b.example"));
        assert!(p.listeners_are_whole());
        // A Listener is still allowed in: it is no ban.
        assert!(p.allows("sam@b.example"));
        // An address is not a mark, nor is anything of another length.
        for bad in ["sam@b.example", "", "AAAA", &format!("{mark}A"), &mark[1..]] {
            p.listeners = vec![bad.to_string()];
            assert!(!p.listeners_are_whole(), "{bad}");
        }
        p.listeners.clear();
        // Not a whole server, and not a bare name.
        for bad in ["@b.example", "sam", "sam@", ""] {
            p.kept = vec![listed(bad, 1)];
            assert!(!p.listeners_are_whole(), "{bad}");
            p.kept.clear();
        }
        p.listeners = (0..=MAX_LISTENERS)
            .map(|n| listener_mark(&format!("p{n}@b.example")))
            .collect();
        assert!(!p.listeners_are_whole());
        p.listeners.pop();
        assert!(p.listeners_are_whole());
        p.kept = (0..=MAX_KEPT)
            .map(|n| listed(&format!("p{n}@b.example"), 1))
            .collect();
        assert!(!p.listeners_are_whole());
        p.kept.pop();
        assert!(p.listeners_are_whole());
    }

    #[test]
    fn a_thousand_listeners_fit_a_channels_rules() {
        // The longest addresses there are: the list is of marks, so
        // their length does not count.
        let long = |n: usize| format!("{}{n:04}@{}.example", "a".repeat(60), "b".repeat(240));
        let p = Policy {
            room: "r".repeat(43),
            version: u64::MAX,
            roster: u64::MAX,
            listeners: (0..MAX_LISTENERS)
                .map(|n| listener_mark(&long(n)))
                .collect(),
            ..Policy::default()
        };
        assert!(p.listeners_are_whole());
        assert!(p.lists_listener(&long(999)));
        let bytes = serde_json::to_vec(&p).unwrap().len();
        assert!(bytes < MAX_POLICY_BYTES / 2, "{bytes}");
    }

    #[test]
    fn a_kept_guest_is_a_member_for_passes_signed_before() {
        let mut p = Policy::default();
        assert!(!p.keeps("sam@b.example", 100));
        p.kept = vec![Listed {
            address: "Sam@B.example".into(),
            since: 200,
        }];
        // A pass signed for before the guest was kept is over.
        assert!(p.keeps("sam@b.example", 100));
        assert!(p.keeps("sam@b.example", 200));
        // So is one signed a little after by the guest's clock: the
        // admin's may be behind.
        assert!(p.keeps("sam@b.example", 200 + crate::GUEST_ACCEPT_SKEW));
        // One signed for later than that is a new pass.
        assert!(!p.keeps("sam@b.example", 201 + crate::GUEST_ACCEPT_SKEW));
        assert!(!p.keeps("kim@b.example", 100));
        assert!(
            serde_json::to_string(&p)
                .unwrap()
                .contains(r#""kept":[{"address":"Sam@B.example","since":200}]"#)
        );
    }

    #[test]
    fn bans() {
        let mut p = Policy {
            banned: vec!["Eve@a.example".into()],
            ..Policy::default()
        };
        assert!(!p.allows("eve@a.example"));
        assert!(!p.allows("EVE@A.EXAMPLE"));
        assert!(p.allows("kim@b.example"));
        p.banned.push("Åsa@a.example".into());
        assert!(!p.allows("åsa@a.example"));
        assert!(p.bans_are_whole());

        // A whole server: everyone there, and nobody elsewhere.
        p.banned.push("@B.example".into());
        assert!(!p.allows("kim@b.example"));
        assert!(!p.allows("Sam@B.EXAMPLE"));
        assert!(p.allows("kim@c.example"));
        assert!(p.allows("kim@sub.b.example"));
        assert!(p.bans_are_whole());

        // A bare name means someone else on every server: not a ban.
        for bare in ["eve", "eve@", "@", "@not a domain", ""] {
            assert!(!valid_ban(bare), "{bare}");
        }
        p.banned.push("eve".into());
        assert!(!p.bans_are_whole());
    }

    #[test]
    fn a_channel_on_one_server_only_takes_nobody_from_another() {
        let mut p = Policy::default();
        // Rules that can be reached from other servers say nothing of it.
        assert!(!serde_json::to_string(&p).unwrap().contains("local_to"));

        p.local_to = Some("a.example".into());
        assert!(p.allows("kim@A.example"));
        assert!(p.takes_server("a.EXAMPLE"));
        assert!(!p.allows("sam@b.example"));
        assert!(!p.takes_server("b.example"));
        assert!(!p.allows("eve@sub.a.example"));
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""local_to":"a.example""#), "{json}");
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), p);

        // A list of servers does not let another server in, and a ban
        // of someone on the channel's own server still holds.
        p.servers = vec!["a.example".into(), "b.example".into()];
        assert!(p.allows("kim@a.example"));
        assert!(!p.allows("sam@b.example"));
        assert!(!p.takes_server("b.example"));
        p.banned = vec!["kim@a.example".into()];
        assert!(!p.allows("kim@a.example"));
    }

    #[test]
    fn a_list_of_servers_keeps_everyone_else_out() {
        let mut p = Policy::default();
        // No list: any server.
        assert!(p.allows("kim@a.example"));
        assert!(p.takes_server("b.example"));
        assert!(p.servers_are_domains());
        // The list is left out of rules that have none, so rules signed
        // before there were lists read the same.
        assert!(!serde_json::to_string(&p).unwrap().contains("servers"));

        p.servers = vec!["a.example".into(), "B.example".into()];
        assert!(p.allows("kim@a.example"));
        assert!(p.allows("Sam@b.EXAMPLE"));
        assert!(!p.allows("eve@c.example"));
        // A domain is the whole name: nothing under or over it.
        assert!(!p.allows("eve@sub.a.example"));
        assert!(!p.allows("eve@example"));
        assert!(p.takes_server("A.example"));
        assert!(!p.takes_server("c.example"));
        assert!(p.servers_are_domains());
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), p);

        // A ban still holds for someone on a listed server, and a banned
        // server is not taken though it is listed.
        p.banned = vec!["sam@b.example".into()];
        assert!(!p.allows("sam@b.example"));
        assert!(p.takes_server("b.example"));
        p.banned.push("@a.example".into());
        assert!(!p.allows("kim@a.example"));
        assert!(!p.takes_server("a.example"));

        // Only domains, and not too many.
        p.servers.push("not a domain".into());
        assert!(!p.servers_are_domains());
        p.servers = (0..=MAX_SERVERS).map(|n| format!("s{n}.example")).collect();
        assert!(!p.servers_are_domains());
        p.servers.pop();
        assert!(p.servers_are_domains());
    }

    #[test]
    fn a_list_of_servers_keeps_out_nobody_above_its_signer() {
        let (kim, bo) = (key(1), key(2));
        let mut state = channel(&kim);
        // Kim, the owner, is on a.example. Bo, an admin, is on b.example.
        let team = vec![
            admin("kim", &kim),
            Admin {
                address: "bo@b.example".into(),
                key: public(&bo),
                level: Level::Admin,
            },
        ];
        assert!(state.extend(next(&state, &kim, team)));
        let rules = |servers: &[&str]| Policy {
            room: "r".into(),
            version: 1,
            roster: 2,
            servers: servers.iter().map(|s| s.to_string()).collect(),
            ..Policy::default()
        };
        // An admin's list that leaves out the owner's server is not
        // taken; one that names it is.
        state.policy = Some(sign_rules(&bo, &rules(&["b.example"])));
        assert_eq!(state.rules_for("r", None), None);
        state.policy = Some(sign_rules(&bo, &rules(&["b.example", "a.example"])));
        assert!(state.rules_for("r", None).is_some());
        // The owner may leave an admin's server out.
        state.policy = Some(sign_rules(&kim, &rules(&["a.example"])));
        let taken = state.rules_for("r", None).unwrap();
        assert!(!taken.allows("bo@b.example"));
    }

    /// A newcomer gets a day of a public channel and nothing of an
    /// invite-only one, unless the rules say otherwise
    /// ([`crate::handoff::window`] has the rest).
    #[test]
    fn a_newcomers_history_defaults_by_the_kind_of_channel() {
        let public = Policy::default();
        assert_eq!(public.newcomer_history(), NewcomerHistory::Day);
        let private = Policy {
            private: true,
            ..Policy::default()
        };
        assert_eq!(private.newcomer_history(), NewcomerHistory::None);
        let set = Policy {
            history_for_newcomers: Some(NewcomerHistory::Week),
            ..private
        };
        assert_eq!(set.newcomer_history(), NewcomerHistory::Week);
        // In the signed rules, and left out when they say nothing.
        assert!(
            !serde_json::to_string(&public)
                .unwrap()
                .contains("newcomers")
        );
        let json = serde_json::to_string(&Policy {
            history_for_newcomers: Some(NewcomerHistory::Hour),
            guest_history: true,
            ..Policy::default()
        })
        .unwrap();
        assert!(
            json.contains(r#""history_for_newcomers":"hour","guest_history":true"#),
            "{json}"
        );
    }
}
