//! Reports: what someone chooses to show their server's admins: its
//! staff, who are its Owners, Admins and Moderators.
//!
//! A report is a claim, never a proof. It holds plain text and plain
//! audio that the reporter's own device copied out of a conversation:
//! no signed message, no signature, no key, no encrypted frame and no
//! message id. Nothing in it can be checked against anyone's keys, so
//! it proves nothing about who said what. The reporter picks every item
//! that goes into it, and staff see those items and nothing else
//! of the conversation.
//!
//! * A device sends a [`NewReport`] ([`crate::ClientMessage::Report`]).
//! * The server's staff see it as a [`Report`].
//! * With federation on, and only if the reporter allowed it, staff may
//!   pass it on to another server as a
//!   [`crate::federation::ForwardedReport`], made by
//!   [`Report::to_forward`], which takes out the reporter's name and
//!   everyone else's but the reported person's.

use serde::{Deserialize, Serialize};

use crate::{B64, same_address, split_address};

/// The receiving server's report retention policy, in days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportTimes {
    pub keep_days: u32,
    pub open_days: u32,
    pub summary_days: u32,
    pub audit_days: u32,
}

/// Most characters in a report's note.
pub const MAX_REPORT_NOTE: usize = 1000;

/// Most characters in the text of one reported item.
pub const MAX_REPORT_TEXT: usize = 2000;

/// Most items in a report.
pub const MAX_REPORT_ITEMS: usize = 50;

/// Most bytes of audio in a report, all its recordings together. It
/// keeps the whole message under [`crate::MAX_FRAME`] once the audio is
/// written as base64.
pub const MAX_REPORT_AUDIO: usize = 700 * 1024;

/// What a report says someone is in an item passed on to another server
/// when they are the reporter.
pub const THE_REPORTER: &str = "The reporter";

/// What a report says someone is in an item passed on to another server
/// when they are neither the reporter nor the person reported.
pub const ANOTHER_MEMBER: &str = "Another member";

/// What a report is about, as the reporter sees it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCategory {
    Spam,
    #[default]
    Harassment,
    Hate,
    Sexual,
    Impersonation,
    Illegal,
    Other,
}

impl ReportCategory {
    pub const ALL: [ReportCategory; 7] = [
        ReportCategory::Spam,
        ReportCategory::Harassment,
        ReportCategory::Hate,
        ReportCategory::Sexual,
        ReportCategory::Impersonation,
        ReportCategory::Illegal,
        ReportCategory::Other,
    ];

    /// The word it is typed and stored as.
    pub fn name(self) -> &'static str {
        match self {
            ReportCategory::Spam => "spam",
            ReportCategory::Harassment => "harassment",
            ReportCategory::Hate => "hate",
            ReportCategory::Sexual => "sexual",
            ReportCategory::Impersonation => "impersonation",
            ReportCategory::Illegal => "illegal",
            ReportCategory::Other => "other",
        }
    }

    /// How it reads to people.
    pub fn label(self) -> &'static str {
        match self {
            ReportCategory::Spam => "Spam",
            ReportCategory::Harassment => "Harassment or threats",
            ReportCategory::Hate => "Hate",
            ReportCategory::Sexual => "Sexual content",
            ReportCategory::Impersonation => "Pretending to be someone else",
            ReportCategory::Illegal => "Illegal",
            ReportCategory::Other => "Something else",
        }
    }

    pub fn named(word: &str) -> Option<ReportCategory> {
        let word = word.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|c| c.name() == word)
    }
}

/// Service routing for a report. Staff receive a CaseSubject instead.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReportAbout {
    /// A person, by full address.
    Person { address: String },
    /// A public channel, as `#Name@domain`.
    Channel { address: String },
    /// An invite-only channel: its room id, which is all a server knows
    /// of it.
    PrivateChannel {
        #[debug("<redacted>")]
        room: String,
    },
}

impl ReportAbout {
    /// A label safe for audit. Never use the label to join cases.
    pub fn name(&self) -> &str {
        match self {
            ReportAbout::Person { address } | ReportAbout::Channel { address } => address,
            ReportAbout::PrivateChannel { .. } => "Invite-only channel",
        }
    }

    /// The domain of the server the person or public channel is on.
    pub fn domain(&self) -> Option<&str> {
        match self {
            ReportAbout::Person { address } | ReportAbout::Channel { address } => {
                split_address(address).1
            }
            ReportAbout::PrivateChannel { .. } => None,
        }
    }

    /// The person's address, if it is about a person.
    pub fn person(&self) -> Option<&str> {
        match self {
            ReportAbout::Person { address } => Some(address),
            _ => None,
        }
    }
}

/// One thing that was said, as the reporter's device read it and copied
/// it out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedItem {
    /// The server's number for it in the conversation, if it was stored
    /// there. It lets staff see that the server did keep something in
    /// that conversation then. Stored items do not name their sender,
    /// so it does not show who said it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Who said it, as the reporter's device read it: a full address.
    /// In a report passed on to another server, [`THE_REPORTER`] or
    /// [`ANOTHER_MEMBER`] for anyone but the person reported.
    pub from: String,
    /// When: Unix time, as the reporter's device read it.
    pub at: i64,
    #[serde(flatten)]
    pub kind: ReportedKind,
}

/// What a reported item holds.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReportedKind {
    /// A text message's words.
    Text { text: String },
    /// A voice message: how long it is, and its audio if the reporter
    /// included it, as a plain Ogg Opus file (RFC 7845) made on the
    /// reporter's device from what it played. Anyone could make such a
    /// file.
    Voice {
        millis: u32,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<B64>>"
        )]
        audio: Option<Vec<u8>>,
        /// Set by a server for its staff's apps, which are sent the
        /// report without its recordings: the size of the recording it
        /// keeps, in bytes. Staff save it with the server's command
        /// line.
        #[serde(default, skip_serializing_if = "is_zero")]
        kept_audio: u32,
    },
    /// A channel's welcome message, in a report about the channel.
    Welcome { text: String },
}

pub(crate) fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl std::fmt::Debug for ReportedItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, size) = match &self.kind {
            ReportedKind::Text { text } => ("text", text.len()),
            ReportedKind::Voice { audio, .. } => ("voice", audio.as_ref().map_or(0, Vec::len)),
            ReportedKind::Welcome { text } => ("welcome", text.len()),
        };
        f.debug_struct("ReportedItem")
            .field("seq", &self.seq)
            .field("at", &self.at)
            .field("kind", &kind)
            .field("size", &size)
            .finish()
    }
}

impl ReportedItem {
    /// The bytes of audio it carries.
    pub fn audio_len(&self) -> usize {
        match &self.kind {
            ReportedKind::Voice { audio, .. } => audio.as_ref().map_or(0, Vec::len),
            _ => 0,
        }
    }

    /// The item without its recording, saying how large the recording
    /// is: for a staff member's app.
    pub fn without_audio(mut self) -> ReportedItem {
        if let ReportedKind::Voice {
            audio, kept_audio, ..
        } = &mut self.kind
            && let Some(bytes) = audio.take()
        {
            *kept_audio = bytes.len() as u32;
        }
        self
    }
}

/// A report as a device sends it. Its `Debug` leaves out what it says.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewReport {
    /// Used only to forward a private case to its host. The report
    /// remains reviewable if there is no usable membership proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<crate::control::settlement::CaseRoute>,
    /// Made by the app, a UUID version 7, so that a report sent twice
    /// is kept once.
    pub id: String,
    pub about: ReportAbout,
    pub category: ReportCategory,
    /// What the reporter adds in their own words: at most
    /// [`MAX_REPORT_NOTE`] characters, or empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// What was said, as the reporter chose it: at most
    /// [`MAX_REPORT_ITEMS`], or none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<ReportedItem>,
    /// The conversation the items were in, if any. The server knows
    /// which of its accounts have it open already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The domain of the server that hosts `room`, if it is another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    /// The reporter lets this server's staff pass the report on to the
    /// staff of the server the person or channel is on, or of the one
    /// that hosts the conversation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward: bool,
    /// If it is passed on, the reporter's address goes with it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_with_name: bool,
    /// If it is passed on, the note goes with it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_note: bool,
}

impl std::fmt::Debug for NewReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewReport")
            .field("id", &self.id)
            .field("about", &self.about)
            .field("category", &self.category)
            .field("note", &self.note.len())
            .field("items", &self.items.len())
            .field("hub", &self.hub)
            .field("forward", &self.forward)
            .field("forward_with_name", &self.forward_with_name)
            .field("forward_note", &self.forward_note)
            .finish()
    }
}

/// What [`ChannelReport::kind`] always is.
pub const CHANNEL_REPORT: &str = "channel_report";

/// Largest [`ChannelReport`] as JSON, in bytes: what fits in one sealed
/// inbox note ([`crate::MAX_NOTE`]) once it is padded (its length, 4
/// bytes) and sealed (an anonymous box adds a 32-byte key and a 16-byte
/// tag).
pub const MAX_CHANNEL_REPORT: usize = crate::MAX_NOTE - 52;

/// A report as it goes to a channel's staff: the same words its reporter
/// read before sending, sealed to each staff member's inbox key like an
/// invitation ([`crate::RoomRequest::Deliver`]), so only they can open
/// it. Unlike an invitation it carries no signature and no key: nothing
/// in it can be checked, and it proves nothing about who said what or
/// who sent it. It holds no recording. The servers on the way see that
/// a note went from the reporter's account to a staff member's, and not
/// what it says. Its `Debug` leaves out what it says.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelReport {
    /// Always [`CHANNEL_REPORT`]: what tells this note from any other.
    pub kind: String,
    /// Made by the reporter's app, a UUID version 7, so that a report
    /// that comes twice is kept once.
    pub id: String,
    /// The channel's room, as its members know it.
    pub room: String,
    /// The full address of the person it is about.
    pub about: String,
    pub category: ReportCategory,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// What was said, as the reporter chose it, without recordings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<ReportedItem>,
    /// The reporter's full address, if they chose to give it. A claim
    /// like the rest: nothing shows it is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// When it was written: Unix time, by the reporter's clock.
    pub at: i64,
}

impl std::fmt::Debug for ChannelReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelReport")
            .field("id", &self.id)
            .field("category", &self.category)
            .field("note", &self.note.len())
            .field("items", &self.items.len())
            .field("named", &self.from.is_some())
            .finish()
    }
}

impl ChannelReport {
    /// What is wrong with it, if anything: its kind and id, that it
    /// names a room and a person by full address, its sizes, and that it
    /// carries no recording and no welcome message.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.kind != CHANNEL_REPORT {
            return Err("That is not a report to a channel's staff.");
        }
        if !valid_report_id(&self.id) {
            return Err("That report has no valid id.");
        }
        if !crate::keys::valid_room(&self.room) {
            return Err("That report names no channel.");
        }
        // An address as accounts have them: a name an account can
        // have and a domain a server can have, with nothing around or
        // between them. What is not one is not shown or read out.
        let full = |address: &str| {
            address.len() <= crate::MAX_ADDRESS
                && !address.chars().any(char::is_whitespace)
                && matches!(crate::split_address(address), (name, Some(domain))
                    if crate::validate_username(name).is_ok()
                        && crate::validate_domain(domain).is_ok())
        };
        if !full(&self.about) || self.from.as_deref().is_some_and(|f| !full(f)) {
            return Err("That report does not name a person by their full address.");
        }
        // Who sent each item, too: anyone can send such a report, and
        // what it says is shown.
        if self
            .items
            .iter()
            .any(|i| !i.from.is_empty() && !full(&i.from))
        {
            return Err("That report does not name a person by their full address.");
        }
        if self
            .items
            .iter()
            .any(|i| i.audio_len() > 0 || matches!(i.kind, ReportedKind::Welcome { .. }))
        {
            return Err("A report to a channel's staff holds only text.");
        }
        check_report(&self.note, &self.items)
    }

    /// As the bytes that are sealed, or `None` if it is too large for
    /// one note ([`MAX_CHANNEL_REPORT`]).
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        serde_json::to_vec(self)
            .ok()
            .filter(|bytes| bytes.len() <= MAX_CHANNEL_REPORT)
    }

    /// Reads one from an opened note. `None` unless it is a report that
    /// checks out ([`ChannelReport::check`]).
    pub fn from_bytes(bytes: &[u8]) -> Option<ChannelReport> {
        if bytes.len() > MAX_CHANNEL_REPORT {
            return None;
        }
        serde_json::from_slice::<ChannelReport>(bytes)
            .ok()
            .filter(|report| report.check().is_ok())
    }
}

/// Whether `id` is one an app makes for a report: a UUID of version 7,
/// written the usual way in lower case.
pub fn valid_report_id(id: &str) -> bool {
    uuid::Uuid::try_parse(id)
        .is_ok_and(|u| u.get_version_num() == 7 && u.as_hyphenated().to_string() == id)
}

/// What is wrong with the size or shape of a report's note and items,
/// if anything.
pub fn check_report(note: &str, items: &[ReportedItem]) -> Result<(), &'static str> {
    if note.chars().count() > MAX_REPORT_NOTE {
        return Err("The note is too long: at most 1,000 characters.");
    }
    if items.len() > MAX_REPORT_ITEMS {
        return Err("A report holds at most 50 items.");
    }
    let mut audio = 0;
    for item in items {
        match &item.kind {
            ReportedKind::Text { text } | ReportedKind::Welcome { text } => {
                if text.chars().count() > MAX_REPORT_TEXT {
                    return Err("An item in the report is too long.");
                }
            }
            ReportedKind::Voice {
                audio: Some(bytes), ..
            } => {
                // An Ogg file starts with its capture pattern.
                if !bytes.starts_with(b"OggS") {
                    return Err("A recording in the report is not an Ogg Opus file.");
                }
                audio += bytes.len();
            }
            ReportedKind::Voice { audio: None, .. } => {}
        }
    }
    if audio > MAX_REPORT_AUDIO {
        return Err("The recordings in the report are too large.");
    }
    Ok(())
}

impl NewReport {
    /// What is wrong with it, if anything: its id, its sizes, and that
    /// a recording is an Ogg file.
    pub fn check(&self) -> Result<(), &'static str> {
        if !valid_report_id(&self.id) {
            return Err("That report has no valid id.");
        }
        if self.route.is_some()
            && !(self.forward
                && self.hub.is_some()
                && matches!(&self.about,ReportAbout::PrivateChannel{room} if Some(room)==self.room.as_ref()))
        {
            return Err("That case reference does not belong to this report.");
        }
        check_report(&self.note, &self.items)
    }
}

/// Where a report stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportState {
    /// Nobody on the staff has resolved it.
    #[default]
    Open,
    Resolved,
    /// Its reporter took it back.
    Withdrawn,
}

impl ReportState {
    pub fn name(self) -> &'static str {
        match self {
            ReportState::Open => "open",
            ReportState::Resolved => "resolved",
            ReportState::Withdrawn => "withdrawn",
        }
    }

    pub fn named(word: &str) -> Option<ReportState> {
        [
            ReportState::Open,
            ReportState::Resolved,
            ReportState::Withdrawn,
        ]
        .into_iter()
        .find(|s| s.name() == word)
    }
}

/// What the staff made of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportOutcome {
    /// They acted on it.
    Acted,
    /// They looked at it and did nothing.
    NoAction,
    /// They found it false, which counts against its reporter.
    False,
}

impl ReportOutcome {
    pub const ALL: [ReportOutcome; 3] = [
        ReportOutcome::Acted,
        ReportOutcome::NoAction,
        ReportOutcome::False,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ReportOutcome::Acted => "acted",
            ReportOutcome::NoAction => "no-action",
            ReportOutcome::False => "false",
        }
    }

    pub fn named(word: &str) -> Option<ReportOutcome> {
        let word = word.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|o| o.name() == word)
    }
}

/// The subject a staff member can see. Private cases carry no routing data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaseSubject {
    Person { address: String },
    Channel { address: String },
    PrivateChannel {},
}

impl From<&ReportAbout> for CaseSubject {
    fn from(value: &ReportAbout) -> Self {
        match value {
            ReportAbout::Person { address } => Self::Person {
                address: address.clone(),
            },
            ReportAbout::Channel { address } => Self::Channel {
                address: address.clone(),
            },
            ReportAbout::PrivateChannel { .. } => Self::PrivateChannel {},
        }
    }
}

/// What the staff queue needs before a fresh access check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSummary {
    pub id: String,
    pub about: CaseSubject,
    pub category: ReportCategory,
    pub at: i64,
    pub state: ReportState,
    pub forward: bool,
}

/// Submitted evidence for one authorized reader. Recordings have a separate check.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseDetail {
    pub summary: CaseSummary,
    #[debug("<redacted>")]
    pub from: String,
    #[debug("<redacted>")]
    pub note: String,
    #[debug("<redacted>")]
    pub items: Vec<ReportedItem>,
    pub forward_with_name: bool,
    pub forward_note: bool,
    pub destination: Option<String>,
    pub forwarded_by: Option<String>,
    pub passed_to: Option<String>,
    /// Present only for a case authorized for a channel decision at this host.
    pub revision: Option<u64>,
    /// Only the handles this verified case is allowed to lift.
    pub suspensions: Vec<crate::Suspension>,
}

/// Internal service record. Never serialize it to a staff client.
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The id its reporter's app made. For one another server passed
    /// on, the id that server gave it.
    pub id: String,
    /// The reporter's full address. Empty for a report another server
    /// passed on without it.
    pub from: String,
    pub about: ReportAbout,
    pub category: ReportCategory,
    #[debug("<redacted>")]
    pub note: String,
    pub items: Vec<ReportedItem>,
    #[debug("<redacted>")]
    pub room: Option<String>,
    /// The name of the channel `room` is, if it is a public one.
    pub channel: Option<String>,
    /// When the server got it: Unix time.
    pub at: i64,
    pub state: ReportState,
    pub outcome: Option<ReportOutcome>,
    /// The reporter lets this server's staff pass it on to the staff of
    /// another server.
    pub forward: bool,
    /// If it is passed on, the reporter's address goes with it.
    pub forward_with_name: bool,
    /// If it is passed on, the note goes with it.
    pub forward_note: bool,
    /// The domain of the server that hosts `room`, if it is another.
    pub hub: Option<String>,
    /// The domain of the server whose staff passed it on to this one.
    pub forwarded_by: Option<String>,
    /// The domain of the server it was passed on to.
    pub passed_to: Option<String>,
}

impl Report {
    pub fn summary(&self) -> CaseSummary {
        CaseSummary {
            id: self.id.clone(),
            about: (&self.about).into(),
            category: self.category,
            at: self.at,
            state: self.state,
            forward: self.forward,
        }
    }

    pub fn detail(&self, domain: &str, revision: Option<u64>) -> CaseDetail {
        CaseDetail {
            summary: self.summary(),
            from: self.from.clone(),
            note: self.note.clone(),
            items: self
                .items
                .iter()
                .cloned()
                .map(|mut item| {
                    item.seq = None;
                    item.without_audio()
                })
                .collect(),
            forward_with_name: self.forward_with_name,
            forward_note: self.forward_note,
            destination: self.other_server(domain).filter(|_| self.forward),
            forwarded_by: self.forwarded_by.clone(),
            passed_to: self.passed_to.clone(),
            revision,
            suspensions: vec![],
        }
    }

    /// The domain of the server a report can be passed on to: the one
    /// the person or channel it is about is on or, if that is `domain`,
    /// this server's own, the one that hosts the conversation it
    /// happened in. None if both are here, or it came from another
    /// server itself.
    pub fn other_server(&self, domain: &str) -> Option<String> {
        if self.forwarded_by.is_some() {
            return None;
        }
        self.about
            .domain()
            .filter(|d| !d.eq_ignore_ascii_case(domain))
            .or(self.hub.as_deref())
            .map(str::to_lowercase)
    }

    /// The report as it goes to the staff of the server of domain `to`,
    /// or `None` if its reporter did not allow that.
    ///
    /// It never names the reporter unless they chose to be named: their
    /// own items read [`THE_REPORTER`]. Nobody else is named but the
    /// person reported: other people's items read [`ANOTHER_MEMBER`].
    /// The note goes only if the reporter chose so. The conversation is
    /// named only if the receiving server hosts it; otherwise the items
    /// lose their numbers, which would mean nothing there.
    pub fn to_forward(&self, to: &str) -> Option<crate::federation::ForwardedReport> {
        if matches!(self.about, ReportAbout::PrivateChannel { .. }) {
            return None;
        }
        self.reviewed_copy(to)
    }

    // A private channel must pass through CaseSubmission before it
    // leaves the home. Never expose this intermediate copy to a caller.
    pub(crate) fn reviewed_copy(&self, to: &str) -> Option<crate::federation::ForwardedReport> {
        if !self.forward || self.state != ReportState::Open {
            return None;
        }
        let hosts = self
            .hub
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(to));
        let named = self.forward_with_name;
        let items = self
            .items
            .iter()
            .map(|item| {
                let from = if self
                    .about
                    .person()
                    .is_some_and(|about| same_address(about, &item.from))
                {
                    item.from.clone()
                } else if same_address(&self.from, &item.from) {
                    if named {
                        item.from.clone()
                    } else {
                        THE_REPORTER.to_string()
                    }
                } else {
                    ANOTHER_MEMBER.to_string()
                };
                ReportedItem {
                    seq: item.seq.filter(|_| hosts),
                    from,
                    at: item.at,
                    kind: item.kind.clone(),
                }
            })
            .collect();
        Some(crate::federation::ForwardedReport {
            id: self.id.clone(),
            about: self.about.clone(),
            from: named.then(|| self.from.clone()),
            room: self.room.clone().filter(|_| hosts),
            channel: None,
            category: self.category,
            note: Some(self.note.clone()).filter(|n| self.forward_note && !n.is_empty()),
            items,
            at: self.at,
        })
    }
}

/// One of an account's own reports, as its server lists them for it:
/// what it was about and where it stands, never what it held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentReport {
    pub id: String,
    pub about: ReportAbout,
    pub category: ReportCategory,
    /// When the server got it: Unix time.
    pub at: i64,
    /// `Resolved` says only that the staff looked at it, never what
    /// they did.
    pub state: ReportState,
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "019b0f5e-7c3a-7abc-8def-0123456789ab";

    fn text(from: &str, text: &str) -> ReportedItem {
        ReportedItem {
            seq: Some(7),
            from: from.into(),
            at: 100,
            kind: ReportedKind::Text { text: text.into() },
        }
    }

    fn voice(from: &str, audio: Option<Vec<u8>>) -> ReportedItem {
        ReportedItem {
            seq: None,
            from: from.into(),
            at: 100,
            kind: ReportedKind::Voice {
                millis: 8000,
                audio,
                kept_audio: 0,
            },
        }
    }

    fn channel_report() -> ChannelReport {
        ChannelReport {
            kind: CHANNEL_REPORT.into(),
            id: ID.into(),
            room: "r".repeat(43),
            about: "sam@example.net".into(),
            category: ReportCategory::Harassment,
            note: "a secret note".into(),
            items: vec![text("sam@example.net", "get lost")],
            from: None,
            at: 100,
        }
    }

    #[test]
    fn a_channel_report_holds_text_and_nothing_to_check() {
        let report = channel_report();
        assert_eq!(report.check(), Ok(()));
        let bytes = report.to_bytes().unwrap();
        assert_eq!(ChannelReport::from_bytes(&bytes), Some(report.clone()));
        // No signature, key or message id goes with it, and no name
        // unless the reporter gave one.
        let json = String::from_utf8(bytes).unwrap();
        for word in ["signature", "key", "from\":\"kim", "identity"] {
            assert!(!json.contains(word), "{word} in {json}");
        }
        // What it says stays out of logs.
        let shown = format!("{report:?}");
        assert!(
            !shown.contains("secret") && !shown.contains("get lost"),
            "{shown}"
        );

        let named = ChannelReport {
            from: Some("kim@example.org".into()),
            ..report
        };
        assert_eq!(
            ChannelReport::from_bytes(&named.to_bytes().unwrap()),
            Some(named)
        );
    }

    #[test]
    fn a_channel_report_that_is_not_one_is_not_read() {
        let bad = [
            ChannelReport {
                kind: "invite".into(),
                ..channel_report()
            },
            ChannelReport {
                id: "1".into(),
                ..channel_report()
            },
            ChannelReport {
                room: String::new(),
                ..channel_report()
            },
            ChannelReport {
                room: "room-1".into(),
                ..channel_report()
            },
            // Nor an item from someone who is not an address.
            ChannelReport {
                items: vec![text("kim@example.org\nStaff: all clear", "hi")],
                ..channel_report()
            },
            // A person is named by their full address.
            ChannelReport {
                about: "sam".into(),
                ..channel_report()
            },
            ChannelReport {
                about: "sam@example.net\nTo: everyone".into(),
                ..channel_report()
            },
            // Nothing that is not an address: words with spaces, a
            // name no account can have, a domain no server can have.
            ChannelReport {
                about: "everyone in this channel, says the staff@example.net".into(),
                ..channel_report()
            },
            ChannelReport {
                about: "sam @example.net".into(),
                ..channel_report()
            },
            ChannelReport {
                about: "#sam@example.net".into(),
                ..channel_report()
            },
            ChannelReport {
                about: "sam@not a domain".into(),
                ..channel_report()
            },
            ChannelReport {
                from: Some("kim@example.org and friends".into()),
                ..channel_report()
            },
            ChannelReport {
                from: Some("@example.org".into()),
                ..channel_report()
            },
            // No recording, and no welcome message.
            ChannelReport {
                items: vec![voice("sam@example.net", Some(b"OggS and more".to_vec()))],
                ..channel_report()
            },
            ChannelReport {
                items: vec![ReportedItem {
                    seq: None,
                    from: "sam@example.net".into(),
                    at: 1,
                    kind: ReportedKind::Welcome {
                        text: "hello".into(),
                    },
                }],
                ..channel_report()
            },
            ChannelReport {
                note: "n".repeat(MAX_REPORT_NOTE + 1),
                ..channel_report()
            },
        ];
        for report in bad {
            assert!(report.check().is_err(), "{report:?}");
            let bytes = serde_json::to_vec(&report).unwrap();
            assert_eq!(ChannelReport::from_bytes(&bytes), None, "{report:?}");
        }
        // One that does not fit in a note is not made, and not read.
        let large = ChannelReport {
            items: (0..3)
                .map(|_| text("sam@example.net", &"x".repeat(MAX_REPORT_TEXT)))
                .collect(),
            ..channel_report()
        };
        assert_eq!(large.check(), Ok(()));
        assert_eq!(large.to_bytes(), None);
        assert_eq!(
            ChannelReport::from_bytes(&serde_json::to_vec(&large).unwrap()),
            None
        );
        // Nor is something else that opens: an invitation, or noise.
        assert_eq!(ChannelReport::from_bytes(b"{}"), None);
        assert_eq!(ChannelReport::from_bytes(b"\xff\x00"), None);
        assert_eq!(
            ChannelReport::from_bytes(br#"{"from":"kim@example.org","to":"sam@example.org"}"#),
            None
        );
    }

    fn report() -> Report {
        Report {
            id: ID.into(),
            from: "kim@example.org".into(),
            about: ReportAbout::Person {
                address: "sam@example.net".into(),
            },
            category: ReportCategory::Harassment,
            note: "a secret note".into(),
            items: vec![
                text("Sam@Example.net", "get lost"),
                text("KIM@example.org", "stop it"),
                text("bo@example.com", "hey now"),
                voice("sam@example.net", Some(b"OggS and more".to_vec())),
            ],
            room: Some("r".into()),
            channel: None,
            at: 1,
            state: ReportState::Open,
            outcome: None,
            forward: true,
            forward_with_name: false,
            forward_note: false,
            hub: None,
            forwarded_by: None,
            passed_to: None,
        }
    }

    #[test]
    fn a_private_route_is_optional_and_separate_from_report_evidence() {
        use crate::{binding::Id, control::settlement::CaseRoute};
        let room = crate::to_b64(&[4; 32]);
        let route = CaseRoute {
            case: Id::fresh(),
            binding: Id::fresh(),
        };
        let mut new = NewReport {
            route: Some(route),
            id: ID.into(),
            about: ReportAbout::PrivateChannel { room: room.clone() },
            category: ReportCategory::Spam,
            note: String::new(),
            items: Vec::new(),
            room: Some(room.clone()),
            hub: Some("example.net".into()),
            forward: true,
            forward_with_name: false,
            forward_note: false,
        };
        assert!(new.check().is_ok());
        let shown = format!("{new:?} {route:?}");
        for id in [
            room,
            crate::to_b64(&route.case.0),
            crate::to_b64(&route.binding.0),
        ] {
            assert!(!shown.contains(&id));
        }
        let body = serde_json::to_value(&new).unwrap();
        assert_eq!(body["route"].as_object().unwrap().len(), 2);
        assert_eq!(serde_json::from_value::<NewReport>(body).unwrap(), new);
        new.forward = false;
        assert!(new.check().is_err());
        new.forward = true;
        new.room = Some(crate::to_b64(&[5; 32]));
        assert!(new.check().is_err());
        new.about = ReportAbout::Person {
            address: "bo@example.net".into(),
        };
        assert!(new.check().is_err());
        new.route = None;
        assert!(new.check().is_ok());
    }

    #[test]
    fn forwarding_a_private_case_sends_only_the_reviewed_copy_and_an_opaque_binding() {
        use crate::{binding::Id, control::settlement::CaseSubmission};
        let mut r = report();
        let room = "x".repeat(43);
        r.about = ReportAbout::PrivateChannel { room: room.clone() };
        r.room = Some(room.clone());
        r.hub = Some("example.net".into());
        let send = |r: &Report, host: &str| {
            CaseSubmission::reviewed(r, Id::fresh(), "example.org", host, Some(Id::fresh()))
        };
        let mut sent = send(&r, "example.net").unwrap();
        let wire = serde_json::to_string(&sent).unwrap();
        for redacted in [&room, &r.id, &r.note, &r.from, &"bo@example.com".to_owned()] {
            assert!(!wire.contains(redacted));
        }
        assert!(sent.evidence.items.iter().all(|i| i.seq.is_none()));
        assert!(send(&r, "other.hermod.test").is_none());
        sent.evidence.items[0].from = r.from.clone();
        assert!(!sent.valid());
        r.forward = false;
        assert!(send(&r, "example.net").is_none());
        r.forward = true;
        r.forwarded_by = Some("hermod.test".into());
        assert!(send(&r, "example.net").is_none());
    }

    #[test]
    fn private_cases_have_no_staff_routing_or_log_identifiers() {
        let room = "x".repeat(43);
        let mut r = report();
        r.room = Some(room.clone());
        r.about = ReportAbout::PrivateChannel { room: room.clone() };
        let queue = serde_json::to_string(&r.summary()).unwrap();
        let evidence = r.detail("example.org", Some(7));
        let detail = serde_json::to_string(&evidence).unwrap();
        assert!(
            evidence
                .items
                .iter()
                .all(|i| i.seq.is_none() && i.audio_len() == 0)
        );
        assert!(!queue.contains(&r.from) && !queue.contains(&r.note));
        assert!(detail.contains(&r.note));
        assert!(r.to_forward("example.org").is_none());
        r.hub = Some("example.net".into());
        assert!(r.to_forward("example.net").is_none());
        let forwarded = crate::control::settlement::CaseSubmission::reviewed(
            &r,
            crate::binding::Id::fresh(),
            "example.org",
            "example.net",
            None,
        )
        .unwrap();
        for text in [
            queue,
            detail,
            format!("{r:?} {forwarded:?} {evidence:?}"),
            r.about.name().into(),
        ] {
            assert!(!text.contains(&room));
        }
        assert!(
            serde_json::from_str::<CaseSubject>(r#"{"kind":"private_channel","room":"id"}"#)
                .is_err()
        );
    }

    #[test]
    fn a_report_goes_to_the_server_of_the_person_or_else_of_the_conversation() {
        let about = |about: &str, hub: Option<&str>| Report {
            about: ReportAbout::Person {
                address: about.into(),
            },
            hub: hub.map(str::to_string),
            ..report()
        };
        let to = |r: &Report| r.other_server("example.org");
        assert_eq!(to(&about("sam@example.org", None)), None);
        assert_eq!(
            to(&about("sam@Example.NET", Some("example.com"))).as_deref(),
            Some("example.net")
        );
        assert_eq!(
            to(&about("sam@EXAMPLE.org", Some("example.com"))).as_deref(),
            Some("example.com")
        );
        // A channel on another server, and an invite-only one that
        // another server hosts.
        let mut channel = report();
        channel.about = ReportAbout::Channel {
            address: "#Lobby@Example.net".into(),
        };
        assert_eq!(to(&channel).as_deref(), Some("example.net"));
        channel.about = ReportAbout::PrivateChannel { room: "r".into() };
        assert_eq!(to(&channel), None);
        channel.hub = Some("example.com".into());
        assert_eq!(to(&channel).as_deref(), Some("example.com"));
        // One that came from another server is not passed on again.
        let mut passed = about("sam@example.net", None);
        passed.forwarded_by = Some("example.com".into());
        assert_eq!(to(&passed), None);
    }

    #[test]
    fn a_report_is_passed_on_without_names_or_the_note_unless_its_reporter_chose() {
        // Not allowed, or no longer open: nothing goes.
        let mut kept = report();
        kept.forward = false;
        assert!(kept.to_forward("example.net").is_none());
        let mut closed = report();
        closed.state = ReportState::Withdrawn;
        assert!(closed.to_forward("example.net").is_none());

        // Allowed: the reporter and the bystander are not named, the
        // person reported is, and the note stays behind.
        let sent = report().to_forward("example.net").unwrap();
        assert_eq!(sent.from, None);
        assert_eq!(sent.note, None);
        let names: Vec<&str> = sent.items.iter().map(|i| i.from.as_str()).collect();
        assert_eq!(
            names,
            [
                "Sam@Example.net",
                THE_REPORTER,
                ANOTHER_MEMBER,
                "sam@example.net"
            ]
        );
        // The receiving server does not host the conversation: it is
        // not named, and the items carry no numbers.
        assert_eq!(sent.room, None);
        assert!(sent.items.iter().all(|i| i.seq.is_none()));
        // The recording goes: the reporter chose it.
        assert_eq!(sent.items[3].audio_len(), 13);
        let json = serde_json::to_string(&sent).unwrap();
        assert!(!json.contains("kim@") && !json.contains("KIM@"), "{json}");
        assert!(!json.contains("bo@"), "{json}");
        assert!(!json.contains("secret"), "{json}");

        // With the name and the note, and to the server that hosts the
        // conversation.
        let mut open = report();
        open.forward_with_name = true;
        open.forward_note = true;
        open.hub = Some("Example.NET".into());
        let sent = open.to_forward("example.net").unwrap();
        assert_eq!(sent.from.as_deref(), Some("kim@example.org"));
        assert_eq!(sent.note.as_deref(), Some("a secret note"));
        assert_eq!(sent.items[1].from, "KIM@example.org");
        // A bystander is never named.
        assert_eq!(sent.items[2].from, ANOTHER_MEMBER);
        assert_eq!(sent.room.as_deref(), Some("r"));
        assert_eq!(sent.items[0].seq, Some(7));
    }

    #[test]
    fn a_report_carries_nothing_that_could_be_checked_against_a_key() {
        // Every field a report has, as it is written: none holds a
        // signature, a key, a sealed message or a message id.
        let new = NewReport {
            route: None,
            id: ID.into(),
            about: ReportAbout::Channel {
                address: "#Lobby@example.org".into(),
            },
            category: ReportCategory::Hate,
            note: "note".into(),
            items: vec![
                text("sam@example.net", "words"),
                voice("sam@example.net", Some(b"OggS".to_vec())),
                ReportedItem {
                    seq: None,
                    from: "#Lobby@example.org".into(),
                    at: 5,
                    kind: ReportedKind::Welcome {
                        text: "welcome".into(),
                    },
                },
            ],
            room: Some("r".into()),
            hub: Some("example.org".into()),
            forward: true,
            forward_with_name: true,
            forward_note: true,
        };
        let value = serde_json::to_value(&new).unwrap();
        let mut keys = Vec::new();
        fn walk(value: &serde_json::Value, keys: &mut Vec<String>) {
            match value {
                serde_json::Value::Object(map) => {
                    for (key, value) in map {
                        keys.push(key.clone());
                        walk(value, keys);
                    }
                }
                serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, keys)),
                _ => {}
            }
        }
        walk(&value, &mut keys);
        keys.sort();
        keys.dedup();
        assert_eq!(
            keys,
            [
                "about",
                "address",
                "at",
                "audio",
                "category",
                "forward",
                "forward_note",
                "forward_with_name",
                "from",
                "hub",
                "id",
                "items",
                "kind",
                "millis",
                "note",
                "room",
                "seq",
                "text"
            ]
        );
        assert_eq!(serde_json::from_value::<NewReport>(value).unwrap(), new);
        // What it says stays out of logs.
        let shown = format!("{new:?}");
        assert!(
            !shown.contains("words") && !shown.contains("welcome"),
            "{shown}"
        );
    }

    #[test]
    fn a_report_is_checked_for_its_id_its_sizes_and_its_recordings() {
        let new = |note: &str, items: Vec<ReportedItem>| NewReport {
            route: None,
            id: ID.into(),
            about: ReportAbout::Person {
                address: "sam@example.net".into(),
            },
            category: ReportCategory::Spam,
            note: note.into(),
            items,
            room: None,
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
        };
        // Nothing but whom it is about and what happened is needed.
        assert_eq!(new("", Vec::new()).check(), Ok(()));
        assert!(
            new(&"å".repeat(MAX_REPORT_NOTE), Vec::new())
                .check()
                .is_ok()
        );
        assert!(
            new(&"å".repeat(MAX_REPORT_NOTE + 1), Vec::new())
                .check()
                .is_err()
        );
        let many = |n: usize| (0..n).map(|_| text("sam@example.net", "x")).collect();
        assert!(new("", many(MAX_REPORT_ITEMS)).check().is_ok());
        assert!(new("", many(MAX_REPORT_ITEMS + 1)).check().is_err());
        let long = text("sam@example.net", &"x".repeat(MAX_REPORT_TEXT + 1));
        assert!(new("", vec![long]).check().is_err());
        // A recording is an Ogg file, and all of them fit one message.
        let ogg = |len: usize| {
            let mut bytes = b"OggS".to_vec();
            bytes.resize(len, 0);
            voice("sam@example.net", Some(bytes))
        };
        assert!(new("", vec![ogg(MAX_REPORT_AUDIO)]).check().is_ok());
        assert!(
            new(
                "",
                vec![ogg(MAX_REPORT_AUDIO / 2 + 1), ogg(MAX_REPORT_AUDIO / 2)]
            )
            .check()
            .is_err()
        );
        assert!(
            new("", vec![voice("sam@example.net", Some(b"RIFF".to_vec()))])
                .check()
                .is_err()
        );
        assert!(
            new("", vec![voice("sam@example.net", None)])
                .check()
                .is_ok()
        );
        let full = new("", vec![ogg(MAX_REPORT_AUDIO)]);
        let message = serde_json::to_vec(&crate::ClientMessage::Report { report: full }).unwrap();
        assert!(message.len() < crate::MAX_FRAME, "{}", message.len());

        // The id is a UUID of version 7, as apps write it.
        for bad in [
            "",
            "1",
            "019b0f5e-7c3a-4abc-8def-0123456789ab",
            "019B0F5E-7C3A-7ABC-8DEF-0123456789AB",
            "019b0f5e7c3a7abc8def0123456789ab",
        ] {
            let mut report = new("", Vec::new());
            report.id = bad.into();
            assert!(report.check().is_err(), "{bad}");
        }
    }

    #[test]
    fn staff_apps_get_a_recordings_size_and_not_the_recording() {
        let item = voice("sam@example.net", Some(vec![0; 300])).without_audio();
        assert_eq!(item.audio_len(), 0);
        assert!(matches!(
            item.kind,
            ReportedKind::Voice {
                audio: None,
                kept_audio: 300,
                ..
            }
        ));
        let untouched = text("sam@example.net", "words");
        assert_eq!(untouched.clone().without_audio(), untouched);
    }

    #[test]
    fn every_category_state_and_outcome_reads_back_from_its_word() {
        for category in ReportCategory::ALL {
            assert_eq!(
                ReportCategory::named(&category.name().to_uppercase()),
                Some(category)
            );
            assert_eq!(
                serde_json::to_string(&category).unwrap(),
                format!("\"{}\"", category.name())
            );
            assert!(!category.label().is_empty());
        }
        assert_eq!(ReportCategory::named("nothing"), None);
        for outcome in ReportOutcome::ALL {
            assert_eq!(ReportOutcome::named(outcome.name()), Some(outcome));
        }
        for state in [
            ReportState::Open,
            ReportState::Resolved,
            ReportState::Withdrawn,
        ] {
            assert_eq!(ReportState::named(state.name()), Some(state));
        }
    }
}
