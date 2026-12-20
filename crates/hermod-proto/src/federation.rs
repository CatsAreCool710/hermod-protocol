//! Federation: what two servers send each other, so that people on
//! different servers can talk. See `docs/federation.md`.
//!
//! A server that federates publishes a [`FederationInfo`] in its discovery
//! document (`https://DOMAIN/.well-known/hermod`, field `federation`):
//! where its server-to-server API is, and the Ed25519 keys it signs with.
//! Every request from one server to another is an HTTPS request to that
//! API, signed with HTTP Message Signatures (RFC 9421) and naming its
//! sender in the [`ORIGIN_HEADER`] header. Nothing here lets a server hear
//! or read a conversation: what crosses servers is as sealed as what a
//! device sends its own server.

use serde::{Deserialize, Serialize};

/// The path of the server-to-server API under a server's own host.
pub const S2S_PATH: &str = "/s2s/1";

/// The ALPN protocol id of the voice link, the QUIC connection between
/// two servers that carries audio.
pub const S2S_ALPN: &[u8] = b"hermod-s2s/1";

/// The path of the request for a voice link's ticket under the
/// server-to-server API.
pub const TICKET_PATH: &str = "/quic-ticket";

/// How long a ticket for the voice link is good for, in seconds. It is
/// spent when it is used.
pub const TICKET_SECONDS: u64 = 60;

/// How many bytes a ticket is.
pub const TICKET_LEN: usize = 32;

/// What the hub answers a ticket it takes with, as the one byte of its
/// first frame on the voice link's stream.
pub const VOICE_OK: u8 = 1;

/// The header naming the server a signed request comes from: its domain.
/// The signature covers it.
pub const ORIGIN_HEADER: &str = "hermod-origin";

/// The intended account domain, even if the transport uses a subdomain.
pub const DESTINATION_HEADER: &str = "hermod-destination";

/// A lookup response signs the request nonce and its own body and status.
pub const LOOKUP_ANSWER_TAG: &str = "hermod-s2s-lookup";

/// Canonical DNS names only. A delegated host must be below the account domain.
pub fn hosted_by(domain: &str, host: &str) -> bool {
    let Ok(account) = federation_domain(domain) else {
        return false;
    };
    let domain = account.split(':').next().unwrap_or_default();
    let Ok(name) = federation_domain(host) else {
        return false;
    };
    !name.contains(':')
        && (name == domain
            || name
                .strip_suffix(domain)
                .is_some_and(|s| s.ends_with('.') && s.len() > 1))
}

/// The `tag` parameter of every server-to-server signature (RFC 9421,
/// section 2.3), so a signature made for something else is never taken.
pub const SIGNATURE_TAG: &str = "hermod-s2s";

/// A signed request is refused when its `created` is more than this many
/// seconds in the past.
pub const MAX_SIGNATURE_AGE: i64 = 5 * 60;

/// A signed request is refused when its `created` is more than this many
/// seconds in the future.
pub const MAX_SIGNATURE_AHEAD: i64 = 60;

/// The longest a server keeps a peer's discovery document, in seconds,
/// whatever its `Cache-Control` says.
pub const MAX_DISCOVERY_AGE: u64 = 24 * 3600;

/// The longest a server trusts a peer's signing key without fetching the
/// peer's discovery document again, in seconds.
pub const MAX_KEY_AGE: i64 = 7 * 86_400;

/// How long a revoked key stays listed in `revoked`, in seconds, at least.
pub const REVOKED_LISTED: i64 = 30 * 86_400;

/// Most signing keys, and most revoked ones, a discovery document may
/// list: more than rotation and revocation ever leave.
pub const MAX_SERVER_KEYS: usize = 16;

/// The `federation` object of a discovery document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationInfo {
    /// The base URL of the server-to-server API, such as
    /// `https://hermod.example.org/s2s/1`.
    pub endpoint: String,
    /// The keys the server signs with: the newest first.
    pub keys: Vec<ServerKey>,
    /// Keys that must no longer be accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<RevokedKey>,
    /// Where the server takes server-to-server QUIC, or none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<FederationQuic>,
    /// Where to send abuse reports and operator mail: a `mailto:` or
    /// `https://` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// The largest message the server takes, in bytes.
    pub max_frame: usize,
}

impl FederationInfo {
    /// The key with this id, if it is listed, not revoked and not expired
    /// at `now` (seconds since 1970).
    pub fn key(&self, id: &str, now: i64) -> Option<&ServerKey> {
        if self.revoked.iter().any(|r| r.id == id) {
            return None;
        }
        self.keys
            .iter()
            .take(MAX_SERVER_KEYS)
            .find(|k| k.id == id && k.valid_at(now) && k.key.len() == 32)
    }
}

/// One of a server's signing keys, as published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerKey {
    /// Its id: what a signature's `keyid` names ([`key_id`]).
    pub id: String,
    /// The Ed25519 public key.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    /// Monotonic number allocated by this server, independent of the
    /// account list and of the MLS proposer generation.
    pub generation: u64,
    /// Earliest valid issuance, in seconds since 1970.
    pub since: i64,
    /// When it stops being accepted, in seconds since 1970.
    pub expires: i64,
}

impl ServerKey {
    pub fn valid_at(&self, at: i64) -> bool {
        self.generation > 0 && self.since <= at && at < self.expires
    }

    /// Use only a key from authenticated discovery or pinned key history.
    /// The record being verified cannot supply its own time bounds.
    pub fn origin<'a>(&'a self, domain: &'a str) -> crate::control::Origin<'a> {
        crate::control::Origin {
            key: self,
            domain,
            generation: self.generation,
            since: self.since,
        }
    }
}

/// A signing key taken out of use before it expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedKey {
    pub id: String,
    /// When it was revoked, in seconds since 1970.
    pub at: i64,
}

/// Where a server takes the voice link, server-to-server QUIC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationQuic {
    pub port: u16,
    /// The host, when it is not the endpoint's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The SHA-256 of the server's certificate (lowercase hex), when it
    /// made its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
}

/// The id of a signing key: the first 16 bytes of the SHA-256 of
/// [`crate::keys::signed`] for label `server key` and the public key, as
/// base64url. A key's id is fixed by the key, so one id never names two
/// keys.
pub fn key_id(public_key: &[u8]) -> String {
    crate::to_b64(&crate::keys::hashed("server key", &[public_key])[..16])
}

/// A signing key's fingerprint, for an operator to read and compare: the
/// SHA-256 of the public key, in lowercase hex.
pub fn key_fingerprint(public_key: &[u8]) -> String {
    use sha2::Digest;
    base16ct::lower::encode_string(&sha2::Sha256::digest(public_key))
}

/// Whether servers may federate with `domain`: a valid domain
/// ([`crate::validate_domain`]) that is not an IP address, and has no port
/// unless it is a test name (under `.test` or `.localhost`). An error says
/// what is wrong.
pub fn federation_domain(raw: &str) -> Result<String, String> {
    let domain = crate::validate_domain(raw)?;
    let (host, port) = match domain.rsplit_once(':') {
        Some((host, _)) => (host, true),
        None => (domain.as_str(), false),
    };
    // What a server connects to is what `url` makes of the host, and it
    // reads more than dotted numbers as an IPv4 address: `0x7f000001` and
    // `10.0.0.0x5` are addresses too. So `url` decides here as well, and
    // only what it takes for a domain name is one.
    if !matches!(url::Host::parse(host), Ok(url::Host::Domain(_))) {
        return Err(format!("{host} is not a domain name"));
    }
    if port && !is_test_domain(&domain) {
        return Err(format!(
            "{domain} has a port, which is only for test servers under .test or .localhost"
        ));
    }
    Ok(domain)
}

/// Whether a domain is a test name: `localhost`, or under `.test` or
/// `.localhost` (RFC 6761), with or without a port.
pub fn is_test_domain(domain: &str) -> bool {
    let host = domain.rsplit_once(':').map_or(domain, |(host, _)| host);
    host == "localhost" || host.ends_with(".test") || host.ends_with(".localhost")
}

/// The body of `POST /s2s/1/ping`: a signed request that only proves the
/// two servers accept each other's signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    /// Random bytes, sent back in the [`Pong`].
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub nonce: Vec<u8>,
}

/// The answer to a [`Ping`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    /// The answering server's domain.
    pub domain: String,
    /// Its name and version, as in its discovery document.
    pub server: String,
    /// The ping's nonce.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub nonce: Vec<u8>,
    /// The id of the key the ping was signed with, as the answering server
    /// checked it.
    pub key: String,
}

/// The path of the request that pairs two servers, under the
/// server-to-server API.
pub const PAIR_PATH: &str = "/pair";

/// The `tag` of the signature on the answer to a pairing request.
pub const PAIR_ANSWER_TAG: &str = "hermod-s2s-pair";

/// How long a pairing ticket lasts unless its maker says otherwise, in
/// seconds: 30 minutes.
pub const PAIR_TICKET_SECONDS: u32 = 1800;

/// The longest a pairing ticket lasts, in seconds: a day.
pub const MOST_PAIR_TICKET_SECONDS: u32 = 86_400;

/// What a pairing ticket starts with, as an operator passes it on.
const PAIR_PREFIX: &str = "hermod-pair:";

/// A pairing ticket as one server's owner gives it to another server's
/// operator: `hermod-pair:example.org#TICKET`. It names the server
/// that made it and holds a random secret, of which that server keeps
/// only the hash ([`crate::JoinTicket::hash`]). It pairs one server,
/// once, before it ends. Its `Debug` shows nothing of the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingTicket {
    /// The domain of the server that made it.
    pub domain: String,
    pub ticket: crate::JoinTicket,
}

impl std::fmt::Debug for PairingTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingTicket")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for PairingTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PAIR_PREFIX}{}#{}", self.domain, self.ticket.to_text())
    }
}

impl std::str::FromStr for PairingTicket {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<PairingTicket, &'static str> {
        const NOT_ONE: &str = "That is not a pairing ticket. One reads like hermod-pair:example.org#, followed by letters and digits.";
        let rest = text.trim().strip_prefix(PAIR_PREFIX).ok_or(NOT_ONE)?;
        let (domain, ticket) = rest.split_once('#').ok_or(NOT_ONE)?;
        Ok(PairingTicket {
            domain: federation_domain(domain).map_err(|_| NOT_ONE)?,
            ticket: crate::JoinTicket::from_text(ticket).ok_or(NOT_ONE)?,
        })
    }
}

/// The body of `POST /s2s/1/pair`: the server that holds a pairing
/// ticket asks the one that made it to pair. The request is signed as
/// every request is, which proves the sender's domain. It is the one
/// request a server takes from a domain that is not on its allow list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairRequest {
    pub ticket: crate::JoinTicket,
    /// Random bytes, sent back in the [`PairAnswer`].
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub nonce: Vec<u8>,
}

/// The answer to a [`PairRequest`] that was taken: the answering server
/// now talks to the sender. Unlike other answers it is signed (RFC
/// 9421, covering `@status` and `content-digest`, tag
/// [`PAIR_ANSWER_TAG`]), which proves the answering server's domain to
/// the sender.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairAnswer {
    /// The answering server's domain.
    pub domain: String,
    /// The domain it paired with: the sender's.
    pub peer: String,
    /// The request's nonce.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub nonce: Vec<u8>,
}

/// Most names one [`DirectoryQuery`] may ask about.
pub const MAX_DIRECTORY_BATCH: usize = 32;

/// The body of `POST /s2s/1/directory`: one server asks another about
/// accounts on it, for people of its own who look them up. It does not
/// say who asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryQuery {
    /// Names on the answering server, without its domain. At most
    /// [`MAX_DIRECTORY_BATCH`].
    pub names: Vec<String>,
    /// The size of the answering server's key log that the device which
    /// asked kept, for the consistency proof in each entry's `log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_size: Option<u64>,
}

/// The answer to a [`DirectoryQuery`]: one entry for each name, in the
/// order asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryAnswer {
    pub entries: Vec<RemoteAccount>,
}

/// What a server publishes of one of its accounts: what
/// [`crate::RoomEvent::DirectoryEntry`] carries. Devices check all of it
/// themselves, exactly as for an account on their own server; neither
/// server can forge the signatures in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAccount {
    /// The name as the account spells it, without the domain; as asked,
    /// if there is no such account.
    pub name: String,
    /// None if there is no such account, or it is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::IdentityInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<crate::DeviceCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_list: Option<crate::SignedDeviceList>,
    /// The account's sealed profile, if it published one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_with::As::<Option<crate::B64>>"
    )]
    pub profile: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bot: bool,
    /// That the keys and the list are in the answering server's key
    /// log, with the log's first entry always, and the consistency proof
    /// from the size asked with ([`crate::keylog::LogProof`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<Box<crate::keylog::LogProof>>,
}

/// The body of `POST /s2s/1/key-log`: whether heads of the answering
/// server's key log at `sizes` are of one log. At most two sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLogQuery {
    pub sizes: Vec<u64>,
}

/// The answer to a [`KeyLogQuery`]: the log's newest head and a
/// consistency proof from each size to it, in order; none for a size
/// bigger than the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLogAnswer {
    pub head: crate::keylog::TreeHead,
    #[serde(with = "serde_with::As::<Vec<Vec<crate::B64>>>")]
    pub proofs: Vec<Vec<Vec<u8>>>,
}

/// The body of `POST /s2s/1/channel`: whether the answering server has a
/// public channel by this name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelQuery {
    /// The channel's name, without the domain.
    pub name: String,
}

/// The answer to a [`ChannelQuery`]: the channel's name as it is spelled,
/// or none if there is no such public channel and no invite-only
/// channel on the public list by that name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAnswer {
    /// The Owner's signed creation record and all successors, public only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rosters: Vec<crate::moderation::SignedRoster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The name is an invite-only channel's, on the public list: joined
    /// with an invitation, never by the name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invite_only: bool,
}

/// The body of `POST /s2s/1/channels`: asks for the answering server's
/// public list of channels. It has no fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelListQuery {}

/// The answer to a [`ChannelListQuery`]: the public channels and the
/// listed invite-only channels that take people from the asking server,
/// by name, at most [`crate::MOST_LISTED_CHANNELS`]; `more` if there
/// are more.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelListAnswer {
    pub channels: Vec<crate::ListedChannel>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more: bool,
}

/// The body of `POST /s2s/1/ask`: an account of the asking server asks
/// the admins of a listed invite-only channel on the answering server
/// to let it in ([`crate::RoomRequest::AskToJoin`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskQuery {
    /// The asker's address, on the asking server.
    pub from: String,
    /// The channel's name, without the domain.
    pub name: String,
    /// The asker's token for the request
    /// ([`crate::RoomRequest::AskToJoin`]).
    pub token: crate::RequestToken,
}

/// The answer to an [`AskQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskAnswer {
    pub result: crate::AskResult,
}

/// The body of `POST /s2s/1/inbox`: a sealed note for the inbox of an
/// account on the answering server, such as an invitation. The
/// answering server cannot open it. It is told who left it, as a server
/// knows which of its own accounts leaves a note for which, to hold each
/// sender to its limits and to the receiver's block list. Its `Debug`
/// leaves the note out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// The receiver's name on the answering server, without its domain.
    pub to: String,
    /// The sender's address, on the sending server.
    pub from: String,
    /// The sealed note, exactly [`crate::MAX_NOTE`] bytes: every inbox
    /// note is padded to that size.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub data: Vec<u8>,
}

impl std::fmt::Debug for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Note")
            .field("to", &self.to)
            .field("from", &self.from)
            .field("data", &self.data.len())
            .finish()
    }
}

/// The body of `POST /s2s/1/report`: a report that someone made to the
/// sending server's staff, which they pass on to the answering server's
/// because the person or channel it is about, or the conversation it
/// happened in, is there. It is a claim, as every report is: it carries
/// no signed message, so it proves nothing about who said what. The
/// sending server makes it with [`crate::Report::to_forward`], which
/// takes out who made it unless they chose otherwise, names nobody else
/// but the person reported, and leaves the note behind unless the
/// reporter chose to pass it on. Its `Debug` leaves out what it says.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedReport {
    /// The report's id on the sending server, so that one sent twice is
    /// kept once.
    pub id: String,
    /// Whom or what it is about.
    pub about: crate::ReportAbout,
    /// The reporter's address, on the sending server, if they chose to
    /// be named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The conversation it happened in, if the answering server hosts
    /// it. A conversation that the answering server does not host is
    /// not named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The public channel it happened in, if the sending server hosts
    /// it: `#Name@domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub category: crate::ReportCategory,
    /// The reporter's note, if they chose to pass it on: at most
    /// [`crate::MAX_REPORT_NOTE`] characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// What was said, as the reporter chose it, with nobody named but
    /// the person reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<crate::ReportedItem>,
    /// When the report was made: Unix time.
    pub at: i64,
}

impl std::fmt::Debug for ForwardedReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedReport")
            .field("id", &self.id)
            .field("about", &self.about)
            .field("from", &self.from.is_some())
            .field("channel", &self.channel)
            .field("category", &self.category)
            .field("note", &self.note.as_ref().map(String::len))
            .field("items", &self.items.len())
            .field("at", &self.at)
            .finish()
    }
}

/// The body of `POST /s2s/1/report/withdraw`: the reporter took back a
/// report that the sending server's staff had passed on with
/// [`ForwardedReport`]. The answering server deletes what its copy
/// held, as the sending server did with its own, and keeps only that
/// the report was withdrawn. It answers `{}` whether or not it has the
/// report, and does nothing to a report it resolved already.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawnReport {
    /// The report's id on the sending server: the `id` of the
    /// [`ForwardedReport`] it went in.
    pub id: String,
}

/// The answer to `POST /s2s/1/quic-ticket`, whose body is `{}`: a
/// ticket that opens one voice link to the answering server, for the
/// server that asked. The ticket is 32 random bytes, good once and for
/// [`TICKET_SECONDS`]. Its `Debug` leaves the ticket out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicTicket {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub ticket: Vec<u8>,
}

impl std::fmt::Debug for QuicTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicTicket").finish_non_exhaustive()
    }
}

/// The path of the live link under the server-to-server API: a WebSocket
/// whose upgrade request is signed like any other request. It carries
/// requests and events, never audio.
pub const LINK_PATH: &str = "/ws";

/// One message on the live link between two servers: JSON, in a text
/// frame. The server that opened the link is the follower: its people
/// are in rooms the other server, the hub, hosts.
///
/// A follower never invents a request: it passes on what its people's
/// devices send, each named by the number the follower knows the
/// device's connection by. The hub answers with the events a device of
/// its own would get, for the follower to pass back.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LinkFrame {
    /// Server control traffic is independent of the originating connection.
    ControlPart { part: crate::wire::ControlPart },
    ControlReceipt {
        receipt: crate::record::Signed<crate::control::settlement::ControlReceipt>,
    },
    /// From the follower: a device's connection, before its first
    /// request. `account` is its address, which must be on the follower's
    /// domain; `challenge` is what the follower gave the device to sign
    /// proofs with; `hidden`, whether the account is invisible.
    #[debug("Conn(<redacted>)")]
    Conn {
        conn: u64,
        account: String,
        /// Absent for a login with no enrolled device. This connection
        /// cannot establish an MLS session until it authenticates again.
        login: Option<Box<crate::binding::RemoteLogin>>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        challenge: Vec<u8>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hidden: bool,
    },
    /// From the follower: what the device on `conn` asks.
    Request {
        conn: u64,
        request: crate::RoomRequest,
    },
    /// From the follower: the device on `conn` let go of the floor, or
    /// cut that exact stream. `frames` is how many of the turn's audio
    /// frames the follower sent on the voice link, all of them. The
    /// audio and this take two connections, so this can come first: the
    /// hub ends the turn when it has that count and the recent bits, or
    /// [`TALK_END_WAIT_MS`] after this, whichever is sooner. A device's
    /// own `talk_end` request is not taken on the link.
    #[debug("TalkEnd")]
    #[serde(deserialize_with = "crate::voice::decode_link_release")]
    TalkEnd {
        conn: u64,
        stream: u32,
        frames: u32,
        tail: crate::voice::TalkTail,
        recent: u8,
    },
    /// Withdraw a specific request on a virtual connection.
    #[debug("TalkCancel")]
    TalkCancel { conn: u64, press: u32 },
    /// From the follower: the connection closed.
    Gone { conn: u64 },
    /// From the hub: an event for each of these connections.
    Events {
        to: Vec<u64>,
        event: crate::RoomEvent,
    },
    /// From the hub: what its rooms keep, for the follower to keep for
    /// its own people ([`Deliveries`]).
    Deliver { deliveries: Vec<Delivery> },
    /// From the follower: every delivery up to and including this one
    /// arrived.
    Delivered { through: u64 },
    /// From the hub: someone started talking in `room`. The follower
    /// wakes its people's devices that watch the room and are not
    /// listening, as it does for a room of its own ([`Wake`]).
    Wake {
        #[debug("<redacted>")]
        room: String,
    },
}

/// How long a hub waits, after a follower's [`LinkFrame::TalkEnd`], for
/// the turn's frames that have not come yet, in milliseconds. A frame
/// lost on the way never comes: the turn ends then all the same.
pub const TALK_END_WAIT_MS: u64 = 250;

/// The body of `POST /s2s/1/wake`, for a follower with no live link:
/// someone started talking in `room`, which the sender hosts. The answer
/// is `{}`.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wake {
    #[debug("<redacted>")]
    pub room: String,
}

/// How long a hub waits before it wakes the same follower for the same
/// room again with `/wake`, in seconds.
pub const WAKE_SECONDS: u64 = 60;

/// Audio between two servers is a QUIC datagram on their voice link
/// ([`S2S_ALPN`]), never a frame on the live link. From the follower it
/// is the follower's number for the talking device's connection, 8
/// bytes big-endian, then the [`crate::AudioUp`] frame with the
/// hub's stream number. From the hub it is an [`crate::AudioDown`] frame, with the
/// hub's stream number: the follower gives the stream a number of its
/// own before it passes the frame, and the events that name the stream,
/// to its devices. A frame too large for a datagram goes on the voice
/// link's stream instead, behind a four-byte length.
pub fn link_audio_up(conn: u64, frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + frame.len());
    out.extend_from_slice(&conn.to_be_bytes());
    out.extend_from_slice(frame);
    out
}

/// Splits what [`link_audio_up`] made: the connection and its frame.
pub fn split_link_audio_up(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (conn, frame) = bytes.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*conn), frame))
}

/// Most deliveries in one batch.
pub const MAX_DELIVERIES: usize = 64;

/// How long a hub keeps a delivery for a follower it cannot reach, in
/// seconds. After that it is dropped, and the follower is told of the
/// gap when it is back.
pub const DELIVERY_SECONDS: i64 = 24 * 3600;

/// How long a hub goes on delivering a room to a server none of whose
/// people opened it, in seconds.
pub const FOLLOWER_SECONDS: i64 = 30 * 86_400;

/// The body of `POST /s2s/1/deliver`, and of [`LinkFrame::Deliver`]:
/// what happened in rooms the sender hosts, in order, for a server whose
/// people are in them. The answer is a [`DeliveriesAnswer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deliveries {
    pub deliveries: Vec<Delivery>,
}

/// The answer to [`Deliveries`], and the body of `POST /s2s/1/since`:
/// everything up to and including delivery `through` arrived, and need
/// not be sent again. A server that was down sends it to each server
/// that hosts rooms its people are in, when it is back, to be sent what
/// waits for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveriesAnswer {
    pub through: u64,
}

/// One thing that happened in a room, from its hub to a follower.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// The hub's number for it, rising: the follower acknowledges by it,
    /// and takes none twice.
    pub id: u64,
    #[debug("<redacted>")]
    pub room: String,
    /// When it happened on the hub, seconds since 1970.
    pub at: i64,
    pub item: DeliveryItem,
}

/// What a [`Delivery`] carries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeliveryItem {
    /// A sealed text message: `data`, the MLS message, for the devices
    /// that are connected, and `item`, its history item, which is what
    /// is kept. `seq` is the hub's number for it, or 0 if the hub does
    /// not keep it: the follower then passes it on and does not keep it
    /// either.
    Message {
        seq: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        item: crate::HistoryItem,
    },
    /// The item the hub numbered `seq` was deleted, by its sender or by
    /// the channel's staff: the hub checked which. The follower deletes
    /// its copy.
    Removed { seq: u64 },
    /// How much of the room's history its people or its rules have kept:
    /// the follower keeps no more of it than this, and no more than its
    /// own settings say.
    Retention { retention: crate::Retention },
    /// The room was closed for good: nothing of it need be kept.
    Closed,
    /// The channel moved to another room, and the hub deleted what it
    /// kept of this one: the follower deletes its copy. Devices hear
    /// where the channel went from the hub
    /// ([`crate::RoomEvent::Moved`]), on the link or when they next open
    /// the room.
    Moved,
    /// The hub could not reach the follower for too long: what happened
    /// in the room between `from` and `to` was not kept for it.
    Gap { from: i64, to: i64 },
    /// A voice message the hub keeps, numbered `seq` there: its sealed
    /// talk note and sealed frames in order, the group epoch it was
    /// recorded in and how long it lasted. It comes in one or more
    /// parts, one delivery after another ([`crate::turn_parts`]): `from`
    /// is the index of the part's first frame, and `more` says another
    /// part follows. The follower keeps it for its own people, once it
    /// has every part, as it keeps one recorded in a room of its own.
    Turn {
        seq: u64,
        epoch: u64,
        millis: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
        from: u32,
        #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
        frames: Vec<Vec<u8>>,
        more: bool,
    },
}

impl std::fmt::Debug for DeliveryItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeliveryItem::Message { seq, data, item } => f
                .debug_struct("Message")
                .field("seq", seq)
                .field("data", &format_args!("{} bytes", data.len()))
                .field("epoch", &item.epoch)
                .field("item", &format_args!("{} bytes", item.data.len()))
                .finish(),
            DeliveryItem::Removed { seq } => f.debug_struct("Removed").field("seq", seq).finish(),
            DeliveryItem::Retention { retention } => f
                .debug_struct("Retention")
                .field("retention", retention)
                .finish(),
            DeliveryItem::Closed => f.write_str("Closed"),
            DeliveryItem::Moved => f.write_str("Moved"),
            DeliveryItem::Gap { from, to } => f
                .debug_struct("Gap")
                .field("from", from)
                .field("to", to)
                .finish(),
            DeliveryItem::Turn {
                seq,
                epoch,
                millis,
                from,
                frames,
                more,
                ..
            } => f
                .debug_struct("Turn")
                .field("seq", seq)
                .field("epoch", epoch)
                .field("millis", millis)
                .field("from", from)
                .field("frames", &frames.len())
                .field("more", more)
                .finish(),
        }
    }
}

/// Why a server-to-server request was refused, in the body of a response
/// that is not a success. `reason` is one short phrase an operator can
/// act on, such as `unknown key`, `too old` or `seen before`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub reason: String,
}

/// The reasons a signed request is refused with status 401. Operators
/// see them in `federation ping` and in the log.
pub mod refusal {
    /// No `hermod-origin` header, or no signature.
    pub const UNSIGNED: &str = "not signed";
    /// The sender's discovery document could not be fetched.
    pub const UNREACHABLE: &str = "could not fetch your discovery document";
    /// The signature names a key the sender's discovery document does not
    /// list, or lists as revoked or expired.
    pub const UNKNOWN_KEY: &str = "unknown key";
    /// The signature does not check out, or does not cover what it must.
    pub const BAD_SIGNATURE: &str = "bad signature";
    /// `@authority` is not one of the receiving server's names.
    pub const WRONG_HOST: &str = "signed for another host";
    /// `created` is more than five minutes ago: a clock is wrong.
    pub const TOO_OLD: &str = "too old";
    /// `created` is more than a minute ahead: a clock is wrong.
    pub const TOO_NEW: &str = "from the future";
    /// The nonce was used before.
    pub const REPLAYED: &str = "seen before";
    /// `content-digest` does not match the body.
    pub const BAD_DIGEST: &str = "content-digest does not match the body";
    /// Status 403: the receiving server does not federate with the sender.
    pub const NOT_FEDERATING: &str = "this server does not talk to yours";
    /// Status 404 to a note: there is no such account, or its inbox is
    /// full.
    pub const NO_SUCH_INBOX: &str = "no inbox takes that";
    /// A forwarded report about nobody and no channel of the answering
    /// server's.
    pub const NOT_ABOUT_HERE: &str = "that report is about nothing on this server";
    /// Status 404 to a request for a voice link's ticket: the answering
    /// server takes no QUIC.
    pub const NO_QUIC: &str = "this server takes no QUIC";
    /// Why a voice link is closed when its ticket is not one the hub
    /// gave, was used before, or is too old.
    pub const BAD_TICKET: &str = "not a ticket this server gave";
    /// Status 403 to a pairing request: the ticket is not one this
    /// server made, or it was revoked.
    pub const PAIR_UNKNOWN: &str = "not a pairing ticket this server made";
    /// Status 403 to a pairing request: the ticket's time is over.
    pub const PAIR_EXPIRED: &str = "that pairing ticket has expired";
    /// Status 403 to a pairing request: the ticket paired a server
    /// already.
    pub const PAIR_USED: &str = "that pairing ticket was used before";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pairing_ticket_is_written_as_documented() {
        let ticket = crate::JoinTicket::from_text("AAECAwQFBgcICQoLDA0ODw").unwrap();
        let pairing = PairingTicket {
            domain: "example.org".into(),
            ticket: ticket.clone(),
        };
        let text = pairing.to_string();
        assert_eq!(text, "hermod-pair:example.org#AAECAwQFBgcICQoLDA0ODw");
        assert_eq!(text.parse::<PairingTicket>().as_ref(), Ok(&pairing));
        assert_eq!(
            format!("  {text}\n").parse::<PairingTicket>().as_ref(),
            Ok(&pairing)
        );
        // Its domain is read as domains are.
        assert_eq!(
            "hermod-pair:Example.ORG#AAECAwQFBgcICQoLDA0ODw"
                .parse::<PairingTicket>()
                .unwrap()
                .domain,
            "example.org"
        );
        for bad in [
            "",
            "example.org#AAECAwQFBgcICQoLDA0ODw",
            "hermod-pair:example.org",
            "hermod-pair:example.org#",
            "hermod-pair:example.org#short",
            "hermod-pair:#AAECAwQFBgcICQoLDA0ODw",
            "hermod-pair:192.0.2.1#AAECAwQFBgcICQoLDA0ODw",
            "hermod://channel/example.org/Den#AAECAwQFBgcICQoLDA0ODw",
        ] {
            assert!(bad.parse::<PairingTicket>().is_err(), "{bad}");
        }
        // Nothing of the secret is in what is logged.
        let shown = format!("{pairing:?}");
        assert!(
            shown.contains("example.org") && !shown.contains("AAEC"),
            "{shown}"
        );
        let request = PairRequest {
            ticket,
            nonce: vec![1, 2, 3],
        };
        assert!(!format!("{request:?}").contains("AAEC"));
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"ticket":"AAECAwQFBgcICQoLDA0ODw","nonce":"AQID"}"#
        );
        assert_eq!(serde_json::from_str::<PairRequest>(&json).unwrap(), request);
        let answer = PairAnswer {
            domain: "example.org".into(),
            peer: "example.net".into(),
            nonce: vec![1, 2, 3],
        };
        assert_eq!(
            serde_json::to_string(&answer).unwrap(),
            r#"{"domain":"example.org","peer":"example.net","nonce":"AQID"}"#
        );
    }

    #[test]
    fn a_withdrawn_report_names_only_its_id() {
        let body = WithdrawnReport {
            id: "0198c1d2-7a11-7c3e-9f40-2b6d5e8a1c77".into(),
        };
        let json = serde_json::to_string(&body).unwrap();
        assert_eq!(json, r#"{"id":"0198c1d2-7a11-7c3e-9f40-2b6d5e8a1c77"}"#);
        assert_eq!(
            serde_json::from_str::<WithdrawnReport>(&json).unwrap(),
            body
        );
        assert!(serde_json::from_str::<WithdrawnReport>("{}").is_err());
    }

    #[test]
    fn key_ids_come_from_the_key() {
        let a = key_id(&[1; 32]);
        assert_eq!(a, key_id(&[1; 32]));
        assert_ne!(a, key_id(&[2; 32]));
        // 16 bytes as base64url.
        assert_eq!(a.len(), 22);
        assert_eq!(key_fingerprint(&[1; 32]).len(), 64);
    }

    #[test]
    fn federation_hosts_are_the_account_domain_or_below_it() {
        for host in ["example.net", "a.voice.example.net", "Voice.Example.Net"] {
            assert!(hosted_by("example.net", host));
        }
        for host in [
            "otherexample.net",
            "example.net.example.org",
            "example.org",
            "127.0.0.1",
        ] {
            assert!(!hosted_by("example.net", host));
        }
    }

    #[test]
    fn federation_domains_have_no_port_outside_tests() {
        assert_eq!(federation_domain("Example.ORG").unwrap(), "example.org");
        assert!(federation_domain("example.org:8443").is_err());
        assert!(federation_domain("example.org.hermod.test:8443").is_ok());
        assert!(federation_domain("hermod.localhost:7373").is_ok());
        assert!(federation_domain("localhost:7373").is_ok());
        // Addresses are not domains.
        assert!(federation_domain("192.0.2.7").is_err());
        assert!(federation_domain("127.0.0.1:7373").is_err());
        // An address in the other ways a URL can write one: a server
        // would connect to it, past the check that keeps it to public
        // addresses.
        for address in [
            "0x7f000001",
            "0x7f.1",
            "10.0.0.0x5",
            "017700000001",
            "2130706433",
            "127.1",
            "example.123",
            "0x7f000001:7373",
        ] {
            assert!(federation_domain(address).is_err(), "{address}");
        }
        // Names with digits and an x in them are still names.
        for name in ["0x.example.org", "1e100.example.net", "x7f.test:7373"] {
            assert!(federation_domain(name).is_ok(), "{name}");
        }
        assert!(federation_domain("").is_err());
        assert!(federation_domain("not a domain").is_err());
        assert!(is_test_domain("a.test"));
        assert!(!is_test_domain("test.example.org"));
        assert!(!is_test_domain("contest"));
    }

    #[test]
    fn link_frames_and_deliveries_read_back() {
        assert!(serde_json::from_str::<LinkFrame>(
            r#"{"type":"due","due":{"devices":{"address":"sam@example.org","list":{"list":"_w","signature":"_w"}}}}"#
        ).is_err());
        let frames = [
            LinkFrame::Conn {
                conn: 7,
                login: Some(Box::new(crate::binding::RemoteLogin {
                    account: crate::binding::Account {
                        address: "sam@example.org".into(),
                        incarnation: crate::binding::Id::fresh(),
                        identity: [4; 32],
                    },
                    device: "device_1".into(),
                })),
                account: "sam@example.org".into(),
                challenge: vec![1; 32],
                hidden: false,
            },
            LinkFrame::Request {
                conn: 7,
                request: crate::RoomRequest::Leave { room: "r".into() },
            },
            LinkFrame::TalkEnd {
                conn: 7,
                stream: 17,
                frames: 12,
                tail: crate::voice::TalkTail::FinalSeq(11),
                recent: 255,
            },
            LinkFrame::TalkCancel { conn: 7, press: 8 },
            LinkFrame::Gone { conn: 7 },
            LinkFrame::Events {
                to: vec![7, 9],
                event: crate::RoomEvent::Joined {
                    room: "r".into(),
                    sub: 3,
                },
            },
            LinkFrame::Deliver {
                deliveries: vec![
                    Delivery {
                        id: 41,
                        room: "r".into(),
                        at: 1_700_000_000,
                        item: DeliveryItem::Message {
                            seq: 5,
                            data: vec![9; 40],
                            item: crate::HistoryItem {
                                epoch: 3,
                                data: vec![8; 30],
                            },
                        },
                    },
                    Delivery {
                        id: 42,
                        room: "r".into(),
                        at: 1_700_000_001,
                        item: DeliveryItem::Removed { seq: 5 },
                    },
                    Delivery {
                        id: 43,
                        room: "r".into(),
                        at: 1_700_000_002,
                        item: DeliveryItem::Gap { from: 1, to: 2 },
                    },
                ],
            },
            LinkFrame::Delivered { through: 43 },
            LinkFrame::Wake { room: "r".into() },
            LinkFrame::Deliver {
                deliveries: vec![Delivery {
                    id: 44,
                    room: "r".into(),
                    at: 1_700_000_003,
                    item: DeliveryItem::Turn {
                        seq: 6,
                        epoch: 2,
                        millis: 1200,
                        note: vec![1; 30],
                        from: 0,
                        frames: vec![vec![2; 60], vec![3; 61]],
                        more: false,
                    },
                }],
            },
        ];
        let shown = format!("{:?}", frames[0]);
        assert!(!shown.contains("sam@example.org") && !shown.contains("device_1"));
        for frame in frames {
            let json = serde_json::to_string(&frame).unwrap();
            assert_eq!(serde_json::from_str::<LinkFrame>(&json).unwrap(), frame);
        }
        // The kind of frame is named, as a device's requests are.
        let json = serde_json::to_value(LinkFrame::Gone { conn: 7 }).unwrap();
        assert_eq!(json, serde_json::json!({"type": "gone", "conn": 7}));
        let json = serde_json::to_value(LinkFrame::TalkEnd {
            conn: 7,
            stream: 5,
            frames: 3,
            tail: crate::voice::TalkTail::FinalSeq(2),
            recent: 7,
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type":"talk_end","conn":7,"stream":5,"frames":3,"tail":{"final_seq":2},"recent":7})
        );
        // How many frames were sent is not left out.
        assert!(serde_json::from_str::<LinkFrame>(r#"{"type":"talk_end","conn":7}"#).is_err());
        // What is sealed never shows in a log.
        let shown = format!(
            "{:?}",
            DeliveryItem::Message {
                seq: 5,
                data: vec![9; 40],
                item: crate::HistoryItem {
                    epoch: 2,
                    data: vec![9; 30],
                },
            }
        );
        assert!(
            shown.contains("40 bytes") && shown.contains("30 bytes") && !shown.contains("9, 9"),
            "{shown}"
        );
    }

    #[test]
    fn lookups_and_notes_read_back() {
        let answer = DirectoryAnswer {
            entries: vec![RemoteAccount {
                name: "nobody".into(),
                identity: None,
                devices: Vec::new(),
                device_list: None,
                profile: None,
                bot: false,
                log: None,
            }],
        };
        let json = serde_json::to_string(&answer).unwrap();
        // An account that is not there is its name and nothing else.
        assert_eq!(json, r#"{"entries":[{"name":"nobody"}]}"#);
        assert_eq!(
            serde_json::from_str::<DirectoryAnswer>(&json).unwrap(),
            answer
        );
        // A query from a device that kept a head says its size.
        let query = DirectoryQuery {
            names: vec!["kim".into()],
            log_size: Some(7),
        };
        assert_eq!(
            serde_json::to_string(&query).unwrap(),
            r#"{"names":["kim"],"log_size":7}"#
        );
        let consistency = KeyLogAnswer {
            head: crate::keylog::TreeHead {
                domain: "example.org".into(),
                size: 9,
                root: vec![1; 32],
                at: 3,
                key: "k1".into(),
                signature: vec![2; 64],
            },
            proofs: vec![vec![vec![3; 32]], Vec::new()],
        };
        let json = serde_json::to_string(&consistency).unwrap();
        assert_eq!(
            serde_json::from_str::<KeyLogAnswer>(&json).unwrap(),
            consistency
        );
        let note = Note {
            to: "kim".into(),
            from: "sam@example.org".into(),
            data: vec![1, 2, 3],
        };
        let json = serde_json::to_string(&note).unwrap();
        assert_eq!(
            json,
            r#"{"to":"kim","from":"sam@example.org","data":"AQID"}"#
        );
        // Logs show how big a note is, never what it holds.
        assert!(format!("{note:?}").ends_with("data: 3 }"));
        assert_eq!(serde_json::from_str::<Note>(&json).unwrap(), note);
        assert_eq!(
            serde_json::to_string(&ChannelAnswer {
                rosters: vec![],
                name: None,
                invite_only: false,
            })
            .unwrap(),
            "{}"
        );
    }

    #[test]
    fn a_key_is_found_only_while_it_holds() {
        let key = |id: &str, expires| ServerKey {
            id: id.into(),
            key: vec![7; 32],
            generation: 1,
            since: 0,
            expires,
        };
        let info = FederationInfo {
            endpoint: "https://hermod.example.org/s2s/1".into(),
            keys: vec![key("new", 2000), key("old", 1000), key("gone", 2000)],
            revoked: vec![RevokedKey {
                id: "gone".into(),
                at: 500,
            }],
            quic: None,
            contact: None,
            max_frame: crate::MAX_FRAME,
        };
        assert!(info.key("new", 1500).is_some());
        assert!(info.key("old", 999).is_some());
        // Expired, revoked, or never listed.
        assert!(info.key("old", 1000).is_none());
        assert!(info.key("gone", 600).is_none());
        assert!(info.key("other", 600).is_none());
        // A key of the wrong size is no key.
        let mut short = info.clone();
        short.keys[0].key = vec![7; 31];
        assert!(short.key("new", 1500).is_none());
        // As JSON it reads back the same, without the empty fields.
        let json = serde_json::to_string(&info).unwrap();
        assert!(!json.contains("quic"));
        assert_eq!(serde_json::from_str::<FederationInfo>(&json).unwrap(), info);
    }

    #[test]
    fn audio_on_the_link_names_the_followers_connection() {
        let framed = link_audio_up(0x0102_0304_0506_0708, &[9, 9, 9]);
        assert_eq!(framed, [1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9]);
        assert_eq!(
            split_link_audio_up(&framed),
            Some((0x0102_0304_0506_0708, &[9u8, 9, 9][..]))
        );
        assert_eq!(split_link_audio_up(&[1, 2, 3]), None);
    }

    #[test]
    fn a_ticket_never_shows_in_a_log() {
        let ticket = QuicTicket {
            ticket: vec![7; TICKET_LEN],
        };
        let json = serde_json::to_string(&ticket).unwrap();
        assert_eq!(serde_json::from_str::<QuicTicket>(&json).unwrap(), ticket);
        let shown = format!("{ticket:?}");
        assert!(!shown.contains('7'), "{shown}");
    }
}
