# The wire protocol

This page describes how a Hermod app talks to its server: how it finds
the server, the two transports, how messages are framed, and the
families of messages it sends and receives. The Rust types in
`crates/hermod-proto`, which the server and the apps both use, define
them. Where this page and the code disagree, the code is right. The
[message reference](messages.md) lists every message with every field.

The protocol is version 1 (`PROTOCOL_VERSION`).

## Selecting a room session

On each `Group` request send the session id from that room's
`Bound` reply. Use no selector for a challenge, its signed answer,
proposer or contact identity lookup, or independently signed leave.
Reject missing, unexpected, stale and mismatched selectors. A new
challenge replaces only that room's proof. Discard all proofs on
disconnect. Reauthenticate after expiry or a list change.

## Before leaving a channel

Ask for `LeaveInfo` at the verified position. Compare the viewer,
leaf count and distinct accounts with the local tree. Check the
control revision and the membership version across all pages.
Only a current Owner receives possible handover names, up to 64
per page. Recheck admission and acceptance before any transfer.

An ordinary leave never deletes a channel. Sign explicit deletion
for everyone or confirm deletion only as the last account. For the
latter, include the exact observation, good for 60 seconds. The
host repeats the check in the closure write. Pending admissions,
conflicting records, a stale observation and a second account all
prevent this narrower action. Another device of the same account
cannot take ownership.

## Replacing an identity

Only first setup uses `SetIdentity`. Review the lifetime, revision,
current list digest and version, and each holding in order. After
linking or recovery, both secrets sign the same change including the
operation, review digest, new keys and first list. The list advances
one version and certifies just the initiating device. Each continued
holding also needs the old Owner's signature on the exact authority,
assignment and next roster and rules. Only that Owner key may change.

Fetch `ReviewIdentity` pages of up to 64 holdings. Use the digest of
the complete review and the last holding as the next cursor. Assemble
and verify every page before confirmation. Restart on any change.
On a linked change, send one `StageIdentity` per holding with both
signatures and its signed continuation. Match `IdentityStaged` to the
approval digest. The home keeps one pending continuation per holding
for up to ten minutes. Retry identical bytes after a lost answer.
Only `ReplaceIdentity` takes effect. Recheck every continuation and
the entire review in the same write, including the linking device.
Confirm the result against the signed receipt.

Without the secret, review the effects after a fresh password login.
The new key signs explicit confirmation bound to that session's
challenge. The home can force exclusion here. It settles the old
holdings as on closure, including suspension and accepted succession.
Both paths end the old contacts and remove the old identity's devices.
The home signs a retirement in the standing sequence. Verify it before
advancing to the new identity. Bans, restrictions and the lifetime
continue. Recover a lost result by operation and consent digest.

## Channel kind

Only the hosting server's Admins and Owners create public channels.
Private channels remain with their local Owner. Listing a private
channel keeps it invite-only. A move preserves the existing kind.
Check both the destination authentication key and the signed policy
against that kind. Public moves name the destination. Private moves
carry a sealed pass for the replacement private room.

## Addresses

Everyone has an address, `name@domain`, such as `kim@example.org`. The
domain is the one in the server's configuration (`[server] domain`). The
server does not have to run on that host. A bare name means "on my own
server" where a person types it. It is never written into a channel's
signed rules: a ban names a whole address, or a whole server as
`@example.org`, and a channel's list of servers names domains.

A channel has an address too, with a sign in front. The sign says which
is meant, so a channel's address is never taken for a person's.

- `#General@example.org` is the channel General that example.org hosts
  and that other servers can reach.
- `&General` is a channel General that lives on one server only. It has
  no domain in its address, because no other server knows of it.

| Written | Means |
|---------|-------|
| `kim@example.org` | A person. |
| `#General@example.org` | A channel that other servers can reach. |
| `&General` | A channel on one server only. |
| `@example.org` | A whole server, in a ban. |

A new channel lives on its server only. Its maker opens it to other
servers when making it (`federated` in `channel_create` and
`private_channel_create`), or an Owner does later (`open` in
`move_channel`), which moves the channel to a new room. Nothing makes a
channel local again. See
[Channels on one server only](federation.md#channels-on-one-server-only).

Where a person types an address, apps and servers take a little more:

- A person's whole address may have `@` in front, as in
  `@kim@example.org`. It is never shown or stored that way.
- `#General` means the channel on the person's own server that other
  servers can reach, and `&General` the one that lives on it only. A
  bare `General` means whichever channel of the person's own server has
  that name: `channel_find` carries a `reach` only when a sign was
  typed.
- `&General@example.org` is refused: "A channel written with & is on
  one server only, and has no server in its address. Type &General, or
  #General@example.org for a channel that other servers can reach."
- `General@example.org` without the `#` is refused where a channel is
  asked for, with a message that says to add it: "A channel's address
  starts with #. If you mean the channel, type #General@example.org."
- A channel's address where a person is asked for is refused:
  "#General@example.org is a channel, not a person. A person's address
  looks like kim@example.org."

On the wire a channel on another server is always written whole, with
the `#`. Channel links are not addresses and have no sign in them: a
link to a channel that other servers can reach starts
`hermod://channel/`, and one to a channel on one server only starts
`hermod://local-channel/`. An invitation to a channel and a link to
one can name the account that made the channel: in a link as
`?by=ADDRESS`, before the key. It is the word of whoever sent the
invitation or made the link. The channel's first staff list, signed by
its maker, says who made it once the channel is open. The
[message reference](messages.md#links) lists every kind of link, with
the server invitation link and the one-time login link.

A channel invitation signs the issuer's `RosterPin` inside the sealed
note. A ticket link includes the pin in its fragment. When joining a
public channel by name, require `rosters` in `channel` from `channel_find`.
Verify the Owner-signed creation record for the expected room, then
every successor. Check the opened chain against that pin before taking
any authority. A listed invite-only channel returns no rosters.

- Account names are 1 to 32 characters (`MAX_NAME_CHARS`), with the
  PRECIS username profiles (RFC 8265): letters and digits of any script
  and the usual ASCII punctuation, with no spaces. A name has no `@` in
  it and does not start with `#`, `&` or `-`. A name is kept as typed
  (`UsernameCasePreserved`) and compared without case
  (`UsernameCaseMapped`, `user_key`).
- Channel names are 1 to 32 characters, with the PRECIS nickname profile
  (RFC 8266): nearly any text, spaces included. A name has no `@` in it
  and does not start with `#`, `&` or `-`. A name that starts with `-`
  would read as an option on a command line. A name is kept with spaces
  at the ends dropped and runs of spaces made one, and compared without
  case after compatibility normalization (`channel_key`).
- Some names are reserved: no new account or channel has them. They are
  `admin`, `administrator`, `owner`, `moderator`, `mod`, `support`,
  `staff`, `system`, `root`, `hermod` and `server`
  (`RESERVED_NAMES`), in any letter case, compared as names of their
  kind are compared, and also by their skeleton (see below), so
  `R00T` is reserved too. So is `Echo` for an account. A server
  refuses such a name: "The name Admin is reserved."
- The rule for `@`, `#` and `&` holds for a name as typed, as stored
  and as compared, for account names too. Normalization turns a wide or
  small form of a sign, such as U+FF20, into the sign itself, so those
  forms are refused where the sign is.
- Domains are letters, digits, dots and hyphens, with an optional
  `:port`, in lower case (`validate_domain`).

A public channel's room comes from its name, the server's domain and
its reach, so anyone who knows the name finds it. The same name gives
one room for a channel on one server only and another for a channel
that other servers can reach. One server has one public channel of a
name, whatever its reach. An invite-only channel's room comes from a
random key, handed only to those invited.

Names that are not the same can look the same: a Cyrillic letter for a
Latin one, a capital I for a small l. A server keeps the skeleton of
each public name and of each name on its public list, as Unicode
Technical Standard #39 defines it (`channel_skeleton`), and refuses a
new public or listed name whose skeleton it has already: "That name
looks too much like Help, which already exists." Invite-only channels
that are not on the list are not compared: the server does not know
their names.

Account names are compared the same way (`account_skeleton`). A server
gives a new account no name whose skeleton one of its accounts has:
"That name looks too much like kim, which already exists." Two
accounts on two servers can still look alike. Their
addresses differ in the server's name, and the safety words of two
people tell them apart whatever they are called.

## Discovery

An app given an address fetches `https://DOMAIN/.well-known/hermod`,
the discovery document. It is JSON that says where the server for that
domain is. The server makes it; the app reads it.

| Field | Meaning |
|-------|---------|
| `domain` | The domain the document is for. |
| `websocket` | The WebSocket URL, such as `wss://hermod.example.org/ws`. |
| `protocol` | The protocol version. An app refuses a server whose version is not its own. |
| `server` | The server software's name and version. |
| `name` | The name the server's Owners gave it, or null when they gave it none. |
| `signups` | `closed`, `approval` or `open` (`SignupMode`). |
| `push_key` | The server's VAPID public key (base64url), when push is on. |
| `web` | The base URL of the server's web pages, or null when it has none. |
| `web_login` | Whether the web pages, and with them logging in through the browser, are there. An app takes a document without it as `true`. |
| `quic` | Where QUIC is, or null: `port`, `host` (when it is not the WebSocket's host) and `cert_sha256` (lowercase hex, when the server made its own certificate). |
| `oauth` | The address of the OAuth authorization server metadata (RFC 8414), or null when there are no web pages. |
| `federation` | What other servers need to talk to this one, or null when federation is off. See [Federation](federation.md#the-discovery-documents-federation-object). |

The document also says what the server is, so the apps can show it as
text before anyone signs up (`about::About`, laid in beside the fields
above). Each is left out when the server has none:

| Field | Meaning |
|-------|---------|
| `description` | A sentence or two about the server: one paragraph of plain text, at most 300 characters (`MAX_DESCRIPTION`). |
| `languages` | The languages its community uses, as ISO 639-1 codes such as `en`, in the Owners' order. |
| `location` | Where it is run from, which says whose laws apply: one line, at most 120 characters. |
| `contact` | How to reach its staff, if the Owners give a way: `email`, `account` (the full address of a staff account to message in the app), or both. Without one, reporting to staff from the apps is the way. |
| `pages` | Addresses of its own pages: `about`, `can_see` (what the server can and cannot see, made from its settings), and the Owners' `terms` and `privacy_policy` when they wrote them. |
| `blocked` | The servers it will not talk to, each a `domain` and an optional `reason`, at most 200 characters. Only when the Owners publish the list; it is off by default. |
| `numbers` | `accounts` and `active_month` (accounts that connected in the last 30 days). Only when the Owners publish them; off by default. Never anything about one person. |

The server's version is in `server`. An app shows a server's name and
these as text, with a label for each, and never shows its logo.

Apps take the WebSocket address and the QUIC certificate only from a
document fetched over HTTPS, or from a test server on the local network.
They connect without TLS (`ws://`) only to such a test server:
`localhost`, a name under `.localhost` or `.test`, or a private IP
address.

## Transports

Each device keeps one connection to its server. It carries everything:
logging in, the account, and every conversation. Both transports carry
the same messages. `DEFAULT_PORT` is 7373, for the WebSocket and web
pages on TCP and for QUIC on UDP.

### QUIC

QUIC (RFC 9000) is the first choice, on the UDP port the discovery
document gives, with ALPN `hermod/1` (`QUIC_ALPN`) and TLS 1.3.

- When the server has a certificate from a certificate authority, the
  app checks it like any HTTPS site's. When the discovery document gives
  `quic.cert_sha256`, the app accepts exactly that certificate.
- The app opens one bidirectional stream and sends everything on it as
  frames: a 4-byte big-endian length, then a kind byte, then the message.
  The kind is `0` for a JSON message (`FRAME_TEXT`) or `1` for audio
  (`FRAME_BINARY`). A frame is at most 1 MiB (`MAX_FRAME`).
- Audio goes as QUIC datagrams (RFC 9221) both ways, so a lost frame is
  skipped, not waited for. Audio too large for a datagram goes on the
  stream. Datagrams may arrive before the stream message that starts
  their voice message, so a receiver keeps them a moment. The sender
  writes control messages promptly even after sending audio.
- The server sends a QUIC Retry to a new connection whose address it has
  not checked yet. A connection must log in within 15 seconds.
- The server sends a QUIC keep-alive every 25 seconds and drops a
  connection silent for 90. QUIC uses the shorter of the two sides' idle
  timeouts, so an app must ask for at least 50 seconds, two of the
  server's keep-alives: a phone with its screen off sleeps and sends
  nothing, not even its own keep-alives, and only the server's wake it
  to answer. The apps ask for 60 seconds, send their own keep-alive
  every 10 while awake, and take 20 seconds without a packet from the
  server, counted only while the phone is awake, as a lost connection.

### WebSocket

The WebSocket is the fallback, for when UDP does not get through. It is
at the discovery document's `websocket` URL, with JSON messages in text
frames and audio in binary frames. A WebSocket message is at most 1 MiB.
The server pings every 25 seconds. A connection must log in within 15
seconds, as on QUIC.

### Messages

Control messages are JSON objects tagged with `"type"` in snake case,
such as `{"type":"login_start", ...}`. Binary values (keys, MLS messages,
sealed notes and OPAQUE messages) travel as base64url without padding.
Readers also accept padding.

Audio is binary:

| Direction | Layout |
|-----------|--------|
| App to server (`AudioUp`) | `0x03`, the granted 4-byte big-endian stream number, a 4-byte big-endian frame number, then the payload. |
| Server to app (`AudioDown`) | `0x02`, a 4-byte big-endian stream number, a 4-byte big-endian frame number, then the payload. |

Each payload is one sealed audio packet: SFrame (RFC 9605) wrapped once
more with AES-SIV (see [How Hermod encrypts talk](encryption.md#voice-messages)).
A payload is at most 1,500 bytes (`MAX_AUDIO_PAYLOAD`). The server
cannot tell what the packet holds, since it is sealed. The talk's sealed
note names it, as `codec`:

- `opus` (left out of the note): one Opus packet, 48 kHz mono, 10 to
  40 ms long. This is `standard`, `high` and `uhq` quality.
- `opus_twice`: one Opus packet of 40 or 60 ms, then the packet before
  it. Each is half the payload. This is `medium`, `low` and `very_low`
  quality.
- `codec2_1600`: three Codec2 frames of 8 bytes, 120 ms, then the three
  of the packet before. This is `ultra_low` quality.
- `codec2_1200`: six Codec2 frames of 6 bytes, 240 ms, then the six of
  the packet before. This is `minimal` quality.

Where a packet carries the one before it, a receiver that lost that one
plays it from the copy. The first packet of a talk has none before it.
An `opus_twice` packet then carries itself twice, so that every packet
of the talk is one size. A Codec2 packet then carries its own frames
only. `opus` packets carry Opus's own smaller copy of the packet before
(in-band FEC). Opus leaves that copy out below about 18 kbit/s, which is
why the lower qualities carry the whole packet. The qualities themselves
are under [Rooms](#rooms).

The stream number is local to each hop. Keep the top bit for Echo.
The connection and grant must match before a frame can be forwarded.
The frame numbers are not authenticated. Receivers order frames by the
sealed frame's own counter.

Start each room or Echo request with a fresh increasing `press`
(u32 shared across both on this connection). The grant or refusal
names that press. Cancel an unanswered request by its press. End a
known grant by its stream. Do not reuse a press or a stream on a
connection. Never open the microphone on a late grant.

After the encoder flush, `talk_end` and `echo_end` give the stream
and the inclusive last sequence sent, or an empty or cut indication.
These have the same JSON shapes as the downstream tail, without a
reason. On QUIC, wait only for missing packets in the last eight,
at most 30 ms from the first end, on the original grant only.
Release immediately when complete, on an empty or contradictory end,
on WebSocket and on a cut. Interruption and revocation take precedence.
An unrelated request cannot consume or extend this wait.

## Logging in

The first message on a connection is one of these, and only over TLS:

- `login_start`: a password login with OPAQUE (RFC 9807), followed by
  `login_finish`, and `login_code` when the account has a second factor;
- `token_login`: a device token from an earlier login, a one-time login
  link's token, or an OAuth token;
- `signup_start`: a new account, followed by `signup_finish`.

Each carries the app's `protocol` version. With `device` set (a name for
the device, such as "Kim's laptop"), the server returns a device token in
`welcome`, to log in with next time. `key_device` is the install's
encryption device id: 8 to 64 base64url characters. Passwords never
leave the device. The steps are in [Logging in](login.md).

The server answers a successful login with `welcome`. Its required
`report_times` object gives `open_days` until automatic resolution,
`keep_days` for contents after resolution, `summary_days` after resolution
or withdrawal and `audit_days` for staff actions. Include these in the
review before Send, along with every recipient and attachment. A change
of retention requires another review.

The welcome also includes the
account's name and address, its role on the server's staff if it has
one (`role`), the device token if one was asked for, the account's
published keys and devices, the message of the day, the history
limits, and the home server's voice limits. These are the maximum
turn time (`talk_seconds`), highest quality (`voice_quality`) and shortest
packet length (`voice_packet_ms`). A `voice_limits` message updates all
three if any changes, even with no rooms open. For a conversation on
another server, use that host's `opened` and `limits` events.
The device token logs in as the account, so the app keeps it
secret. The [message reference](messages.md#server-to-client) lists
every field. Right after `welcome`, the server sends the room event
`ready`, with the
challenge that opens rooms.

## When the server stops

### A restart planned ahead

A server's Owners can plan a restart ahead, from the apps
(`plan_restart`) or on the server's command line, so people can finish
what they are saying. The restart is at least ten seconds and at most a
week away (`MAX_RESTART_PLAN_SECONDS`). Every connection is told:

```json
{"type":"restart_planned","seconds":300,"reason":"updating"}
```

`seconds` is how long until the restart. `reason`, if there is one, is
what the Owners wrote, at most 200 characters. It comes from the server
and is not end-to-end encrypted. The message comes when the restart is
planned, again ten minutes, one minute and ten seconds before, and at
login while one is planned. A newer plan replaces the last. If the Owners
call it off (`cancel_restart`), every connection gets:

```json
{"type":"restart_cancelled"}
```

When the time comes, the server stops as below and is started again.

### Stopping

A server that is stopped on purpose, to be restarted or updated, tells
every connection first:

```json
{"type":"restarting","seconds":10}
```

`seconds` is the server's guess at how long until it is back: 10 unless
its configuration says otherwise. The server then ends anyone's talking,
as if they had let go of the push-to-talk key, and closes the connection:
a WebSocket with close code 1001 (going away), a QUIC connection with
application error code 1001.

An app that gets `restarting` keeps its session, waits that long, then
connects and logs in again with the device's kept login (`token_login`).
A connection that ends without it, after a crash or a lost network, is
treated the same way, without the wait. Either way the app tries again
with growing pauses until it is back in. It gives up only when the
server refuses the login itself or speaks another protocol version.

An app whose user did not ask to stay logged in still asks for a device
token at login, and keeps it in memory only, to come back with. When the
app closes, it sends `end_login`. That ends the token and leaves the
device's certificate in place.

## Message families

These are the groups of messages in `ClientMessage` (app to server) and
`ServerMessage` (server to app). The [message reference](messages.md)
lists each one with its fields.

| Family | What it covers |
|--------|----------------|
| Login and sign-up | `login_start`, `login_finish`, `login_code`, `token_login`, `signup_start`, `signup_finish`. Answered by `login_challenge`, `second_factor_needed`, `signup_challenge`, `signup_pending`, `welcome` or `error`. |
| Password and login security | Changing the password (`change_password_start` and `change_password_finish`, answered by `password_challenge` and `password_changed`); second factors and approving a browser's login (`security`); the devices that stay logged in (`list_devices`, `forget_device`, answered by `device_list`); a one-time login for another device, such as a phone that scans it from the desktop (`login_link`, answered by `login_token`); and ending this connection's own login and nothing else (`end_login`). |
| Keys and devices | Publishing the account's identity key, device certificates and signed device list (`set_identity`, `set_device`, `set_device_list`; the server sends `identity_changed` and `devices`); linking a new device with a code (`link_start`, `link_fetch`, `link_answer`; `link_waiting`, `link_pending`, `link_answered`); and the sealed recovery copy (`recovery_put`, `recovery_get`, `recovery`). |
| The vault and inbox | The account's lists and settings, sealed with its key (`vault_get`, `vault_put`, answered by `vault`, `vault_saved` or `vault_conflict`; `vault_changed` when another device saved). The read marks, how far the account has read and heard each conversation, sealed with a key of their own and kept apart from the vault (`marks_get`, `marks_put`, answered by `marks`, `marks_saved` or `marks_conflict`; `marks_changed` when another device saved). Sealed notes left by others, such as contact invitations (`inbox`, `inbox_ack`). The people and servers whose notes the account does not take (`block`, answered by `blocked`). |
| Profile and history | The sealed profile (`set_profile`, answered by `profile_saved`) and how much history the account wants kept for it (`set_keep`, answered by `keep`). |
| Bots | Asking to have the account marked as a bot, a program and not a person, with a description of at most 500 characters (`bot_request`, answered by `bot_state`). An Admin approves it. |
| Reports | Showing the server's staff a person or a channel (`report`, answered by `report_sent` or `report_refused`). Taking a report back (`report_withdraw`, answered by `report_withdrawn`), the account's own reports (`sent_reports`), and being told once that the staff looked at one (`report_reviewed`). See [Reports](#reports). |
| Rooms | Everything about conversations, wrapped in `room` requests and events (below). |
| Channel limits | Public creation authority and the account’s pool of invite-only channels (`channel_limits`, answered by `channel_limits`). The answer has `public` and `private`, each with `allowed`, `used` and `most`. A `most` of 0 is no limit. A server counts only the channels its own accounts made on it. |
| Echo | The built-in test contact, `Echo`, which plays back what you said (`echo_start`, `echo_end`; `echo_granted`, `echo_started`, `echo_ended`). |
| Push | UnifiedPush or Web Push subscriptions for the inbox, for phones that are not connected (`push_subscribe`, `push_unsubscribe`). A connected app needs no push: what comes reaches it on the connection. Push is for when the app's connection is gone: Android or the phone maker stopped it, the app was closed, or the phone restarted and it has not connected yet. |
| Server invitations | Codes that let someone sign up (`invite`, with action `create`, `list` or `revoke`; answered by `invite_created` or `invites`). |
| Contact links | Tickets that let their holder send the account a contact request (`contact_tickets`, answered by `contact_tickets`). See [Contact links](#contact-links). |
| Local accounts | Keeping the account on its own server (`set_local_account`, answered by `local_account`). See [Local accounts](#local-accounts). |
| Server staff | `admin` requests, tagged with `"action"`. Each is answered by `admin_state`, `case_detail`, `server_channels`, `pair_ticket_created`, `notice` or `error`. Each request needs a least role (`AdminRequest::needs`), and each role may do what the roles below it may. The server refuses a request from an account whose role is below the one the request needs. Moderators: the state (`state`), public channels (`public_channels`), channel decisions (`public_channel_action` or `report_channel_action`), reports (`case_detail`, `resolve_report`, `delete_report`, `forward_report`), and warning an account or keeping it out of public channels (`warn`, `restrict`, `unrestrict`). Admins: sign-ups (`approve`, `reject`), bots (`approve_bot`, `reject_bot`), `disable` and `enable`, suspending an account (`suspend`, `unsuspend`), `announce`, `set_motd`, blocked channel names (`block_name`, `unblock_name`), one account's number of invite-only channels (`set_private_channels`), one public channel's number of members (`set_channel_members`), and making an account local (`set_local_account`). Owners: the server's settings (`set_settings`), its staff (`set_role`, for Moderators and Admins), restarts (`plan_restart`, `cancel_restart`), and pairing tickets (`pair_ticket`, see [Pairing two servers](federation.md#pairing-two-servers)). Owners themselves are made on the server, never from the apps. Warnings, suspensions and restrictions are [below](#warnings-suspensions-and-restrictions). |
| From the server | `announcement`, `motd`, `server_name`, `voice_limits`, `notice`, `error`, `admin_changed` (the account's role changed), `warning` (a warning to this account), `suspended`, `restart_planned`, `restart_cancelled` and `restarting`. |

### Server settings

`ServerSettings` is what the Owners change from the apps, kept in the
server's database. The server's configuration file gives the first
values. `set_settings` carries a `SettingsChange`: what it leaves out
stays as it was. The server checks every value:

| Setting | Range |
|---------|-------|
| `name` | At most 64 characters, one line, no control characters. Empty takes the name away. |
| `description` | At most 300 characters, one paragraph, no control characters. Empty takes it away. |
| `accent`, `accent_dark` | The color of links and buttons on the server's web pages, in their light and dark themes, kept as `#rrggbb`. The server reads any CSS color and refuses one with less than 4.5 to 1 contrast against that theme's background (WCAG 2.2 AA). Empty takes it away, and the pages' own color is used. |
| `signups` | `closed`, `approval` or `open`. |
| `talk_seconds` | The talk time limit, 1 to 600 seconds (`MOST_TALK_SECONDS`). The default is 60 (`DEFAULT_TALK_SECONDS`). Channels may set shorter ones. |
| `voice_quality` | The highest voice quality in the rooms the server hosts (`VoiceQuality`). It is `high` as a server starts. See [Rooms](#rooms). |
| `voice_packet_ms` | The shortest voice packets the server allows in the rooms it hosts: 10, 20 or 40 ms (`PacketLength`). It is 10 as a server starts. |
| `history` | `text_days` up to 3,650, `text_count` up to 1,000,000 a conversation, `voice_hours` up to 8,760, `voice_count` up to 100,000 a conversation. Zero keeps none. |
| `invites` | `members` (whether every account may invite, one person per invitation), `days` (1 to 365) and `per_member` (at most 1,000 waiting at once). |
| `announcement_days` | 1 to 365. |
| `refresh_hours` | Hours between refreshes of the keys of a room where something was said ([dues](#dues), `refresh`): 4 to 168 (`LEAST_REFRESH_HOURS`, `MOST_REFRESH_HOURS`). The default is 24. |
| `idle_days` | Days a device may be idle in a room's group before it is taken out (`idle`): 30 to 365 (`LEAST_IDLE_DAYS`, `MOST_IDLE_DAYS`). The default is 90. |
| `channels` | `public` controls listing private channels in the directory. `private` controls private creation. Neither grants public creation rights. `private_per_account`, `public_members` and `private_members` allow 0 for unlimited or up to 100,000. `auto_join` holds up to 20 public names. |

What could break the server or expose it, such as its domain, addresses,
certificates, storage, limits, logging and push, is set only in the
configuration file.

### Rooms

A room is one conversation: a channel, or two contacts. Its id, its auth
key and its wrapping key all come from a room key only its members know
(for a public channel, from the channel's name). A room id is 32 bytes
in base64url, 43 characters. Room requests and events travel inside
`{"type":"room","request":{...}}` and `{"type":"room","event":{...}}`
messages, tagged with `"type"` in turn.

- **Opening a room** proves knowledge of its key: the app signs the
  server's challenge with the room's auth key (`open`). The server then
  knows this connection is in that room, and answers `opened` with the
  connection's number in the room (`sub`), the others', the talk time
  limit, a channel's staff and rules, the history kept and the newest
  stored item's number. A room another server hosts is opened through
  the device's own server, with a proof that also names that server,
  the account and the time ([Federation](federation.md#opening)).
  `visibility` hides an invisible account's connection from the others
  in its rooms.
- **The group.** Each room holds an MLS group (RFC 9420) of its members'
  devices. The hub tracks the public tree and accepted changes.
  Sealed GroupInfo, a sealed self-join copy and each public commit
  have separate 256 KiB limits. The tree is at most 4 MiB, in parts
  of at most 256 KiB. Initial GroupInfo is visible only for the
  frozen starting epoch of creation.
- **Dues.** A signed state announces any removals. The nominee or
  an eligible talker checks each cause before committing the
  complete current batch by reference. See [Dues](#dues).
- **Notes.** Sealed notes, such as presence, go to the room's other
  connections or to one of them (`post`, `posted`). A note is at most
  4,096 bytes (`MAX_NOTE`).
- **Talking.** The app asks for the floor (`talk_start`, with a sealed
  note of who is talking and the voice quality it talks at). The server
  grants it (`talk_granted`), says the room is busy (`busy`) or refuses
  a Listener (`listen_only`), and tells the others (`talk_started`).
  Audio follows, then `talk_end`, and the others get `talk_ended`. The
  server ends talking past the talk time limit and tells the talker. A
  channel's staff may take the floor.
  The required `tail` on `talk_ended` is `"cut"` for an interruption,
  expiry, disconnect or other forced stop, even without a reason.
  A normal release uses `"empty"` for no packets or `{"final_seq":42}`
  for the highest number relayed (inclusive, starting at zero).
  A reason requires a cut. Release the floor immediately. On a normal
  end with audio, keep receiving only until the last eight numbers
  (or all numbers if fewer) arrived or 60 ms elapsed from the first
  end. A cut, invalidation or new turn in that conversation cancels
  the wait. Never extend it on duplicate events. End before wrapping.
- **Voice quality.** There are eight qualities, each a constant
  bitrate: `minimal` (Codec2, 1,200 bit/s), `ultra_low` (Codec2,
  1,600 bit/s), `very_low` (Opus, 8 kbit/s, narrow band), `low`
  (12 kbit/s), `medium` (18 kbit/s, wideband), `standard` (36 kbit/s),
  `high` (52 kbit/s) and `uhq` (ultra high quality, 72 kbit/s). The five
  lowest send each packet's sound twice (see [Messages](#messages)),
  so `medium` and `standard` each send 4,500 bytes of sound a second.
  Automatic quality starts at Standard. A person can choose High or UHQ
  where allowed.
  Three settings choose a quality, each within the one before. The
  server's Owners set the highest the server allows in the rooms it
  hosts (`voice_quality` in its settings, `high` as a server starts). A
  channel's staff set the lowest and the highest in its signed rules.
  Each device has its own choice. A device talks at its own choice,
  brought within the channel's range and then down to the server's
  limit.
- **Voice packets.** A packet of `standard` quality voice is 10, 20 or
  40 ms long, and a packet of `high` or `uhq` quality voice 10 or 20 ms. A short
  packet is heard sooner. It costs more data, as every packet carries
  about 111 bytes besides the voice. The lower qualities have one
  length each: 40 ms for `medium`, 60 for `low` and `very_low`, 120
  for `ultra_low` and 240 for `minimal`. At the lowest qualities it is
  the packets that cost, not the sound: `minimal` sends half as many
  as `ultra_low`, and is about 6 kbit/s with all that a packet carries
  where `ultra_low` is about 10. What is said is heard about a quarter
  of a second later for it.
  You choose 10, 20 or 40 ms, or leave it to the app. Each quality goes
  in the length nearest the choice that it has, so `high` and `uhq` go in 20 ms
  packets where 40 is chosen. Left to itself, the app measures how the
  connection does: packets lost, the round trip and how much it varies,
  and how fast the connection takes data. It sends longer packets when
  the connection does badly and shorter ones again when it does well.
  It may do so in the middle of a talk, between two packets. Nothing
  says so on the wire: an Opus packet says its own length, so an app
  plays every length, and all of them in one talk. What is said never
  changes a packet's length or size (see
  [Limits](encryption.md#limits)).
  The lengths are these for a reason. The copy that rebuilds a lost
  packet from the next one covers one Opus frame. A 40 ms packet of
  `standard` uses wideband to keep one frame. In 10 and 20 ms packets
  it can use fullband. A 40 ms fullband packet would be two frames and
  the copy could cover just the last 20 ms.
  The server's Owners may set the shortest packets the server allows
  (`voice_packet_ms` in its settings, 10 as a server starts), and an
  app sends none shorter in a room that server hosts.
- **What the server tells and counts.** `opened` gives the server's
  limits beside the talk time limit: the highest quality as `quality`
  and the shortest packets as `packet_ms`. `limits` gives all three to
  every connection in a room when an Owner changes one of them.
  A talk says its quality: `talk_start` carries it as `quality`. The
  server that hosts the room refuses a talk above the highest quality
  that it or the channel's rules allow, whatever its packet length.
  Where `medium` is the highest, `standard` is refused in 10, 20 and
  40 ms packets alike.
  The server cannot see the quality or the length of sealed sound, so
  it also counts the sound in each packet: the packet's size without
  the 45 bytes that sealing adds at most (it adds 41 to 45). It holds
  each talk to the most sound a second that the quality it says, or
  any below it, sends, and a quarter as much again. In bytes a second
  the qualities send 300, 400, 2,000, 3,000, 4,500, 4,500, 6,500 and
  9,000, from `minimal` to `uhq`. The limits are 375, 500, 2,500,
  3,750, 5,625, 5,625, 8,125 and 11,250. That is the same in packets of any length, so
  a talk may change its packets as it goes.
  The count is a backstop. A changed app could say one quality and
  send another that is no more data, such as `standard` in 40 ms
  packets said as `medium`. An app that keeps to the protocol says
  the quality it sends.
  The server also counts packets: what the shortest packets it allows
  come to in a second, and half as many again (150 for 10 ms packets,
  75 for 20 ms ones, and for 40 ms ones 75 where `high` or `uhq` is allowed and
  37 where it is not). It lets two seconds' worth through at once, for
  what a device held while it waited for the floor, and drops the
  sound past that. The count is kept from one talk of an account to
  its next. For a room another server hosts, that server's limits are
  the ones that count, and the talker's own server holds its people to
  them too.
- **Messages, nudges and stored history.** Sealed text messages
  (`message`, at most 16 KiB sealed, `MAX_MESSAGE`), nudges (`nudge`,
  `nudged`), fetching stored messages and voice messages (`history`,
  `missed`, `fetch_turn`; `history`, `missed`, `turn`, `turn_stored`),
  the keys of history for a joiner (`history_bundle`,
  `history_bundle_bad`; `history_bundle`),
  deleting stored items (`remove`, `removed`), and a contact
  conversation's history setting (`set_retention`, `retention_changed`).
  A live message can arrive before its group change. Its public MLS
  header can tell a device to wait for verification. It never proves
  membership or authorizes delivery. Keep pending ciphertext bounded
  and do not advance history past a pending message.
  One answer holds at most 200 items (`MAX_HISTORY_BATCH`) and 512 KiB
  (`MAX_HISTORY_BYTES`). The server keeps a voice message whole up to
  about 8 MiB (`MAX_STORED_TURN`): a talk as long as the longest talk
  time limit, ten minutes, at the highest quality in 10 ms packets.
  Frames past that are relayed live but not kept. A stored voice
  message is downloaded in parts that each fit one frame of the
  connection.
- **Channels.** The directory of public channels (`channel_find`),
  creating channels, public (`channel_create`) or invite-only
  (`private_channel_create`), with their first signed staff list and
  rules so they start with them, and signed rules and staff lists
  (`set_policy`, `set_admins`, `channel_changed`, `rules_outdated`).
  Each submission has a fresh 16-byte `edit` id. Carry it unchanged
  through federation and return it on `channel_changed`, `rules_outdated`
  and `error`. A move has no edit. A refusal identifies the room, edit
  and request type. Use `edit_unknown` when transport failed and the
  outcome cannot be known. Only a matching, verified policy confirms
  success. Ignore stale replies. A new submission after a conflict
  gets its own id.
  Also putting a connection out (`kick`, `kicked`), bans (`banned`),
  moving a channel to a new key (`move_channel`, `moved`), **Delete
  channel** by an Owner of the channel (`close_channel`, `closed`), and
  the channel's sealed welcome message (`set_welcome`, `welcome`).
- **Contacts.** Looking up an account's keys, devices, sealed profile and
  bot mark (`directory`, `directory_entry`), on the device's own server
  or through it on another ([Federation](federation.md)), with the proof
  that they are in that server's key log. Also reading this server's
  key log (`log_entries`) and checking two heads of a log against each
  other (`log_consistency`): see [Key
  transparency](encryption.md#key-transparency). Also leaving a
  sealed note in its inbox (`deliver`, `delivered`), and closing a
  contact conversation (`close`).
- **Push watches**. Send `push_subscribe` once per saved login to the home
  server. Both `watch` and `unwatch` carry only `room` and a device-chosen
  `watch` id. The home server consumes them locally, omits the id from
  forwarded opens and handles a host's room wake locally. Removing the
  login or sending `push_unsubscribe` removes all its watches.

A refused room request gets a room `error` naming the room and the
request's type, where the request named a room, so an app can tell its
own background requests from what the user asked for.

How the encryption inside rooms works is in
[How Hermod encrypts talk](encryption.md). What the server learns from
all this is in the [privacy design](privacy.md).

### Dues

For removals the host signs a state and the original MLS Remove
proposals. It asks a non-target device to act with a short lease.
A signed refusal leaves the cause and hold intact. An eligible device
that wants to talk can commit the same batch first. Wait for the
accepted change and recheck the new state before requesting the floor.

The signed commit AAD includes each distinct source once and binds
each target admission to its reference and source. Replay provides
the original proposals to resolve before staging. A repeated reference
to one Remove is harmless. Missing references, two different proposals
for one leaf and every Add are refused. A batch covers at most 64 leaves.
Later targets stay held until resolved or verifiably canceled.

The signed authority and membership checks for bans, kicks, delistings,
departures, guest expiry, account closure, idle devices and refused
joins apply on replay too. See [Who may take whom out](encryption.md#who-may-take-whom-out).
Room-key refresh, rules fetch and history delivery remain separate
tasks. A refresh renews the actor's own keys, at most once in four
hours. A verified renewal completes pending refresh work in that room.
An authorized history transfer uses a separate handoff key. Only the
complete bundle settles its request. A list of ids on a commit cannot
clear a request or release a hold.

### Reports

A report shows the staff of the reporter's own server a person or
a channel, and whatever was said that the reporter chose to copy out.
The staff are the server's Owners, Admins and
Moderators. The types are in `crates/hermod-proto/src/report.rs`.

```json
{ "type": "report", "report": {
    "id": "019b0f5e-7c3a-7abc-8def-0123456789ab",
    "about": { "kind": "person", "address": "sam@example.org" },
    "category": "harassment",
    "note": "This has gone on for a week.",
    "items": [
      { "seq": 41, "from": "sam@example.org", "at": 1765400000,
        "kind": "text", "text": "get lost" },
      { "from": "sam@example.org", "at": 1765400060,
        "kind": "voice", "millis": 8000, "audio": "T2dnUw..." }
    ],
    "room": "..." } }
```

- `id` is a UUID of version 7 that the app makes. A report sent twice
  is kept once.
- `about` is a person (`person`, with a full `address`), a public
  channel (`channel`, with `#Name@domain`), or an invite-only channel
  (`private_channel`, with its `room`).
- `category` is `spam`, `harassment`, `hate`, `sexual`,
  `impersonation`, `illegal` or `other`.
- `note` is the reporter's own words, at most 1,000 characters. It may
  be left out.
- `items` is what was said, at most 50 items. It may be left out. Each
  item names who said it and when, as the reporter's device read it. A
  `text` item holds the words, at most 2,000 characters. A `voice` item
  holds its length and, if the reporter included it, its recording as
  a plain Ogg Opus file. A `welcome` item holds a channel's welcome
  message. `seq` is the server's number for a stored item.
- `room` is the conversation the items were in, and `hub` the server
  that hosts it, if that is another.
- `forward`, `forward_with_name` and `forward_note` say whether the
  staff may pass the report on to another server, with the
  reporter's address, and with the note
  ([Federation](federation.md#reports-across-servers)).

A report holds plain text and plain audio only. It never holds a signed
message, a signature, a key, an encrypted frame or a message id, so
nothing in it can be checked against anyone's keys. It is a claim that
the staff weigh, not proof of who said what. The staff see
the items the reporter chose and nothing else of the conversation. All
the recordings in one report are at most 700 KiB together, which keeps
the message under the frame limit.

The server answers `report_sent` with the `id`. If it does not take
the report, it answers `report_refused` with the `id` and a `reason`
to show, such as "You have sent many reports recently. Try again
later." The app keeps a refused report as a draft on the device. If the
account has an open report about the same person or channel that it
sent within the last day, the server keeps no second report: it adds
the new items and the new note to the first, and `report_sent` carries
`added_to` with the first report's id. The
reporter takes a report back with `report_withdraw` while it is open;
the server deletes what it held and answers `report_withdrawn`. If
its staff had passed the report on to another server, it tells that
server to do the same ([federation.md](federation.md), "Reports across servers").
`sent_reports` lists the account's reports as the server still knows
them: what each was about, its category, when, and whether it is
`open`, `resolved` or `withdrawn`. When a staff member resolves a report,
the server sends `report_reviewed` to the reporter's devices once, with
the `id` and what it was about. It never says what the staff did.

Staff get open case summaries in `admin_state`, oldest first. Each
gives the case id, category, subject, time, state and forwarding consent.
An invite-only channel has the generic subject `private_channel`.
`more_reports` counts eligible cases that did not fit. Staff request
`case_detail` with the case id to see submitted evidence. The server
checks access again. A voice item gives the number of bytes held
(`kept_audio`). Neither message carries a private room id. Staff
answer one with `resolve_report` and an `outcome` of `acted`,
`no_action` or `false`, delete one with `delete_report`, and pass one
on with `forward_report`.

For a private channel on another server, a member can request
an opaque case reference from its host under a bound room session.
Use a `Control` attempt and `Change::CaseRoute` with the verified
channel and a fresh random case number equal to the attempt id.
The signed request carries no evidence or local report id. Check
the reply against the exact request digest, host and case number.
Include the returned `route` only in a report for that same private
channel if forwarding is permitted. Missing proof still permits
review of the complaint. It grants no authority to act on a channel.

#### Reports to a channel's staff

A channel's staff are the members on its signed roster: its Owners,
Admins and Moderators. They are not the server's staff. A reporter may
send them the report too, for a person in their channel.

The app writes a `ChannelReport` and seals one copy to each staff
member's inbox key, as it seals an invitation, and leaves each copy
with `deliver`:

```json
{ "kind": "channel_report",
  "id": "019b0f5e-7c3a-7abc-8def-0123456789ab",
  "room": "...",
  "about": "sam@example.org",
  "category": "harassment",
  "note": "This has gone on for a week.",
  "items": [
    { "from": "sam@example.org", "at": 1765400000,
      "kind": "text", "text": "get lost" } ],
  "at": 1765400100 }
```

- It holds text only: no recording and no welcome message. As JSON it
  is at most 4,048 bytes, so that the sealed note fits the 4,096-byte
  limit for notes. The app leaves out the items that do not fit and
  says so before sending.
- `from` is the reporter's full address. It is there only if the
  reporter chose to give it.
- `about` and `from` are addresses and nothing else: a name an account
  can have, `@`, and a domain a server can have, with no spaces. An
  app drops a report where either is anything else.
- `id` is the copy's own. It is not the `id` of the report the
  reporter's server keeps. The same id would let someone who is on
  the channel's staff, and who reads reports for a server, match the
  two and learn from one what the reporter left out of the other.
- A staff member's app keeps 100 of them for one channel. Past that,
  it deletes the oldest report about the person whom the most reports
  are about, so that many reports about one person do not push out a
  report about another.
- Nothing in it is signed, and it holds no key. Unlike an invitation,
  it cannot be checked against anyone's keys. What it says, and who it
  says wrote it, are claims.
- A staff member's app keeps it only if the account is on the roster
  of a channel with that `room`, and the channel's rules take reports.
  A channel's rules turn reports off with `no_reports`. Apps then do
  not offer to send one, and staff's apps drop any that come.
- The servers see that a note went from the reporter's account to a
  staff member's account. They do not see what it says. The limits on
  notes from one account apply.

### Confirming a contact

Use `ContactIdentity` with the authenticated directory identity to
resolve the current lifetime before offering a contact. The inviter
starts the private group and seals a signed `Pair` into the invitation.
It names the host, room, creation, generation and both accounts.
A profile update carries no authority to establish a contact.

After checking the expected pair and choosing to accept, the recipient
signs the digest of the exact invitation. Submit both records with
`ConfirmContact` on a bound session. The host verifies the current
lifetimes, standing, scope and closure routing in the activation write.
Both parties can recover the same `ContactConfirmed` result with
`ContactStatus` and the invitation digest. Verify both signatures and
the host receipt against the expected pair and trusted key history.
Until then show “Waiting for contact confirmation.” Send only after
ordinary admission also succeeds. A reply never starts a microphone.

On account closure the surviving peer checks the `ContactEnded`
notice against that invitation, notice id, host signature and the
home's signed final standing for the exact other account. Acknowledge
only after saving the result. Keep the peer's own copy of past messages.

### Contact links

A contact link lets whoever holds it send one account a contact
request that the account's devices show, whatever requests the account
takes otherwise. It is written `hermod://contact/DOMAIN/NAME#TICKET`.
The ticket is 16 random bytes the account's device made, in the
fragment, which browsers and servers do not send on. The server keeps
the ticket's hash and never the ticket, as for a join ticket.

`contact_tickets` carries a `request`, tagged with `do`:

| `do` | Fields | What it does |
|------|--------|--------------|
| `create` | `hash`, and each optional: `label` (at most 64 characters on one line), `expires_in` (seconds, at most 366 days), `uses` (1 to 100,000) | Keeps a ticket with that hash. An account has at most 100 open tickets, and makes at most 20 at once and 60 an hour after that, counted together with the join tickets it makes. |
| `list` | none | The tickets that still let someone send a request. |
| `revoke` | `id`, optional | Revokes that ticket, or every ticket when there is no `id`. |
| `use` | `ticket`, `from` | A contact request from the account at address `from` came with `ticket`: does it hold? The server counts one use for each sender, however often and from however many of the account's devices it is asked about that sender. |

The server answers with `contact_tickets` and an `answer`, tagged with
`did`: `created` (`id`, `hash`), `list` (`tickets`, each as a join
ticket is listed), `revoked` (`count`) or `checked` (`from`, and
`refused` if the ticket does not hold: `unknown` for one that was
revoked or never made, `expired` or `used_up`). A request the server
cannot take is answered with `error`.

Whoever follows the link puts the ticket in the sealed contact request,
so no server on the way sees it. The receiver's device asks its own
server with `use` when the request is one it would not show otherwise.
A ticket that does not hold changes nothing: the request is treated as
one that came with no ticket.

### Local accounts

`set_local_account` (`on`) makes the account local to its server, or
lets it reach other servers again. The server tells every connection
of the account with `local_account` (`on`, and `locked` when the
server's Admins set it): after `welcome` at each login while the
account is local, and when it changes. A connection that is not sent
it has an account that is not local. While `locked`, the server
refuses the account's own `set_local_account` with an `error`.

A server's Admins make one of its accounts local with the `admin`
request `set_local_account` (`name`, `local`). The staff's list of
accounts marks a local account with `local`.

What a local account can and cannot do is in
[Federation](federation.md#local-accounts).

### Warnings, suspensions and restrictions

Staff act on accounts, never on what was said. Each action is an
`admin` request, and the server answers with a line for the one who
asked, or an `error`.

| Request | Least role | What it does |
|---------|-----------|--------------|
| `warn` with `name` and `text` | Moderator | Sends the account a `warning`: `id`, `at` and the `text`, at most 1,000 characters. The server sends it once to the account's own apps, at once if one is logged in and at the next login otherwise. Only an account of this server can be warned. |
| `suspend` with `name`, `seconds` and `reason` | Admin | The account cannot log in for `seconds` from now, from one minute to five years. Its connections get `suspended` and are closed. The suspension ends by itself. |
| `unsuspend` with `name` | Admin | Ends a suspension early. |
| `restrict` with `name` and `reason` | Moderator | Keeps the account out of public channels. |
| `unrestrict` with `name` | Moderator | Lets it into public channels again. |

`warn`, `suspend` and `restrict` may carry `report`, the id of the
report they answer. The server notes it in its record of staff actions.

`suspended` carries `until`, a Unix time, and the `reason` if staff
gave one, at most 500 characters. A login that would otherwise have
worked gets `suspended` in place of `welcome`. A device keeps its login
while the account is suspended: the same token works again once the
time has passed. While it is suspended the account is not in the
directory, as a disabled account is not, so other people's apps take
its devices out of their conversations until it is back.

Staff request `public_channels` to get `server_channels`. Each hosted
public channel has a name, a random 16-byte `reference` in base64url and
a `revision`. The reference expires with that channel. Listing an
invite-only channel in the user directory gives staff no reference.

`public_channel_action` takes that reference. `report_channel_action`
takes the `id` of a verified case instead. Both take the current
`revision`, an `operation` UUID for retries and a `change` of kind
`suspend` (optional reason), `lift` or `delete` (explicitly confirmed).
Only the case route can reach an invite-only channel. The host checks
authority, binding and revision at the write. A contact complaint
confers no channel authority. Server staff cannot change individual
membership. While a
channel is suspended, `open` for its room is answered with
`channel_suspended` in place of `opened`, and everyone who has the room
open when it is suspended gets `channel_suspended` too. It carries the
`room` and `server`, the domain of the server whose staff did it.
Nothing is deleted: the history the server keeps, the rules and the
encrypted group stay, and the channel opens again as it was when the
suspension is lifted. The staff's list of channels marks a suspended
one with `suspended`. Between servers, a server that hosts a suspended
channel answers another server's `open` for it the same way, and that
server passes `channel_suspended` on to the device.

A server's staff suspend and lift a suspension, and delete a channel,
but never take it over or give it to another account. A channel belongs
to its Owners, named on its signed staff list, and only an Owner signs
the next one (see [Encryption](encryption.md)). There is no request
that changes a channel's Owners for the staff, and a server cannot make
one that devices take. Lifting a suspension gives the channel back to
its own Owners, who can hand it to a member themselves.

An invite-only channel takes a new member only with a join ticket.
`create_ticket` makes one for a `room` the connection has open: `hash`
is the hash of a ticket the device made, and `key` is the ticket's
public key (below), with its terms, each optional:
`expires_in` (seconds, at most 366 days), `uses` (1 to 100,000),
`label` (at most 64 characters on one line), `guest` (seconds, at most
30 days) and `listener`. Every server and app checks the terms with the
same code, `TicketTerms::checked`. Any member may send it, unless the
channel's rules have `no_member_invites`.

A ticket has a key of its own: an Ed25519 key whose seed is a SHA-256
over the label `join ticket key` and the ticket. Whoever holds the
ticket can sign with it. `key` is its public half. It tells nothing
about the ticket.

The maker's device signs the ticket, whoever makes it. `made` is the
Unix time by the device's clock, and `signature` is by the account's
identity key over the label `join ticket`, the room, the maker's
address as servers compare addresses, the hash, the ticket's key, the
terms written
`expires=N uses=N guest=N listener=yes label=LABEL` (with `no` for a
term that is not set, and the label base64url), and `made`, in the
form every signed structure has (`keys::signed`). The signature names
every term.

The server that hosts the channel takes a ticket only with a
signature, and only if `made` is within 300 seconds of its own clock.
For an account on the channel's staff it checks the signature against
the key in the signed staff list, and refuses one that does not fit
the terms sent. For any other member it keeps the signature as sent:
the key that counts is the one in the member's devices' credentials in
the encrypted group, which no server sees, so the members' devices
check it (below). A server that passes the request on therefore cannot
change a ticket's terms, and cannot make a ticket in the name of a
member, staff or not, that the members' devices take.

The server revokes a maker's tickets when the maker leaves the
channel, is kicked or is banned by the channel's rules.

`kick` (`room`, `action`) puts an account out of a channel's room,
every connection of it. `action` is a `SignedChannelAction` of kind
`kick`, signed by one of the channel's staff for this room, the
group's id and its epoch on the signer's device, and the account's
address as servers compare addresses. The server takes it within five
minutes of its time (`at`). The server refuses it for an account of the signer's own
level or above, with "You cannot kick someone with the same or a
higher role in this channel." Each connection that is put out gets
`kicked` (`room`). In a
public channel the account can open the channel again. In an
invite-only channel the account is no member from then on, whether or
not it was connected. Its place is free, and it opens the channel
again only with a fresh join ticket.

For an occupied group the host proposes Removes for admissions
covered by the signed action at its epoch. A later admission is
separate. For a ban the host checks the current signed policy against
the tree. Every member checks the backing and
the exact targets on delivery and replay. A change of rules alone
never authorizes a device to choose removals.

`create_ticket` is answered with `ticket_created` (`room`, `id`,
`hash`). `list_tickets`
is answered with `tickets`: every open ticket's `id`, `by`, `label`,
`created_at`, `expires_at`, `uses_left`, `used`, `guest` and `listener`
for a channel Admin
or Owner, who signs `ticket list`, otherwise those the account made.
`revoke_ticket` (`room`, `id`) revokes one's own ticket, or any with an
Admin's signature over `ticket revoke ID`; `revoke_tickets` revokes all
of a channel's, with an Admin's signature over `ticket revoke-all`. Both
are answered with `tickets_revoked` and a `count`. A channel has at most
100 open tickets.

A channel lives on one server only unless it was opened to other
servers ([Federation](federation.md#channels-on-one-server-only)). The
device says which it looks for when it finds a public channel:
`channel_find` may carry `reach`, `local` or `federated`, and with
neither finds either. The answering `channel` event has `local` for a
channel that lives on the server only. A channel that is made to live
on its server only has rules that name the server in `local_to`. After
`opened`, the server sends
`channel_open` (`room`) to an account of the channel's own server for a
channel that other servers can reach. A channel it is not sent for
lives on that server only. Accounts of other servers are not sent it:
every channel they open is one they can reach.

A server has a public list of channels. `channel_list` asks for it,
this server's or with `domain` another's, and is answered with
`channel_list`: up to 500 `channels` by name, and `more` if the server
has more. Each has a `name`. A public channel has nothing else. An
invite-only channel that its Owner put on the list has `invite_only`,
its `description` if it has one, and `requests` if its Admins take
requests to join. A channel that lives on the server only has `local`,
and only the server's own accounts are sent such a channel.

`list_channel` (`room`, `name`, `description`) puts an invite-only
channel on the list, signed by one of its Owners over `list NAME
DESCRIPTION`, each base64url. The account must be one that may make
public channels on the server (`ChannelRules::public`). The name must
be free among the server's public and listed channels, and the
description has at most 200 characters. Sent again, it changes them.
`unlist_channel`, signed over `unlist`, takes the channel off. Both are
answered with `channel_listed` to everyone in the room: the `room` and
its `listing` (`name`, `description`), or none. A member's device gets
`channel_listed` after `opened` too, for a channel that is listed. The
channel stays invite-only: its key is random, its name is on the list
only, and a new member needs a join ticket. `channel_find` answers the
name of a listed channel with `invite_only`, and nobody joins it by
name.

`ask_to_join` (`name`, or `#Name@domain` for another server's channel)
asks the Admins of a listed channel to let the account in. It is
answered with `asked` and a `result`: `sent`, `waiting` (asked before,
no answer yet), `not_listed`, `closed` (the channel's rules have
`no_join_requests`), `member`, or `too_many`. The channel's server
keeps the asker's address and the time, for 30 days at most and 100 for
one channel, of which at most 25 are from accounts of any one other
server, and counts asking like leaving notes for the limits on how
often. An account the channel bans is answered as anyone is, `sent`
and then `waiting`, and its request is never shown to the channel's
Admins. It sends `join_requests` (`room`, `waiting`: each `from`,
`at` and `token`) to the channel's Admins and Owners in the room after
`opened` and whenever the list changes. An Admin's device lets the asker in
with an invitation, which carries a join ticket for one account, or
leaves the asker a note that says the request was declined (below).
Either way it sends `answer_join_request` (`room`, `who`), signed by
the Admin over `join request WHO` (base64url), and the server takes
the request off the list. The server is not told which it was. The
same account can ask the same channel again a day later. Between
servers, the asker's server passes `ask_to_join` to the server that
hosts the channel with the asker's address and the token, and passes
the answer back.

`ask_to_join` carries `token`: 16 random bytes, base64url, that the
asker's device makes for this request and keeps with it. The servers
on the way and the channel's Admins see it. An Admin's device puts it
into the answer: an invitation that answers a request carries it as
`request`, inside what the Admin signs, and the note for a declined
request carries it as `token`. The asker's device takes either as the
answer to its request only if the token is the one it made, compared
in the same time whatever the bytes. Without it, an invitation that
names a channel the account asked to join is an invitation from
whoever sent it, and falls under the account's setting for who may
invite it; a note that declines is dropped.

The note for a declined request is JSON, `{"kind":"join_declined",
"hub":"example.org","channel":"General","token":"..."}`, sealed to the
asker's inbox key and left with `deliver` like an invitation. Nothing
in it is signed and nothing names who declined. An app takes it only
for a request it made and still waits on, with that request's token,
and forgets the request.

No request carries a ticket, and no server ever sees one. An account
that is not a member yet joins with what its device signed for the
ticket. `open` carries it as `accept`:

```json
{"address":"sam@example.net","ticket":"HASH","seconds":3600,
 "listener":true,"at":1700000000,"signature":"...","proof":"..."}
```

`ticket` is the ticket's hash. `seconds` is the length of a guest pass
and is left out for a ticket that is none. `listener` is there for a
listen-only ticket. There are two signatures over the same fields: the
room, the address as servers compare addresses, the ticket's hash, the
seconds, whether it is listen-only, and the time, in the form every
signed structure has.

- `signature` is by the account's identity key, under the label `join
  accept`. The account agrees to the ticket's terms.
- `proof` is by the ticket's key, under the label `join proof`. The
  device holds the ticket.

The server that hosts the channel finds the ticket by the hash. It
takes a new member only if `proof` checks out against the ticket's
`key`, and `accept` is for this room, this account and the ticket's
own terms, was signed within 300 seconds of the server's clock, and
checks out against the identity key the account publishes. For an
account of another server it asks that server for the key, as for any
lookup. It then counts one use and answers `opened`. Otherwise it
answers `ticket_refused` with the `room` and `why`, and counts no use:

| `why` | Meaning |
|---|---|
| `needed` | The account is not a member and sent no `accept`. |
| `unknown` | The channel has no such ticket, or `proof` is not by the ticket's key. |
| `expired` | The ticket lasted until a time that has passed. |
| `used_up` | The ticket let in as many accounts as it was made for, or this account joined with it before. |
| `terms` | `accept` does not fit the ticket's terms, the account or the time, or its `signature` does not check out. |

An account that is a member, which it stays for 365 days after it last
opened the channel, or is on its staff, needs no ticket, and an
`accept` it sends is not counted. A ticket lets one account in once.
An account that is no member any more, because it left, was kicked, or
stayed away for 365 days, and signs for a ticket it joined with
before, is answered `used_up`. Between servers the server that hosts
the channel checks all of this: the other server passes `open` on with
`accept` as it came.

The server keeps `accept` and the ticket's record with the membership.
`opened` carries both for such an account, at every open: `ticket`,
the record, with the ticket's `hash` and `key`, its terms, `by` (the
maker's address), `made` and the maker's `signature`, and `accept`.
The device seals the exact signed invitation note (at most 2,048
bytes before padding) with the room key before putting it into the
public self-join's authenticated data. Members require a separate
room-sealed copy of that same commit and verify both on replay.
They independently check the admission and any listener restrictions.
The host enforces access from the separate request.

In a room that a channel moved to, the ticket a device shows is the
one the move carried. The Admin whose device moves a channel to an
invite-only room makes a ticket for the new room, with no terms, and
signs its record. It puts both into the sealed move note as `pass`,
beside the new key: `{"ticket":"...","record":{...}}`. No server is
told of this ticket. Only the members of the group the channel leaves
can open the note. Each keeps the pass with the channel. In the new
room its devices sign an `accept` for the ticket and show it with the
record, for as long as the channel is there. The record a member
joined the old room with names the old room, and counts for nothing in
the new one.

A member's device judges every device that comes into the group of an
invite-only channel by a change of its own. It keeps the newcomer
without a ticket in two cases only:

- the account had a device in the group just before the change, under
  whatever identity key: an account that changed its keys comes back,
  and the members' apps say that its keys changed;
- the account is on the channel's signed staff list, with the identity
  key in the newcomer's credential.

Anyone else stays only if all of this holds:

- the change carries a ticket record for this room;
- the record's maker had a device in the group just before the change,
  or is on the channel's signed staff list, and the record's signature
  checks out against that account's identity key, from the group or
  from the staff list;
- the maker may make such a ticket: the maker is on the staff if the
  rules have `no_member_invites`, is no guest, and if the maker is a
  Listener the ticket is listen-only;
- the change carries an `accept` that is for this room and this
  account, checks out against the identity key in the newcomer's
  credential, names the record's hash and terms, and has a `proof`
  that checks out against the record's `key`.

Otherwise the device takes the newcomer out of the group, as it does
someone the rules ban, and tells its user why. So the key of an
invite-only channel alone gets nobody into its group, whatever the
server that hosts the channel lets in. A ticket that a server made up
in a member's name lets nobody stay. Nor does a real ticket's record,
which the server that hosts the channel has: without the ticket itself
nobody can make the `proof`.

What this means for members:

- A member who was kicked from an invite-only channel needs a new
  invite link to come back. The server that hosts the channel refuses
  the link the account joined with before, and the members' devices
  take out an account that shows no ticket.
- So does a member who has no device left in the group: one who lost
  every device and started over with new keys, whose `accept` no
  longer checks out, and one whose devices were all taken out.
- A member whose only device was taken out of the group by another
  member, with no cause, comes back by itself when the ticket it
  joined with still checks out: its maker is on the staff, or still
  has a device in the group. Otherwise that member needs a new link
  too.

What stays with the server that hosts the channel: it counts a
ticket's uses, ends it at its time, and refuses a ticket to an account
that used it before. The members' devices cannot count uses, and a
change carries no time that they can trust. So a hosting server that
works with a former member could let that account in again with the
record it once joined with, or with the record a move carried, for as
long as the record's maker is in the channel or on its staff. A ban is
in the channel's signed rules, and holds whatever the server does.

An Admin's or Owner's device can close this for an account it kicks:
it sends `kick`, and then `move_channel` once none of the account's
devices is in the group (**Kick and change key**, see `encryption.md`). No
message is new. The move note is sealed for the members who are left,
and the record the kicked account holds names the room the channel
left, so it counts for nothing in the new one.

A device judges a join as it applies the change that made it, and not
later. A device that comes into the group afterward does not judge
the joins before its own, and nothing a server could hand it would
let it do that without taking out members who joined properly. The
record and `accept` say who made the ticket and who joined with it.
They do not say that the maker had a device in the group at that
time, and the group as it is now does not say so either: the maker
may have left since, may have new keys, or may have become a guest or
a Listener. So a later device relies on the devices that were in the
group at the time, which took out a newcomer whose ticket did not
check out. It judges every join from its own on, which includes a
new join by an account that was taken out. The same holds for a group
that is made again: nobody judges the device that made it.

#### Guest passes

A ticket made with `guest` is a guest pass: whoever joins with it is a
member for that many seconds from joining. A link to the channel says
so, with `?guest=SECONDS` before the fragment, and the app says so
as it joins. The guest's `accept` (above) names the seconds.

`passes` (`room`,
`guests`, `listeners`) goes to a connection after `opened` when the
channel has guests or ticket Listeners, and to the room when that
changes. Each guest has `address`, `until` (the end by the server's
clock) and `accept`.

When a pass ends the server puts the guest's connections out with
`guest_ended` (`room`) and records the cause before releasing the
place. The `guest` field on an advance or restart carries the guest
device's signed link to the admitted leaf and head, a commitment to
all three signatures, and the padded, room-sealed original join note.
The Remove backing carries this link with the original authority. A
member's device takes a guest out of the encrypted group only if all
of this holds:

- `accept` has the guest's signature, and it checks out against the
  guest's identity key as the device knows it.
- The pass has ended by the device's clock with 300 seconds of skew.
  A bare acceptance expires after 86,400 seconds. Later removal needs
  the exact signed admission, verified ticket and issuer at issue,
  matching account lifetime and uninterrupted guest terms through
  every move or restart. Missing, conflicting or superseding evidence
  blocks the old removal. Replay checks the facts at the action.
- The channel's signed rules do not list the account under `kept` with
  a time at or after the signature's.
- The account is not on the channel's staff, and is not the device's
  own.

The server's word alone takes nobody out of the group. The channel does
not move to a new key after a guest's pass ends: the removal gives the
group fresh keys (see encryption.md, Guest passes).

`keep_guest` (`room`, `action`) makes a guest a member whose time does
not end. `action` is a `SignedChannelAction` of kind `keep_guest`,
signed by an Admin or Owner, and the server keeps it with the
membership. It is answered with `passes` to the room. The Admin's device
also signs new rules that list the account under `kept` with the time,
so the old signature for the pass takes the account out of nothing
afterward, whatever a server says. An entry under `kept` stays for as
long as the list has room: the rules hold at most 200 entries, and
whoever signs the rules when the list is full leaves out the oldest.

#### Listeners

A Listener hears and reads in a channel, and does not talk, write or
react. The channel's signed rules list them under `listeners`, at most
1,000. Each entry is a mark of the address, not the address: the first
16 bytes of the SHA-256 of the label `listener` and the address as
servers compare addresses (`listener_mark`), base64url, 22 characters.
A device and a server find out whether an address is listed by making
its mark. A thousand marks take about 25 KiB of the 64 KiB a channel's
rules may have (`MAX_POLICY_BYTES`). The server that hosts the channel
refuses a Listener's `talk_start`, `message` and `nudge` with
`listen_only` (`room`, and `press` for a floor request).

Each member's device takes nothing new from a Listener: no audio, no
message and no reaction, whether it comes live or a server kept it.
What the device already has stays. No clock and no time in the content
decides this, so a Listener's device that lies about the time, with a
server that helps, gets nothing through: there is no kept content from
a Listener that a device still takes. The cost is that a device that
did not yet have what a Listener said before being listed does not get
it while the Listener is listed. Someone on the channel's staff is
never a Listener.

A ticket made with `listener` is listen-only, and its link says so
with `?listen=1`. The account's `accept` says so too, under the
account's own signature. The server keeps it with the membership,
sends it in `passes` under `listeners`, and refuses the account the
floor and its messages as above. A member's device holds the account
to it, as it does a Listener in the rules, when it has an `accept`
that names this room and says `listener`, the signature checks out
against the account's identity key, and the channel's signed rules do
not list the account under `kept` with a time at or after the
signature's. A device gets the `accept` with `passes` or with the
change that brought the account into the group, and keeps it while
the room is open: a server that later leaves the account out of
`passes` frees nobody. The server's word alone makes nobody a
Listener. An `accept` names its room, so it holds nobody in the room a
channel moves to: the Admin's device that sends `move_channel` puts
each account in the group that it holds to a listen-only ticket on the
`listeners` of the rules it signs for the new room.

`clear_listener` (`room`, `action`), with a `SignedChannelAction` of
kind `clear_listener` signed by an Admin or Owner, has the server
forget that the account joined with a listen-only ticket, and is answered with `passes` to the
room. The Admin's device also signs new rules that list the account
under `kept` with the time, as for a guest it keeps. For an account on
the `listeners` of an invite-only channel's rules, an Admin's device
sends `clear_listener` as well as the rules without it: the account
may have joined with a listen-only ticket before the channel moved,
which the server still holds it to.

A channel has only so many members: the accounts that opened it in the
last 30 days. The most is the hosting server's number for its kind, 100
for an invite-only channel and 1,000 for a public one as a server
starts, or a public channel's own number. Admins set it with
`set_channel_members` (`reference`, `revision`, `operation` and `most`, 0 for no limit, left out for
the server's number again). When a channel has that many and an account
that is not one of them opens it, `open` is answered with `channel_full`
in place of `opened`, with the `room` and `members`, how many it has. An
account that is counted already opens it as before. Accounts of other
servers count like any other, and between servers the server that hosts
the channel answers another server's `open` the same way, which that
server passes on to the device. The staff's list of channels gives a
channel's own number as `members_most`.

An account may have made only so many invite-only channels on its
server and still have them: the server's number, or the account's own,
which the server's Admins set with `set_private_channels` (`name`, and
`most`: 0 for no limit, left out for the server's number again).

An Owner's device makes a pairing ticket and sends its hash with the
`admin` request `pair_ticket` (`hash`, and `expires_in` in seconds if
it is not to last 30 minutes, at most a day). The server keeps the
hash and answers with `pair_ticket_created` (`hash`, `expires_at`), or
with an `error` when federation is off. What the ticket does is in
[Federation](federation.md#pairing-two-servers).

A member's place is given up in three ways. `leave_channel` (`room`)
says the account leaves the channel for good. The server forgets the
membership and stops following the room for the connection, as `leave`
does, and there is no answer. Each device independently sends a
signed departure naming its own occupied admission, even when it
returns later. Retry until the host acknowledges that exact request.
The hub proposes the Remove. A room id or leaf number alone cannot
authorize it. An invite-only channel then takes the
account back only with a new join ticket. An app sends it when its
user leaves the channel, and plain `leave` when it only closes the
room or disconnects the channel.

Leaving a channel ends participation. A capacity count cannot prove
that the last eligible member is gone. The channel and the Owner's
responsibility continue until an explicit authorized disposition.
A sole private Owner can hand over to a consenting local member or
delete the channel. A public channel can have several local Owners.
Co-owners continue when a departing Owner settles their own role.
A moderator may be remote and never inherits through that role.

A ban ends membership and revokes any pending or accepted designation
for that place. A later return cannot restore the earlier acceptance.

The accounts of one other server hold at most half of a channel's
places, rounded up, so that no one server can fill a channel. When a
server has that many in a channel and another of its accounts opens
it, `open` is answered with `channel_full` with `from_server` set,
and `members` is then how many accounts of that server the channel
has. A channel with no limit has no such share.

A restricted account gets `restricted` in place of `opened` for a
public channel, and for each public channel it has open when it is
restricted. `restricted` carries the `room` and `server`, the domain of
the server whose staff restricted it. The server also refuses to create
a public channel for the account. Contacts and invite-only channels are
not touched.

- For an account of its own, a server keeps it out of every public
  channel, wherever the channel is hosted: it does not pass the
  account's `open` on to another server.
- With the full address of an account on another server, such as
  `kim@example.net`, a server keeps that account out of the public
  channels it hosts itself. The account's own server is not told why.
- The restriction is enforced by the server only. The account's
  devices stay in a channel's encrypted group until one of the
  channel's staff bans the account.

A warning and a suspension's reason are written by staff and are not
end-to-end encrypted: the server is their sender. Neither names a
reporter, and neither holds anything from a report unless staff typed
it. There is no request for appealing. Staff lift a suspension with
`unsuspend` and a restriction with `unrestrict`.

## A device acting in a room

The version 1 records in `binding` distinguish the account incarnation,
the stable channel, its room generation and the MLS group. A new owner
or a channel move does not create a new channel. Reusing a name does.
A group id starts with the 43-byte room id and a zero byte and ends
with 16 random bytes. An admission identifies the signer, certificate
keys, leaf and the required admission epoch. Epoch zero identifies the creator.

The host issues a single-use 60-second challenge bound to its session,
the two domains, the authenticated account, its identity and the room.
Take it from the session before checking the answer. Check the device
id and key against the login and the latest verified signed list.
Match its exact key log digest as well as its version. The
home forwards the proof intact. The host verifies the device signature,
certificate and membership binding even on a local connection. Drop the
binding on expiry, disconnect, a key change or a new list.

Keep the same one-minute deadline for the proof and the challenge.
An idle open room needs no periodic request. After a confirmed
device's proof expires, a change to the room's public state can
prompt another challenge on that connection. Send no state or
nomination on the strength of an expired proof. Answer only for
the expected open room, host, home and login. Request state again
after binding and catch up from the last verified epoch.

Before sending, renew a short or expired proof on demand. During
a long turn request a fresh challenge halfway through each minute.
An outstanding challenge does not extend or revoke the old proof.
Continue an uninterrupted turn only after a successful check of
the same device, signed list, membership, authorization and live
floor before the old deadline. Otherwise stop, discard unfinished
audio and require a new press. No answer starts a microphone.

Each change signs the binding, operation, group, base epoch, both
revisions, random attempt id and a digest of the exact submitted bytes
including any part manifest. Scope and payload have separate length
delimiters. The attempt uses the protocol struct's compact JSON field
order. The submitted bytes are never reconstructed from decoded data.
Check the signature and current list again at acceptance. Changing a
hold or evidence invalidates the old revision even at the same epoch.
To query or retry after reconnect, keep the original attempt and body
and prove the new session. A signature alone grants no access.

### Repeated Remove references

Compare the distinct Remove references OpenMLS resolves with the
active batch. Repeating a reference in a signed member commit has one
effect on the tree. Keep the original bytes for replay. Reject two
distinct proposals for one leaf and every Add. A missing reference
blocks staging until its original proposal arrives. Never infer the
number of wire entries from a staged queue or use private Serde fields.

The sender, path, exact targets, attempt, revision and authenticated
backing still have to match. One proof mapping per distinct reference
is required. The signed example in `hermod-e2ee/tests/repeated_remove.rs`
checks the sender's tree against independent observer, live and offline
processing. Both copies of the receiving member derive the same epoch
authenticator. Only public MLS messages and the public result tree
are in the fixture.

## Account and channel authority

Use the exact signed JSON in `record::Signed`. The signature covers
the record's purpose and length-delimited bytes. A change binds its
operation, acting account, uninterrupted assignment, channel creation,
host, control revision and roster, rules and predecessor proof digests.
A new holding gets a new assignment even for a returning Owner.
Bind private or public visibility to this head. Owners have accounts at
the channel host. Public channels may have several Owners. A private
channel has exactly one. Moderators may be remote. Check every roster
against the host and visibility, including creation and a change of key.
A plain roster edit cannot substitute for a signed transfer.
For private channels independently check the incoming account still
holds a place in this channel at offer, acceptance and execution.
A contact, old account lifetime or place elsewhere gives no right.
Leaving the channel or server lapses the offer and triggers a durable
`SuccessorLapsed` notice to the Owner. Rejoining cannot revive it.
After binding a device, use `Ownership` to read the current assignment
and eligible candidate as the Owner, or an exact offer as its recipient.
The host derives the room from the binding. It never accepts that query
from peers or grants it by staff role. Notify members of an executed
change with `MemberReason::Ownership`. Only the offering Owner sees
`HandoverLapsed` or `SuccessorLapsed`.
An offer to become a successor confers no rights. Accept the exact
grant and keep its receipt. Cancellation, withdrawal or loss of place
invalidates it. A transfer now needs its own separate acceptance.

Check a home event's domain, account incarnation, sequence, signing
generation and effective time against the historical key. Ask for
missing sequence numbers before releasing a hold. Disable and
suspension keep ownership in place. Resumption matches the original
hold. Only final closure permits a disposition. Verify the home's
signed local disposition for this head, event, assignment and current
grant. Remove the closed Owner. Keep the other Owners, or apply the
last Owner's valid, accepted successor. With no successor, delete a
sole Owner's channel. Unknown eligibility waits for evidence.

One exception applies at final closure. The private channels of an
Owner whose account is then suspended end even with an accepted
successor. Bind the active suspension event in the signed disposition
and omit the grant. Check its account lifetime, sequence, release
and expiry at closure. A disable, a separate channel hold or a
successor's suspension cannot trigger this exception. Public channels
continue under the ordinary rules. An ownership change invalidates
a pending restart. A successor must approve a fresh attempt as Owner.

### Settlement and delivery

For **Leave with another Owner**, sign `LeaveWithOwners` with every
remaining local Owner at their exact account lifetime. Check those
accounts against both the current assignment index and the effective
roster. Remove just the signer’s role. Keep moderators, rules and
existing Owners. As with a conditional succession, retain the old
signed bytes and bind the next signed roster to the decision digest.
No consent to a new role is implied. A co-owned public channel
cannot be deleted to settle one person's departure. `DeleteChannel`
requires a sole current Owner, the current head and explicit confirmation.
Send it as the signed request in `CloseChannel` on a currently bound
local device. A channel need not have a live group to end. A relay,
server staff role, moderator or old room signature cannot close one.
Record the operation and return its original receipt on an exact retry.

The host indexes its own accounts only. Ownership never travels over
a federation link. A remote moderator creates no obligation. Show the
account holder up to 32 local assignments per page.
Reject mixed snapshots and repeat the lookup when a revision changes.
Resolve private titles from the account holder's own device.

Freeze new grants for the final check. Require fresh authentication
and a signed confirmation over the plan, subject, revision, snapshot,
challenge and request id. Check the complete sorted assignment index
in the closing transaction. Each row must have a verified settlement
receipt. A new holding, unconfirmed transfer, uncertainty
or stale confirmation prevents deletion. Keep completed actions when
canceling. A repeat request uses the original result.

Use a fresh password login including any second factor for settlement.
The device can open a separate connection for this. A saved token,
one-time link or sign-up cannot stand in for reauthentication. After
five minutes authenticate again. Read the same outstanding plan from
another login with a fresh challenge. Each assignment identifies the
host, creation, signed origin and holding. Include all four in the
snapshot. The private name stays on the device.

The first request supplies a fresh plan id. Return the open plan if
there is one, even when another device asks. Cancel only by its exact
id. Expire an inactive plan after 30 days. Reload after a change.
Settled rows reflect verified local decisions during the plan.
Canceling removes the checklist and preserves their effects.

Before sending the final signed confirmation save its digest and
request id in protected storage. If the reply is lost, send only
`DeletionReceipt` with version 1 and this secret digest on a new TLS
connection to the same home. It answers once and closes. Accept only
the matching `Deleted` result. A miss is inconclusive. No login or
deletion can start this way. Store only a purpose-separated hash of
the digest and the two random result ids for up to 30 days. A replay
cannot affect a new account. Erase the local lookup secret on receipt
or expiry. Never log it.

The original sender signs the destination, purpose, id and digest of
the exact delivery body. The recipient stores the outcome with that
request before signing its receipt. Verify both domains, key periods,
purpose, id, result and exact request digest before releasing an outbox
entry. Conflicts remain pending. Process a withdrawal even if the
matching report has yet to arrive.

### Objects for one change

A submission manifest names the group and attempt, object type, byte
length, part count and digest. Fetches also name the snapshot. An
initial clear GroupInfo can only be submitted with creation
or an authorized start-over. A join needs its sealed copy. An ordinary
removal or renewal uploads only the commit and sealed successor info.

Check each sealed or public message separately against 256 KiB after
padding and sealing. A tree or replay side record has at most 16 parts
and 4 MiB. Parts have 256 KiB except for the final remainder. Check
the complete encoded frame against 1 MiB on each transport. Reject a
changed head, different submitter, wrong length, conflicting part or
digest mismatch. Identical retransmission is harmless. Decode only
after complete ordered reassembly. Expire incomplete transfers after
ten minutes. Discard them sooner on completion, refusal, supersession
or retirement. Keep at most 64 complete replay records for 30 days.

## Removal evidence and status

Before replay, restore the proofs for still occupied leaves from the
local checkpoint. Save a checked join with its merge so the next
change can refer to it even after a crash. A missing proof remains
unknown. Never substitute a later occupant of the same leaf.

The host signs `proposed::State` for one group, epoch, control and
removal revision, installed generation and batch. Keep missing evidence
explicit. Only a held batch with every required proof can go forward
for verification. A cancellation must identify the affected cause and
supply the later verifiable fact. Compare it with the saved cause.
Newer signed rules allowing that account can end a ban in the same
channel creation. A newer signed list restoring that device can end
a delisting. Neither cancels a signed departure. Check each overlapping
cause separately. Refusing a nomination leaves all
causes intact. Keep the exact signed source bytes for replay.

For an idle removal, compute the start of the signed policy interval
as `issuer.at - days * 86400`. Both the host's last renewal and the
member's independent observation of the same unchanged keys must date
from that second or earlier. Check the signed time even on later replay.
When a self-join succeeds, start a new local observation window.
The joiner saw its own arrival. The other leaves in its first tree
have unknown local entry times until it witnesses a new admission.
Observing a renewal alone does not establish the original entry time.

Use `Authenticated` for the MLS authenticated data. Carry one complete
source per required id in ascending id order. Map each distinct reference
to an exact pre-change admission in ascending leaf order. Include other
pending cause ids for overlapping work. Reject a repeated mapping, a
second reference for a leaf, different admissions for one reference,
missing or surplus items, and more than 64 targets or 64 KiB of data.
A repeated use of one MLS reference leaves that set unchanged. A shape
check never substitutes for checking every source and its authority.

Match status to the entire attempt and submitted digest. An accepted
change identifies its winner. A snapshot repair keeps the epoch. Losing
an answer warrants a lookup before destroying pending state.

## Discovering the Remove proposer

Log `Entry::Proposer` under the normalized domain, outside account tags.
A `Lookup` uses a fresh random challenge, the domain and the last
verified log size. Discard it after 60 seconds. The server signs `Latest`
using its separate service identity, covering the exact lookup, generation,
public key, status and signed head. Supply the original entry, inclusion
path and consistency proof, or the first entry on first use. Use the same
proof locally and through a relay. Verify the origin independently.

Save the verified head and generation. Wait on missing evidence and stop
on a conflicting head, key replacement within a generation, a rollback or
reactivation of a revoked generation. Only an active key can be selected
for a new group. Preserve public intermediate rotations for replay under
the key actually installed at the relevant epoch.

Set `Lookup.inspect` to ask for the latest status of one installed
generation. The signed reply covers that selector, its answer and
the current key. Require both inclusions at the same head. Check the
historical key against the exact key installed at that epoch. Fetch
intermediate generations separately. Retain the last checked status
for each generation. A terminal status can appear after the current
generation's entry. Neither terminal status can go back to retiring.

On ordinary rotation the new key is active. The retiring key can
issue backed Removes, including for newly discovered causes, only
while the exact key is still the sole external sender in the verified
group context. Drain removals before the settings commit. Once that
commit lands, reject old signatures in the new epoch. When the last
such context changes or ends, erase the signing pair and log
`retired`. Only historical verification remains.

For a fresh start, inspect the frozen tree and all signed Removes
under its installed active or retiring key. Start the new generation
with the current active key from the same verified answer. A
verified revocation of either signer stops its use immediately
and invalidates pending references under that key.
In that case keep the hold and the underlying causes through the
settings change. Never accept an old inclusion alone as revocation.

## Continuing ownership

Check the current signed roster against the channel host and visibility.
A private channel has exactly one Owner. A public channel has at least
one. Every Owner must be local. Moderators may be remote. Ordinary
staff edits cannot introduce an Owner. At first startup close a channel
whose authenticated roster violates these rules through normal deletion.
A broken signature or a missing chain is insufficient evidence to delete.

A handover offer includes the outgoing Owner's signed replacement roster.
Only a current member on the same host can accept. The recipient checks
the proposed change and signs the reply over the exact offer. Sending an
offer alone never changes authority or removes the sender.

For both a handover and a successor require a current local member
with an occupied device when offered, when accepted and when the
change takes effect. Check the ordinary signed self-join against the
authenticated tree for this channel creation, group, device and
admission epoch. A ticket by itself is insufficient. Verify the
account's uninterrupted place. Other devices of the same account
may remain when one leaves. Losing the last one ends the offer or
designation and notifies the Owner. Rejoining requires a fresh offer.
Offer only eligible members in the apps. Losing connectivity alone
does not remove a device from the tree.

For a private succession use `Conditional` with the signed offer.
The Owner also signs a `ConditionalTransfer` for final closure in
good standing. It binds the exact assignment, authority, candidate,
offer digest and verified invitation digest. Check that the place
is current and the account is a local member who is not a guest.
The candidate checks the two signatures and countersigns that
transfer with the later acceptance head and reply digest. Send
the signed reply with this countersignature. Neither party needs
to be online when the other signs. Check the pair against the
original records and the same place at acceptance and execution.
Decline, withdrawal and ordinary handoff keep their own actions.

`TransferComplete` carries the accepted offer and reply, the outgoing
Owner’s signed next roster and the incoming Owner’s signed copy of
the existing policy under the next index. Check the hash, predecessor,
origin and every role. Only the accepted change may occur. Keep policy
version, bans and all other terms. Verify the local assignment and current
eligibility before installing the pair together.

After a final closure, retain the original signed roster and rules with
the verified transition. `ClosureProof` pairs the signed account event
with the host's signed decision. Include both signatures on a designation
only for the last Owner's accepted successor. Verify the account sequence,
uninterrupted holding, current membership, standing, earlier heads and
live designation independently. A suspension preserves a place.
An unknown answer defers the change. A continuing co-owner takes
precedence over a designation.

Advance the control revision once and record the signed decision's digest
as the transition. That signature covers the previous transition, roster,
rules, holding, event and applicable grant. Preserve this link across
consecutive closures. The effective Owner signs `ContinueRoster`
against that proof and the old roster hash. The new roster must match
the exact effective roles before ordinary editing resumes.

While a transition is outstanding, `ChannelState.inheritance` carries
only the signed decision's digest. A reader with that digest alone
has no verified roster. Replay the proof chain from the verified prior
head, match its final digest and check the inherited policy under the
original roster. A verified continuation starts the next roster chain.
Retain the previous signatures and continuation for devices that still
have a pin on the previous chain.

Use a device-signed `Succession` request on the authenticated
binding with the exact group, creation, saved pin, fresh HPKE key
and a short deadline. On the retired binding also name the exact
restart receipt. Return one executed continuation at a time to a
continuing device. Verify the signed response against the request
and host key history. Start at the saved pin, check each executed
pair against the final account event, preceding signed event if
present, disposition and known control history, then verify the
successor's continuation with unchanged rules. A transfer cannot
span a term held by someone else. Request the next link from
the resulting pin if needed. Missing, expired, revoked or conflicting
evidence leaves the device waiting. Check the restart separately.

For each executed private transfer the signed disposition decides
only whether that exact grant was still active at closure. A member
who never saw the designation may rely on that selection. Compare
it with any saved acceptance and any acknowledged cancellation,
withdrawal, lapse or supersession. A pending offer does not cancel
the active grant. Refuse a conflicting receipt.

Use the saved channel creation, account lifetimes and verified
non-guest place at closure. The same place must have held since
the offer. Leaving and returning cannot restore it. Check the role
and its uninterrupted term from the pinned chain. Verify the ordered
standing records separately. If the signed predecessor is itself
later than the first event, match it to the last independently
verified standing record with no active suspension. An intervening
disable cannot lift a suspension. Wait on a gap or an unresolved
restriction. Keep the old roster pin until every step verifies.

An incoming Owner can sign the first roster while linking a new
identity. In that case require the signed home retirement event,
both identity signatures, the per-channel renewal and unchanged
rules. A lost-key retirement cannot act as that link. When a new
designation started under inherited authority and outlives its
continuation, check that Owner’s signed first link against the
same transition and term. A second term cannot revive the grant.

## Starting a channel over

Keep a device-signed `Head` over the accepted change, prior head, group,
context and tree. Require a trusted old anchor and a verified continuation.
A `Place` names the account incarnation and signed evidence behind its
membership or ownership. Preserve limits on guests and listeners. Check
current standing and revocations again before accepting a change.

`RestartState` fixes the old head, both revisions, tree and sealed info
under one snapshot. Verify the signed proposals and complete causes across
every page and compare the covered admissions to every occupied leaf. An
empty tree, an uncovered leaf or an unverifiable cause cannot authorize
recovery. Account-wide exclusions include replacement devices. A device
exclusion covers its id and its key independently.
The host performs the same coverage check against its stored public
tree. It checks the sealed GroupInfo by digest alone.

Sign `StartOver` for the frozen manifest and one fresh creation with the
next generation and a new group id. Change private room ids and preserve
public ones. Resolve a lost answer by attempt. Retain a minimal signed
`Restarted` receipt and the generation floor. Discard temporary evidence
under the replay limits.

A private creation after an all-target pause needs both the eligible
starter's submission and the current channel Owner's approval. Show
`WaitingForOwner` once until the decision changes. `RestartReview`
identifies the exact signed attempt and new head. Verify the old
snapshot, authority, eligible starter and fresh group independently.
Only the Owner can send `ApproveRestart`. Its account signature covers
the creation, assignment, authority, frozen manifest, previous and new
heads, starter request, attempt, destination generation and digest of
the newly signed rules. Compare the whole policy including version and
roster, changing only the room id. Sign an absent policy as absent.
Finish a pending succession with the usual signed continuation first.
Reject stale authority. Account closure invalidates the pending start.
The receipt binds the approval digest. Only the host and Owner
compare the holding id against their local assignment. Other devices
and followers select the Owner key from the effective signed roster
connected to their pin, then verify the entire signed decision.
Public restarts retain their room id and carry no approval.

Return the requester's signed continuing place with the frozen state.
An accepted private invitation can outlast the last device in the tree.
Bind its original room, issuer, account lifetime and signed acceptance
by digest. Both parties verify the original evidence independently.
The review carries this same signed place. A public channel refuses an
invitation basis. Recover the winning receipt by exact attempt.

## Staff decisions

`PublicChannelAction` can suppress or restore discovery, lock or unlock
joins, suspend, lift one named hold or confirm deletion. An authorized
private `ReportChannelAction` permits only a suspension, a lift in that
case’s scope or confirmed deletion. A person or contact case permits no
channel decisions. Check revision, operation id, current authorization,
view and destination inside the write. Reject oversized or unsafe reasons.

Moderators may make those channel decisions. Admins may also block a
verified former public name with its `PublicDeletion` receipt or release
one existing block. `FinalClosure` requires an Admin, the exact account
incarnation and explicit confirmation. Disable remains reversible.

Send `ReviewClosure` for one account with a fresh operation id.
Only the requesting login gets `ClosureReview`. The opaque subject
binds that operation, the authenticated staff login, the current
target account lifetime and identity on this server. The answer
contains no keys, channel names or ownership counts. Explain that
channels without a continuing Owner or accepted successor will end
for everyone and a suspended account loses all its private channels.
On confirmation echo the name, operation and subject
in `FinalClosure`. Recheck rank, login and lifetime in the write.
An exact retry returns the recorded result. A changed request with
the same operation id cannot close a second account.

## Control message routing

Account control requests and replies end at the authenticated home.
Room `Group` requests and events use the same wire types locally and
through the link. For `Submit`, verify the session signature against the
exact mutation body and complete attempt before decoding the change.
Compare the signed head to that session’s device and MLS membership key.
A departure has its own signature and remains deliverable while suspended.
Its outer admission is a routing hint. Check the signed target against
the exact occupied leaf before acting. A preparation reply identifies
the channel creation, generation and revisions for
the member's first change. It cannot confer access.
Snapshots and replay use bounded object fetches. A gap stays explicit.

After a normal move the former room can answer a bound `state`
request with `move_replay`. Match the saved host, channel creation,
origin, group, generation and final note epoch. Each replay or part
request requires a current signed device list and the exact final
membership signer. Apply consecutive verified records up to the
move. Never join the old room or skip a gap. No public tree,
GroupInfo, roster pages or writable session follow from this answer.
The 90-day redirect does not extend the 30-day replay limit.
Request a snapshot at the signed position. Fetch its public tree and
sealed GroupInfo using the returned manifests. Read admissions at the
same position and snapshot in ascending leaf order, starting with no
cursor. Each page echoes the previous last leaf and carries up to 64
places. Restart the read if the snapshot or revision changes. Check
the complete set against the authenticated tree, the head against its
signer's leaf and the account records against their own authorities.
An accepted commit keeps its original manifest. Rebind only the public
commit and any matching sealed self-join copy to the replay snapshot.
Fetch the actor, installed key, settings successor and original signed
proposal bytes as separate evidence. Verify the log history and every
signature. A replay never serves an initial export or an obsolete
sealed joining key.

`ControlPart` carries a server delivery, length and part index. Limit a
logical delivery to one MiB and each part to 256 KiB. Check the final
frame including link encoding. Authenticate the peer, enforce bounds,
reassemble by the exact signed header and verify origin, destination,
purpose and body digest. Persist the outcome before sending the signed
`ControlReceipt`. Incomplete delivery cannot settle an operation.
A signed device list travels as `Forwarded::Devices` with the full
account binding. A link cannot assign a room task. The host compares
the list to occupied admissions, including disconnected contacts.

`Forwarded::Notice` carries one account, one member notice and an
optional absolute expiry. Only the channel host can send it, and only
to that account's home. Allow channel changes, channel endings and
contact endings. Ownership offers and their outcomes stay local.
Include the original 30-day deadline on a channel ending and on any
earlier pending change already subject to that deadline. A late
delivery can be acknowledged without reviving an expired notice.
The home checks the recipient's identity, lifetime and route before
placing the notice in its authenticated queue.

## Public handshake intake

Decode one complete OpenMLS message at the current group and epoch.
Accept standalone proposals only as public Removes from external sender
zero for an occupied leaf. Check the reference form, sender and type
again when reading the queue. In a removal commit compare distinct
resolved references, reject another reference targeting an already
covered leaf and reject removal of the committing member.

## Checking staged commits

Both validators check the exact group, epoch, suite and installed sender,
every occupied credential and the acting device before accepting a
staged commit. Require a new encryption key on the path. A renewal or
first update has no proposals. A rotation has one inline
member settings proposal. An external join has one ExternalInit and
may replace only that device’s exact existing credential and signer.
A removal must pass the distinct-reference and backing checks. Reject
all Adds, including an Add already in storage. A missing proposal must
be fetched before staging.

## Host signing surface

`hermod-proposer` persists the signing pair in the OpenMLS storage
adapter. Its only signing operation accepts an occupied target from a
verified pre-change view, checks the installed public key and issues an
external Remove at sender index zero. Only the public key leaves the
signing interface. Delete the old pair after rotation when no further
issuance is authorized. A missing expected signer is a failure.

Run `scripts/check-proposer.sh` with the full check. The downstream API
probe must fail to add, sign arbitrary input or access the private field.
The lint probe compiles under normal rules and fails under the production
lint on external Add, external settings and new-member Add constructors,
including aliased calls. Revisit the constructor list on dependency changes.

## Host observation

Use one borrowed connection in the serialized room write. Import the
initial signed GroupInfo and separate tree with normal lifetime checks.
Validate every occupied leaf, the exact sender extension and the first
member path before committing the transaction. Store the advanced group
only. Verify existing state, authenticated attempt, batch and resulting
member-signed head before every subsequent merge. A failed operation
requires rollback and a fresh load. Explicitly remove pending references
before deleting the group.

## Membership continuity and join seals

Use the exact credential and membership signer saved for the occupied
admission. Keep them independent of replaceable MLS state. Compare
the signed device list and account incarnation on a new session. If
the signer is unavailable, an authorized device can sign a departure
for its exact old admission. Remove retained material on confirmed
departure, revocation or retirement. A delayed answer for a different
admission cannot authorize its deletion.

A signed join note occupies at most 2,048 plaintext bytes. Seal it in
one padded 4,096-byte block with a 40-byte nonce and tag overhead. Bind
it to the exact join attempt. Keep the public commit and its separate
room-sealed copy together for live and replay verification.

## Tentative member changes

Before sending a change store its OpenMLS pending state, attempt, original
part bytes, signed resulting head and submission together. A reconnect
may bind the same submission to a new session. Keep it pending on an
unknown outcome. Only a matching accepted or committed winner advances
the local group. Resolve an obsolete attempt before replacing it.

A fresh creator immediately stages an empty-proposal path update.
Rotation stages one member settings proposal. Retain the pre-change
tree and clear GroupInfo only for creation or an authorized restart.
Renewal and rotation send neither object.

## Who may volunteer

The hosting server signs the sorted, distinct occupied leaf numbers
of all targets at this epoch and revision. The remaining count covers
only later batches. Verify the count, each occupied index and each
current target's full admission before considering a volunteer. A
device with any targeted place cannot carry a batch. The exclusion
list grants no authority to remove a leaf. Each proposal still needs
its exact independently verified cause.

## Verified device output

Save the signed room revision and its verified OpenMLS proposals
together. Missing evidence keeps the queue available for audit.
A nominee or volunteer needs an affirmative current decision for
every target before preparing the exact batch. Refusal and timeout
cannot cancel a cause. The sending device checks the accepted head,
current access, every admission and the latest signed device lists
before releasing output.

## Joining and replacing a place

Verify the sealed GroupInfo against the public tree, signed head,
verified occupants and installed proposer. Authenticate the exact join
note inside the external commit and seal a matching copy of the whole
commit. Check the new path and proposals before submitting. An old
place for this device must be replaced with the original credential
and membership signer. Confirming the join starts a new admission,
including when the same leaf number is assigned.

## Receiving a public change

Install the original proposals for the base epoch before processing
its commit, on both live delivery and replay. A missing reference
stops staging. Verify the member-signed head, shape and targets against
the public state, then perform the secret checks on the member copy.
A bad join seal or forbidden shape leaves the prior state intact.
For an allowed removal, compare the exact signed evidence and audit
each pre-change admission, including the receiver's own. A dispute
is recorded before the merge.

For a ban or kick, check the account and the signer's rank against
the authority at the action. Require an independent pin for that
channel creation. Announcements and replay carry the signed rosters
used by their evidence, once per distinct hash in byte order.
Reject missing, repeated or extra records. A missing link to an
existing pin requires a fetch before acting. A later staff list
cannot establish who was allowed to act earlier.

When a signed announcement needs a roster or exceeds the frame
limit, fetch the bounded `RemovalState` object. Bind the read to
the announced group, epoch, both revisions, batch and snapshot.
Devices cannot submit a removal announcement or replay evidence.

An automatic nomination expires after at most 15 seconds or when
the session expires, whichever comes first. Verify the refusal
against that exact outstanding nomination and device. A volunteer
can commit the same verified batch without waiting for the lease.
Neither timeout nor refusal withdraws an item or changes its proof.

## A new group when every occupied leaf is due

Freeze one snapshot and both revisions. Verify an independently
trusted prior head and every signed Remove for that public tree.
Match all current admissions and causes, including later batches.
A single non-target rules out recovery. Check the continuing right,
signed list and exclusion scope of the acting device. Bind the old
head and frozen manifest in the new creator's immediate self-update.
The signed request covers every sealed review page in order. Each
page has a distinct digest and its own 4 MiB ceiling.

## Recovering the last old handshakes

The starter's signed request includes an OpenMLS HPKE public key
derived for the final old head from the old room secret. Before
retiring live state, seal each still-replayable join, renewal,
rotation or removal with its original signed head, side evidence
and any sealed join copy. Bind the seal to the signed restart
receipt and preceding head. Carry the original acceptance time.
Count commits across the restart and prune at the ordinary limits.

Use a signed `RetiredHandshake` request before deciding succession
or requesting restart proof. Bind the prior channel, group, receipt,
locally verified preceding head, part number, fresh HPKE key and
live device challenge. Require an occupied prior place covering
that change, a continuing right and a currently authorized device.
Repeat these checks on every part. Seal the answer to that request
and verify its host signature, digests, length and order.

Store the verified admissions and installed proposer alongside the
accepted head in the same transaction as each local or received
MLS change. On return, recheck the head and admissions against the
local OpenMLS group. Take later signed revisions only for that same
group, epoch and roster. A tentative change needs settlement first.
Use the retained member signer to export GroupInfo locally, seal it
with the prior room key and reconstruct the tree from the local
member state. Never send this export. Erase the saved admissions
when forgetting the group or merging the device's removal.

Use a disposable OpenMLS public group. Verify the same proposal,
sender, path, join copy, backing, key log, signed head and admission
rules as live delivery. Reproduce the exact final head in the
restart receipt before relying on the result. A mismatch or gap
keeps the prior pins. This path never opens the retired room.

## Private restart delivery

`RestartInvitation` requests a single signed ticket and acceptance
for a continuing private place. Bind the lookup to the live session,
frozen group, channel creation, attempt and invitation digest. Owner
review names the proposed start. A returning device names the
accepted receipt. A grant sender names both receipt and pending
request. These uses cannot substitute for each other. Check the
original audience and current entitlement before a reply. Check
the old room, issuer, both signatures, terms and later changes
independently on receipt. Missing evidence leaves the check pending.

For a private attempt, authenticate a second session for the fresh
destination. Send `StageRestart` on that session with the previous
session selector, the signed mutation and a device signature binding
both challenges, the mutation digest and the destination auth key.
Both sessions must belong to the same device and live connection.
Validate the frozen view, continuing place and exact upload manifests.
Only these uploads and this submission may use the staging slot.
Discard it on expiry, replacement of either binding or disconnect.
Activation repeats the full checks including the Owner's approval.
Never open the tentative room. A public restart keeps its existing id.

For a private start, include a room-sealed checkpoint in the
starter's signed evidence pages. It contains the staged epoch-one
tree, the corresponding sealed GroupInfo and the installed proposer.
Bind the seal to the exact attempt. Match the signed export manifest
and verify the tree and context against the approved first head.
Public starts carry no private checkpoint.

Use the minimal receipt only to locate the winner. For `RestartProof`
bring that receipt, its exact attempt, the independently verified old
head and the device's roster pin. The host checks current access and
returns the original signed headers, old signed rules, roster suffix
starting at the pin and Owner approval. The follower checks the answer
against the request on that connection, using authenticated server
keys. Discard it after forwarding. Verify again on the device. A
missing link, absent required policy, stale reply, expired replay or
conflict keeps the device waiting. Never substitute the destination
policy for the old one.

Check the receipt against the prior head, accepted starter request
and first signed successor head. The recipient signs a fresh HPKE
key for that receipt and group. A verified member checks the
recipient's place, current signed device list and exclusion set again
before replying. Repeat the access checks on delivery. Cancellation,
use and expiry retire the private half. Neither the request nor the
grant admits a device.

Each grant signs the exact current group head and the sender's
admission. Use the signed sender as a locator only. Verify its
account key and latest signed device list. Open the evidence
reply in isolation. Verify all predecessor evidence before the
separate room request. Bind each reply to its own challenge.

Use the previous authenticated connection to request new changes
with a grant cursor on the handshake lookup. Bind the exact room
grant digest, epoch, preceding signed head, receipt, prior group,
challenge, page and fresh HPKE recipient. Without this cursor the
lookup reads only the retired predecessor. Recheck entitlement
and the live grant at every part. Stop on a changed head.
Never serve a clear initial export or extend the replay window.

## Late audio

A device settling its own member change keeps the same bounded
receive window as a device processing another member's change.
This lets an already authorized frame in flight arrive late.
A new group or replacement starts with a separate live window.

## Deferred targets and receipts

A later target keeps its admission, reference and all cause ids
when the active batch shrinks. A cancellation still needs a signed
superseding fact. Resolve the exact signed departure by digest.
Keep the host from the accepted creation and generation beside the
signature in local encrypted storage. Retry to that host even after
the room leaves the device's channel list. Require both the issuing
host and exact digest to clear a departure. An old receipt cannot
clear another departure from the same room.

## Proving an existing place

The signed room challenge includes a separate proof of possession
under the membership key. Both signatures cover the same device,
list and session binding, with different signing purposes. A copied
public credential cannot establish an authenticated open. Membership
proof alone grants no authority to act in the room.

### Public commit rejection

A pathless Add is still an Add. Both validators reject it before
examining the path. Devices can compare authenticated epoch marks
while waiting for admission, even though media stay blocked.

### Snapshot repair

After a failed fetch, a current verified device can submit a sealed
GroupInfo for exactly the failed snapshot id. Its device authorization
binds the epoch, revisions, public context and tree hash. Replace only
that snapshot, issue a fresh id and verify both parts again on fetch.
Neither a lost response nor an accepted repair merges an MLS commit.

## Device clocks and local waits

A login time is diagnostic only. The device uses its own wall clock for
signed membership evidence, guest expiry, key validity, replay and
handshake retention. It never adjusts that clock from a peer. The fixed
cross-machine allowance is `CLOCK_SKEW_SECONDS` (300 seconds). It limits
future issuance and applies on the late side of guest expiry. It never
extends a local retention interval. For idle removal, both the host
and the device must have observed the entire interval ending at the
signed issue time.

Measure local waits on a monotonic clock. A room challenge must fall
within its lifetime plus the fixed allowance, and a binding lasts at most
one challenge lifetime from receipt. The host still rejects an expired
challenge on its own clock.

## Account, room and group message reference

The four outer message enums use `type`. Direction matters. A `room`
message carries a `request` from an app or an `event` from a server.
The nested object has its own discriminator. Names below are the wire
spellings. See the corresponding sections for validation and limits.

### Saved logins, read state and administration

| Message | Direction and meaning |
| --- | --- |
| `deletion_receipt` | An app on a fresh connection supplies `protocol` and the secret proof of the exact signed confirmation. The read-only result resolves a lost account deletion answer. Never log the proof. |
| `account_control` | An app sends an `action` tagged by `kind`. The home replies with an `answer` tagged by `result`. See the operations below. |
| `marks_note` | An app sends sealed `data` for the account's other connected devices. They receive it under the same name. The server does not keep it. Devices that were away catch up from saved marks. |
| `account_connections` | The server reports `others` when another device connects or the last other device disconnects. It gives no count or list. Send read notes only while another device is present. |
| `echo_cancel` | The app withdraws its unanswered Echo `press`. A cancellation also covers a grant crossing it. |
| `echo_refused` | The server names the refused Echo `press` and supplies a `message`. That press cannot start audio. |
| `closure_review` | Only the requesting staff login receives the name, operation and opaque subject needed to confirm a closure. The subject is bound to this review. |
| `public_deletion` | The host confirms a successful public deletion with the operation, name and deletion record. |

Account control exchanges use the following tags.

- `review_identity` asks for an `identity_review` page. `stage_identity`
  gets `identity_staged`. `replace_identity` submits the signed change.
  `identity_receipt` recovers the result, `identity_retired`.
- `check_retirement` returns a signed `retirement` answer. Check the
  outstanding challenge, the target and the local copy before erasure.
- `owned_channels` reads an `owned_page`. `deletion_plan` produces a
  plan with the same name after fresh authentication. `cancel_deletion`
  abandons it. `delete_account` confirms it and yields `deletion_result`.
- A `change` or an `offer` is for the affected account.
  `acknowledge` reports delivery. A `receipt` settles the matching work.

### Room events and requests

| Message | Direction and meaning |
| --- | --- |
| `group` | An app addresses a host with `hub`, a session where required and an `action` tagged by `kind`. The reply has `hub` and an `answer` tagged by `event`. |
| `due` | The server sends a chosen device the room, local work id, carrier and task. The id alone grants no removal authority. |
| `due_refused` | An app returns the room, id and reason if it cannot carry out a task. The server can select another carrier. |
| `talk_cancel` | The app withdraws the exact pending `press` even when the grant crosses it. A granted turn ends by its stream id. |
| `joined` and `left` | The server names the room and connection number `sub` when another connection opens or leaves it. Presence does not establish cryptographic membership. |
| `seen` and `seen_get` | An app sends a sealed receipt as `item` for a contact room. The server retains the newest per account, forwards `seen` with acceptance time `at` and answers `seen_get` with the other account's latest receipt. Channels refuse receipts. |
| `history_key` | A joining device supplies a public handoff key for the room. The host keeps the key with the history task for the handoff window. |
| `unreachable` | A home reports the room, host and problem. The room is closed to traffic until the host can be reached again. |
| `reachable` | The home tells the app which room can be reopened. Open it with a fresh proof. |
| `gap` | The home names a missing interval with `room`, `hub`, `from` and `to`. Show the gap. It is repeated on open while that interval falls within retained history. |

### Encrypted group exchanges

`contact_identity`, `proposer`, `challenge`, `bind` and signed `leave`
can be sent without a session. All other group requests require one.
A refusal or a stale snapshot is never proof that a change committed.

| Request | Result or action |
| --- | --- |
| `contact_identity`, `confirm_contact`, `contact_status` | Resolve the account lifetime, confirm both parties' consent and retrieve the signed `contact_confirmed` record. |
| `ownership` | Return the requester's private `ownership` view. Never disclose other assignments. |
| `proposer` | Return `proposer` with evidence from the host key log. |
| `challenge`, `bind` | The host returns a one-use `challenge`, then verifies the device proof and returns `bound` with the matching session and expiry. |
| `state` | Read signed `state` and `evidence` or get `preparation` before the first creation. A closed or moved generation can yield `retired` or `move_replay`. |
| `snapshot`, `admissions`, `admission_proof` | Read the authenticated snapshot, ordered admission pages and the evidence for one exact admission. |
| `leave_info`, `leave` | Read the departure choices and give up the exact signed place. |
| `remove_wanted`, `volunteer`, `due_refused` | Ask for a removal, volunteer to carry one or decline the task. `nominated` selects a carrier. |
| `upload`, `submit`, `status` | Stage bounded parts, submit the signed operation and resolve the exact attempt and digest. `received` acknowledges receipt, `refused` names the reason, `status` reports the outcome. `commit` delivers an accepted change. |
| `fetch`, `replay`, `snapshot_failed` | Read a `part` or committed changes through `replay_end`. Report an unusable snapshot to request `refresh_info`. |
| `restart_state`, `stage_restart`, `restart_review`, `restart_result` | Read `restart_state` and the continuing place, stage the replacement and review it. `waiting_for_owner` signals the outstanding review. `restarted` carries the result. |
| `restart_follow`, `succession`, `restart_proof` | Follow the creation, verify any `succession` and retrieve `restart_proof` for the named attempt and anchor. |
| `retired_handshake`, `restart_invitation` | Retrieve a bounded old handshake or the requesting member's restart invitation. |
| `next_restart_key`, `approve_restart`, `restart_key` | Read `restart_key_requested`, approve the replacement and collect `restart_key_granted` for the exact recipient. |

A submission's `change` distinguishes `advance`, `repair` and
`start_over` from ownership operations `owner`, `conditional`,
`transfer_complete` and `continue_roster`. A `grant` binds the recipient
and request. A `case_route` answer binds the private report route.

Forwarded control records use `message`. `standing`, `devices` and
`closure` carry account evidence. `case` and `withdrawal` carry a
report or its withdrawal. `restart` carries a restart receipt and
`notice` a channel notice. Check the signed origin and destination
before acting.

## Versioning

Until the owner declares the version 1 protocol freeze, `PROTOCOL_VERSION`
stays at 1. Change the protocol, server, client and Android together
without compatibility shims. Mark each breaking commit with `!`.

After the freeze, raise `PROTOCOL_VERSION` for every incompatible change,
including a new required field, a removed message or a change in meaning
that would make a peer misread previously valid traffic. Keep the number
only if old and new peers can safely exchange messages in both directions.
The app checks the discovery document and sends its version at login.
The server refuses a different version and tells the user which side
needs updating.

A change to the protocol is committed in this repository first. The
server and client repositories then each commit the new submodule
commit, so each records the protocol it was built and tested against.

## Checking a closed channel

On reconnect and on a closure notice each device sends a first-party
account check to the host via its home. The room authentication key
signs the room, host, optional creation and generation and a fresh
challenge bound to a random local copy id. The host checks possession
and signs the query fields and its own retirement record, if any. Drop
outstanding checks at timeout, disconnect or replacement. An account
acknowledgment only clears delivery. A notice, missing channel or
negative answer never authorizes erasure.

Verify against current host keys. Match the entire outstanding check,
local copy, channel creation and origin, generation and MLS group digest
before erasing. Ignore contradictory answers. A confirmed closure for
an old copy lacking a binding closes it locally. Persist that choice and
ask once before erasing, checking the copy id again on confirmation.

## Accepting a public co-owner

The current Owner signs the proposed next roster and includes it
in the promotion offer. The local candidate signs acceptance of
that exact offer and the digest of any rules carried to the new
roster index. Check the complete transfer against the current
authority. A promotion adds one Owner, retains every existing Owner
and changes no other staff or rules. Private channels reject it.

## Finishing local retirement

Record the channel binding on acceptance and replay. On verified
closure or confirmed local erasure the device commits key deletion
and a device-local cleanup id together. Resume unfinished history and
list cleanup on startup. Acknowledge the exact id only after cleanup
and before installing a replacement. Reopening the app never asks a
second time for a closed copy.

## Email and server rules

Before signing up, ask for the home server's email policy. Show its
rules as text and send the version only after an explicit agreement.
An invitation can replace approval. It never replaces the agreement or
email verification. A pending verification cannot log in or appear in
the directory. After verification an account either waits for approval
or can log in with its password.

Forgot password starts with an account name and a newly typed address.
The answer is the same for a match and a miss. A checked code authorizes
only a short OPAQUE registration with the existing second step, if any.
The new record takes effect after the server's wait, or sooner with a
signed-in device's approval. Signed-in devices can stop the pending reset.
Web self-closure uses fresh password authentication and any second step,
the same wait and a separate stop action. It rechecks the exact review at
execution. No early approval applies to closure. App deletion keeps its
existing signed checklist.

See [the message reference](messages.md#email) for the exchanges.

## Sharing with web links

The discovery field `web` supplies the HTTPS origin. Otherwise use an app link.
Only `/open` travels in the request. The fragment contains the part after
`hermod://`, with a contact ticket in `t` and a private channel's entire
key, ticket and pin field in `k` instead of a second hash. Keep `by`,
`listen` and `guest` in the same fragment. The supported kinds are
`invite`, `contact`, `channel` and `local-channel`. For example,
`https://example.org/open#channel/example.net/Book%20club?by=kim%40example.net`
names a channel on example.net. Parse it locally and confirm the destination
from the fragment. Login uses only `hermod://login`.

A private channel web link puts its key, ticket and pin in the fragment.
The supplied page keeps them on the device. An operator could change the
script to take them and join the channel. The new member would be visible
and could read and hear subsequent messages. Choose **Copy app link** to
keep the link away from a web page.
