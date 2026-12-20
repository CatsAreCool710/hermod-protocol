# Federation: servers talking to each other

How the servers of two domains talk, so that `sam@example.org` and
`kim@example.net` can be contacts and share channels. The types are in
`crates/hermod-proto/src/federation.rs`; this page is a map of them.

Federation is off unless a server's operator turns it on. It has not
been independently reviewed.

Nothing here lets a server hear or read a conversation. What crosses
servers is as sealed as what a device sends its own server: MLS messages,
SFrame audio and sealed notes. Servers learn who talks to whom, as a
single server does; [privacy.md](privacy.md) says exactly what.

## Domains

A server's domain is the one whose discovery document it publishes:
`https://DOMAIN/.well-known/hermod`, served over HTTPS with an ordinary
certificate for that exact domain, with `domain` in it saying the same.
That certificate is the root of the server's identity to other servers,
as it is to apps.

- A domain is ASCII, in lower case. An internationalized domain is
  written in its A-label (`xn--`) form.
- An IP address is not a domain, in any way a URL can write one:
  `192.0.2.7`, `0xc0000207` and `192.0.2.0x7` are all refused.
- A domain with a `:port` is for test servers only, under `.test` or
  `.localhost` (`federation_domain`).

## The discovery document's `federation` object

Null, or missing, where federation is off. Otherwise:

| Field | Meaning |
|-------|---------|
| `endpoint` | The base URL of the server-to-server API, such as `https://hermod.example.org/s2s/1`. |
| `keys` | The server's signing keys, newest first: each `{ id, key, generation, since, expires }`, with `key` an Ed25519 public key (base64url). The key generation increases with each replacement. Accept issuance times from `since` inclusive to `expires` exclusive in seconds since 1970. Verify control records against these independently obtained values. |
| `revoked` | Keys that must no longer be accepted: each `{ id, at }`. Listed for at least 30 days. |
| `quic` | Where the server takes the voice link, QUIC between servers: `port`, `host` and `cert_sha256`, as for apps. Missing when the server takes no QUIC: nobody talks across servers with it then. |
| `contact` | Where to send abuse reports and operator mail: a `mailto:` or `https://` URL. |
| `max_frame` | The largest message the server takes, in bytes. |

The HTTPS host and the QUIC host must each be the account domain or
one of its subdomains, at a whole label boundary. A transport host
cannot speak for another domain. Use the same persistent pin for
control records, requests and answers. A generation fixes its public
key, identifier and validity interval. Reject a conflicting discovery
document. Check the pin and revocations again even for cached keys.

A key's `id` is fixed by the key (`key_id`): the first 16 bytes of the
SHA-256 of the signed layout (`keys::signed`) with label `server key` and
the public key, in base64url.

A server does not take a document whose `endpoint` is an address, not
a name, that is inside a private network or on the same machine: every
request to that peer would go there. A name is looked up, and only its
public addresses are used.

A server keeps a peer's document for as long as its `Cache-Control` says,
24 hours at most, and trusts a key from it for 7 days at most without
fetching again. A request signed with a key id the cached document does
not list makes it fetch again, at most once a minute for each domain. A
document that cannot be fetched leaves the cached one in use until it
runs out.

## Signed requests

Every request from one server to another is an HTTPS request under the
peer's `endpoint`, signed with HTTP Message Signatures (RFC 9421):

- Algorithm `ed25519`, `keyid` the key's `id`, and `tag="hermod-s2s"`.
- Covered components: `@method`, `@authority`, `@path`, `@query`, the
  `hermod-origin` (the sending account domain), `hermod-destination`
  (the receiving account domain) and, for a
  request with a body, `content-digest` (RFC 9530, SHA-256).
- Parameters `created` and `nonce`.

The receiving server:

1. Requires exactly one `hermod-destination` equal to its own account
   domain. Reads `hermod-origin` and refuses a domain it does not federate with
   (403), before it fetches anything.
2. Finds that domain's keys, cached or fetched, and checks the signature
   with the key `keyid` names.
3. Checks that `@authority` is one of its own names: its domain, or the
   host of its `endpoint`. It takes them from its config, never from a
   header a proxy adds.
4. Refuses a `created` more than 5 minutes in the past or 1 minute in
   the future, and a `nonce` it has seen from that domain in that time.
5. Checks `content-digest` against the body.

The server counts a request against the sender's limits after it has
checked the signature and before it remembers the `nonce`, so a peer
that is over its limits is answered with 429 and takes up no memory. It
remembers a bounded number of nonces. When that many are remembered it
answers 503 with `Retry-After` until some have run out.

Responses are not signed: the request went over HTTPS to the URL the
peer's own discovery document named. The one exception is the answer to
`/pair` (below).

A refusal is JSON, `{ "reason": "..." }` (`Refusal`). With status 401 the
reason is one of: `not signed`, `could not fetch your discovery
document`, `unknown key`, `bad signature`, `signed for another host`,
`too old`, `from the future`, `seen before`, `content-digest does not
match the body`. Status 403 is `this server does not talk to yours`.
Status 429, with `Retry-After`, is a peer over its limits.

## Requests

All but the last are `POST`, with a JSON body, under `endpoint`.

| Path | Body | Answer | What it does |
|------|------|--------|--------------|
| `/ping` | `Ping` | `Pong` | Proves the two servers accept each other's signatures. |
| `/pair` | `PairRequest` | `PairAnswer`, signed | Pairs the two servers with a pairing ticket the receiver made: each puts the other on its allow list (below). |
| `/keys-changed` | none | none | The sender's keys changed: fetch its discovery document again. Signed with a key the new document lists. A server fetches one domain's document once at a time: a notice that comes while a fetch runs or waits brings one more fetch after it, and is never dropped. No time limit holds a fetch back, so a stolen key cannot delay the reading of its own revocation. |
| `/directory` | `DirectoryQuery` | `DirectoryAnswer` | What the receiver publishes of up to 32 of its accounts: keys, device certificates, the signed device list, the sealed profile, and the proof that they are in its key log. |
| `/key-log` | `KeyLogQuery` | `KeyLogAnswer` | The receiver's key log's newest head and a consistency proof from each of one or two sizes to it (below). |
| `/channel` | `ChannelQuery` | `ChannelAnswer` | Whether the receiver has a public channel by that name, and how it is spelled. |
| `/channels` | `ChannelListQuery`, which has no fields | `ChannelListAnswer` | The receiver's public list: its public channels and listed invite-only channels that take people from the sender, by name, at most 500, and `more` if there are more. |
| `/ask` | `AskQuery` | `AskAnswer` | An account of the sender asks the staff of a listed invite-only channel on the receiver to let it in. |
| `/inbox` | `Note` | `{}` | Leaves a sealed note, such as an invitation, in the inbox of one of the receiver's accounts. |
| `/report` | `ForwardedReport` | `{}` | Passes a report on to the receiver's staff, because the person it is about or the conversation it happened in is on the receiver (below). |
| `/report/withdraw` | `WithdrawnReport` | `{}` | The reporter took back a report the sender passed on: the receiver deletes what its copy held (below). |
| `/deliver` | `Deliveries` | `DeliveriesAnswer` | What happened in rooms the sender hosts, for the receiver to keep for its own people (below). |
| `/since` | `DeliveriesAnswer` | `{}` | The sender has every delivery up to that one. The receiver sends what waits for it now. |
| `/wake` | `Wake` | `{}` | Someone started talking in a room the sender hosts. The receiver wakes its people's devices that watch the room. Sent to a follower with no live link, at most once a minute for a room. |
| `/quic-ticket` | `{}` | `QuicTicket` | A ticket that opens one voice link to the receiver (below). Status 404 with `this server takes no QUIC` when it takes none. |
| `/ws` | none (`GET`, a WebSocket upgrade) | The live link | Room requests and events for rooms the receiver hosts (below). It carries no audio. |

The [message reference](messages.md#between-servers) lists every
field of each body and answer.

## Pairing two servers

Two servers whose federation is on can pair with a ticket, so that
neither operator edits an allow list by hand.

A **pairing ticket** is written `hermod-pair:DOMAIN#TICKET`
(`PairingTicket`): the domain of the server that made it, and 16 random
bytes in base64url. An Owner of that server makes it, on the server's
command line or in an app (`AdminRequest::PairTicket`, which sends the
hash of a ticket the device made). The server keeps only the ticket's
hash, its end (30 minutes unless said otherwise, a day at most) and who
made it. A ticket pairs one server, once.

The Owner gives the ticket to the other server's operator, out of band.
That operator's server then sends `POST /pair` to the server the ticket
names, with a `PairRequest`: the ticket and a random nonce. The request
is signed as every request is, which proves the sender's domain.

For `/directory`, `/key-log`, `/channel` and `/channels`, sign each
successful answer with tag `hermod-s2s-lookup`. Cover `@status` and
`content-digest` of the serialized body, with `created` and the exact
request `nonce`. Verify the signature with the destination's pinned key,
age, digest and nonce before reading or caching the result. An unsigned
response cannot establish even a negative answer.

The receiving server:

1. Refuses a sender it blocks (403, `this server does not talk to
   yours`). Its allow list is not asked: this is the one request it
   takes from a domain that is not on it. While it has no open pairing
   ticket, it refuses every such sender the same way before it fetches
   anything.
2. Checks the signature, age, nonce and digest as for any request.
3. Compares the ticket's hash with the open tickets' in constant time.
   A ticket it did not make or that was revoked is refused with 403 and
   `not a pairing ticket this server made`, one whose time is over with
   `that pairing ticket has expired`, and one that paired a server
   already with `that pairing ticket was used before`.
4. Uses the ticket up, puts the sender's domain on its allow list, and
   writes the pairing to its audit record.
5. Answers with a `PairAnswer`: its own domain, the sender's domain, and
   the request's nonce. The answer is signed with HTTP Message
   Signatures: algorithm `ed25519`, `keyid` one of the keys its
   discovery document lists, `tag="hermod-s2s-pair"`, covering
   `@status` and `content-digest`, with `created` and `nonce`.

The sender checks the answer's signature against the keys in the other
server's discovery document, its `content-digest`, that `created` is
within the usual limits, and that the answer names both domains and
carries the nonce it sent. Only then does it put the other server on
its own allow list and write the pairing to its audit record. Both
domains are proven: the sender's by the request's signature, the
receiver's by the answer's.

Pairing changes the allow lists and nothing else. A server whose
`federation.mode` is `open` talks to every server that is not blocked,
so for it the allow list entry matters only if the mode is changed to
`allowlist` later. An allow entry covers only that domain. A federation
block covers the domain and all subdomains at whole label boundaries,
including queued work and live links. A block wins over an allow list
entry, so pairing never lifts a block. A server whose federation is off has no
server-to-server API and makes no pairing tickets, so nothing pairs
with it. Pairing tickets are never logged.

## Looking up accounts and channels

A device asks its own server about `kim@example.net` with the usual
`directory` request; its server asks `example.net` with `/directory` and
answers with the usual `directory_entry`, whose `name` is then
`Kim@example.net`, the name as the account spells it with its domain.

- The request names accounts on the receiver, without the domain, and
  does not say who asks. The receiver learns that someone on the sender
  looked those names up.
- The answer has one entry for each name, in the order asked. A name
  with no account, or a disabled one, gets an entry with only the name,
  as asked. The receiver does the same work for it as for an account
  that exists.
- The asking server keeps each answer for up to 5 minutes and asks
  again after that. It may send several names in one request.
- An ordinary directory lookup never publishes a former account's
  closure. A missing entry gives no removal authority. A final
  closure goes to the relevant hosts as a signed control delivery
  bound to the account's home, identity and lifetime.
- The asking server remembers, for each account, the identity key and
  the highest device list version it has passed on. If a later answer
  carries an older list under the same key, it keeps handing out the
  newer one it has.
- Devices check everything themselves, exactly as for an account on
  their own server: the identity key against the one they trusted, each
  device certificate against the identity key, each device against the
  newest signed device list. Neither server can forge those.
- Each server logs only its own accounts ([key
  transparency](encryption.md#key-transparency)). An entry for an
  account with keys carries `log`, the proof that its keys and list are
  in the answering server's key log, always with the log's first entry.
  `log_size` in the request is the size of that log's head the device
  that asked kept, and each `log` proves the log grew from it. One
  request carries one size: the asking server asks separately for
  devices that kept heads of other sizes.
- The asking server passes `log` on as it came, with the answering
  server's published keys in `server_keys`. It cannot make a proof: the
  answering server signed the head. It keeps an answer without the
  consistency proof, and hands a kept answer only to a device that kept
  no head of that log, or a head of the same size. For any other device
  it asks again, at most once in 2 seconds for an account.
- `log_consistency` for another server's log works through `/key-log`:
  the asking server passes the answer on, and the device checks the head
  against keys that server publishes. A server does not give another
  server its log's entries: only its own accounts read them.

When the asking server cannot ask, its `directory_entry` has no identity
and a `problem`:

| `problem` | Meaning |
|-----------|---------|
| `not_federating` | The device's own server does not talk to that server: federation is off, or the server is blocked or not on the allow list. |
| `refused` | The other server does not talk to the device's server. |
| `unreachable` | The other server could not be reached or gave an answer that could not be read. Try again later. |
| `local_account` | The device's own account is local to its server, so the server asks no other server for it ([local accounts](#local-accounts)). |

`channel_find` with `#General@example.net` works the same way through
`/channel`. The answering `channel` event names the channel
`#General@example.net`, or carries the same `problem`. A channel that
does not take people from the asking server is answered as no channel
(see "Which servers a channel takes people from"). So is a channel that
lives on its server only (see "Channels on one server only").

The signed `/channel` answer includes `rosters` for public channels,
starting with the Owner's signed first roster for this name and domain.
A listed invite-only channel carries no staff list. Return no chain
when the starting record is absent. A newcomer waits in that case.

`channel_list` with `domain` works through `/channels`. The request has
no fields and does not say who asks. The answer is the list as the
asking server may see it: a channel that does not take people from the
asking server, and a channel that lives on its server only, are left
out. The asking server passes the answer to the device, with each name
as `#Name@domain`.

`ask_to_join` for `#Name@example.net` works through `/ask`. The request
carries `from`, the asker's address, `name`, the channel's name
without the domain, and `token`, the asker's token for the request. The answer carries `result`, as `asked` does:
`sent`, `waiting`, `not_listed`, `closed`, `member` or `too_many`. The
answering server keeps the asker's address with the request, and holds
the asking server to its share of the channel's requests, 25 of 100.

## Local accounts

An account can be local to its server: the person sets it
(`set_local_account`), or the server's Admins do, or the server starts
new accounts that way. The server tells the account's devices with
`local_account`: after `welcome` at each login while the account is
local, and when it changes. A device that is not told has an account
that is not local.

While an account is local:

- `/directory` answers for its name exactly as for a name no account
  has, and takes as long.
- `/inbox` refuses a note for it with status 404 and `no inbox takes
  that`, as for a name no account has.
- Its server sends no request to another server for it: no lookup, no
  note, no public list, no request to join, and it opens no room that
  another server hosts. A device that asks gets
  the `problem` `local_account` in the answer it would have got.
- Its server opens no room for it that other servers can reach: a
  channel that is not on one server only, or a room another server
  follows.

An Admin sets it for an account with the `admin` request
`set_local_account`. The person's own `set_local_account` is refused
from then on, until an Admin lets the account reach other servers
again.

Nothing tells another server that an account is local, or that it was
made local. Devices on other servers that already hold a conversation
with it see it as an account that is never there.

## Notes across servers

A device leaves a sealed note for `kim@example.net` with the usual
`deliver` request. Its server holds the sender to its own limits, then
sends `/inbox` to `example.net`:

```json
{ "to": "kim", "from": "sam@example.org", "data": "..." }
```

- `data` is the sealed note, base64url, at most 4096 bytes. Neither
  server can open it.
- `from` is the sender's address. Its domain must be the signing
  server's; anything else is refused with status 400. The receiver
  needs the sender to hold each one to its limits and to the block list
  of the account the note is for.
- The receiver refuses with status 404 and `no inbox takes that` when
  there is no such account or its inbox is full.
- A note from someone the account blocks, or from a server it blocks, is
  answered like one that was left, and dropped. The sender is not told.
- The sending server answers its device with `delivered`, or with an
  error that says why the note did not go.

A contact request that follows a contact link
(`hermod://contact/DOMAIN/NAME#TICKET`) carries the link's ticket
inside the sealed note. Nothing about it is in `/inbox`: only the
receiving account's own server is asked whether the ticket holds, by
the receiving device. A link to a local account works for accounts of
its own server only, as every note from another server for a local
account is refused.

An account blocks a person or a whole server with `block`:

```json
{ "type": "block", "who": { "person": "kim@example.net" }, "blocked": true }
{ "type": "block", "who": { "domain": "example.net" }, "blocked": true }
```

The server answers every device of the account with `blocked`, the two
lists in full. It sends the same after login when either list has
entries. An account may block up to 500 people and servers, and not its
own server. Blocks apply to notes from the account's own server too.

## Reports across servers

Someone reports a person or a channel to the staff of their own server,
never to another server ([reports](protocol.md#reports)). The `report`
request says whether those staff may pass it on: `forward`,
`forward_with_name` if the reporter's address may go with it, and
`forward_note` if the reporter's note may. `hub` names the server that
hosts the conversation it happened in, if that is another.

An authorized staff member who decides to pass it on sends
`forward_report` with the report's `id`.
The server refuses unless the report is open and its reporter set
`forward`, and passes a report on once. It goes to the server the
person or channel it is about is on. If that is the reporter's own
server, it goes to the server that hosts the conversation.

For a private channel use a signed delivery of `CaseSubmission`
to its verified host at `/report`. The submission carries a random
case number, an optional one-use binding, the consent choices and
the reviewed evidence. Omit the private room, local report id and
item numbers. A missing or invalid binding disables channel action
without changing the receipt. A withdrawal names the same case and
original delivery. Honor it in either arrival order.

### Person and public channel reports

An ordinary `/report` request looks like this.

```json
{ "id": "019b0f5e-7c3a-7abc-8def-0123456789ab",
  "about": { "kind": "person", "address": "sam@example.net" },
  "category": "harassment",
  "items": [
    { "from": "sam@example.net", "at": 1765400000,
      "kind": "text", "text": "get lost" },
    { "from": "The reporter", "at": 1765400030,
      "kind": "text", "text": "stop it" },
    { "from": "Another member", "at": 1765400060,
      "kind": "text", "text": "hey now" } ],
  "at": 1765400100 }
```

What the sending server takes out before it signs the request:

- **The reporter.** `from` is the reporter's address, and is there only
  if the reporter set `forward_with_name`. Its domain must be the
  signing server's. Without it, the reporter's own items read `The
  reporter` in place of their address.
- **Everyone else.** An item from anyone but the reporter and the
  person reported reads `Another member`, whatever the reporter chose.
  In a report about a channel, every item but the reporter's reads so.
- **The note.** `note` is there only if the reporter set
  `forward_note`.
- **The conversation.** `room` is there only when the receiver hosts
  the conversation. Only then does an item have a `seq`, and it is the
  receiver's own number for the item: each server numbers what it keeps
  of a room itself, so the sender gives the number the hub delivered
  the item under, and none for an item it has no such number for.
  `channel` names a public channel that the sender hosts, as
  `#Name@domain`. A conversation that neither server hosts is not
  named.

The items are the ones the reporter chose, with their recordings. A
report never carries a signed message, a signature or a key, so it
proves nothing about who said what.

- The receiver takes a report only about an address on its own
  domain, or about something in a room it hosts. Anything else is
  refused with status 400 and `that report is about nothing on this
  server`.
- The receiver answers `{}` before it keeps the report. It looks up
  whether it has the account or the channel only afterward, and drops
  a report about one it does not have. So neither the answer nor the
  time it takes says whether an account or a channel is there.
- Reports and withdrawals wait in one line, at most 256 of them, and
  the receiver works through them in the order they came. While the
  line is full it answers status 503, and the sender tries again
  later.
- The receiver checks the sizes as for a report from a device, its own
  limit on a report's size included, and refuses one that is too large
  or has a recording that is not an Ogg file with status 400.
- The receiver keeps it with its own reports, with the sender's domain
  as `forwarded_by`. A report it has from that server with that `id`
  already is answered like one that was kept.
- It holds each server to a number of reports an hour, and counts the
  reports one server passes on about one person in one day as one.
- It keeps a bounded number of reports from each server. Past it, the
  oldest that server passed on go, so that no server can push out what
  the receiver's own people reported.

A reporter can take a report back while it is open on their own server
(`report_withdraw`), also after it was passed on. Their server then
deletes what it held and sends `/report/withdraw` to the server it
passed the report on to:

```json
{ "id": "0198c1d2-7a11-7c3e-9f40-2b6d5e8a1c77" }
```

- `id` is the report's id on the sending server, as in the
  `ForwardedReport`.
- The receiver finds the report by the signing server's domain and that
  id, so a server withdraws only what it passed on itself.
- If the receiver's copy is open, the receiver deletes what it held:
  the items, the recordings and the note. It keeps the summary, marked
  as withdrawn, for as long as it keeps other summaries.
- A copy the receiver's staff resolved already stays as it is.
- The answer is `{}` in every case, also when the receiver has no such
  report. It is given before the receiver looks for its copy. A
  withdrawal that comes right behind its report waits behind it in the
  same line, so it finds the report kept.
- The sender tries again, at most every five minutes, until the
  receiver answers or the sender no longer keeps the report's summary.

## Rooms on another server

Every room is hosted by one server, its hub:

| Room | Hub |
|------|-----|
| Public channel `#General@example.org` | `example.org`. The room key comes from the name, that domain and the channel's reach. |
| Invite-only channel | The server of whoever made it. Its link and its invitations name it. |
| Two contacts | The server of whoever added the other first. The invitation names it. |

Any other server with someone in the room is a follower. It passes its
people's room requests to the hub and the hub's events back, and it keeps
the room's stored history for its own people. Only the hub orders the
room: it accepts the first commit in each epoch, and a follower never
accepts one, not even while the hub cannot be reached.

### Opening

A device opens a room on another server with the usual `open` request,
with two more fields:

```json
{ "type": "open", "room": "...", "hub": "example.org", "at": 1765400000,
  "auth_key": "...", "proof": "..." }
```

`proof` is then a signature, with the room's auth key, over the label
`open room on another server`, the challenge the device's own server
gave it, the room id, the hub's domain, the account's address as
`address_key` spells it (`kim@example.net`: the name as accounts are
compared, the domain in lower case) and `at` as 8 bytes, big-endian
(`keys::remote_room_proof_message`). Later requests name the room alone.

- The device's own server checks the proof and derives the room id
  from the auth key. The hash label is `public channel room id` for
  named public channels and `room id` for private channels and
  contacts. The proof binds that exact id. The hub checks the kind
  against the hosted channel, even if the follower has no listing.
- The hub checks the same, that `hub` is its own domain, that the
  address is on the domain of the server that sent it, and that `at` is
  within 120 seconds of its clock. It takes each proof once.
- So the follower cannot use the proof for another account, at another
  hub, or later.
- `watch` is never passed on: push watches stay with the device's own
  server.
- What the device signed to join with a join ticket (`accept`) is
  passed on as it came, for the hub to check. It names the ticket by
  its hash. Neither server is sent the ticket itself, or the room's
  key.

The answer is the usual `opened`. Its `last` is the newest item the
device's own server keeps for the room, numbered by that server.

A hub starts no room for an account of another server. Such an account
opens only a room that one of the hub's own accounts started: the
person who makes a channel, or who adds a contact first, is on the hub.
For a room the hub has nothing of, the account gets the error "You do
not have access to that conversation.", the same words as for a wrong
key and as for a channel that lives on the hub only. The hub looks up
the same things before each of these answers, and it does not start to
follow the room for the account's server.

When the hub cannot be asked, the device gets `unreachable` instead:

```json
{ "type": "unreachable", "room": "...", "hub": "example.org", "problem": "unreachable" }
```

`problem` is one of those in the table above. The room is not open.
When the hub answers again, the device's server sends `reachable` with
the room, and the device opens it again with a new proof. A device with
the room open gets `unreachable` too when the link to the hub breaks.

### The live link

A follower opens one WebSocket to the hub, `GET` on `/ws` under the
hub's `endpoint`, with the upgrade request signed like any other. It
carries every room the two share. The follower opens it when one of its
devices opens a room there and closes it when none has one open. Each
message is a text frame of JSON, tagged with `type`. A binary frame is
not taken: the link is closed.

| From | `type` | Fields | Meaning |
|------|--------|--------|---------|
| Follower | `conn` | `conn`, `account`, `login`, `challenge`, `hidden` | One device's connection, before its first request: the follower's number for it, the account's address, its enrolled device and account lifetime if available, the challenge the follower gave it, and whether the account is invisible. |
| Follower | `request` | `conn`, `request` | A room request from that device, as the device sent it. |
| Follower | `talk_cancel` | `conn`, `press` | Gives up an unanswered request. |
| Follower | `talk_end` | `conn`, `stream`, `frames`, `tail`, `recent` | Releases a grant by its hub number with the count and recent packet window sent on the voice link. |
| Follower | `gone` | `conn` | The connection closed, or has no room open here any more. |
| Hub | `events` | `to`, `event` | A room event for each of these connections. |
| Hub | `deliver` | `deliveries` | As `/deliver`. |
| Follower | `delivered` | `through` | As the answer to `/deliver`. |
| Hub | `wake` | `room` | As `/wake`. |
| Sender | `control_part` | `part` | One bounded part of a signed delivery for this destination. |
| Receiver | `control_receipt` | `receipt` | Signed acknowledgment of the exact stored request. |

- A follower has one link to a hub. When the hub takes another from
  the same server, it closes the older one.
- An `account` that is not on the follower's domain is refused, and the
  link is closed.
- The hub takes a bounded number of accounts it has not seen before
  from one follower in an hour. Past it, the device of such an account
  gets an error that says so, and the account is not kept.
- When the hub stops talking to a follower, by its allow list or its
  block list, it closes the link, whether or not anything is being
  sent on it. When it blocks one account, that account's devices leave
  the rooms they have open there.
- The hub takes these requests from a follower: `open`, `leave`,
  `leave_channel`, `visibility`, `close`, `fetch`, `create`, `commit`,
  `due_refused`, `keep_guest`, `clear_listener`, `post`, `nudge`,
  `message`, `remove`, `set_retention`, `talk_start`, and
  for a channel `set_policy`, `set_admins`, `set_welcome`, `kick`,
  and `move_channel`. Channel deletion requires a local Owner and
  never crosses this link. Everything else is answered with
  an error. History requests and push watches never reach the hub: the
  device's own server answers them, and a channel is made only on its
  maker's own server. Use the link's own `talk_end` and `talk_cancel`.
  Putting either in a `request` closes the link.
- The hub holds each account to the limits its own accounts have, and
  the follower as a whole to its own.
- Ordinary room events require an open room on that link. Group
  control can precede opening. Route it only to the named hub on
  the authenticated connection. The host sends an answer without
  a hub field value. The follower rejects an asserted source and
  supplies the peer domain itself. Devices check that source and
  the signed response against the outstanding request.

### Binding a remote device

The follower takes the login from its own authenticated connection.
The hub checks that the canonical address belongs to that home.
A missing login cannot establish a group session. Fetch the current
signed list independently. Check the logged-in device against the
membership certificate, identity and list. Consume the host's
single-use challenge even on a failed answer. A different device
on that same list cannot answer for this login. A changed list,
lost link or expired session requires a fresh proof.

Route contact identity requests to the recipient's home. The
recipient can bind and confirm the agreement at the host before
opening the conversation. Ownership queries and private restart
approval stay local. A link grants no membership or staff powers.

### Dues

The hub orders a room's changes to its encrypted group, as it orders
everything else in the room ([dues](protocol.md#dues)). It raises the
room's dues, keeps them, and picks the device that carries each out
among every connection in the room, its own and its followers'. A
follower passes each `due` event, `carry` included, to its device as
it came. The device's commit, its `due_refused` and its `leave_channel`
go to the hub as any request does. The settings that time dues,
`refresh_hours` and `idle_days`, are the hub's.

An account's home sends its signed list, final closure or identity
retirement to the hosts it has recorded for that lifetime. Verify
the authenticated source, account, incarnation, identity, signing
generation and destination. Check the list's account signature and
version or the signed standing event before changing any group.
A suspension or disable never authorizes removal.

Record the newest list and each final event with the source write.
Retry without an open device until the host acknowledges durable
storage and any resulting holds. A duplicate gets a receipt again.
A receipt for a superseded list cannot clear its replacement.

In the other direction, the host queues member notices for the
recipient's home in order. Each delivery binds the original notice,
recipient and deadline. Verify the home route and current identity
before delivery. A stale recipient gets no notice. The same receipt
format applies so the sender cannot probe for a replacement account.

A hub that cannot reach a follower lets the dues that wait for the
follower's devices wait; they are carried out when the link is back, or
by a device on another server.

### A channel's staff on other servers

Owners are local to the host. A remote moderator can exercise
authorized channel powers. A public rename or extension of reach
requires a local Owner. The host refuses a remote rename before
looking up the name. A move never changes the channel's kind.

What staff sign for one connection (taking the floor, `kick`, a
channel nudge, the welcome message, deleting someone's item,
and the `move` of `move_channel`) is signed
differently for a room on another server
(`keys::remote_channel_admin_message`): over the challenge of the
device's own connection, the room, the hub's domain, the Admin's own
address, the time and the action. The field that carries the signature
then holds the time, 8 bytes big-endian, followed by the signature
(`keys::remote_admin_field`).

- The hub takes it only if the address is the connection's account and
  one of the channel's staff with that identity key, the time is within
  2 minutes of its own clock, and it has not seen the signature before.
  So the Admin's own server cannot use it for another account, at
  another hub, or again later.
- To delete a stored item the action is `remove`, a space, and the
  item's hash in base64 (`keys::remote_remove_action`). The hash is the
  SHA-256 of the item as every server keeps it and every device gets
  it: a message's sealed history item (its `data`), or a voice
  message's sealed talk note
  (`keys::item_hash`). Each server numbers what it keeps itself, so the
  Admin's server gives the hub its number for the item in `seq`. The
  hub takes the signature only if the item it numbers `seq` has that
  hash, so the Admin's server cannot point the deletion at another
  item.

A follower holds its own people to a channel's rules too. It does not
pass `opened` to an account that the rules it carries ban, and it puts
such an account's connections out when `channel_changed` brings rules
that ban it: the device is told `banned`, and the hub `leave`.

A ban in a channel's rules names a whole address, or a whole server as
an at sign and its domain, `@example.net`, which covers every account
there. Servers refuse rules that ban a bare name.

### Channels on one server only

A channel lives on one server only (`&General`) unless it was opened to
other servers. Such a channel is not part of federation at all:

- Its server answers `/channel` for its name exactly as for a name no
  channel has, leaves it out of the public list it gives other servers,
  and answers a request to join it as for a channel that is not listed.
- An account of another server that opens its room is refused with the
  words for a room it holds no key to, "You do not have access to that
  conversation.", and the room is never followed by another server.
- Its signed rules name its server in `local_to`. Members' apps, and
  the server, then take nobody whose address is on another server,
  whatever the list of servers says, so an account of another server
  cannot be in its encrypted group either.
- A public channel's room is the one its name gives a local channel,
  which is not the room the same name gives a channel that other
  servers can reach. A server that asks for `#General@example.org`
  therefore looks at another room than `&General` has.

The name of a public channel gives its room's key, so another server
can try to open the room of a local public channel whose name it
guesses. It learns nothing from that: the refusal is the one for a
room the hub has nothing of ("Opening", above), and a report that
names the room is answered like one that names a room the hub does not
host. An invite-only channel's room cannot be guessed.

An Owner opens a local channel with `move_channel` and `open`. The
channel moves to a new room: for a public channel the room its name
gives a channel that other servers can reach, for an invite-only one a
room with a new random key. Its rules lose `local_to`. Links and
unanswered invitations to the old room stop working. A channel that is
open stays open.

### Which servers a channel takes people from

A channel's rules may list the only servers whose people may be in it:
`servers`, a list of domains, at most 64. With no list, the channel
takes people from any server. A list that is not empty names the
channel's own server too, and the hub refuses rules whose list leaves
its own domain out. Rules whose list keeps out someone on the staff
above their signer do not count, as with a ban. The hub also refuses
rules whose list newly keeps out someone on the staff of the signer's
own rank, as it refuses such a ban (see encryption.md, "Channels").

Someone on a server that is not listed is kept out exactly as someone
banned is:

- The hub refuses `open` with `banned`, and puts the account's
  connections out when new rules leave its server out.
- A follower does the same for its own people, from the rules it
  carries.
- Members take such an account's devices out of the encrypted group.
- The hub stops following for a server the rules no longer take, by the
  list or by a ban of the whole server: it deletes what waits for that
  server in the room's queue, sends it nothing more of the room, and
  does not wake it. The server is told once, with a `closed` delivery,
  and deletes what it kept of the room.
- `/channel` answers a server the channel does not take as if there
  were no such channel.

A server's operator can also keep a list for a public channel on their
own server. It is not part of the signed rules: only that server holds
people to it. It refuses `open` for an account on another server that
is not on the operator's list with the error "This channel does not
take people from your server.", and answers `/channel` as above.

### Voice between servers

The hub gives the floor, as it does for its own devices: `talk_start`
is a request on the live link, the link's own `talk_end` lets go of
it (below), and `talk_granted`,
`busy`, `talk_started` and `talk_ended` are events on it. Audio never
goes on the live link. It goes on the voice link, a QUIC connection
(RFC 9000) beside it, as QUIC datagrams (RFC 9221): a lost packet costs
the frames in it and never holds up the ones behind it.

**Opening the voice link.** While its live link to a hub is open, a
follower keeps one voice link to it:

1. It asks for a ticket with a signed `POST` to `/quic-ticket`. The
   answer is 32 random bytes, good once and for 60 seconds, for the
   server that asked.
2. It connects with QUIC to `quic.port` at `quic.host`, or at the
   host of `endpoint`, with ALPN `hermod-s2s/1` and TLS 1.3. It takes
   only the certificate whose SHA-256 is `quic.cert_sha256`, or, when
   that is missing, one that checks out for the host as for any HTTPS
   site.
3. It opens one stream and sends the ticket as its first frame. Frames
   on the stream are a four-byte big-endian length and then that many
   bytes. The hub answers with a frame of the one byte 1, or closes the
   connection with `not a ticket this server gave`.

The connection is then the follower's, as its live link is. A newer
voice link from the same server takes the place of an older one. With
no voice link, nothing is heard across the two servers: a follower
refuses `talk_start` for a room at that hub with "Can't talk: the voice
link to example.org is not open.", and a hub sends no audio to a
follower without one. Voice messages the hub keeps still arrive as
deliveries.

**Audio.** Each frame is one datagram:

- From the follower: its number for the talking device's connection, 8
  bytes big-endian, then the `AudioUp` frame with the hub's stream ID
  (`federation::link_audio_up`). The hub drops frames from a connection
  that does not hold the floor, and holds each connection to the frame
  rate its own devices have, and the follower to its bytes per second.
- A frame too large for a datagram goes as a frame on the voice link's
  stream instead.
- From the hub: an `AudioDown` frame with the hub's stream number, one
  copy for each follower with a connection in the room, whatever the
  number of listeners there. The hub does not send a talker's audio
  back to the talker's own server.
- A follower passes its own talker's audio straight to its other
  devices in the room, without waiting for the hub.
- Stream numbers are each server's own. A follower gives every stream
  of a hub a number of its own, in `talk_granted`, `talk_started`,
  `talk_ended` and the audio frames it passes to its devices.
- No server buffers audio: each frame is passed on as it arrives.

The hub sends `talk_ended` immediately on ending the turn. Receiving
followers remap the stream and pass the end on immediately. They give
outstanding packets the same bounded 60 ms window as devices, only
for original listeners still entitled to them. The talker's own server
uses the final number it relayed locally on normal release, including
when the hub received fewer frames. Every server honors a cut.

**Letting go.** The follower assigns a separate sequence of presses
per virtual connection at each hub. It translates replies and cancels
in both directions. A device sends the local stream number back.
After handling its device's end, the follower names the hub stream
and counts only successful handoffs to the voice link, including
reliable fallback. The tail names the highest number sent. In
`recent`, bit zero represents that number and bit seven the number
seven earlier. Missing bits need no wait. Empty and cut use zero
frames and zero bits.

The hub counts matching frames only after processing them. On a
normal release wait for both the count and the advertised bits,
at most 250 ms from the first link end. A different request never
ends this wait. A cut ends it immediately. Old packets, callbacks and
timers cannot count toward a later grant. The hub's downstream tail
describes only audio it accepted.

When someone starts talking, the hub tells every follower of the room:
`wake` on the link, or `/wake` for a follower with no link. The
follower sends its usual push to its devices that watch the room and
do not have it open. Push subscriptions stay with the follower.

### Deliveries

What a room keeps does not go as `events`. The hub puts it in a queue
for each follower, numbered in rising order, and sends it as
`Deliveries`: on the live link when there is one, otherwise with
`/deliver`.

```json
{ "deliveries": [
  { "id": 41, "room": "...", "at": 1765400000,
    "item": { "type": "message", "seq": 5, "data": "..." } } ] }
```

| `item` | Fields | Meaning |
|--------|--------|---------|
| `message` | `seq`, `data`, `item` | A sealed text message: `data` is the MLS message for connected devices, `item` the history item (`epoch`, `data`) that is kept. `seq` is the hub's number for it, or 0 when the hub does not keep it. |
| `removed` | `seq` | The item the hub numbered `seq` was deleted. |
| `retention` | `retention` | How much of the room's history its people or its rules have kept. |
| `closed` | | The room was closed for good. |
| `moved` | | The channel moved to another room, and the hub deleted what it kept of this one. The follower deletes its copy. |
| `gap` | `from`, `to` | What happened in the room between these times was dropped from the queue. |
| `turn` | `seq`, `epoch`, `millis`, `note`, `frames` | A voice message the hub keeps: its sealed talk note and frames, the group epoch it was recorded in and how long it lasted. |

- The follower answers with the highest `id` it has, `through`. The hub
  then deletes everything up to it. A follower takes no delivery twice.
- An `id` is not used twice: a hub that starts counts no lower than
  the time, in microseconds. A hub whose database was put back from a
  copy, on a machine whose clock is behind, may still count below what
  a follower has. So before the first
  batch it sends a follower after starting, the hub sends an empty
  batch, and the follower's answer says what it has. Whatever waits
  under an `id` the follower would drop as old, and was not sent
  before, the hub numbers anew, past the follower's `through`, in the
  same order. It deletes only what it sent and the follower has.
- The follower keeps each message under a number of its own, with the
  hub's beside it, and sends its devices the usual `message` with its
  own number. It keeps a message only when the hub keeps it, and for no
  longer than its own settings allow.
- A voice message is delivered once it ended and was stored, whether
  or not the follower's people heard it live. The follower keeps it
  under a number of its own and tells its devices with `turn_stored`.
  It never passes on the hub's own `turn_stored`.
- A follower takes deliveries only for rooms one of its people opened
  at that hub in the last 30 days. The hub stops queueing for a
  follower none of whose people opened the room for that long.
- The hub retries a follower it cannot reach, waiting longer each time,
  up to 5 minutes. It keeps a delivery for 24 hours, and no more than
  its size cap for each follower and its size cap for all followers
  together: past that one, the follower most is kept for loses its
  oldest. What it drops it replaces with a
  `gap` for each room, which the follower passes to its devices as a
  `gap` event with the hub's domain and the two times, now and each
  time the room is opened.
- A follower that starts again sends `/since` to each hub, so it is not
  left waiting for the next retry.

## Checking a closed channel

A home forwards a returning device’s room proof to the host over
the signed retirement endpoint at /s2s/1/retirement. The reply carries
the host’s signature through to that device. The home never answers
from cached follower state. No current membership row is required.
