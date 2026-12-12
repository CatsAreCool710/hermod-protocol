# Federation: servers talking to each other

How the servers of two domains talk, so that `sam@example.org` and
`kim@example.net` can be contacts and share channels. The types are in
`crates/heimdall-proto/src/federation.rs`; this page is a map of them.
The design and its reasons are in the federation proposal; this page says
what is built.

Federation is off unless a server's operator turns it on. Heimdall is
unreleased and very experimental: this stays protocol version 1, can
change without notice, and has not been independently reviewed.

Nothing here lets a server hear or read a conversation. What crosses
servers is as sealed as what a device sends its own server: MLS messages,
SFrame audio and sealed notes. Servers learn who talks to whom, as a
single server does; [privacy.md](privacy.md) says exactly what.

## Domains

A server's domain is the one whose discovery document it publishes:
`https://DOMAIN/.well-known/heimdall`, served over HTTPS with an ordinary
certificate for that exact domain, with `domain` in it saying the same.
That certificate is the root of the server's identity to other servers,
as it is to apps.

- A domain is ASCII, in lower case. An internationalized domain is
  written in its A-label (`xn--`) form.
- An IP address is not a domain.
- A domain with a `:port` is for test servers only, under `.test` or
  `.localhost` (`federation_domain`).

## The discovery document's `federation` object

Null, or missing, where federation is off. Otherwise:

| Field | Meaning |
|-------|---------|
| `endpoint` | The base URL of the server-to-server API, such as `https://heimdall.example.org/s2s/1`. |
| `keys` | The server's signing keys, newest first: each `{ id, key, expires }`, with `key` an Ed25519 public key (base64url) and `expires` in seconds since 1970. |
| `revoked` | Keys that must no longer be accepted: each `{ id, at }`. Listed for at least 30 days. |
| `quic` | Where the server takes server-to-server QUIC, or missing: `port`, `host` and `cert_sha256`, as for apps. |
| `contact` | Where to send abuse reports and operator mail: a `mailto:` or `https://` URL. |
| `max_frame` | The largest message the server takes, in bytes. |

A key's `id` is fixed by the key (`key_id`): the first 16 bytes of the
SHA-256 of the signed layout (`keys::signed`) with label `server key` and
the public key, in base64url.

A server keeps a peer's document for as long as its `Cache-Control` says,
24 hours at most, and trusts a key from it for 7 days at most without
fetching again. A request signed with a key id the cached document does
not list makes it fetch again, at most once a minute for each domain. A
document that cannot be fetched leaves the cached one in use until it
runs out.

## Signed requests

Every request from one server to another is an HTTPS request under the
peer's `endpoint`, signed with HTTP Message Signatures (RFC 9421):

- Algorithm `ed25519`, `keyid` the key's `id`, and `tag="heimdall-s2s"`.
- Covered components: `@method`, `@authority`, `@path`, `@query`, the
  `heimdall-origin` header (the sending server's domain) and, for a
  request with a body, `content-digest` (RFC 9530, SHA-256).
- Parameters `created` and `nonce`.

The receiving server:

1. Reads `heimdall-origin` and refuses a domain it does not federate with
   (403), before it fetches anything.
2. Finds that domain's keys, cached or fetched, and checks the signature
   with the key `keyid` names.
3. Checks that `@authority` is one of its own names: its domain, or the
   host of its `endpoint`. It takes them from its config, never from a
   header a proxy adds.
4. Refuses a `created` more than 5 minutes in the past or 1 minute in
   the future, and a `nonce` it has seen from that domain in that time.
5. Checks `content-digest` against the body.

Responses are not signed: the request went over HTTPS to the URL the
peer's own discovery document named.

A refusal is JSON, `{ "reason": "..." }` (`Refusal`). With status 401 the
reason is one of: `not signed`, `could not fetch your discovery
document`, `unknown key`, `bad signature`, `signed for another host`,
`too old`, `from the future`, `seen before`, `content-digest does not
match the body`. Status 403 is `this server does not talk to yours`.
Status 429, with `Retry-After`, is a peer over its limits.

## Requests

All are `POST`, with a JSON body, under `endpoint`.

| Path | Body | Answer | What it does |
|------|------|--------|--------------|
| `/ping` | `Ping` | `Pong` | Proves the two servers accept each other's signatures. |
| `/keys-changed` | none | none | The sender's keys changed: fetch its discovery document again. Signed with a key the new document lists. |
| `/directory` | `DirectoryQuery` | `DirectoryAnswer` | What the receiver publishes of up to 32 of its accounts: keys, device certificates, the signed device list, the sealed profile. |
| `/channel` | `ChannelQuery` | `ChannelAnswer` | Whether the receiver has a public channel by that name, and how it is spelled. |
| `/inbox` | `Note` | `{}` | Leaves a sealed note, such as an invitation, in the inbox of one of the receiver's accounts. |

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
- The asking server remembers, for each account, the identity key and
  the highest device list version it has passed on. If a later answer
  carries an older list under the same key, it keeps handing out the
  newer one it has.
- Devices check everything themselves, exactly as for an account on
  their own server: the identity key against the one they trusted, each
  device certificate against the identity key, each device against the
  newest signed device list. Neither server can forge those.

When the asking server cannot ask, its `directory_entry` has no identity
and a `problem`:

| `problem` | Meaning |
|-----------|---------|
| `not_federating` | The device's own server does not talk to that server: federation is off, or the server is blocked or not on the allow list. |
| `refused` | The other server does not talk to the device's server. |
| `unreachable` | The other server could not be reached or gave an answer that could not be read. Try again later. |

`channel_find` with `General@example.net` works the same way through
`/channel`. The answering `channel` event names the channel
`General@example.net`, or carries the same `problem`.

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

An account blocks a person or a whole server with `block`:

```json
{ "type": "block", "who": { "person": "kim@example.net" }, "blocked": true }
{ "type": "block", "who": { "domain": "example.net" }, "blocked": true }
```

The server answers every device of the account with `blocked`, the two
lists in full. It sends the same after login when either list has
entries. An account may block up to 500 people and servers, and not its
own server. Blocks apply to notes from the account's own server too.
