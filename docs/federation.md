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
