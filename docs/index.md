# Heimdall protocol documentation

The protocol repository holds what the Heimdall server and every app
share: the wire protocol, password logins and end-to-end encryption. These
documents describe the design. The server and client repositories each
include this repository as a git submodule at `protocol/`, and have their
own documentation for running a server and using the apps.

Heimdall is very experimental. It has not been released, and its
encryption and login code have not had an independent security audit.
See the [README](../README.md#very-experimental).

## Design

- [The wire protocol](protocol.md): addresses, the discovery document,
  QUIC and WebSocket connections, framing, the message families and
  versioning.
- [Message reference](messages.md): every message, value and field, and
  every kind of link.
- [Logging in](login.md): passwords with OPAQUE, second factors,
  passkeys, and letting an app or a browser in from another device.
- [How Heimdall encrypts talk](encryption.md): MLS groups, SFrame audio,
  devices and recovery, safety words, profiles (display names and status
  messages), who can hear, channels and their moderation, messages and
  stored history.
- [Privacy design](privacy.md): what the server keeps, and what it can and
  cannot see.
- [Federation](federation.md): how the servers of two domains talk: the
  discovery document's `federation` object, signed requests between
  servers, what they send each other, and rooms that people on several
  servers share.

## The code

- `crates/heimdall-proto`: the wire protocol's types, keys and signatures,
  and channel moderation.
- `crates/heimdall-opaque`: password logins with OPAQUE (RFC 9807), both
  sides.
- `crates/heimdall-build`: names the build a server or app is made from,
  for their build scripts.
- `crates/heimdall-e2ee`: end-to-end encryption for the apps.
