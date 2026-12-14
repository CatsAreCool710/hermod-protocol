# Hermod protocol documentation

Hermod is a privacy-first push-to-talk app: channels and contacts, live
voice with talk tones, text messages and stored history, all end-to-end
encrypted, on a server that cannot hear or read what is said. These
documents describe what the server and every app share: the wire
protocol, password logins and end-to-end encryption. They are for
developers building a Hermod server or app.

The server and client repositories each include this repository as a git
submodule at `protocol/`, and have their own guides for running a server
and using the apps.

Hermod is very experimental. Its encryption and login code have not had
an independent security audit. Read
[Very experimental](../README.md#very-experimental) in the README before
relying on it.

## Design

- [The wire protocol](protocol.md): addresses, the discovery document,
  QUIC and WebSocket connections, framing, logging in, restarts, the
  message families and versioning.
- [Message reference](messages.md): every message, value and field, and
  every kind of link.
- [Logging in](login.md): passwords with OPAQUE, second factors,
  passkeys, and letting an app or a browser in from another device.
- [How Hermod encrypts talk](encryption.md): MLS groups, SFrame audio,
  the key store, stored history, devices and recovery, safety words,
  channels and their staff, profiles, who can hear, and the limits of the
  design.
- [Privacy design](privacy.md): what the server keeps, what it can and
  cannot see, and why.
- [Federation](federation.md): how the servers of two domains talk: the
  discovery document's `federation` object, signed requests between
  servers, what they send each other, and rooms that people on several
  servers share.

## The code

- `crates/hermod-proto`: the wire protocol's types, keys and
  signatures, and channel staff and rules.
- `crates/hermod-opaque`: password logins with OPAQUE (RFC 9807), both
  sides.
- `crates/hermod-e2ee`: end-to-end encryption for the apps.
- `crates/hermod-build`: names the build a server or app is made from,
  for their build scripts.

The Rust types are the definition of the protocol. Where these documents
and the code disagree, the code is right; please report it.

## How Hermod is made

Much of Hermod's code and documentation is written with AI coding
tools, directed by its maintainer, a programmer who uses a screen reader
every day. The maintainer reviews the AI's changes before they go in, and
changes are formatted, linted and tested on Windows and Linux before they
are committed. Security-sensitive parts are built on established
libraries instead of being written from scratch, and AI reviews of the
design and code are run along the way, but none of that replaces an
independent audit.

AI can get things wrong in ways that are not obvious, including in
security code. If something looks wrong, reads oddly or does not work
with your screen reader, please report it.

If software made with AI is not for you, that is completely fine, and no
hard feelings.

## Getting help

[Report problems on GitHub](https://github.com/CatsAreCool710/heimdall-protocol/issues).
For a mistake in these documents, name the page and the section.

## License

Copyright 2026 Jeremiah Ticket and the Hermod contributors.

These documents are under the Creative Commons Attribution 4.0
International license ([LICENSE](LICENSE)). Anyone may share and adapt
them, crediting Jeremiah Ticket and the Hermod contributors. The code
examples in them may also be used under the MIT license or the Apache
License, version 2.0, the licenses of the protocol crates
([../LICENSE-MIT](../LICENSE-MIT), [../LICENSE-APACHE](../LICENSE-APACHE)).
