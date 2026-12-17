# Hermod protocol

The parts of Hermod that the server and every app share, kept in one
place so they cannot drift apart. The server and client repositories
include this one as a git submodule at `protocol/`.

Hermod is a privacy-first push-to-talk app: channels and contacts, live
voice with talk tones, text messages and stored history, all end-to-end
encrypted, on a server you can host yourself that cannot hear or read
what is said.

## Very experimental

Hermod is very experimental. Its encryption and login code have not
had an independent security audit. Do not rely on it yet to keep
anything private or to reach anyone when it matters. It is written with
AI help; see [How Hermod is made](#how-hermod-is-made).

## Layout

- `crates/hermod-proto`: the wire protocol: the messages on the
  connection and in rooms, keys and signatures, and channel staff and
  rules.
- `crates/hermod-opaque`: password logins with OPAQUE (RFC 9807), both
  sides. The apps and the web pages run the client side, the server the
  rest.
- `crates/hermod-mls` contains the shared public verifier, observer
  and transaction storage for MLS handshakes.
- `crates/hermod-proposer` holds the host's external sender and
  exposes only a checked Remove operation. The full check builds
  the valid API and checks that prohibited calls fail to compile.
- `crates/hermod-e2ee`: end-to-end encryption for the apps: the account
  secret and linking devices, MLS groups (RFC 9420), SFrame audio
  (RFC 9605), invitations, recovery keys, safety words, sealed profiles
  (display names and status messages) and who can hear a conversation.
  The server does not use it. Only its tests do, to act as real apps.
- `crates/hermod-build`: names the build a server or app is made from
  (version, commit and protocol commit), for their build scripts.
- `docs/`: the design documents. Start at [docs/index.md](docs/index.md).

## Addresses

Everyone has an address, `name@domain`. The domain comes from the
server's configuration. The server does not have to run on that host:
people can be `kim@example.net` while the server runs on
`hermod.example.net`. Apps find the server through
`https://example.net/.well-known/hermod`, which gives its QUIC port and
certificate and its WebSocket address, so people type only their
address. A channel's Owners and Admins sign its rules with their own
identity keys and name people by full address, so members can check the
rules without trusting the server.

## Changing the protocol

A change is committed in this repository first. Then the server and
client repositories each commit the new submodule commit, so each
records the protocol it was built and tested against.

## Tests

The crates build with Rust 1.95 or later.

```
cargo test --workspace
```

The encryption tests run several devices against a stand-in for the
server's ordering.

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

[Report problems on GitHub](https://github.com/CatsAreCool710/hermod-protocol/issues).

## License

Copyright 2026 Jeremiah Ticket and the Hermod contributors.

The code is under either the MIT license ([LICENSE-MIT](LICENSE-MIT))
or the Apache License, version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)),
at your choice. Anyone may use, change and share it, open or closed,
keeping the copyright and license notices. It comes with no warranty of
any kind.

The documentation in `docs/` is under the Creative Commons Attribution
4.0 International license ([docs/LICENSE](docs/LICENSE)). Anyone may
share and adapt it, crediting Jeremiah Ticket and the Hermod
contributors. The code examples in the documentation may also be used
under the code's licenses. [NOTICE](NOTICE) says the same.

The protocol crates are permissive so that anyone may build their own
compatible app or server. The Hermod server is under the GNU Affero
General Public License, version 3 or later, and the Hermod apps and
their engine under the GNU General Public License, version 3 or later.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): setting up
(`scripts/setup-dev.sh`), the `dev` and `main` branches, commit messages,
the checks that run before each push and in CI, versions, the changelog
and releases.
