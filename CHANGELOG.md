# Changelog

What changed in each release of the Heimdall protocol, the wire protocol and end-to-end encryption that the server and the apps share. Each version starts with Breaking changes, what stops working with older apps or servers, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each, for the people building a server or an app on it; the [documentation](docs/index.md) has the details. Versions follow [Semantic Versioning](https://semver.org); the protocol version on the wire is separate, and is 1.

## [0.1.0] Unreleased

### Breaking changes

- Before version 1.0, messages and encryption can change between releases while `PROTOCOL_VERSION` stays 1, with nothing kept for older peers. A server and the apps that use it must be built against the same release. A mismatch the version does not catch fails when a message does not decode.
- Invitations name the conversation's hub, the server that hosts it, inside what is signed. An invitation written before this does not open, and older apps do not open new ones.
- Reports have a new form: `report` carries a `report` with an id, what it is about, a category, a note and chosen items, is answered with `report_sent`, and `/report` between servers carries the same items. `reported`, `dismiss_report`, `reason` and `quoted` are gone. Apps and servers from before this cannot send or take reports with newer ones.
- Audio between servers goes on the voice link and never on the live link, which is closed for a binary frame. A server from before this cannot talk across servers with a newer one.
- A channel's rules may list the only servers whose people may be in the channel (`servers`). Apps and servers from before this do not keep anyone out by the list.
- A channel's staff on another server sign the deletion of someone's item with the item's hash, `remove HASH`, where it was `remove` alone. A hub from before this refuses such a deletion from a newer app, and a newer hub refuses one from an older app.
- A channel's rules may ban a whole server, written `@example.net`. Apps and servers from before this do not keep such a ban. Servers refuse rules that ban a bare name: a ban names a whole address.

### Added

- Federation: `POST /s2s/1/report/withdraw` with a `WithdrawnReport`. When a reporter takes back a report that their server's staff passed on, their server tells the other server, which deletes what its copy held.
- Server staff: `RemoveFromChannel` and `AllowInChannel` take the full address of an account on another server as well as the name of one of the server's own, for a channel the server hosts. A channel's `removed` list in the staff's list of channels names such accounts by their full address.
- One logged-in connection per device, carrying the account and its conversations, over QUIC first with the WebSocket as the fallback. The server knows who is in which channel, so it can keep banned accounts out; what is said stays end-to-end encrypted.
- End-to-end encryption: MLS groups (RFC 9420) and SFrame audio (RFC 9605), each audio frame bound to the person talking and when, devices certified by the account's identity key, invitations sealed to the person invited, and an encrypted vault for lists and status.
- OPAQUE password logins with optional two-step verification, sign-up, server invites, changing the password, and a one-time login for another device asked for from an app.
- Several devices per account, linked with an 8-digit code; a 12-word recovery key; changing keys to shut out a lost device.
- Messages, nudges, replies that name what they answer, reactions, missed voice messages, and stored history with deletion tokens, all sealed.
- Sealed profiles, an Invisible status, and who can hear, from the group.
- The conversation lists' entries: pins and their order, Mute voice, and each conversation's volume, for the account and for one device.
- Channel staff levels on the signed roster, Owner, Admin and Moderator: rules are signed by an admin or owner and never ban someone above their signer, and every roster keeps an owner.
- Invite-only channels, sealed welcome messages, moving a channel to a new key, channel links, and Delete channel for its owner.
- Server staff roles, Owner, Admin and Moderator, with the least role each request needs; server tools for channels, removing someone from a channel or letting them back in, and blocked channel names.
- Reports to the server's admins (`report.rs`): about a person or a channel, with what happened, a note, and the items the reporter chose, as plain text and plain Ogg Opus audio, never the signed message, so a report proves nothing outside the server. A report has an id the app makes, can be taken back (`report_withdraw`), is listed for its reporter (`sent_reports`), and its reporter is told once when the admins have looked at it (`report_reviewed`). The staff resolve one as acted on, no action or false (`resolve_report`), or delete it.
- Suspending a channel (`suspend_channel`, `unsuspend_channel`, and the room event `channel_suspended`): the server that hosts a channel, public or invite-only, opens it for nobody and puts out everyone in it until its staff lift the suspension. Nothing is deleted. The staff's list of channels says which are suspended.
- Staff actions on accounts: a warning to one account (`warn`, `warning`), a suspension that ends by itself (`suspend`, `unsuspend`, `suspended`), and keeping an account out of public channels (`restrict`, `unrestrict`, and the room event `restricted`), also for an account on another server in the channels a server hosts. The account list says which accounts are suspended, until when, and which are restricted.
- Reports to a channel's staff (`ChannelReport`): the report as text, sealed to each staff member's inbox key, with no signature and no reporter's name unless given. A channel's rules turn them off with `no_reports`. `ChannelInfo.no_reports` tells an app's lists that a channel takes none.
- `report_refused` answers a report the server does not take, with the report's id and the reason, where a plain `error` did before.
- `report_sent` says with `added_to` when the server added a report to the open one its reporter sent about the same person or channel within the last day.
- Server settings that owners change from the apps, naming each value changed: the server's name, the talk time limit, history, invites, announcements, and channel rules with the public channels everyone joins, none by default.
- Voice quality from Ultra low to High, and a channel's rule for the least and most.
- Bot marks that admins approve, announcements, restarts planned ahead, and the server's time in the welcome.
- heimdall-build, which names each server or app build by its version, commit and protocol.
- Federation, off by default: the discovery document's `federation` object with a server's signing keys, signed requests between servers (RFC 9421), and a signed ping.
- Across servers: looking up accounts and public channels on another server, with the reason when it cannot be asked, and leaving sealed notes such as invitations there, with the sender named.
- Rooms across servers, without voice: `open` names the server that hosts the room, with a proof bound to the account, that server and the time; a live link between servers carries room requests and events; a delivery queue carries what a room keeps, and a hub asks a follower what it has before the first batch after starting, so that one put back from a copy numbers anew what the follower would drop as old; a follower has one link to a hub; and devices are told when the hosting server cannot be reached and when messages may be missing.
- Voice across servers: the hub gives the floor to devices on other servers, audio crosses the voice link, a QUIC connection between the two servers (`heimdall-s2s/1`) opened with a one-use ticket from a signed request (`/quic-ticket`), as datagrams with one copy for each server, a follower passes its own talker's audio straight to its other devices, stored voice messages reach followers as deliveries, and `wake` lets a follower push to its own devices.
- Channels across servers in full: a channel's staff act from any server, with what they sign for one connection bound to the hub, their address and the time (`keys::remote_channel_admin_message`); a follower holds its own people to a channel's bans; and a ban may name a whole server, as `@example.net`.
- Blocking a person or everyone on another server, so the account's server drops their notes.
- Epoch marks: each device tells its conversation which group it sees, with a hash of the MLS epoch authenticator, signed and sealed with the room's key, so members notice when a server gave them different changes for the same epoch (`Device::seal_epoch_mark`, `Device::open_epoch_mark`). A split is believed when a mark signed 4 seconds or more after the first one says so too, so a mark the server gives twice confirms nothing.
- Reports across servers: `report` says whether the reporter's server may pass the report on (`forward`, `forward_with_name`, `forward_note`) and which server hosts the conversation (`hub`); staff pass one on with `forward_report`; and it goes to the other server's staff as a signed `/report` request with the items the reporter chose. The reporter's address and note go only if they chose so, their own items read "The reporter", everyone else's but the reported person's read "Another member", and it never holds a signed message. An item's `seq` is the receiving server's own number for it.

### Changed

- A channel's staff act only on those below them. A server that hosts a channel refuses a `Kick` of a connection whose account has the signer's rank or a higher one on the staff, and refuses `SetPolicy` and `SetAdmins` whose rules newly keep out such an account, with "You cannot kick someone with the same or a higher role in this channel." and "You cannot ban someone with the same or a higher role in this channel." Before, only someone above the signer was protected. What members check when they verify rules has not changed.
- `Device::open_epoch_mark` also gives when the mark was signed. An app uses it to stop believing a device that says it sees another group and then sends a text message that opens with the keys of the app's own group.
