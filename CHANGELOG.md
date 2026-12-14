# Changelog

What changed in each release of the Hermod protocol, the wire protocol and end-to-end encryption that the server and the apps share. Each version starts with Breaking changes, what stops working with apps or servers of the version before, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each, for the people building a server or an app on it; the [documentation](docs/index.md) has the details. The first release has no version before it, so its entry describes what the protocol does, grouped by subject. Versions follow [Semantic Versioning](https://semver.org); the protocol version on the wire is separate, and is 1.

## [0.1.0] Unreleased

This is the first release of the Hermod protocol.

Data from development builds is not supported.

Start each server with an empty database and log in again from each app, so that no messages or stored state from a development build remain.

### Versions and connections

- The protocol version on the wire is 1 (`PROTOCOL_VERSION`). Until version 1.0, messages and encryption can change between releases while it stays 1, and nothing is kept for a peer of another release. Build a server and the apps that use it against the same release. A mismatch the version does not catch fails when a message does not decode.
- A field is optional only where a sender may leave it out. Every other field is required, and a message without it does not decode: among them `welcome`'s `history`, `keep`, `devices` and `now`, a staff member's `level`, the token of `ask_to_join`, of a `JoinRequest` and of `/ask`, and what a guest signed (`GuestInfo::accept`).
- One logged-in connection per device carries the account and its conversations, over QUIC first with the WebSocket as the fallback. The server knows who is in which channel, so it can keep banned accounts out; what is said stays end-to-end encrypted.
- The server's `welcome` carries the server's time. The server sends announcements and tells every connection of a restart planned ahead.
- hermod-build names each server or app build by its version, commit and protocol.

### Accounts and logging in

- OPAQUE password logins with optional two-step verification, sign-up, server invites, changing the password, and a one-time login for another device asked for from an app.
- Several devices per account, linked with an 8-digit code; a 12-word recovery key; changing keys to shut out a lost device.
- Sealed profiles, an Invisible status, and who can hear, from the group.
- The conversation lists' entries: pins and their order, **Mute voice**, and each conversation's volume, for the account and for one device.
- `account_skeleton` says what an account's name looks like, as `channel_skeleton` says it for a channel's. A server gives a new account no name whose skeleton one of its accounts has.
- Contact links: `hermod://contact/DOMAIN/NAME#TICKET` lets its holder send that account a contact request whatever requests the account takes otherwise. A link is read only if its domain is a server's domain and its name is one an account can have. `contact_tickets` makes, lists, revokes and checks an account's contact tickets. The ticket travels inside the sealed contact request, and only the receiver's own server, which keeps its hash, is asked whether it holds.
- Local accounts: `set_local_account` makes an account local to its server, and `local_account` tells its devices whether it is, and whether the server's Admins set it. Another server that asks about a local account or leaves it a note gets the answer for an account that does not exist. The server refuses a local account's requests that would reach another server, or a channel other servers can reach, with `LookupProblem::LocalAccount`. `ContactInfo::local_account` marks a contact on another server that a local account cannot reach. Admins set it for an account with the admin request `set_local_account`, which the person cannot undo, and `AccountInfo` says which accounts are local and which the Admins set.
- Blocking a person or everyone on another server, so the account's server drops their notes.

### Addresses and names

- `account_key`, `same_domain`, `is_own_domain`, `account_of_server` and `MAX_ADDRESS`: one place says how addresses and domains compare, and when an address is an account of a given server.
- A channel's address is written `#Name@domain`, as in `#General@example.org`. `channel_find`, its answer, and a report about a public channel carry it that way; `Name@domain` without the `#` is not a channel.
- A channel that lives on one server only is written `&General`, with no domain. A link to one starts `hermod://local-channel/`.
- Account names and channel names cannot start with `#`, `&` or `-`, and cannot be `.` or `..`: in a link the name is a path segment, and those two mean the path itself and the one above it. A wide or small form of `@`, `#` or `&`, which normal form turns into the sign, is refused in a name where the sign is.
- `hermod_proto::address`: `channel_address`, `split_channel`, and `typed_channel`, `typed_person` and `typed_address` for what a person types. `typed_channel` gives a `TypedChannel`. A person's address may be typed with `@` in front (`@kim@example.org`). A channel typed where a person is asked for, a person typed where a channel is asked for, and a channel's address without its `#` each get a message that says what to type.
- `typed_channel` refuses a sign with no name after it (`#`, `&`, `#@example.org`) and an `@` with no server after it (`#General@`).
- No new account or channel is named `admin`, `administrator`, `owner`, `moderator`, `mod`, `support`, `staff`, `system`, `root`, `hermod` or `server` (`RESERVED_NAMES`, `reserved_name`), in any letter case, compared as names are compared and by skeleton.
- `validate_domain` takes a port written one way only: no sign, no leading zero, and not 0.
- `validate_domain` reads the host as the `url` crate does and holds it to the `idna` crate's strict rules, which are what DNS takes. It refuses a label of more than 63 bytes, a name of more than 253, a label that starts or ends with a hyphen, and a number that `url` reads as an IPv4 address written another way, such as `0x7f000001` or `127.1`.
- `text::plain` and `text::printable` give what other people and other servers wrote without any Unicode control or format character, for a terminal, a page or a screen reader. They take out the bidirectional marks U+061C, U+200E and U+200F and the characters that take no room (U+200B to U+200D, U+2060, U+FEFF), the zero-width joiner and non-joiner among them. The categories are those of the `unicode-properties` crate. An emoji made of several joined together comes out as those several, and some words in Persian and in Indic scripts join differently.
- `channel_skeleton` says what a channel's name looks like, by the confusable characters of Unicode Technical Standard #39 (the `unicode-security` crate). Two names with one skeleton can be taken for each other: a Cyrillic letter for a Latin one, a capital I for a small l. A server takes one public or listed channel of a skeleton.

### Encryption

- End-to-end encryption: MLS groups (RFC 9420) and SFrame audio (RFC 9605), each audio frame bound to the person talking and when, devices certified by the account's identity key, invitations sealed to the person invited, and an encrypted vault for lists and status.
- Epoch marks: each device tells its conversation which group it sees, with a hash of the MLS epoch authenticator, signed and sealed with the room's key, so members notice when a server gave them different changes for the same epoch (`Device::seal_epoch_mark`, `Device::open_epoch_mark`). A split is believed when a mark signed 4 seconds or more after the first one says so too, so a mark the server gives twice confirms nothing.
- `Device::open_epoch_mark` also gives when the mark was signed. An app uses it to stop believing a device that says it sees another group and then sends a text message that opens with the keys of the app's own group.
- Audio frames and notes play once: a device keeps which counters it opened for each sender's key, and the highest across restarts. A frame counts as heard only once the app accepts its sender: `Device::decrypt` and `Device::decrypt_audio` take a check (`accept`), a note's signature or that the sender is the one talking, and a frame that fails it is `OpenError::NotTheirs` and leaves no mark. Any member can seal a frame under another member's key, so one that counted unchecked would make every device drop what that member really sends.
- `Device::members` checks a group's members once an epoch and gives the same answer until the epoch changes, so the first sound of a talk does not wait for it in a large channel.

### Channels

- A channel lives on one server only unless its maker opens it to other servers. `channel_room_key`, `channel_room_id` and `RoomKey::for_channel` take a `Reach`, and the two kinds have different rooms for the same name. `channel_create` and `private_channel_create` make a channel for other servers only with `federated`; `move_channel` opens one with `open`, which moves it to a new room. A channel's rules name the one server it lives on in `local_to`, and then take nobody from any other server.
- Invite-only channels, sealed welcome messages, moving a channel to a new key, channel links, and **Delete channel** for its Owner.
- A move to a new key that leaves a channel as it is (`move_channel`) is an Admin's or an Owner's. Making a channel public or invite-only, and opening it to other servers, are an Owner's.
- A server's channel rules have two limits on members: `private_members` for invite-only channels, 100 as a server starts, and `public_members` for public ones, 1,000. A change to the settings names them `private_members_per_channel` and `public_members_per_channel`. A channel that is full answers `open` with `channel_full`, which says how many members it has.
- `channel_full` has `from_server`: the channel has room, but the asker's server already holds half of its places, the most one other server may hold. `members` is then how many accounts of that server the channel has.
- `set_channel_members`: the server's Admins give one channel its own number of members it may have, or put it back on the server's number for its kind. The staff's list of channels shows it as `members_most`.
- `ChannelRules::public` starts as `staff`: only the staff make public channels until an Owner opens that to everyone. `ChannelRules::per_account` counts public channels only.
- `ChannelMakers::Admins`, written `"admins"`: a server lets only its Admins and Owners, and not its Moderators, create a kind of channel or put one on the public list.
- A pool of invite-only channels for each account: `ChannelRules::private_per_account` (25 to start with, 0 for no limit), changed with `SettingsChange::private_channels_per_account`. `channel_limits` asks the server how many channels of each kind the account has made and may have, answered with a `ChannelPool` for public and for invite-only channels.
- `AdminRequest::SetPrivateChannels`: a server's Admins give one account its own number of invite-only channels, or put it back on the server's number.
- A server's public list of channels: `channel_list` and its answer, with each public channel's name. An Owner puts an invite-only channel on it with `list_channel` (name and description, signed) and takes it off with `unlist_channel`; members are told with `channel_listed`. `channel_find` marks such a name `invite_only`.
- Requests to join a listed invite-only channel: `ask_to_join`, answered with `asked`; `join_requests` for the channel's Admins; `answer_join_request`; the sealed `JoinDeclined` note (`seal_join_declined`, `open_join_declined`); and `Policy::no_join_requests`, with which a channel's Admins take none.
- `ask_to_join` carries `token`, 16 random bytes the asker's device keeps (`RequestToken`). The channel's Admins get it in `join_requests`, and their devices put it into the answer: `Invite::request`, inside what is signed (`AccountSecret::invite` takes it), or `JoinDeclined::token` (`JoinDeclined::new` takes it; a note without one is not read). `/ask` between servers carries it. An app takes an invitation or a note as the answer to its request only with the token it made.
- `leave_channel` (`room`): an account leaves a channel for good, and the channel's server forgets that it was a member, so its place is free. `leave` only closes the room.
- An invitation to a channel and a link to one can say who made the channel, and a channel's kept staff lists say it for certain (`ChannelState::maker`). A channel link is read only if its domain is a server's domain and its name is one line of at most 64 characters, and it keeps who made the channel only if that is one whole address.
- `ChannelInfo`, a channel in the list an app keeps of an account's channels, carries the server the channel is on, its maker, and the name the account gave it for itself. `ChannelInfo::maker_name` is how the maker is called there: "you", or the person's name as the app shows it.
- `ChannelInfo` says the name the channel has on the public list (`listed`), how many requests to join wait for its Admins (`asking`) and whether its rules take none (`no_join_requests`).
- `ChannelInfo` says how this account stands in a channel: `guest_until`, the time its guest pass ends, and `listener`, that it only listens there.
- `ChannelInfo::disconnected`: the account disconnected the channel. It stays a member, and its devices do not open the channel's room until it connects again.

### Join tickets for invite-only channels

- An invite-only channel takes a new member only with a join ticket as well as its key. A channel link is `hermod://channel/DOMAIN/NAME#KEY.TICKET`, and a sealed invitation to a channel carries a ticket inside what is signed.
- Join tickets: `JoinTicket`, `create_ticket`, `list_tickets`, `revoke_ticket`, `revoke_tickets`, the `ticket` of `open`, and the answers `ticket_created`, `tickets`, `tickets_revoked` and `ticket_refused`. A ticket can end after a time and after a number of uses, and can have a label. The server that hosts the channel keeps only its hash.
- `TicketTerms` and `TicketTerms::checked`: one check of a ticket's label, length, uses and guest time for every server and app.
- `Policy::no_member_invites`: a channel's Admins can keep the making of join tickets to its staff.
- Every join ticket is signed by the device that makes it, for a member as for the staff: `create_ticket` carries `made` and a `signature` by the account's identity key over the room, the maker, the ticket's hash, every term and the time (`TicketRecord::signed_message`, `AccountSecret::sign_ticket`). The hosting server takes no ticket without one and checks a staff member's against the signed staff list. It revokes the tickets an account made when the account leaves the channel, is kicked from it, is banned by its rules, or is blocked from it by the server's staff.
- An account signs for the ticket it joins with. A link to a guest pass says so (`?guest=SECONDS`, and `?listen=1` for a listen-only ticket), and the joining device sends `accept` with `open`: a `JoinAccept`, signed with the account's identity key (`AccountSecret::sign_join_accept`, with the signed label `join accept`), for the room, the account, the ticket, the length of a guest pass and whether the ticket is listen-only. `seconds` is left out for a ticket that is no guest pass, and `listener` says the ticket is listen-only. The hosting server takes a new member by a ticket only with it (`ticket_refused` with `terms` otherwise).
- A join ticket lets one account in once. A hosting server answers `used_up` to an account that is no member any more and sends a ticket it joined with before.
- Members' devices check a join ticket themselves. `opened` carries the ticket's signed record (`TicketRecord`) for an account that joined with one and hands `accept` back with `ticket` at every open. The joining device puts both into the change that brings it into the encrypted group (`JoinNote`, as MLS authenticated data, with `accept` beside `ticket`; `Device::join` takes it), and the server sends the account's `accept` with that account's changes (`committed`, and `commits` in `state`).
- A device that applies the change (`Device::take_joins`) keeps a newcomer to an invite-only channel only if the record is for the ticket the newcomer signed for and was signed by an account in the group, or on the staff list, that may make tickets. A device that comes into the group by a change of its own, whose account had no device there and is not on the signed staff list, must show the ticket's record, and for a guest pass or a listen-only ticket what the account signed for it as well; the other members' devices take it out otherwise. A server that passes a member's requests on cannot make a ticket in that member's name.
- A move of a channel to an invite-only room carries a ticket for the new room in its sealed note (`pass` in `MoveNote`), signed by the Admin who moves the channel. Members show it in the new room.
- `JoinTicket` is compared in the same time whatever it holds (`subtle`) and wiped when dropped (`zeroize`).
- The Limits in `encryption.md` list, in one place, what the join tickets leave open: what a kick alone leaves to the hosting server, a member whose inviter left, joins from before a device's own, a listen-only signature that a hosting server leaves out, and an invite link on a desktop's command line.

### Guests and Listeners

- Guest passes: `create_ticket` takes `guest`, a number of seconds up to 30 days, and whoever joins with that ticket is a member for that long. The hosting server tells the room who is a guest until when (`passes`), puts a guest out at the end (`guest_ended`, `guests_ended`), and tells the channel's Admins and Owners at most once an hour that the channel is due a move to a new key (`key_move_due`). `keep_guest`, signed by an Admin or Owner, makes a guest a member whose time does not end.
- The hosting server hands what a guest signed (`JoinAccept`) to members in `passes` and `guests_ended`. A member's device takes an ended guest out of the encrypted group only on that signature, once its time is over by the device's own clock. The server's word alone puts nobody out of the group. `Policy::kept` lists the guests and ticket Listeners an Admin made full members, so a signature from before does nothing afterwards.
- Listeners: a channel's signed rules list its Listeners (`listeners`), members who hear and read and do not talk, write or react. The hosting server refuses them the floor, messages and nudges (`listen_only`). `create_ticket` takes `listener` for a listen-only ticket, whose holder joins as a Listener.
- `passes` lists ticket Listeners as what each signed (`JoinAccept`), until an Admin or Owner clears them (`clear_listener`). A member's device holds such an account to listen-only on that signature, without waiting for an Admin to list it in the rules. `clear_listener` goes with rules that list the account under `kept`.
- `Policy::listeners` holds a mark of each Listener's address (`listener_mark`: 16 bytes of a hash, 22 characters). 1,000 Listeners take about 25 KiB of the 64 KiB a channel's rules may have (`MAX_POLICY_BYTES`), however long the addresses are.
- A device takes nothing new from a listed Listener, live or kept by a server. A Listener's device that lies about the time, with a server that helps, gets nothing through. What a device already has stays; what it did not have yet from before the listing, it does not take while the account is listed.
- When an Admin's device moves a channel to a new key, it lists the accounts that joined with a listen-only ticket as Listeners in the rules it signs for the new room, because what they signed names the old one.

### Voice

- There are seven voice qualities, each a constant bitrate so that packet sizes say nothing of what is said: `minimal` (Codec2 at 1,200 bit/s, 240 ms packets, about 6 kbit/s with everything a packet carries), `ultra-low` (Codec2 at 1,600 bit/s, 120 ms packets, about 10 kbit/s), `very-low` (Opus 8 kbit/s, 60 ms, about 30 kbit/s), `low` (Opus 12 kbit/s, 60 ms, about 38 kbit/s), `medium` (Opus 16 kbit/s, 40 ms, about 53 kbit/s), `standard` (Opus 24 kbit/s; about 110 kbit/s in 10 ms packets, 67 in 20 ms, 45 in 40 ms) and `high` (Opus 48 kbit/s; about 134 kbit/s in 10 ms packets, 91 in 20 ms). On the wire the names use underscores (`ultra_low`, `very_low`).
- Below standard, each packet carries the whole packet before it too, so one lost packet is heard exactly as sent. At standard and high, Opus's own smaller copy (in-band FEC) does that.
- A talk's sealed note names its codec: `opus` (left out), `opus_twice`, `codec2_1600` or `codec2_1200`.
- Voice packets at standard quality are 10, 20 or 40 ms long, and at high quality 10 or 20 ms. `PacketLength` is the number 10, 20 or 40. The length may change in the middle of a talk.
- A server's Owners set the highest voice quality and the shortest voice packets for the rooms it hosts: `ServerSettings::voice_quality`, `high` as a server starts, and `ServerSettings::voice_packet_ms`, 10 as a server starts, both required and changed with `SettingsChange::voice_quality` and `SettingsChange::voice_packet_ms`. `RoomEvent::Opened` carries them as `quality` and `packet_ms`, both required, and the room event `limits` gives the talk time limit, the quality and the packets to every connection in a room when an Owner changes one of them.
- `talk_start` says the talk's voice quality (`quality`, required). The server that hosts the room refuses a talk above the highest quality that it or the channel's rules allow, at any packet length: where `medium` is the highest, `standard` is refused in 10, 20 and 40 ms packets alike.
- The server cannot hear sealed sound, so it also counts it, as a backstop. Each talk may send the most sound that the quality it says or any below it sends in a second and a quarter as much again (in bytes a second: 375, 500, 2,500, 3,750, 5,000, 5,000 and 7,500 from minimal to high), after two seconds' worth at once, and as many packets as the shortest allowed make in a second and half as many again. The count is per account, kept from one talk to the next and across its devices. The server drops what is past that.
- `VoiceQuality::bitrate`, `packet_ms`, `packet_bytes`, `bytes_a_second`, `sound_a_second`, `most_sound_a_second` and `most_packets_a_second` say what each quality sends and what a server holds an account to.
- A channel's rules set the least and the most voice quality. `ChannelInfo::most_quality` gives an app's own screens the limit of a channel's server, where it is below `high`.

### Text and history

- Messages, nudges, replies that name what they answer, reactions, missed voice messages, and stored history with deletion tokens, all sealed. A stored voice message is kept whole for a talk as long as the longest talk time limit at the highest quality, and travels in parts that each fit one frame of the connection.

### Channel staff

- Channel staff levels on the signed roster, Owner, Admin and Moderator: rules are signed by an Admin or Owner, and every roster keeps an Owner.
- A channel's staff act only on those below them. A server that hosts a channel refuses a `kick` of an account that has the signer's rank or a higher one on the staff, and refuses `SetPolicy` and `SetAdmins` whose rules newly keep out such an account, with "You cannot kick someone with the same or a higher role in this channel." and "You cannot ban someone with the same or a higher role in this channel." Members who verify rules refuse ones that ban someone above their signer.
- `kick` names an account: `account`, signed over `kick ACCOUNT`. It puts out every connection of the account. In an invite-only channel it also ends the membership and the tickets the account made, whether or not the account was connected. A kicked member comes back only with a join ticket it has not used. Use a kick for someone who should need another invitation to come back, and a ban for someone who should not come back.
- Kick and change key: an Admin's or Owner's device kicks an account from an invite-only channel and moves the channel to a new key at once, with `kick` and `move_channel`, so that the server that hosts the channel cannot let the account back in with the ticket it once joined with.
- A channel's rules may list the only servers whose people may be in the channel (`servers`), and may ban a whole server, written `@example.net`. Servers refuse rules that ban a bare name: a ban names a whole address.
- `Policy::allows` does not pass an address with no domain where the rules list servers or the channel is on one server only: such an address names no server.
- A device reads a channel's signed rules without counting on the server to have refused what no rules can hold. `SignedPolicy::open` gives no rules for ones longer than `MAX_POLICY_BYTES`, and leaves out a Listener's entry that is no mark, a kept guest's that is no whole address, and whatever is past the most a list takes (`Policy::whole`). The rest of the rules stands, so no ban is lost to an entry beside it. The server that hosts the channel reads the rules with `SignedPolicy::as_signed`, with every list as it was signed, and refuses ones that are not whole.
- Reports to a channel's staff (`ChannelReport`): the report as text, sealed to each staff member's inbox key, with no signature and no reporter's name unless given. It names the person it is about, and its reporter if it names one, by an address and nothing else: a name an account can have and a domain a server can have, with no spaces. `ChannelReport::check` refuses anything else. The copy has an id of its own, not the id of the report the reporter's server keeps. A channel's rules turn these reports off with `no_reports`, and `ChannelInfo.no_reports` tells an app's lists that a channel takes none.

### Server staff and settings

- Server staff roles, Owner, Admin and Moderator, with the least role each request needs; server tools for channels, removing someone from a channel or letting them back in, and blocked channel names.
- `RemoveFromChannel` and `AllowInChannel` take the full address of an account on another server as well as the name of one of the server's own, for a channel the server hosts. A channel's `removed` list in the staff's list of channels names such accounts by their full address.
- Server settings that Owners change from the apps, naming each value changed: the server's name, the talk time limit, history, invites, announcements, and channel rules with the public channels everyone joins, none by default.
- Bot marks that Admins approve, announcements, and restarts planned ahead.
- Suspending a channel (`suspend_channel`, `unsuspend_channel`, and the room event `channel_suspended`): the server that hosts a channel, public or invite-only, opens it for nobody and puts out everyone in it until its staff lift the suspension. Nothing is deleted. The staff's list of channels says which are suspended.
- Staff actions on accounts: a warning to one account (`warn`, `warning`), a suspension that ends by itself (`suspend`, `unsuspend`, `suspended`), and keeping an account out of public channels (`restrict`, `unrestrict`, and the room event `restricted`), also for an account on another server in the channels a server hosts. The account list says which accounts are suspended, until when, and which are restricted.

### Reports to the server's staff

- Reports (`report.rs`) are about a person or a channel. `report` carries a `report` with an id the app makes, what it is about, a category, a note and the items the reporter chose, and is answered with `report_sent`. The items are plain text and plain Ogg Opus audio, never the signed message, so a report proves nothing outside the server.
- A report can be taken back (`report_withdraw`), is listed for its reporter (`sent_reports`), and its reporter is told once when the staff have looked at it (`report_reviewed`). The staff resolve one as acted on, no action or false (`resolve_report`), or delete it.
- `report_refused` answers a report the server does not take, with the report's id and the reason.
- `report_sent` says with `added_to` when the server added a report to the open one its reporter sent about the same person or channel within the last day.

### Other servers

- Federation is off by default. The discovery document's `federation` object carries a server's signing keys, requests between servers are signed (RFC 9421), and there is a signed ping.
- Server pairing: `PairingTicket` (`hermod-pair:DOMAIN#TICKET`), `POST /s2s/1/pair` with `PairRequest`, and its signed `PairAnswer`, put two servers on each other's allow lists. An Owner's app makes a ticket with the admin request `pair_ticket`, answered with `pair_ticket_created`.
- Across servers: looking up accounts and public channels on another server, with the reason when it cannot be asked, and leaving sealed notes such as invitations there, with the sender named.
- Invitations name the conversation's hub, the server that hosts it, inside what is signed.
- Rooms across servers: `open` names the server that hosts the room, with a proof bound to the account, that server and the time; a live link between servers carries room requests and events; a delivery queue carries what a room keeps, and a hub asks a follower what it has before the first batch after starting, so that one put back from a copy numbers anew what the follower would drop as old; a follower has one link to a hub; and devices are told when the hosting server cannot be reached and when messages may be missing.
- A hub starts no room for an account of another server, and answers `open` for a room it has nothing of with "You do not have access to that conversation.", as for a wrong key and for a channel that lives on the hub only. An account of another server can therefore not tell a name a local channel has from a name no channel has. It opens a room at another server only after one of that server's accounts started it.
- A hub refuses a `move_channel` that gives a channel a public name from an account of another server, before it looks at the name. An Owner on the hub makes the channel public.
- Voice across servers: the hub gives the floor to devices on other servers, and audio crosses the voice link, a QUIC connection between the two servers (`hermod-s2s/1`) opened with a one-use ticket from a signed request (`/quic-ticket`), as datagrams with one copy for each server. Audio never goes on the live link, which is closed for a binary frame. A follower passes its own talker's audio straight to its other devices, stored voice messages reach followers as deliveries, and `wake` lets a follower push to its own devices.
- Channels across servers: a channel's staff act from any server, with what they sign for one connection bound to the hub, their address and the time (`keys::remote_channel_admin_message`), and a follower holds its own people to a channel's bans.
- A channel's staff on another server sign the deletion of someone's item with the item's hash, `remove HASH`.
- Reports across servers: `report` says whether the reporter's server may pass the report on (`forward`, `forward_with_name`, `forward_note`) and which server hosts the conversation (`hub`); staff pass one on with `forward_report`; and it goes to the other server's staff as a signed `/report` request with the items the reporter chose. The reporter's address and note go only if they chose so, their own items read "The reporter", everyone else's but the reported person's read "Another member", and it never holds a signed message. An item's `seq` is the receiving server's own number for it.
- `POST /s2s/1/report/withdraw` with a `WithdrawnReport`: when a reporter takes back a report that their server's staff passed on, their server tells the other server, which deletes what its copy held.
- `/report` and `/report/withdraw` between servers are answered before the receiver keeps or withdraws anything, so the time an answer takes says nothing of what the receiver has. They wait in one line of at most 256, worked in the order they came. A receiver whose line is full answers status 503.

### Security

- A report to a channel's staff names a room by a valid room id, and the sender of each item it holds by a full address, or it is not read (`ChannelReport::check`).

- What a message shows in a log (`Debug`) leaves out a push endpoint and its keys in `watch` and `push_subscribe`, the hash of a join, contact or pairing ticket, a deletion token, the text of a warning, the reason for a suspension, a restriction or a channel's suspension as the staff send them, what a request to be a bot and a sign-up say, the label of a ticket, the note of a report as the staff see it, and a channel's welcome message. The derive is `derive_more`'s, which takes a per-field rule.

### Changed

- The code is under the MIT license or the Apache License, version 2.0, at your choice, instead of the Apache License alone.
