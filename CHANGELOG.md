# Changelog

What changed in each release of the Hermod protocol, the wire protocol and end-to-end encryption that the server and the apps share. Each version starts with Breaking changes, what stops working with apps or servers of the version before, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each, for the people building a server or an app on it; the [documentation](docs/index.md) has the details. The first release has no version before it, so its entry describes what the protocol does, grouped by subject. Versions follow [Semantic Versioning](https://semver.org); the protocol version on the wire is separate, and is 1.

## [0.1.0] Unreleased

- Require the home server’s highest voice quality and shortest packet length at login. Send all three voice limits when one changes. Upgrade the server and apps together.

- Add UHQ at 72 kbit/s. Raise Medium, Standard and High to 18, 36 and 52 kbit/s. Count the new packet sizes and allow a ten-minute recording at UHQ.

- Document the native browser callbacks, the password page trust decision and device linking.

- Share invites, contacts and channels through an HTTPS page. Keep login links in the app scheme.

- Let a device recognize live text that names a later epoch of its group so it can retry after verification.

- Keep version 1 until the owner declares the protocol freeze. After that, bump the wire version for incompatible changes.

- Document the account, room and group message names and check coverage against the Rust enums.

- Document the private restart state machine and test Owner and member review of the same frozen snapshot.

- Include the server's report retention settings in the welcome message for review before sending.

- Identify each channel edit through acceptance, conflict, refusal and an uncertain delivery result.

- Use the device clock for membership evidence and key retention. A login time no longer changes it.

- Carry a trusted staff roster pin in encrypted invitations and ticket links. Public lookups return the Owner-signed creation roster and its successors.

- Bind federation signatures to the destination domain and sign lookup answers for the exact request. HTTPS and QUIC hosts stay on the account domain or a subdomain.

- Remove the pre-v4 adoption messages and rounds. Group creation requires an installed proposer, and every admission has an epoch.

- Room watches use the saved login's home subscription. Only the home server receives the push address and keys.

- Breaking change for voice. Match upstream audio and release to the grant and cancellations to the press. Update servers and apps together between turns.

- Tell each app the server's talk time limit at login (`talk_seconds` in `welcome`), so it offers no channel limit the server would cut short.

- Say what a server is in its discovery document, so the apps can show it before signing up (`about::About`): `description`, `languages`, `location`, `contact`, `pages`, and, only when the Owners publish them, `blocked` and `numbers`.

- Add `description`, `accent` and `accent_dark` to `ServerSettings` and `SettingsChange`, for the server's web pages.

- Add verified sign-ups, versioned server rules, email recovery and notices that let a signed-in device stop a reset or delayed web closure.

- Require a final packet number, empty release or immediate cut on `talk_ended`. Update servers and apps together.

- Allow five minutes (`CLOCK_SKEW_SECONDS`) wherever one machine checks a time another stamped: a server's issuance time checked by a device, a device's lookup or restart key request checked by a server or another device, a removal lease and a member list observation checked by the device they were sent to. Machines stamp whole seconds, so a synchronized clock a fraction of a second ahead no longer makes fresh answers look like they came from the future. Each check widens only on the side the other machine's clock can push it.

- Each device in the encryption library goes by its home server's clock, as measured at login (`Device::note_server_clock`), when it checks times other machines stamped, so a device clock a minute or an hour off no longer breaks encryption setup. What a device keeps for itself stays on its own clock.

- Remember ended channel creations on each device so a public name can be used again without accepting the old group. Check local cleanup against the creation pinned by the account's other devices.

- Distinguish the leaves already present at self-join from admissions and renewals observed by the joining device.

- Measure both idle observations over the full policy interval ending when the host signed, even when the two devices learned of a change at different times.

- Check that a signed change of rules or device list cancels only the matching removal cause.

- Keep the sealed admission of each occupied device for checking a missed removal after reopening the local store.

- Replace a cancelled restart draft atomically after verifying a newer removal or ownership revision for the same previous head.

- Find an interrupted restart from the exact previous channel creation and MLS group in the encrypted device store, including after settlement.

- Recover the original signed invitation for a private restart over a bounded sealed exchange with an already entitled reviewer.

- Stage a private restart on both authenticated room bindings without opening the new room. Reconnecting requires a new staging signature.

- Check both private restart grant senders by replay from the approved first head. Keep a candidate room key isolated until both checks pass.

- Seal the first usable tree of a private restart with its matching GroupInfo inside the bounded verification bundle.

- Retry a signed departure to its original host even after forgetting the group. Ignore receipts on another route.

- Resume retired handshake verification after a device restart from the last locally verified head, admissions and OpenMLS membership.

- Resolve existing members at adoption using their signed room credentials and the account lifetimes present at their respective homes at cutover.

- Recover missed MLS handshakes after a restart from a saved group head. Keep the original replay limits and seal delivery to each entitled prior member's device.

- Check a continuing member's original invitation after a change of room key while verifying the self-join in the current group.

- Require an occupied device with ordinary MLS join evidence for succession and direct handoff. Losing the last device ends the offer or designation.

- Limit reliance on the host at private succession to the last status of the signed grant. Require independent admission and standing evidence for every link.

- Verify the first roster after private succession when the new Owner links a replacement identity or already has an accepted designation.

- Recover executed private succession links through a device-bound sealed reply before asking for restart evidence.

- Bind private succession to two signatures so members can verify a transfer without the original offer and invitation.

- Verify private restarts against the pinned Owner and prior signed rules on reconnect. Only the host and Owner compare the local assignment id.

- Verify retiring Remove keys against the exact installed MLS sender. Keep ordinary restart evidence through rotation and reject later retirement or revocation for live work.

- Require a device-authorized request for a private case reference. Keep private rooms out of ordinary report forwarding. A complaint can still be reviewed without a reference.

- Limit forwarded notices to member changes from the channel host for the recipient's home. Sign the original channel closure deadline with the delivery.

- Remove device-list dues and the link's due frame. Send signed lists through the durable delivery and receipt exchange for the exact account lifetime.

- Route group requests to their host before opening a room. Bind a remote login to its account lifetime and device. The receiving home identifies the source of a group answer.

- Remove unsigned group creation, tree uploads, commits and state replies. Version 1 uses the group envelope for signed changes, bounded snapshots and verified replay.

- Require a signed first staff list when creating a public channel. Missing and null rosters fail before the server can reserve a name.

- Check the precise live audio cutoff from the recorded time a device left the epoch, even if a second ticks during the test.

- Let an offline device catch up to a channel move with verified changes from its own former group. Keep the ordinary replay limits.

- Distinguish an existing member's signed opening claim from ordinary room authentication. Only the former can prevent retirement of a frozen group.

- Specify on-demand room proof renewal and the deadline for continuing a voice turn.

- Select the authenticated room session on each group request. A device can keep independent proofs for several rooms on one connection.

- Bind last-member confirmations to a short-lived membership view. Limit handover names to the channel's Owners.

- Page identity reviews and send each signed Owner continuation separately. Check the whole review before signing or changing keys.

- Remove the list of completed requests from commits. The host can verify renewal and history delivery directly.

- Separate signed identity changes from confirmed loss of the old key. Bind retirement to one lifetime and both device lists. Require exact signed continuity for each retained holding.

- Bind contact invitations and acceptance to both account lifetimes and the exact room. Require a signed host confirmation and verify closure even after the last device leaves.

- Retire name-only account closure messages. Verify a final closure against the exact account lifetime and the signing history of its home server. Keep this proof out of ordinary name lookups.

- Retire requests for a device to choose whom to remove for a ban or kick. Verify the host's proposed targets against signed rules or the staff action at its epoch.

- Retire bare guest, departure and idle removal requests. A device signs a departure for its exact group admission separately from leaving the channel.

- Verify an expired guest pass after a long outage against the exact signed admission. Keep the one-day limit on a bare acceptance.

- Let an offline device verify a private restart through a separate evidence grant before requesting the room key.

- Recheck restart evidence on the stored public tree with the same OpenMLS checks as a recovering member.

- End a suspended Owner's private channels on final account closure. Apply ordinary succession after a release or expiry.

- Verify a continuing private place from the original signed ticket and acceptance without copying a label into a restart.

- Wait for the channel Owner to sign the unchanged rules for a private restart. Check the exact destination and signatures before settling or sharing keys.

- A channel keeps its kind. Only server Admins and Owners can create public channels. Public joins reject private invitation records.

This is the first release of the Hermod protocol.

Data from development builds is not supported.

Start each server with an empty database and log in again from each app, so that no messages or stored state from a development build remain.

### Versions and connections

- Check a public Owner’s signed departure against every continuing Owner and prevent a co-owner from deleting the channel to settle their own account.

- Bind deletion pages to the original channel and let a device recover a lost deletion receipt without a login or an account name.

- Review final account closure through an opaque confirmation for one staff login and one account lifetime. Keep identity keys and channel details out of the review.

- Require verified inheritance before using a successor's authority. Continue enforcing the original signed policy until the effective Owner signs the next roster and unchanged rules.

- Bind each ownership change after a final closure to its predecessor, accepted designation and exact account event. An unresolved place cannot transfer or end a channel.

- Check a signed release against the matching active restriction and the latest account event. A suspension can end while a disable remains in effect.

- Derive named public channel ids separately from private channels and contacts. Require the authentication key on private creation.

- Bind an inactivity observation to the host and its configured interval. Require independent evidence for the whole interval.

- Check a current admission after replay expires. Bind its sealed invitation to the device signature and carry the original seal in a signed refusal.

- Limit a request to carry removals to one device session for up to 15 seconds. A signed refusal keeps the room paused.

- Bind a ban or kick to the signed staff list in effect at the time. Fetch large removal announcements in bounded parts.

- Prove the status of a group's installed Remove key at the same signed log head as the latest key. Revocation invalidates pending references and preserves their causes.

- Bind admission pages to the exact snapshot, room position and last requested leaf. Check the full set against the public tree.
- Limit replay reads to the original commit, its sealed join copy and public evidence for the same change.
- Return the starting generation and channel authority with the adoption deadline. Route a signed departure by its exact admission even after closing a room.

- Verify a frozen adoption tree in disposable OpenMLS storage and resolve every earlier leaf against trusted account history.
- Publish the signing key generation and the start of its validity alongside its expiry. Check these independently of incoming control messages.
- Separate leaving a channel from disposing of ownership or deleting
  the channel. An empty count cannot authorize deletion.

- Persist the device's channel binding when it accepts a head. Erase
  retired MLS and history keys together and resume interrupted cleanup.

- Verify the signed roster and unchanged rules when a local account
  accepts promotion to co-owner of a public channel.

- Check channel closure independently on each returning device. Ask
  before erasing an old copy that cannot be identified with certainty.

- Include the signed next roster in a handover offer. Require acceptance
  by a current local member and check the number and home of Owners.

- Document the public observer and Remove-only signer separately
  from the member key store.

- Reconcile interrupted pre-adoption changes against a verified
  successor before recovering a membership signer.

- Repair a failed joining snapshot at the exact accepted head without
  sending another clear export or advancing the epoch.

- Retire device-initiated removals, full tree uploads on ordinary
  changes and the separate removal backing codec. Keep unanswered
  attempts closed, including pre-adoption drafts after a restart.

- Check every staged Add before the path and distinguish stale
  replay from a missing epoch during catch-up.

- Validate frozen groups and their existing signers before adoption. Document public membership and renewal metadata for private rooms and followers.

- Require both the retained MLS membership signer and the certified device key on each fresh room challenge.

- Bind deferred exclusions to their references and causes. Persist exact signed departures until acknowledged.

- Keep recent receive keys when the device that renews the group settles its own change.

- Scope private restart grants to a fresh per-device HPKE key, the verified transition and a seven-day maximum.

- Verify all-target recovery against the frozen public tree and bind a fresh creation to the prior signed head and restart evidence.

- Verify delivered commits against both public and member state. Keep unresolved removal evidence across eviction and restart.

- Bind a sealed external self-join to a verified snapshot and keep the accepted place until its replacement wins.

- Check signed removal state and gate output on admission for each public epoch, including after a restart.

- Include all excluded leaves in signed room state. Devices compare the current batch and later targets with the verified roster.

- Stage public starts and settings changes atomically with their exact
  device submission. Require the matching saved outcome after restart.

- Keep the original device credential and membership signer through
  loss of local group state and bind sealed join notes to their attempt.

- Import and advance a public group under the host's room transaction.
  Check the signed head and explicitly retire each queued reference.

- Confine the host’s MLS signing key to a Remove-only crate with checked
  downstream and forbidden-constructor compile probes.

- Check public group bindings, fresh paths and every staged proposal on
  both sides, including a member being removed.

- Share OpenMLS credential and proposal checks and the SQLite provider
  between the public observer and members.

- Carry signed group changes, control deliveries and adoption status in
  version 1 client, room and federation messages.

- Scope staff lifts to a single hold, reserve listing and join controls for
  public channels, and require a public deletion receipt to block a name.

- Bind recovery to a member-signed head, exact coverage and a fresh group.

- Give each party a private view of the assignment and pending offer on a bound device. Keep ownership notices separate from federation messages.
- Require local Owners and one Owner per private channel. Check current membership and consent for a private handoff or succession. Remote moderators keep their role.
- Keep bans and other roles intact through ownership changes.

- Verify the hosting server's current MLS proposer against its key log.

- Bind each distinct Remove to one admission and its full signed cause.
  A repeated reference resolves to that same admission once.

- Bound uploads and fetches to one room generation, attempt, revision and object digest with separate limits for sealed messages and public trees.

- Bound final account deletion to the reviewed holdings, fresh confirmation and durable host receipts. Added private case delivery without room identifiers.

- Added signed owner offers, consent, home decisions and separate reversible and final account states.

- Documented distinct Remove reference comparison and added a signed replay test for repeated references across member and observer views.

- Added version 1 device proofs, scoped account and group identities and signed attempts for local and federated room changes. A retry can renew its session without changing what it submitted.

- The protocol version on the wire is 1 (`PROTOCOL_VERSION`). Until version 1.0, messages and encryption can change between releases while it stays 1, and nothing is kept for a peer of another release. Build a server and the apps that use it against the same release. A mismatch the version does not catch fails when a message does not decode.
- A field is optional only where a sender may leave it out. Every other field is required, and a message without it does not decode: among them `welcome`'s `history`, `keep`, `devices` and `now`, a staff member's `level`, the token of `ask_to_join`, of a `JoinRequest` and of `/ask`, and what a guest signed (`GuestInfo::accept`).
- One logged-in connection per device carries the account and its conversations, over QUIC first with the WebSocket as the fallback. The server knows who is in which channel, so it can keep banned accounts out; what is said stays end-to-end encrypted.
- Over QUIC the server sends a keep-alive every 25 seconds and drops a connection silent for 90; an app asks for an idle timeout of at least 50 seconds, so a phone asleep with its screen off keeps its connection by answering the server's keep-alives. Push is for apps whose connection is gone, not for connected ones.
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
- `directory` takes `fresh`: the server asks the account's own server again instead of answering from what it kept, at most once in 2 seconds for one account (`FRESH_LOOKUP_SECONDS`): a fresh lookup sooner waits for the rest of that time. A device asks so when a member shows keys or a device the last answer did not have, as an account's first device does at first.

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
- Dues: the server says a change to a group is due (`due`, with an `id` and `carry`), with what backs it, and one member's device carries it out in a commit that lists it (`commit`'s `dues`) or refuses it with a reason (`due_refused`). A removal is called for only by a signature a member's device checks itself: the channel's rules, a kick, a guest's own acceptance, the account's device list, the device's own leave (`SignedLeave`), the account's own server's closure (`ServerAccountClosure`, with its server keys in `welcome` and the closure in `directory_entry`), or the committer's own record that a place stayed idle. The commit carries each backing in its authenticated data (`CommitBacking`).
- A device judges every removal by the backing in its commit (`Removal::verdict`): its own leave or its own record of an idle place calls for it alone (`Verdict::Called`), and the rest are checked as far as signatures, room, group and member go (`Verdict::Check`), for the app to finish. A removal with no backing, a wrong one, a kick from before the place came in, or a claim of idleness against a place it saw come in or change its keys lately is not called for (`Verdict::Uncalled`); a place that was there when the device came in, unchanged since, it has no word of. A carrier takes out as idle only places it has itself seen unchanged for that long. Live audio of an epoch a device moved past opens for 30 seconds after it moved on, from at most 16 past epochs, instead of from the two epochs before the current one, so a voice message plays through any number of changes of the group (`PAST_EPOCH_SECONDS`, `MOST_PAST_EPOCHS`). A server's owners set how often keys are refreshed and how long a device may be idle in the server settings: `refresh_hours` (4 to 168) and `idle_days` (30 to 365), in `ServerSettings` and `SettingsChange`. A device list under another identity key than the place's own, as after the account changed its keys, is left to the app to check against the key it holds for the account (`Verdict::Check`). The device records, for each place, the epoch it first saw it in and when its keys last changed (`Device::quiet_members`). `Device::remove` writes the backing into a commit, and `Device::sign_leave` signs a device's leave, which the key store keeps until `Device::leave_sent`, so one not sent before the app stopped goes later (`Device::unsent_leaves`, at most 64). `Device::group_epoch` gives the group and epoch a staff action is signed for.
- `Device::carry` carries out the dues a device is asked to carry in one commit: each place on backing it judges calls for it, at most 64 places and a size a commit holds, the rest left for later; a refresh at most once in 4 hours; and the rest refused with a reason. A `refused` backing takes out a place whose join the committer turned down in an invite-only channel, which each member checks against its own record of the join. `due::used_backing` says when a device came in on backing already used: a guest pass that is over, a ticket made before a kick of the account, or a device not on its account's newest list.
- `Device::members` checks a group's members once an epoch and gives the same answer until the epoch changes, so the first sound of a talk does not wait for it in a large channel.
- A group's ratchet tree goes apart from its GroupInfo, so a large channel can take people in: the GroupInfo leaves the tree out, and the tree is sealed with the room key for its epoch (`RoomKey::wrap_tree`), sent in parts (`tree`, at most 256 KiB each, `TREE_PART`) and kept by the server up to 4 MiB (`MAX_TREE`), about 7,300 member devices. `Device::create` gives both (`Started`), every `Commit` carries the next epoch's tree, and `Device::join` takes the tree and joins with it. Before, a GroupInfo held its tree and a server took at most 256 KiB, so a group of more than about 460 member devices could take no one new.
- While someone talks, the server holds the commit of a device that joins with the GroupInfo, and asks nobody to carry a due, until the voice message ends or reaches the room's talk time limit; then it lets them through, the joins in the order they came. So no change lands in a voice message, and keeping past epochs' audio keys is the backstop.
- A `create` or `commit` the server does not take is answered `rejected` for its room, whatever turned it away: a limit, an error, or another server that could not pass it on. A device waits for the answer to its change only while the way to the server that hosts the room is open: it gives the change up when it hears `unreachable`, and after 60 seconds with no answer while nobody talks in the room, and fetches the group again.
- `Device::audio_ahead` says when an audio frame was sealed in the epoch after the device's own, by a talker that took in a change first: over federation audio and changes come different ways, so an app keeps such a frame a moment and opens it once it has taken in the change.
- The server turns away a `message` sealed in an epoch the room's group has left, with an `error` for its room and `request` `message`, so that whoever the last change took out, who still holds that epoch's keys, is not given it. Every refusal of a `message` names its room and the request, one for each message in the order they came, and the device seals it again in the group's new epoch.
- Stored text is a history item, not the MLS message: the note with its sender's address and device, signed by the sending device, padded to 256 bytes and sealed under the epoch's text history key (`"hermod history v1"`), bound to the room, the group and the epoch (`Device::seal_history_item`, `Device::open_history_item`, `HistoryItem`). It opens as often as needed, and its key is kept by time, as long as the server keeps text, with the notes key. MLS keeps two past epochs (`MLS_PAST_EPOCHS`) instead of 64, for live messages that were on their way when the group changed.
- History for newcomers, on the wire: `message` carries the history item the server stores (`item`, a `HistoryItem` with its `epoch`, at most 16 KiB, `MAX_HISTORY_ITEM`), and a `StoredMessage` gives it back with its epoch. A `history` due asks a member's device to hand a joiner the keys of history (`address`, `device`, `epoch`, `keep`), which it sends sealed to the joiner's place (`history_bundle`, in parts of at most 256 KiB, `MAX_HISTORY_BUNDLE`, at most 128, `MAX_HISTORY_PARTS`); the joiner gets them as `history_bundle`, and reports a bundle that opens nothing (`history_bundle_bad`). `open` says how much history the device keeps (`keep`). The signed rules say how far back newcomers may read and hear (`history_for_newcomers`: `none`, `hour`, `day`, `week` or `all`; a day in a public channel and nothing in an invite-only one by default) and whether guests get it too (`guest_history`, off by default); `Policy::newcomer_window` holds it to what the channel and its server keep. Between servers, a delivered `message` carries the history item too, which the follower keeps. A live `message` says the hash of the history item stored for it (`kept`), by which a channel's staff name it to delete it on another server.
- History for newcomers, the hand-off: a joining device makes a fresh X25519 key for each hand-off and sends it signed with its device key (`history_key`, a `SignedHandoffKey`), which the server carries in the `history` due. A member's device checks it against the device key in the joiner's place, works out the window from the rules it holds (`handoff::window`), and seals the epochs' keys it holds to it with HPKE, signed (`Device::seal_history_bundle`); the joiner keeps only what its own rules allow (`Device::open_history_bundle`). `Policy::newcomer_window` is replaced by `handoff::window`. When the joiner joined is the carrier's own record, the epoch after the newest it holds without that device, and a key naming an earlier epoch is refused. A device keeps the hand-off keys it made, signed, until their bundles come (`Device::handoff_keys`), and an opened bundle says from when text and voice were handed (`OpenedBundle::window`). A channel in an app's list says how far back people who join can read and hear, and whether guests can too (`ChannelInfo::newcomer_history`, `ChannelInfo::guest_history`).
- e2ee: an opened history bundle lists the epochs whose text keys and whose voice keys it handed (`OpenedBundle::text`, `OpenedBundle::voice`), and `Device::forget_handed` drops handed keys of either kind that opened nothing, so a second hand-off's keys take their place. Keys of a device's own are never dropped.
- Epoch marks carry the newest heads of key logs their device has, at most 8 (`MAX_MARK_HEADS`), under the mark's signature, and `Device::open_epoch_mark` gives an `OpenedMark` with them: members compare heads to find a server that shows two people two logs. A mark with more heads does not open.
- Notes and epoch marks are padded before they are sealed: to 256 bytes, or past that to steps of 1 KiB, at most what fits in a room post once sealed (`Device::encrypt`, `Device::seal_epoch_mark`). A note that is not padded so does not open. Two notes of one kind seal to the same size whatever they say.
- Every inbox note (an invitation, a contact request, a report to a channel's staff, a declined request to join) is padded so that, sealed, it is exactly 4,096 bytes (`MAX_NOTE`); `deliver` and a server's `/inbox` take no other size. `MAX_CHANNEL_REPORT` is 4 bytes less, for the padding's length.
- The vault is padded to a multiple of 16 KiB before it is sealed (`AccountSecret::seal_vault`), so its size says little of how many contacts and channels it holds. One that is not padded so does not open.
- Commits, GroupInfos and ratchet trees are padded to the next power of two, at least 4 KiB, before they are sealed with the room key, within `MAX_GROUP_MESSAGE` and `MAX_TREE` (`RoomKey::wrap`, `RoomKey::wrap_info`, `RoomKey::wrap_tree`). One that is not padded so does not open. Epoch marks are sealed with a binding of their own.
- A channel's welcome message and move note are padded to steps of 1 KiB before they are sealed, within `MAX_SEALED_WELCOME` and `MAX_MOVE_NOTE` (`Device::seal_welcome`, `Device::seal_move`); one too long for them is not sealed, and one that is not padded so does not open.
- A member's device hands history to a joiner only once the joiner passes every check of a join: a ticket that checks out, the device on its account's signed list, and keys this account trusts. One that fails is turned down and taken out; one not checked yet, or a verified member whose new keys are not accepted yet, waits until it is.
- Devices renew their keys in a group after a random 80 to 120 sends instead of exactly 100, and post their epoch marks after a change a random 0 to 3 seconds later, so neither tells the server much about how much each device sends or when it applied a change. A mark that answers someone, or checks a split again, still goes at once, and a device checks a split again 6 seconds after its own waiting mark goes, so every member still gets two of its marks far enough apart to believe the split.
- `DeviceInfo` in `device_list` has `key_device`, the encryption device id of each login, so the apps can name a new device on the account's signed device list.
- Key transparency (`keylog`): each server keeps an append-only Merkle log (RFC 9162, through `ct-merkle`) of its accounts' published keys and signed device lists, and signs a `TreeHead` after each change. Entries name accounts by a VRF tag (ECVRF-RISTRETTO255-SHA512, through `vrf-r255`), so the log does not say whose keys changed. `directory_entry` carries a `LogProof` that its keys and list are logged and that the log grew from the size the device gave in `directory` (`log_size`); `LogProof::check` checks it. `log_entries` reads the server's own log, or its `Frontier`, and `log_consistency` checks two heads of a log against each other. Between servers, `RemoteAccount` carries `log` with the log's first entry, `DirectoryQuery` carries the device's `log_size`, and `/key-log` (`KeyLogQuery`, `KeyLogAnswer`) gives a log's newest head and consistency proofs to it.

### Channels

- A channel lives on one server only unless its maker opens it to other servers. `channel_room_key`, `channel_room_id` and `RoomKey::for_channel` take a `Reach`, and the two kinds have different rooms for the same name. `channel_create` and `private_channel_create` make a channel for other servers only with `federated`; `move_channel` opens one with `open`, which moves it to a new room. A channel's rules name the one server it lives on in `local_to`, and then take nobody from any other server.
- Invite-only channels, sealed welcome messages, moving a channel to a new key, channel links, and **Delete channel** for its Owner.
- A move to a new key that leaves a channel as it is (`move_channel`) is an Admin's or an Owner's. Making a channel public or invite-only, and opening it to other servers, are an Owner's.
- A server's channel rules have two limits on members: `private_members` for invite-only channels, 100 as a server starts, and `public_members` for public ones, 1,000. A change to the settings names them `private_members_per_channel` and `public_members_per_channel`. A channel that is full answers `open` with `channel_full`, which says how many members it has.
- `channel_full` has `from_server`: the channel has room, but the asker's server already holds half of its places, the most one other server may hold. `members` is then how many accounts of that server the channel has.
- `set_channel_members`: the server's Admins give one public channel its own number of members it may have, or put it back on the server's number for its kind. The staff's list of channels shows it as `members_most`.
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
- Every join ticket is signed by the device that makes it, for a member as for the staff: `create_ticket` carries `made` and a `signature` by the account's identity key over the room, the maker, the ticket's hash, every term and the time (`TicketRecord::signed_message`, `AccountSecret::sign_ticket`). The hosting server takes no ticket without one and checks a staff member's against the signed staff list. It revokes the tickets an account made when the account leaves the channel, is kicked from it, is banned by its rules.
- An account signs for the ticket it joins with. A link to a guest pass says so (`?guest=SECONDS`, and `?listen=1` for a listen-only ticket), and the joining device sends `accept` with `open`: a `JoinAccept`, signed with the account's identity key (`AccountSecret::sign_join_accept`, with the signed label `join accept`), for the room, the account, the ticket, the length of a guest pass and whether the ticket is listen-only. `seconds` is left out for a ticket that is no guest pass, and `listener` says the ticket is listen-only. The hosting server takes a new member by a ticket only with it (`ticket_refused` with `terms` otherwise).
- A join ticket lets one account in once. A hosting server answers `used_up` to an account that is no member any more and sends a ticket it joined with before.
- Members' devices check a join ticket themselves. `opened` carries the ticket's signed record (`TicketRecord`) for an account that joined with one and hands `accept` back with `ticket` at every open. The joining device puts both into the change that brings it into the encrypted group (`JoinNote`, as MLS authenticated data, with `accept` beside `ticket`; `Device::join` takes it), and the server sends the account's `accept` with that account's changes (`committed`, and `commits` in `state`).
- A device that applies the change (`Device::take_joins`) keeps a newcomer to an invite-only channel only if the record is for the ticket the newcomer signed for and was signed by an account in the group, or on the staff list, that may make tickets. A device that comes into the group by a change of its own, whose account had no device there and is not on the signed staff list, must show the ticket's record, and for a guest pass or a listen-only ticket what the account signed for it as well; the other members' devices take it out otherwise. A server that passes a member's requests on cannot make a ticket in that member's name.
- An account that had a device in the group comes back with no ticket under any identity key (`Joined::had_place` compares addresses only), so an account that changed its keys comes back into its own invite-only channels. The members' apps say that its keys changed, from the key they pinned.
- A move of a channel to an invite-only room carries a ticket for the new room in its sealed note (`pass` in `MoveNote`), signed by the Admin who moves the channel. Members show it in the new room.
- `JoinTicket` is compared in the same time whatever it holds (`subtle`) and wiped when dropped (`zeroize`).
- The Limits in `encryption.md` list, in one place, what the join tickets leave open: what a kick alone leaves to the hosting server, a member whose inviter left, joins from before a device's own, a listen-only signature that a hosting server leaves out, and an invite link on a desktop's command line.

### Guests and Listeners

- Guest passes: `create_ticket` takes `guest`, a number of seconds up to 30 days, and whoever joins with that ticket is a member for that long. The hosting server tells the room who is a guest until when (`passes`), and puts a guest out at the end (`guest_ended`, and a `guest_ended` due for each guest). The removal gives the group fresh keys; the channel does not move to a new key after a guest's pass ends. `keep_guest`, signed by an Admin or Owner, makes a guest a member whose time does not end.
- The hosting server hands what a guest signed (`JoinAccept`) to members in `passes` and the `guest_ended` due. A member's device takes an ended guest out of the encrypted group only on that signature, once its time is over by the device's own clock. The server's word alone puts nobody out of the group. `Policy::kept` lists the guests and ticket Listeners an Admin made full members, so a signature from before does nothing afterwards.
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
- Read marks: how far an account has read and heard each conversation, shared by its devices. They are sealed with a key of their own (`AccountSecret::seal_marks`, `open_marks`), padded to steps of 1 KiB, at most 64 KiB (`MAX_MARKS`), and kept by the account's server apart from the vault (`marks_get`, `marks_put`, `marks`, `marks_saved`, `marks_conflict`, `marks_changed`). The server sees when they are saved and their padded size, not which conversations they cover.
- Read receipts, in contact conversations only: `seen` says how far an account read and heard a conversation, sealed as a history item (at most `MAX_SEEN_ITEM`), and goes to the room's other connections; the server keeps the newest per room and account, given with `seen_get`. Refused in a channel (`SEEN_CONTACTS_ONLY`).
- Read notes: what one device read or heard a moment ago, for the account's other devices connected now, so they update at once. Sealed with the read marks' key apart from them (`AccountSecret::seal_marks_note`, `open_marks_note`), always 256 bytes (`MARKS_NOTE`), passed on by the server and kept nowhere (`marks_note`). The server says whether another of the account's devices is connected (`account_connections`), and a device alone sends none.

### Channel staff

- Channel staff levels on the signed roster, Owner, Admin and Moderator: rules are signed by an Admin or Owner, and every roster keeps an Owner.
- A channel's staff act only on those below them. A server that hosts a channel refuses a `kick` of an account that has the signer's rank or a higher one on the staff, and refuses `SetPolicy` and `SetAdmins` whose rules newly keep out such an account, with "You cannot kick someone with the same or a higher role in this channel." and "You cannot ban someone with the same or a higher role in this channel." Members who verify rules refuse ones that ban someone above their signer.
- Staff actions are portable: `kick`, `keep_guest` and `clear_listener` carry a `SignedChannelAction`, signed for the room, the group's id and epoch, the account and the time (`AccountSecret::sign_channel_action`), which the server checks and members' devices check again. A kick reaches the room as a `kicked` due.
- `kick` puts out every connection of the account. In an invite-only channel it also ends the membership and the tickets the account made, whether or not the account was connected. A kicked member comes back only with a join ticket it has not used. Use a kick for someone who should need another invitation to come back, and a ban for someone who should not come back.
- Kick and change key: an Admin's or Owner's device kicks an account from an invite-only channel and moves the channel to a new key at once, with `kick` and `move_channel`, so that the server that hosts the channel cannot let the account back in with the ticket it once joined with.
- A channel's rules may list the only servers whose people may be in the channel (`servers`), and may ban a whole server, written `@example.net`. Servers refuse rules that ban a bare name: a ban names a whole address.
- `Policy::allows` does not pass an address with no domain where the rules list servers or the channel is on one server only: such an address names no server.
- A device reads a channel's signed rules without counting on the server to have refused what no rules can hold. `SignedPolicy::open` gives no rules for ones longer than `MAX_POLICY_BYTES`, and leaves out a Listener's entry that is no mark, a kept guest's that is no whole address, and whatever is past the most a list takes (`Policy::whole`). The rest of the rules stands, so no ban is lost to an entry beside it. The server that hosts the channel reads the rules with `SignedPolicy::as_signed`, with every list as it was signed, and refuses ones that are not whole.
- Reports to a channel's staff (`ChannelReport`): the report as text, sealed to each staff member's inbox key, with no signature and no reporter's name unless given. It names the person it is about, and its reporter if it names one, by an address and nothing else: a name an account can have and a domain a server can have, with no spaces. `ChannelReport::check` refuses anything else. The copy has an id of its own, not the id of the report the reporter's server keeps. A channel's rules turn these reports off with `no_reports`, and `ChannelInfo.no_reports` tells an app's lists that a channel takes none.

### Server staff and settings

- Server staff see only hosted public channels. Decisions require a public reference or a verified case and a current revision. Individual membership decisions stay with the channel.
- Reports separate the staff queue from authorized evidence. Private room ids stay out of staff responses and debug output.
- Server settings that Owners change from the apps, naming each value changed: the server's name, the talk time limit, history, invites, announcements, and channel rules with the public channels everyone joins, none by default.
- Bot marks that Admins approve, announcements, and restarts planned ahead.
- Suspending a channel closes it to everyone until the suspension is lifted. The room event is `channel_suspended`.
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
- Dues across servers: the room's own server raises, keeps and assigns its dues among every connection in the room, its followers' too. A follower sends the hub a `devices` or `closed` due for its own accounts with `due` on the live link, and the hub puts it in the rooms the account is in. `/directory` answers carry `closed` for an account its server closed, and `directory_entry` carries that server's published keys in `server_keys` to check it against.
- Voice across servers: the hub gives the floor to devices on other servers, and audio crosses the voice link, a QUIC connection between the two servers (`hermod-s2s/1`) opened with a one-use ticket from a signed request (`/quic-ticket`), as datagrams with one copy for each server. Audio never goes on the live link, which is closed for a binary frame. A follower passes its own talker's audio straight to its other devices, stored voice messages reach followers as deliveries, and `wake` lets a follower push to its own devices.
- A follower lets go of a hub's floor with the live link's own `talk_end`, which says how many frames of the turn it sent on the voice link. The hub ends the turn once it has them all, or 250 milliseconds later (`TALK_END_WAIT_MS`) for a frame lost on the way, so the end of a turn no longer overtakes its last frames. A device's `talk_end` request is not taken on the link.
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
