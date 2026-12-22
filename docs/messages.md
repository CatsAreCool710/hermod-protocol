# Message reference

Every message that a Hermod app and a server send each other, and
that two servers send each other, with every field. The Rust types in
`crates/hermod-proto` define them, and each section names its type.
[The wire protocol](protocol.md) and [Federation](federation.md) say
how the messages are used.

How to read the tables:

- A field marked optional may be left out. So may a field that is
  `false`, zero, empty text or an empty list where the Rust type gives
  it a default.
- Bytes are base64url without padding.
- A time is Unix time in seconds.
- An address is `name@domain`.
- A request that the server refuses is answered with `error`.
- Wire names are in snake case. Some hold the word `turn`, such as
  `fetch_turn`: there it means a stored voice message.

## Client to server

`ClientMessage`, tagged with `type`.

| `type` | Fields | Meaning and answer |
|--------|--------|--------------------|
| `login_start` | `username`, `request` (bytes), `protocol`, optional `device`, optional `key_device` | Starts a password login with the first OPAQUE message. `protocol` is the protocol version. `device` is a name for this device and asks for a device token. `key_device` is this install's encryption device id. Answer: `login_challenge`. |
| `login_finish` | `finalization` (bytes) | The last OPAQUE message. Answer: `welcome`, `second_factor_needed` or `suspended`. |
| `login_code` | `code` | A code from the authenticator app, or a backup code. Answer: `welcome`, or `second_factor_needed` with a `problem`. |
| `token_login` | `token`, `protocol`, optional `device`, optional `key_device` | Logs in with a device token, a one-time login token or an OAuth token. Answer: `welcome` or `suspended`. |
| `signup_start` | `username`, `request` (bytes), `protocol`, optional `invite`, optional `email`, optional agreed `rules` version, `note`, optional `device`, optional `key_device` | Starts a sign-up. `invite` is a server invitation code. `note` is for the staff who approve sign-ups. Answer: `signup_challenge`. |
| `signup_finish` | `record` (bytes) | The OPAQUE registration record. Answer: `email` with `signup_code` when verification is required, `welcome`, or `signup_pending` when the staff must approve the account. |
| `forget_device` | optional `device` | Logs a device out for good: this one, or the one with that `id` in `device_list`. Its token and certificate go. Answer for another device: `device_list`. |
| `end_login` | none | Ends this connection's device token. The device's certificate stays. The server closes the connection. |
| `list_devices` | none | Answer: `device_list`. |
| `login_link` | none | Asks for a one-time login for another device. Answer: `login_token`. |
| `change_password_start` | `login` (bytes), `registration` (bytes) | A login with the current password and the start of the new one. Answer: `password_challenge`. |
| `change_password_finish` | `login` (bytes), `record` (bytes) | Proves the current password and gives the new record. Answer: `password_changed`. |
| `security` | `request` | A [security request](#security-requests). Answer: `security`. |
| `invite` | `request` | A [server invitation request](#server-invitations). Answer: `invite_created` or `invites`. |
| `push_subscribe` | `endpoint`, `p256dh`, `auth` | Push notifications about the inbox for this device, as in Web Push. Needs a device token. |
| `push_unsubscribe` | none | Stops them. |
| `admin` | `action`, and that action's fields | An [`admin` request](#admin-requests). The request's fields sit beside `type`. Answer: `admin_state`, `server_channels`, `pair_ticket_created` or `notice`. |
| `set_identity` | `identity`, optional `device`, optional `device_list` | First publication only. Existing keys are returned unchanged in `identity_changed`. |
| `deletion_receipt` | `protocol`, `proof` | On a fresh connection, recover the exact account deletion result. Keep the proof secret. |
| `account_control` | `action` | A request tagged by `kind`. See [account operations](protocol.md#saved-logins-read-state-and-administration). |
| `set_device` | `cert` | Publishes this device's certificate. |
| `set_device_list` | `list` | Publishes the signed device list. The version must be newer. Answer: `devices`. |
| `vault_get` | none | Answer: `vault`. |
| `recovery_put` | `data` (bytes) | Keeps the account secret, sealed with a recovery key. |
| `recovery_get` | none | Answer: `recovery`. |
| `vault_put` | `version`, `data` (bytes) | Replaces the vault. `version` is the one the change was made from. Answer: `vault_saved` or `vault_conflict`. |
| `marks_get` | none | Answer: `marks`. |
| `marks_put` | `version`, `data` (bytes) | Replaces the account's read marks: how far it has read and heard each conversation, sealed with a key of the account's own (`AccountSecret::seal_marks`), at most 64 KiB (`MAX_MARKS`). `version` is the one the change was made from. Answer: `marks_saved` or `marks_conflict`; the account's other connections get `marks_changed`. |
| `marks_note` | `data` (bytes) | What this device read or heard a moment ago, sealed for the account's other devices (`AccountSecret::seal_marks_note`), exactly 256 bytes (`MARKS_NOTE`). Passed at once to the account's other connections as `marks_note`, and kept nowhere. |
| `inbox_ack` | `id` | Deletes an inbox item. |
| `link_start` | `message` (bytes) | A new device waits to be linked, with its SPAKE2 message. |
| `link_fetch` | none | The linking device asks for that message. Answer: `link_pending`. |
| `link_answer` | `message` (bytes), `sealed` (bytes) | The linking device's SPAKE2 message and the sealed account secret. The new device gets `link_answered`. |
| `set_keep` | `keep` | How much history the account wants its server to keep for it (a `Retention`). Answer: `keep`. |
| `set_local_account` | `on` | See [local accounts](protocol.md#local-accounts). Answer: `local_account`. |
| `contact_tickets` | `request` | A [contact ticket request](#contact-tickets). Answer: `contact_tickets`. |
| `set_profile` | `data` (bytes) | Publishes the sealed profile, at most 2,048 bytes. Answer: `profile_saved`. |
| `block` | `who`, `blocked` | `who` is `{"person": ADDRESS}` or `{"domain": DOMAIN}` (`BlockTarget`). `blocked` is false to take notes again. Answer: `blocked`. |
| `bot_request` | `bot`, `about` | Asks for the bot mark, or gives it up. `about` has at most 500 characters. Answer: `bot_state`. |
| `report` | `report` | A `NewReport`. See [reports](#reports). Answer: `report_sent` or `report_refused`. |
| `report_withdraw` | `id` | Answer: `report_withdrawn`. |
| `sent_reports` | none | Answer: `sent_reports`. |
| `channel_limits` | none | Answer: `channel_limits`. |
| `echo_start` | `press` | Asks to talk to Echo. Answer: `echo_granted` or `echo_refused`. |
| `echo_cancel` | `press` | Withdraws that request. |
| `echo_end` | `stream`, `tail` | Stops talking to Echo. The playback follows: `echo_started`, then `echo_ended`. |
| `room` | `request` | A [room request](#room-requests). |

## Server to client

`ServerMessage`, tagged with `type`.

| `type` | Fields | Meaning |
|--------|--------|---------|
| `welcome` | `report_times`, `name`, `address`, `domain`, `server`, optional `role`, `auto_join`, optional `device_token`, optional `push_key`, optional `identity`, `devices`, optional `device_list`, optional `motd`, `history`, `talk_seconds`, `voice_quality`, `voice_packet_ms`, `keep`, `now`, optional `server_name`, `server_keys` | The login worked. `report_times` gives the four configured retention periods for reports in days. `name` is the account name as stored. `server` is the server software's name and version. `role` is the account's role on the server's staff: `moderator`, `admin` or `owner`. `auto_join` lists the public channels that everyone joins once. `push_key` is the server's VAPID public key. `identity` is the account's published keys, `devices` its device certificates and `device_list` its signed device list. `history` is the most the server keeps and `keep` what the account asked for (each a `Retention`). `talk_seconds`, `voice_quality` and `voice_packet_ms` give the home server limits described under `voice_limits`. `now` is the server's clock. `server_name` is what the Owners call the server. `server_keys` are the server's signing keys (each a `ServerKey`), which its closures of its own accounts are checked with. |
| `identity_changed` | `identity` | The account's keys changed. |
| `devices` | `devices`, optional `device_list` | The account's device certificates and signed device list changed. |
| `recovery` | optional `data` (bytes) | The sealed recovery copy, if there is one. |
| `vault` | `version`, optional `data` (bytes) | The vault. There is no `data` before anything was saved. |
| `vault_saved` | `version` | `vault_put` was saved as `version`. |
| `vault_conflict` | `version`, optional `data` (bytes) | Another device saved first. This is the current vault: merge and send `vault_put` again. |
| `vault_changed` | `version` | Another device of the account saved the vault. |
| `marks` | `version`, optional `data` (bytes) | The read marks. There is no `data` before anything was saved. |
| `marks_saved` | `version` | `marks_put` was saved as `version`. |
| `marks_conflict` | `version`, optional `data` (bytes) | Another device saved first. These are the current marks: merge and send `marks_put` again. |
| `marks_changed` | `version` | Another device of the account saved the read marks. |
| `marks_note` | `data` (bytes) | What another device of the account read or heard a moment ago. |
| `account_connections` | `others` | Whether another device of the account is connected now. Sent to a connection when that changes, and on login when one is. |
| `inbox` | `items` | Sealed notes: all of them after login, then each new one. Each is an `InboxItem`. |
| `link_waiting` | none | A new device waits to be linked. |
| `link_pending` | `message` (bytes) | Answer to `link_fetch`. |
| `link_answered` | `message` (bytes), `sealed` (bytes) | The linking device's answer, for the new device. |
| `echo_granted` | `press`, `stream` | You may talk to Echo. |
| `echo_refused` | `press`, `message` | This request to talk to Echo was turned down. |
| `echo_started` | `stream` | Echo plays back what you said on `stream`. |
| `echo_ended` | `stream`, optional `reason` | Talking to Echo, or its playback, ended. With `reason`, the server ended it. |
| `notice` | `message` | A line for the user that is not an error. |
| `restarting` | `seconds` | See [stopping](protocol.md#stopping). |
| `restart_planned` | `seconds`, optional `reason` | See [a restart planned ahead](protocol.md#a-restart-planned-ahead). |
| `restart_cancelled` | none | The planned restart is called off. |
| `pair_ticket_created` | `hash` (bytes), `expires_at` | Answer to the `admin` request `pair_ticket`. |
| `admin_changed` | optional `role` | The account's role on the server's staff changed. Without `role` it has none. |
| `report_sent` | `id`, optional `added_to` | The server keeps the report. With `added_to`, it added what the report held to the open report with that id. |
| `report_refused` | `id`, `reason` | The server did not take the report. `reason` is a sentence to show. |
| `report_withdrawn` | `id` | The report is taken back. |
| `report_reviewed` | `id`, `about` | The staff looked at the report. `about` is a `ReportAbout`. |
| `sent_reports` | `reports` | Each is a `SentReport`, newest first. |
| `channel_limits` | `public`, `private` | Each is a `ChannelPool`. |
| `account_control` | `answer` | The home replies to the requesting login with an account result tagged by `result`. |
| `closure_review` | `name`, `operation`, `subject` | A private closure review for the requesting staff login. |
| `public_deletion` | `operation`, `name`, `deletion` | The host confirms a public deletion with its deletion id. |
| `server_channels` | `channels` | Answer to the `admin` request `channels`. Each is a `ServerChannel`. |
| `announcement` | `id`, `at`, `text` | A message from the server's staff to everyone. It is not end-to-end encrypted. `id` goes up. |
| `warning` | `id`, `at`, `text` | A warning to this account. |
| `suspended` | `until`, `reason` | The account is suspended until `until`. |
| `voice_limits` | `talk_seconds`, `voice_quality`, `voice_packet_ms` | Updates the home server’s maximum turn time in seconds, highest `VoiceQuality` and shortest `PacketLength`, even without an open room. A remote room uses its own host’s limits. |
| `server_name` | optional `name` | The Owners renamed the server, or took its name away. |
| `motd` | optional `motd` | The message of the day changed. |
| `keep` | `keep` | Answer to `set_keep`. |
| `local_account` | `on`, `locked` | See [local accounts](protocol.md#local-accounts). |
| `contact_tickets` | `answer` | A [contact ticket answer](#contact-tickets). |
| `profile_saved` | none | Answer to `set_profile`. |
| `blocked` | `people`, `domains` | Whom the account takes no notes from, in full. |
| `bot_state` | `bot`, `pending` | Whether the account is marked as a bot, and whether its request waits. |
| `error` | `message` | A refusal. |
| `admin_state` | `pending`, `accounts`, `bots`, `settings`, `reports`, `more_reports`, `blocked_names` | What the role may see: waiting sign-ups (`PendingSignup`), accounts (`AccountInfo`), waiting bot requests (`PendingBot`), the `ServerSettings`, open reports (`Report`), how many more reports wait, and the public channel names that nobody may make. |
| `signup_pending` | `address` | The account is made and waits for approval. The connection closes. |
| `login_challenge` | `response` (bytes) | The server's OPAQUE message. A name with no account gets one too. |
| `second_factor_needed` | `totp`, optional `problem` | Send `login_code`. `totp` says whether the account has an authenticator app. `problem` says why the last code was not taken. |
| `signup_challenge` | `response` (bytes) | The server's OPAQUE registration message. |
| `password_challenge` | `login` (bytes), `registration` (bytes) | The server's OPAQUE messages for a password change. |
| `security` | `event` | A [security event](#security-events). |
| `password_changed` | optional `device_token` | The new password is set, and every other device and browser is logged out. `device_token` replaces this connection's token. |
| `login_token` | `token`, `seconds` | A token that logs another device in once, within `seconds`. |
| `device_list` | `devices` | Each is a `DeviceInfo`. |
| `invite_created` | `invite`, `code`, `link` | A new server invitation (`InviteInfo`). `code` is shown once. `link` is the [invitation link](#links). |
| `invites` | `invites` | The server invitations that this account may see. Each is an `InviteInfo`. |
| `room` | `event` | A [room event](#room-events). |

## Room requests

`RoomRequest`, inside `{"type":"room","request":{...}}`, tagged with
`type`.

| `type` | Fields | Meaning and answer |
|--------|--------|--------------------|
| `directory` | `name`, `fresh`, optional `log_size` | Looks up an account's keys and devices. `log_size` is the size of the newest head of that account's server's key log the device kept, which the answer's `log` grows from. Answer: `directory_entry`. For an account on another server, the server answers from what it kept of that server's last answer for 5 minutes. With `fresh` it asks that server again: for when a member shows keys or a device the answer did not have. It asks at most once in 2 seconds for one account (`FRESH_LOOKUP_SECONDS`), so a fresh lookup sooner waits for the rest of that time. |
| `log_entries` | `from`, optional `frontier` | Reads this server's own key log: its entries from `from`, at most 1,000. With `frontier`, its frontier at its newest head instead, and no entries. Answer: `log_entries`. |
| `log_consistency` | `domain`, `sizes` | Whether heads of `domain`'s key log at one or two sizes are of one log. For another server's log, the server asks that server. Answer: `log_consistency`. |
| `channel_find` | `name`, optional `reach` | `reach` is `local` or `federated`. Answer: `channel`. |
| `channel_list` | optional `domain` | Asks for a server's public list: this server's, or that of `domain`. Answer: `channel_list`. |
| `list_channel` | `room`, `name`, optional `description`, `signature` (bytes) | Puts an invite-only channel on the public list. An Owner of the channel signs. Answer: `channel_listed`. |
| `unlist_channel` | `room`, `signature` (bytes) | Takes it off the list. Answer: `channel_listed`. |
| `ask_to_join` | `name`, `token` | Asks the Admins of a listed channel to let the account in. `token` is 16 random bytes that the asker's device makes. Answer: `asked`. |
| `answer_join_request` | `room`, `who`, `signature` (bytes) | An Admin or Owner of the channel dealt with the request of `who`. The server takes it off the list. The channel's Admins and Owners in the room get `join_requests`. |
| `channel_create` | `name`, `roster`, optional `rules`, `federated` | A server Admin or Owner creates a public channel with a signed first staff list and at least one local Owner. All Owners must be local. The channel is local unless `federated` is true. The server answers with `channel`. |
| `private_channel_create` | `room`, `auth_key`, `roster`, optional `rules`, `federated` | Creates an invite-only channel with one local Owner. The server derives the private room id from `auth_key`, checks it against `room` and answers with `private_channel`. |
| `set_welcome` | `room`, `epoch`, `data` (bytes), optional `admin` (bytes) | A sealed copy of the welcome message. `admin` is a staff signature. The room gets `welcome`. |
| `move_channel` | `room`, `new_room`, `auth_key` (bytes), optional `name`, `policy`, `version`, `move_signature` (bytes), `epoch`, `data` (bytes), `signature` (bytes), `open` | Moves the channel to a new room. `auth_key` is the new room's. `name` is required for a public channel and forbidden for a private one. A move preserves the kind. `policy` is the signed rules for the new room and `version` their version. `data` is the sealed `MoveNote`. `open` opens the channel to other servers. The room gets `moved`. |
| `create_ticket` | `room`, `hash` (bytes), `key` (bytes), optional `label`, optional `expires_in`, optional `uses`, optional `guest`, `listener`, `made`, `signature` (bytes) | Makes a join ticket. `hash` is the ticket's hash and `key` the public half of the ticket's key. `guest` makes it a guest pass of that many seconds. `listener` makes it listen-only. `made` is the time the maker's device signed, and `signature` is the maker's. Answer: `ticket_created`. |
| `list_tickets` | `room`, optional `signature` (bytes) | Answer: `tickets`. |
| `revoke_ticket` | `room`, `id`, optional `signature` (bytes) | Answer: `tickets_revoked`. |
| `revoke_tickets` | `room`, `signature` (bytes) | Answer: `tickets_revoked`. |
| `keep_guest` | `room`, `action` | Makes a guest a member whose time does not end. `action` is a `SignedChannelAction` of kind `keep_guest`. Answer: `passes`. |
| `clear_listener` | `room`, `action` | Forgets that the account joined with a listen-only ticket. `action` is a `SignedChannelAction` of kind `clear_listener`. Answer: `passes`. |
| `deliver` | `to`, `data` (bytes) | Leaves a sealed note in an account's inbox. Every inbox note is padded to exactly 4,096 bytes (`MAX_NOTE`), and the server refuses one of any other size. Answer: `delivered`. |
| `open` | `room`, optional `hub`, optional `at`, `auth_key` (bytes), `proof` (bytes), optional `watch`, optional `accept`, optional `keep` | Opens a room. `proof` is the server's challenge, signed with the room's auth key. `hub` and `at` are for a room that another server hosts. `watch` is this device's push watch. `accept` is what the device signed to join with a join ticket (`JoinAccept`). `keep` is the most history this device keeps (a `Retention`): history handed to it as a joiner is no more. Answer: `opened`, or `banned`, `restricted`, `channel_suspended`, `channel_full`, `ticket_refused`, `guest_ended` or `unreachable`. |
| `leave` | `room` | Stops following a room. There is no answer. |
| `leave_channel` | `room` | Releases the channel membership. Send the signed departure for the occupied group place separately. |
| `visibility` | `hidden` | Hides this connection from the others in its rooms, or shows it. |
| `close` | `room` | Deletes a room of two contacts for both. |
| `group` | optional `hub`, optional `session`, `action` | Name the remote host even before opening. An absent host selects the local server. Select a bound device on this connection. The action's `kind` picks the request. Use `challenge` and `bind` to establish a session. Use `state`, `snapshot`, `replay` and `fetch` for verified reads. Send bounded `upload` parts, then `submit` a [signed mutation](protocol.md#checking-staged-commits). Recover the same attempt with `status`. [Contact confirmation](protocol.md#confirming-a-contact) uses `contact_identity` with an address, `confirm_contact` with the signed agreement and `contact_status` with the invitation digest. Answers are `contact_identity` with the account or `contact_confirmed` with the agreement and signed receipt. A `contact_ended` account notice carries both host and home proofs. |
| `due_refused` | `room`, `id`, `reason` | This device will not carry out the due `id`. `reason` is a `DueRefusal`. There is no answer. |
| `post` | `room`, optional `to`, `data` (bytes) | A sealed note for the room's other connections, or for connection `to`. They get `posted`. |
| `talk_start` | `press`, `room`, `note` (bytes), `quality`, optional `admin` (bytes), optional `owner` (bytes) | Asks for the floor. `note` is the sealed talk note. `quality` is the voice quality the talk is sent at: the server refuses a quality above the highest that it or the channel's rules allow, at any packet length, and holds the talk's sound to what that quality sends. `admin` is a staff signature that takes the floor. `owner` is the hash of the token that deletes the recording. Answer: `talk_granted`, `busy` or `listen_only`. |
| `set_policy` | `edit`, `room`, `policy` | New signed rules. The room gets `channel_changed`. Rules that are not newer are answered with `rules_outdated`. |
| `set_admins` | `edit`, `room`, `roster`, `policy` | The next signed staff list, with the rules signed again under it. The room gets `channel_changed`. |
| `close_channel` | `room`, `request` (signed `OwnerChange`) | The remaining local Owner confirms deletion at the current head. The room gets `closed`. |
| `kick` | `room`, `action` | A `SignedChannelAction` of kind `kick`. The account’s connections get `kicked`. The host proposes Removes for the admissions covered at the action’s epoch. |
| `talk_cancel` | `press` | Withdraws this unanswered request. |
| `talk_end` | `stream`, `tail` | Returns this grant. As for `echo_end`, use `"empty"`, `{"final_seq":42}` for the last number sent (inclusive), or `"cut"` to stop immediately. |
| `seen` | `room`, `item` (`epoch`, `data` bytes) | A read receipt, in a contact conversation only: how far this account read and heard it, sealed as a history item, at most 1024 bytes (`MAX_SEEN_ITEM`). The room's other connections get `seen`, and the server keeps the newest per room and account in place of the one before. Refused in a channel. |
| `seen_get` | `room` | The read receipts kept for the room, each as `seen`: the newest of each account but this one. |
| `nudge` | `room`, `data` (bytes), optional `admin` (bytes) | A sealed nudge, not stored. In a channel only its staff send one, with the signature `admin`. The others get `nudged`. |
| `message` | `room`, `data` (bytes), `item` (a `HistoryItem`), optional `owner` (bytes) | A sealed text message: `data` is the MLS message, which everyone in the room, the sender included, gets as `message`; `item` is the same note as a history item, which is what the server stores. One sealed in an epoch the group has left is turned away with an `error` for its room, `request` `message` and the words of `MESSAGE_EPOCH_LEFT`; every refusal of a `message` is one, one for each, in the order they came. |
| `history_bundle` | `room`, `due`, `leaf`, `part`, `parts`, `data` (bytes) | The keys of history for a joiner, as due `due` asked, sealed to the key it made for the hand-off, for its place `leaf`: part `part` of `parts`, each at most 256 KiB, at most 128 parts, the newest epochs first. Only the connection asked may send it. The server keeps the first whole set for 7 days and gives it to the joiner's account as `history_bundle`. |
| `history_key` | `room`, `key` (a `SignedHandoffKey`) | The key this device made to be handed history in the room, right after its join, or when it first opens a room its account is in. The server keeps it 7 days, and sends the `history` due once it has it. |
| `history_bundle_bad` | `room`, `due` | The bundle of due `due` holds a key that opens nothing of its epoch. The device may send a new `history_key`, once, and the server asks another device. |
| `history` | `room`, `after`, `limit` | Stored text messages after number `after`, oldest first, at most `limit` and at most 200. Answer: `history`. |
| `missed` | `room`, `after` | Stored voice messages after number `after`. Answer: `missed`. |
| `fetch_turn` | `room`, `seq` | Downloads one stored voice message. Answer: `turn`. |
| `remove` | `room`, `seq`, optional `admin` (bytes), optional `token` (bytes) | Deletes a stored item: its sender with `token`, or a channel's staff with `admin`. The room gets `removed`. |
| `set_retention` | `room`, `retention` | How much of a contact conversation's history to keep. The room gets `retention_changed`. |
| `watch` | `room`, `watch`, `endpoint`, `p256dh`, `auth` | A push watch on the room under the random name `watch`. |
| `unwatch` | `room`, `watch` | Ends it. |

## Room events

`RoomEvent`, inside `{"type":"room","event":{...}}`, tagged with
`type`.

| `type` | Fields | Meaning |
|--------|--------|---------|
| `ready` | `challenge` (bytes) | Sent once after login. The device signs `challenge` to open rooms. |
| `directory_entry` | `name`, optional `identity`, `devices`, optional `device_list`, optional `profile` (bytes), `bot`, `server_keys`, optional `log`, optional `problem` | Answer to `directory`. Check the `LogProof` against the published keys. An absent identity grants no removal authority. The profile stays sealed. |
| `log_entries` | `head`, `from`, `entries` (each bytes: an entry's JSON as logged), optional `frontier` | Answer to `log_entries`: the server's newest `TreeHead`, and its entries from `from`, or its `Frontier` (`size`, `hashes`). |
| `log_consistency` | `domain`, `sizes`, optional `head`, `proofs`, optional `problem` | Answer to `log_consistency`: `domain`'s newest head and a consistency proof from each size to it, in order; empty for a size bigger than the log. For a server that could not be asked, `problem`. |
| `channel` | `query`, optional `name`, `created`, `invite_only`, `local`, optional `problem` | Answer to `channel_find` and `channel_create`. `query` is what was asked. There is no `name` when there is no such channel. `local` marks a channel that lives on the server only. |
| `channel_list` | optional `domain`, `channels`, `more`, optional `problem` | Each channel is a `ListedChannel`. `more` says the server has more than fit. |
| `channel_listed` | `room`, optional `listing` | `listing` is a `Listing`. There is none once the channel is off the list. |
| `asked` | `name`, optional `result`, optional `problem` | Answer to `ask_to_join`. `result` is an `AskResult`. |
| `join_requests` | `room`, `waiting` | Each is a `JoinRequest`. |
| `delivered` | `to` | The note was left. |
| `opened` | `room`, `sub`, `exists`, `others`, `talk_limit`, `quality`, `packet_ms`, optional `channel`, `retention`, `last`, optional `ticket`, optional `accept` | The room is open. `sub` is this connection's number in it and `others` the other connections' numbers. `exists` says whether it has a group. `talk_limit` is the talk time limit in seconds. `quality` is the highest voice quality the hosting server allows. `packet_ms` is the shortest voice packets the hosting server allows, in ms: 10, 20 or 40. `channel` holds a channel's staff lists and rules (`ChannelState`). `retention` is how much of the room's history is kept. `last` is the newest stored item's number, 0 for none. `ticket` (`TicketRecord`) and `accept` (`JoinAccept`) are for an account that joined with a join ticket. |
| `limits` | `room`, `talk_limit`, `quality`, `packet_ms` | The hosting server changed what it allows in the room: the talk time limit, the highest voice quality, or `packet_ms`, the shortest voice packets the hosting server allows, in ms: 10, 20 or 40. |
| `channel_changed` | `edit` for a submitted change, `room`, `state`, `talk_limit` | The channel's staff or rules changed. `state` is a `ChannelState`. |
| `rules_outdated` | `edit`, `room`, `state`, `talk_limit` | Rules that this connection sent were not newer than the channel's. `state` is what the channel has now. |
| `banned` | `room`, optional `state` (a `ChannelState`) | The rules do not allow this account. Sent in place of `opened`, with the channel's signed `state` so the device can check the ban itself, or when new rules rule it out, after the `channel_changed` that carries them. |
| `restricted` | `room`, `server` | See [restrictions](protocol.md#warnings-suspensions-and-restrictions). |
| `channel_suspended` | `room`, `server` | The staff of `server` suspended the channel. |
| `channel_full` | `room`, `members`, `from_server` | The channel has as many members as it may have. With `from_server`, the asker's server has its share of them. |
| `ticket_refused` | `room`, `why` | `why` is a `TicketRefusal`. |
| `ticket_created` | `room`, `id`, `hash` (bytes) | Answer to `create_ticket`. |
| `tickets` | `room`, `tickets` | Each is a `TicketInfo`. |
| `tickets_revoked` | `room`, `count` | How many tickets were revoked. |
| `passes` | `room`, `guests`, `listeners` | Each guest is a `GuestInfo`. Each Listener is what the account signed to join (`JoinAccept`). |
| `listen_only` | `room`, `press` for a floor request | This account is a Listener here: its request for the floor, its message or its nudge was refused. |
| `due` | `room`, `id`, `carry`, `due` | A change to the room's group is due. `id` numbers it in the room. With `carry` this device is asked to carry it out. `due` is a `Due`. |
| `guest_ended` | `room` | This account's guest pass ended. |
| `kicked` | `room` | The channel's staff put this connection out of the room. |
| `joined` | `room`, `sub` | Another connection opened the room. |
| `left` | `room`, `sub` | Another connection left the room. |
| `closed` | `room` | The room was deleted, or does not exist any more. |
| `group` | optional `hub`, `answer` | The receiving home supplies the authenticated remote host. Check it against the expected host. The answer's `event` selects the payload. Check the signed position before joining. Use `snapshot` and `part` for bounded downloads, `commit` for live changes and replay, and `status` for a specific attempt. A receipt applies only to that submission. |
| `posted` | `room`, `from`, `data` (bytes) | A note that connection `from` posted. |
| `talk_granted` | `press`, `room`, `stream` | This connection holds the floor. |
| `busy` | `press`, `room`, `note` (bytes) | The floor is taken. `note` is the talker's sealed talk note. |
| `talk_started` | `room`, `stream`, `from`, `note` (bytes) | Connection `from` started talking. |
| `talk_ended` | `room`, `stream`, `tail`, optional `reason` | `tail` is `{"final_seq":42}` for the highest relayed frame number, `"empty"` for no frames or `"cut"` for an immediate stop. Only a cut may have a reason. |
| `seen` | `room`, `at`, `item` (`epoch`, `data` bytes) | A read receipt as sent, or as kept, with when the server took it. |
| `nudged` | `room`, `from`, `data` (bytes) | Connection `from` nudged the room. |
| `message` | `room`, `seq`, `at`, `data` (bytes), optional `kept` (bytes) | A text message, live: `data` is the MLS message. `seq` is 0 when it is not stored. `kept` is the hash of the history item stored for it (`keys::item_hash`), by which a channel's staff name it to delete it on another server. |
| `history` | `room`, `messages`, `more` | Answer to `history`. Each message is a `StoredMessage`. |
| `history_bundle` | `room`, `due`, `part`, `parts`, `data` (bytes) | A part of the keys of history a member's device sealed for this device. Sent to the account's connections in the room once the whole set is in, or when one opens the room, within 7 days. It is given once: a device whose key it is not ignores it. |
| `missed` | `room`, `turns`, `more` | Answer to `missed`. Each voice message is a `TurnInfo`. |
| `turn` | `room`, `seq`, `at`, `epoch`, `note` (bytes), `from`, `frames` (a list of bytes), `more` | Answer to `fetch_turn`: a stored voice message, in one or more parts sent one after another. Its frames take at most 768 KiB as sent, in base64. `from` is the number of the part's first frame, from 0, and `more` says another part follows. It is sent on the stream, never as datagrams. |
| `turn_stored` | `room`, `turn` | A voice message was stored. `turn` is a `TurnInfo`. |
| `moved` | `room`, `new_room`, `version`, `signature` (bytes), `epoch`, `data` (bytes) | The channel moved. `data` is the sealed `MoveNote`. Sent to the room, and after `opened` to whoever opens the old room later. |
| `private_channel` | `room` | Answer to `private_channel_create`. |
| `channel_open` | `room` | Other servers can reach the channel. |
| `welcome` | `room`, `epoch`, `data` (bytes) | A sealed copy of the channel's welcome message. |
| `removed` | `room`, `seq` | A stored item was deleted from the server. |
| `retention_changed` | `room`, `retention` | How much of the room's history is kept changed. |
| `unreachable` | `room`, `hub`, `problem` | See [Federation](federation.md#opening). |
| `reachable` | `room` | The hosting server answers again. |
| `gap` | `room`, `hub`, `from`, `to` | See [Federation](federation.md#deliveries). |
| `error` | `message`, optional `room`, optional `request`, `press` for `talk_start` only, `edit` for channel edits only | A refused room request. With `edit_unknown` the outcome is uncertain. `request` is the `type` of the request, such as `move_channel`. |

## Admin requests

`AdminRequest`: `{"type":"admin","action":...}`. The server refuses a
request from an account whose role is below the one in the table.
[The wire protocol](protocol.md#message-families) says more about
each.

| `action` | Fields | Least role | What it does |
|----------|--------|------------|--------------|
| `state` | none | Moderator | Answer: `admin_state`. |
| `set_settings` | `change` | Owner | Changes the server's settings. `change` is a `SettingsChange`. |
| `set_role` | `name`, optional `role` | Owner | Makes an account a Moderator or an Admin, or takes its role away. |
| `approve`, `reject` | `name` | Admin | Lets a waiting sign-up in, or turns it away. |
| `approve_bot`, `reject_bot` | `name` | Admin | Marks an account as a bot, or does not. |
| `disable`, `enable` | `name` | Admin | Stops an account from logging in, or lets it log in again. |
| `announce` | `text` | Admin | Sends an `announcement` to everyone. |
| `set_motd` | optional `motd` | Admin | Sets the message of the day, or clears it. |
| `plan_restart` | `seconds`, optional `reason` | Owner | Plans a restart. |
| `cancel_restart` | none | Owner | Calls it off. |
| `public_channels` | none | Moderator | Returns hosted public channels only. |
| `case_detail` | `id` | Moderator | Opens one authorized report. |
| `public_channel_action` | `reference`, `revision`, `operation`, `change` | Moderator | Checks the current public reference and the action's role. |
| `report_channel_action` | `id`, `revision`, `operation`, `change` | Moderator | Rechecks access to the case and the action. No room id. |
| `block_name`, `unblock_name` | `deletion` or `block`, `operation` | Admin | Requires the public deletion receipt or the particular block. |
| `review_closure` | `name`, `operation` | Admin | Returns a private `closure_review` to this login. |
| `final_closure` | `name`, `operation`, `subject`, `confirmed` | Admin | Closes the exact reviewed account. |
| `resolve_report` | `id`, `outcome` | Moderator | `outcome` is a `ReportOutcome`. |
| `delete_report`, `forward_report` | `id` | Moderator | Deletes a report, or passes it on to another server. |
| `warn` | `name`, `text`, optional `report` | Moderator | Sends the account a `warning`. |
| `suspend` | `name`, `seconds`, `reason`, optional `report` | Admin | Suspends the account. |
| `unsuspend` | `name` | Admin | Ends a suspension. |
| `restrict` | `name`, `reason`, optional `report` | Moderator | Keeps the account out of public channels. |
| `unrestrict` | `name` | Moderator | Lets it in again. |
| `set_local_account` | `name`, `local` | Admin | Makes an account local to the server, or lets it reach other servers. |
| `pair_ticket` | `hash` (bytes), optional `expires_in` | Owner | Answer: `pair_ticket_created`. |
| `set_private_channels` | `name`, optional `most` | Admin | One account's number of invite-only channels. |
| `set_channel_members` | `reference`, `revision`, `operation`, optional `most` | Admin | Sets a public channel's membership limit. |

## Security requests

`SecurityRequest`: the `request` of `security`, tagged with `action`.

| `action` | Fields | Meaning |
|----------|--------|---------|
| `status` | none | Answer: `status`. |
| `totp_start` | none | Starts turning on an authenticator app. Answer: `totp_setup`. |
| `totp_confirm` | `code` | Turns it on with a code that it shows. Answer: `backup_codes` if the account had none, then `status`. |
| `totp_off` | `code` | Turns it off, with a code from it or a backup code. |
| `new_backup_codes` | `code` | Answer: `backup_codes`. |
| `remove_passkey` | `id` | Removes the passkey with that `id`. |
| `approve_browser` | `code` | Lets in the browser that shows `code`. Answer: `browser_approved`. |

## Security events

`SecurityEvent`: the `event` of `security`, tagged with `kind`.

| `kind` | Fields | Meaning |
|--------|--------|---------|
| `status` | `status` | A `SecurityStatus`. |
| `totp_setup` | `secret`, `uri` | The secret as base32 text, and the `otpauth://` link. |
| `backup_codes` | `codes` | Shown once. |
| `browser_approved` | none | The browser is let in. |

## Server invitations

`InviteRequest`: the `request` of `invite`, tagged with `action`.

| `action` | Fields | Meaning |
|----------|--------|---------|
| `create` | optional `uses`, optional `days` | One use unless `uses` says more, which only an Admin may ask for. `days` is how long it lasts. Answer: `invite_created`. |
| `list` | none | Answer: `invites`. |
| `revoke` | `id` | Answer: `invites`. |

## Contact tickets

`ContactTicketRequest`: the `request` of `contact_tickets`, tagged with
`do`. See [contact links](protocol.md#contact-links).

| `do` | Fields | Meaning |
|------|--------|---------|
| `create` | `hash` (bytes), optional `label`, optional `expires_in`, optional `uses` | Keeps a ticket with that hash. |
| `list` | none | The tickets that still let someone send a request. |
| `revoke` | optional `id` | Revokes that ticket, or every ticket. |
| `use` | `ticket`, `from` | Asks whether the ticket holds for a contact request from the address `from`. |

`ContactTicketAnswer`: the `answer` of `contact_tickets`, tagged with
`did`.

| `did` | Fields | Meaning |
|-------|--------|---------|
| `created` | `id`, `hash` (bytes) | The ticket is kept. |
| `list` | `tickets` | Each is a `TicketInfo`. |
| `revoked` | `count` | How many tickets were revoked. |
| `checked` | `from`, optional `refused` | The ticket holds, unless `refused` (a `TicketRefusal`) says why not. |

## Reports

See [reports](protocol.md#reports) for what each field means.

| Type | Where | Fields |
|------|-------|--------|
| `NewReport` | `report` in the request `report` | `id`, `about`, `category`, `note`, `items`, optional `room`, optional `hub`, `forward`, `forward_with_name`, `forward_note`. |
| `ReportedItem` | `items` | Optional `seq`, `from`, `at`, `kind` and that kind's fields. |
| `SentReport` | `reports` in `sent_reports` | `id`, `about`, `category`, `at`, `state`. |
| `Report` | `reports` in `admin_state` | `id`, `from`, `about`, `category`, `note`, `items`, optional `room`, optional `channel`, `at`, `state`, optional `outcome`, `forward`, `forward_with_name`, `forward_note`, optional `hub`, optional `forwarded_by`, optional `passed_to`. `forwarded_by` is the server that passed the report on to this one, and `passed_to` the server that this one passed it on to. |
| `ChannelReport` | Sealed to the inbox key of each of a channel's staff | `kind` (always `channel_report`), `id`, `room`, `about`, `category`, `note`, `items`, optional `from`, `at`. |

`ReportAbout`, tagged with `kind`:

| `kind` | Fields | Meaning |
|--------|--------|---------|
| `person` | `address` | A person. |
| `channel` | `address` | A public channel, as `#Name@domain`. |
| `private_channel` | `room` | An invite-only channel. |

`ReportedKind`, tagged with `kind`, inside each item:

| `kind` | Fields | Meaning |
|--------|--------|---------|
| `text` | `text` | A text message. |
| `voice` | `millis`, optional `audio` (bytes), `kept_audio` | A voice message: its length, and its recording if the reporter included it. `kept_audio` is how many bytes of recording the server keeps, where `audio` is left out. |
| `welcome` | `text` | A channel's welcome message. |

## Objects

| Type | Where | Fields |
|------|-------|--------|
| `IdentityInfo` | `identity` | `identity_key`, `inbox_key`, `signature`, all bytes. The identity key signs the inbox key. |
| `DeviceCert` | `cert`, `device` in `set_identity`, and each of `devices` | `address`, `device`, `key` (bytes), `signature` (bytes). |
| `SignedDeviceList` | `device_list`, and `list` in `set_device_list` | `list` (bytes: the JSON as signed), `signature` (bytes). |
| `DeviceList` | The JSON inside a signed device list | `address`, `version`, `devices`. At most 64 devices and 16 KiB. |
| `DeviceEntry` | Each of `devices` in a `DeviceList` | `device`, `key` (bytes). |
| `DeviceInfo` | Each of `devices` in `device_list` | `id`, `name`, `created_at`, optional `last_seen`, `this_device`, optional `key_device`: the device's encryption device id, as on the signed device list, once it has one. The apps name a new device on that list by it; it is the server's word, so only a label. |
| `InboxItem` | Each of `items` in `inbox` | `id`, `data` (bytes). |
| `Retention` | `history`, `keep`, `retention` | `text_days`, `text_count`, `voice_hours`, `voice_count`. Zero keeps none. |
| `ChannelState` | `channel` in `opened`, and `state` | `rosters`: the signed staff lists, oldest first, at most the newest 128. Optional `policy`: the signed rules. |
| `SignedRoster` | `roster`, and each of `rosters` | `roster` (bytes: the JSON as signed), `by` (bytes: the signer's identity key), `signature` (bytes). |
| `Roster` | The JSON inside a signed staff list | `origin` (the id of the room the channel was made in), `index` (from 1), `prev` (bytes: the hash of the list before) and `admins`. |
| `Admin` | Each of `admins` in a `Roster` | `address`, `key` (bytes), `level`. |
| `SignedPolicy` | `rules`, `policy` | `policy` (bytes: the JSON as signed), `by` (bytes), `signature` (bytes). |
| `Policy` | The JSON inside signed rules | `room`, `version`, `roster`, `talk_limit`, `banned`, `servers`, optional `local_to`, optional `history`, optional `welcome` (bytes), optional `quality`, `private`, `no_reports`, `no_member_invites`, `no_join_requests`, `listeners`, `kept`, optional `history_for_newcomers` (`none`, `hour`, `day`, `week` or `all`) and `guest_history`. `roster` is the number of the staff list the rules were signed under. `welcome` is the hash of the welcome message. At most 64 KiB. |
| `QualityRange` | `quality` in a `Policy` | `lowest`, `highest`. |
| `Listed` | Each of `kept` in a `Policy`, at most 200 | `address`, `since`. |
| `TicketRecord` | `ticket` in `opened`, and `record` | `hash` (bytes), `key` (bytes), optional `label`, optional `expires_in`, optional `uses`, optional `guest`, `listener`, `by`, `made`, `signature` (bytes). `key` is the public half of the ticket's key. `by` is the maker's address. |
| `JoinAccept` | `accept`, and each of `accepted` and of `listeners` in `passes` | `address`, `ticket` (bytes: the ticket's hash), `seconds`, `listener`, `at`, `signature` (bytes), `proof` (bytes). `signature` is by the account's identity key and `proof` by the ticket's key. |
| `JoinNote` | The authenticated data of a change that brings a device into a group | Optional `ticket`, optional `accept`. |
| `TicketInfo` | Each of `tickets` | `id`, `by`, optional `label`, `created_at`, optional `expires_at`, optional `uses_left`, `used`, optional `guest`, `listener`. |
| `GuestInfo` | Each of `guests` in `passes` | `address`, `until`, `accept`. |
| `MoveNote` | Sealed, in `data` of `move_channel` and `moved` | `key` (bytes: the new room's key), optional `pass`. |
| `MovePass` | `pass` in a `MoveNote` | `ticket` (the ticket itself, base64url), `record`. |
| `WelcomeNote` | Sealed, in `data` of `set_welcome` and `welcome` | `text`, `nonce` (bytes). |
| `JoinDeclined` | Sealed to the asker's inbox key | `kind` (always `join_declined`), `hub`, `channel`, `token`. |
| `ListedChannel` | Each of `channels` in `channel_list` | `name`, optional `description`, `invite_only`, `requests`, `local`. |
| `Listing` | `listing` in `channel_listed` | `name`, optional `description`. |
| `JoinRequest` | Each of `waiting` in `join_requests` | `from`, `at`, `token`. |
| `RoomCommit` | `record` in the group answer `commit` | `commit` identifies the accepted change and its objects. `replay` identifies the evidence manifest. `sequence` orders the change. Verify the accompanying signed `head` and fetch the complete evidence before applying it. |
| `Due` | `due` in `due` | `rules`, `refresh` or `history` (`address`, `device`, `epoch`, `key`, `keep`). Rules and refresh are bare strings. |
| `DueRefusal` | `reason` in `due_refused` | `bad_backing`, `not_in_group`, `too_old` or `not_yet`. |
| `SignedChannelAction` | `action` in `kick`, `keep_guest` and `clear_listener` | `action` (a `ChannelAction`), `by` (the signer’s identity key), `signature` (bytes). At most 2 KiB. |
| `ChannelAction` | `action` in a `SignedChannelAction` | `room`, `group` (bytes: the group's id, at most 64), `epoch`, `account`, `kind` (`kick`, `keep_guest` or `clear_listener`), `at`. Signed under the label `channel action`. |
| `Departure` | `departure` in the group `leave` request | `place` (the exact `Admission`), `at`. The device signs under the label `leave admission`. |
| `TreeHead` | `head` in a `LogProof`, `log_entries`, `log_consistency` and `KeyLogAnswer` | `domain`, `size`, `root` (bytes, 32), `at`, `key` (the id of the server key that signed it), `signature` (bytes). Signed under the label `tree head`. |
| `LogProof` | `log` in `directory_entry` and `RemoteAccount` | `head` (a `TreeHead`), `tag` (bytes, 32), `vrf_proof` (bytes, 80), `identity` (an `Inclusion`), optional `devices` (an `Inclusion`), optional `consistency` (a list of hashes), optional `start` (an `Inclusion` of the log's first entry). |
| `Inclusion` | in a `LogProof` | `index`, `entry` (bytes: the entry's JSON as logged), `path` (a list of hashes). |
| `AccountStanding` | Signed home server record | `issuer`, `account`, `sequence`, `event`, `standing`. Only a final closure covering the exact account lifetime can authorize a removal. |
| `Backing` | Authenticated removal batch | `batch`, `targets`, `evidence`. Each target names the OpenMLS proposal reference, occupied place, cause and overlaps. Evidence binds each id to its signed source. |
| `ServerKey` | Each of `server_keys` in `welcome` | `id`, `key` (bytes), `generation`, `since`, `expires`. |
| `StoredMessage` | Each of `messages` in `history` | `seq`, `at`, `epoch`, `data` (bytes): the history item, sealed in `epoch`. |
| `SignedHandoffKey` | `key` in `history_key` and in a `history` due | `room`, `group` (bytes), `epoch`, `address`, `device`, `key` (bytes, an X25519 public key), `at`, `signature` (bytes): signed by the device key, label `history hand-off key`. |
| `HistoryItem` | `item` in `message` | `epoch`, `data` (bytes): the note, sealed with the epoch's text history key, at most 16 KiB. |
| `TurnInfo` | Each of `turns` in `missed`, and `turn` in `turn_stored` | `seq`, `at`, `millis`, `size`, `epoch`, `note` (bytes). `millis` is how long the voice message is and `size` how many bytes. |
| `ChannelPool` | `public` and `private` in `channel_limits` | `allowed`, `used`, `most`. A `most` of 0 is no limit. |
| `ServerSettings` | `settings` in `admin_state` | Optional `name`, optional `description`, optional `accent`, optional `accent_dark`, `signups`, `talk_seconds`, `voice_quality`, `voice_packet_ms`, `history`, `invites`, `announcement_days`, `channels`, `refresh_hours`, `idle_days`. `talk_seconds` is the talk time limit, from 1 to 600. `voice_packet_ms` is the shortest voice packets the server allows, in ms: 10, 20 or 40. `history` is a `Retention`. |
| `InviteRules` | `invites` in the settings | `members`: every account may invite. `days`: how long an invitation lasts. `per_member`: how many one member may have waiting. |
| `ChannelRules` | `channels` in the settings | `public` sets who may list a private channel and `private` who may create one. Public creation requires a server Admin or Owner. `private_per_account`, `private_members`, `public_members`: 0 is no limit. `auto_join`: at most 20 names. |
| `SettingsChange` | `change` in `set_settings` | Each optional: `name`, `description`, `accent`, `accent_dark`, `signups`, `talk_seconds`, `voice_quality`, `voice_packet_ms`, `text_days`, `text_count`, `voice_hours`, `voice_count`, `members_invite`, `invite_days`, `invites_per_member`, `announcement_days`, `refresh_hours`, `idle_days`, `public_channels`, `private_channels`, `private_channels_per_account`, `private_members_per_channel`, `public_members_per_channel`, `auto_join`. What is left out stays. An empty `name`, `description`, `accent` or `accent_dark` takes it away. |
| `AccountInfo` | Each of `accounts` in `admin_state` | `name`, optional `role`, `disabled`, `bot`, optional `suspended_until`, `restricted`, `local`, `local_locked`. |
| `PendingSignup` | Each of `pending` in `admin_state` | `name`, `note`, `requested_at`. |
| `PendingBot` | Each of `bots` in `admin_state` | `name`, `about`, `requested_at`. |
| `ServerChannel` | Each of `channels` in `server_channels` | `room`, optional `name`, `created_at`, `owners`, `members`, optional `members_most`, `online`, `removed`, `suspended`. `removed` lists the accounts the server keeps out of the channel. |
| `InviteInfo` | `invite`, and each of `invites` | `id`, `uses_left`, `used`, `created_at`, `expires_at`, optional `by`. |
| `SecurityStatus` | `status` in the security event `status` | `totp`, `passkeys`, `backup_codes_left`. |
| `PasskeyInfo` | Each of `passkeys` | `id`, `name`, `created_at`, optional `last_used_at`. |

## Values

| Type | Where | Values |
|------|-------|--------|
| `Reach` | `reach` | `local`, `federated`. |
| `SignupMode` | `signups` | `closed`, `approval`, `open`. |
| `ServerRole` | `role` | `moderator`, `admin`, `owner`. |
| `Level` | `level` in a staff list | `moderator`, `admin`, `owner`. |
| `ChannelMakers` | `public`, `private`, `public_channels`, `private_channels` | `everyone`, `staff` (the server's Moderators, Admins and Owners), `admins` (its Admins and Owners), `nobody`. |
| `VoiceQuality` | `quality`, `voice_quality`, `lowest`, `highest` | `minimal`, `ultra_low`, `very_low`, `low`, `medium`, `standard`, `high`, `uhq`. Where a person types a quality, the second and third are written `ultra-low` and `very-low`. |
| `PacketLength` | `packet_ms`, `voice_packet_ms` | The number 10, 20 or 40. |
| `LookupProblem` | `problem` | `not_federating`, `refused`, `unreachable`, `local_account`. |
| `AskResult` | `result` | `sent`, `waiting`, `not_listed`, `closed`, `member`, `too_many`. |
| `TicketRefusal` | `why`, `refused` | `needed`, `unknown`, `expired`, `used_up`, `terms`. |
| `ReportCategory` | `category` | `spam`, `harassment`, `hate`, `sexual`, `impersonation`, `illegal`, `other`. |
| `ReportState` | `state` of a report | `open`, `resolved`, `withdrawn`. |
| `ReportOutcome` | `outcome` | `acted`, `no_action`, `false`. |
| `BlockTarget` | `who` in `block` | An object with one field: `person` with an address, or `domain` with a domain. |

`PushEvent` is the push payload, encrypted for the device (RFC 8291)
and tagged with `type`:

| `type` | Fields | Meaning |
|--------|--------|---------|
| `talk` | `room` | Someone talks in a room that the device watches. |
| `inbox` | none | The account's inbox has a new note. |

## Between servers

The bodies and answers of the requests in
[Federation](federation.md#requests).

| Type | Fields |
|------|--------|
| `FederationInfo` | The discovery document's `federation` object: `endpoint`, `keys`, `revoked`, optional `quic`, optional `contact`, `max_frame`. |
| `ServerKey` | Each of `keys`: `id`, `key` (bytes), `expires`. |
| `RevokedKey` | Each of `revoked`: `id`, `at`. |
| `FederationQuic` | `quic`: `port`, optional `host`, optional `cert_sha256`. |
| `Ping` | `nonce`: random bytes. |
| `Pong` | `domain`: the answering server's domain. `server`: its software's name and version. `nonce`: the ping's. `key`: the id of the key the ping was signed with. |
| `PairRequest` | `ticket`: the pairing ticket's 16 bytes. `nonce`: random bytes. |
| `PairAnswer` | `domain`: the answering server's domain. `peer`: the sender's domain. `nonce`: the request's. |
| `DirectoryQuery` | `names`: account names on the receiver, without the domain, at most 32. `log_size`, optional: the size of the receiver's key log the device that asked kept. |
| `DirectoryAnswer` | `entries`: one `RemoteAccount` for each name, in the order asked. |
| `RemoteAccount` | `name`, and for an account that exists `identity`, `devices`, optional `device_list`, optional `profile` (bytes: the sealed profile), `bot` and optional `log` (a `LogProof`, with the log's first entry). |
| `KeyLogQuery` | `sizes`: one or two sizes of the receiver's key log. |
| `KeyLogAnswer` | `head`: the log's newest `TreeHead`. `proofs`: a consistency proof (a list of hashes) from each size to it, in order; empty for a size bigger than the log. |
| `ChannelQuery` | `name`: the channel's name, without the domain. |
| `ChannelAnswer` | `name`: the name as the channel spells it, left out when there is no such channel. `invite_only`: the name is a listed invite-only channel's. |
| `ChannelListQuery` | No fields. |
| `ChannelListAnswer` | `channels`: each a `ListedChannel`. `more`. |
| `AskQuery` | `from`: the asker's address. `name`: the channel's name, without the domain. `token`: the asker's token for the request. |
| `AskAnswer` | `result`: an `AskResult`. |
| `Note` | `to`: the account's name, without the domain. `from`: the sender's address. `data` (bytes): the sealed note. |
| `ForwardedReport` | `id`, `about`, optional `from`, optional `room`, optional `channel`, `category`, optional `note`, `items`, `at`. |
| `WithdrawnReport` | `id`. |
| `QuicTicket` | `ticket`: 32 random bytes. |
| `Wake` | `room`. |
| `Deliveries` | `deliveries`: each a `Delivery`. |
| `Delivery` | `id`, `room`, `at`, `item`. |
| `DeliveriesAnswer` | `through`: the highest `id` the follower has. |
| `Refusal` | `reason`. |

`LinkFrame`: a message on the live link, tagged with `type`.

| `type` | Fields | Meaning |
|--------|--------|---------|
| `conn` | `conn`, `account`, `challenge` (bytes), `hidden` | One device's connection, before its first request. |
| `request` | `conn`, `request` | A room request from that device. |
| `gone` | `conn` | The connection closed, or has no room open at the hub. |
| `events` | `to`, `event` | A room event for each of the connections in `to`. |
| `deliver` | `deliveries` | As the request `/deliver`. |
| `delivered` | `through` | As the answer to `/deliver`. |
| `wake` | `room` | As the request `/wake`. |

`DeliveryItem`: the `item` of a `Delivery`, tagged with `type`.

| `type` | Fields | Meaning |
|--------|--------|---------|
| `message` | `seq`, `data` (bytes) | A sealed text message. |
| `removed` | `seq` | A stored item was deleted. |
| `retention` | `retention` | How much of the room's history is kept. |
| `closed` | none | The room was closed for good. |
| `moved` | none | The channel moved to another room. |
| `gap` | `from`, `to` | What happened between these times was dropped from the queue. |
| `turn` | `seq`, `epoch`, `millis`, `note` (bytes), `from`, `frames` (a list of bytes), `more` | A stored voice message, in one or more parts, one delivery after another. Its frames take at most 768 KiB as sent, in base64. `from` is the number of the part's first frame, and `more` says another part follows. The follower keeps the voice message once it has every part. |

## What the apps keep to themselves

No server reads these. They travel sealed, or stay on the account's
devices.

| Type | Where | Fields or values |
|------|-------|------------------|
| `Availability` | Sealed in presence notes | `available`, `away`, `busy`, `invisible`. |
| `Status` | In the vault. The availability also goes in sealed presence notes, and the message in the sealed profile | `availability`, `message`. |
| `Target` | Whom a talk is for, inside the app | `kind`, which is `channel` or `contact`, and `name`. |
| `SortOrder` | A setting in the vault | `added`, `name`, `online_first`, `recent`. |
| `RosterPin` | The staff list that an account trusts for a channel, in the vault | `origin`, `index`, `hash` (bytes). |
| `ChannelInfo` | Inside an app: a channel in the account's list | `name`, `online`, `can_hear`, optional `level`, optional `most_quality`, `private`, `muted`, optional `read_aloud`, optional `volume`, optional `local_volume`, `voice_muted`, `pinned`, optional `local_pinned`, `unreachable`, `no_reports`, optional `listed`, `asking`, `no_join_requests`, `local`, optional `on`, optional `maker`, optional `maker_name`, optional `nickname`, `disconnected`, optional `guest_until`, `listener`. |
| `ContactInfo` | Inside an app: a contact in the account's list | `name`, `address`, optional `display_name`, `online`, `mutual`, `status`, `bot`, `verified`, `can_hear`, `strangers`, `muted`, optional `read_aloud`, optional `volume`, optional `local_volume`, `voice_muted`, `pinned`, optional `local_pinned`, `unreachable`, `local_account`. |

## Links

| Link | Written |
|------|---------|
| Public channel | `hermod://channel/DOMAIN/NAME` |
| Channel on one server only | `hermod://local-channel/DOMAIN/NAME` |
| Invite-only channel | `hermod://channel/DOMAIN/NAME#KEY.TICKET.PIN`. Before the fragment it may have `?by=ADDRESS`, `guest=SECONDS` and `listen=1`, joined with `&`. |
| Contact | `hermod://contact/DOMAIN/NAME#TICKET` |
| Server invitation | `hermod://invite?domain=DOMAIN&server=URL&code=CODE`. `server` is the WebSocket URL. It is there only when the discovery document of `DOMAIN` does not lead to the server. |
| One-time login | `hermod://login?address=ADDRESS&server=URL&token=TOKEN` |
| Pairing ticket | `hermod-pair:DOMAIN#TICKET` |

## Email

The client sends `email` with `protocol: 1` and a `request` tagged by
`action`. The server sends `email` with an `event` tagged by `event`.
Only these first actions may precede login on a protected connection.

| Action | Fields | Response |
|---|---|---|
| `policy` | None | `policy` with `policy` |
| `verify_signup` | `username`, `code` | `signup_verified` with `pending` |
| `resend_signup` | `username`, `email` | `signup_code` with `username` |
| `reset` | `username`, `email` | `reset_requested` for both matches and misses |
| `check_reset` | `username`, `code` | `reset_verified` with a short-lived `ticket` and `second` |
| `start_password` | `ticket`, optional `second`, OPAQUE `request` (bytes) | `password_challenge` with `step`, `response` (bytes) |
| `finish_password` | `step`, OPAQUE `record` (bytes) | `password_scheduled` with `applies_at` |

Only a signed-in first-party client can use the following actions.

| Action | Fields | Response |
|---|---|---|
| `status` | None | `status` with a verification date and outstanding operations |
| `change` | `email` | `change_code` |
| `verify_change` | `code` | `changed` with `verified_at` |
| `remove` | None | `changed` with no verification date |
| `stop` | `kind`, `id` | Updated status |
| `approve_reset` | `id` | Completes only that pending password change |
| `set` | `change` with the settings to change | Owner only. Updated policy |
| `test` | `email` | Owner only. `sent` or a problem |

A policy carries `ready`, `require`, `password_reset`, `wait_seconds`
(0 through 604800), `accounts_per_address`, `rules` and `version`.
Readiness and version are server-owned. The server sends changed rules
as `rules` with the text and version. A `notice` carries a `pending`
operation with `kind` (`reset` or `closure`), `id` and optional
`applies_at` in Unix seconds. A `status` contains `verified_at` and the
list of pending operations. Each pending sign-up includes `verified_at`
when known. A `problem` carries only a safe `message`.
