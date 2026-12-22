# Privacy design

Hermod is built so that the people running a server cannot hear what
is said or read what is kept for you. Audio, text, invitations, your
lists and your keys are end-to-end encrypted. The server does know who
has an account, which conversations they are in and when they talk.
This page says what the server keeps and sees, and why. [How Hermod
encrypts talk](encryption.md) covers the encryption itself.

The account home and hosts and members verifying an affected removal
can link the old and new identity keys to one lifetime. They see whether
the old key signed. The home sees the reviewed holdings. Other rooms
get only a commitment to that review. The public key log adds a signed
event digest under the account tag and a time. Keep the linkage out of
staff views, diagnostic logs and unrelated deliveries.

The home receives one signed continuation per retained channel.
An unfinished approval expires in ten minutes. Clear it on completion,
replacement or loss of the holding. Review pages add no new audience.

## Room device proofs

The existing opaque session id selects a room on the same connection.
It names no account or device by itself. Never log it.

The follower identifies the signed-in device and active account
lifetime to the host on their authenticated link. This can precede
the first room open, including a contact awaiting confirmation.
Do not publish the lifetime with ordinary directory answers.
Drop the login with that connection. A later login must prove its
device and room again.

Before leaving, a bound member can request counts and the status
of membership checks. Only an Owner in the group gets local
handover candidates. Staff have no access through their role.

The channel host can associate each guest device with its signed
pass. A relay seeing a removal can link its pass commitment to the
admission. The device seals the ticket, including its label, under
the private room key. No copy goes into a public channel. The host
retains working evidence until settlement or verified replacement.
The encrypted copy in a removal follows the commit replay limit.

The host and a server relaying a device proof can link a room to an
account incarnation, device certificate, membership signing key and
device list version. This applies to contact rooms too. Keep challenges
and login bindings only for the active session. Discard a challenge
after one answer or one minute, whichever comes first. Never log
these proofs or use their identifiers in staff tools. The proof
authorizes no access to message, voice or history keys.

## Ownership records

A host needs the signed grant, candidate, consent and account status
to check a change of ownership. Ownership is local. Peers do not receive
an ownership index or reserve accounts. Resolve private titles on the
member's device. Retain the
authority needed to verify the current roster. Keep signatures and
records out of diagnostic output.

A recipient sees the proposed signed staff roster with a handover.
A terminal notice is private to the account. It carries the channel
binding and final generation, without a name or disciplinary details.
Erase it on acknowledgment or after 30 days.

For remote delivery the recipient's home sees the same member
notice, its origin, account binding and expiry. The host drops
forwarding evidence on receipt or expiry. The home applies the
original deadline even after a retry. A contact ending carries the
other party's signed final standing and an invitation digest. Keep
that proof pending until delivery. It contains no message content.

### Forwarding a private case

Requesting a reference tells the host which bound device asked for
one. The reporter's home sees the opaque reference for the selected
destination. Neither service includes it in staff views or logs.
The host expires unused references with the membership evidence.

Only the verified host may receive an opaque case binding. Its service
can correlate that reference with its own admission record. Staff see
only the submitted evidence. The sender's name and note have separate
consent choices. Remove item numbers, bystander names and private
routing data from the reviewed copy. A receipt acknowledges storage
without disclosing whether an actionable channel was found.

## Channel moves

Each channel keeps its original kind. A public room key is derivable
from its name, home and reach. The host omits private tickets and
acceptances on public opens. Devices reject any nonempty join note
in a public room, even if its room seal verifies.

## Removal records

The host observes a renewal when a device commits a new path. A
signed inactivity observation discloses that admission's last renewal
time and the host's idle interval to the group. A member checks its
own record of the interval before acting.

The host learns which certified admissions are due, the reporter,
their signed reasons and timing. The batch and commit carry the proof
for members to audit later. Keep invitation labels and original join
notes under the room seal. Drop completed and superseded working copies
when accepting the change. Recheck unresolved holds at seven days and
regularly thereafter. A timeout never clears one.

## The hosting server’s key log

The server publishes one active Remove proposer per domain. The public
log shows key changes and their times. These entries carry no account
tag, channel, device, group or usage count.
During routine rotation the host retains the old Remove key until
the last group using it changes keys or ends. A retirement entry
reveals when that generation fell out of use. Emergency revocation
ends signing immediately. Neither key can decrypt content.

## Fresh groups

The host can tell which eligible reviewer requested proof of a
continuing admission. It already holds the signed ticket record and
acceptance. Keep the label inside the encrypted reply and limit
delivery to reviewers previously entitled to those facts. A later
joiner cannot use the restart to read earlier invitation labels.
No message history, invitation secret or room key accompanies it.

A private starter sends the host the new room's auth key on the
authenticated link. The server can check the id as it would on open.
The link can associate this attempt with the previous room. Staging
creates no subscription, follower or room. The auth key stays out of
shared restart headers and grants.

The host learns the identity of the starter, the covered admissions and
which eligible devices ask for evidence or private access. Each request
identifies its purpose. Keep the signed transition
receipt for the channel’s lifetime. Expire undelivered grants within
seven days. Discard the old server history on replacement. Local history
keeps its original generation and retention.

## Staff control references

Only the reauthenticated account holder gets the list of their own
assignments for deletion. Private titles come from the device.
Delete plan records on cancellation, account erasure or 30 days of
inactivity. For 30 days after erasure the home can answer a lost
reply from a hash and random request and receipt ids. It needs no
account name, channel, signature or login token for that lookup.

Keep one independent reference for each suspension in an authorized view.
A private case shows only the holds it can lift. Never send a private id
or title with a staff action or audit record. A name-block receipt can
only follow deletion of a hosted public channel.

## Control traffic on a relay

A follower sees the room control traffic it forwards and its timing.
It keeps no public group, roster or replay archive for those rooms.
Delete pending forwarding evidence on a verified durable receipt.
The account's home keeps the account lifetime, public identity key
and host for later list changes and final events. This route contains
no room or contact identifier. A final event replaces the route.
A private login check never populates the shared directory cache.
Keep session challenges transient and signed control bodies out of logs.

## Starting material at the host

The hosting server and forwarding server can see the starting epoch’s
public joining key during creation, including an interrupted
start. No joins or content use that epoch. Drop the clear import material
on completion or staging expiry and keep only the sealed successor
GroupInfo for subsequent joins.

## Returning devices

A returning device that still occupies a place reuses its exact
membership signing key. This links its old and new admissions in
the public tree. The invitation note and the successor GroupInfo
remain room-sealed.

## Local removal disputes

The device keeps unresolved evidence in its protected store, including
the signed handshake, the acting member and the proposing server.
These records stay local until judged or the room is erased. Overflow
sets an explicit audit gap.

## Reviewing a restart

An entitled prior member may still need the last few changes to
verify a successor or a restart. The host seals only those handshake
records to a recipient derived from the previous room key and final
head. It keeps receipt-specific fingerprints of eligible prior accounts
and their earliest covered epoch while the records remain. The host can
see who requests which change. A follower sees requests, timing and
sizes. A fresh device key protects each answer even in a public room,
where anyone knowing the name can derive the room key.

Keep at most 64 changes across both generations and no record
older than 30 days from its original acceptance. Earlier erasure
can leave a gap. Delete the records on channel deletion or another
change of group. No voice, text, receipts for messages, attachments,
history keys, clear joining exports or extra invitation records
enter this store.

When an account closes while suspended, its private channel decisions
identify the active suspension by event id. They omit the reason and
the unused designation. A public decision carries no suspension id.

The new group has fresh secrets. In a private channel the starter
generates a fresh room key. The host retains a minimal transition
receipt and temporary encrypted review pages. These contain the
prior public tree, signed evidence and still-sealed GroupInfo.
A reviewer needs independent continuity evidence. The former group
gets no new room key.

The host can tell when the private channel Owner approves the prepared
restart. The signed decision binds existing authority and the fresh
room id. It contains neither a room key nor invitation labels.
The continuing-place proof refers to the original ticket and
acceptance by digest. It does not publish either record.

The host and the two parties to a private succession see the extra
signatures. Members may check them only once the transfer takes
effect. These statements identify the two accounts, authority and
place by signed bindings. They omit private offers, invitation
labels and unrelated designations.

Members check the candidate's device in the same authenticated
tree and sealed admission history they use for ordinary joins.
Succession adds no invitation copy or companion record. A lapse
notice goes to the Owner when the last device leaves.

The recovery reply is sealed for one continuing device. That
device sees the executed parties, signed roster, rules, final
account event and its signed predecessor when present. A relay
can see the request, routing and reply sizes, but receives no
plaintext succession history. Keep the authoritative links with
the channel. Discard each short-lived delivery after verification.

A member who was away relies on the signed disposition for the
last private grant status. A dishonest host could hide a cancellation
from someone who lacks its receipt if the former nominee signs
the continuation. Both parties' original signatures are still
required. Other offers and cancellations stay private. A conflicting
local receipt stops replay.

If the successor continued under a linked identity, this device
also receives the signed retirement and the authorization for this
channel. The private account review and other channels stay local.

An authorized restart review discloses the old signed policy, the
rosters from the device's pin and the signed approval to its follower
in transit. The approval includes an opaque holding id. The host and
Owner check it locally. Send no offers or successor choices. The
follower discards the proof after review. The host drops it with
the bounded replay headers, leaving the approval digest in the receipt.

## Restart recipients

The existing verification bundle also holds the first new tree
and its matching sealed export for private restarts. The host sees
the added size. The same access checks, replay limits and erasure
apply to the entire bundle. It contains no conversation content,
history key or clear joining export.

The host can see which device asks for a private restart grant, its
temporary public key, the granting device and expiry. Expire pending
delivery within seven days. The new room key goes only to the
authorized device.

The host can tell which signed head a grant sender used and which
parts of the live handshake log the returning device needs. Send
those parts sealed to the eligible device on its prior connection.
The follower forwards ciphertext. Keep no extra transcript,
membership certificate or content for this check.

## What staff can see

Staff tools list hosted public channels only. An invite-only channel
can appear under a name its Owners published in the ordinary directory.
The publication gives staff no link to its room. Private channel cases
show a generic subject. Only authorized reviewers can open submitted
evidence. A person can still include identifying information in what
they choose to send. Case responses and audit entries omit private
routing ids. A host operator with direct database access can see
routing metadata.

## What the server keeps

| Kept | Why |
|---|---|
| Accounts: the name, an OPAQUE record of the password, the server role (Owner, Admin or Moderator) if it has one, and whether it is disabled, suspended, kept out of public channels, local to the server or marked as a bot | To log in, and to hold the account to what the server's staff decided. The record is not a hash the server could test guesses against on its own: see [Passwords](#passwords). |
| A sign-up that waits for approval, and a request to be marked as a bot: what the person wrote for the staff, and when | For the staff who decide. |
| Two-step verification, if turned on: the authenticator app's secret, passkeys' public keys and names, and hashes of unused backup codes | To ask for them at login. Off unless the person turns them on. |
| Logins waiting to be approved with a short code: a hash of the waiting side's secret, the code and the app asking, for up to 15 minutes | So an app or a browser can be let in from another device. |
| Each device that stays logged in: a hash of its token, the name it gave, when it logged in and when it was last used, and its push endpoint and keys if it asked for notifications | So you can see your devices and log one out, and to wake a device for the inbox. |
| Each account's public identity key, its devices' certificates and its signed device list | So others can find a person's devices and check them. The list is kept as the account signed it; the server cannot change it. |
| Each account's vault: one encrypted blob | Contacts, channels, the keys and join tickets of invite-only channels, verification, status, display name, profile key, and each conversation's **Mute notifications**, **Mute voice**, volume, pin and read-aloud settings. It also holds whom your devices turned down in each invite-only channel: the accounts whose join they refused, each by address and identity key, up to 256 for a channel, until the account is out of the channel's encrypted group. So a refused account stays out after a device reconnects. Only the account's own devices can read the vault. |
| Each account's read marks: one encrypted blob, its version and when it was last saved | How far the account has read and heard each conversation, so that what you read or hear on one device is not unread or missed on the others. Only the account's devices can read them: the server cannot tell which conversations or items they cover, how many were read, or that something was marked unread. It sees their size, rounded up to 1 KiB, how often they are saved, and which connection saved them. They are deleted with the account. |
| Each account's profile: one sealed blob | The display name and status message, sealed with the account's profile key, which only its contacts and the members of its conversations get. The server hands it out with the account's keys but cannot open it. It sees when it changes, and its size, rounded up to 512 bytes. |
| Each account's recovery copy: the account secret sealed with the recovery key | To get back in without another device. The server cannot open it. |
| Each account's inbox: sealed notes, for up to 30 days | Contact requests and channel invitations. The server sees who sent them, not what they say. For a note from another server, it keeps that server's domain with the note, so the notes can go when its operator blocks that server. |
| Each account's block list: addresses and domains | The people and servers the account takes no notes from. The server drops their notes. They are not told. |
| Where federation is on: what other servers publish of the accounts looked up on them | The identity key, device certificates, signed device list and sealed profile of each account on another server that someone here looked up, so an older device list is never handed out. Not who looked. Deleted 30 days after the last lookup. |
| Channel names, and for each channel: the signed lists of its staff (Owners, Admins and Moderators: their addresses and identity keys) and the signed rules | The public channel directory and its moderation. The rules list banned addresses. The staff lists say who has which role, and which staff member signed each change. |
| For each channel: the accounts that opened it, each with the last time, and the account that made it | To hold a channel to its number of members and an account to its number of channels, and to know who needs a join ticket for an invite-only channel. An account counts for 30 days after it last opened a channel, and stays a member of an invite-only channel for 365 days. It is deleted when the account leaves the channel for good. An account on another server is kept by its address. |
| Accounts the server's staff keep out of each channel, and blocked channel names | Server moderation. |
| Room removals and holds, including signed causes, witnesses, targets and applicable account or ticket facts | The host rechecks a pending cause after seven days and periodically afterwards. Refusal, disconnection and restart do not cancel it. Remove completed and superseded work in the accepting transaction. A paused room may need an unresolved record for its lifetime. |
| Final closure signed by the account's home, including identity and account lifetime | Members verify the source for each occupied device. Keep the proof through replay and while needed for pending removal, or delivery. A later registration gets a new lifetime. |
| Signed account restrictions and releases | A disable and a suspension can overlap. Each release names one active restriction. Neither restriction authorizes removal or succession. |
| For each channel: the accounts that left it in the last week, and when | So a device that was not connected when its account left can still send its signed leave, and be taken out. |
| For each room: when something was last said in it, and when its keys were last refreshed | To ask for fresh keys only where something was said, no more often than the server's owners set. |
| Reports: who reported whom or which channel, in which conversation, what kind of thing happened, the note and the items the reporter chose, at most the newest 1,000 with their contents | For the server's staff. A report's contents are kept for a limited time after it is resolved, and deleted at once if it is withdrawn. A summary without them is kept longer. |
| Staff actions: who did what to which account or channel, when, and the reason | The server's record of what its staff did. Kept as long as the operator set. |
| Warnings not yet given, suspensions and restrictions of accounts, and suspensions of channels | To enforce them. A warning is deleted once one of the account's apps has it. |
| Which accounts currently have rooms open | In memory while connected for routing and access checks. Never logged. |
| Confirmed contact pair, account lifetimes and signed consent | The host knows both parties on confirmation, even before the recipient joins. Keep through device absence so closure ends the room. Remove on ending, apart from outstanding delivery and bounded replay. A remote home needs the route for its own account. Staff cannot list these pairings. |
| Room id, current public MLS tree, device admissions, recent renewal observations, sealed joining snapshot and closure authority | These identify participants even in a private channel or a conversation between two contacts. Replace the previous state on acceptance. Drop departed admissions except for disputes and bounded replay. Delete on retirement. |
| Current admission proof | Keep the device-signed joining head, sealed note and sealed copy with the occupied admission so a new device can verify it after replay expires. The encrypted device store keeps the same evidence for offline review. Erase the copy on departure, replacement or local room erasure. The host can link the sealed note with a refusal. |
| Public commits, signed external proposals, replay evidence, sealed join copies and attempt outcomes | Replay at most 64 accepted changes and at most 30 days. The byte limit can shorten that window. Prune complete changes together. Expire failed attempts within 30 days. Gaps are visible on recovery. |
| Channel move | The sealed redirect can last 90 days. Drop the old tree and joining snapshot on the move. Keep room-specific digests of eligible old devices only while the bounded replay needs them. The hub can recognize these devices on return. |
| Room watches: a random name and a reference to a saved login's subscription | The home server can link the room to the login and account. Staff tools do not show watches or subscriptions. |
| History bundles: for a device that joined, the public key it made for the hand-off and the keys of the history a member's device handed it, sealed so that only that device opens them, with the due they answer | So someone who joins can read and hear what the channel's rules let newcomers have. Kept 7 days, or until the device has had them. |
| Stored history: each room's sealed text and voice messages, with when, how long, how big, the epoch, and the hash of a deletion token | So devices that were away can catch up. The server cannot open them, does not store who sent them, and cannot work it out from what it stores (see [Stored history](#stored-history)). Kept only as long as the server's, the conversation's and, for contacts, both people's settings allow, then deleted. |
| How long each person wants contact conversations kept, if they chose: the account, the room and the setting | The shorter of the two people's choices counts. Stored only for someone who changed it, and it links them to that room. |
| Each account's own history setting, and the last announcement it was shown | What it is given of stored history, and which announcements it has not been shown yet. |
| Announcements and the message of the day | From the server's Admins to everyone. Announcements are kept 7 days by default. |
| Server invitations: a hash of each code, who made it, uses left and when it expires | To let someone sign up when sign-ups are closed. The code itself is not stored, and nothing records who signed up with which invitation. |
| Join tickets of invite-only channels: a hash of each ticket, the public half of its key, the record its maker signed, who made it, its label, when it ends and its uses | To let a new member in. The server never has the ticket itself. |
| For each member who joined with a ticket: the ticket's signed record and what the member's device signed to join | So the channel's members can check both. For a guest, also when the pass ends. For one who joined with a listen-only ticket, that it did. |
| Invite-only channels on the public list: the name and the description the Owner gave | To show the list. |
| Requests to join a listed channel: the asker's address, the time and the request's token | To show them to the channel's Admins and Owners. Kept until one of them deals with the request, 30 days at most, and then for a day more that it was dealt with. |
| Contact tickets: a hash of each, its label, when it ends, its uses, and which senders used it | To check a contact link when the account's device asks. |
| Where federation is on: this server's signing keys, the servers it talks to or blocks, the rooms it follows on other servers, the servers that follow its rooms, and what waits to be delivered to each server | To talk to other servers. |
| Apps registered to log in for people: each app's name, website and redirect addresses, and a hash of its secret if it has one | For logging in through the browser (see [Logging in](login.md)). |

Your contact list and personal labels stay in your sealed vault.
The host knows who confirmed a contact and can see its public
device tree while both people are disconnected. An unanswered
invitation keeps the room binding inside its seal. Stored history
omits sender names.
Retirement removes live state. Backup copies can remain until
their scheduled expiry.

Logs hold logins and errors, never conversations. By default
(`[logging] addresses = "failures"`) a client's IP address is logged only
for failed logins, for tools that block repeated failures. `"none"` drops
even that, and `"all"` logs the address of every login and sign-up. Rooms
are never logged, and the server's sample reverse proxy configuration
turns off its access log for the WebSocket.

Each app keeps its own diagnostic log on the device only, never with
keys, passwords or audio. In the desktop app, you set it in **File** >
**Settings** > **Diagnostics**: **Off**, **Normal**, **Detailed**, or
**Everything until Hermod next starts**.

## Passwords

Passwords are checked with OPAQUE (RFC 9807). The same code runs in the
apps and, compiled to WebAssembly, in the three web pages that take a
password. The password never leaves the device: not at sign-up, login or
a change, nor to the server's own `user add` and `user passwd` commands,
which run the person's side themselves.

The server keeps an OPAQUE record made with its own secret key. With the
database alone, someone cannot test guesses at a password. With the
database and the server's key, each guess still costs Argon2id (19 MiB,
2 passes), as with a password hash. A login for an account that does not
exist gets an answer that looks like a real one, so the server's answers
do not say which names exist. [Logging in](login.md) covers the steps.

In the built-in form the password stays in the app. The browser also
checks it locally, but its script comes from the server. An operator who
changes that script could collect a password. A password alone cannot open
messages on a new device. Linking still needs another device or the
recovery key.

## One connection

Each device keeps one connection to the server, logged in: QUIC first,
or a WebSocket when UDP does not get through. Either way the server sees
the device's IP address while it is connected, as any server does. The
connection carries the vault, the inbox, linking devices, device
certificates, staff requests, the Echo test contact, and conversations:
group changes, presence, talking and audio. Rooms open on it by proving
the room's key (see [Rooms](#rooms)), and the server knows whose
connection it is.

## Identity and devices

- Each account has an **account secret** (32 random bytes) made by its
  first device. From it come the account's **identity key** (Ed25519,
  signs device certificates), its **inbox key** (X25519, opens
  invitations) and its **vault key**. Only the account's devices hold
  it. The server holds the public halves.
- Each device has its own **device key** (Ed25519). A device
  certificate, signed by the identity key, says "device D with key K
  belongs to name@domain". Everyone checks it.
- The account's **device list** names all its devices and their keys,
  with a version that only goes up, signed by the identity key. A device
  counts as the account's only while it is on the newest list. Each
  device adds itself when it is linked, and a device that is logged out
  for good comes off. The server stores the list and hands it out, but
  cannot make or change one. So it cannot keep a removed device in your
  conversations or bring one back. Apps remember the newest version they
  saw for each contact and refuse an older list.
- **Adding a device**: log in on the new device. It shows an 8-digit
  code. On a device you already use, choose **File** > **Link a
  device**, and type the code. The two devices run SPAKE2 over the
  server with that code, and the old device sends the account secret
  encrypted with the key they agree on. The server only passes the
  messages on. Without the code it gets one guess at most, and a wrong
  guess shows as a failed link.
- **Recovery key**: twelve words, shown once when the account is made,
  and again whenever you create a new one (**File** > **Account** >
  **Keys and devices** > **Create a new recovery key**). Typed on a new
  device, they restore the account secret from a sealed copy the server
  keeps but cannot open. Keep them private: they do the same for anyone.
- **Lost or stolen device**: on a device you still have, choose
  **File** > **Account** > **Keys and devices** > **Change keys and
  unlink other devices**. A new account secret is made, and your lists
  are kept, sealed with it. Every other device and browser is logged out
  and must be linked again. A new recovery key is made, since the old
  one may be with the lost device. Contacts are told your keys changed.
- **No other device and no recovery key**: choose **Start over with new
  keys**, on the same page. A new account secret is made. Contacts and
  channels in the old vault are gone, and your contacts are told your
  keys changed, so your safety words change.
- **Logging out** for good deletes the device's keys, its history and
  its certificate, and takes it off the device list. Others take it out
  of every conversation the next time they look.
- **On the device**, the keys and the device's own history are kept in
  two database files encrypted with SQLCipher. Their key is in the
  operating system's credential store where there is one. Otherwise (a
  computer without a desktop, or a portable copy) it is in a file next to
  them that only your user can read. [The key
  store](encryption.md#the-key-store) says what each protects against.

## Contacts and verification

- Adding a contact starts with typing their address. The app looks them
  up in the directory, remembers their identity key the first time
  ("trust on first use"), makes a room for the two of you, and leaves a
  sealed invitation in their inbox.
- The invitation is sealed to their inbox key (a `crypto_box` sealed box)
  and signed with your identity key. The server sees who left a note for
  whom, not what it says.
- A contact may be on another server, where both servers have federation
  on. Your server asks theirs for their keys, without saying who asks,
  and passes your invitation on with your address. Their server sees
  that you left a note for them, as yours does. The invitation names the
  server that hosts the conversation, the server of whoever added first,
  inside what you sign.
- You can block a person, or everyone on another server. Your server
  then drops their notes. It keeps the list to do so. They are not told.
- When they add you back, both devices wait for the host to confirm
  both signatures. Once admission checks also pass you can talk.
  If both of you add each other at the same moment, the room with
  the smaller id wins on both sides.
- **Verifying is optional.** Each pair of contacts has safety words: two
  rows of twelve words, one row worked out from each person's identity
  key and address, shown in the same order to both. Read them to each
  other on a call or in person. If both rows match, mark the contact
  verified.
- If a contact's identity key changes, the app tells you. For an
  unverified contact it is a plain notice. For a verified one it is a
  warning: nothing of theirs is played or shown, and nothing of yours is
  sent to that conversation, until you accept the new key. They stay in
  the encrypted group meanwhile. Only what everyone can check (the
  directory, device lists and a channel's rules) takes a device out of a
  group.
- The same holds for everyone in your channels, contact or not: the app
  remembers their identity keys in your saved lists, which the server
  cannot read, and says so in each channel where they are when one
  changes. You can compare safety words with any of them, from **Who can
  hear**, without adding them as a contact.
- Removing a contact closes your room with them, and the account moves
  to a new profile key (see [Profiles](#profiles)), so they cannot read
  what your profile says from then on.

## Profiles

- Each account may have a **display name** and a one-line **status
  message**. Both go in its **profile**, sealed (XChaCha20-Poly1305) with
  the account's **profile key**. The key is in the vault, so every device
  of the account has it. The profile is signed with the identity key, so
  a key holder cannot forge someone else's. It carries a version that
  only goes up, so an older one handed back is refused.
- The server keeps the sealed profile and gives it out with the
  account's keys. The **profile key** goes, with its version, to each
  contact in the signed invitation that starts the conversation, and to
  the members of each conversation inside the presence notes sealed for
  its group. So the server knows only the address, and contacts and
  fellow members see the name and message. A device keeps the profiles
  it opened, so a name still shows while the person is offline.
- Names and messages are shown as plain text on one line, cut to 64 and
  100 characters, with control characters taken out, as with other text
  that others send.
- When a contact is removed, the account makes a new profile key and
  gives it to everyone else, in a new invitation or in presence notes.
  Members of a public channel get it like anyone in a group. Someone who
  leaves a channel keeps the key they had until the next time the key
  changes.

## Availability and being invisible

- Available, away and busy go in the sealed presence notes. The server
  never sees them.
- **Invisible** shows you as offline. Your devices post no presence
  notes, so apps show no status or status message for you. They ask the
  server not to tell the others in your rooms that your connection
  opened or left them (`visibility`), so the online counts leave you
  out. Your profile is left as it was, so neither the server nor anyone
  with your profile key sees it change when you go invisible or come
  back. Talking or writing still shows you for that moment.
- What invisible does not hide: the server still knows you are connected
  and which rooms you have open, as for anyone. The members of your
  conversations still see you in their groups, and count you among those
  who can hear.

## Rooms

A room is one conversation: a channel, or two contacts.

- A **room key** (32 bytes) belongs to each room. For two contacts it is
  random, made by whoever adds first, and passed in the invitation. For
  a public channel it comes from the channel's name and domain, so
  anyone with an account can join. Names are normalized first (PRECIS,
  RFC 8264: case, spacing, and the different ways of writing the same
  letter), for accounts too, so a name that looks the same is the same.
- The room id is a hash of the room authentication key. Public
  channels use a separate hash label. Private creation supplies the
  public authentication key so the host can derive the private id.
  The key cannot open messages. The
  Ed25519 challenge proves knowledge of the room key. Devices
  also prove the current device and MLS membership keys. The host
  checks channel rules, account status and the right to join.
- XChaCha20-Poly1305 protects the joining snapshot, the admission
  note and a matching copy of each external join. Public MLS
  handshakes reveal the group, actor, device credentials and
  changes in membership. At creation the host and
  relay see the initial joining key, even on a failed attempt.
  Delete that starting export after the attempt or ten minutes.
  Permit no joins or content at that starting epoch. A public
  channel's name-derived key cannot exclude its hosting server.
- A room for two contacts can be **closed** by either of them, which
  deletes it on the server. The other's app then drops the contact. A
  channel's room is deleted by Delete channel, by one of its owners, or
  by the server's staff. Leaving a channel stops following its room
  and deletes this device's keys for it. The device signs its
  exact departure. The host proposes the removal and an eligible
  member commits it.
- In the [MLS group](encryption.md#groups), devices join by
  external commit. Each sending device first checks the current
  credentials, signed device lists, channel rules and ticket or
  continuing right. Unknowns wait. A rejected admission keeps
  output closed until it is removed. Members audit every removal
  on live delivery and replay. An eligible device removed without
  backing can try to return. Missing evidence or a withholding
  host can keep a room silent. Members renew their
  own keys in each group about once a week, and after 80 to 120
  messages or voice messages they send, a number drawn at random each
  time, so how often a device renews does not say how much it sends.
- **Presence and status** travel inside rooms, sealed with the group's
  keys like audio, and only once every member of the group checks out.
  The server only says that a connection opened or left a room, and not
  even that for an invisible one.
- **Who can hear** a conversation is counted on each device from its own
  copy of the group: every account with a device in it that passes the
  checks above, online or not, visible or not. The app shows it ("4 can
  hear, 2 online", the online part from the presence notes). It lists
  them with their devices and whether you verified them, says who joined
  or left as the group changes, and can say it as you start talking.
  Before you talk in an invite-only conversation that someone unverified
  joined since you last spoke there, it warns you first. In a contact's
  conversation, it warns plainly of anyone in the group besides the two
  of you.
- **Talking**: the server lets one person talk at a time in each room,
  and passes on a sealed note saying who it is. It knows whose connection
  is talking.

## Stored history

What the server stores for those who were away says as little as the
server can do its job with:

- **A text message** is stored as a **history item**: the note and who
  sent it, signed by the sending device and sealed with a key of the
  epoch that only members have, with the sender inside the seal. The
  server can read from it the epoch and its size, rounded up to a
  multiple of 256 bytes. It stores those with a
  number, the time it came, and the hash of a deletion token. Only the
  sending device can make the token, and it differs for every message,
  so two messages cannot be tied to one sender by it. A reply names the
  message it answers only inside the sealed message, so the server does
  not learn which messages are replies, or to what.
- **A voice message** is the talker's sealed note and the sealed audio
  packets. The sender wraps each packet once more, so the part that names
  the sender's place in the group is hidden. What can be read is one
  byte of the epoch number in front of each packet, the packets' sizes
  (constant for a given quality and packet length, including UHQ),
  how many there are and when they came. Changing packet length as
  the connection changes can change these sizes during a turn.
- So stored history shows when things were said in a room, how long a
  voice message was and roughly how long a text message was, and in
  which epoch. It does not show who said what, nor whether two items
  came from the same person.

The first server sees a connection-local press, its cancellation,
the intended grant of each packet and the sender's final sequence.
A follower translates presses separately for each hub. The hub also
receives eight bits describing the follower's last packet handoffs.
These transient routing fields stay out of logs and saved turns.

The live end event repeats the highest packet number the server relayed.
An existing listener can learn it even if the last packets were lost.
It adds no field to stored history.

That is about what is **stored**. While a text or voice message is being
sent, the server knows which connection it comes from, as it must to pass
it on (see [What the server sees](#what-the-server-sees)). A server that
set out to write that down could. Hermod's server does not, and what
it stores cannot be used to work it out later.

## Push notifications

The home server keeps one push subscription per saved login. A room
watch refers to it, so the home server can link a watch to a login.
Staff tools and account exports omit subscriptions and watches.
Unsubscribing, logging out, removing the device or closing the account
deletes the subscription and all its watches together.

When someone talks, a remote host tells the home server which room to
wake. It never receives the endpoint or push keys. The home server skips
devices already listening. The push service sees the destination and
timing. The notification is encrypted for the device (RFC 8291) and
names only the room. Inbox notifications use the same subscription.

## Reports

A report is a participant choosing to tell the server's staff about
someone or a channel. It carries whom or which channel it is about, the
conversation it happened in if any, what kind of thing happened, the
reporter's note, and the items the reporter chose to copy in, as plain
text or plain audio. It is never the signed message, so it proves
nothing about who said what, to the server or to anyone else. The server
shows reports to its staff (Moderators, Admins and Owners).

Staff can't read or hear your conversations. If someone reports a message, staff see what that person chose to send them.

Before Send, review the recipients, each attachment and the server's
retention policy. The server keeps at
most the newest 1,000 with their contents, and keeps the contents only
for a limited time after a report is resolved. The person reported is
not told. Reports are not end-to-end encrypted: the reporter is showing
them to the server's staff. [What the server sees](#what-the-server-sees)
says what else the server keeps, and what another server learns when a
report is passed on.

## What a server publishes about itself

Its discovery document and about page give what its Owners chose to
say: its name, description, languages, location, a contact, and its
own terms and privacy policy. Two items say something about the people
on it, so both are off until the Owners turn them on: the numbers, which
are only counts (accounts, and accounts that connected in the last 30
days), and the list of servers it blocks, with the reasons the Owners
gave. A contact account is published only when the Owners name it;
other staff stay hidden.

## What the server sees

- Who has an account, when they log in and from where (IP addresses are
  logged only for failed logins by default), and how many devices they
  have. Whether they turned on an authenticator app or passkeys, and
  when a passkey was last used. Not their password.
- Which accounts and devices belong to each conversation, including
  while offline. It also sees who has it open and when and for how
  long someone talks. Who leaves an invitation or
  contact request for whom, on this server or from another. Whom each
  account blocks.
- When one of an account's devices saves its read marks, and the
  marks' size in steps of 1 KiB. Devices gather changes and save at most
  every 10 seconds, at once for a mark the person asked for, and when an
  app goes to the background or quits, so a save follows reading or
  listening by up to 10 seconds. Nothing in a save says which
  conversation was read. The server could still guess it from timing: it
  knows which rooms a connection has open and when something was said in
  them, so when only one of them was busy just before a save, that is
  likely the one read. It learns no more than that, and nobody else
  learns that you read or heard anything, unless you turn on read
  receipts (below).
- While another of an account's devices is connected, when one of them
  read or heard something: a device sends its other devices a read note
  2 seconds after it reads or hears, so they update at once. Every note
  is 256 bytes, and the server passes it on and keeps nothing. The
  timing is sharper than a save's, so where only one room was busy
  just before, the server can more surely guess which was read. It also
  learns, as it does from the connections themselves, whether the
  account has more than one device connected. A device alone sends no
  notes.
- With read receipts on, which is off to start with, and only in
  conversations with contacts: when you read or heard in which
  conversation, to within 2 seconds, since a receipt goes in the
  conversation's room; that you have receipts on; and the size of each,
  one of a few. Not how far you read: that is sealed for the
  conversation's members. The server keeps the newest receipt per
  conversation and account, so the other account's devices get it later.
  Your contact learns the same timing, which is the point of receipts.
- Where federation is on: which accounts on other servers its own people
  look up, and which of its accounts and public channels each other
  server asks about, but not who there asked.
- A federated follower can see the roster and renewal timing in
  relayed trees and handshakes, including other domains' devices.
  It keeps no separate public group, roster or room replay archive.
  Delete forwarding evidence after durable receipt. Each server
  keeps sealed messages for its own people. The host holds sealed
  messages for a server it cannot reach for up to 24 hours, then
  deletes them. Push subscriptions stay on the device's own server.
- Warnings, suspensions and restrictions: the text of a warning until
  the account has it, a suspension's time and reason, and whether an
  account is kept out of public channels. The server's staff write
  these. They are not end-to-end encrypted. The server's record of
  staff actions keeps who did what to which account and when, and the
  reason, for as long as the operator set.
- Reports to a channel's staff: the reporter's server and each staff
  member's server see that a sealed note went from the reporter's
  account to that staff member's account, and when. They do not see
  what it says, and cannot tell it from an invitation. The note is not
  signed. It names the reporter only if the reporter chose that.
- Reports: who reported whom or which channel, in which conversation,
  what kind of thing happened, the reporter's note, and the items the
  reporter chose to copy in: words as plain text, and voice messages as
  plain audio files where the reporter included the recording. The
  server's staff see those items and nothing else of the conversation. A
  report never holds a signed message, a signature or a key, so it
  proves nothing about who said what. The server keeps what a report
  held for a limited time after it is resolved, and deletes it at once
  if the report is withdrawn. It keeps a summary without the contents
  for longer, to weigh later reports.
  Where federation is on, a staff member may pass a report on to the
  server of the reported account or channel, or to the server that
  hosts the conversation, only if its reporter allowed that. That
  server then learns whom the report is about, what kind of thing
  happened, the chosen items, and that the report came from this
  server. It learns the reporter's address only if the reporter chose
  that, the note only if the reporter chose that, and the conversation
  only if it hosts it. It never learns anyone else's address: other
  people's items read "Another member".
- Which state of a conversation's encryption each connected device has:
  devices tell the room so, to notice a split group (see
  [Noticing a split group](encryption.md#noticing-a-split-group)). For
  a public channel, the server can read that. It says nothing the
  server does not know from passing the changes on.
- Public channels' names, rules and staff (their addresses, identity
  keys and roles, and which staff member signed each change of rules or
  staff), and who is in them.
- That an invite-only channel exists, its staff and rules, and who its
  members are, but not its name. Invitations to it are sealed.
  For each join ticket it keeps a hash of the ticket and the public
  half of the ticket's key, who made it, its label as written, when it
  ends and how many uses it has left. It never sees the ticket. It
  learns that a ticket was used to join the room, and by which account,
  when that account joins. For a guest it also keeps what the guest's
  device signed to join, until the pass is over: that the account
  joined the room as a guest, for how long and from when. It hands that
  to the channel's members, whose devices check it. For a Listener the
  channel's rules hold a mark made from the account's address, which
  the server can make for any address it knows. For an account that
  joined with a listen-only ticket, the server keeps what the account's
  device signed to join.
  When a channel moves to a new key, the server knows which room it came
  from and went to, so it can tell the two are the same channel.
  It learns when an account leaves a channel for good, and then forgets
  that the account was a member.
- Who made each channel, and which accounts opened each channel and
  when, for as long as [What the server keeps](#what-the-server-keeps)
  says.
- For an invite-only channel that its Owner put on the public list: the
  name and the description the Owner gave, which it shows to every
  account that asks for the list, on this server and on servers it
  talks to. The channel's key, what is said and written in it, and its
  welcome message stay unknown to the server. For each request to join
  it keeps the asker's address and the time, until one of the channel's
  Admins deals with it or 30 days pass, and then for a day more that a
  request was dealt with, so the same account does not ask at once
  again. It is not told whether the asker was let in or declined. It
  learns of a join when the account opens the channel with its ticket.
  The asker is not told who the channel's Admins are.
- When a conversation's stored text and voice messages were sent and how
  big they are, for as long as they are kept (see
  [Stored history](#stored-history)). Live, as with talking, it sees who
  sends a message or a nudge to which room.
- When a member's device hands a joiner the keys of history: which
  device handed them, to which, and the size, rounded to 4 KiB, which
  says roughly how many epochs the window holds. Not the keys.
- The size of what each device sends, padded: text to steps of 256
  bytes; notes (talking, presence, status and nudges) and epoch marks to
  256 bytes, or past that to steps of 1 KiB. So it does not learn the
  length of a status message, or which kind of note it is. Every note
  left in an inbox is 4,096 bytes, so it cannot tell an invitation to a
  channel from a contact request, or a report, by its size. The vault
  is padded to steps of 16 KiB, so its size says only roughly how many
  contacts and channels an account has. Sealed joining snapshots
  and join copies use power-of-two padding starting at 4 KiB.
  A device with room access can request the occupied positions in
  pages tied to one snapshot. These pages carry no staff references
  or usable invitation. The public tree shows exact occupied positions,
  certified device keys, account identities and MLS signing keys. Commits identify
  the actor, joins, exits and roughly when a device renews keys.
  Welcome messages and move notes use 1 KiB steps.
- Reports, and announcements and the message of the day, which are not
  end-to-end encrypted.
- The host has no content, history or vault decryption keys.
  Public verification keys and the temporary starting joining key
  do not give staff a way to read or hear the conversation.
- Channels' welcome messages are sealed for members, and only their hash
  is in the rules. In a public channel the server could still join and
  read one like anyone. In an invite-only channel it cannot join.
- Members of a conversation share its keys, so one could pass off audio
  as another's.
- Without verifying, a server could give you a false identity key for
  someone the first time you add them. Verifying later shows it.

## Checking a closed channel

A returning device proves possession to check a room after delivery
records expire. Its home and host see the room, host, known creation
and generation and a fresh challenge. The random local copy id and
the person's decision stay on the device. The host retains a lookup
digest, creation, signed origin digest, generation and, where known,
a digest of the MLS group id for late checks. This holds no member
list, content, tree or room secret.

## Finishing local retirement

A question about an old copy, its answer and the random id used to
finish cleanup stay in the device's encrypted store. Other devices
settle their own copies independently.

## Email verification

When enabled, the home server handles a typed address long enough to
send plain text mail through its configured SMTP service. That service
and the recipient's mail provider see the destination and the code.
No address goes to staff views, federation, the directory, key logs,
reports or the database. The server retains a keyed HMAC-SHA256 of
the address and when it was verified. This permits matching a typed
address and limiting accounts per address. Someone with both a database
copy and the separate key file can check a guessed address. Removing the
address or deleting the account removes its hash. Codes expire after
15 minutes or five failures. The server records the version and time
of a rules agreement.

## Sharing with web links

Opening a web link reveals the visitor's IP address to the sharer's
server. Previews get a general page. The browser may keep the fragment,
and whoever carries the full link can read it.

A private channel web link puts its key, ticket and pin in the fragment.
The supplied page keeps them on the device. An operator could change the
script to take them and join the channel. The new member would be visible
and could read and hear subsequent messages. Choose **Copy app link** to
keep the link away from a web page.
