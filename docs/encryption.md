# How Heimdall encrypts talk

All audio and text is end-to-end encrypted: sealed on the sender's device
and opened only on the other members' devices. The server passes it on
without being able to open it, and keeps the groups of devices in order
without holding any key.

The client side is in `crates/heimdall-e2ee`, the server side in
`crates/heimdall-server/src/rooms.rs` in the heimdall-server repository,
and the messages in
`crates/heimdall-proto` (protocol version 1, QUIC ALPN `heimdall/1`). `docs/privacy.md` covers the
rest: accounts, devices, rooms and what the server can see.

## Pieces

- **MLS** (Messaging Layer Security, RFC 9420), through OpenMLS, keeps a
  shared secret among a changing group of devices. Every change (a device
  joins, a device is taken out, a device renews its own keys) is a
  *commit* that moves the group to a new *epoch* with fresh keys. Devices
  that left cannot follow, and new ones cannot read what came before.
- **Text** is sent as MLS application messages (`PrivateMessage`, RFC 9420
  section 6.3): each has a key of its own, used once, is signed by the
  sending device, is padded, and has its sender encrypted too.
- **SFrame** (RFC 9605) seals each packet of voice with AES-128-GCM, as
  RFC 9605 section 5.2 describes for MLS: a base key is exported from the
  group's current epoch, and each frame's key is derived from it and the
  frame's key id (section 4.4.2). The key id names the epoch, the sender's
  place in the group and a context the sender picks, so every sender has
  keys of its own. Audio and notes have keys and frame counters of their
  own, and each frame is bound to its talk (see Talks), so neither passes
  for the other.
- **AES-SIV** (RFC 5297) wraps every SFrame frame once more, so that the
  SFrame header, which names the sender's place in the group, cannot be
  read by the server, live or from what it stores (see Talks).
- Suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Opus runs at a constant bitrate, and Codec2 has frames of one size.
  So the size of a sealed packet does not follow the speech in it and
  does not give away what is said (with a variable bitrate it can, even
  encrypted). [Limits](#limits) says what the sizes and times do tell.
- **Signatures** outside MLS (device certificates, device lists, channel
  rosters and rules, staff actions, invitations, room proofs) are Ed25519
  over a structure built like MLS's `SignWithLabel` (RFC 9420 section
  5.1.2), encoded with `tls_codec`: a label, `"Heimdall 1.0 "` and what is
  being signed, then the fields, each with its length in front. So a
  signature for one purpose never passes for another, and no two lists of
  fields give the same signed bytes.
- **Names** are compared, and room ids made from them, in one normalized
  form: PRECIS (RFC 8264 and 8265, through `precis-profiles`).
  Usernames use `UsernameCaseMapped`, channel names `Nickname` (case
  folded, spaces trimmed and collapsed). Names the profile refuses are
  not accepted, so two names that look the same are the same account or
  channel.

## Groups

There is one group per conversation, in the conversation's room (see
`privacy.md`): a channel, or two contacts who added each other. The room
key, which only members have, also seals every commit and GroupInfo the
server keeps or passes on. For a contact room, whose key is random, the
server therefore cannot read the group's member list (it does know which
accounts have the room open; see `privacy.md`). A public channel's room key
comes from its name, so the server can work it out, open the sealed commits
and GroupInfo, and read the member list from them: which devices of which
accounts are in it. Audio and text stay sealed either way, since their keys
come from the group's secrets, which no commit or GroupInfo gives away.

Each group has an id of its own: the room id and 16 random bytes. A room
that is started over gets a new group with a new id, which is how a device
tells the new group from the old one.

Every app install is a member in its own right, so someone on a computer
and a phone is two members. A member's credential names its address and
device, and carries the device's certificate, signed by the account's
identity key.

## What the server does

For each room it keeps the epoch, the commits that got it there (for a
month), and the latest *GroupInfo*: the group's public half, which lets a
device join without anyone else online. All of it is sealed with the room
key.

- It lets a connection work on a group only if it proved it holds the room
  key when it opened the room.
- It accepts the first commit made in each epoch and turns the others
  away, so every device sees the same history. The sender is told first,
  then every other connection in the room.

It does not know who belongs in a group: the members decide that, from the
directory of identity keys, device certificates and signed device lists. It
cannot read audio or text, and the MLS messages it keeps give it nothing
that opens them either.

## What a device does

When it learns of a conversation (logging in, or the lists change), it
fetches the group:

- No group yet: it creates one with only itself in it, and the server
  keeps it unless someone else's arrived first.
- It is already in the group, a few epochs behind: it applies the commits
  it missed.
- Otherwise (new device, or too far behind): it joins with an *external
  commit* from the GroupInfo.

A group it made or joined counts only once the server says it took it.
Until then, the group the room had before is kept: if the server turns
the new one away, or the app stops before the answer comes (the next
start drops the unanswered group), the device carries on with the old
one. Only when the server takes a new group is the old one left behind
for good. Before joining, the device checks the GroupInfo (sealed with the
room key for the epoch the server names, an epoch and group it has not
been past, and at least one member whose certificate checks out), so a
GroupInfo that fails changes nothing.

### Noticing a split group

A hostile or broken server could give some members one change for an
epoch and other members another. Each epoch's keys come from the one
before, so the two halves stop understanding each other, and neither
could tell that from a quiet room.

To make it visible, each device tells the room which group it sees. It
posts an *epoch mark* when it joins, when it answers someone who joined,
and when its epoch changes:

- the epoch;
- a hash of that epoch's MLS epoch authenticator (RFC 9420, section
  8.7), which two members share only if every change reached them in the
  same order;
- the time, and the device's signature over all of it and the room.

The mark is sealed with the room's key, not the epoch's, because the
members who must read it are the ones who no longer share an epoch's
keys. It starts with the four bytes `HEM1`, which tell it from a sealed
note. The server passes it on like any note.

A device takes a mark only from a device in the group as it has it, not
more than 5 minutes old. A mark for another epoch says nothing: one of
the two has not caught up. A mark for the same epoch with another
authenticator means the group split.

A split is not believed the first time it is seen: a group that is
being set up again can look like one for a moment. The device answers
the first sighting with its own mark, to that member alone, and posts
its mark to the room again 6 seconds later. A split seen again 4
seconds or more after the first sighting, in the same epoch, is
believed, if the mark that says so was also signed 4 seconds or more
after the first one. A mark is good for 5 minutes and the server
carries it, so the server could hold one back and give it twice, or
give the marks of several devices from the one moment a group was set
up again, one after the other. A mark that a device was given before,
or an older one of the same device, counts for nothing. The app then
warns the user once and sends nothing more to
that conversation, text or voice, until its epoch changes or the
members who saw another group say they see the same one again.

A mark for another group is a claim that the reader cannot check: it
is not in that group, and has none of its keys. So a member can post a
mark for a group that does not exist, and the others are warned and
stop sending. This cannot be told from a real split by any check on the
mark, and it is not papered over: a warning that can be argued away
would not be worth having. Two things limit it:

- The warning names the members who see another group, so the
  conversation's staff know whom to remove. Removing a member changes
  the epoch, which ends the warning, and a ban keeps them out.
- A device that posts a mark for another group and afterward sends a
  text message that opens with the keys of the reader's epoch has shown
  that it is in the reader's group. A text message is signed over the
  group as its sender has it (RFC 9420, section 6.1), so nobody else
  can make one in its name, in this group or from another. Its marks
  count for nothing for the rest of the epoch. "Afterward" is by the
  times the device itself signed, in the message and in the mark. Notes
  and audio do not count: they are sealed with a key every member
  holds, and their signature does not cover the group.

A device that is invisible posts no marks, as it posts no presence: a
mark is signed, and would show that the device is connected. It still
reads the marks of others.

### Who belongs

Once current, a device checks every member and takes out any that do not
belong, including an old place of its own from before it last joined. A
member belongs if:

- its certificate was signed by the identity key its account publishes;
- its device is on the account's newest **signed device list** (see
  Devices and recovery);
- in a channel, the signed rules do not ban its account or its server;
- in a room for two contacts, it is one of the two.

All of that is data every member can get and check for itself, so honest
members come to the same answer. Whichever device notices first makes the
commit; the others' identical commits are turned away and they catch up.

What only one account knows does not take anyone out. If a contact's
identity key is not the one you trust for them (it changed, and you have
not accepted the new one), their devices stay in the group, but your
device sends nothing to the room and plays nothing of theirs until you
accept the new key: see `privacy.md`.

Before applying any commit, a device checks it: the credential of the
member who made it must carry a device certificate signed by the identity
key it shows, a member's commit may only take members out or do nothing
but renew its maker's own keys, and a joining device's commit may only add
that device itself. A member's commit leaves the credential and the
signing key of its maker's place as they were: a commit that puts
another device there is refused. Nobody adds anyone else. A commit that
fails is not
applied; the device joins the group afresh and then takes out whoever
does not belong. So a member cannot quietly put in a device under someone
else's name, and the server cannot put in one of its own: it does not
have an identity key the members would accept.

### Who may take whom out

MLS lets any member propose and commit a removal. Heimdall limits what
that achieves, without letting groups split:

- Every device applies every commit the server ordered that passes the
  check above. It never refuses a removal on its own judgment. If it
  did, members who judged differently (one has seen a new device list,
  another has not yet) would be left in different groups that can never
  be brought together again, since each epoch's keys come from the one
  before.
- After applying a removal made by another account's device, each member
  looks into it with the same shared data as above, fetched fresh from
  the directory: it was called for if the one taken out no longer belongs,
  or if the device that made it belongs to one of the channel's staff
  (a kick or a ban; that account's identity key is on the channel's
  signed roster). A device taking out another device of its own account
  is always fine.
- A removal that was not called for is reported to the user, naming who
  made it, once per person and conversation. The device that was taken
  out joins again by itself (an external commit, as any join), up to 30
  times a session. A channel's Admins and Owners can ban someone who
  keeps doing it;
  in a room for two contacts, the other person is the only one who could.

So an ordinary member cannot keep anyone out of a public channel or a
room for two contacts: all they can do is make them join again, and
everyone is told who did it. In an invite-only channel a device joins
again only with a ticket that still checks out. A member whose every
device another member took out comes back by itself if the ticket it
joined with was made by one of the staff, or by a member who is still
in the group, or if the channel moved since it joined. Otherwise that
member needs a new invite link, from anyone who may invite. Everyone
is still told who took them out.

### Renewing keys

Every device renews its own keys in each group now and then: a commit
that changes nothing but the device's own place in the group (an MLS
update path with no proposals). It does so a week after it last made a
commit in the group or joined it (plus up to a day, chosen at random by
each device, so a room's devices do not all do it at once), and after
sending 100 text or voice messages there, never while it is
talking. Someone who copied a device's keys once can read on only until that
device's next commit. The server orders these commits like any other; if
another commit came first, the device tries again ten minutes later.

Audio and text go out, and incoming audio and text are taken, only when the
conversation's group is ready on this device and every member checks out
against what the account directory lists. The same holds for everything
else sealed for the group: the note that says you are there and your
status, a channel's welcome message, and the note that carries a
channel's new key when it moves. A member with keys or a device the
directory did not list makes the device look the account up again before
deciding; until then the room stays quiet. Otherwise the app says
encryption is still being set up.

## Talks

When someone starts talking, their app picks a talk id of 16 random bytes
and puts it in the signed talk note that asks for the floor. Every audio
frame of that talk is sealed with `"heimdall audio "` and the talk id as
SFrame associated data (RFC 9605 section 4.4). The associated data is not
sent: a listener takes the talk id from the note, and a frame sealed in
any other talk fails to open. Notes are sealed with `"heimdall note"`
instead. So audio recorded in one talk cannot be played as part of
another, even to a device that never heard it, and the talk it belongs to
was signed by the talker less than five minutes before. A listener also
remembers the talk ids it has seen for those five minutes and ignores a
note that comes again.

Each sealed SFrame frame (audio and notes) is then wrapped by the sender
with AES-SIV under a key exported from the epoch (`"heimdall frame wrap
v1"`, 32 bytes). What goes to the server, and what it stores of a voice message, is
one byte, the lowest byte of the epoch number, followed by the wrapped
frame, which is 16 bytes longer than the SFrame frame. The byte tells a
receiver
which epoch's wrap key to try; the SFrame header inside, with the
sender's place in the group and the frame counter, is readable only to
members. AES-SIV needs no nonce and gives the same output only for the
same frame, and no two SFrame frames are the same, since each has its own
key id and counter.

Echo frames are bound the same way to a talk id that never leaves the
device, so the server can only play back what was just recorded.

Replays are refused:

- Audio and notes: for each SFrame key, a device keeps which of the last
  128 frame counters it has opened, so frames that come out
  of order (datagrams do) still play, once each; anything further back is
  dropped. The highest counter is also kept in the key store, so it
  survives a restart; after one, or once a key is dropped from memory,
  only counters above it open. A replayed or too late frame is told apart
  from one that does not open, so the app drops it quietly. Frames from the
  two epochs before the current one can still be opened, for audio that
  was on its way when the group changed, and the device still knows who
  was where in those epochs, so it can tell whose they are. A device that
  never heard a frame has no counter for its key; for it, the binding to the talk
  is what keeps old audio out (see Talks and Limits).
- A frame counts as heard only once the app accepts its sender. Any member
  can work out any other member's key, so a frame that opens proves only
  that a member made it. The app accepts a note when the member whose place
  sealed it signed it, and audio when that member is the one whose signed
  note started the talk. A frame that fails this is dropped and leaves no
  mark: it does not move the window and it is not kept in the key store. So
  a member cannot seal one frame under another member's key, with a counter
  far ahead, to make every device drop what that member really sends.
- The counter is sealed with each frame, and a sender counts its audio
  frames one by one, so listeners put audio in order and notice lost
  frames by it, not by the server's frame number, which the server could
  change.
- Text: MLS gives every message a key of its own and deletes it once
  used, so a message opens once on each device. A copy that comes again
  does not open.
- Talk notes are signed by the sending device and carry the time; a note
  more than five minutes off, or not signed by a member, is ignored.
- The GroupInfo the server keeps is sealed together with its room and
  epoch, so the server cannot pass an old one off under a newer epoch. It
  could still offer an old one with its older epoch, so each device
  remembers the highest epoch it has seen of each group (raised with every
  change it applies), and which groups a room left behind when it was
  started over, and refuses to join those.
- Invitations carry a signed time. One older than the room already shared
  with that contact, or than the 30 days the inbox keeps notes, is ignored.
- Invitations name the conversation's hub, the domain of the server that
  hosts its room, inside what is signed, so no server on the way can
  point the reader at another. For a conversation between two people the
  hub is the server of whoever added first, so one of the two's own
  servers, and an invitation that names a third is not opened; for a
  channel it is the channel's server.
- The saved lists carry a counter, and each device keeps its last copy. If
  the server hands back an older copy, or none, the device uses its own and
  saves it again.

An SFrame key must never seal two frames with the same counter. A
sender's key ids therefore carry a 40-bit context (RFC 9605 section 9.1):
16 bits count how many times this device's key store has been opened (the
count is kept in the key store and raised before any frame is sealed), 23
bits are fresh random bits from the operating system at each start, and
the last bit tells audio from notes. So a restart never reuses a counter
under the same key: the run count differs. If the key store was put back
from a backup, or lost its last writes in a power cut, the count could
repeat, and the random bits cover that (two starts pick the same with
odds of 2^-23). Keys also change with every epoch.

## The key store

Keys are kept per account in a SQLite database in the app's data folder,
through `openmls_sqlx_storage`: the account secret, the device key and
the group secrets. Only one app opens a database at a time (SQLite's
exclusive locking); a second is told the account is open in another
Heimdall app. Deleted secrets (the account secret, groups that are left,
old epochs' secrets) are overwritten with zeros in the database
(`secure_delete`), and the write-ahead log, which still holds earlier
copies, is written back and emptied right after, so forward secrecy is
not undone by what lingers in the files. Copies the file system or the
disk keeps elsewhere are out of reach. Logging out for good deletes the
database, the history next to it and their key.

The database, and the device's history file next to it, are encrypted as
whole files with **SQLCipher**, under one random 256-bit key made the
first time:

- Normally the key is kept in the operating system's credential store
  (Windows Credential Manager, the macOS keychain, the Secret Service on
  Linux), through the `keyring` crate. The files alone, from a backup, a
  synced folder or a disk taken out of the computer, cannot be read.
  Anyone who can run programs as you while you are logged in can ask the
  credential store for the key, as with any app's saved logins.
- Where there is no credential store (a computer without a desktop, such
  as a server or a small board computer reached over the network), for a portable copy, and for a
  key store kept somewhere other than the app's data folder, the key is in
  a file beside the key store (`NAME.db.key`) that only your user can read
  (mode 0600, in a folder of mode 0700, on Unix). That keeps other users
  of the computer out, and a copy of the database without the key file is
  unreadable. It does not protect against someone who can read all of
  your files, or a backup that holds both: they have the key too. Full
  disk encryption is what protects those.
- SQLCipher is always built in on Linux and macOS. On Windows it is built
  only with the `sqlcipher` feature of `heimdall-core`, because it needs
  OpenSSL built from source there (Perl and NASM at build time). A Windows
  build without it keeps both files unencrypted, protected only by the
  user profile's file permissions, and says so in its log at start.
  Build releases for Windows with the feature.

A key store or history made without encryption does not open once the
build has SQLCipher, and the other way round: delete them and link the
device again.

## Messages, nudges and stored history

A text message is an MLS application message. Inside is a small JSON
note with the text, a random id (a UUID, version 7, so a copy that comes
twice is kept once) and the time. MLS signs it with the sending device's
key, pads it to a multiple of 256 bytes, so the server learns only a rough
length, and encrypts it under a key used for that one message. The
sender is encrypted as well (MLS sender data). What the server can read
of a message is the MLS framing: the group's id, the epoch and that it is
an application message. Deleting a message for everyone is such a message
too. A reply is a message whose note also holds the id of the message or
voice message it answers: the link is inside the seal and the padding, so
the server cannot tell a reply from another message, or what answers
what. It is signed with the rest of the message, as all text is, and
adds no proof of who wrote the original: anyone in the conversation can
name any id. A nudge is a note sealed like presence (SFrame, wrapped), and never
stored.

The server may store the text and voice messages it relays, still sealed, for
members who were away (see the privacy page for how long). To open them
later:

- **Text**: a device can open messages of the current epoch and of the
  last 64 epochs it was in. Each opens once; what a device has opened it
  keeps in its own history and never asks MLS for again. A device cannot
  open its own messages (MLS never does): it keeps what it sent, and when
  the server hands a message back with its number, the device knows its
  own by the SHA-256 of the sealed bytes. Messages from before a device
  joined, or from more than 64 epochs back, do not open.
- **Voice**: each device keeps every epoch's audio keys (the SFrame base
  key and the wrap key), with who was in the group then, in its key store
  after the group has moved on, as long as the server keeps voice: what
  the server said at login, and never more than 7 days, whatever it says
  (a server that says nothing gets none kept). The windows are saved, so
  keys that ran out while the app was closed go when it opens; leaving a
  conversation ends its last epoch too. Past that they are deleted (and
  overwritten, as other old secrets are), so forward secrecy returns once
  the history is gone.
- **Welcome messages and move notes** are sealed (XChaCha20-Poly1305)
  with a notes key exported from the epoch (`"heimdall notes v1"`), bound
  to the room, the epoch and what they are. They are not MLS messages,
  because they must open more than once and on devices that join later
  in the epoch; they name no sender (a welcome message is pinned by its
  hash in the signed rules, a move by an Admin's signature). The notes
  key of past epochs is kept as long as text may be: at most 90 days.

A stored text or voice message must be signed before its epoch ended (as this
device saw it, give or take five minutes) and recently enough that the
server could still keep it. So someone who kept an epoch's keys after
being removed cannot pass new messages off as sent back then, and the
server cannot send an old one again as news: a copy that comes again does
not open (text) or is shown once (voice), and an item deleted here is
remembered (by its id) so it is not kept again. Stored frames are opened
without the replay check, since playing a voice message twice is the point, but a
stored voice message's audio still opens only with the talk id from its signed
note, and only frames sealed by the member that note names are played. The
server notes the epoch when a talk starts; the byte in front of each
frame, and the key id inside, say which epoch it was actually sealed in,
if the talker was an epoch behind.

The server does not store who sent a stored text or voice message, and nothing
in what it stores says so either: a message's sender is encrypted by MLS,
and a voice message's note and frames are wrapped. The sending device gives the
server the SHA-256 of a deletion token instead: an HMAC of the room and
the item's id, under a key only that device holds. Handing
over the token deletes the server's copy; a channel's staff can delete
any with a signature from their own identity key. Devices delete their
own copies only on a message in the conversation saying so: from the
item's sender, or from a device of one of the channel's staff (MLS says
which member sent it, and the roster says whether that account is on
the staff). The server saying an item is gone deletes nothing a device
kept.

Each device also keeps its own history of what it heard, sent or caught
up on, in an SQLite file next to its key store. Who sent each item and
what it says are sealed (XChaCha20-Poly1305) with a key of the device's
own, kept in the key store, never with a room's keys; the file as a whole
is encrypted with SQLCipher like the key store (see above), which also
covers when, how long and whether it was heard. A room's keys can then go
on time while the device's history stays readable, on that device only.
Logging out for good deletes it with the keys.

## Devices and recovery

An account's devices are those on its **signed device list**: every
device's id and signing key, with a version that goes up by one with each
change, signed by the account's identity key. The server keeps the list
and hands it out with the account's directory entry, as it came; it
checks only that the identity key signed it, for that account, and that
it is newer than the one it has.

- A device adds itself to the list when it is linked (it holds the
  account secret then), and only itself. A device that is logged out for
  good comes off: it takes itself off as it goes, or the account's next
  device online does, when it sees that the server no longer has the
  device's certificate.
- Everyone else counts a device as the account's only if it is on the
  newest list they have seen for that account. Their apps remember the
  highest version seen and refuse an older list: for contacts and for the
  account's own list in the saved lists, so on every device and after a
  restart; for other members of a channel, for as long as the app runs. A device that is
  not on the list, or an account with no list, has no place in any group:
  members take it out.
- So the server cannot keep a removed device in a conversation, or bring
  one back, by handing out its old certificate: the certificate alone
  counts for nothing. At worst it can hold back a new list, which keeps
  out a newly linked device, not let anyone in.

A device that has the account secret can:

- link a new device, which shows a code to type on the old one;
- make a recovery key: twelve words (BIP39, 128 random bits). The account
  secret, sealed with a key derived from them, is kept by the server, which
  cannot open it. On a new device, the words get the account back with its
  lists, without another device. A new account gets one at once; making a
  new one replaces the old;
- change the account's keys, for a lost or stolen device: a new account
  secret, the lists sealed again with it, every other device and browser
  logged out, and a new recovery key. The lost device keeps only old keys,
  which no longer open the lists or pass the membership checks. Contacts are
  told the keys changed.

Starting over (new keys, empty lists) is only for when none of these is
possible.

Account and room keys, the keys derived from them, the linking key and the
audio base keys are wiped from memory when no longer used.

## Contact links

An account chooses whose contact requests reach it: anyone, people on
its own server, or nobody new. Its devices apply that, since the server
cannot read a request. A **contact link** lets its holder past the
choice: `heimdall://contact/DOMAIN/NAME#TICKET`.

The ticket is 16 random bytes that the account's device makes, as for a
join ticket. The device tells its own server only the ticket's hash
(`contact_tickets`, `create`), with how long the ticket lasts, how many
people it lets send a request, and a label if the person gave one. The
server keeps the hash with the account, and never the ticket. An account
has at most 100 open contact tickets, lists them, and revokes one or all
of them.

Whoever follows the link puts the ticket in the contact request, inside
the sealed and signed note. No server on the way sees it, the sender's
included. When a request arrives that the account's choice would drop,
and it holds a ticket, the receiving device asks its own server whether
the ticket holds (`contact_tickets`, `use`, with the sender's address).
The server hashes it, compares the hash in constant time with each one
the account has, and counts one use for that sender: asking again about
the same sender, from this device or another of the account's, counts
nothing more. A ticket that has expired, has no use left or is not
known is refused, and the device then drops the request as it would
have. The sender is not told either way.

A ticket gets nobody past a block. The server sees a ticket once, when
it is checked, and never writes a ticket or its hash to a log or to its
audit record.

## Safety words

Two contacts can check that nobody sits between them by comparing safety
words. Each account has a fingerprint: SHA-512 over its identity key and
its address (as a labeled, length-prefixed structure), then 5200 more
rounds of SHA-512 over the result and the key. The first 128 bits are written as twelve words the way BIP39
writes a recovery key (2048 English words, 11 bits each, the last word
carrying four check bits). The two accounts' rows of twelve words are
shown one after the other, ordered by address, so both people see the
same two rows in the same order and can read them to each other. A match
that is not real would take a second key with the same 128 bits for one
of the two rows, about 2^128 tries of 5200 hashes each. Safety words
are not a recovery key and open nothing.

## Channels

A channel's room key comes from its name (normalized, see Pieces) and the
server's domain, so anyone who knows the name can join. The server can
work out a channel's room id too: it refuses to let a channel's room be
made deletable, and an Admin can start a broken or taken-over channel over
(`heimdall-server channel reset NAME`). Members make a new group the next
time they connect.

An **invite-only channel** has a random room key instead, so only those
given it can join. Its creator's device makes the key, and tells the
server only the room id and the channel's first roster of staff: the
server keeps it as a channel (its rosters, rules and bans) without its
name, and lists it nowhere. An invitation never adds a channel by
itself: it waits for the user to join or decline it, unless they chose
to join those from contacts they verified at once. The rules say whether
the channel is invite-only (`private`), and the server refuses
rules that change that.

An Owner can put an invite-only channel on its server's public list,
with its name and a short description. That tells the server, and
everyone who reads the list, those two things and nothing else: the key
stays random and unknown to the server, and nobody joins by the name.
Someone who finds the channel there asks to join. The channel's server
shows the request to the channel's Admins and Owners, and one of them lets the
asker in with an ordinary sealed invitation, or declines with a sealed
note that names nobody.

The key alone lets nobody new in. A new member needs a **join ticket**
as well: 16 random bytes that the inviting device makes and keeps to
itself. The device tells the channel's server only the ticket's hash
(SHA-256 over a label and the ticket) and the public half of the
ticket's key (an Ed25519 key whose seed is a SHA-256 over another
label and the ticket), with how long the ticket lasts, how many
accounts it lets in, and a label if the person gave one. The server
keeps the hash and the key with the room's id, who made the ticket,
the label as written, the expiry and the uses left. Members invite
others
with a link, `heimdall://channel/DOMAIN/NAME#KEY.TICKET`, key and ticket
both in the fragment, or with a sealed inbox invitation carrying the
key, the channel's name and a ticket for one account, all signed.

When an account that is not a member opens the room, its device signs
for the ticket twice: with the account's identity key, and with the
ticket's key. It sends that with its proof of the room's key, and
never the ticket. The server finds the ticket by its hash, checks the
second signature against the ticket's key, and counts one use, in one
step, so that two accounts cannot both take the last use. A ticket
that has expired, has no use left, or is not known is refused, and so
is no ticket at all. An account that is a member, which it stays for
365 days after it last opened the channel, or is on its staff, opens
it without a ticket. A ticket lets one account in once: an account
that left or was kicked does not come back with the ticket it joined
with. No server ever sees a ticket. The server that hosts the channel
learns only that the ticket with this hash was used to join a room it
knows by id. It never writes a ticket's hash or key to a log or to its
record of staff actions.

Any member may make a ticket unless the channel's rules say that only
its staff do (`no_member_invites`), which only the channel's
Admins and Owners set. The maker's device signs the ticket with the
account's identity key: its hash and every one of its terms (how long
it lasts, how many it lets in, whether it is a guest pass and for how
long, whether it is listen-only, and its label), with the room, the
maker's address and the time. The server takes no ticket without a
signature, and checks a staff member's against the signed staff list.

The members' devices check every ticket's signature themselves, and
take nobody into the group of an invite-only channel without one. A
new member's device signs for the ticket it joins with (`accept` in
`open`), gets the ticket's signed record from the server, and puts the
record and what it signed into every change that brings it into the
encrypted group, under its own signature and sealed with the room's
key. A member's device that applies such a change keeps the newcomer
without a ticket only if the account had a device in the group just
before, or is on the signed staff list with the key in its
credential. Anyone else stays only if the record is for this room and
was signed by an account that had a device in the group just before,
or is on the signed staff list, with the identity key the device
knows that account by, that account may make such a ticket under
the rules, and what the newcomer signed carries a signature by the
ticket's own key. Otherwise the device takes the newcomer out of the
group, as it does someone the rules ban. So the key alone gets nobody
into the group, whatever the hosting server lets in. A server that
passes a member's requests on cannot make a ticket in that member's
name, staff or not, and cannot change a ticket's terms: the members'
devices put out whoever joins with it. The hosting server has every
ticket's record, and still lets nobody stay with one: only a device
that holds the ticket itself can sign with the ticket's key. A member
who was kicked, or who has no
device left in the group, therefore needs a new invite link.
`protocol.md` has the rule in full, and what it leaves to the hosting
server.

The channel's Admins and Owners list the open
tickets and revoke one or all of them. Revoking changes no key, bans
nobody, and leaves the members where they are. A ticket is revoked
when its maker leaves the channel, is kicked or banned from it, or is
blocked from it by the server's staff. A channel
that moves to a new key starts with no tickets: those of its old room
do not open the new one. Its members come into the new room's group
with a ticket that the move itself carries (below).

### Guest passes

A join ticket can be a **guest pass**: its maker gives it a length, at
most 30 days. Whoever joins with it is a member for that long, counted
from the moment of joining. The server that hosts the channel keeps the
end with the membership, tells the room who is a guest until when
(`passes`), and at the end puts the guest's connections out
(`guest_ended`), forgets the membership, and tells the room
(`guests_ended`). The account then opens the channel only with a new
ticket. An Admin or Owner of the channel can make a guest a member
whose time does not end, with a signature the server checks
(`keep_guest`).

A link to a guest pass says that it is one, and for how long
(`?guest=SECONDS`), and the app says so as it joins. The guest's
device signs for the pass with the account's identity key, as it does
for any ticket (`accept` in `open`): this account joins this room as a
guest for this many seconds from now, with the ticket of this hash. The server takes a
guest only with that signature, checks it against the key the account
publishes, keeps it with the membership, and hands it to the channel's
members, with `passes` and again with `guests_ended`.

Each member's device takes an ended guest out of the encrypted group,
as it does someone the rules ban, so the guest's devices get no key
for what is said afterward. It does so on the guest's own signature,
not on the server's word:

- The signature checks out against the guest's identity key as the
  device knows it, from the directory or from the contact's pinned
  keys.
- By the device's own clock, the time signed for is over, and has not
  been over for more than a day. After a day an old signature does
  nothing: the account may have joined again with another ticket.
- The channel's signed rules do not say that an Admin made the guest a
  member since (`kept` in the rules). An Admin's device adds the account
  there, with the time, when it keeps a guest. An entry stays for as
  long as the list has room, at most 200 entries.
- The account is not on the channel's staff.

So a server that hosts a channel cannot put a member out of the group
by saying a pass ended: it would need that member's signature for a
pass. What stays the server's word is when it puts a guest's
connections out of the room, which it can do to any account.

The signature says that the account joined a room as a guest. It is
kept by the server that hosts the channel, which knows that already,
and it proves nothing of what anyone said. A guest whose device does
not sign is not let in.

A guest who left still holds the room's key. So the channel moves to a
new key, as after a ban, but not once for each guest: the server tells
the connections of the channel's Admins and Owners that a move is due
(`key_move_due`) no sooner than an hour after the channel's key last
moved, and one of their devices moves it. Guests whose passes end
within the hour are covered by one move. Until an Admin's or Owner's device is connected, no move
happens: the ended guests are out of the room and out of the group,
and hold a key the server takes from nobody without a ticket.

### Listeners

A **Listener** is a member who hears and reads in a channel, and does
not talk, write or react. A Listener is in the encrypted group as any
member is, and counts among those who can hear.

The channel's Admins and Owners make a member a Listener, or a full
member again, in the signed rules (`listeners`, at most 1,000). The
rules hold a short mark of each address, 16 bytes of a hash, so that a
thousand Listeners fit in a channel's rules with room to spare; a
device finds out whether an address is listed by making its mark. The
server that hosts the channel refuses a Listener the floor, messages
and nudges (`listen_only`). Rules are signed by an Admin or Owner
under the newest roster, so nobody else, the server included, can take
a Listener off the list or put a member on it. Someone on the
channel's staff is no Listener, whatever the list says.

Each member's device takes nothing new from a listed Listener: no
audio, no message, no reaction, whether it comes live or a server kept
it. So a server that ignored the rules could not let one talk, and a
Listener's device cannot get anything through by lying about when it
was sent, with or without a server's help: no time in the content
decides anything. What a device already has from the account stays.
What it does not have yet, it does not take while the account is
listed, also if the account said it before being listed. That is the
price of not trusting any clock but the order in which a device itself
got things. When an Admin makes the account a full member again,
devices take what it sends from then on, and what a server kept from
it.

A join ticket can be **listen-only**: whoever joins with it is a
Listener from the first moment, and the link says so (`?listen=1`). No
Admin's device may be connected then to sign rules. The joining
device's own signature for the ticket says that it is listen-only, and
the ticket's maker signed that term. The server keeps the joiner's
signature with the membership, holds the account to it, and hands it
to the room (`passes`). Each member's device holds the account to it
on that signature, which it checks against the account's identity
key, and never on the server's word alone: a server cannot silence a
member by naming them. A device keeps the signature while it has the
room open, so a server that stops naming the account frees nobody on
the devices that saw it. A device that never got the signature, from
`passes` or with the change that brought the account into the group,
does not hold the account to it: there the hosting server's refusal is
what stands.

`clear_listener`, signed, has the server forget that the account
joined with a listen-only ticket. The Admin's device then signs rules
that list the account under `kept` with the time, and devices no
longer hold the account to a signature from before that time.

What the joiner signed names the room. When the channel moves to a new
key (below), the signature says nothing of the new room. So the Admin's
device that moves the channel puts every account in the group that it
holds to a listen-only ticket on the list of Listeners in the rules it
signs for the new room. From then on the account is a Listener by the
staff's signature, as one the staff listed, on every member's device.
To make it a full member, an Admin's device takes it off the list and
sends `clear_listener` too, since the server still has it as one who
joined with a listen-only ticket. An Admin's device lists only the
accounts whose signature it was handed: see Limits.

### Moving a channel to a new key

A key handed around cannot be taken back, so a channel moves instead: to
shut out someone banned from an invite-only channel (who still holds its
key, and may hold a join ticket for another account), to shut out
someone kicked with a change of key (below), or to
make a channel invite-only or public. An Admin's device first looks up
whoever is in the group and waits until everyone in it checks out, as for
audio and text: nobody the rules shut out, nobody whose keys or devices
the directory does not list, no contact whose changed keys wait to be
accepted. Then it makes a new room key (for going public, the one the
name gives) and a `MoveNote` with the new key, seals the note with the
old room's notes key of the current epoch, so only the members of the
group at that moment can read it, and asks the server to move the channel
(`move_channel`), with rules signed for the new room and the Admin's
signature over the old room, the new room and the rules' version.

The server moves the channel's rosters, rules and bans to the new room.
It keeps the old room for 90 days only to hand out the note and the
commits leading to it, and refuses anything else there. Members check the
move's signature against the identity keys of the staff they trust for
the channel (kept in their saved lists), follow it, and carry their own
history over. Anyone else who opens the old room, with an old invitation,
an old link or the banned person's key on a new account, gets a note they
cannot open. Stored history on the server stays behind and goes.

The group does not move: the new room starts a new group, and each
member's device joins it by itself, as it joins any room. In an
invite-only channel a device joins a group only with a ticket, so the
note carries one for the new room (`pass`), signed by the Admin who
moves the channel. Every member who can open the note has it, shows it
in the new room, and keeps it for as long as the channel is there. A device opens
nothing that was sealed before it joined. So for the first seconds after
a move, a device holds the text messages its user writes there until
the accounts that were connected to the old room are in the new group,
for 10 seconds at most, and then sends them. A member who was not
connected when the channel moved joins when its device next connects,
and cannot open what was sent in the new room before that: see Limits.

#### Kick and change key

A kick takes an account's devices out of the group and has the server
forget the membership. The channel stays in its room, so the ticket
the account once joined with still names that room and still carries a
signature the members' devices take. The server refuses it, because it
was used. The members' devices cannot tell that it was used. So after
a kick alone, keeping the account out is left to the server that hosts
the channel.

An Admin or Owner of an invite-only channel can kick with a change of
key instead: the device kicks the account, and at once moves the
channel to a new key, as above. It makes the move only once none of
the account's devices is in the group, and takes them out itself if
they still are. The move note is sealed for the group as it is then,
so the kicked account cannot open it and gets neither the new key nor
the ticket the note carries. The ticket it joined with names the room
the channel left, and the members' devices take nobody into the new
room's group with it. Without a ticket for the new room they take
nobody in at all. So the account comes back only with a new invite
link that a member makes for the new room, whatever the hosting server
does.

A device refuses this for someone on the channel's staff, who come
into the group with no ticket: they are taken off the staff first. It
refuses it in a public channel, whose key comes from its name. A
Moderator can kick, and cannot move a channel.

### Welcome messages

A channel's welcome message is sealed for its members, not put in its
rules. An Admin writes it as a `WelcomeNote` (the text and a random
nonce), puts the SHA-256 of that in the signed rules, and seals it with
the room's notes key of the current epoch, under its own binding, so it
cannot pass for anything else. The server keeps a few sealed copies per
room and sends them after `opened` and whenever one changes. When the
group moves to a new epoch (someone joins or leaves), a member whose copy
is older seals it again for the new one, once everyone in the group
checks out: the server takes a copy for a newer epoch from any member, and
a different message in the same epoch only with an Admin's signature. A
newcomer reads it once a member who has it has been online since they
joined. Members take only a copy whose hash the signed rules pin, so the
server cannot hand back an older or different one, and keep it on the
device, sealed like stored history.

The server cannot read a welcome message, but in a public channel it can
join and read it like anyone else; in an invite-only one it cannot.

## Channel moderation

A channel's staff are accounts: its Owners, Admins and Moderators. Each
signs what they do as staff with their own account's **identity key**.
There is no key that the staff share.

- **Rosters** say who the staff are: each one's address, identity key
  and level. A Moderator puts a connection out of the room, deletes a
  stored item and talks over someone. An Admin does that, bans, changes
  the channel's rules and chooses its Moderators. An Owner does
  everything: chooses its Admins and Owners, makes it public or
  invite-only, and closes it. Nobody acts on someone above them. The
  channel's creator signs the first roster, naming themselves, when the
  channel is made. Every later roster is signed by an Admin or Owner of
  the one before, and carries its number in the chain and the hash of the
  roster before it (the first carries a value made from the id of the
  room the channel was made in). So the rosters form one chain from the
  creator on: a roster cannot be moved to another place or another
  channel, and nobody who may not change the staff can add to it. Putting
  someone on the staff, or taking someone off, is one more roster.
  Someone who was taken off holds nothing that still works, and nothing
  has to be handed to the staff who stay. A channel has at most 64 staff;
  the server keeps the newest 128 rosters.
- **Rules**: the talk time limit, banned addresses and servers (a server is
  written `@example.net`), the only servers whose people may be in the
  channel if its staff list any, how long history is kept,
  the welcome message's hash, the least and most voice quality members
  send at (kept to by their apps, as the server cannot see the audio),
  whether the channel is invite-only, its Listeners (a mark of each
  address), and the guests and ticket Listeners an Admin or Owner made
  full members, each with the time. The
  rules are a signed document with the channel's room id, a version that
  only goes up, and the number of the roster they were signed under. Only
  rules signed by an Admin or Owner of the newest roster, under that
  roster, count, so they cannot be moved to another channel or rolled
  back, and someone who was taken off the staff cannot sign new ones. A
  new roster always comes with
  the rules signed again under it. Each device keeps the highest version
  it has seen for a channel in its vault and takes no rules with a lower
  one, so a server cannot give a device back rules it has moved on from.
  The rules are not chained to the ones before, as rosters are: a chain
  would not stop a server from holding new rules back from a device that
  has not seen them, which is the one thing the version does not stop
  either. Until such a device gets the new rules, it acts on the old
  ones. A device reads the rules without what their lists cannot hold,
  and takes none that are longer than 64 KiB, whoever signed them.
- **Taking the floor** from whoever is talking, **putting a connection
  out** of the room, nudging the channel, setting the welcome message,
  deleting a stored item and moving the channel: signed together with the
  connection's challenge, so they cannot be replayed on another
  connection. For a channel that another server hosts, the signer's own
  server passes the request on, so the signature also covers the hosting
  server's domain, the signer's address and the time. The hosting server
  takes it only from that account, within 2 minutes of its own clock,
  and once: the signer's own server cannot use it for anyone or anything
  else (see [federation.md](federation.md), "A channel's staff on other
  servers").

Every signature names its signer's key, or is checked against the key
of each of the staff in turn, so what one of the staff did can be traced
to that account.

Members pin the roster, so a server cannot slip in staff of its own:
the first roster chain a member sees for a channel is trusted (as a
contact's key is the first time), and after that only rosters that follow
from the pinned one in an unbroken chain. The pin and the staff's keys
are kept in the account's saved lists, so all its devices follow the same
chain and know the staff before the server says anything. A chain that
does not follow is ignored, with its rules, and the user is told. The
creator pins the first roster at the moment of making the channel.

The server enforces the talk time limit, taking the floor and putting
connections out by checking signatures against the keys of the newest
roster it kept, each roster of which it checked as it came in. It knows
whose each connection is (see `privacy.md`), so it also enforces bans and
server rules: it refuses to open the channel for an account the rules
rule out, and puts it out as soon as new rules do. The members enforce
them too: each takes anyone they rule out out of the encrypted group and
holds audio and text while such a member is in it, so a server that
ignored the rules still could not let a banned person listen.

Nobody on the staff acts on someone of their own rank or above, only on
those below: an Admin does not put out or ban another Admin or an
Owner, and an Owner does not put out or ban another Owner. The server
that hosts the channel refuses a request to put out a connection of
such an account, and refuses rules that keep out such an account which
the rules before them let in, by a ban of the account, a ban of its
server or a list of servers. A staff member's own other device is
theirs to put out. Rules are signed whole, so the server compares the
new rules with the ones before: rules that go on keeping out someone
who was kept out before are signed again by whoever changes anything
else, of any rank that may sign rules. A member who checks rules later
has no earlier rules to compare, and so holds them only to this: rules
that keep out someone above their signer do not count. To ban one of
their own rank, an Owner first changes the staff list, which only an
Owner can do: the change that takes someone off the staff or moves
them below the signer can carry the ban.

All of this is built to work across servers: rosters and rules name
people by `name@domain` and identity key, and any server or member checks
them by signature, not by trusting the server that holds them.

**Solo** is on the device only: while it is on, talks in other
conversations are not played or announced.

## Profiles

An account's display name and status message are its **profile**
(`heimdall_e2ee::profile`). The account keeps a random 32-byte **profile
key** and a version number in its vault. To publish, a device signs the
address, the version and the profile (JSON) with the account's identity key
(`"Heimdall 1.0 profile"`), pads the signed profile with spaces to a
multiple of 512 bytes, so its size says little, and seals it with
XChaCha20-Poly1305 under a key derived from the profile key (HKDF-SHA256,
`"heimdall profile v1"`), bound to the address as associated data
(`"Heimdall 1.0 profile seal"`). The server stores the sealed bytes, at
most 2 KiB, and hands them out with the account's directory entry; the
server forgets them when the account's keys change.

The profile key and its version reach:

- **contacts**, in the contact invitation, whose identity-key signature
  covers them, so nobody can swap in a key of their own;
- **members of each conversation**, in the presence notes sealed for its
  group (`profile` beside the availability).

A device opens a profile only with a key it was given for that address,
checks the identity-key signature and the address, and keeps the newest
version it opened: a version lower than one seen is refused, and one
higher than the profile it has makes it fetch the profile again. A new
display name or status message is a new version under the same key. When
a contact is removed, the account moves to a new key, re-seals the profile
and passes the key on in a new invitation to each remaining contact and in
its rooms' presence notes, so the removed contact cannot open what it says
from then on.

An invisible account posts no presence notes, so the members of its
channels who are not its contacts get the key only once it shows itself
again; until then they see its address.

## Who can hear

Each device counts a conversation's listeners from its own copy of the MLS
group (`heimdall_e2ee::audience`): the distinct accounts, other than its
own, that have a device in the group whose credential passes the checks of
Who belongs. That is everyone who gets the keys to what is said, online or
not and invisible or not; the server's word plays no part. The online
count is a hint from the presence notes. Comparing the accounts in the
group before and after each commit tells who joined and who left. A device
remembers who was in each invite-only conversation when its account last
spoke there, and warns before the next talk if an account it has not
verified joined since. In a contact's conversation any account besides the
two of you is named in a warning; such a device is also one that fails Who
belongs, so it is taken out.

## Echo

The Echo test contact uses a random key made at login that never leaves the
device: the server plays the sealed frames back, and only the app opens
them.

## Limits

- The first time you add someone, you trust the identity key the server
  gives for them. A hostile server could give a false one then; comparing
  safety words shows it. After that, a change of key is announced.
- Members of a conversation share its audio keys, so one member could make
  audio that looks like another's. Who is talking comes from a signed note
  with the request to talk. Text is signed message by message by the
  sending device, so it cannot be passed off as someone else's.
- Text messages and notes (talk, presence, status, nudges) are not
  deniable: anyone they were sent to can show a
  third party, with the signatures, that your account's device sent them.
  Voice is deniable: any member holds the keys that made it. Heimdall adds
  nothing that proves authorship, and abuse reports carry no signatures.
  This is revisited if a deniability extension for MLS becomes a
  standard.
- The server sees which accounts are in which room while connected, and
  when and for how long someone talks there (see `privacy.md`).
- The server sees the size and the time of every voice packet. They
  tell it the settings of the talk and nothing of the words:
  - **Sizes.** Every quality is a constant bitrate: Opus is set to a
    hard constant bitrate (not variable, not constrained variable),
    and Codec2 frames are 8 bytes each, or 6 at minimal quality. A
    packet's sound is as many bytes as its quality and its length make, whatever is said in it:
    30 bytes for 10 ms at standard quality, 60 for 20 ms. Where a
    packet carries the packet before it too (every quality below
    standard), that copy is the same size, and the first packet of a
    talk carries itself twice. Sealing adds
    41 to 45 bytes, by how many packets the device has sealed since
    it started and how often its key store has started. Two talks
    with the same settings, one of speech and one of silence, give
    packets of the same sizes. Tests hold this for the encoder and
    for sealing.
  - **Silence.** The apps do not skip silence. Opus's own silence
    saving (DTX) is off, and noise suppression makes gaps quiet but
    still sends them. From the first packet of a talk to the last,
    packets leave at an even pace, so the server does not learn where
    the pauses between words are.
  - **Starts and ends.** The server learns when a talk starts and
    ends. With a push-to-talk key that is when you hold the key. With
    **Voice activity** on, the app starts a talk when you start to
    speak and ends it when you have been quiet for the hang time you
    set. So the server learns your pauses that are longer than the
    hang time. Use a push-to-talk key where that matters.
  - **Quality and packet length.** The size and pace of packets show
    which quality and which packet length a talk uses. Both are
    settings. When you leave them to the app, it changes them only by
    what it measures of the network: packets lost, the round trip and
    how much it varies, and how fast the connection takes data. It
    never looks at the sound to choose. So a change tells the server
    that your connection got worse or better, which it mostly sees
    anyway, and nothing of what you say. A change happens between two
    packets, and every packet after it is again one size.
  - **A talk's length.** How many packets a talk has says how long it
    is, live and in stored history.
- A member who leaves a channel deletes its keys but stays listed in the
  group until another member takes it out, which they only do once its
  account no longer checks out.
- A device that is taken out of a group stops getting the audio from the
  server at once, but can still decrypt until a remaining device commits its
  removal, which happens as soon as one is online.
- A device that joins while someone is talking may miss the start of that
  talk.
- Someone who copies a device's keys (from its key store) can open
  everything in the current epoch, and everything after until that device
  next makes a commit: at most about a week and a day, or 100 text or
  voice messages sent, while the device is running. A device that is switched off
  renews nothing until it is on again.
- Text of the last 64 epochs can still be opened by a device that has not
  yet opened it: the message keys for those epochs stay in its key store
  until 64 newer epochs have passed, however long that takes. Someone who
  copies the key store can open stored messages of those epochs that the
  device never opened. Messages it did open have no key left.
- Every linked device holds the account secret, so a device that was
  taken off the device list could still sign a list with itself on it if
  whoever holds it also controls the server (or can log in as the
  account). The device list stops the server alone from keeping a removed
  device; for a device that may be in the wrong hands, change the
  account's keys.
- For a channel member who is not a contact, the newest device list
  version seen is remembered only while the app runs. After a restart
  the server could hand out an older list of theirs once, with a device
  they had removed, until a newer one is seen.
- A member who was away while a channel's staff changed, and comes back
  after the channel also moved to a new key, cannot check the move: the
  old room no longer has the rosters that lead from the staff they knew
  to the one who signed it. The app says so and does not follow; they
  need a new invitation.
- A removal nobody called for cannot be refused (see Who may take whom
  out): it is reported, and the device joins again. Someone who keeps at
  it can keep a group busy rejoining until an Admin bans them.
- For five minutes after a talk starts, the server could play that whole
  talk, note and audio as they were, to a device of the room that did not
  hear it the first time (it was offline, or the device was just linked).
  It cannot change or reorder what was said, mix it into another talk, or
  play it later than that.
- A member can post an epoch mark that is false, so that the others are
  warned of a split that is not there and stop sending. No check on the
  mark tells it from a real split: the reader is not in the group the
  mark claims. The warning names that member as the one who differs,
  and it ends when the conversation's staff take them out, or when the
  member sends a text message that shows it is in the reader's group
  after all (see "Noticing a split group").
- When a channel moves to a new key, a member whose devices were not
  connected at that moment cannot open what is sent in the channel
  between the move and their device joining the new room. Nothing can
  be sealed for a device before it joins, and devices join by
  themselves, with no key packages kept for others to add them with.
  Carrying the group itself over to the new room would close this. It
  is not built: a group is bound to its room, which each member's
  credential in the group names.
- After a kick alone from an invite-only channel, the server that
  hosts the channel is what keeps the kicked account out. A hosting
  server that works with that account could let it in again with the
  ticket it once joined with, or with the ticket a move carried, for as
  long as the ticket's maker is in the channel or on its staff: the
  members' devices cannot count a ticket's uses, and no time in it is
  one they can trust. **Kick and change key** closes this for the account
  that is kicked. It costs a move: every member's device changes keys,
  and a member who was not connected misses what is sent until their
  device joins. A ban holds without it.
- In an invite-only channel, a member whose devices are all out of the
  group comes back by itself only while the ticket it joined with
  still checks out: its maker is on the staff, or still has a device in
  the group. If a plain member invited you and has left since, and
  another member takes every device of yours out of the group, or the
  group is made again, you need a new invite link. So here an ordinary
  member can keep another out until someone invites them again. The
  devices still say who did it.
- A device judges a join when it applies the change that made it. A
  device that comes into the group later does not judge the joins
  before its own, and relies on the devices that were there. Nobody
  judges the device that made a group, or made it again.
- A device holds someone who joined with a listen-only ticket to
  listening only when it has what that account signed. A device that
  was in the group when the account joined has it from the change
  itself. A device that joined later has it only if the hosting server
  hands it over (`passes`). A hosting server that leaves it out frees
  the account on those devices, where only the server's own refusal
  stands. The same goes for a move: an Admin's device that was never
  handed the signature does not list the account as a Listener in the
  new room. To hold such an account on every device whatever the
  server does, an Admin makes it a Listener in the channel's rules.
- On a desktop, a link to an invite-only channel or to a contact
  holds a join ticket or the room's key. When you open such a link
  from another program, the desktop starts the app with the link as
  an argument, which other programs of the same user can read while
  that copy runs. The copy hands the link to the running app and ends
  at once, or starts the app again without it. The desktop builds
  that command line before any code of the app runs, so the app
  cannot keep the link off it. Pasting the link into the app avoids
  it. Android hands links over without a command line.
- The server can drop epoch marks, as it can drop any note. Members then
  do not learn of a split from the marks, though they still stop
  understanding each other.
- The server can always claim a room has no group, so that the next device
  makes a new one, as starting a channel over does. Devices then take out
  anyone who should not be there, as for any group.
- A member who sees a channel for the first time takes the roster chain
  the server gives. A hostile server could give a new member a chain of
  its own then; members who saw the real one refuse it.
- A public channel is open to anyone who knows its name, the server's
  operator included: its room key comes from the name. Bans keep people
  out, but not the server itself.
- Someone who had your profile key keeps it until it changes, which
  happens when you remove a contact. A member who leaves a channel can
  still open your profile until then, and so can anyone who left your
  conversations, though they get no new versions from presence notes.
- Who can hear counts a device that left a public channel until someone takes
  it out of the group (see above), as it is still in the group.
- Being invisible hides presence from the others in your rooms, not from
  the server, and not your membership: your devices stay in the groups.

## Possible next steps

- Announcing a contact's new devices, not only new keys.
- Dropping the text keys of past epochs by age as well as by count.
- MIMI, for conversations across servers. [Federation](federation.md)
  is built on these same MLS groups in the way MIMI lays out, with the
  conversation's hub ordering commits. The hub is the server that hosts
  the conversation: for a channel the server it was made on, and for two
  contacts the server of whoever added the other first. MIMI's own
  message formats are not used: none of its documents is an RFC yet.
