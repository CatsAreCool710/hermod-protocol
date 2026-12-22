# How Hermod encrypts talk

All audio and text is end-to-end encrypted. It is sealed on the sender's
device and opened only on the other members' devices. The server passes
it on without being able to open it, and keeps the groups of devices in
order without holding content keys.

Each room keeps its own challenge and verified device binding.
The session id selects that binding and grants no authority by itself.

Both private succession signatures use the existing account signing
keys with separate purposes. They refer to the invitation by its
verified place digest. They contain no room key or ticket and confer
no access to past or future content.

From the saved pin, verify the candidate's ordinary self-join
and its sealed note against the occupied leaf. Check the issuer
under the rules at admission, the account acceptance, proof of
ticket possession and any later change of eligibility. Compare
the independently derived place with the transfer. A repeated
leaf index cannot substitute for the original admission. Keep
the old pin if any required history is missing.

After a change of room key, open the self-join with the key of the
group that accepted it. Verify the invitation and acceptance with
the original room id from the same channel's verified history.
Never infer that id from a matching name or an unverified reply.

A device generates a fresh in-memory OpenMLS HPKE recipient for
one succession request. Bind the seal to the signed request and
check the host signature on the request and ciphertext digests.
A lost reply needs a new recipient. Neither room nor history keys
participate. Verify every signed link before using the new roster.

The host selects the still-active grant at closure. A device
matches both signatures to the exact grant, verifies the signed
standing history and checks its own evidence of the continuing
place. It refuses a known cancellation even when every signature
on the delivered link is valid.

A linked replacement requires both account keys to sign the same
identity change. The previous key must also authorize that exact
roster and the rules signed under the replacement key.

A last-member decision uses the caller's verified MLS admissions
and the host's current membership records. A signed last-member
confirmation cannot authorize unconditional channel deletion.

Replacing an identity never transfers trust or room secrets. Check
changed pins explicitly, obtain new mutual consent for contacts and
admit each new device separately. The old identity's removal evidence
includes the signed retirement and the exact change it covers. A
linked change needs both signatures. A confirmed start-over can
exclude the old key without granting the new one a place. Keep local
history and wait for verified settlement before enabling output.

The signatures cover the digest of the full ordered review across
all pages. A staged roster alone cannot authorize any change or
transfer a room key.

For contacts, the inviter places a signed offer inside the padded
inbox seal. Its digest is also covered by the invitation signature.
The other account signs that exact offer on acceptance. The host
sees the two consents on confirmation. They grant no MLS secrets.
Devices still check the joining credential and device list. Only
the two confirmed account lifetimes may participate.

The app side is in `crates/hermod-e2ee`. The server side is in
`crates/hermod-server/src/rooms.rs` in the hermod-server repository.
The messages are in `crates/hermod-proto` (protocol version 1, QUIC
ALPN `hermod/1`). The [privacy design](privacy.md) covers the rest:
accounts, devices, rooms and what the server can see.

In this page, a voice message is what someone says in one go, live or
stored: from pressing the push-to-talk key to letting go of it, or, with
**Voice activity** on, from starting to speak to falling quiet. The code
calls it a turn (`turn`), and its id a turn id.

## Pieces

- **MLS** (Messaging Layer Security, RFC 9420), through the OpenMLS
  library, keeps a shared secret among a changing group of devices. Every
  change is a *commit* that moves the group to a new *epoch* with fresh
  keys: a device joins, a device is taken out, or a device renews its own
  keys. Devices that left cannot follow, and new ones cannot read what
  came before.
- **Text** is sent as MLS application messages (`PrivateMessage`,
  RFC 9420 section 6.3). Each has a key of its own, used once. Each is
  signed by the sending device and padded, and its sender is encrypted
  too.
- **SFrame** (RFC 9605) seals each audio packet with AES-128-GCM, as
  RFC 9605 section 5.2 describes for MLS. A base key is exported from the
  group's current epoch, and each packet's key is derived from it and the
  packet's key id (section 4.4.2). The key id names the epoch, the
  sender's place in the group and a context the sender picks, so every
  sender has keys of its own. Audio and notes have keys and counters of
  their own, and each audio packet is bound to its voice message (see
  [Voice messages](#voice-messages)), so neither passes for the other.
- **AES-SIV** (RFC 5297) wraps every SFrame packet once more. The SFrame
  header names the sender's place in the group, and the wrap keeps the
  server from reading it, live or from what it stores.
- The MLS cipher suite is `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Every voice quality is a constant bitrate: Opus runs at a constant
  bitrate, and Codec2, at the two lowest qualities, has frames of one
  size. So the size of a sealed packet does not follow the speech in it,
  and does not give away what is said. With a variable bitrate, sizes can
  give away what is said, even encrypted. [Limits](#limits) says what the
  sizes and times do tell.
- **Padding** keeps sizes from saying what is sealed. Text is padded to
  a multiple of 256 bytes, and a profile to a multiple of 512. Notes
  (talking, presence, status, nudges and the rest) and epoch marks are
  padded to 256 bytes, or past that to steps of 1 KiB, with the length
  first and zeros after. A note too long to fit in a room post once
  padded and sealed (4,096 bytes) is not sealed. A note that opens but
  is not padded so is not taken.
  Every note left in an inbox (an invitation, a contact request, a
  report to a channel's staff, a declined request to join) is padded so
  that, sealed, it is exactly 4,096 bytes, and servers refuse one of
  any other size. So an invitation to a channel looks like a contact
  request, and a channel's name does not show in its length.
  The vault is padded to a multiple of 16 KiB, so its size says little
  of how many contacts and channels it holds. The read marks are sealed
  with a key of their own, made from the account secret apart from the
  vault's, so neither opens as the other, and padded to a multiple of
  1 KiB. A read note, what one device read or heard a moment ago for the
  others, is sealed with the same key apart from the marks, and is
  always 256 bytes. Sealed self-join copies and GroupInfo are
  padded to a power of two starting at 4 KiB, within their size
  limits. The tree and public handshake have visible sizes.
  Epoch marks are sealed with a binding of
  their own, so a mark never opens as a commit. A channel's welcome
  message and its move note, which the server keeps, are padded to steps
  of 1 KiB, within what the server takes.
- **Signatures** outside MLS are Ed25519: device certificates, device
  lists, channel staff lists and rules, staff actions, invitations and
  room proofs. Each is made over a structure built like MLS's
  `SignWithLabel` (RFC 9420 section 5.1.2), encoded with `tls_codec`: a
  label (`"Hermod 1.0 "` and what is being signed), then the fields,
  each with its length in front (`keys::signed`). So a signature for one
  purpose never passes for another, and no two lists of fields give the
  same signed bytes.
- **Names** are compared, and room ids made from them, in one normalized
  form: PRECIS (RFC 8264, with the profiles of RFC 8265 and 8266, through
  `precis-profiles`). Account names use `UsernameCaseMapped`, and channel
  names `Nickname` (case folded, spaces trimmed and collapsed). Names the
  profile refuses are not accepted, so two names that look the same are
  the same account or channel.

## Groups

A private restart invitation lookup uses a fresh OpenMLS HPKE
recipient for each signed request. The host seals one existing
record to that key. The response signature binds the request
and ciphertext. Opening the reply gives no authority to approve
a restart or share a key. The recipient verifies the original
admission against its own history.

For a private restart the same device authenticates the old and
new room bindings and signs their challenges, the exact submission
digest and the new room's auth key. The auth key checks the room
id. It cannot open the sealed group or decrypt messages. A staging
signature grants no access. Activation still needs verified coverage
and the Owner's signature on the unchanged rules.

The starter records the previous signed head's verified fields,
frozen digest, new attempt, first head digest and submission digest
in the encrypted device store with the tentative group. A restart
after a crash looks up the exact previous creation and generation.
It rechecks the draft or settled first head. The local index and
temporary room key are deleted together on rejection or once the
accepted room has been saved. The index cannot authorize a start.

Rotation or succession can cancel a pending review. Check the same
predecessor, a strictly newer removal or control revision with neither
revision going back, and fresh coverage and eligibility. Only then
can the same device replace its tentative attempt. Save the new draft
and erase the cancelled group's keys and signer in one transaction.
Never replace a settled destination this way.

There is one group per conversation, in the conversation's room (see
[Rooms](privacy.md#rooms)): a channel, or two contacts who added each
other. The room key protects current joining material, admission notes
and a second copy of every self-join (XChaCha20-Poly1305 under the
room wrapping key). The hub and a federated follower can see member
credentials, leaf positions and approximately when keys change, even
for offline devices in contact rooms. A public channel's name also
lets the server derive its room key.

Audio and text stay sealed either way. Their keys come from the group's
secrets, which no commit or GroupInfo gives away.

Each group has an id of its own: the room id and 16 random bytes. A room
that is started over gets a new group with a new id. That is how a device
tells the new group from the old one.

Every app install is a member in its own right, so someone on a computer
and a phone is two members. A member's credential names its address and
device, and carries the device's certificate, signed by the account's
identity key.

## What the server does

The hosting server maintains the public tree with OpenMLS. It checks
membership credentials and signed heads and refuses every Add, by value
or reference. One external sender can propose only a Remove. The server
has no MLS member secrets. It cannot check private seals, path decryption,
membership tags or secret confirmation. Its acceptance alone never
authorizes sending.

At creation the starting GroupInfo exposes a joining key.
Freeze that epoch even on a failed upload. Permit only the mandatory
member advance before joins or content. Keep the successor GroupInfo
sealed. The latest public tree can be fetched separately. Compare
all admission pages for that snapshot with the occupied OpenMLS leaves.
A page alone gives no right to join or receive history. Regular
changes do not upload another tree.

## What a device does

A member verifies the old head and proposals, stages the commit, checks
the resulting public state and applies it against its own secrets.
Keep each draft until the exact attempt is settled. A later revision,
late response or lost answer cannot confirm another change.

A joiner opens the room seal and checks the signed context, group,
epoch, tree hash, credentials and external sender before it attempts
an external commit. A device that kept its membership signer may
replace its own exact admission. A fresh signer cannot displace it.
If the snapshot fails, preserve the current group and request repair.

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
- the newest heads of key logs the device has, at most 8
  (`MAX_MARK_HEADS`), for the members to compare
  ([split views](#key-transparency));
- the time, and the device's signature over all of it and the room.

The mark is sealed with the room's key, not the epoch's, because the
members who must read it are the ones who no longer share an epoch's
keys. It starts with the four bytes `HEM1`, which tell it from a sealed
note. The server passes it on like any note. After its epoch changes,
and with its presence, a device posts its mark after a random wait of
up to 3 seconds, so the marks do not all show the moment each device
applied the change. A mark that answers someone, or checks a split
again, goes at once.

A device takes a mark only from a device in the group as it has it, not
more than 5 minutes old. A mark for another epoch says nothing: one of
the two has not caught up. A mark for the same epoch with another
authenticator means the group split.

A split is not believed the first time it is seen: a group that is
being set up again can look like one for a moment. The device answers
the first sighting with its own mark, to that member alone, and posts
its mark to the room again 6 seconds later. If its own mark to the room
is still waiting then, those 6 seconds count from when that mark goes:
for a member that has heard nothing from the device yet, that mark is
the first sighting, and the next must come 4 seconds or more after it.
A split seen again 4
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

The same Hermod verifier checks the account signature on a device
certificate and the device signature on the room and membership key
for member credentials and [session proofs](protocol.md#a-device-acting-in-a-room).
The certified device key signs the session and each submitted change
under different labels. An MLS signing key stays with its membership.
An unchanged account name alone proves neither device continuity nor
authority to join.

Before sending, a device checks every occupied place. A member belongs
only if all applicable checks pass.

- The account's published identity key signed the device certificate.
- Its latest authenticated [device list](#devices-and-recovery)
  includes both the device id and key.
- A channel member has a valid place or invitation under current rules.
- In a contact room, the device belongs to one of the two accounts.

A refusal blocks output. A signed report can prompt a hub proposal.
Members verify the cause for themselves. Unavailable evidence holds
the room while the device fetches it. See [Dues](protocol.md#dues).

What only one account knows does not take anyone out. Say a contact's
identity key is not the one you trust for them: it changed, and you have
not accepted the new one. Their devices stay in the group, but your
device sends nothing to the room and plays nothing of theirs until you
accept the new key (see
[Contacts and verification](privacy.md#contacts-and-verification)).

Members' keys are pinned like contacts'. A device pins the identity key
of every account it sees in a channel's group, in the saved lists, so
every device of the account shares the pins and a restart forgets none:
the newest 4,096 accounts, the one used longest ago going first, with
contacts kept apart. A key is pinned as the first 16 bytes of its
SHA-256. When the directory gives another key for a pinned account, the
app says so in every affected channel. Automated checks never establish
personal verification. A member the user verified by
safety words, contact or not, is held to the key verified, as a verified
contact is. The server answers the directory, so without pins it could
publish a new key for an account it hosts, come into a channel as that
account, and be taken for it in silence; with them it is said. The first
key seen for an account is still taken on trust (see [Safety
words](#safety-words)).

Every accepted change has a fresh path. Members keep their credentials
and signing keys unchanged across path updates. Only self-join admits
a device. A rejected change preserves the last good state. If devices
disagree, sending pauses while they compare evidence.

### Ownership signatures

A channel Owner signs an offer with the account identity key. The
candidate signs a reply bound to that offer. The home signs account
standing separately. These purposes use distinct Hermod signature
labels. A staff role supplies no account key. Succession yields no
prior history, group key or special admission.

### Account settlement

A final deletion signature covers the account's own reviewed snapshot.
It has a different purpose from ownership changes. A delivery signature
binds a server to a particular request. It provides no proof that the
author of reported content signed it. No MLS secret goes in a receipt.

### Evidence on a removal commit

The carrier signs the mapping and its original evidence in MLS
authenticated data. Receivers compare the distinct references resolved
by OpenMLS. Repeated use of the same reference is harmless. Resolve
and check the exact admission including device and membership keys.
Only an independently verified cause is sufficient. In particular,
an idle observation needs corroborating continuous history.

### Choosing an external sender

Use the verified domain key and the BasicCredential `hermod hub ` followed
by the normalized domain. The directory signs a fresh statement of currency.
An inclusion path proves the historical entry only.

### Private restart state machine

The existing generation stays closed to sends while a replacement
is tentative. A first group has no predecessor and uses normal creation.
A closed channel cannot start again. The host serializes decisions for
the same frozen position. Devices retain the accepted predecessor until
they verify the replacement.

| State | Who can move it and what must check | Next state |
| --- | --- | --- |
| Active | The host verifies the reasons every occupied admission must leave, including all batches, and freezes the exact control revision and snapshot. | Frozen |
| Frozen | An eligible device checks the signed snapshot, tree, sealed GroupInfo, original admissions, exclusions and its own continuing place. It proposes a fresh room and group at epoch one, generation plus one. | Waiting for Owner |
| Waiting for Owner | Only the current home Owner can approve. Check the local holding, starter and place, old head, frozen digest, proposed head, exact request and attempt. Preserve the complete policy except the destination room. If the Owner is offline, keep waiting. | Approved |
| Approved | The host independently checks the same current holding and the signed decision, conditionally transfers the channel and signs the result for that attempt. A competing change invalidates this candidate. | Activated or rejected |
| Activated | The starter checks the host receipt and Owner decision before settling its saved draft. Another device checks the receipt against its independent anchor. Replay missing retired handshakes first, then any needed succession. Accept a proof only on a consistent continuation. | Verifying grants |
| Verifying grants | The recipient checks the signed disposition, expiry, destination, place and sender of each grant. Use the verification grant and the room grant separately. Replay from the sealed first head in disposable storage as described below. | Ready to join |
| Ready to join | The verified recipient joins normally. The host and device check admission at the resulting epoch before sending. | Active |

On an interrupted upload, ask for the signed status of the same attempt.
Only a confirmed rejection discards the pending starter's decision.
Failed verification or an expired grant discards the unverified candidate.
An Owner change needs a new review. Closure is terminal from every state.

The review table in `crates/hermod-e2ee/src/tests/public/restart.rs`
runs the same approval through both reviewers. The host and Owner have
the current holding id. Another member chooses the Owner key through
its prior roster pin and checks the signed holding as an opaque value.
Neither reviewer can substitute another frozen snapshot. The subsequent
cases check changes of Owner, policy, generation and admission.

### Restart grants

Export the epoch-one tree from the staged OpenMLS commit. Use
the same sealed GroupInfo as the accepted change. Protect this
checkpoint with a separate key derived from the new room secret
and authenticate the complete restart attempt. The verification
key alone cannot open it. Never reuse the initial tree for replay.

Open the proposed key inside a disposable verifier. Start an
OpenMLS public group from the checked first head. Authenticate
each change through the room grant's signing head, including the
original admission notes and removal backing. Match each grant
sender to the exact occupied admission at signing and on delivery.
Recheck current signed device lists and exclusions, even if both
replies came from one device. Drop the candidate on error, expiry
or interruption. Only the completed check releases the key for
a normal self-join. The admission wait remains in force.

The host and Owner verify the exact local ownership assignment.
Other reviewers follow the pinned signed roster through any handover
before selecting the single current Owner key. Verify its signature
over the exact transition. A second term for the same key cannot
reuse the approval for an earlier head, policy or attempt.

Keep a private starter's draft tentative until the signed receipt and
the channel Owner's independent approval agree with that exact draft.
Check both signatures and the unchanged policy before requesting,
issuing or accepting a restart key. The old room cannot release this
wait. A delayed approval never resumes microphone capture.
An original signed invitation and acceptance can prove a continuing
private place even when the account has no current leaf. Verify both
against their original room and recheck the current restrictions.

An offline device with a trusted previous head can ask first for the
key that opens only the saved verification bundle. Check the signed
frozen manifest, host receipt, starter, Owner and unchanged rules.
The granting member verifies the full old tree, exclusions, current
list and continuing rights for either purpose. Use a distinct signed
purpose and HPKE context for evidence. Open the bundle locally and
verify every removal against the trusted old head before requesting
room access. An incomplete bundle leaves the device waiting.

For room access use a fresh device-signed `RestartKeyRequest` with an independent HPKE
recipient key, a challenge, the channel, new group and receipt digest.
Only a verified current member can issue a `RestartKeyGrant` in answer
to those exact signed bytes. Seal just the new private room key. Check
eligibility again at delivery and expire the answer by the request’s
deadline. The old audience never receives the new key.

### Shared OpenMLS checks

`hermod-mls` uses the locked MLS implementation and storage adapter.
Members and the observer check the same BasicCredential, device
certificate and possession of the room membership signer. A valid
signature does not establish directory continuity or room authority.

### Separating a bad shape from a disputed removal

A forbidden proposal or bad path prevents a merge. When proof is disputed
for an otherwise valid removal, preserve the exact pre-change admissions
and signed commit for review. Only the observer and a local carrier can
prevent acceptance before publication. A receiver records the discrepancy
and follows the structurally valid transition.

### Member-authenticated heads

Bind each public commit, resulting group context and OpenMLS tree hash
to the acting device, attempt and previous accepted head. The observer
can check the public change but lacks the private path and application
secrets. Members still perform their own MLS checks.

### Join notes and resynchronization

The device seals its original signed note before building a self-join.
Open the sealed commit separately and compare every byte with the public
commit. Keep the original membership signer in the protected device store
while it can still represent an admission. Check normal leaf lifetimes
when joining from a snapshot.

### The first usable epoch

Creation installs the verified hosting sender before the first path
update. Keep epoch zero inaccessible for content and joining. Seal the
successor GroupInfo to its own epoch and sign the member head from the
staged result. Keep sending disabled across a restart while the device
reconciles a missing answer.

### Waiting for a new device

The encrypted device store keeps the signed joining head and the
room-sealed join and note for the exact occupied admission. On replay
the MLS merge and proof write share a transaction. Reopening verifies
both seals and the signed head again. A stored proof never opens the
send gate by itself.

A public epoch starts closed. Fetching a device list or a private
admission proof keeps it closed. A confirmed refusal follows the
exact admission across renewals and restarts until that place is
gone. Opening the store always requires a new review. The same check
covers receipts, notes, audio, text, moves, welcomes and history
keys. Key verification and removal work can continue while waiting.

### Losing a replacement attempt

OpenMLS finalizes an external join immediately. The device keeps
the prior group separately in its protected store until a matched
answer. Rejection restores that group. Acceptance retires the old
copy and updates the admission while retaining its signer. A
timeout leaves the decision open.

### Auditing an eviction

An evicted member can verify the public transition even when it
cannot derive the new epoch secrets. Record its own pre-removal
admission and any unanswered evidence checks before retiring its
signer. Reopening the device store preserves these disputes.

### Checking every exclusion

A replacement phone opens the old sealed GroupInfo locally and
uses a disposable OpenMLS public group to verify the snapshot.
It checks the trusted member head, logged proposer, every occupied
place and every external Remove. Missing evidence stops recovery.
Routine rotation leaves the old Remove signer available only to
groups that still name it. Verify its logged status and the exact
sender extension at the frozen epoch. A revoked key cannot authorize
recovery. Install the current active key in the fresh context.
The new group begins with one authorized device. No old path secret,
history key or old member signer is used to create it.

### One key for one recipient

Use the OpenMLS provider's HPKE operation with a purpose separate
from history hand-off. Bind the exact signed request to the sealed
room key. Verify the signer, transition and current place before
opening. Check the resulting room id. A grant carries no history or
MLS epoch secrets and does not release the admission wait.

### Who may take whom out

A device list received through another server is evidence for the
host to check against a specific account lifetime. Members verify
the account signature and the affected admission in each removal.
No list alone asks a member to remove a device.

Each removal requires an exact target and a signed cause. This also
applies between devices of one account. Members independently check
the relevant facts.

- Resolve signed rules and the staff chain for a ban. For a kick,
  check rank, room, group and which admissions existed at the action.
- Check a guest's acceptance, issuer, ticket terms, expiry, renewal,
  later admissions and exemptions.
- Verify the current device list under the right account identity and
  compare both device id and key. A changed identity needs resolution.
- Check a departure against its exact place and signer. A closure must
  come from the home server for that account incarnation. Suspension
  does not close an account.
- Check a refused admission against its sealed note and previous
  entitlement. A private trust choice cannot remove another device.
- Check signed idle policy and observation against an independently
  observed interval of unchanged keys (30 to 365 days). Both records
  must cover all those days up to the signed observation time. A
  member may have learned of the last change later than the host.
  Waiting to replay the record cannot fill a gap. A joining device
  starts observing the existing leaves at its own join. It cannot
  testify to a key change just by seeing the first tree. Unknowns wait.

A structurally safe but disputed removal leaves a durable audit, even
on the removed device. Report an unjustified removal and let an eligible
device rejoin under the same admission rules, within the existing limit
of 30 automatic rejoins per run. An unavailable signer requires
independent proof of departure or delisting. See
[Auditing an eviction](#auditing-an-eviction).

### Renewing keys

Every device renews its own keys in each group now and then: a commit
that changes nothing but the device's own place in the group (an MLS
update path with no proposals). It does so a week after it last made a
commit in the group or joined it, plus up to a day chosen at random by
each device, so a room's devices do not all do it at once. It also does
so after sending a number of text or voice messages there, drawn at
random from 80 to 120 for each room after each renewal, so how often a
device renews does not tell the server how much it sends. It never renews while
it is talking. The device checks every ten minutes, so if another commit
came first, it tries again at the next check. Someone who copied a
device's keys once can read on only until that device's next commit.
The server orders these commits like any other.

The server also asks for fresh keys in each room where something was
said since the last, every `refresh_hours` (24 hours to start with,
from 4 to 168, set by its owners): a `refresh` due, which the device it
asks carries out by renewing its own place. A device refuses one that
comes within 4 hours of the last it carried out, so a server that asks
over and over makes no more work than that. For an idle device the
host signs the interval and policy for the exact occupied admission
and proposes a Remove. A day count alone grants no authority. Each device
requires its own evidence of that interval before committing and
judges another's removal the same way, so a device in use is never
taken out, and one that was comes back by itself when it is used
again.

Audio and text go out, and incoming audio and text are taken, only when
the conversation's group is ready on this device and every member checks
out against what the account directory lists. The same holds for
everything else sealed for the group: the note that says you are there
and your status, a channel's welcome message, and the note that carries
a channel's new key when it moves. A member with keys or a device the
directory did not list makes the device look the account up again
before deciding. Until then the room stays quiet, and the app says
encryption is still being set up.

## Voice messages

The outer stream and sequence are visible on both hops. They match
packets to grants and bound the wait at release. They give no proof
of speaker or delivery. Always use the opened frame's counter for
playback and keep only the sealed payload in server history.

The final packet number is an unauthenticated timing hint. Count only
packets opened for the verified speaker and turn. The sealed counter
still determines playback order and gaps.

When someone starts talking, their app picks a turn id of 16 random
bytes (`TURN_LEN`) and puts it in the signed talk note that asks for the
floor. Every audio packet of that voice message is sealed with
`"hermod audio "` and the turn id as SFrame associated data (RFC 9605
section 4.4). The associated data is not sent. A listener takes the turn
id from the note, and a packet sealed in any other voice message fails
to open. Notes are sealed with `"hermod note"` instead.

So audio recorded in one voice message cannot be played as part of
another, even to a device that never heard it. The voice message it
belongs to was signed by the talker less than five minutes before. A
listener also remembers the turn ids it has seen, for ten minutes, and
ignores a note that comes again.

The sender then wraps each sealed SFrame packet (audio and notes) with
AES-SIV, under a 32-byte key exported from the epoch with
`"hermod frame wrap v1"`. What goes to the server, and what it stores
of a voice message, is one byte, the lowest byte of the epoch number,
followed by the wrapped packet. The wrapped packet is 16 bytes longer
than the SFrame packet. Sealing adds 41 to 45 bytes to each audio packet
in all (`AUDIO_SEAL_LEAST` to `AUDIO_SEAL_BYTES`), by how many packets
the device has sealed since it started and how often its key store has
been opened, never by the sound.

The byte tells a receiver which epoch's wrap key to try. The SFrame
header inside, with the sender's place in the group and the packet
counter, is readable only to members. AES-SIV needs no nonce and gives
the same output only for the same input, and no two SFrame packets are
the same, since each has its own key id and counter.

Echo's packets are bound the same way, to a turn id that never leaves
the device, so the server can only play back what was just recorded.

### Replays

Replays are refused:

- **Audio and notes.** For each SFrame key, a device keeps which of the
  last 128 counters it has opened (`REPLAY_WINDOW`). So packets that
  come out of order, as datagrams do, still play, once each. Anything
  further back is dropped. The highest counter is also kept in the key
  store, so it survives a restart. After a restart, or once a key is
  dropped from memory, only counters above it open. A replayed or late
  packet is told apart from one that does not open, so the app drops it
  quietly.
- **Old epochs.** Packets of an epoch this device moved past still open
  for 30 seconds after it moved on (`PAST_EPOCH_SECONDS`), for audio that
  was on its way when the group changed, however many times it changed
  during one voice message. At most 16 past epochs are kept at once
  (`MOST_PAST_EPOCHS`), so a server that orders many changes in a moment
  makes a device keep no more. The server holds joins and dues while
  someone talks (see [Dues](protocol.md#dues)), so this is what keeps
  audio when it does not. A talker always seals with the newest
  epoch. The device still knows who was where in those epochs, so it can
  tell whose they are. A device that never heard a packet has no counter for
  its key. For it, binding audio to its voice message is what keeps old
  audio out (see [Limits](#limits)).
- **Only accepted packets count.** A packet counts as heard only once
  the app accepts its sender. Any member can work out any other member's
  key, so a packet that opens proves only that a member made it. The app
  accepts a note when the member whose place sealed it signed it, and
  audio when that member is the one whose signed note started the voice
  message. A packet that fails this is dropped and leaves no mark: it
  does not move the window, and it is not kept in the key store. So a
  member cannot seal one packet under another member's key, with a
  counter far ahead, to make every device drop what that member really
  sends.
- **Order.** The counter is sealed with each packet, and a sender counts
  its audio packets one by one. Listeners put audio in order and notice
  lost packets by that counter, not by the server's frame number, which
  the server could change.
- **Text.** MLS gives every message a key of its own and deletes it once
  used, so a message opens once on each device. A copy that comes again
  does not open.
- **Talk notes** are signed by the sending device and carry the time. A
  note more than five minutes off, or not signed by a member, is
  ignored.
- **GroupInfo.** The GroupInfo and the tree the server keeps are each
  sealed together with their room and epoch, so the server cannot pass
  an old one off under a newer epoch, or one room's off as another's. It could still offer an old one with its older epoch. So
  each device remembers the highest epoch it has seen of each group,
  raised with every change it applies, and which groups a room left
  behind when it was started over, and refuses to join those.
- **Invitations** carry a signed time. One older than the room already
  shared with that contact, or older than 30 days (as long as the inbox
  keeps notes), is ignored.
- **Hubs.** Invitations name the conversation's hub, the domain of the
  server that hosts its room, inside what is signed. So no server on the
  way can point the reader at another. For a conversation between two
  people, the hub is the server of whoever added the other first, so one
  of the two people's own servers. An invitation that names a third
  server is not opened. For a channel, the hub is the channel's server.
- **Saved lists** carry a counter, and each device keeps its last copy.
  If the server hands back an older copy, or none, the device uses its
  own and saves it again.

### Never the same counter twice

An SFrame key must never seal two packets with the same counter. A key
id is 64 bits: the low 8 bits are the epoch, the next 16 the sender's
place in the group, and the other 40 a context (RFC 9605 section 9.1):

- 16 bits count how many times this device's key store has been opened.
  The count is kept in the key store and raised before any packet is
  sealed.
- 23 bits are fresh random bits from the operating system at each start.
- The last bit tells audio from notes.

So a restart never reuses a counter under the same key: the run count
differs. If the key store was put back from a backup, or lost its last
writes in a power cut, the count could repeat. The random bits cover
that: two starts pick the same with odds of 2^-23. Keys also change with
every epoch.

## The key store

Keys are kept per account in a SQLite database in the app's data folder,
through `openmls_sqlx_storage`: the account secret, the device key and
the group secrets.

- Only one app opens a database at a time (SQLite's exclusive locking).
  A second is told the account is open in another Hermod app.
- Deleted secrets (the account secret, groups that are left, and old
  epochs' secrets) are overwritten with zeros in the database
  (`secure_delete`). The write-ahead log, which still holds earlier
  copies, is written back and emptied right after. So what lingers in
  the files does not undo forward secrecy. Copies the file system or the
  disk keeps elsewhere are out of reach.
- Logging out for good deletes the database, the history next to it and
  their key.

The database, and the device's history file next to it, are encrypted
as whole files with **SQLCipher**, under one random 256-bit key made the
first time. SQLCipher is always built in, on every system.

- Normally the key is kept in the operating system's credential store,
  through the `keyring` library. The files alone, from a backup, a synced
  folder or a disk taken out of the computer, cannot be read. Anyone who
  can run programs as you while you are logged in can ask the credential
  store for the key, as with any app's saved logins.
- Some setups have no credential store: a computer without a desktop,
  such as a server or a small board computer reached over the network; a
  portable copy; and a key store kept somewhere other than the app's data
  folder. There the key is in a file beside the key store
  (`NAME.db.key`) that only your user can read (mode 0600, in a folder of
  mode 0700, on Unix). That keeps other users of the computer out, and a
  copy of the database without the key file is unreadable. It does not
  protect against someone who can read all of your files, or a backup
  that holds both: they have the key too. Full disk encryption is what
  protects those.

A key store or history made without encryption does not open: delete
them and link the device again.

## Messages, nudges and stored history

A text message is an MLS application message. Inside is a small JSON
note (`"kind":"text"`) with `body`, the text (at most 2,000 characters,
`MAX_TEXT_CHARS`); `id`, a random UUID version 7, so a copy that comes
twice is kept once; `at`, the sender's time; and, for a reply,
`reply_to`. MLS signs it with the sending device's key and pads it to a
multiple of 256 bytes, so the server learns only a rough length. It is
encrypted under a key used for that one message. The sender is encrypted
as well (MLS sender data). What the server can read of a message is the
MLS framing: the group's id, the epoch, and that it is an application
message.

- Deleting a message for everyone is such a message too.
- A reply's note also holds the id of the message or voice message it
  answers. Ids are at most 64 bytes of printable ASCII (`MAX_ITEM_ID`,
  `is_item_id`). The link is inside the seal and the padding, so the
  server cannot tell a reply from another message, or what answers
  what. A reply is signed with the rest of the message, as all text is,
  and adds no proof of who wrote the original: anyone in the
  conversation can name any id.
- A nudge is a note sealed like presence (SFrame, then wrapped), and is
  never stored.

The server may store the text and voice messages it relays, still
sealed, for members who were away (see
[Stored history](privacy.md#stored-history) for how long). To open them
later:

- **Text.** What the server keeps of a text message is not the MLS
  message but a **history item**: the same note, with the sender's
  address and device id, signed by the sending device's key (`"history
  item"`, with the room, the group, the epoch and the message's id),
  padded to a multiple of 256 bytes, and sealed with XChaCha20-Poly1305
  under the epoch's **text history key**, exported as `"hermod history
  v1"` and bound to the room, the group and the epoch
  (`Device::seal_history_item`, `Device::open_history_item`). Unlike an
  MLS message, a history item opens as often as needed, and its sender
  is checked against who was in the group in its epoch. A device keeps
  each epoch's text history key as long as the server keeps text, with
  the notes key: at most 90 days. MLS itself keeps the keys of only the
  two epochs before the current one (`MLS_PAST_EPOCHS`), for live
  messages that were on their way when the group changed. Messages from
  before a device joined do not open.
- **Voice.** Each device keeps every epoch's audio keys (the SFrame base
  key and the wrap key), with who was in the group then, in its key
  store after the group has moved on. It keeps them as long as the
  server keeps voice: what the server said at login, and never more than
  7 days, whatever it says. A server that says nothing gets none kept.
  The windows are saved, so keys that ran out while the app was closed
  go when it opens. Leaving a conversation ends its last epoch too. Past
  that the keys are deleted, and overwritten as other old secrets are,
  so forward secrecy returns once the history is gone.
- **Welcome messages and move notes** are sealed (XChaCha20-Poly1305)
  with a notes key exported from the epoch (`"hermod notes v1"`),
  bound to the room, the epoch and what they are. They are not MLS
  messages, because they must open more than once, and on devices that
  join later in the epoch. They name no sender: a welcome message is
  pinned by its hash in the signed rules, and a move by the signature of
  an Admin or Owner. The notes key of past epochs is kept with the text
  history key: at most 90 days.

A stored text or voice message must be signed before its epoch ended
(as this device saw it, give or take five minutes), and recently enough
that the server could still keep it. So someone who kept an epoch's keys
after being removed cannot pass new messages off as sent back then. The
server cannot send an old one again as news either: a copy that comes
again does not open (text) or is shown once (voice), and an item deleted
here is remembered by its id, so it is not kept again.

Stored audio is opened without the replay check, since playing a voice
message twice is the point. Its audio still opens only with the turn id
from its signed note, and only packets sealed by the member that note
names are played. The server notes the epoch when a voice message
starts. The byte in front of each packet, and the key id inside, say
which epoch it was actually sealed in, if the talker was an epoch
behind.

### History for newcomers

Someone who joins a channel can be handed the keys of some of its past,
under a rule the channel's staff set and the members' devices enforce.

- **The rule.** The signed rules say how far back newcomers may read and
  hear (`history_for_newcomers`): `none`, `hour`, `day`, `week`, or
  `all`, all the channel and its server keep. Rules that say nothing
  mean a day in a public channel and nothing in an invite-only one. A
  setting above what the channel or its server keeps reads as all that
  is kept, for text and voice each (`handoff::window`). A guest
  gets only what is said from its join on, unless the rules say
  `guest_history`.
- **A person's own new device** is not a newcomer: it is handed what the
  account's other devices could read, from when the account joined,
  within what the conversation and the server keep, whatever
  `history_for_newcomers` says. In a contact conversation, a new device
  of either person always gets the conversation's history; nobody else
  ever joins one.
- **The joiner's own choice.** A device says how much history it keeps
  when it opens a room (`keep` on `open`), and is handed no more.
- **The hand-off key.** Right after its join, the joining device makes
  a fresh X25519 key pair for the hand-off and sends the server its
  public half, signed with its device key (`history_key`, a
  `SignedHandoffKey`): it names the room, the group, the epoch its join
  made, the device and when it was made. The private half stays on the
  device until the bundle is opened, or 7 days at most. A retry, and a
  person's own new device in each room, come with a new key. Nothing
  rotates, and nothing long-lived is published: a copied key opens at
  most the one hand-off it was made for.
- **The hand-off.** Once the server has the key, it asks one member's
  device to hand the joiner the keys (a `history` due, with whose device
  it is, the epoch its join made, the key as it came, and what the
  joiner keeps). That device checks the key's signature against the
  device key in the joiner's place in the group, and that it names this
  room, this group and that device: the server can carry the key but
  not make or change one. It hands nothing, not even an empty bundle,
  to a joiner that has not passed every check it runs on a join: a
  ticket that checks out (not refused, and not made before a kick of
  the account), the device on its account's newest signed list of
  devices, and an identity key this account trusts for it. A joiner
  that fails one is turned down (`bad_backing`) and taken out of the
  group on that backing. One not checked yet waits on the carrier's
  device until it is, and so does a verified member whose new keys the
  user has not accepted, as their voice does: once the user accepts
  them, the history is handed. A carrier that waits does not answer
  the server, which asks again after 30 seconds. When the device joined
  is the carrier's own
  word, not the key's: the epoch after the newest one it holds without
  that device. A key that names an earlier epoch is refused, so nobody
  is handed history from before their join by claiming an earlier one.
  A join the carrier did not see is taken to be as late as it can tell:
  its oldest epoch with the device in it. It works out the window from
  that join and the rules it holds, never from the server's word
  (`handoff::window`), and hands
  every epoch's keys it holds that the window reaches: the text history
  key and the notes key, the SFrame base key and the wrap key, and who
  was where in the group. It signs them with its device key and seals
  them with HPKE (RFC 9180, base mode, DHKEM(X25519), HKDF-SHA256,
  AES-128-GCM) to the joiner's key, bound to the room, the group, the
  epoch of the join, the joiner's place, and the hash of the signed key
  (`history_bundle`, in parts of at most 256 KiB, the newest epochs
  first). The server keeps the parts for the joiner's device for 7 days.
- **The joiner** opens the parts, checks that a member of the group now
  signed them, and keeps only the keys the window by its own rules
  allows, beside its own, marked as handed. It then fetches the stored
  history again. A bundle with a key that opens none of the stored
  items of its epoch, where there are some, is reported
  (`history_bundle_bad`). Text keys are tried on the stored text, and
  voice keys on the talk notes of the stored voice, which opens nothing
  of the audio itself. The device forgets the handed keys that opened
  nothing, of that kind only, so the next hand-off's take their place,
  sends a new key, once, and the server asks another device. If the second also
  opens nothing, the app says "Some history in Den could not be
  opened." A device is handed history no more often than that.
- **What a joiner reads.** Epochs are handed whole, so a joiner may read
  a little past the window's start: the rest of the epoch that was
  current then.

### Deleting stored items

The server does not store who sent a stored text or voice message, and
nothing in what it stores says so either. A message's sender is
inside its sealed history item, and a voice message's note and packets are wrapped.
The sending device gives the server the SHA-256 of a deletion token
instead (`owner`): an HMAC of the room and the item's id, under a key
only that device holds.

- Handing over the token deletes the server's copy (`remove` with
  `token`).
- A channel's staff can delete any stored item, with a signature from
  their own identity key (`remove` with `admin`).
- Devices delete their own copies only on a message in the conversation
  saying so: from the item's sender, or from a device of one of the
  channel's staff. MLS says which member sent it, and the staff list
  says whether that account is staff. The server saying an item is gone
  (`removed`) deletes nothing a device kept.

### History on the device

Each device also keeps its own history of what it heard, sent or caught
up on, in an SQLite file next to its key store. Who sent each item and
what it says are sealed (XChaCha20-Poly1305) with a key of the device's
own, kept in the key store, never with a room's keys. The file as a
whole is encrypted with SQLCipher like the key store, which also covers
when, how long and whether it was heard. A room's keys can then go on
time while the device's history stays readable, on that device only.
Logging out for good deletes it with the keys.

## Devices and recovery

An account's devices are those on its **signed device list**: every
device's id and signing key, with a version that goes up by one with
each change, signed by the account's identity key. A list holds at most
64 devices (`MAX_DEVICES`). The server keeps the list and hands it out
with the account's directory entry, as it came. It checks only that the
identity key signed it, for that account, and that it is newer than the
one it has.

- A device adds itself to the list when it is linked, as it holds the
  account secret then, and only itself. A device that is logged out for
  good comes off. It takes itself off as it goes, or the account's next
  device online does, when it sees that the server no longer has the
  device's certificate.
- Everyone else counts a device as the account's only if it is on the
  newest list they have seen for that account. Their apps remember the
  highest version seen and refuse an older list. For contacts, for the
  members of channels, whose keys are pinned (see [Who
  belongs](#who-belongs)), and for the account's own list, they remember
  it in the saved lists, so on every device and after a restart. A list
  under a new identity key starts its own count.
- A device that is not on the list, or an account with no list, has no
  place in any group: members take it out.
- So the server cannot keep a removed device in a conversation, or bring
  one back, by handing out its old certificate. The certificate alone
  counts for nothing. At worst the server can hold back a new list,
  which keeps out a newly linked device, not let anyone in.

A device that has the account secret can:

- **link a new device.** The new device shows an 8-digit code, which is
  typed on the old one. The two run SPAKE2 over the server with that
  code, and the old device sends the account secret sealed with the key
  they agree on;
- **make a recovery key**: twelve words (BIP39, 128 random bits). The
  account secret, sealed with a key derived from them, is kept by the
  server, which cannot open it. On a new device, the words get the
  account back with its lists, without another device. A new account
  gets one at once. Making a new one replaces the old;
- **change the account's keys**, for a lost or stolen device: a new
  account secret, the lists sealed again with it, every other device and
  browser logged out, and a new recovery key. The lost device keeps only
  old keys, which no longer open the lists or pass the membership
  checks. Contacts are told the keys changed.

Starting over, with new keys and empty lists, is only for when none of
these is possible.

Account and room keys, the keys derived from them, the linking key and
the audio base keys are wiped from memory when no longer used.

## Contact links

An account chooses whose contact requests reach it: anyone, people on
its own server, or nobody new. Its devices apply that, since the server
cannot read a request. A **contact link** lets its holder past the
choice: `hermod://contact/DOMAIN/NAME#TICKET`.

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

Two people can check that nobody sits between them by comparing safety
words: two contacts, or two members of a channel, who need not be
contacts. Each account has a fingerprint: SHA-512 over its identity key and
its address (as a labeled, length-prefixed structure), then 5,200 more
rounds of SHA-512 over the result and the key. The first 128 bits are
written as twelve words, the way BIP39 writes a recovery key: 2,048
English words, 11 bits each, the last word carrying four check bits.

The two accounts' rows of twelve words are shown one after the other,
ordered by address, so both people see the same two rows in the same
order and can read them to each other. A false match would take a second
key with the same 128 bits for one of the two rows: about 2^128 tries of
5,200 hashes each. Safety words are not a recovery key and open nothing.

## Key transparency

Keys are pinned after first sight, so a later change is announced. The
first sight is still the server's word, and the server could show one
person a false key for an account, or show different people different
keys. Key transparency makes that leave a trace that the account's own
devices find.

**The log.** Each server keeps an append-only log of its own accounts'
key events (`keylog`):

- the log's first entry names its domain and its VRF key (`start`);
- an account's published keys, when it first publishes them and each
  time they change (`identity`, with a hash of its `IdentityInfo`);
- each signed device list the server takes (`devices`, with the list's
  version and a hash of the list as signed).

The log is the Merkle tree of RFC 9162 (section 2.1), with SHA-256. Its
proofs come from the `ct-merkle` crate. After each change the server
signs a tree head with its server key, the one it signs account
closures with: the log's domain, its size, its root and the time
(`TreeHead`, under the label `tree head`).

**Tags.** An entry names its account by a tag: a hash of a VRF's output
over the account's address (RFC 9381, the ECVRF-RISTRETTO255-SHA512
suite of C2SP, through the `vrf-r255` crate). Anyone with the address
and the VRF proof can check a tag, but only the server can make one. So
the log says how many key events there were and when, not whose, and
the server cannot give two people two tags for one address.

**Directory answers.** A `directory_entry` with an identity carries a
proof (`log`, a `LogProof`):

- the log's newest head, and the server keys it is checked with;
- the account's tag and the VRF proof of it;
- the entry for the keys given and the entry for the device list given,
  each with its inclusion proof;
- a consistency proof from the size of the newest head the device kept
  of that log (`directory`'s `log_size`), or, when it kept none, the
  log's first entry with its proof.

A device uses an answer only if all of it checks out
(`LogProof::check`): the head is signed by a key the domain publishes,
the tag is the address's under the VRF key of the log's first entry,
the keys and list given are logged under it, and the log only grew
since the head the device kept. It keeps the newer head (`KnownLog`).
An answer whose head does not follow from the one kept means the log
went back.

**Reading the log.** A server gives its own accounts its log's entries
(`log_entries`, at most 1,000 at a time, `MAX_ENTRIES_PAGE`), or its
frontier at its newest head: the roots of the full subtrees its tree is
made of, at most 64, from which the root after more entries can be
worked out (`Frontier`). `log_consistency` asks whether heads of a log
at two sizes are of one log: the answer is the log's newest head and a
consistency proof from each size to it.

**Checking lookups.** A device checks every directory answer with an
identity before it uses it: the head signed by a key the domain
publishes (its own server's from `welcome`, another's from the
`server_keys` the answer carries), the tag the VRF's output for the
address under the log's VRF key, the identity and list given logged
under that tag in that head, and the head grown from the newest head the
device kept of that log. It keeps, for each domain, the VRF key and the
newest head (`KnownLog`), in the saved lists, so every device of the
account shares them. A lookup carries the size of the head kept
(`log_size`), and its answer is checked against that head, though a
newer one came meanwhile. An answer that does not check out is not used:
the lookup counts as failed. A head that does not follow from the one
kept is a log that went back: the device says so once, forgets the head,
and looks the account up again from none. A restored backup looks the
same as a log rewritten to hide a false key, so the device carries on
with the log as it is; the keys it pinned are kept, so a key that
changed with the log's past is still announced as a change.

**Split views.** A server could show one person one log and another
person another, each of which checks out on its own. So each epoch mark
carries the newest heads of key logs its device has: the server that
hosts the room first, then the servers of its members, most members
first, at most 8. A device that reads a mark compares each head it can
check (signed by a key that domain publishes) with its own newest head
of that log. The same size with another root is a split view: the
server signed two logs, and the two heads prove it. Another size is
asked about (`log_consistency`, through the device's own server, which
asks the other server for a log not its own): a proof from either head
to the log's newest that fails, or a newest head smaller than one of
them, is a split view; otherwise a newer head is kept. A split view is
said once in the conversation where it was found, and nothing more is
sent there until the app starts again.

**Owners check themselves.** If a server gives someone a false key for
an account, it must log it under the account's tag, or their device does
not take it. The account's own devices read the log and find it. Each
keeps, in the saved lists: the account's tag, from a lookup of itself;
the log's frontier at the size read to; and hashes of the identities the
account made and of the device lists its devices signed or saw. A device
reads on after it logs in, every hour, and whenever a lookup shows a
newer head of its server's log. It adds each entry to its frontier, and
checks that the root it works out is the head's. An `identity` entry
under its tag that the account did not make is said at once; a
`devices` entry it does not know is checked against the list a lookup of
the account gives now, and said if it is not that list. A server that
will not give the entries up to a head it signed, or whose entries do
not add up to it, is withholding them, which is said once a day. An
account's first device, and one that starts over, starts at the log's
newest head, from the frontier its server gives, checked against the
head: what was logged for the account before is not its own.

## Channels

A channel's room key comes from its name, normalized (see
[Pieces](#pieces)), and the server's domain, so anyone who knows the
name can join. The server can work out a channel's room id too. It
refuses to let a channel's room be made deletable. The server's operator
can start a broken or taken-over channel over, on the server's command
line (`hermod-server channel reset NAME`). Members make a new group the
next time they connect.

An **invite-only channel** has a random room key instead, so only those
given it can join. Its creator's device makes the key, and tells the
server only the room id and the channel's first staff list. The server
keeps it as a channel (its staff lists, rules and bans) without its name,
and lists it nowhere. An invitation never adds a channel by itself. It
waits for the user to join or decline it, unless they chose to join at
once those from contacts they verified. The rules say whether the
channel is invite-only (`Policy.private`), and the server refuses rules
that change that.

An Owner can put an invite-only channel on its server's public list,
with its name and a short description. That tells the server, and
everyone who reads the list, those two things and nothing else. The key
stays random and unknown to the server, and nobody joins by the name.
Someone who finds the channel there asks to join. The channel's server
shows the request to the channel's Admins and Owners. One of them lets
the asker in with an ordinary sealed invitation, or declines with a
sealed note that names nobody.

The key alone lets nobody new in. A new member needs a **join ticket**
as well: 16 random bytes that the inviting device makes and keeps to
itself. The device tells the channel's server only the ticket's hash
(SHA-256 over a label and the ticket) and the public half of the
ticket's key (an Ed25519 key whose seed is a SHA-256 over another label
and the ticket). It adds how long the ticket lasts, how many accounts it
lets in, and a label if the person gave one. The server keeps the hash
and the key with the room's id, who made the ticket, the label as
written, the expiry and the uses left.

Members invite others with a link,
`hermod://channel/DOMAIN/NAME#KEY.TICKET.PIN`. All three fields go
in the fragment. PIN is base64url JSON for the sender's `RosterPin`
(origin, index and hash). A sealed invitation signs the pin together
with the room key, name and account ticket. Without the pin a ticket
cannot establish staff authority.

When an account that is not a member opens the room, its device signs
for the ticket twice: with the account's identity key, and with the
ticket's key. It sends that with its proof of the room's key, and never
the ticket. The server finds the ticket by its hash, checks the second
signature against the ticket's key, and counts one use, in one step, so
that two accounts cannot both take the last use. A ticket that has
expired, has no use left, or is not known is refused, and so is no
ticket at all.

- An account that is a member, which it stays for 365 days after it
  last opened the channel, or is on its staff, opens it without a
  ticket.
- A ticket lets one account in once. An account that left or was kicked
  does not come back with the ticket it joined with.
- No server ever sees a ticket. The server that hosts the channel learns
  only that the ticket with this hash was used to join a room it knows
  by id. It never writes a ticket's hash or key to a log or to its
  record of staff actions.

Any member may make a ticket unless the channel's rules say that only
its staff do (`no_member_invites`), which only the channel's Admins and
Owners set. The maker's device signs the ticket with the account's
identity key: its hash and every one of its terms (how long it lasts,
how many it lets in, whether it is a guest pass and for how long,
whether it is listen-only, and its label), with the room, the maker's
address and the time. The server takes no ticket without a signature,
and checks a staff member's against the signed staff list.

The members' devices check every ticket's signature themselves, and take
nobody into the group of an invite-only channel without one. A new
member's device signs for the ticket it joins with (`accept` in `open`),
gets the ticket's signed record from the server, and puts the record and
what it signed into every change that brings it into the encrypted
group, under its own signature and sealed with the room's key. A
member's device requires a valid ticket or verified continuing
entitlement under the applicable rules. A matching address alone is
insufficient. For a ticket, all of these must hold.

- the record is for this room;
- it was signed by an account that had a device in the group just
  before, or is on the signed staff list, with the identity key the
  device knows that account by;
- that account may make such a ticket under the rules;
- what the newcomer signed carries a signature by the ticket's own key.

Otherwise the device takes the newcomer out of the group, as it does
someone the rules ban. So the key alone gets nobody into the group,
whatever the hosting server lets in. A server that passes a member's
requests on cannot make a ticket in that member's name, staff or not,
and cannot change a ticket's terms: the members' devices put out
whoever joins with it. The hosting server has every ticket's record, and
still lets nobody stay with one: only a device that holds the ticket
itself can sign with the ticket's key. A member who was kicked, or who
has no device left in the group, therefore needs a new invite link. The
[protocol](protocol.md) has the rule in full, and what it leaves to the
hosting server.

The channel's Admins and Owners list the open tickets and revoke one or
all of them. Revoking changes no key, bans nobody, and leaves the
members where they are. A ticket is revoked when its maker leaves the
channel, is kicked or banned from it, or is blocked from it by the
server's staff. A channel that moves to a new key starts with no
tickets: those of its old room do not open the new one. Its members come
into the new room's group with a ticket that the move itself carries
(see [Moving a channel to a new key](#moving-a-channel-to-a-new-key)).

### Guest passes

A join ticket can be a **guest pass**: its maker gives it a length, at
most 30 days. Whoever joins with it is a member for that long, counted
from the moment of joining. The server that hosts the channel keeps the
end with the membership, and tells the room who is a guest until when
(`passes`). At the end it puts the guest's connections out
(`guest_ended`), saves the evidence with the hold, and proposes a
Remove for each occupied guest admission. The account then opens the channel only with a new
ticket. An Admin or Owner of the channel can make a guest a member whose
time does not end, with a signature the server checks (`keep_guest`).

A link to a guest pass says that it is one, and for how long
(`?guest=SECONDS`), and the app says so as it joins. The guest's device
signs for the pass with the account's identity key, as it does for any
ticket (`accept` in `open`): this account joins this room as a guest for
this many seconds from now, with the ticket of this hash. The server
takes a guest only with that signature, and checks it against the key
the account publishes. It keeps the signature with the membership, and
hands it to the channel's members with `passes`. The guest device signs
a link between the accepted group head, the occupied admission, the
signed terms and a padded copy sealed under the room key. A private
move or restart uses a fresh seal for the original signed terms.

The device the server asks takes the ended guest out of the encrypted
group, so the guest's devices get no key for what is said afterward,
and every other member's device judges that removal. Both do so on the
guest's own signature, not on the server's word. It counts only if:

- The signature checks out against the guest's identity key as the
  device knows it, from the directory or from the contact's pinned
  keys.
- The pass has ended by the checking device's own clock, with five
  minutes of skew. A bare acceptance counts for at most one day.
  Later checks require the guest device's signature, the exact
  authenticated admission head, the original authorized issuer and
  proof of the same continuing terms. A rejoin, renewal, gap or
  conflict prevents using the old proof. Replay uses the verified
  action history, even when the device has been offline for days.
- The channel's signed rules do not say that an Admin made the guest a
  member since (`kept` in the rules). An Admin's device adds the account
  there, with the time, when it keeps a guest. An entry stays for as
  long as the list has room, at most 200 entries.
- The account is not on the channel's staff.

So a server that hosts a channel cannot put a member out of the group by
saying a pass ended: it would need that member's signature for a pass.
What stays the server's word is when it puts a guest's connections out
of the room, which it can do to any account.

The signature says that the account joined a room as a guest. It is kept
by the server that hosts the channel, which knows that already, and it
proves nothing of what anyone said. A guest whose device does not sign
is not let in.

Taking a guest out of the group gives the group fresh keys, and the
guest gets none of them. The channel does not move to a new key after a
guest's pass ends. A guest who left still knows the room's key, which
gives them this much:

- Opening the room needs a ticket, which the server refuses: the pass
  was used. Members' devices refuse a join backed by a guest's signature
  whose time is over, so even a hosting server that lets the guest open
  the room cannot get them into the group.
- A hostile host can show a guest the public membership and changes.
  Even with a room key the guest still needs a valid admission before
  honest members release any content.

An Admin who wants the room's key gone too uses
[Kick and change key](#kick-and-change-key) on the guest who left,
which moves the channel to a new key.

### Listeners

A **Listener** is a member who hears and reads in a channel, and does
not talk, write or react. A Listener is in the encrypted group as any
member is, and counts among those who can hear.

The channel's Admins and Owners make a member a Listener, or a full
member again, in the signed rules (`listeners`, at most 1,000). The
rules hold a short mark of each address, 16 bytes of a hash, so that a
thousand Listeners fit in a channel's rules with room to spare. A device
finds out whether an address is listed by making its mark. The server
that hosts the channel refuses a Listener the floor, messages and nudges
(`listen_only`). Rules are signed by an Admin or Owner under the newest
staff list, so nobody else, the server included, can take a Listener off
the list or put a member on it. Someone on the channel's staff is no
Listener, whatever the list says.

Each member's device takes nothing new from a listed Listener: no audio,
no message, no reaction, whether it comes live or a server kept it. So a
server that ignored the rules could not let one talk, and a Listener's
device cannot get anything through by lying about when it was sent, with
or without a server's help: no time in the content decides anything.
What a device already has from the account stays. What it does not have
yet, it does not take while the account is listed, also if the account
said it before being listed. That is the price of not trusting any clock
but the order in which a device itself got things. When an Admin makes
the account a full member again, devices take what it sends from then
on, and what a server kept from it.

A join ticket can be **listen-only**: whoever joins with it is a
Listener from the first moment, and the link says so (`?listen=1`). No
Admin's device needs to be connected then to sign rules. The joining
device's own signature for the ticket says that it is listen-only, and
the ticket's maker signed that term. The server keeps the joiner's
signature with the membership, holds the account to it, and hands it to
the room (`passes`). Each member's device holds the account to it on
that signature, which it checks against the account's identity key, and
never on the server's word alone: a server cannot silence a member by
naming them. A device keeps the signature while it has the room open,
so a server that stops naming the account frees nobody on the devices
that saw it. A device that never got the signature, from `passes` or
with the change that brought the account into the group, does not hold
the account to it. There, the hosting server's refusal is what stands.

`clear_listener`, signed, has the server forget that the account joined
with a listen-only ticket. The Admin's device then signs rules that list
the account under `kept` with the time, and devices no longer hold the
account to a signature from before that time.

What the joiner signed names the room. When the channel moves to a new
key (below), the signature says nothing of the new room. So the Admin's
device that moves the channel puts every account in the group that it
holds to a listen-only ticket on the list of Listeners in the rules it
signs for the new room. From then on, the account is a Listener by the
staff's signature, as one the staff listed, on every member's device. To
make it a full member, an Admin's device takes it off the list and sends
`clear_listener` too, since the server still has it as one who joined
with a listen-only ticket. An Admin's device lists only the accounts
whose signature it was handed (see [Limits](#limits)).

### Moving a channel to a new key

A key handed around cannot be taken back, so a channel moves instead.
That shuts out someone banned from an invite-only channel, who still
holds its key and may hold a join ticket for another account. It shuts
out someone kicked with a change of key (see
[Kick and change key](#kick-and-change-key)). Moves preserve the channel's kind.
An Admin or Owner can rotate a private room key. Public renames
and opening a channel to other servers require an Owner.

1. The Admin's or Owner's device looks up whoever is in the group and
   waits until everyone in it checks out, as for audio and text: nobody
   the rules shut out, nobody whose keys or devices the directory does
   not list, and no contact whose changed keys wait to be accepted.
2. It makes a new room key (for public rooms, derived from the destination name and reach)
   and a `MoveNote` with the new key. It seals the note with the old
   room's notes key of the current epoch, so only the members of the
   group at that moment can read it.
3. It asks the server to move the channel (`move_channel`), with rules
   signed for the new room and its account's signature over the old
   room, the new room and the rules' version.

The server moves the channel's staff lists, rules and bans to the new
room. The sealed redirect can stay for 90 days (`MOVED_ROOM_DAYS`).
Only a device from the final old group with current proof can fetch
missed changes. Replay still ends after 64 commits or 30 days from
acceptance, whichever comes first. A device already at the final
epoch can open the redirect without a replay. A device missing a
required commit needs a fresh invitation or a public join.
Members check the move's signature against the identity keys of
the staff they trust for the channel, kept in their saved lists. They
follow it, and carry their own history over. Anyone else who opens the
old room gets a note they cannot open: with an old invitation, an old
link, or the banned person's key on a new account. Stored history on the
server stays behind and goes.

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

A kick is an action one of the channel's staff signs, naming the room,
its group as the signer saw it, the account and the time. The server
ends the private membership and proposes Removes for the account's
occupied admissions covered by the signed kick. Members check the
signature, staff rank and admission at the action's epoch. A kick
cannot remove a device admitted later. A current signed ban covers
every occupied admission it excludes.
Every member's device keeps the kicks it hears of, in the saved lists,
for as long as a ticket made before one can last, and refuses a join by
that account with a ticket made before the kick, counted in whole
seconds. So the server cannot let the account back in with the ticket it
once joined with. A ticket made after the kick, by anyone who may
invite, lets it in again. A device that joined after the kick does not
know of it, and counts on the members that do.

An Admin or Owner of an invite-only channel can kick with a change of
key instead: the device kicks the account, and at once moves the
channel to a new key, as above. That also makes every old invite link
to the channel stop working. It makes the move only once none of
the account's devices remains in the group. It waits for a backed
removal before sealing the move note in the resulting epoch,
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
rules. An Admin or Owner writes it as a `WelcomeNote`: the text, at most
2,000 characters, and a random nonce, so a short message cannot be
guessed from its hash. The SHA-256 of that note goes in the signed rules
(`Policy.welcome`). The note is sealed with the room's notes key of the
current epoch, under its own binding, so it cannot pass for anything
else.

The server keeps up to 3 sealed copies per room, one per account, for
the newest epoch, at most 12 KiB each. It sends them after `opened` and
whenever one changes. When the group moves to a new epoch (someone joins
or leaves), a member whose copy is older seals it again for the new
epoch, once everyone in the group checks out. The server takes a copy
for a newer epoch from any member, and a different message in the same
epoch only with the signature of an Admin or Owner. A newcomer reads it
once a member who has it has been online since they joined. Members take
only a copy whose hash the signed rules pin, so the server cannot hand
back an older or different one. They keep it on the device, sealed like
stored history.

The server cannot read a welcome message. In a public channel, it can
join and read it like anyone else. In an invite-only channel, it cannot.

## Channel staff

Server staff permissions give no room key, membership or access to
history. A public channel reference or report id can authorize no
MLS operation. The server receives only evidence a reporter chooses
to share. Reports sealed for a channel's own staff remain separate.


A channel's staff are accounts: its Owners, Admins and Moderators. Each
signs what they do as staff with their own account's **identity key**.
There is no key that staff share.

Each staff member has a level (`moderation::Level`), and nobody acts on
someone above them:

| Level | What they may do |
|-------|------------------|
| Moderator | Put a connection out of the room, delete a stored message or voice message, take the floor from whoever is talking, and nudge the channel. |
| Admin | That, and bans, the channel's settings (talk time limit, history, voice quality, welcome message, Listeners and who may invite), choosing its Moderators, keeping guests, kicking with a change of key, and moving it to a new key that leaves it as it is. |
| Owner | Everything: choosing its Admins and Owners, opening it to other servers, putting it on the server's public list, and **Delete channel**. |

### Staff lists

A channel's **staff lists** (`Roster`) say who its staff are: each one's
address, identity key and level.

- The channel's creator signs the first staff list, naming themselves as
  an Owner, when the channel is made.
- Every later list is signed by an Admin or Owner of the one before. It
  carries its number in the chain, and the hash of the list before it.
  The first carries a value made from the id of the room the channel was
  made in.
- An Owner may sign any next list. An Admin may sign one that adds,
  takes off or changes only Moderators. A Moderator signs none.
- Every list names at least one Owner, has at most 64 staff
  (`MAX_ADMINS`), and names each key and address once.

So the lists form one chain from the creator on. A list cannot be moved
to another place or another channel, and nobody who may not change the
staff can add to it. Putting someone on the staff, or taking them off,
is one more list. A staff member who was taken off holds nothing that
still works, and nothing has to be handed to those who stay. The server
keeps the newest 128 lists (`MAX_ROSTERS`).

### Rules

The **rules** (`Policy`) are a signed document. They hold:

- the channel's room id, so they cannot be moved to another channel;
- a version that only goes up, so they cannot be rolled back;
- the number of the staff list they were signed under;
- the talk time limit, in seconds (0 for the server's);
- banned addresses and servers (a server is written `@example.net`);
- the only servers whose people may be in the channel, if its staff
  list any;
- how much history is kept, below the server's limits;
- the welcome message's hash;
- the least and most voice quality members send at, kept to by their
  apps, as the server cannot see the audio;
- whether the channel is invite-only;
- its Listeners, as a mark of each address;
- the guests and ticket Listeners an Admin or Owner made full members,
  each with the time (`kept`).

Only rules signed by an Admin or Owner of the newest staff list, under
that list, count. Rules that keep out someone above their signer do not
count (see [Who enforces what](#who-enforces-what)). A staff member who
was taken off cannot sign new rules. A new staff list always comes with
the rules signed again under it.

Each device keeps the highest version it has seen for a channel in its
vault, and takes no rules with a lower one. So a server cannot give a
device back rules it has moved on from. The rules are not chained to the
ones before, as staff lists are. A chain would not stop a server from
holding new rules back from a device that has not seen them, which is
the one thing the version does not stop either. Until such a device gets
the new rules, it acts on the old ones. A device reads the rules without
what their lists cannot hold, and takes none that are longer than
64 KiB, whoever signed them.

### Staff actions

Taking the floor (`talk`), putting a connection out (`kick SUB`),
nudging the channel (`nudge`), setting the welcome message (`welcome`),
deleting a stored item (`remove SEQ`) and moving the channel (`move
NEW_ROOM`) are signed together with the
connection's challenge, the room and the action
(`keys::channel_admin_message`). So they cannot be replayed on another
connection. Every signature names its signer's key, or is checked
against each staff member's key in turn, so what a staff member did can
be traced to them.

**Delete channel** uses a signed `OwnerChange` from a bound device on
the hosting server. It names the exact channel creation, ownership
assignment and current authority. A room signature alone has no effect.

For a channel that another server hosts, the signer's own server passes
the request on. So the signature also covers the hosting server's
domain, the signer's address and the time. The hosting server takes it
only from that account, within 2 minutes of its own clock, and once. The
signer's own server cannot use it for anyone or anything else (see
[A channel's staff on other servers](federation.md#a-channels-staff-on-other-servers)).

### Pinning the staff list

Members pin the staff list (`RosterPin`), so a server cannot slip in
staff of its own. Invitation recipients require the chain to reach
the supplied pin. A public name lookup must start at index one with
an Owner signature over the creation room derived from the name, host
and reach. Every successor must follow that record. A missing record
means wait. A lookup never replaces an existing pin. The pin and
the staff's keys are kept in the account's saved lists, so all its
devices follow the same chain and know the staff before the server says
anything. A chain that does not follow is ignored, with its rules, and
the user is told. The creator pins the first list at the moment of
making the channel.

### Who enforces what

The server enforces the talk time limit, taking the floor and putting
connections out, by checking signatures against the keys of the newest
staff list it kept. It checked each list as it came in. It knows whose
each connection is (see [One connection](privacy.md#one-connection)), so
it also enforces bans and server rules: it refuses to open the channel
for an account the rules rule out, and puts it out as soon as new rules
do.

The members enforce the rules too. Each takes anyone the rules rule out
out of the encrypted group, and holds audio and text while such a member
is in it. So a server that ignored the rules still could not let a
banned person listen.

Nobody on the staff puts out or bans someone of their own rank or above,
only those below. An Admin does not put out or ban another Admin or an
Owner, and an Owner does not put out or ban another Owner.

- The server that hosts the channel refuses a request to put out a
  connection of such an account. A staff member's own other device is
  theirs to put out.
- It refuses rules that keep out such an account which the rules before
  them let in, by a ban of the account, a ban of its server or a list of
  servers. Rules are signed whole, so the server compares the new rules
  with the ones before. Rules that go on keeping out someone who was
  kept out before are signed again by whoever changes anything else, of
  any rank that may sign rules.
- A member who checks rules later has no earlier rules to compare. So it
  holds them only to this: rules that keep out someone above their
  signer do not count.

To ban one of their own rank, an Owner first changes the staff list,
which only an Owner can do. The change that takes someone off the staff,
or moves them below the signer, can carry the ban.

All of this is built to work across servers. Staff lists and rules name
people by `name@domain` and identity key, and any server or member checks
them by signature, not by trusting the server that holds them.

**Solo** is on the device only. While it is on, others talking in other
conversations is not played or announced.

## Profiles

An account's display name and status message are its **profile**
(`hermod_e2ee::profile`). The account keeps a random 32-byte **profile
key** and a version number in its vault.

To publish, a device signs the address, the version and the profile
(JSON) with the account's identity key (`"Hermod 1.0 profile"`). It
pads the signed profile with spaces to a multiple of 512 bytes, so its
size says little. It seals it with XChaCha20-Poly1305 under a key derived
from the profile key (HKDF-SHA256, `"hermod profile v1"`), bound to the
address as associated data (`"Hermod 1.0 profile seal"`). The server
stores the sealed bytes, at most 2 KiB (`MAX_PROFILE`), and hands them
out with the account's directory entry. The server forgets them when the
account's keys change.

A display name is at most 64 characters and a status message at most
100 (`MAX_DISPLAY_NAME`, `MAX_STATUS_MESSAGE`).

The profile key and its version reach:

- **contacts**, in the contact invitation, whose identity-key signature
  covers them, so nobody can swap in a key of their own;
- **members of each conversation**, in the presence notes sealed for its
  group (`profile` beside the availability).

A device opens a profile only with a key it was given for that address.
It checks the identity-key signature and the address, and keeps the
newest version it opened. A version lower than one seen is refused, and
one higher than the profile it has makes it fetch the profile again. A
new display name or status message is a new version under the same key.

When a contact is removed, the account moves to a new key. It seals the
profile again and passes the key on, in a new invitation to each
remaining contact and in its rooms' presence notes. So the removed
contact cannot open what it says from then on.

An invisible account posts no presence notes. The members of its
channels who are not its contacts get the key only once it shows itself
again. Until then they see its address.

## Who can hear

Each device counts a conversation's listeners from its own copy of the
MLS group (`hermod_e2ee::audience`): the distinct accounts, other than
its own, that have a device in the group whose credential passes the
checks of [Who belongs](#who-belongs). That is everyone who gets the
keys to what is said, online or not and invisible or not. The server's
word plays no part. The online count is a hint from the presence notes.

- Comparing the accounts in the group before and after each commit tells
  who joined and who left.
- A device remembers who was in each invite-only conversation when its
  account last spoke there. It warns before you next talk if an account
  you have not verified joined since.
- In a contact's conversation, any account besides the two of you is
  named in a warning. Such a device also fails
  [Who belongs](#who-belongs), so it is taken out.

## Echo

The Echo test contact uses a random key, made at login, that never
leaves the device. The server plays the sealed packets back, and only
the app opens them.

## Limits

- The first time you add someone, you trust the identity key the server
  gives for them. A hostile server could give a false one then. It has
  to log it, where the account's own devices find it and say so, but
  that warns them, not you: comparing safety words shows it to you.
  After that, a change of key is announced. An account whose devices
  are all offline learns of a false key only when one of them next
  connects.
- Members of a conversation share its audio keys, so one member could
  make audio that looks like another's. Who is talking comes from a
  signed note with the request to talk. Text is signed message by message
  by the sending device, so it cannot be passed off as someone else's.
- Text messages and notes (talking, presence, status and nudges) are not
  deniable. Anyone they were sent to can show a third party, with the
  signatures, that your account's device sent them. Voice is deniable:
  any member holds the keys that made it. Hermod adds nothing that
  proves authorship, and abuse reports carry no signatures.
  This is revisited if a deniability extension for MLS is standardized.
- The server sees which accounts are in which room while connected, and
  when and for how long someone talks there (see
  [Privacy design](privacy.md)).
- The server sees the size and the time of every voice packet. They
  tell it the settings of the voice message and nothing of the words:
  - **Sizes.** Every quality is a constant bitrate. Opus is set to a
    hard constant bitrate (not variable, not constrained variable), and
    Codec2 frames are 8 bytes each, or 6 at minimal quality. A packet's
    sound is as many bytes as its quality and its length make, whatever
    is said in it: 45 bytes for 10 ms at standard quality, 90 for 20 ms.
    At UHQ those packets hold 90 and 180 bytes.
    Where a packet carries the packet before it too (every quality below
    standard), that copy is the same size, and the first packet of a
    voice message carries itself twice. Sealing adds 41 to 45 bytes, by
    how many packets the device has sealed since it started and how
    often its key store has been opened. Two voice messages with the
    same settings, one of speech and one of silence, give packets of the
    same sizes. Tests hold this for the encoder and for sealing.
  - **Silence.** The apps do not skip silence. Opus's own silence saving
    (DTX) is off, and noise suppression makes gaps quiet but still sends
    them. From the first packet of a voice message to the last, packets
    leave at an even pace, so the server does not learn where the pauses
    between words are.
  - **Starts and ends.** The server learns when a voice message starts
    and ends. With a push-to-talk key, that is when you hold the key.
    With **Voice activity** on, the app starts a voice message when you
    start to speak, and ends it when you have been quiet for the hang
    time you set. So the server learns your pauses that are longer than
    the hang time. Use a push-to-talk key where that matters.
  - **Quality and packet length.** The size and pace of packets show
    which quality and which packet length a voice message uses. Both are
    settings. When you leave them to the app, it changes them only by
    what it measures of the network: packets lost, the round trip and
    how much it varies, and how fast the connection takes data. It never
    looks at the sound to choose. So a change tells the server that your
    connection got worse or better, which it mostly sees anyway, and
    nothing of what you say. A change happens between two packets, and
    every packet after it is again one size.
  - **Length.** How many packets a voice message has says how long it
    is, live and in stored history.
- A device queues a signed departure until acknowledged. The hub
  proposes its exact removal. Unresolved work survives disconnects,
  refusal and restart. While it waits, the send barrier stays closed.
- A target can still open traffic from epochs whose keys it holds.
  This is why sending pauses before the removal commit.
- A device that joins while someone is talking may miss the start of
  that voice message.
- **Large groups.** Every device keeps the group's whole ratchet tree,
  about 570 bytes for each member device. A joiner gets it from the
  server apart from the GroupInfo, in parts of 256 KiB (`TREE_PART`),
  and a server keeps a tree of at most 4 MiB (`MAX_TREE`): about 7,300
  member devices. A larger group takes no one new, and says so. A
  GroupInfo or commit is at most 256 KiB (`MAX_GROUP_MESSAGE`).
  At creation a member supplies a separate starting
  tree. Later the hub derives each successor tree from the public
  change.
- Someone who copies a device's keys from its key store can open
  everything in the current epoch, and everything after until that
  device next makes a commit: at most about a week and a day, or 100
  text or voice messages sent, while the device is running. A device
  that is switched off renews nothing until it is on again.
- Stored text of every epoch whose text history key a device still
  keeps opens with it: as long as the server keeps text, at most 90
  days. Someone who copies the key store can open those stored messages,
  whether the device opened them or not. The keys go when that time is
  up, by time and not by how many epochs passed.
- Every linked device holds the account secret. So a device that was
  taken off the device list could still sign a list with itself on it,
  if whoever holds it also controls the server or can log in as the
  account. The device list stops the server alone from keeping a removed
  device. For a device that may be in the wrong hands, change the
  account's keys.
- A member who was away while a channel's staff changed, and comes back
  after the channel also moved to a new key, cannot check the move. The
  old room no longer has the staff lists that lead from the staff they
  knew to the Admin or Owner who signed it. The app says so and does not
  follow. They need a new invitation.
- A removal nobody called for cannot be refused (see
  [Who may take whom out](#who-may-take-whom-out)). It is reported, and
  the device joins again. Someone who keeps at it can keep a group busy
  rejoining until an Admin or Owner bans them.
- For five minutes after a voice message starts, the server could play
  the whole voice message, note and audio as they were, to a device of
  the room that did not hear it the first time (it was offline, or the
  device was just linked). It cannot change or reorder what was said,
  mix it into another voice message, or play it later than that.
- A member can post an epoch mark that is false, so that the others are
  warned of a split that is not there and stop sending. No check on the
  mark tells it from a real split: the reader is not in the group the
  mark claims. The warning names that member as the one who differs. It
  ends when the conversation's staff take them out, or when the member
  sends a text message that shows it is in the reader's group after all
  (see [Noticing a split group](#noticing-a-split-group)).
- When a channel moves to a new key, a member whose devices were not
  connected at that moment cannot open what is sent in the channel
  between the move and their device joining the new room. Nothing can
  be sealed for a device before it joins, and devices join by
  themselves, with no key packages kept for others to add them with.
  Carrying the group itself over to the new room would close this. It
  is not built: a group is bound to its room, which each member's
  credential in the group names.
- After a kick from an invite-only channel, members' devices refuse
  the kicked account only with a ticket made before the kick that they
  know of. A device that joined after the kick, with no other device
  of its account to have kept it, does not know of it.
- In an invite-only channel, a member whose devices are all out of the
  group comes back by itself only while the ticket it joined with still
  checks out: its maker is on the staff, or still has a device in the
  group. Say a plain member invited you and has left since. If another
  member takes every device of yours out of the group, or the group is
  made again, you need a new invite link. So here an ordinary member
  can keep another out until someone invites them again. The devices
  still say who did it.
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
  new room. To hold such an account on every device, whatever the
  server does, an Admin makes it a Listener in the channel's rules.
- On a desktop, a link to an invite-only channel or to a contact holds
  a join ticket or the room's key. When you open such a link from
  another program, the desktop starts the app with the link as an
  argument, which other programs of the same user can read while that
  copy runs. The copy hands the link to the running app and ends at
  once, or starts the app again without it. The desktop builds that
  command line before any code of the app runs, so the app cannot keep
  the link off it. Pasting the link into the app avoids it. Android
  hands links over without a command line.
- The server can drop epoch marks, as it can drop any note. Members then
  do not learn of a split from the marks, though they still stop
  understanding each other.
- The server can always claim a room has no group, so that the next
  device makes a new one, as starting a channel over does. Devices then
  take out anyone who should not be there, as for any group.
- Public discovery relies on the channel host for the initial association
  between a name and its signed creation record. It cannot independently
  establish that a particular person was the expected creator.
- A public channel is open to anyone who knows its name, the server's
  operator included: its room key comes from the name. Bans keep people
  out, but not the server itself.
- Someone who had your profile key keeps it until it changes, which
  happens when you remove a contact. A member who leaves a channel can
  still open your profile until then, and so can anyone who left your
  conversations, though they get no new versions from presence notes.
- Being invisible hides presence from the others in your rooms, not from
  the server, and not your membership: your devices stay in the groups.

## Possible next steps

- Announcing a contact's new devices, not only new keys.
- Dropping the text keys of past epochs by age as well as by count.
- MIMI, for conversations across servers. [Federation](federation.md)
  is built on these same MLS groups in the way MIMI lays out, with the
  conversation's hub ordering commits. The hub is the server that hosts
  the conversation: for a channel, the server it was made on, and for two
  contacts, the server of whoever added the other first. MIMI's own
  message formats are not used: none of its documents is an RFC yet.

## Checking a change of Owner

The outgoing Owner signs the next roster and includes it in the signed
offer. Check that signature and the predecessor before accepting.
The incoming Owner signs the carried policy and the reply naming the
offer. Neither signature authorizes any additional role or policy edit.
The server cannot sign for either account. A transfer provides no MLS
or content keys.

## Checking a closed channel

Each local channel copy has an independent random id in encrypted
device storage. The room authentication key signs a purpose-separated
retirement check. A current host signing key authenticates the reply.
A digest of the OpenMLS group id distinguishes a group instance.
Never infer that digest from a sealed group or reuse a closure notice
as permission to erase another copy.

The device keeps a separate encrypted retirement record for each
host, creation id, origin hash and generation. It outlives removal of
the list entry and rules out even a different MLS group presented for
that ended lifetime. Import known closed lifetimes on opening an older
store. Preserve outstanding cleanup and confirmation requests.

A public or local channel can reuse a name and room id. When only
the list entry exists, a name-only reply identifies the last ending
at that name. Record it before checking a new head. Give the new
creation a fresh copy id. An unmatched old copy with material or
history stays closed until its user agrees to erase it.

An account may already have a new pin from a different device. A
device clearing its old state compares the pin with the exact
lifetime in the cleanup record. Preserve a different pin and check
it on opening the replacement. A name-only answer cannot clear it.

For a forwarded contact ending, check the host's signed ending
against the saved invitation digest and notice id. Independently
verify the final standing against the other account and its home
key history. A federation receipt only acknowledges durable delivery.
Keep the surviving peer's local history.

## Private case references

The member's device signs a request for a routing reference with
the existing session authorization. It covers the host, channel,
group position and a random attempt. The signature stays out of
the report. No submitted text or audio is bound to a device key.

## Finishing local retirement

At retirement remove matching group state through OpenMLS, including
any parked join, pending draft and retained membership keys. Delete
history, handoff and restart keys in the same device transaction.
Retain the group retirement floor. The encrypted store also records
whether local app cleanup still has to finish after a crash.

## Email recovery

A verified email code permits a new OPAQUE registration after any
required second step. It supplies no account secret, history key,
device key or recovery words. Existing passkeys and two-step settings
survive. After a reset, link a device or recover with the words.
Starting over without either follows the ordinary key-change rules.
Mail carries only a code and has no access to conversation data.

## Sharing with web links

A link holder can use a private channel's ticket and key to join.
The app reads either form locally and asks before joining.

A private channel web link puts its key, ticket and pin in the fragment.
The supplied page keeps them on the device. An operator could change the
script to take them and join the channel. The new member would be visible
and could read and hear subsequent messages. Choose **Copy app link** to
keep the link away from a web page.
