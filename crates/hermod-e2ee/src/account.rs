//! An account's own secrets, shared by its devices and nobody else.
//!
//! Everything comes from one 32-byte **account secret**: the identity key
//! that signs the account's devices, the inbox key invitations are sealed
//! to, and the key that seals the vault. A new device gets the secret from
//! one the account already has, by [linking](Link) with a short code.

use anyhow::{anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crypto_box::{PublicKey as BoxPublic, SecretKey as BoxSecret};
use ed25519_dalek::{Signer, SigningKey};
use hermod_proto::contact::{Acceptance, Agreement, Pair};
use hermod_proto::identity::{Mode, Proof, Renewal, Review};
use hermod_proto::keys::{DeviceEntry, DeviceList, SignedDeviceList, signed};
use hermod_proto::moderation::{Policy, Roster, SignedPolicy, SignedRoster};
use hermod_proto::record::Signed;
use hermod_proto::{DeviceCert, IdentityInfo, from_b64, to_b64};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::profile::ProfileShare;

/// A key derived from a secret ([`hermod_proto::keys::derive_into`]),
/// wiped from memory when dropped.
pub(crate) fn derive(secret: &[u8], label: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hermod_proto::keys::derive_into(secret, label, &mut out);
    out
}

/// A secret of 32 bytes from opened plaintext, which is wiped.
fn secret_from(plain: Zeroizing<Vec<u8>>) -> anyhow::Result<AccountSecret> {
    let bytes: &[u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("the account secret has the wrong size"))?;
    Ok(AccountSecret(*bytes))
}

/// 32 random bytes from the operating system.
pub fn random32() -> [u8; 32] {
    hermod_proto::keys::random_challenge()
}

/// What [`seal`] adds: the 24-byte nonce and the 16-byte tag.
pub(crate) const SEAL_BYTES: usize = 40;

/// The vault is padded to a multiple of this many bytes.
const VAULT_STEP: usize = 16 * 1024;

/// The read marks are padded to a multiple of this many bytes.
const MARKS_STEP: usize = 1024;

/// `plaintext` with its length, padded to a multiple of `step` and, while
/// it fits, to no more than `most` sealed bytes.
fn padded_in_steps(plaintext: &[u8], step: usize, most: usize) -> Zeroizing<Vec<u8>> {
    let most = most - SEAL_BYTES;
    let len = plaintext.len().saturating_add(4);
    let size = if len <= most {
        (len.div_ceil(step) * step).min(most)
    } else {
        len
    };
    Zeroizing::new(crate::padded_to(plaintext, size))
}

/// Seals with XChaCha20-Poly1305 under a random nonce, which goes in front.
pub(crate) fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("sealing cannot fail");
    [nonce.as_slice(), &sealed].concat()
}

pub(crate) fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    if sealed.len() < 24 {
        bail!("too short");
    }
    let (nonce, body) = sealed.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad })
        .map_err(|_| anyhow!("does not open with this key"))
}

/// The account secret. Kept by each of the account's devices.
/// Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct AccountSecret([u8; 32]);

impl std::fmt::Debug for AccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountSecret(..)")
    }
}

impl AccountSecret {
    /// A new account secret, for an account's first device or to start over.
    pub fn generate() -> AccountSecret {
        AccountSecret(random32())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> AccountSecret {
        AccountSecret(bytes)
    }

    /// A copy of the secret, for keeping it. The copy is the caller's to
    /// wipe (`zeroize`).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The secret, without copying it.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn identity(&self) -> SigningKey {
        SigningKey::from_bytes(&derive(&self.0, "hermod identity key v1"))
    }

    fn inbox(&self) -> BoxSecret {
        // crypto_box wipes its secret key when dropped.
        BoxSecret::from_bytes(*derive(&self.0, "hermod inbox key v1"))
    }

    fn vault_key(&self) -> Zeroizing<[u8; 32]> {
        derive(&self.0, "hermod vault key v1")
    }

    fn marks_key(&self) -> Zeroizing<[u8; 32]> {
        derive(&self.0, "hermod read marks key v1")
    }

    /// The public identity key.
    pub fn identity_key(&self) -> Vec<u8> {
        self.identity().verifying_key().to_bytes().to_vec()
    }

    /// The account's published keys.
    pub fn identity_info(&self) -> IdentityInfo {
        let inbox_key = self.inbox().public_key().as_bytes().to_vec();
        let signature = self
            .identity()
            .sign(&IdentityInfo::signed_message(&inbox_key))
            .to_bytes()
            .to_vec();
        IdentityInfo {
            identity_key: self.identity_key(),
            inbox_key,
            signature,
        }
    }

    /// Certifies that the device `device`, with signing key `key`, is this
    /// account's (`address`, `name@domain` in lower case).
    pub fn certify(&self, address: &str, device: &str, key: &[u8]) -> DeviceCert {
        let signature = self
            .identity()
            .sign(&DeviceCert::signed_message(address, device, key))
            .to_bytes()
            .to_vec();
        DeviceCert {
            address: address.to_string(),
            device: device.to_string(),
            key: key.to_vec(),
            signature,
        }
    }

    /// Signs the account's list of its devices, as version `version`.
    pub fn sign_device_list(
        &self,
        address: &str,
        version: u64,
        devices: Vec<DeviceEntry>,
    ) -> SignedDeviceList {
        let list = DeviceList {
            address: address.to_string(),
            version,
            devices,
        };
        let list = serde_json::to_vec(&list).expect("a device list always serializes");
        let signature = self
            .identity()
            .sign(&SignedDeviceList::signed_message(&list))
            .to_bytes()
            .to_vec();
        SignedDeviceList { list, signature }
    }

    /// Call on the proposed new secret after reviewing the consequences.
    /// The old secret is mandatory for a linked change and cannot be
    /// silently discarded by a response asking for destructive reset.
    pub fn confirm_identity(
        &self,
        review: &Review,
        first: &SignedDeviceList,
        old: Option<&AccountSecret>,
    ) -> Option<Proof> {
        let change = review.change(&self.identity_info(), first)?;
        let previous = match (change.mode, old) {
            (Mode::Linked, Some(secret)) if secret.identity_key() == change.account.identity => {
                Some(Signed::sign(&change, &secret.identity())?)
            }
            (Mode::StartOver, None) => None,
            _ => return None,
        };
        Some(Proof {
            next: change.next,
            consent: Signed::sign(&change, &self.identity())?,
            previous,
        })
    }

    pub fn renew_ownership(&self, renewal: &Renewal) -> Option<Signed<Renewal>> {
        Signed::sign(renewal, &self.identity())
    }

    /// Sign the reviewed deletion plan with the subject's identity key.
    pub fn confirm_deletion(
        &self,
        request: &hermod_proto::control::settlement::DeleteAccount,
    ) -> Option<hermod_proto::record::Signed<hermod_proto::control::settlement::DeleteAccount>>
    {
        let key = self.identity();
        if !request.confirmed
            || !request.reviewed.reconciled
            || request.reviewed.account.identity != key.verifying_key().to_bytes()
        {
            return None;
        }
        hermod_proto::record::Signed::sign(request, &key)
    }

    /// The caller has checked coverage, the starter's right and the MLS
    /// result. Derive both signatures here from the trusted old rules.
    pub fn approve_restart(
        &self,
        review: &hermod_proto::restart::approval::Review<'_>,
    ) -> Option<hermod_proto::restart::approval::Approval> {
        if review.assignment.owner.identity != self.identity().verifying_key().to_bytes() {
            return None;
        }
        let rules = review.destination()?.map(|p| self.sign_policy(&p));
        let statement = review.decision(rules.as_ref())?;
        let decision = hermod_proto::record::Signed::sign(&statement, &self.identity())?;
        Some(hermod_proto::restart::approval::Approval { decision, rules })
    }

    /// Keep the signed offer with the pending contact in the sealed vault.
    pub fn offer_contact(&self, pair: &Pair) -> Option<Signed<Pair>> {
        if !pair.valid() || self.identity_key() != pair.inviter.identity {
            return None;
        }
        Signed::sign(pair, &self.identity())
    }

    /// The app supplies the independently checked pair after the user accepts.
    pub fn accept_contact(&self, pair: &Pair, invitation: &Signed<Pair>) -> Option<Agreement> {
        if self.identity_key() != pair.recipient.identity
            || !pair.valid()
            || invitation.open(&pair.inviter.identity).as_ref() != Some(pair)
        {
            return None;
        }
        Some(Agreement {
            invitation: invitation.clone(),
            acceptance: Signed::sign(
                &Acceptance {
                    invitation: invitation.digest(),
                },
                &self.identity(),
            )?,
        })
    }

    pub fn contact_invite(
        &self,
        offer: &Signed<Pair>,
        their_keys: &IdentityInfo,
        room: &crate::RoomKey,
        profile: Option<&ProfileShare>,
        ticket: Option<&hermod_proto::JoinTicket>,
    ) -> anyhow::Result<Vec<u8>> {
        let pair = offer
            .open(&self.identity_key())
            .ok_or_else(|| anyhow!("Invalid contact offer"))?;
        if !pair.valid()
            || self.identity_key() != pair.inviter.identity
            || their_keys.identity_key != pair.recipient.identity
            || !room.private()
            || room.id() != pair.room
        {
            bail!("Contact offer does not match the invitation");
        }
        self.seal_invite(
            &pair.inviter.address,
            &pair.recipient.address,
            their_keys,
            &room.to_bytes(),
            &pair.channel.host,
            None,
            None,
            None,
            profile,
            ticket,
            None,
            Some(offer),
        )
    }

    /// Only the actor's account can sign a change or accept an offer.
    pub fn sign_owner_change(
        &self,
        change: &hermod_proto::control::OwnerChange,
    ) -> Option<hermod_proto::record::Signed<hermod_proto::control::OwnerChange>> {
        let key = self.identity();
        if change.actor.identity != key.verifying_key().to_bytes() {
            return None;
        }
        hermod_proto::record::Signed::sign(change, &key)
    }

    /// The caller verifies the non-guest place and the current authority
    /// independently. Sign the public part only for this exact private
    /// decision. Neither action alone transfers the channel.
    pub fn sign_conditional_change(
        &self,
        change: &hermod_proto::control::OwnerChange,
        member: hermod_proto::control::CurrentMember<'_>,
        place: hermod_proto::record::Digest,
        pending: Option<(
            &hermod_proto::record::Signed<hermod_proto::control::OwnerChange>,
            &hermod_proto::record::Signed<hermod_proto::control::succession::ConditionalTransfer>,
        )>,
    ) -> Option<hermod_proto::wire::Change> {
        use hermod_proto::{
            control::{
                Consent,
                succession::{ConditionalTransfer, Signature},
            },
            record::Signed,
        };
        let request = self.sign_owner_change(change)?;
        let assignment = &change.assignment;
        let head = &change.authority;
        let signature = match pending {
            None => {
                let body =
                    ConditionalTransfer::for_offer(&request, assignment, head, member, place)?;
                Signature::Offer {
                    signed: Signed::sign(&body, &self.identity())?,
                }
            }
            Some((offer, transfer)) => {
                let consent = Consent {
                    offer: offer.clone(),
                    reply: request.clone(),
                };
                let body = transfer.countersignature(&consent, assignment, head, member, place)?;
                Signature::Acceptance {
                    signed: Signed::sign(&body, &self.identity())?,
                }
            }
        };
        Some(hermod_proto::wire::Change::Conditional { request, signature })
    }

    /// As one of a channel's staff, signs an action of `kind` on the
    /// account at `account`, in `room` whose group `group` is at `epoch`
    /// on this device, at `at`: for the server and the channel's members
    /// to check ([`hermod_proto::due::SignedChannelAction`]).
    pub fn sign_channel_action(
        &self,
        room: &str,
        (group, epoch): (&[u8], u64),
        account: &str,
        kind: hermod_proto::due::ActionKind,
        at: u64,
    ) -> hermod_proto::due::SignedChannelAction {
        use hermod_proto::due::{ChannelAction, SignedChannelAction};
        let action = ChannelAction {
            room: room.to_string(),
            group: group.to_vec(),
            epoch,
            account: hermod_proto::account_key(account),
            kind,
            at,
        };
        let signature = self
            .identity()
            .sign(&action.signed_message())
            .to_bytes()
            .to_vec();
        SignedChannelAction {
            action,
            by: self.identity_key(),
            signature,
        }
    }

    /// As a channel admin, signs `action` on a connection whose challenge
    /// is `challenge` ([`hermod_proto::keys::channel_admin_message`]).
    pub fn sign_admin_action(&self, challenge: &[u8], room: &str, action: &str) -> Vec<u8> {
        let message = hermod_proto::keys::channel_admin_message(challenge, room, action);
        self.identity().sign(&message).to_bytes().to_vec()
    }

    /// As a channel admin, signs `action` in a room that the server of
    /// `hub` hosts, at `at`, on a connection of this account's own
    /// server whose challenge is `challenge`. Gives what goes in the
    /// request where the signature does
    /// ([`hermod_proto::keys::remote_admin_field`]).
    pub fn sign_remote_admin_action(
        &self,
        challenge: &[u8],
        room: &str,
        (hub, address): (&str, &str),
        at: u64,
        action: &str,
    ) -> Vec<u8> {
        let message = hermod_proto::keys::remote_channel_admin_message(
            challenge, room, hub, address, at, action,
        );
        let signature = self.identity().sign(&message).to_bytes();
        hermod_proto::keys::remote_admin_field(at, &signature)
    }

    /// Signs for joining `room` with a join ticket
    /// ([`hermod_proto::JoinAccept`]): this account, at `address`,
    /// joins at `at` with `ticket`, as a guest for `seconds` if that is
    /// not 0, and as a Listener if `listener`. The ticket signs too,
    /// with the key that follows from it: proof that this device holds
    /// it.
    pub fn sign_join_accept(
        &self,
        room: &str,
        address: &str,
        ticket: &hermod_proto::JoinTicket,
        seconds: u32,
        listener: bool,
        at: u64,
    ) -> hermod_proto::JoinAccept {
        use hermod_proto::JoinAccept;
        let hash = ticket.hash();
        let message = JoinAccept::signed_message(room, address, &hash, seconds, listener, at);
        let proof = JoinAccept::proof_message(room, address, &hash, seconds, listener, at);
        JoinAccept {
            address: address.to_string(),
            ticket: hash.to_vec(),
            seconds,
            listener,
            at,
            signature: self.identity().sign(&message).to_bytes().to_vec(),
            proof: ticket.prove(&proof),
        }
    }

    /// Signs a join ticket that this account, at `address`, makes for
    /// `room` at `made`: the ticket's hash ([`hermod_proto::JoinTicket::hash`]),
    /// its key ([`hermod_proto::JoinTicket::key`]) and every term
    /// ([`hermod_proto::TicketRecord`]).
    pub fn sign_ticket(
        &self,
        room: &str,
        address: &str,
        (hash, key): (&[u8], &[u8]),
        terms: &hermod_proto::TicketTerms,
        made: u64,
    ) -> hermod_proto::TicketRecord {
        let message =
            hermod_proto::TicketRecord::signed_message(room, address, (hash, key), terms, made);
        hermod_proto::TicketRecord {
            hash: hash.to_vec(),
            key: key.to_vec(),
            label: terms.label.clone(),
            expires_in: terms.expires_in,
            uses: terms.uses,
            guest: terms.guest,
            listener: terms.listener,
            by: address.to_string(),
            made,
            signature: self.identity().sign(&message).to_bytes().to_vec(),
        }
    }

    /// As a channel admin, signs moving the channel from room `from` to
    /// room `to`, with `version` the version of its rules there, for
    /// members to check against the admins they know.
    pub fn sign_move(&self, from: &str, to: &str, version: u64) -> Vec<u8> {
        let message = hermod_proto::keys::channel_move_message(from, to, version);
        self.identity().sign(&message).to_bytes().to_vec()
    }

    /// As a channel admin, signs the channel's rules.
    pub fn sign_policy(&self, policy: &Policy) -> SignedPolicy {
        let bytes = serde_json::to_vec(policy).expect("rules always serialize");
        let signature = self
            .identity()
            .sign(&SignedPolicy::signed_message(&bytes))
            .to_bytes()
            .to_vec();
        SignedPolicy {
            policy: bytes,
            by: self.identity_key(),
            signature,
        }
    }

    /// Signs a roster of a channel's admins: as its creator the first, as
    /// one of its admins the next.
    pub fn sign_roster(&self, roster: &Roster) -> SignedRoster {
        let bytes = serde_json::to_vec(roster).expect("a roster always serializes");
        let signature = self
            .identity()
            .sign(&SignedRoster::signed_message(&bytes))
            .to_bytes()
            .to_vec();
        SignedRoster {
            roster: bytes,
            by: self.identity_key(),
            signature,
        }
    }

    /// Seals this secret with a recovery key, for the server to keep for
    /// account `address`. Only the key opens it.
    pub fn seal_for_recovery(&self, address: &str, key: &str) -> anyhow::Result<Vec<u8>> {
        let wrap = derive(&recovery_entropy(key)?, "hermod recovery key v1");
        Ok(seal(&wrap, &recovery_aad(address), &self.0))
    }

    /// Opens the server's sealed copy with the recovery key.
    pub fn recover(address: &str, key: &str, sealed: &[u8]) -> anyhow::Result<AccountSecret> {
        let wrap = derive(&recovery_entropy(key)?, "hermod recovery key v1");
        let plain = open(&wrap, &recovery_aad(address), sealed)
            .map_err(|_| anyhow!("that recovery key does not open this account's keys"))?;
        secret_from(Zeroizing::new(plain))
    }

    /// Seals the vault for the account's devices, padded to a step of
    /// [`VAULT_STEP`], so its size says little of how many contacts and
    /// channels it holds. One too large for the server
    /// ([`hermod_proto::MAX_VAULT`]) the server refuses.
    pub fn seal_vault(&self, plaintext: &[u8]) -> Vec<u8> {
        let padded = padded_in_steps(plaintext, VAULT_STEP, hermod_proto::MAX_VAULT);
        seal(&self.vault_key(), b"hermod vault v1", &padded)
    }

    /// Seals the account's read marks for its devices, with a key of
    /// their own, padded to a step of [`MARKS_STEP`] so their size says
    /// little of how many conversations they cover. Marks too large for
    /// the server ([`hermod_proto::MAX_MARKS`]) the server refuses.
    pub fn seal_marks(&self, plaintext: &[u8]) -> Vec<u8> {
        let padded = padded_in_steps(plaintext, MARKS_STEP, hermod_proto::MAX_MARKS);
        seal(&self.marks_key(), b"hermod read marks v1", &padded)
    }

    /// Seals a read note: what one device read or heard a moment ago,
    /// for the account's other devices. With the read marks' key, apart
    /// from them, and always [`hermod_proto::MARKS_NOTE`] bytes. `None`
    /// if `plaintext` does not fit.
    pub fn seal_marks_note(&self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let size = hermod_proto::MARKS_NOTE - SEAL_BYTES;
        if plaintext.len() + 4 > size {
            return None;
        }
        let padded = Zeroizing::new(crate::padded_to(plaintext, size));
        Some(seal(&self.marks_key(), b"hermod read note v1", &padded))
    }

    /// The most a read note holds, in bytes.
    pub const MARKS_NOTE_ROOM: usize = hermod_proto::MARKS_NOTE - SEAL_BYTES - 4;

    pub fn open_marks_note(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        let padded = Zeroizing::new(
            open(&self.marks_key(), b"hermod read note v1", sealed)
                .map_err(|_| anyhow!("the read note does not open with this account's key"))?,
        );
        crate::unpad(&padded)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| anyhow!("the read note is not padded as it should be"))
    }

    pub fn open_marks(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        let padded = Zeroizing::new(
            open(&self.marks_key(), b"hermod read marks v1", sealed)
                .map_err(|_| anyhow!("the read marks do not open with this account's key"))?,
        );
        crate::unpad(&padded)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| anyhow!("the read marks are not padded as they should be"))
    }

    pub fn open_vault(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        let padded = Zeroizing::new(
            open(&self.vault_key(), b"hermod vault v1", sealed)
                .map_err(|_| anyhow!("the vault does not open with this account's key"))?,
        );
        crate::unpad(&padded)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| anyhow!("the vault is not padded as it should be"))
    }

    /// Writes an invitation from this account (`from`) to `to`, whose keys
    /// are `their_keys`, to the room with key `room_key`, sealed so that only
    /// `to`'s devices can read it and nobody can tell who sent it. `hub` is
    /// the domain of the server that hosts the room: for a conversation
    /// between two people, the server of whoever added first; for a
    /// channel, the channel's. With `profile`, it also gives `to` this
    /// account's profile key. `maker` is the address of the account that
    /// made the channel, as this account knows it.
    #[allow(clippy::too_many_arguments)]
    pub fn invite(
        &self,
        from: &str,
        to: &str,
        their_keys: &IdentityInfo,
        room_key: &[u8; 32],
        hub: &str,
        pin: Option<&hermod_proto::moderation::RosterPin>,
        channel: Option<&str>,
        maker: Option<&str>,
        profile: Option<&ProfileShare>,
        ticket: Option<&hermod_proto::JoinTicket>,
        request: Option<&hermod_proto::RequestToken>,
    ) -> anyhow::Result<Vec<u8>> {
        if channel.is_some() != pin.is_some() || pin.is_some_and(|p| !p.valid()) {
            bail!("A channel invitation needs its staff list pin.");
        }
        // Channel invitations and profile updates never authorize a contact.
        self.seal_invite(
            from, to, their_keys, room_key, hub, pin, channel, maker, profile, ticket, request,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_invite(
        &self,
        from: &str,
        to: &str,
        their_keys: &IdentityInfo,
        room_key: &[u8; 32],
        hub: &str,
        pin: Option<&hermod_proto::moderation::RosterPin>,
        channel: Option<&str>,
        maker: Option<&str>,
        profile: Option<&ProfileShare>,
        ticket: Option<&hermod_proto::JoinTicket>,
        request: Option<&hermod_proto::RequestToken>,
        contact: Option<&Signed<Pair>>,
    ) -> anyhow::Result<Vec<u8>> {
        if !their_keys.verify() {
            bail!("{to}'s published keys do not check out");
        }
        let time = crate::now_secs().max(0) as u64;
        let signature = self
            .identity()
            .sign(&Invite::signed_message(
                from, to, time, room_key, hub, pin, channel, maker, profile, ticket, request,
                contact,
            ))
            .to_bytes()
            .to_vec();
        let invite = Invite {
            from: from.into(),
            to: to.into(),
            time,
            identity: self.identity_info(),
            room_key: to_b64(room_key),
            hub: hub.to_ascii_lowercase(),
            pin: pin.cloned(),
            channel: channel.map(str::to_string),
            maker: maker.map(str::to_string),
            profile: profile.cloned(),
            ticket: ticket.cloned(),
            request: request.cloned(),
            contact: contact.cloned(),
            signature: to_b64(&signature),
        };
        seal_to_inbox(&their_keys.inbox_key, &serde_json::to_vec(&invite)?)
    }

    /// Opens a note sealed to this account's inbox ([`seal_to_inbox`]):
    /// what it holds, its padding taken off. `None` for one that is not
    /// sealed to this account, or not padded so.
    fn open_inbox(&self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let plain = Zeroizing::new(self.inbox().unseal(sealed).ok()?);
        Some(Zeroizing::new(crate::unpad(&plain)?.to_vec()))
    }

    /// Opens a report to a channel's staff from the inbox
    /// ([`seal_channel_report`]). `None` for a note that is not sealed to
    /// this account or is not such a report. The report carries no
    /// signature: what it says, and who it says sent it, are claims.
    pub fn open_channel_report(
        &self,
        sealed: &[u8],
    ) -> Option<hermod_proto::report::ChannelReport> {
        let plain = self.open_inbox(sealed)?;
        hermod_proto::report::ChannelReport::from_bytes(&plain)
    }

    /// Opens a note from the inbox that says a request to join a channel
    /// was declined ([`seal_join_declined`]). `None` for a note that is
    /// not sealed to this account or is not such a note. Nothing in it
    /// is signed: the app takes it only for a request it still waits on.
    pub fn open_join_declined(&self, sealed: &[u8]) -> Option<hermod_proto::JoinDeclined> {
        let plain = self.open_inbox(sealed)?;
        hermod_proto::JoinDeclined::from_bytes(&plain)
    }

    /// Opens an invitation from the inbox, for this account (`me`). Checks
    /// that it was meant for us, that the identity key it carries signed
    /// it, and that it names a hub: for a conversation between two
    /// people, the server of one of the two. Whether that key really is the
    /// sender's (`from`) is for the caller to check, against the directory
    /// or the key it knows for that contact.
    pub fn open_invite(&self, me: &str, sealed: &[u8]) -> anyhow::Result<Invite> {
        let plain = self
            .open_inbox(sealed)
            .ok_or_else(|| anyhow!("not sealed to this account"))?;
        let invite: Invite = serde_json::from_slice(&plain)?;
        if !hermod_proto::same_address(&invite.to, me) {
            bail!("an invitation for someone else");
        }
        let room_key = Zeroizing::new(invite.room_key().ok_or_else(|| anyhow!("bad room key"))?);
        let signature = from_b64(&invite.signature).unwrap_or_default();
        if !invite.identity.verify()
            || !hermod_proto::keys::verify(
                &invite.identity.identity_key,
                &Invite::signed_message(
                    &invite.from,
                    &invite.to,
                    invite.time,
                    &*room_key,
                    &invite.hub,
                    invite.pin.as_ref(),
                    invite.channel.as_deref(),
                    invite.maker.as_deref(),
                    invite.profile.as_ref(),
                    invite.ticket.as_ref(),
                    invite.request.as_ref(),
                    invite.contact.as_ref(),
                ),
                &signature,
            )
        {
            bail!("an invitation whose signature does not check out");
        }
        // The hub is a domain as domains are written, so two devices never
        // read one invitation as naming two servers.
        if hermod_proto::validate_domain(&invite.hub).ok().as_deref() != Some(&*invite.hub) {
            bail!("an invitation whose hub is not a domain");
        }
        // Whoever adds first hosts the conversation, so its hub is the
        // server of one of the two: an invitation to talk cannot send its
        // reader to a third server.
        let (from, to) = (address_form(&invite.from), address_form(&invite.to));
        let hub = Some(invite.hub.as_str());
        if invite.channel.is_some() != invite.pin.is_some()
            || invite.pin.as_ref().is_some_and(|p| !p.valid())
        {
            bail!("A channel invitation needs its staff list pin.");
        }
        if invite.channel.is_none()
            && hermod_proto::split_address(&from).1 != hub
            && hermod_proto::split_address(&to).1 != hub
        {
            bail!("an invitation to talk on a server that is neither person's");
        }
        if let Some(offer) = &invite.contact {
            let pair = offer
                .open(&invite.identity.identity_key)
                .ok_or_else(|| anyhow!("Invalid contact offer"))?;
            if !pair.valid()
                || invite.channel.is_some()
                || invite.maker.is_some()
                || invite.request.is_some()
                || pair.channel.host != invite.hub
                || pair.inviter.address != from
                || pair.recipient.address != to
                || invite.identity.identity_key != pair.inviter.identity
                || self.identity_key() != pair.recipient.identity
                || pair.room != crate::RoomKey::from_bytes(*room_key).id()
            {
                bail!("Contact offer does not match the invitation");
            }
        }
        Ok(invite)
    }
}

/// An invitation to talk, left sealed in someone's inbox. Its `Debug`
/// leaves out the room key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    /// The channel's staff list as independently checked by the sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<hermod_proto::moderation::RosterPin>,
    /// The sender's address, `name@domain`.
    pub from: String,
    pub to: String,
    /// When it was written, in seconds since 1970, so an old invitation
    /// played again can be told from a new one.
    pub time: u64,
    /// The sender's published keys, as they say.
    pub identity: IdentityInfo,
    room_key: String,
    /// The domain of the server that hosts the room, its hub: for a
    /// conversation between two people, the server of whoever added
    /// first; for a channel, the channel's. Signed, so no server on the
    /// way can point the reader at another.
    pub hub: String,
    /// For an invite-only channel: its name. The room key is then the
    /// channel's; otherwise it is a contact conversation's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// For a channel: the address of the account that made it, as the
    /// sender knows it. Signed by the sender with the rest, so it is the
    /// sender's word; the channel's staff list says who did once the
    /// channel is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maker: Option<String>,
    /// The sender's profile key and the version of their profile, so
    /// `to` can read their display name and status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileShare>,
    /// For an invite-only channel: a join ticket for `to`, which lets
    /// one account in. For a contact request: a contact ticket of
    /// `to`'s, from a contact link ([`hermod_proto::ContactLink`]),
    /// which `to`'s device has its own server check. Signed with the
    /// rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<hermod_proto::JoinTicket>,
    /// For an invitation that answers `to`'s request to join the
    /// channel ([`hermod_proto::RoomRequest::AskToJoin`]): the token
    /// of that request, which the channel's admins were shown. `to`'s
    /// device takes the invitation as the answer only with the token
    /// it made. Signed with the rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<hermod_proto::RequestToken>,
    /// Present only for a contact offer, never for profile updates.
    pub contact: Option<Signed<Pair>>,
    signature: String,
}

impl Invite {
    #[allow(clippy::too_many_arguments)]
    fn signed_message(
        from: &str,
        to: &str,
        time: u64,
        room_key: &[u8],
        hub: &str,
        pin: Option<&hermod_proto::moderation::RosterPin>,
        channel: Option<&str>,
        maker: Option<&str>,
        profile: Option<&ProfileShare>,
        ticket: Option<&hermod_proto::JoinTicket>,
        request: Option<&hermod_proto::RequestToken>,
        contact: Option<&Signed<Pair>>,
    ) -> Vec<u8> {
        // Always the same fields, each with its length: an empty channel is
        // none (a channel's name is never empty), so an invitation to talk
        // is never taken for one to a channel; an empty profile is none.
        let (from, to) = (address_form(from), address_form(to));
        let time = time.to_be_bytes();
        let hub = hub.to_ascii_lowercase();
        let profile = profile.map(ProfileShare::signed_bytes).unwrap_or_default();
        // An empty ticket is none: a ticket is never empty.
        let ticket = ticket.map(|t| t.to_text()).unwrap_or_default();
        // And an empty request token is none.
        let request = request.map(|t| t.to_text()).unwrap_or_default();
        let offer = contact.map(Signed::digest);
        signed(
            "invitation",
            &[
                from.as_bytes(),
                to.as_bytes(),
                &time,
                room_key,
                hub.as_bytes(),
                &serde_json::to_vec(&pin).expect("a roster pin is JSON"),
                channel.unwrap_or_default().as_bytes(),
                &profile,
                ticket.as_bytes(),
                // An empty maker is none: an address is never empty.
                maker.unwrap_or_default().as_bytes(),
                request.as_bytes(),
                offer.as_ref().map_or(&[], |d| d.0.as_slice()),
            ],
        )
    }

    pub fn room_key(&self) -> Option<[u8; 32]> {
        from_b64(&self.room_key)?.try_into().ok()
    }
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("time", &self.time)
            .field("identity", &self.identity)
            .field("hub", &self.hub)
            .field("channel", &self.channel)
            .field("maker", &self.maker)
            .field("profile", &self.profile)
            .field("ticket", &self.ticket.is_some())
            .field("request", &self.request.is_some())
            .finish_non_exhaustive()
    }
}

/// Seals a report for one of a channel's staff, whose published keys
/// are `their_keys`, so that only their devices can read it. It is
/// sealed to their inbox key with a key made for this one note: nothing
/// in it, or around it, is signed or names its sender.
pub fn seal_channel_report(
    their_keys: &IdentityInfo,
    report: &hermod_proto::report::ChannelReport,
) -> anyhow::Result<Vec<u8>> {
    if !their_keys.verify() {
        bail!("the staff member's published keys do not check out");
    }
    report.check().map_err(|problem| anyhow!(problem))?;
    let bytes = report
        .to_bytes()
        .ok_or_else(|| anyhow!("the report is too large for one note"))?;
    seal_to_inbox(&their_keys.inbox_key, &bytes)
}

/// Seals the note that tells an account, whose published keys are
/// `their_keys`, that its request to join a channel was declined. Only
/// its devices can read it, and nothing in it or around it names who
/// declined.
pub fn seal_join_declined(
    their_keys: &IdentityInfo,
    note: &hermod_proto::JoinDeclined,
) -> anyhow::Result<Vec<u8>> {
    if !their_keys.verify() {
        bail!("the account's published keys do not check out");
    }
    seal_to_inbox(&their_keys.inbox_key, &note.to_bytes())
}

/// What sealing to an inbox adds: an anonymous box's 32-byte key and
/// 16-byte tag.
const INBOX_SEAL_BYTES: usize = 48;

/// Seals `plain` to an account's inbox key, padded so that every inbox
/// note is [`hermod_proto::MAX_NOTE`] bytes, whatever it is: an
/// invitation, a contact request, a report or a declined request all
/// look the same, and a channel's name does not show in its length.
pub(crate) fn seal_to_inbox(inbox_key: &[u8], plain: &[u8]) -> anyhow::Result<Vec<u8>> {
    let size = hermod_proto::MAX_NOTE - INBOX_SEAL_BYTES;
    if plain.len() + 4 > size {
        bail!("a note of {} bytes is too large for an inbox", plain.len());
    }
    let key = BoxPublic::from_slice(inbox_key).map_err(|_| anyhow!("bad inbox key"))?;
    let padded = Zeroizing::new(crate::padded_to(plain, size));
    key.seal(&mut rand::rngs::OsRng, &padded)
        .map_err(|_| anyhow!("could not seal the note"))
}

/// A new recovery key: twelve words (BIP39, 128 random bits), for the
/// user to write down. With it, a device can get the account secret back
/// from the server's sealed copy, with no other device at hand.
pub fn recovery_key() -> Vec<String> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    rand::rngs::OsRng.fill_bytes(entropy.as_mut());
    bip39::Mnemonic::from_entropy(entropy.as_ref())
        .expect("16 bytes is a valid length")
        .words()
        .map(str::to_string)
        .collect()
}

/// Reads a recovery key as typed: case, numbering, commas and extra
/// spaces do not matter.
fn recovery_entropy(typed: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let words: Zeroizing<Vec<String>> = Zeroizing::new(
        typed
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect(),
    );
    let mnemonic = bip39::Mnemonic::parse_normalized(&Zeroizing::new(words.join(" ")))
        .map_err(|e| anyhow!("that is not a recovery key: {e}"))?;
    Ok(Zeroizing::new(mnemonic.to_entropy()))
}

fn recovery_aad(address: &str) -> Vec<u8> {
    signed("recovery", &[address_form(address).as_bytes()])
}

/// Words in each person's half of the safety words: 128 bits written as
/// a BIP39 phrase.
pub const SAFETY_WORDS_EACH: usize = 12;

/// An address as it is signed, hashed and compared: the name in its
/// PRECIS comparison form, the domain in lower case.
pub(crate) fn address_form(address: &str) -> String {
    let (name, domain) = hermod_proto::split_address(address);
    hermod_proto::address_key(name, domain.unwrap_or(""))
}

/// Times the hash is repeated for one person's safety words: it makes
/// searching for a key whose words look alike that much slower.
const SAFETY_ROUNDS: usize = 5200;

/// One person's half of the safety words two contacts compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyWords {
    /// Whose words these are, `name@domain` in lower case.
    pub address: String,
    /// [`SAFETY_WORDS_EACH`] words from the BIP39 English list: 128 bits
    /// and BIP39's four check bits.
    pub words: Vec<&'static str>,
}

/// One account's safety words: a fingerprint of its identity key and
/// address. The key and the
/// address are hashed with SHA-512, again and again with the key, and the
/// first 128 bits are written as twelve words by BIP39 (the `bip39`
/// crate), as a recovery key's bits are.
fn safety_half(address: &str, key: &[u8]) -> SafetyWords {
    let address = address_form(address);
    let mut hash = Sha512::digest(signed("safety words", &[key, address.as_bytes()]));
    for _ in 1..SAFETY_ROUNDS {
        hash = Sha512::new()
            .chain_update(hash)
            .chain_update(key)
            .finalize();
    }
    let words = bip39::Mnemonic::from_entropy(&hash[..16])
        .expect("16 bytes make a BIP39 phrase")
        .words()
        .collect();
    SafetyWords { address, words }
}

/// The words two contacts compare to verify each other: each person's own
/// half, twelve words made from their identity key and address alone, in
/// the same order on both sides (by address). A person's half changes
/// only if their own key does, so it can be read out, printed or posted
/// once and compared by every contact.
pub fn safety_words(a: &str, a_key: &[u8], b: &str, b_key: &[u8]) -> [SafetyWords; 2] {
    let mut halves = [safety_half(a, a_key), safety_half(b, b_key)];
    halves.sort_by(|x, y| x.address.cmp(&y.address));
    halves
}

/// Digits in a linking code.
pub const LINK_CODE_DIGITS: usize = 8;

/// A new linking code: eight random digits.
pub fn link_code() -> String {
    use rand::Rng;
    let digits = rand::distributions::Uniform::from(b'0'..=b'9');
    rand::rngs::OsRng
        .sample_iter(digits)
        .take(LINK_CODE_DIGITS)
        .map(char::from)
        .collect()
}

/// Spaces and dashes typed in a code do not count.
pub fn clean_code(code: &str) -> String {
    code.chars().filter(char::is_ascii_digit).collect()
}

/// One side of linking a device: SPAKE2 with the code, over the server.
pub struct Link {
    state: Spake2<Ed25519Group>,
    /// The message to send the other side.
    pub message: Vec<u8>,
}

impl Link {
    /// Starts linking for the account `address` with `code`.
    pub fn start(address: &str, code: &str) -> Link {
        let (state, message) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(Zeroizing::new(clean_code(code)).as_bytes()),
            &Identity::new(format!("hermod link v1 {}", address_form(address)).as_bytes()),
        );
        Link { state, message }
    }

    fn key(self, theirs: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        let shared = Zeroizing::new(
            self.state
                .finish(theirs)
                .map_err(|_| anyhow!("the other device's linking message is not valid"))?,
        );
        Ok(derive(&shared, "hermod link key v1"))
    }

    /// The device that has the secret: seals it for the new device.
    pub fn send(self, theirs: &[u8], secret: &AccountSecret) -> anyhow::Result<Vec<u8>> {
        Ok(seal(
            &*self.key(theirs)?,
            b"hermod link secret v1",
            &secret.0,
        ))
    }

    /// The new device: opens the secret. Fails if the codes did not match.
    pub fn receive(self, theirs: &[u8], sealed: &[u8]) -> anyhow::Result<AccountSecret> {
        let plain = open(&*self.key(theirs)?, b"hermod link secret v1", sealed)
            .map_err(|_| anyhow!("the code did not match"))?;
        secret_from(Zeroizing::new(plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_keys_checks_each_signature_and_the_exact_review() {
        use hermod_proto::{
            binding::{Account, Id},
            identity::Replace,
            record::Digest,
        };
        let old = AccountSecret::generate();
        let new = AccountSecret::generate();
        let account = Account {
            identity: old.identity_key().try_into().unwrap(),
            incarnation: Id::fresh(),
            address: "kim@example.org".into(),
        };
        let mut review = Review {
            account: account.clone(),
            revision: 2,
            operation: Id::fresh(),
            mode: Mode::Linked,
            last: Some(Digest([3; 32])),
            version: 7,
            challenge: None,
            holdings: vec![],
        };
        let device = "new_phone";
        let entry = DeviceEntry {
            device: device.into(),
            key: vec![2; 32],
        };
        let cert = new.certify(&account.address, device, &entry.key);
        let first = new.sign_device_list(&account.address, 8, vec![entry.clone()]);
        let reset = new.sign_device_list(&account.address, 1, vec![entry]);
        assert!(new.confirm_identity(&review, &reset, Some(&old)).is_none());
        assert!(new.confirm_identity(&review, &first, None).is_none());
        assert!(new.confirm_identity(&review, &first, Some(&new)).is_none());
        let mut request = Replace {
            proof: new.confirm_identity(&review, &first, Some(&old)).unwrap(),
            first,
            certificate: cert,
            identity: new.identity_info(),
        };
        assert!(request.confirms(&review, device));
        assert!(!request.confirms(&review, "stolen_phone"));
        for field in 0..6 {
            let mut stale = review.clone();
            match field {
                0 => stale.account.incarnation = Id::fresh(),
                1 => stale.last = None,
                2 => stale.revision += 1,
                3 => stale.operation = Id::fresh(),
                4 => stale.account.identity = [1; 32],
                _ => stale.version += 1,
            }
            assert!(!request.confirms(&stale, device));
        }
        request.proof.previous = None;
        assert!(!request.confirms(&review, device));
        review.mode = Mode::StartOver;
        assert!(
            new.confirm_identity(&review, &request.first, None)
                .is_none()
        );
        review.challenge = Some(Id::fresh());
        assert!(
            new.confirm_identity(&review, &request.first, Some(&old))
                .is_none()
        );
        request.proof = new.confirm_identity(&review, &request.first, None).unwrap();
        assert!(request.confirms(&review, device));
        review.challenge = Some(Id::fresh());
        assert!(!request.confirms(&review, device));
    }

    #[test]
    fn only_the_exact_sealed_offer_can_be_accepted() -> anyhow::Result<()> {
        use hermod_proto::{
            binding::{Account, Channel, Id},
            moderation::first_link,
        };
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let bo = AccountSecret::generate();
        let room = crate::RoomKey::random();
        let account = |address: &str, secret: &AccountSecret| Account {
            address: address.into(),
            identity: secret.identity_key().try_into().unwrap(),
            incarnation: Id::fresh(),
        };
        let pair = Pair {
            inviter: account("kim@example.org", &kim),
            recipient: account("sam@example.net", &sam),
            channel: Channel {
                host: "example.org".into(),
                creation: Id::fresh(),
                origin_hash: first_link(&room.id()),
            },
            room: room.id(),
            generation: 1,
        };
        let offer = kim.offer_contact(&pair).unwrap();
        let sealed = kim.contact_invite(
            &offer,
            &sam.identity_info(),
            &room,
            Some(&ProfileShare::generate(2)),
            Some(&hermod_proto::JoinTicket::random()),
        )?;
        assert_eq!(sealed.len(), hermod_proto::MAX_NOTE);
        let mut note = sam.open_invite(&pair.recipient.address, &sealed)?;
        assert_eq!(note.contact.take(), Some(offer.clone()));
        let stripped = seal_to_inbox(&sam.identity_info().inbox_key, &serde_json::to_vec(&note)?)?;
        assert!(sam.open_invite(&pair.recipient.address, &stripped).is_err());
        assert!(
            kim.contact_invite(&offer, &bo.identity_info(), &room, None, None)
                .is_err()
        );
        assert!(
            kim.contact_invite(
                &offer,
                &sam.identity_info(),
                &crate::RoomKey::random(),
                None,
                None
            )
            .is_err()
        );
        assert!(sam.offer_contact(&pair).is_none());
        assert!(bo.accept_contact(&pair, &offer).is_none());
        let agreement = sam.accept_contact(&pair, &offer).unwrap();
        assert!(agreement.matches(&pair));
        for index in 0..7 {
            let mut changed = pair.clone();
            match index {
                0 => changed.channel.creation = Id::fresh(),
                1 => changed.generation += 1,
                2 => changed.inviter.incarnation = Id::fresh(),
                3 => changed.recipient.incarnation = Id::fresh(),
                4 => changed.recipient = account("bo@example.net", &bo),
                5 => {
                    changed.room = crate::RoomKey::random().id();
                    changed.channel.origin_hash = first_link(&changed.room);
                }
                _ => changed.channel.host = "example.net".into(),
            }
            assert!(!agreement.matches(&changed));
            assert!(sam.accept_contact(&changed, &offer).is_none());
            if let Some(other) = kim.offer_contact(&changed) {
                let swapped = Agreement {
                    invitation: other,
                    acceptance: agreement.acceptance.clone(),
                };
                assert!(!swapped.matches(&changed));
            }
        }
        Ok(())
    }

    #[test]
    fn invitations_are_sealed_signed_and_addressed() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.from, "kim@a.example");
        assert_eq!(invite.room_key(), Some(room));
        assert_eq!(invite.identity.identity_key, kim.identity_key());
        // Not for anyone else, and not openable by anyone else.
        assert!(sam.open_invite("bo@a.example", &sealed).is_err());
        assert!(kim.open_invite("sam@a.example", &sealed).is_err());

        // An invitation to an invite-only channel names it, signed: the
        // name cannot be changed on the way.
        let pin = hermod_proto::moderation::RosterPin {
            origin: "room".into(),
            index: 2,
            hash: vec![9; 32],
        };
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                Some(&pin),
                Some("Book club"),
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.channel.as_deref(), Some("Book club"));
        assert_eq!(invite.room_key(), Some(room));
        assert_eq!(invite.profile, None);
        assert_eq!(invite.ticket, None);
        assert_eq!(invite.pin.as_ref(), Some(&pin));
        let mut changed = invite;
        changed.pin.as_mut().unwrap().index += 1;
        let altered = seal_to_inbox(
            &sam.identity_info().inbox_key,
            &serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        assert!(sam.open_invite("sam@a.example", &altered).is_err());

        // One to an invite-only channel carries a join ticket, signed,
        // and no `Debug` shows it.
        let ticket = hermod_proto::JoinTicket::random();
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                Some(&pin),
                Some("Book club"),
                None,
                None,
                Some(&ticket),
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.ticket, Some(ticket.clone()));
        assert_eq!(invite.maker, None);
        assert!(!format!("{invite:?}").contains(&ticket.to_text()));

        // One to a channel may say who made the channel: Kim's word,
        // signed with the rest.
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                Some(&pin),
                Some("Book club"),
                Some("ana@a.example"),
                None,
                None,
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.maker.as_deref(), Some("ana@a.example"));
        let message = |maker| {
            Invite::signed_message(
                "kim@a.example",
                "sam@a.example",
                invite.time,
                &room,
                "a.example",
                Some(&pin),
                Some("Book club"),
                maker,
                None,
                None,
                None,
                None,
            )
        };
        assert_ne!(
            message(Some("ana@a.example")),
            message(Some("bo@a.example"))
        );
        assert_ne!(message(Some("ana@a.example")), message(None));

        // One that gives Kim's profile key carries it, signed.
        let share = ProfileShare::generate(4);
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                None,
                None,
                None,
                Some(&share),
                None,
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.profile, Some(share.clone()));
        let shown = format!("{invite:?}");
        assert!(shown.contains("version: 4"), "{shown}");
    }

    #[test]
    fn an_invitation_names_the_server_that_hosts_the_room() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        let pin = hermod_proto::moderation::RosterPin {
            origin: "room".into(),
            index: 1,
            hash: vec![1; 32],
        };
        let invite = |to_talk: bool, hub: &str| {
            kim.invite(
                "Kim@A.example",
                "sam@b.example",
                &sam.identity_info(),
                &room,
                hub,
                (!to_talk).then_some(&pin),
                (!to_talk).then_some("Book club"),
                None,
                None,
                None,
                None,
            )
            .unwrap()
        };
        // To talk: whoever adds first hosts, so the hub is the sender's
        // server, however the address is spelled.
        let opened = sam.open_invite("sam@b.example", &invite(true, "A.Example"));
        assert_eq!(opened.unwrap().hub, "a.example");
        // Or the reader's, when the reader added first and this
        // invitation only passes on a new profile key.
        let opened = sam.open_invite("sam@b.example", &invite(true, "b.example"));
        assert_eq!(opened.unwrap().hub, "b.example");
        // Never a third server's.
        let error = sam
            .open_invite("sam@b.example", &invite(true, "c.example"))
            .unwrap_err();
        assert!(error.to_string().contains("neither person's"), "{error}");
        // A channel is where it is, whoever invites to it.
        let opened = sam.open_invite("sam@b.example", &invite(false, "c.example"));
        assert_eq!(opened.unwrap().hub, "c.example");
        // And a hub is a domain.
        for bad in ["", "not a domain", "a.example/x"] {
            assert!(
                sam.open_invite("sam@b.example", &invite(false, bad))
                    .is_err(),
                "{bad}"
            );
        }

        // The hub is signed: changed on the way, the invitation is void.
        let mut changed: Invite =
            serde_json::from_slice(&sam.open_inbox(&invite(false, "c.example")).unwrap()).unwrap();
        changed.hub = "d.example".into();
        let sealed = seal_to_inbox(
            &sam.identity_info().inbox_key,
            &serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        let error = sam.open_invite("sam@b.example", &sealed).unwrap_err();
        assert!(error.to_string().contains("signature"), "{error}");
    }

    #[test]
    fn every_inbox_note_seals_to_one_size() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        let pin = hermod_proto::moderation::RosterPin {
            origin: "room".into(),
            index: 1,
            hash: vec![1; 32],
        };
        let invite = |channel: Option<&str>| {
            kim.invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                channel.map(|_| &pin),
                channel,
                None,
                None,
                None,
                None,
            )
            .unwrap()
        };
        let to_talk = invite(None);
        let to_a_channel = invite(Some(&"A long channel name ".repeat(3)));
        let declined = seal_join_declined(
            &sam.identity_info(),
            &hermod_proto::JoinDeclined::new(
                "a.example",
                "General",
                hermod_proto::RequestToken::random(),
            ),
        )
        .unwrap();
        for note in [&to_talk, &to_a_channel, &declined] {
            assert_eq!(note.len(), hermod_proto::MAX_NOTE);
        }
        assert_eq!(
            sam.open_invite("sam@a.example", &to_a_channel)
                .unwrap()
                .channel
                .as_deref(),
            Some(&*"A long channel name ".repeat(3))
        );
        // One that was sealed unpadded does not open.
        let unpadded = BoxPublic::from_slice(&sam.identity_info().inbox_key)
            .unwrap()
            .seal(&mut rand::rngs::OsRng, b"{}")
            .unwrap();
        assert!(sam.open_inbox(&unpadded).is_none());
    }

    #[test]
    fn a_profile_key_cannot_be_swapped_into_an_invitation() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                "a.example",
                None,
                None,
                None,
                Some(&ProfileShare::generate(1)),
                None,
                None,
            )
            .unwrap();
        let mut invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        invite.profile = Some(ProfileShare::generate(2));
        let sealed = seal_to_inbox(
            &sam.identity_info().inbox_key,
            &serde_json::to_vec(&invite).unwrap(),
        )
        .unwrap();
        assert!(sam.open_invite("sam@a.example", &sealed).is_err());
    }

    #[test]
    fn an_invitation_to_talk_is_not_one_to_a_channel() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        // Signed as an invitation to talk, then given a channel's name.
        let time = 1;
        let signature = kim
            .identity()
            .sign(&Invite::signed_message(
                "kim@a.example",
                "sam@a.example",
                time,
                &room,
                "a.example",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ))
            .to_bytes();
        let invite = Invite {
            pin: None,
            from: "kim@a.example".into(),
            to: "sam@a.example".into(),
            time,
            identity: kim.identity_info(),
            room_key: to_b64(&room),
            hub: "a.example".into(),
            channel: Some("Lobby".into()),
            maker: None,
            profile: None,
            ticket: None,
            request: None,
            contact: None,
            signature: to_b64(&signature),
        };
        let sealed = seal_to_inbox(
            &sam.identity_info().inbox_key,
            &serde_json::to_vec(&invite).unwrap(),
        )
        .unwrap();
        assert!(sam.open_invite("sam@a.example", &sealed).is_err());
        // And its Debug gives no key away.
        let shown = format!("{invite:?}");
        assert!(!shown.contains(&to_b64(&room)), "{shown}");
    }

    #[test]
    fn linking_passes_the_secret_only_with_the_same_code() {
        let secret = AccountSecret::generate();
        let code = link_code();
        assert_eq!(code.len(), LINK_CODE_DIGITS);
        let new = Link::start("kim@a.example", &code);
        let old = Link::start("kim@a.example", &format!("{} {}", &code[..4], &code[4..]));
        let (new_msg, old_msg) = (new.message.clone(), old.message.clone());
        let sealed = old.send(&new_msg, &secret).unwrap();
        assert_eq!(new.receive(&old_msg, &sealed).unwrap(), secret);

        let new = Link::start("kim@a.example", &code);
        let wrong = Link::start("kim@a.example", "00000000");
        let (new_msg, wrong_msg) = (new.message.clone(), wrong.message.clone());
        let sealed = wrong.send(&new_msg, &secret).unwrap();
        assert!(new.receive(&wrong_msg, &sealed).is_err());
    }

    #[test]
    fn recovery_keys_open_only_their_account() {
        let secret = AccountSecret::generate();
        let words = recovery_key();
        assert_eq!(words.len(), 12);
        let key = words.join(" ");
        let sealed = secret.seal_for_recovery("kim@a.example", &key).unwrap();
        // Typed loosely: numbered, upper case, commas.
        let typed: String = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {}, ", i + 1, w.to_uppercase()))
            .collect();
        assert_eq!(
            AccountSecret::recover("Kim@a.example", &typed, &sealed).unwrap(),
            secret
        );
        assert!(AccountSecret::recover("bo@a.example", &key, &sealed).is_err());
        let other = recovery_key().join(" ");
        assert!(AccountSecret::recover("kim@a.example", &other, &sealed).is_err());
        assert!(AccountSecret::recover("kim@a.example", "not words at all", &sealed).is_err());
    }

    #[test]
    fn safety_words_match_on_both_sides() {
        let (kim, sam) = (AccountSecret::generate(), AccountSecret::generate());
        let one = safety_words(
            "kim@a.example",
            &kim.identity_key(),
            "Sam@a.example",
            &sam.identity_key(),
        );
        let two = safety_words(
            "sam@a.example",
            &sam.identity_key(),
            "kim@a.example",
            &kim.identity_key(),
        );
        assert_eq!(one, two);
        // In the same order on both sides, each half twelve words long.
        assert_eq!(one[0].address, "kim@a.example");
        assert_eq!(one[1].address, "sam@a.example");
        assert!(one.iter().all(|h| h.words.len() == SAFETY_WORDS_EACH));
        // A person's half is theirs alone: it stays when the other
        // person's key changes, and changes with their own.
        let other = AccountSecret::generate();
        let changed = safety_words(
            "kim@a.example",
            &other.identity_key(),
            "sam@a.example",
            &sam.identity_key(),
        );
        assert_ne!(changed[0], one[0]);
        assert_eq!(changed[1], one[1]);
        // The same key under another address gives other words.
        let moved = safety_words(
            "kim@b.example",
            &kim.identity_key(),
            "sam@a.example",
            &sam.identity_key(),
        );
        assert_ne!(moved[0].words, one[0].words);
    }

    #[test]
    fn admins_sign_with_their_identity_key() {
        use hermod_proto::moderation::{Admin, ChannelState, NextRoster};
        let (kim, bo) = (AccountSecret::generate(), AccountSecret::generate());
        let admin = |name: &str, s: &AccountSecret| Admin {
            address: format!("{name}@a.example"),
            key: s.identity_key(),
            level: hermod_proto::moderation::Level::Owner,
        };
        let first = NextRoster::first("r").roster(vec![admin("kim", &kim)]);
        let mut state = ChannelState::start("r", kim.sign_roster(&first)).unwrap();
        // Someone else cannot start the channel in Kim's name.
        assert!(ChannelState::start("r", bo.sign_roster(&first)).is_none());
        let rules = Policy {
            room: "r".into(),
            version: 1,
            roster: 1,
            ..Default::default()
        };
        state.policy = Some(kim.sign_policy(&rules));
        assert_eq!(state.rules_for("r", None), Some(rules.clone()));
        state.policy = Some(bo.sign_policy(&rules));
        assert_eq!(state.rules_for("r", None), None);
        // Kim makes Bo an admin, and Bo's rules count.
        let next = state.admins(None).unwrap().next().unwrap();
        let both = next.roster(vec![admin("kim", &kim), admin("bo", &bo)]);
        assert!(state.extend(kim.sign_roster(&both)));
        let rules = Policy {
            version: 2,
            roster: 2,
            ..rules
        };
        state.policy = Some(bo.sign_policy(&rules));
        assert_eq!(state.rules_for("r", None), Some(rules));
        // What an admin signs on a connection checks out with their key.
        let action = kim.sign_admin_action(&[4; 32], "r", "talk");
        assert!(hermod_proto::keys::verify(
            &kim.identity_key(),
            &hermod_proto::keys::channel_admin_message(&[4; 32], "r", "talk"),
            &action
        ));
        // A signed device list opens with the account's key only.
        let list = kim.sign_device_list(
            "kim@a.example",
            1,
            vec![DeviceEntry {
                device: "device01".into(),
                key: vec![3; 32],
            }],
        );
        assert!(
            list.open(&kim.identity_key())
                .unwrap()
                .has("device01", &[3; 32])
        );
        assert!(list.open(&bo.identity_key()).is_none());
    }

    #[test]
    fn a_report_to_channel_staff_opens_only_for_them_and_is_not_signed() {
        use hermod_proto::report::{CHANNEL_REPORT, ChannelReport};
        use hermod_proto::{ReportCategory, ReportedItem, ReportedKind};
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let report = ChannelReport {
            kind: CHANNEL_REPORT.into(),
            id: "019b0f5e-7c3a-7abc-8def-0123456789ab".into(),
            room: "r".repeat(43),
            about: "bo@a.example".into(),
            category: ReportCategory::Harassment,
            note: "It has gone on for a week.".into(),
            items: vec![ReportedItem {
                seq: None,
                from: "bo@a.example".into(),
                at: 100,
                kind: ReportedKind::Text {
                    text: "get lost".into(),
                },
            }],
            from: None,
            at: 200,
        };
        let sealed = seal_channel_report(&sam.identity_info(), &report).unwrap();
        assert_eq!(sealed.len(), hermod_proto::MAX_NOTE);
        assert_eq!(sam.open_channel_report(&sealed), Some(report.clone()));
        // A declined request to join is its own kind of note: only the
        // one it is for opens it, and it reads as nothing else.
        let declined = hermod_proto::JoinDeclined::new(
            "a.example",
            "General",
            hermod_proto::RequestToken::random(),
        );
        let note = seal_join_declined(&sam.identity_info(), &declined).unwrap();
        assert_eq!(sam.open_join_declined(&note), Some(declined.clone()));
        assert_eq!(kim.open_join_declined(&note), None);
        assert_eq!(sam.open_channel_report(&note), None);
        assert!(sam.open_invite("sam@a.example", &note).is_err());
        assert_eq!(sam.open_join_declined(&sealed), None);
        // Nobody else opens it, and it does not read as an invitation.
        assert_eq!(kim.open_channel_report(&sealed), None);
        assert!(sam.open_invite("sam@a.example", &sealed).is_err());
        // What is sealed is the report alone, and padding: no signature,
        // no key of its sender, nothing that names who sealed it.
        let plain = sam.open_inbox(&sealed).unwrap().to_vec();
        assert_eq!(plain, report.to_bytes().unwrap());
        let json = String::from_utf8(plain).unwrap();
        assert!(
            !json.contains("signature") && !json.contains("identity"),
            "{json}"
        );
        // The same report sealed twice gives different bytes, so the
        // servers on the way cannot match the copies to each other.
        let again = seal_channel_report(&sam.identity_info(), &report).unwrap();
        assert_ne!(sealed, again);

        // An invitation does not read as a report.
        let invite = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &[7; 32],
                "a.example",
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert_eq!(sam.open_channel_report(&invite), None);
        // One that does not check out is not sealed.
        let bad = ChannelReport {
            about: "bo".into(),
            ..report.clone()
        };
        assert!(seal_channel_report(&sam.identity_info(), &bad).is_err());
        // Nor is one for keys that do not check out.
        let mut forged = sam.identity_info();
        forged.inbox_key = kim.identity_info().inbox_key;
        assert!(seal_channel_report(&forged, &report).is_err());
    }

    #[test]
    fn certificates_and_vaults() {
        let kim = AccountSecret::generate();
        let cert = kim.certify("kim@a.example", "device01", &[3; 32]);
        assert!(cert.verify(&kim.identity_key()));
        assert!(kim.identity_info().verify());
        let sealed = kim.seal_vault(b"contacts");
        assert_eq!(kim.open_vault(&sealed).unwrap(), b"contacts");
        assert!(AccountSecret::generate().open_vault(&sealed).is_err());
        // Vaults of different sizes seal to one size, in steps of 16 KiB.
        let bigger = kim.seal_vault(&[b'c'; 10_000]);
        assert_eq!(sealed.len(), bigger.len());
        assert_eq!(sealed.len(), VAULT_STEP + SEAL_BYTES);
        let two = kim.seal_vault(&[b'c'; VAULT_STEP]);
        assert_eq!(two.len(), 2 * VAULT_STEP + SEAL_BYTES);
        assert_eq!(kim.open_vault(&two).unwrap(), [b'c'; VAULT_STEP]);
        // The largest the server takes stays within it.
        let most = kim.seal_vault(&vec![b'c'; hermod_proto::MAX_VAULT - SEAL_BYTES - 4]);
        assert_eq!(most.len(), hermod_proto::MAX_VAULT);
        // One sealed unpadded does not open.
        let unpadded = seal(&kim.vault_key(), b"hermod vault v1", b"{}");
        assert!(kim.open_vault(&unpadded).is_err());
    }

    #[test]
    fn read_marks_seal_apart_from_the_vault() {
        let kim = AccountSecret::generate();
        let marks = kim.seal_marks(b"marks");
        assert_eq!(kim.open_marks(&marks).unwrap(), b"marks");
        assert!(AccountSecret::generate().open_marks(&marks).is_err());
        // Neither opens as the other.
        assert!(kim.open_vault(&marks).is_err());
        assert!(kim.open_marks(&kim.seal_vault(b"marks")).is_err());
        // Padded in steps of 1 KiB.
        assert_eq!(marks.len(), MARKS_STEP + SEAL_BYTES);
        assert_eq!(kim.seal_marks(&[b'm'; 1000]).len(), marks.len());
        assert_eq!(
            kim.seal_marks(&[b'm'; MARKS_STEP]).len(),
            2 * MARKS_STEP + SEAL_BYTES
        );
        // The largest the server takes stays within it.
        let most = kim.seal_marks(&vec![b'm'; hermod_proto::MAX_MARKS - SEAL_BYTES - 4]);
        assert_eq!(most.len(), hermod_proto::MAX_MARKS);
        assert!(
            kim.seal_marks(&vec![b'm'; hermod_proto::MAX_MARKS]).len() > hermod_proto::MAX_MARKS
        );
    }

    #[test]
    fn read_notes_are_one_size_and_open_only_as_notes() {
        let kim = AccountSecret::generate();
        let note = kim.seal_marks_note(b"r").unwrap();
        assert_eq!(note.len(), hermod_proto::MARKS_NOTE);
        let full = kim
            .seal_marks_note(&[b'n'; AccountSecret::MARKS_NOTE_ROOM])
            .unwrap();
        assert_eq!(full.len(), hermod_proto::MARKS_NOTE);
        assert!(
            kim.seal_marks_note(&[b'n'; AccountSecret::MARKS_NOTE_ROOM + 1])
                .is_none()
        );
        assert_eq!(kim.open_marks_note(&note).unwrap(), b"r");
        assert!(AccountSecret::generate().open_marks_note(&note).is_err());
        // A note is not the marks, nor the marks a note.
        assert!(kim.open_marks(&note).is_err());
        assert!(kim.open_marks_note(&kim.seal_marks(b"r")).is_err());
    }
}
