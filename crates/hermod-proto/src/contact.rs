//! A contact is confirmed independently of MLS occupancy. Only the
//! intended recipient can accept the exact offer from the sealed inbox.
use crate::{
    binding::{Account, Channel, Id},
    control::{AccountStanding, Issuance, Origin, Standing},
    moderation::first_link,
    record::{Digest, Signed, Statement, private::Sealed},
    split_address, valid_room,
};
use serde::{Deserialize, Serialize};

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Pair(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub channel: Channel,
    pub room: String,
    pub generation: u64,
    pub inviter: Account,
    pub recipient: Account,
}

impl Pair {
    pub fn valid(&self) -> bool {
        self.generation > 0
            && valid_room(&self.room)
            && self.channel.origin_hash == first_link(&self.room)
            && self.inviter.at_home(&self.channel.host)
            && split_address(&self.recipient.address)
                .1
                .is_some_and(|h| self.recipient.at_home(h))
            && self.inviter.address != self.recipient.address
            && self.inviter.identity != self.recipient.identity
            && self.inviter.incarnation != self.recipient.incarnation
    }

    pub fn other(&self, account: &Account) -> Option<&Account> {
        if account == &self.inviter {
            Some(&self.recipient)
        } else if account == &self.recipient {
            Some(&self.inviter)
        } else {
            None
        }
    }
}

impl Sealed for Pair {}
impl Statement for Pair {
    const PURPOSE: &'static str = "contact invitation";
    const LIMIT: usize = 4096;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub invitation: Digest,
}
impl Sealed for Acceptance {}
impl Statement for Acceptance {
    const PURPOSE: &'static str = "contact acceptance";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub invitation: Signed<Pair>,
    pub acceptance: Signed<Acceptance>,
}

impl Agreement {
    /// Compare with independently resolved current lifetimes, room and
    /// creation. A signature from an earlier use of a name is insufficient.
    pub fn matches(&self, expected: &Pair) -> bool {
        expected.valid()
            && self.invitation.open(&expected.inviter.identity).as_ref() == Some(expected)
            && self
                .acceptance
                .open(&expected.recipient.identity)
                .is_some_and(|a| a.invitation == self.invitation.digest())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub issuer: Issuance,
    pub acceptance: Digest,
}
impl Sealed for Confirmation {}
impl Statement for Confirmation {
    const PURPOSE: &'static str = "contact confirmed";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmed {
    pub agreement: Agreement,
    pub receipt: Signed<Confirmation>,
}

impl Confirmed {
    pub fn verified(&self, pair: &Pair, hub: &Origin<'_>, now: i64) -> bool {
        hub.domain == pair.channel.host
            && self.agreement.matches(pair)
            && self.receipt.open(&hub.key.key).is_some_and(|r| {
                hub.issued(&r.issuer, now) && r.acceptance == self.agreement.acceptance.digest()
            })
    }
}

/// Match the invitation saved by the two accounts. The closure stays
/// verifiable after a lost confirmation or removal of all leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ending {
    pub issuer: Issuance,
    pub invitation: Digest,
    pub closure: Digest,
    pub notice: Id,
}
impl Sealed for Ending {}
impl Statement for Ending {
    const PURPOSE: &'static str = "contact ended by closure";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct End {
    pub ending: Signed<Ending>,
    pub closure: Signed<AccountStanding>,
}

impl End {
    pub fn verified(&self, expected: &ExpectedEnd<'_>, now: i64) -> bool {
        let ExpectedEnd {
            pair,
            invitation,
            recipient,
            hub,
            home,
            notice,
        } = expected;
        let Some(closed) = pair.other(recipient) else {
            return false;
        };
        pair.valid()
            && invitation.open(&pair.inviter.identity).as_ref() == Some(*pair)
            && hub.domain == pair.channel.host
            && closed.at_home(home.domain)
            && self.closure.open(&home.key.key).is_some_and(|c| {
                c.account == *closed
                    && home.issued(&c.issuer, now)
                    && c.sequence > 0
                    && (c.standing == Standing::Closed || c.retirement().is_some())
            })
            && self.ending.open(&hub.key.key).is_some_and(|e| {
                hub.issued(&e.issuer, now)
                    && e.invitation == invitation.digest()
                    && e.closure == self.closure.digest()
                    && e.notice == *notice
            })
    }
}

pub struct ExpectedEnd<'a> {
    pub pair: &'a Pair,
    pub invitation: &'a Signed<Pair>,
    pub recipient: &'a Account,
    pub hub: &'a Origin<'a>,
    pub home: &'a Origin<'a>,
    pub notice: Id,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::{ServerKey, key_id};
    use ed25519_dalek::SigningKey;

    #[test]
    fn activation_and_ending_require_their_own_signatures_and_exact_lifetimes() {
        let key = |byte| SigningKey::from_bytes(&[byte; 32]);
        let server = |n| {
            let key = key(n).verifying_key().to_bytes().to_vec();
            ServerKey {
                id: key_id(&key),
                key,
                generation: 1,
                since: 1,
                expires: 100,
            }
        };
        let host = server(3);
        let peer = server(4);
        let hub = host.origin("example.org");
        let home = peer.origin("example.net");
        let issued = |origin: &Origin<'_>| Issuance {
            domain: origin.domain.into(),
            key: origin.key.id.clone(),
            generation: 1,
            at: 20,
        };
        let account = |address: &str, n| Account {
            address: address.into(),
            identity: key(n).verifying_key().to_bytes(),
            incarnation: Id::fresh(),
        };
        let room = crate::room_id(&[7; 32]);
        let pair = Pair {
            channel: Channel {
                host: hub.domain.into(),
                creation: Id::fresh(),
                origin_hash: first_link(&room),
            },
            room,
            generation: 1,
            inviter: account("kim@example.org", 1),
            recipient: account("sam@example.net", 2),
        };
        let invitation = Signed::sign(&pair, &key(1)).unwrap();
        let acceptance = Signed::sign(
            &Acceptance {
                invitation: invitation.digest(),
            },
            &key(2),
        )
        .unwrap();
        let receipt = Signed::sign(
            &Confirmation {
                issuer: issued(&hub),
                acceptance: acceptance.digest(),
            },
            &key(3),
        )
        .unwrap();
        let confirmed = Confirmed {
            agreement: Agreement {
                invitation: invitation.clone(),
                acceptance,
            },
            receipt,
        };
        assert!(confirmed.verified(&pair, &hub, 22));
        assert!(!confirmed.verified(&pair, &home, 22));
        // A hub clock a little ahead of the device's is accepted; one far
        // ahead is not.
        assert!(confirmed.verified(&pair, &hub, 19));
        assert!(!confirmed.verified(&pair, &hub, 20 - crate::control::ISSUED_SKEW_SECONDS - 1));
        let notice = Id::fresh();
        let expected = ExpectedEnd {
            pair: &pair,
            invitation: &invitation,
            recipient: &pair.inviter,
            hub: &hub,
            home: &home,
            notice,
        };
        let end = |account: Account, standing: Standing, signer| {
            let closure = Signed::sign(
                &AccountStanding {
                    issuer: issued(&home),
                    account,
                    sequence: 1,
                    event: Id::fresh(),
                    standing,
                },
                &key(4),
            )
            .unwrap();
            let ending = Signed::sign(
                &Ending {
                    issuer: issued(&hub),
                    invitation: invitation.digest(),
                    closure: closure.digest(),
                    notice,
                },
                &key(signer),
            )
            .unwrap();
            End { ending, closure }
        };
        let terminal = end(pair.recipient.clone(), Standing::Closed, 3);
        assert!(terminal.verified(&expected, 22));
        assert!(!terminal.verified(
            &ExpectedEnd {
                notice: Id::fresh(),
                ..expected
            },
            22
        ));
        assert!(!end(pair.recipient.clone(), Standing::Disabled, 3).verified(&expected, 22));
        assert!(!end(pair.recipient.clone(), Standing::Closed, 4).verified(&expected, 22));
        assert!(!end(account("sam@example.net", 2), Standing::Closed, 3).verified(&expected, 22));
        let mut another = pair.clone();
        another.channel.creation = Id::fresh();
        assert!(!confirmed.verified(&another, &hub, 22));
        assert!(!terminal.verified(
            &ExpectedEnd {
                pair: &another,
                ..expected
            },
            22
        ));
    }
}
