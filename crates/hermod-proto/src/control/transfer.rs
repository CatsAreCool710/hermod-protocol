//! An ordinary handover and the first roster following final closure.
//! Verify against the existing chain and current assignment, independent
//! of the material submitted with the request.

use super::{
    Accepted, Account, Admin, Assignment, Authority, Change, Consent, Digest, Level, OwnerChange,
    Signed, SignedPolicy, SignedRoster, is_owner, rules_hash, same_address,
};
use serde::{Deserialize, Serialize};

/// Current verified inputs. In the interval after a closure, the effective
/// roles include its verified effects and the old signed bytes stay intact.
pub struct Current<'a> {
    pub authority: &'a Authority,
    pub room: &'a str,
    pub roster: &'a SignedRoster,
    pub policy: Option<&'a SignedPolicy>,
    pub effective: &'a [Admin],
    pub assignment: &'a Assignment,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Carried(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Carried {
    pub roster: SignedRoster,
    pub rules: Option<SignedPolicy>,
}

impl Current<'_> {
    /// Rebind exactly one Owner key. The old Owner signs both the
    /// new roster and its association with this particular change.
    pub fn renews(
        &self,
        proof: &crate::identity::Proof,
        operation: crate::binding::Id,
        renewal: &crate::identity::Continuation,
    ) -> bool {
        let owner = &self.assignment.owner;
        let Some(change) = proof.verify(owner, operation) else {
            return false;
        };
        if change.mode != crate::identity::Mode::Linked
            || !owner.at_home(&self.authority.channel.host)
            || self.effective.iter().any(|a| a.key == change.next)
            || renewal.approval.open(&owner.identity)
                != Some(crate::identity::Renewal {
                    consent: proof.consent.digest(),
                    holding: self.assignment.holding,
                    authority: self.authority.clone(),
                    roster: Digest(renewal.next.roster.hash()),
                    rules: renewal.next.rules.as_ref().map(rules_hash),
                })
        {
            return false;
        }
        let mut expected = self.effective.to_vec();
        let Some(role) = expected.iter_mut().find(|a| is_owner(a, owner)) else {
            return false;
        };
        role.key = change.next.to_vec();
        let incoming = Account {
            identity: change.next,
            ..owner.clone()
        };
        self.carries(&renewal.next, &incoming, &expected)
    }

    fn carries(&self, next: &Carried, signer: &Account, expected: &[Admin]) -> bool {
        if !super::valid_owners(
            self.effective,
            &self.authority.channel.host,
            self.authority.private,
        ) || !super::valid_owners(
            expected,
            &self.authority.channel.host,
            self.authority.private,
        ) || !self.authority.binds(self.roster, self.policy)
            || !self
                .effective
                .iter()
                .any(|a| is_owner(a, &self.assignment.owner))
            || next.roster.by != self.assignment.owner.identity
        {
            return false;
        }
        let (Some(old), Some(new)) = (self.roster.read(), next.roster.read()) else {
            return false;
        };
        if new.origin != old.origin
            || new.prev != self.authority.roster.0
            || old.index.checked_add(1) != Some(new.index)
            || new.admins.len() != expected.len()
            || !expected.iter().all(|a| new.admins.contains(a))
            || !new.admins.iter().any(|a| is_owner(a, signer))
        {
            return false;
        }
        match (self.policy, &next.rules) {
            (None, None) => true,
            (Some(was), Some(now)) if now.by == signer.identity => {
                let Some(mut rules) = was.as_signed(&old.admins, old.index) else {
                    return false;
                };
                if rules.room != self.room || !rules.allows(&signer.address) {
                    return false;
                }
                rules.roster = new.index;
                now.as_signed(&new.admins, new.index) == Some(rules)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferComplete {
    pub consent: Consent,
    pub next: Carried,
}
impl TransferComplete {
    /// Supply current local standing and independently verified membership.
    /// An unexecuted transition first needs
    /// its continuation link, even for a handover to a co-owner.
    pub fn valid(
        &self,
        current: &Current<'_>,
        offered: &Authority,
        incoming: &Account,
        member: Option<super::CurrentMember<'_>>,
    ) -> bool {
        let head = current.authority;
        if head.transition.is_some()
            || offered.roster != head.roster
            || offered.policy != head.policy
            || offered.transition != head.transition
        {
            return false;
        }
        let next_roster = Digest(self.next.roster.hash());
        let carried_rules = self.next.rules.as_ref().map(rules_hash);
        let promote = match self
            .consent
            .check(current.assignment, incoming, offered, head, member)
        {
            Some(Accepted::Handover {
                next_roster: n,
                carried_rules: r,
            }) if n == next_roster && r == carried_rules => false,
            Some(Accepted::Promotion {
                next_roster: n,
                carried_rules: r,
            }) if n == next_roster
                && r == carried_rules
                && !head.private
                && !current.effective.iter().any(|a| is_owner(a, incoming)) =>
            {
                true
            }
            _ => return false,
        };
        let mut expected: Vec<_> = current
            .effective
            .iter()
            .filter(|a| promote || !is_owner(a, &current.assignment.owner))
            .cloned()
            .collect();
        if let Some(a) = expected
            .iter_mut()
            .find(|a| a.key == incoming.identity || same_address(&a.address, &incoming.address))
        {
            if a.key != incoming.identity || !same_address(&a.address, &incoming.address) {
                return false;
            }
            a.level = Level::Owner;
        } else {
            expected.push(Admin {
                address: incoming.address.clone(),
                key: incoming.identity.to_vec(),
                level: Level::Owner,
            });
        }
        current.carries(&self.next, incoming, &expected)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContinueRoster {
    pub authority: Signed<OwnerChange>,
    pub next: Carried,
}
impl ContinueRoster {
    pub fn valid(&self, current: &Current<'_>) -> bool {
        let owner = &current.assignment.owner;
        let Some(change) = self
            .authority
            .decision(owner, current.authority, current.assignment)
        else {
            return false;
        };
        change.change
            == Change::ContinueRoster {
                next_roster: Digest(self.next.roster.hash()),
                carried_rules: self.next.rules.as_ref().map(rules_hash),
            }
            && current.carries(&self.next, owner, current.effective)
    }
}
