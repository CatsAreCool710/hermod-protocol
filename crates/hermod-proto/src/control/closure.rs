//! A final account event and its application to one holding. Never
//! reconstruct membership, a live grant or a trusted signing key from
//! this bundle. Replay uses the verified inputs at that revision.

use super::*;

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ClosureProof(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ClosureProof {
    pub event: Signed<AccountStanding>,
    pub decision: Signed<OwnershipDecision>,
    pub consent: Option<Consent>,
}

/// The local, verified place at execution and the heads on which both
/// parties acted. A suspension need not have ended for a place to exist.
pub struct Designation<'a> {
    pub member: CurrentMember<'a>,
    pub offered: &'a Authority,
    pub accepted: &'a Authority,
}

/// These inputs come from the independently checked ownership history.
/// Supply a grant only when a vacancy requires the designation. An
/// unresolved designation or uncertain survivor prevents a decision.
pub struct Before<'a> {
    pub holding: Holding<'a>,
    pub effective: &'a [Admin],
    pub standing: Option<&'a AccountStanding>,
    pub resolved: bool,
    pub successor: Option<Designation<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    End,
    Inherit {
        head: Box<Authority>,
        effective: Vec<Admin>,
    },
}

impl ClosureProof {
    /// A decision signs both the previous transition and the exact
    /// digests of the final event and applicable grant. Its digest is
    /// therefore also the predecessor for the next decision or roster.
    pub fn resolve(
        &self,
        before: Before<'_>,
        host: &Origin<'_>,
        home: &Origin<'_>,
        now: i64,
    ) -> Option<Resolution> {
        let current = &before.holding;
        if !before.resolved || self.consent.as_ref().map(Consent::digest) != current.grant {
            return None;
        }
        let end =
            self.decision
                .final_closure(host, &self.event, home, before.standing, current, now)?;
        let choice = match (&self.consent, before.successor) {
            (None, None) => Successor::None,
            (Some(consent), Some(d))
                if d.member.channel == &current.head.channel
                    && before
                        .effective
                        .iter()
                        .filter(|a| a.level == Level::Owner)
                        .count()
                        == 1 =>
            {
                Successor::Designated {
                    candidate: d.member.account,
                    member: Some(d.member),
                    consent,
                    active: current.grant?,
                    offered: d.offered,
                    accepted: d.accepted,
                }
            }
            _ => return None,
        };
        match on_closure(&end, before.effective, true, choice) {
            Disposition::Delete => Some(Resolution::End),
            Disposition::Wait => None,
            Disposition::Continue(effective) => {
                let mut head = current.head.clone();
                if !valid_owners(&effective, &head.channel.host, head.private) {
                    return None;
                }
                head.revision = head.revision.checked_add(1)?;
                head.transition = Some(self.decision.digest());
                Some(Resolution::Inherit {
                    head: Box::new(head),
                    effective,
                })
            }
        }
    }
}
