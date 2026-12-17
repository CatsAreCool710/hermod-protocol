//! Server-wide key discovery. Inclusion authenticates a particular log
//! entry. Only the server's fresh signed answer attests to currency.

use super::{Entry, Inclusion, KnownLog, LogProblem, TreeHead, consistent};
use crate::{
    binding::{CHALLENGE_SECONDS, Id},
    control::{Issuance, Origin},
    record::{Signed, Statement, private::Sealed},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    Retiring,
    Revoked,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Proposer(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct Proposer {
    pub domain: String,
    pub generation: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: [u8; 32],
    pub status: KeyStatus,
    pub at: i64,
}
impl Proposer {
    pub(super) fn valid(&self) -> bool {
        self.generation != 0
            && crate::validate_domain(&self.domain).is_ok_and(|v| v == self.domain)
            && ed25519_dalek::VerifyingKey::from_bytes(&self.key).is_ok_and(|v| !v.is_weak())
    }
    fn follows(&self, old: &Self) -> bool {
        if self.at < old.at {
            return false;
        }
        match self.generation.cmp(&old.generation) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Greater => self.key != old.key,
            std::cmp::Ordering::Equal => {
                self.key == old.key
                    && match old.status {
                        KeyStatus::Active => true,
                        KeyStatus::Retiring => self.status != KeyStatus::Active,
                        KeyStatus::Revoked => self.status == KeyStatus::Revoked,
                    }
            }
        }
    }
    pub fn credential(&self) -> Vec<u8> {
        format!("hermod hub {}", self.domain).into_bytes()
    }
    pub fn entry(&self) -> Option<Vec<u8>> {
        let bytes = Entry::Proposer {
            proposer: self.clone(),
        }
        .to_bytes();
        self.valid()
            .then_some(bytes)
            .filter(|b| b.len() <= super::MAX_ENTRY)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub domain: String,
    pub challenge: Id,
    pub from: u64,
}

/// Keep the challenge and its expiry locally. Consume the lookup once.
pub struct Discovery {
    request: Lookup,
    until: i64,
    known: Option<KnownLog>,
    pin: Option<Proposer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Latest {
    pub issuer: Issuance,
    pub query: Lookup,
    pub head: TreeHead,
    pub proposer: Proposer,
}
impl Sealed for Latest {}
impl Statement for Latest {
    const PURPOSE: &'static str = "latest MLS Remove proposer";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposerProof {
    pub answer: Signed<Latest>,
    pub inclusion: Inclusion,
    pub start: Option<Inclusion>,
    #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
    pub consistency: Vec<Vec<u8>>,
}

/// Keep the checked record even for a revoked generation. A historical
/// log entry alone cannot produce this result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProposer {
    proposer: Proposer,
    log: KnownLog,
}
impl VerifiedProposer {
    pub fn record(&self) -> &Proposer {
        &self.proposer
    }
    pub fn log(&self) -> &KnownLog {
        &self.log
    }
    pub fn active(&self) -> Option<&Proposer> {
        (self.proposer.status == KeyStatus::Active).then_some(&self.proposer)
    }
}
impl Discovery {
    pub fn begin(
        domain: &str,
        known: Option<&KnownLog>,
        pin: Option<&Proposer>,
        now: i64,
    ) -> Option<Self> {
        if !crate::validate_domain(domain).is_ok_and(|d| d == domain)
            || known.is_some_and(|k| k.head.domain != domain)
            || pin.is_some_and(|p| p.domain != domain || known.is_none())
        {
            return None;
        }
        let request = Lookup {
            domain: domain.to_owned(),
            challenge: Id::fresh(),
            from: known.map_or(0, |k| k.head.size),
        };
        Some(Self {
            request,
            until: now.checked_add(CHALLENGE_SECONDS)?,
            known: known.cloned(),
            pin: pin.cloned(),
        })
    }
    pub fn request(&self) -> &Lookup {
        &self.request
    }

    pub fn verify(
        self,
        proof: &ProposerProof,
        origin: &Origin<'_>,
        now: i64,
    ) -> Result<VerifiedProposer, LogProblem> {
        use LogProblem::*;
        let latest = proof.answer.open(&origin.key.key).ok_or(BadHead)?;
        let h = &latest.head;
        let p = &latest.proposer;
        if now >= self.until
            || self.request != latest.query
            || self.request.domain != origin.domain
            || !origin.issued(&latest.issuer, now)
            || origin.key.expires <= now
            || h.domain != origin.domain
            || h.at < origin.since
            || h.at > latest.issuer.at
            || !h.holds(origin.domain, std::slice::from_ref(origin.key))
            || p.domain != origin.domain
            || p.at > h.at
            || p.key.as_slice() == origin.key.key
        {
            return Err(BadHead);
        }
        if proof.inclusion.index == 0
            || !matches!(proof.inclusion.open(h),Some(Entry::Proposer{proposer}) if &proposer==p)
        {
            return Err(NotLogged);
        }
        let vrf_key = if let Some(k) = self.known {
            if !consistent(&k.head, h, &proof.consistency) {
                return Err(WentBack);
            }
            k.vrf_key
        } else {
            if !proof.consistency.is_empty() {
                return Err(WentBack);
            }
            match proof
                .start
                .as_ref()
                .filter(|s| s.index == 0)
                .and_then(|s| s.open(h))
            {
                Some(Entry::Start {
                    domain, vrf_key, ..
                }) if domain == origin.domain => vrf_key,
                _ => return Err(NoStart),
            }
        };
        if self.pin.as_ref().is_some_and(|old| !p.follows(old)) {
            return Err(WentBack);
        }
        Ok(VerifiedProposer {
            proposer: latest.proposer,
            log: KnownLog {
                vrf_key,
                head: latest.head,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        federation::{ServerKey, key_id},
        keylog::Log,
    };
    use ed25519_dalek::{Signer, SigningKey};

    const DOMAIN: &str = "hermod.test";
    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn server() -> ServerKey {
        let key = key(1).verifying_key().to_bytes().to_vec();
        ServerKey {
            id: key_id(&key),
            key,
            generation: 1,
            since: 1,
            expires: 1000,
        }
    }
    fn entry(n: u8) -> Proposer {
        Proposer {
            domain: DOMAIN.into(),
            generation: u64::from(n),
            key: key(n + 1).verifying_key().to_bytes(),
            status: KeyStatus::Active,
            at: 10 + i64::from(n),
        }
    }
    fn log() -> Log {
        let mut log = Log::new();
        log.push(
            Entry::Start {
                domain: DOMAIN.into(),
                vrf_key: vec![2; 32],
                at: 1,
            }
            .to_bytes(),
        );
        log.push(entry(1).entry().unwrap());
        log
    }
    fn lookup(old: Option<&VerifiedProposer>) -> Discovery {
        Discovery::begin(DOMAIN, old.map(|o| o.log()), old.map(|o| o.record()), 30).unwrap()
    }
    fn answer(log: &Log, q: &Discovery, p: Proposer, index: u64) -> ProposerProof {
        let issuer = Issuance {
            domain: DOMAIN.into(),
            generation: 1,
            key: server().id,
            at: 31,
        };
        let head = log.head(DOMAIN, 30, &issuer.key, |msg| {
            key(1).sign(msg).to_bytes().to_vec()
        });
        let latest = Latest {
            issuer,
            query: q.request().clone(),
            head,
            proposer: p,
        };
        ProposerProof {
            answer: Signed::sign(&latest, &key(1)).unwrap(),
            inclusion: log.inclusion(index).unwrap(),
            start: log.inclusion(0),
            consistency: if q.request.from == 0 {
                vec![]
            } else {
                log.consistency(q.request.from).unwrap()
            },
        }
    }
    #[test]
    fn inclusion_is_insufficient_without_a_fresh_matching_signed_answer() {
        let origin = Origin {
            domain: DOMAIN,
            since: 1,
            key: &server(),
            generation: 1,
        };
        let l = log();
        let q = lookup(None);
        let reply = answer(&l, &q, entry(1), 1);
        assert_eq!(
            lookup(None).verify(&reply, &origin, 32),
            Err(LogProblem::BadHead)
        );
        assert_eq!(q.verify(&reply, &origin, 90), Err(LogProblem::BadHead));
        let q = lookup(None);
        let wrong = answer(&l, &q, entry(2), 1);
        assert_eq!(q.verify(&wrong, &origin, 32), Err(LogProblem::NotLogged));
        let q = lookup(None);
        let mut no_start = answer(&l, &q, entry(1), 1);
        no_start.start = None;
        assert_eq!(q.verify(&no_start, &origin, 32), Err(LogProblem::NoStart));
        assert!(
            Proposer {
                domain: "Hermod.TEST".into(),
                ..entry(1)
            }
            .entry()
            .is_none()
        );
        assert!(
            Proposer {
                key: [0; 32],
                ..entry(1)
            }
            .entry()
            .is_none()
        );
    }
    #[test]
    fn pin_the_domain_and_generation_and_require_consistency_through_rotation() {
        let origin = Origin {
            domain: DOMAIN,
            since: 1,
            key: &server(),
            generation: 1,
        };
        let mut l = log();
        let q = lookup(None);
        let proof = answer(&l, &q, entry(1), 1);
        let old = q.verify(&proof, &origin, 32).unwrap();
        assert_eq!(
            old.active().unwrap().credential(),
            b"hermod hub hermod.test"
        );
        assert_eq!(proof.inclusion.open(&old.log.head).unwrap().tag(), None);
        let mut revoked = entry(1);
        revoked.status = KeyStatus::Revoked;
        l.push(revoked.entry().unwrap());
        let q = lookup(Some(&old));
        let proof = answer(&l, &q, revoked, 2);
        let old = q.verify(&proof, &origin, 32).unwrap();
        assert!(old.active().is_none());
        let q = lookup(Some(&old));
        let replay = answer(&l, &q, entry(1), 1);
        assert_eq!(q.verify(&replay, &origin, 32), Err(LogProblem::WentBack));
        l.push(entry(2).entry().unwrap());
        let q = lookup(Some(&old));
        let mut proof = answer(&l, &q, entry(2), 3);
        proof.consistency.clear();
        assert_eq!(q.verify(&proof, &origin, 32), Err(LogProblem::WentBack));
        let q = lookup(Some(&old));
        let proof = answer(&l, &q, entry(2), 3);
        let new = q.verify(&proof, &origin, 32).unwrap();
        assert_eq!(new.active(), Some(&entry(2)));
        let q = lookup(Some(&new));
        let proof = answer(&l, &q, entry(1), 1);
        assert_eq!(q.verify(&proof, &origin, 32), Err(LogProblem::WentBack));
    }
}
