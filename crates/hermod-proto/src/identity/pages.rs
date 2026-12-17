//! A page is a transport unit, never a substitute for the signed review.
use super::*;

const PAGE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub digest: Digest,
    pub after: Id,
}

#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("ReviewPage(<redacted>)")]
#[serde(deny_unknown_fields)]
pub struct ReviewPage {
    digest: Digest,
    after: Option<Id>,
    more: bool,
    review: Review,
}

impl ReviewPage {
    pub fn next(&self) -> Option<Cursor> {
        self.more.then_some(Cursor {
            digest: self.digest,
            after: self.review.holdings.last()?.holding,
        })
    }
}

impl Review {
    pub(super) fn digest(&self) -> Option<Digest> {
        Some(Digest::of(
            "identity review",
            &[&serde_json::to_vec(self).ok()?],
        ))
    }

    /// Always start from the full current review. A change on any page
    /// invalidates the cursor, including changes outside the requested page.
    pub fn page(mut self, cursor: Option<Cursor>) -> Option<ReviewPage> {
        let digest = self.digest()?;
        if let Some(c) = cursor {
            let at = self
                .holdings
                .binary_search_by_key(&c.after.0, |e| e.holding.0)
                .ok()?
                + 1;
            if c.digest != digest || at >= self.holdings.len() || !at.is_multiple_of(PAGE) {
                return None;
            }
            self.holdings.drain(..at);
        }
        let more = self.holdings.len() > PAGE;
        self.holdings.truncate(PAGE);
        Some(ReviewPage {
            digest,
            after: cursor.map(|c| c.after),
            more,
            review: self,
        })
    }

    /// Check the entire snapshot before showing effects or signing.
    pub fn assemble(pages: impl IntoIterator<Item = ReviewPage>) -> Option<Self> {
        let mut parts = pages.into_iter();
        let mut page = parts.next()?;
        let mut header = page.review.clone();
        header.holdings.clear();
        let mut holdings = Vec::new();
        let digest = page.digest;
        let mut after = None;
        loop {
            let chunk = std::mem::take(&mut page.review.holdings);
            if page.review != header
                || page.digest != digest
                || page.after != after
                || chunk.len() > PAGE
                || (page.more && chunk.len() != PAGE)
                || (after.is_some() && chunk.is_empty())
            {
                return None;
            }
            after = chunk.last().map(|e| e.holding);
            holdings.extend(chunk);
            if !page.more {
                break;
            }
            page = parts.next()?;
        }
        if parts.next().is_some() || !holdings.windows(2).all(|p| p[0].holding.0 < p[1].holding.0) {
            return None;
        }
        header.holdings = holdings;
        (header.digest()? == digest).then_some(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerMessage, binding::Channel, objects::fits, wire::AccountResult};

    #[test]
    fn every_page_is_needed_and_any_change_invalidates_the_cursor() {
        let mut review = Review {
            account: Account {
                address: "kim@example.org".into(),
                incarnation: Id::fresh(),
                identity: [1; 32],
            },
            operation: Id::fresh(),
            revision: 3,
            version: 1,
            mode: Mode::Linked,
            challenge: None,
            last: None,
            holdings: Vec::new(),
        };
        let empty = review.clone().page(None).unwrap();
        assert_eq!(Review::assemble([empty]), Some(review.clone()));
        for i in 0..(PAGE * 2 + 1) {
            review.holdings.push(Effect {
                holding: Id((i as u128).to_be_bytes()),
                authority: Authority {
                    channel: Channel {
                        host: "example.org".into(),
                        creation: Id::fresh(),
                        origin_hash: [3; 32],
                    },
                    private: true,
                    revision: 1,
                    roster: Digest([4; 32]),
                    policy: None,
                    transition: None,
                },
                outcome: Outcome::Continue,
            });
        }
        let first = review.clone().page(None).unwrap();
        let middle = review.clone().page(first.next()).unwrap();
        let last = review.clone().page(middle.next()).unwrap();
        assert_eq!(last.next(), None);
        let all = [first.clone(), middle.clone(), last.clone()];
        for page in &all {
            assert!(fits(&ServerMessage::AccountControl {
                answer: Box::new(AccountResult::IdentityReview {
                    page: Box::new(page.clone())
                })
            }));
        }
        assert_eq!(Review::assemble(all.clone()), Some(review.clone()));
        assert!(Review::assemble([first.clone(), last.clone()]).is_none());
        assert!(Review::assemble([first.clone(), middle.clone(), middle, last.clone()]).is_none());
        assert!(Review::assemble([first.clone()]).is_none());
        let mut altered = all;
        altered[2].review.holdings[0].outcome = Outcome::Delete;
        assert!(Review::assemble(altered).is_none());
        review.holdings.last_mut().unwrap().authority.revision += 1;
        assert!(review.page(first.next()).is_none());
    }
}
