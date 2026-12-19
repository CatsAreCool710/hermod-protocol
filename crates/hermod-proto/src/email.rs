//! Sign-up terms, verified email and recovery, local to the home server.
//! Only the pre-login actions may precede authentication. A mailbox is
//! never an account identifier or a key for conversation content.
use serde::{Deserialize, Serialize};

pub const MAX_WAIT_SECONDS: u32 = 7 * 86_400;
pub const DEFAULT_WAIT_SECONDS: u32 = 3600;
pub const MAX_RULES_BYTES: usize = 16 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Policy,
    VerifySignup {
        username: String,
        code: String,
    },
    ResendSignup {
        username: String,
        email: String,
    },
    Reset {
        username: String,
        email: String,
    },
    CheckReset {
        username: String,
        code: String,
    },
    StartPassword {
        ticket: String,
        second: Option<String>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        request: Vec<u8>,
    },
    FinishPassword {
        step: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        record: Vec<u8>,
    },
    Status,
    Change {
        email: String,
    },
    VerifyChange {
        code: String,
    },
    Remove,
    Stop {
        kind: Kind,
        id: String,
    },
    ApproveReset {
        id: String,
    },
    Set {
        change: Change,
    },
    Test {
        email: String,
    },
}

impl Request {
    pub fn before_login(&self) -> bool {
        matches!(
            self,
            Self::Policy
                | Self::VerifySignup { .. }
                | Self::ResendSignup { .. }
                | Self::Reset { .. }
                | Self::CheckReset { .. }
                | Self::StartPassword { .. }
                | Self::FinishPassword { .. }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub require: Option<bool>,
    pub password_reset: Option<bool>,
    pub wait_seconds: Option<u32>,
    pub accounts_per_address: Option<u32>,
    pub rules: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub ready: bool,
    pub require: bool,
    pub password_reset: bool,
    pub wait_seconds: u32,
    pub accounts_per_address: u32,
    pub rules: String,
    pub version: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            ready: false,
            require: false,
            password_reset: false,
            wait_seconds: DEFAULT_WAIT_SECONDS,
            accounts_per_address: 1,
            rules: String::new(),
            version: 0,
        }
    }
}

impl Policy {
    pub fn agreement(&self) -> Option<u64> {
        (!self.rules.is_empty()).then_some(self.version)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Reset,
    Closure,
}

/// Only the exact outstanding operation can be stopped or approved.
/// A reset may be stopped before the new password has been submitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub kind: Kind,
    pub id: String,
    pub applies_at: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub verified_at: Option<i64>,
    pub pending: Vec<Pending>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    Policy {
        policy: Policy,
    },
    Rules {
        rules: String,
        version: u64,
    },
    SignupCode {
        username: String,
    },
    SignupVerified {
        pending: bool,
    },
    ResetRequested,
    ResetVerified {
        ticket: String,
        second: bool,
    },
    PasswordChallenge {
        step: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        response: Vec<u8>,
    },
    PasswordScheduled {
        applies_at: i64,
    },
    ChangeCode,
    Status {
        status: Status,
    },
    Notice {
        pending: Pending,
    },
    Changed {
        verified_at: Option<i64>,
    },
    Sent,
    Problem {
        message: String,
    },
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EmailRequest(<redacted>)")
    }
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EmailEvent(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientMessage, ServerMessage};

    #[test]
    fn secrets_are_omitted_from_diagnostics_and_owner_actions_need_login() {
        let hidden = "private-input";
        for request in [
            Request::Reset {
                username: "Kim".into(),
                email: hidden.into(),
            },
            Request::CheckReset {
                username: "Kim".into(),
                code: hidden.into(),
            },
            Request::StartPassword {
                ticket: hidden.into(),
                second: Some(hidden.into()),
                request: vec![1],
            },
            Request::FinishPassword {
                step: hidden.into(),
                record: vec![1],
            },
        ] {
            assert!(request.before_login());
            let message = ClientMessage::Email {
                protocol: 1,
                request,
            };
            assert!(!format!("{message:?}").contains(hidden));
            assert!(ClientMessage::from_json(&message.to_json()).is_ok_and(|m| m == message));
        }
        for request in [
            Request::Stop {
                id: hidden.into(),
                kind: Kind::Closure,
            },
            Request::ApproveReset { id: hidden.into() },
            Request::Set {
                change: Change::default(),
            },
            Request::Test {
                email: hidden.into(),
            },
            Request::Remove,
        ] {
            assert!(!request.before_login());
            assert!(!format!("{request:?}").contains(hidden));
        }
        let message = ServerMessage::Email {
            event: Event::ResetVerified {
                ticket: hidden.into(),
                second: true,
            },
        };
        assert!(!format!("{message:?}").contains(hidden));
        assert!(ServerMessage::from_json(&message.to_json()).is_ok_and(|m| m == message));
    }

    #[test]
    fn a_closure_can_only_be_stopped_and_rules_name_the_reviewed_version() {
        let mut policy = Policy::default();
        assert_eq!(policy.agreement(), None);
        assert_eq!(policy.wait_seconds, 3600);
        policy.rules = "Be kind.".into();
        policy.version = 3;
        assert_eq!(policy.agreement(), Some(3));
        assert!(
            serde_json::from_str::<Request>(
                r#"{"action":"approve_reset","kind":"closure","id":"other"}"#
            )
            .is_err()
        );
    }
}
