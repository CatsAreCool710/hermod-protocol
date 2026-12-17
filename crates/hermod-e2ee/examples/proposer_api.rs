//! Downstream compile control. Enable the negative cases only from the
//! boundary check, which verifies the compiler diagnostics.
use hermod_mls::policy::Target;
use hermod_proposer::Proposer;

pub fn allowed(key: &Proposer, target: Target<'_>) -> anyhow::Result<Vec<u8>> {
    key.remove(target)
}

#[cfg(proposer_api_probe)]
pub fn forbidden(key: &Proposer) {
    key.add();
    key.sign(b"arbitrary");
    let _ = &key.0;
}

fn main() {}
