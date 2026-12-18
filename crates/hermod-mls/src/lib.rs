//! OpenMLS public checks common to hosts and members. This crate
//! neither creates member secrets nor holds a proposal signing key.

pub mod coverage;
pub mod handshake;
pub mod intake;
pub mod observer;
pub mod policy;
pub mod storage;
pub mod succession;

use hermod_proto::binding::Membership;
use openmls::prelude::{Ciphersuite, Credential, CredentialType};

/// X25519, AES-128-GCM, SHA-256 and Ed25519.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Verify both the account certificate and the device signature over
/// this room and MLS signing key. Directory trust remains independent.
pub fn credential(room: &str, c: &Credential, key: &[u8]) -> Option<Membership> {
    if c.credential_type() != CredentialType::Basic {
        return None;
    }
    let m: Membership = serde_json::from_slice(c.serialized_content()).ok()?;
    m.valid_for(room, key).then_some(m)
}
