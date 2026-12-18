//! Only an accepted handshake may enter bounded restart storage. The
//! outer delivery uses a fresh recipient, never a signing key.
use crate::CIPHERSUITE;
use anyhow::{Context, Result, anyhow, ensure};
use hermod_proto::{
    binding::{Binding, Channel, Group},
    record::{Digest, Signed},
    restart::handshake::{self, Chunk, Handshake, Lookup, MAX_SEALED},
};
use openmls::prelude::{HpkeConfig, OpenMlsCrypto, tls_codec::Serialize as _};
use openmls_rust_crypto::RustCrypto;

fn seal(recipient: &[u8; 32], info: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let config = HpkeConfig(
        CIPHERSUITE.hpke_kem_algorithm(),
        CIPHERSUITE.hpke_kdf_algorithm(),
        CIPHERSUITE.hpke_aead_algorithm(),
    );
    Ok(RustCrypto::default()
        .hpke_seal(config, recipient, info, &[], plain)
        .map_err(|_| anyhow!("handshake sealing failed"))?
        .tls_serialize_detached()?)
}

pub fn retain(
    recipient: &[u8; 32],
    channel: &Channel,
    group: &Group,
    receipt: Digest,
    previous: Digest,
    item: &Handshake,
) -> Result<Vec<u8>> {
    item.check(channel, group, previous)
        .context("invalid retired handshake")?;
    let data = seal(
        recipient,
        &handshake::info(receipt, previous),
        &serde_json::to_vec(item)?,
    )?;
    ensure!(data.len() <= MAX_SEALED, "oversized retired handshake");
    Ok(data)
}

pub fn deliver(
    request: &Signed<Lookup>,
    binding: &Binding,
    now: i64,
    data: &[u8],
) -> Result<Vec<u8>> {
    let ask = request
        .lookup(binding, now)
        .context("invalid handshake recipient")?;
    let part = Chunk::take(data, ask.index).context("unknown handshake part")?;
    seal(&ask.hpke, &request.info(), &serde_json::to_vec(&part)?)
}

/// The caller checks both historical disclosure and present access
/// inside the same transaction. No public copy of the ticket.
pub fn deliver_invitation(
    request: &Signed<hermod_proto::restart::invitation::Lookup>,
    binding: &Binding,
    now: i64,
    invitation: &hermod_proto::restart::invitation::Invitation,
) -> Result<Vec<u8>> {
    let ask = request
        .lookup(binding, now)
        .context("invalid admission recipient")?;
    let data = serde_json::to_vec(invitation)?;
    ensure!(
        data.len() <= hermod_proto::TREE_PART,
        "oversized private admission"
    );
    seal(&ask.hpke, &request.info(), &data)
}
