//! Seal exactly one private control continuation to a verified
//! request. The host never receives the device's private key.
use crate::CIPHERSUITE;
use anyhow::{Result, anyhow};
use hermod_proto::{
    control::succession::{delivery::Lookup, replay::Continuation},
    record::Signed,
};
use openmls::prelude::{HpkeConfig, OpenMlsCrypto, tls_codec::Serialize as _};
use openmls_rust_crypto::RustCrypto;

pub fn seal_continuation(
    request: &Signed<Lookup>,
    binding: &hermod_proto::binding::Binding,
    now: i64,
    page: &Continuation,
) -> Result<Vec<u8>> {
    let ask = request
        .lookup(binding, now)
        .ok_or_else(|| anyhow!("invalid succession recipient"))?;
    let config = HpkeConfig(
        CIPHERSUITE.hpke_kem_algorithm(),
        CIPHERSUITE.hpke_kdf_algorithm(),
        CIPHERSUITE.hpke_aead_algorithm(),
    );
    let sealed = RustCrypto::default()
        .hpke_seal(
            config,
            &ask.hpke,
            &request.info(),
            &[],
            &serde_json::to_vec(page)?,
        )
        .map_err(|_| anyhow!("succession sealing failed"))?;
    Ok(sealed.tls_serialize_detached()?)
}
