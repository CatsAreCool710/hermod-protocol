//! External Remove is the only signing operation available to the host.
//! Persist and retire keys via the OpenMLS store in the same transaction
//! as the corresponding log and generation changes.

#![forbid(unsafe_code, clippy::disallowed_methods)]
use anyhow::{Context, Result, ensure};
use hermod_mls::{
    CIPHERSUITE,
    policy::Target,
    storage::{Provider, Storage},
};
use openmls::prelude::{
    ExternalProposal, GroupId, LeafNodeIndex, SenderExtensionIndex, tls_codec::Serialize as _,
};
use openmls_basic_credential::SignatureKeyPair;

/// No Signer, Debug, serialization, private key accessor or general
/// proposal argument. The host keeps only the public key in its log.
pub struct Proposer(SignatureKeyPair);

impl Proposer {
    pub fn generate(store: &Storage<'_>) -> Result<Self> {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())?;
        signer.store(store)?;
        Ok(Self(signer))
    }

    pub fn load(store: &Storage<'_>, public: &[u8; 32]) -> Result<Self> {
        let signer = SignatureKeyPair::read(store, public, CIPHERSUITE.signature_algorithm())
            .filter(|s| s.public() == public)
            .context("proposer key unavailable")?;
        Ok(Self(signer))
    }

    pub fn public(&self) -> &[u8] {
        self.0.public()
    }

    pub fn remove(&self, target: Target<'_>) -> Result<Vec<u8>> {
        ensure!(
            target.installed().key.as_slice() == self.public(),
            "wrong installed proposer"
        );
        let at = target.position();
        let m = ExternalProposal::new_remove::<Provider<'_>>(
            LeafNodeIndex::new(target.leaf()),
            GroupId::from_slice(&at.group.group),
            at.epoch.into(),
            &self.0,
            SenderExtensionIndex::new(0),
        )?;
        Ok(m.tls_serialize_detached()?)
    }

    pub fn retire(self, store: &Storage<'_>) -> Result<()> {
        SignatureKeyPair::delete(store, self.public(), CIPHERSUITE.signature_algorithm())?;
        Ok(())
    }
}
