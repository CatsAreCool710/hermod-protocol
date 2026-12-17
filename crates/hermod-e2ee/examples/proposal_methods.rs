//! Compile only. No production target depends on this example.
use openmls::prelude::{
    Extensions, ExternalProposal as ThroughAlias, GroupId, JoinProposal, KeyPackage, LeafNodeIndex,
    SenderExtensionIndex,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, OpenMlsRustCrypto as Provider};

pub fn probe(k: &SignatureKeyPair, kp: KeyPackage, id: GroupId) {
    let _ = ThroughAlias::new_remove::<Provider>(
        LeafNodeIndex::new(0),
        id.clone(),
        1.into(),
        k,
        SenderExtensionIndex::new(0),
    );
    let _ = ThroughAlias::new_add::<Provider>(
        kp.clone(),
        id.clone(),
        1.into(),
        k,
        SenderExtensionIndex::new(0),
    );
    let _ = ThroughAlias::new_group_context_extensions::<Provider>(
        Extensions::default(),
        id.clone(),
        1.into(),
        k,
        SenderExtensionIndex::new(0),
    );
    let _ = JoinProposal::new::<MemoryStorage>(kp, id, 1.into(), k);
}
fn main() {}
