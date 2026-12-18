//! Exact signed Hermod records. The outer type fixes the signing purpose.
//! Callers supply an independently authenticated verification key. Decoding
//! an envelope or checking a signature alone never grants authority.

use crate::keys;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::marker::PhantomData;

/// Digest of a particular record or a set of bindings, with its own
/// purpose in the existing Hermod signed layout.
#[derive(derive_more::Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[debug("<digest>")]
pub struct Digest(#[serde(with = "serde_with::As::<crate::B64>")] pub [u8; 32]);

impl Digest {
    pub fn of(label: &str, fields: &[&[u8]]) -> Self {
        Self(keys::hashed(label, fields))
    }
}

pub(crate) mod private {
    pub trait Sealed {}
}

pub trait Statement: private::Sealed + Serialize + DeserializeOwned {
    const PURPOSE: &'static str;
    const LIMIT: usize = 16 * 1024;
}

/// Keep the exact input to the signature, including on replay. The type
/// parameter is local. A different recipient interpretation changes the
/// signature label and cannot verify.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[debug("Signed(<redacted>)")]
#[serde(deny_unknown_fields, bound = "")]
pub struct Signed<T> {
    #[serde(with = "serde_with::As::<crate::B64>")]
    bytes: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    signature: [u8; 64],
    #[serde(skip)]
    statement: PhantomData<T>,
}

impl Signed<crate::restart::RestartKeyGrant> {
    /// Untrusted locator for fetching the sender's signed device list.
    /// Never create an admission from this. Check the grant signature
    /// and find the exact admission in independently verified MLS state.
    pub fn grant_locator(&self) -> Option<crate::binding::Admission> {
        use crate::restart::RestartKeyGrant;
        (self.bytes.len() <= RestartKeyGrant::LIMIT).then_some(())?;
        let hint: RestartKeyGrant = serde_json::from_slice(&self.bytes).ok()?;
        self.open(&hint.by.device_key).map(|g| g.by)
    }
}

impl<T: Statement> Signed<T> {
    pub fn sign(statement: &T, key: &SigningKey) -> Option<Self> {
        let bytes = serde_json::to_vec(statement).ok()?;
        if bytes.len() > T::LIMIT {
            return None;
        }
        let signature = key.sign(&keys::signed(T::PURPOSE, &[&bytes])).to_bytes();
        Some(Self {
            bytes,
            signature,
            statement: PhantomData,
        })
    }

    pub fn open(&self, trusted: &[u8]) -> Option<T> {
        if self.bytes.len() > T::LIMIT
            || !keys::verify(
                trusted,
                &keys::signed(T::PURPOSE, &[&self.bytes]),
                &self.signature,
            )
        {
            return None;
        }
        serde_json::from_slice(&self.bytes).ok()
    }

    pub fn digest(&self) -> Digest {
        Digest::of(
            "signed record",
            &[T::PURPOSE.as_bytes(), &self.bytes, &self.signature],
        )
    }
}
