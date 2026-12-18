//! One-use recipient for an executed private succession. Losing the
//! response or this in-memory key leaves the saved pin unchanged.
use crate::{Device, account::random32, handoff::hpke};
use anyhow::{Context, Result, anyhow, ensure};
use hermod_proto::{
    binding::{Binding, Channel, Group},
    control::succession::{
        delivery::{Delivery, Lookup},
        replay::{Claim, Continuation, Evidence, Review},
    },
    federation::ServerKey,
    moderation::{ChannelState, RosterPin},
    record::{Digest, Signed},
    wire::{Event, Request},
};
use openmls::prelude::{HpkeCiphertext, OpenMlsCrypto, tls_codec::Deserialize as _};
use zeroize::Zeroizing;

pub struct Pending {
    signed: Signed<Lookup>,
    secret: Zeroizing<Vec<u8>>,
}

impl Device {
    pub fn request_succession(
        &self,
        binding: &Binding,
        channel: Channel,
        group: Group,
        pin: RosterPin,
        receipt: Option<Digest>,
    ) -> Result<Pending> {
        let seed = Zeroizing::new(random32());
        let pair = self
            .crypto
            .derive_hpke_keypair(hpke(), seed.as_slice())
            .map_err(|_| anyhow!("recipient key generation failed"))?;
        let q = Lookup {
            channel,
            group,
            pin,
            receipt,
            session: binding.challenge.session,
            nonce: binding.challenge.nonce,
            hpke: pair.public.as_slice().try_into()?,
            issued: self.now(),
        };
        let signed = Signed::sign(&q, &self.device_key).context("oversized succession request")?;
        ensure!(
            signed.lookup(binding, q.issued) == Some(q),
            "invalid succession binding"
        );
        Ok(Pending {
            signed,
            secret: Zeroizing::new(pair.private.to_vec()),
        })
    }
}

impl Pending {
    pub fn request(&self) -> Request {
        Request::Succession {
            request: self.signed.clone(),
        }
    }

    /// The caller keeps the old pin until the entire continuation
    /// and any intervening controls have been checked.
    pub fn verify(
        self,
        device: &Device,
        binding: &Binding,
        answer: &Event,
        keys: &[ServerKey],
        evidence: impl FnMut(&Claim<'_>) -> Option<Evidence>,
    ) -> Option<ChannelState> {
        let now = device.now();
        let q = self.signed.lookup(binding, now)?;
        let Event::Succession {
            delivery,
            ciphertext,
        } = answer
        else {
            return None;
        };
        let expected = Delivery::new(&self.signed, ciphertext);
        if !keys
            .iter()
            .any(|k| k.valid_at(now) && delivery.open(&k.key).as_ref() == Some(&expected))
        {
            return None;
        }
        let sealed = HpkeCiphertext::tls_deserialize_exact(ciphertext).ok()?;
        let plain = Zeroizing::new(
            device
                .crypto
                .hpke_open(hpke(), &sealed, &self.secret, &self.signed.info(), &[])
                .ok()?,
        );
        let page: Continuation = serde_json::from_slice(&plain).ok()?;
        page.verify(
            &Review {
                channel: &q.channel,
                pin: &q.pin,
                keys,
                now,
            },
            evidence,
        )
    }
}
