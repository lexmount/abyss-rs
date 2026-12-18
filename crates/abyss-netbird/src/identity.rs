//! `NetBird`'s `NaCl` box framing. The same device identity authenticates `WireGuard`.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::x25519;
use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead as _, AeadCore as _, OsRng},
};
use prost::Message;
use zeroize::Zeroizing;

use crate::{Failure::Protocol, Result};

pub struct Identity {
    secret: SecretKey,
    pub public: String,
}

impl Identity {
    pub fn new(bytes: [u8; 32]) -> Self {
        let secret = SecretKey::from(bytes);
        let public = STANDARD.encode(secret.public_key().as_bytes());
        Self { secret, public }
    }

    pub fn private(&self) -> x25519::StaticSecret {
        x25519::StaticSecret::from(self.secret.to_bytes())
    }

    pub fn channel(&self, peer: &str) -> Result<Channel> {
        let bytes: [u8; 32] = STANDARD
            .decode(peer)
            .map_err(|_| Protocol)?
            .try_into()
            .map_err(|_| Protocol)?;
        let public = x25519::PublicKey::from(bytes);
        if peer == self.public || !self.private().diffie_hellman(&public).was_contributory() {
            return Err(Protocol);
        }
        Ok(Channel {
            public,
            cipher: SalsaBox::new(&PublicKey::from(bytes), &self.secret),
        })
    }
}

/// One authenticated remote, either Management or the selected peer.
pub struct Channel {
    pub public: x25519::PublicKey,
    cipher: SalsaBox,
}

impl Channel {
    pub fn seal<M: Message>(&self, message: &M) -> Result<Vec<u8>> {
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let mut body = nonce.to_vec();
        let plaintext = Zeroizing::new(message.encode_to_vec());
        body.extend(
            self.cipher
                .encrypt(&nonce, plaintext.as_slice())
                .map_err(|_| Protocol)?,
        );
        Ok(body)
    }

    pub fn open<M: Message + Default>(&self, body: &[u8]) -> Result<M> {
        let (nonce, ciphertext) = body.split_first_chunk::<24>().ok_or(Protocol)?;
        let plaintext = Zeroizing::new(
            self.cipher
                .decrypt(nonce.into(), ciphertext)
                .map_err(|_| Protocol)?,
        );
        M::decode(plaintext.as_slice()).map_err(|_| Protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_remote_and_ciphertext() {
        let alice = Identity::new([1; 32]);
        let bob = Identity::new([2; 32]);
        assert!(alice.channel(&alice.public).is_err());
        assert!(alice.channel(&STANDARD.encode([0; 32])).is_err());
        let outbound = alice.channel(&bob.public).unwrap();
        let inbound = bob.channel(&alice.public).unwrap();
        let mut sealed = outbound.seal(&()).unwrap();
        assert!(inbound.open::<()>(&sealed).is_ok());
        sealed[0] ^= 1;
        assert!(inbound.open::<()>(&sealed).is_err());
        assert!(inbound.open::<()>(&[]).is_err());
    }
}
