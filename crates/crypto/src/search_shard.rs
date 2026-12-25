//! Opaque local index shards. Keep the key and nonce inside the private manifest.
//! A successful open does not authorize any of the indexed source messages.
use arkret_canonical::canonical_json_bytes;
use arkret_wire::{AccountId, BlobRef, ScopeRef};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub const MAX_SHARD_BYTES: usize = 1_048_576;

pub struct ShardBinding<'a> {
    pub account: &'a AccountId,
    pub scope: &'a ScopeRef,
    pub generation: u64,
    pub shard_key: &'a str,
    pub format_name: &'a str,
}

pub struct SealedShard {
    pub key: Zeroizing<[u8; 32]>,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl ShardBinding<'_> {
    pub fn aad(&self) -> Result<Vec<u8>> {
        self.account.validate()?;
        self.scope.validate_chat()?;
        if !(16..=128).contains(&self.shard_key.chars().count())
            || self.format_name.len() > 64
            || !self
                .format_name
                .starts_with(|c: char| c.is_ascii_lowercase())
            || !self
                .format_name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        {
            return Err(Error::Protocol(
                "invalid private search shard binding".into(),
            ));
        }
        Ok(canonical_json_bytes(&(
            "ak.search.index_manifest.v1",
            self.account,
            self.scope,
            self.generation,
            self.shard_key,
            self.format_name,
        ))?)
    }

    pub fn seal(&self, plaintext: &[u8]) -> Result<SealedShard> {
        if plaintext.len() > MAX_SHARD_BYTES {
            return Err(Error::Protocol("oversize search shard".into()));
        }
        let aad = self.aad()?;
        let mut key = Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut *key)
            .and_then(|()| getrandom::fill(&mut nonce))
            .map_err(|_| Error::Crypto("shard entropy unavailable".into()))?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto("search shard encryption failed".into()))?;
        Ok(SealedShard {
            key,
            nonce,
            ciphertext,
        })
    }

    pub fn open(
        &self,
        blob: &BlobRef,
        key: &[u8; 32],
        nonce: [u8; 24],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if !(16..=MAX_SHARD_BYTES + 16).contains(&ciphertext.len())
            || !blob.matches_bytes(ciphertext)
        {
            return Err(Error::Protocol(
                "search shard size or address mismatch".into(),
            ));
        }
        XChaCha20Poly1305::new(key.into())
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &self.aad()?,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Crypto("search shard authentication failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_private_shard_and_wrong_generation() {
        let f =
            arkret_schema_conformance::spec_json_artifact("fixtures/privacy-security-fixture.json")
                .unwrap();
        let kat = &f["search_shard_kat"];
        let m = &kat["decrypted_manifest"];
        let row = &m["shards"][0];
        let raw = |k: &str| arkret_canonical::base64url_decode(row[k].as_str().unwrap()).unwrap();
        let key: [u8; 32] = raw("key_base64url").try_into().unwrap();
        let nonce: [u8; 24] = raw("nonce_base64url").try_into().unwrap();
        let account = serde_json::from_value(kat["account_id"].clone()).unwrap();
        let scope = serde_json::from_value(m["scope_ref"].clone()).unwrap();
        let mut b = ShardBinding {
            account: &account,
            scope: &scope,
            generation: m["index_generation"].as_u64().unwrap(),
            shard_key: row["shard_key"].as_str().unwrap(),
            format_name: row["format_name"].as_str().unwrap(),
        };
        let blob = serde_json::from_value(row["blob_ref"].clone()).unwrap();
        let bytes = kat["ciphertext_hex"].as_str().unwrap();
        let ct: Vec<_> = (0..bytes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(&**b.open(&blob, &key, nonce, &ct).unwrap(), b"index-kat");
        b.generation += 1;
        assert!(b.open(&blob, &key, nonce, &ct).is_err());
        let fresh = b.seal(b"fresh").unwrap();
        assert_eq!(
            &**b.open(
                &BlobRef::from_bytes(&fresh.ciphertext),
                &fresh.key,
                fresh.nonce,
                &fresh.ciphertext
            )
            .unwrap(),
            b"fresh"
        );
        assert!(b.seal(&vec![0; MAX_SHARD_BYTES + 1]).is_err());
    }
}
