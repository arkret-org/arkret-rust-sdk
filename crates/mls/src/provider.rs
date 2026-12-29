use std::collections::HashMap;
use std::io::Write;

use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use zeroize::{Zeroize, Zeroizing};

/// Own the storage guard even while constructing or restoring an identity.
#[derive(Default)]
pub(crate) struct PrivateProvider(OpenMlsRustCrypto);

impl OpenMlsProvider for PrivateProvider {
    type CryptoProvider = <OpenMlsRustCrypto as OpenMlsProvider>::CryptoProvider;
    type RandProvider = <OpenMlsRustCrypto as OpenMlsProvider>::RandProvider;
    type StorageProvider = <OpenMlsRustCrypto as OpenMlsProvider>::StorageProvider;
    fn storage(&self) -> &Self::StorageProvider {
        self.0.storage()
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        self.0.crypto()
    }
    fn rand(&self) -> &Self::RandProvider {
        self.0.rand()
    }
}

pub(crate) fn wipe_entries(values: &mut HashMap<Vec<u8>, Vec<u8>>) {
    for (mut key, mut value) in values.drain() {
        key.zeroize();
        value.zeroize();
    }
}

impl Drop for PrivateProvider {
    fn drop(&mut self) {
        let mut values = self
            .storage()
            .values
            .write()
            .unwrap_or_else(|err| err.into_inner());
        wipe_entries(&mut values);
    }
}

// Vec::reserve may leave the old allocation intact. Replace it while the old
// buffer is still guarded, including on partial serialization failures.
#[derive(Default)]
struct SecretWriter(Zeroizing<Vec<u8>>);

impl Write for SecretWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.0.capacity() - self.0.len() {
            let capacity = (self.0.len() + bytes.len())
                .max(self.0.capacity().saturating_mul(2))
                .max(4096);
            let mut next = Zeroizing::new(Vec::with_capacity(capacity));
            next.extend_from_slice(&self.0);
            self.0 = next;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn serialize_private(
    value: &impl serde::Serialize,
) -> crate::Result<Zeroizing<Vec<u8>>> {
    let mut writer = SecretWriter::default();
    serde_json::to_writer(&mut writer, value)?;
    Ok(writer.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_writer_preserves_exact_json_across_growth() {
        let value = ["a".repeat(8000), "\\\"".repeat(9000)];
        assert_eq!(
            *serialize_private(&value).unwrap(),
            serde_json::to_vec(&value).unwrap()
        );
    }
}
