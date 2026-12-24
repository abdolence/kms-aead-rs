use std::fmt::{Debug, Display, Formatter};
use std::hash::{Hash, Hasher};

use secret_vault_value::SecretValue;
use subtle::ConstantTimeEq;

use crate::KmsAeadResult;
use crate::errors::*;
use crate::providers::KmsKeyVersion;

/// A plaintext data encryption key, zeroised on drop and shown as `***` by `Debug`. Equality
/// compares in constant time.
///
/// The ciphers take the key's own bytes. A provider's
/// [`encrypt_data_encryption_key`](crate::KmsAeadEncryptionProvider::encrypt_data_encryption_key)
/// receives the bytes the KMS encrypts: the key as Tink serialises it, or the raw key under the
/// Azure provider.
#[derive(Debug, Clone)]
pub struct DataEncryptionKey(SecretValue);

impl DataEncryptionKey {
    /// The key bytes.
    pub fn value(&self) -> &SecretValue {
        &self.0
    }
}

/// `key`, the bytes of a key, checked against `algorithm`, whose keys have `key_len` bytes, before
/// any cipher sees them: a key of another length, such as a 64-byte deterministic key, is never cut
/// or padded to fit.
///
/// # Errors
///
/// `INVALID_KEY_LENGTH` when `key` has another length.
pub(crate) fn checked_key_bytes(
    key: &[u8],
    algorithm: impl Display,
    key_len: usize,
) -> KmsAeadResult<&[u8]> {
    if key.len() == key_len {
        Ok(key)
    } else {
        Err(KmsAeadEncryptionError::create(
            "INVALID_KEY_LENGTH",
            &format!(
                "A key of {} bytes does not fit {algorithm}, which takes {key_len} bytes",
                key.len()
            ),
        ))
    }
}

impl From<SecretValue> for DataEncryptionKey {
    fn from(value: SecretValue) -> Self {
        Self(value)
    }
}

impl PartialEq for DataEncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        self.value()
            .as_sensitive_bytes()
            .ct_eq(other.value().as_sensitive_bytes())
            .into()
    }
}

impl Eq for DataEncryptionKey {}

/// A data encryption key encrypted by a KMS. It holds the bytes the provider returned, which are
/// also the bytes to store and the bytes the provider decrypts, and the version of the KEK that
/// encrypted the key where it is known. The bytes are the KMS ciphertext of the key as Tink
/// serialises it, or of the raw key for Azure. They name the KMS key version that encrypted it
/// where the KMS needs one to decrypt. The formats chapter of the book lists each provider's bytes.
///
/// [`kek_version`](Self::kek_version) is known only where the KMS reported it: on the encrypted DEK
/// a provider's encryption returns, and on one read from a keyring record, which stores the version
/// beside the bytes. Elsewhere only the bytes are stored, as in Tink's formats, so an encrypted DEK
/// made from bytes, with `From`, [`new`](Self::new) or
/// [`try_from_hex_string`](Self::try_from_hex_string), or taken from a value with
/// [`Encrypted::separate`](crate::Encrypted::separate), has none.
///
/// Equality and hashing take the bytes alone, so the encrypted DEK a provider returns, with its
/// KEK version, and the same bytes read back from storage, without one, are the same key to the
/// [`DekCache`](crate::cache::DekCache) and to a map. Equality compares in constant time. `Debug`
/// shows the length and the KEK version. The bytes are never shown.
#[derive(Clone)]
pub struct EncryptedDataEncryptionKey {
    bytes: Vec<u8>,
    kek_version: Option<KmsKeyVersion>,
}

impl EncryptedDataEncryptionKey {
    /// The encrypted DEK of `bytes`, with no KEK version.
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            kek_version: None,
        }
    }

    /// The same encrypted DEK with `kek_version`, the version of the KEK that encrypted it. A
    /// provider passes the version its KMS's response names. It must never pass the one it expects:
    /// a KMS that is still propagating a rotation may encrypt under the previous version.
    pub fn with_kek_version(self, kek_version: KmsKeyVersion) -> Self {
        Self {
            kek_version: Some(kek_version),
            ..self
        }
    }

    /// The bytes.
    pub fn value(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, without the KEK version.
    pub fn into_value(self) -> Vec<u8> {
        self.bytes
    }

    /// The version of the KEK that encrypted the key, where it is known, see the type docs. Always
    /// `None` under AWS KMS, whose Encrypt response names no key material.
    pub fn kek_version(&self) -> Option<&KmsKeyVersion> {
        self.kek_version.as_ref()
    }

    /// Whether the bytes are in the `0x02` layout, the one a public key encrypts into:
    ///
    /// ```text
    /// [0x02][algorithm][i: u8][KEK id: i bytes][k: u8][KEK version: k bytes][RSA block]
    /// ```
    ///
    /// with a known algorithm, a header within the bytes and a block of 256, 384 or 512 bytes. A
    /// keyring logs a `WARN` when it loads a record that holds one under a mode other than
    /// `RecordSignaturePolicy::Required`.
    pub fn is_encrypted_with_public_key(&self) -> bool {
        crate::formats::asymmetric::PublicKeyEncryptedDek::read(&self.bytes)
            .is_some_and(|read| read.is_ok())
    }

    /// The lowercase hex of the bytes.
    pub fn to_hex_string(&self) -> String {
        hex::encode(&self.bytes)
    }

    /// Reads the hex, in either case, that [`to_hex_string`](Self::to_hex_string) writes.
    ///
    /// # Errors
    ///
    /// `INVALID_HEX` when `encoded` is not hex.
    pub fn try_from_hex_string(encoded: &str) -> KmsAeadResult<Self> {
        hex::decode(encoded)
            .map(Self::new)
            .map_err(|error| KmsAeadEncryptionError::invalid_hex("The encrypted DEK", error))
    }
}

/// The encrypted DEK of `bytes`, with no KEK version.
impl From<Vec<u8>> for EncryptedDataEncryptionKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

/// The length and the KEK version. The bytes are never shown.
impl Debug for EncryptedDataEncryptionKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedDataEncryptionKey")
            .field("len", &self.bytes.len())
            .field("kek_version", &self.kek_version)
            .finish()
    }
}

/// Compares the bytes alone, in constant time: the KEK version is left out.
impl PartialEq for EncryptedDataEncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).into()
    }
}

/// By the bytes alone, as [`PartialEq`].
impl Eq for EncryptedDataEncryptionKey {}

/// Hashes the bytes alone, in variable time: an encrypted DEK decrypts nothing without the KMS.
impl Hash for EncryptedDataEncryptionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_provider::renderings;

    const ENCRYPTED_DEK: &[u8] = b"zq-key-marker-zq";

    #[test]
    fn an_encrypted_key_reads_back_from_hex() -> KmsAeadResult<()> {
        let encrypted_dek = EncryptedDataEncryptionKey::new(ENCRYPTED_DEK.to_vec());

        let hex_string = encrypted_dek.to_hex_string();

        assert_eq!(hex_string, hex::encode(ENCRYPTED_DEK));
        assert_eq!(
            EncryptedDataEncryptionKey::try_from_hex_string(&hex_string.to_uppercase())?,
            encrypted_dek
        );
        Ok(())
    }

    #[test]
    fn hex_that_does_not_decode_is_refused_without_echoing_it() {
        let result = EncryptedDataEncryptionKey::try_from_hex_string("0a~0");

        assert!(
            matches!(&result, Err(KmsAeadError::EncryptionError(error))
                if error.public.code == "INVALID_HEX" && !error.message.contains('~')),
            "{result:?}"
        );
    }

    #[test]
    fn debug_shows_no_encrypted_dek_bytes() {
        let debug = format!(
            "{:?}",
            EncryptedDataEncryptionKey::new(ENCRYPTED_DEK.to_vec())
        );

        for rendering in renderings(ENCRYPTED_DEK) {
            assert!(!debug.contains(&rendering), "{debug}");
        }
    }
}
