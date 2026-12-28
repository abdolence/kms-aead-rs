//! The associated data (AAD) of field values: by default the logical place of a value in the
//! application's model, `<kind>/<id>/<field>`. The default never names the physical location, so
//! that a value moves between data stores without being encrypted again.

use std::borrow::Cow;
use std::fmt::{Debug, Display, Formatter};
use std::str::FromStr;

use kms_aead::formats::TinkKeyType;
use kms_aead::{AeadAlgorithm, BeaconBits, DeterministicAlgorithm, KekRef, KmsProvider};

use crate::KeyAlgorithm;
use crate::errors::{Identifier, IdentifierRule, KeyringError, KeyringResult};

/// The bytes an AAD part may hold: 1 to 255 bytes of UTF-8 without `/`, which separates the
/// parts, and without NUL or another ASCII control character. A loop, since slice methods are
/// not `const fn`.
const fn aad_part_rule(part: &str) -> Result<(), IdentifierRule> {
    let bytes = part.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(IdentifierRule::Length);
    }
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'/' || bytes[index].is_ascii_control() {
            return Err(IdentifierRule::Character);
        }
        index += 1;
    }
    Ok(())
}

fn check_aad_part(part: &str, identifier: Identifier) -> KeyringResult<()> {
    aad_part_rule(part).map_err(|rule| KeyringError::invalid_identifier(identifier, rule))
}

/// The kind of entity a field belongs to, such as `user`: the first part of a default AAD.
///
/// 1 to 255 bytes of UTF-8 without `/`, NUL or another ASCII control character.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityKind(Cow<'static, str>);

impl EntityKind {
    /// `kind`, checked at compile time when it initialises a constant.
    ///
    /// # Panics
    ///
    /// On a `kind` that breaks the rule, when called at run time.
    pub const fn from_static(kind: &'static str) -> Self {
        match aad_part_rule(kind) {
            Ok(()) => Self(Cow::Borrowed(kind)),
            Err(rule) => panic!("{}", rule.message()),
        }
    }
}

impl TryFrom<String> for EntityKind {
    type Error = KeyringError;

    /// # Errors
    ///
    /// [`KeyringError::InvalidIdentifier`] naming the rule `kind` breaks.
    fn try_from(kind: String) -> KeyringResult<Self> {
        check_aad_part(&kind, Identifier::EntityKind)?;
        Ok(Self(Cow::Owned(kind)))
    }
}

impl TryFrom<&str> for EntityKind {
    type Error = KeyringError;

    /// # Errors
    ///
    /// As `TryFrom<String>`.
    fn try_from(kind: &str) -> KeyringResult<Self> {
        Self::try_from(kind.to_string())
    }
}

impl FromStr for EntityKind {
    type Err = KeyringError;

    /// # Errors
    ///
    /// As `TryFrom<String>`.
    fn from_str(kind: &str) -> KeyringResult<Self> {
        Self::try_from(kind)
    }
}

impl Display for EntityKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The id of one entity, such as a user id: the middle part of a default AAD, which binds a
/// value to its row. An id that holds `/` is encoded by the application first, with
/// percent-encoding for example, or the field uses [`FieldSpec::custom_aad`].
///
/// 1 to 255 bytes of UTF-8 without `/`, NUL or another ASCII control character. It can be
/// personal data, so no span, event or error of the crate carries it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityId(String);

impl TryFrom<String> for EntityId {
    type Error = KeyringError;

    /// # Errors
    ///
    /// [`KeyringError::InvalidIdentifier`] naming the rule `id` breaks. The error never includes
    /// the id.
    fn try_from(id: String) -> KeyringResult<Self> {
        check_aad_part(&id, Identifier::EntityId)?;
        Ok(Self(id))
    }
}

impl TryFrom<&str> for EntityId {
    type Error = KeyringError;

    /// # Errors
    ///
    /// As `TryFrom<String>`.
    fn try_from(id: &str) -> KeyringResult<Self> {
        Self::try_from(id.to_string())
    }
}

impl FromStr for EntityId {
    type Err = KeyringError;

    /// # Errors
    ///
    /// As `TryFrom<String>`.
    fn from_str(id: &str) -> KeyringResult<Self> {
        Self::try_from(id)
    }
}

impl Display for EntityId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name of an encrypted field, such as `email`: the last part of a default AAD.
///
/// 1 to 255 bytes of UTF-8 without `/`, NUL or another ASCII control character.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FieldName(Cow<'static, str>);

impl FieldName {
    /// `field`, checked at compile time when it initialises a constant.
    ///
    /// # Panics
    ///
    /// On a `field` that breaks the rule, when called at run time.
    pub const fn from_static(field: &'static str) -> Self {
        match aad_part_rule(field) {
            Ok(()) => Self(Cow::Borrowed(field)),
            Err(rule) => panic!("{}", rule.message()),
        }
    }
}

impl TryFrom<String> for FieldName {
    type Error = KeyringError;

    /// # Errors
    ///
    /// [`KeyringError::InvalidIdentifier`] naming the rule `field` breaks.
    fn try_from(field: String) -> KeyringResult<Self> {
        check_aad_part(&field, Identifier::FieldName)?;
        Ok(Self(Cow::Owned(field)))
    }
}

impl TryFrom<&str> for FieldName {
    type Error = KeyringError;

    /// # Errors
    ///
    /// As `TryFrom<String>`.
    fn try_from(field: &str) -> KeyringResult<Self> {
        Self::try_from(field.to_string())
    }
}

impl FromStr for FieldName {
    type Err = KeyringError;

    /// # Errors
    ///
    /// As `TryFrom<String>`.
    fn from_str(field: &str) -> KeyringResult<Self> {
        Self::try_from(field)
    }
}

impl Display for FieldName {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Which reader other than this crate decrypts a field's values, and so what
/// [`Keyring`](crate::Keyring) checks before it encrypts one. A field without one takes any
/// algorithm, any AAD and any KEK. A value that was written always decrypts: only encrypting
/// checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Interop {
    /// BigQuery decrypts the field through `KEYS.KEYSET_CHAIN`, which implements AES-256-GCM
    /// and AES-SIV only and decrypts with Cloud KMS only. Encrypting needs an AES-256-GCM version
    /// for a randomised value, an AES-SIV version for a deterministic one, and a Cloud KMS KEK. The
    /// AAD is the default one, which SQL rebuilds, so the field takes no
    /// [`custom_aad`](FieldSpec::custom_aad).
    BigQuery,
    /// Tink decrypts the field with the keyset of `KeyringAdmin::export_tink_keyset`. Encrypting
    /// needs an AES-128-GCM, AES-256-GCM or AES-256-GCM-SIV version for a randomised value and an
    /// AES-SIV version for a deterministic one. It also needs a KEK with a Tink key URI: in Cloud
    /// KMS, in AWS KMS by key ARN, or in Vault Transit. Tink for Python and C++ do not read
    /// ChaCha20-Poly1305 in a keyset.
    Tink,
}

impl Interop {
    /// The Tink key type the reader reads `algorithm`'s keys as, or `None` for an algorithm it
    /// does not implement.
    pub(crate) fn key_type(self, algorithm: KeyAlgorithm) -> Option<TinkKeyType> {
        match algorithm {
            KeyAlgorithm::Randomized(AeadAlgorithm::Aes256Gcm) => Some(TinkKeyType::AesGcm),
            KeyAlgorithm::Randomized(
                algorithm @ (AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256GcmSiv),
            ) if self == Interop::Tink => Some(algorithm.into()),
            KeyAlgorithm::Deterministic(DeterministicAlgorithm::Aes256Siv) => {
                Some(TinkKeyType::AesSiv)
            }
            KeyAlgorithm::Randomized(_)
            | KeyAlgorithm::Deterministic(_)
            | KeyAlgorithm::Beacon(_)
            | KeyAlgorithm::Mac(_) => None,
        }
    }

    /// Tink's key URI of `kek`, or `None` for a KEK the reader does not decrypt with.
    pub(crate) fn key_uri(self, kek: &KekRef) -> Option<String> {
        let key_uri = kek.tink_key_uri();
        match self {
            Interop::BigQuery => key_uri.filter(|_| *kek.provider() == KmsProvider::Gcp),
            Interop::Tink => key_uri,
        }
    }
}

/// `BigQuery` or `Tink`.
impl Display for Interop {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Interop::BigQuery => "BigQuery",
            Interop::Tink => "Tink",
        })
    }
}

/// An encrypted field of one kind of entity: the source of the default AAD of its values, of
/// the interop requirement that AAD carries, and of the context and bits of its beacons.
#[derive(Debug, Clone)]
pub struct FieldSpec {
    kind: EntityKind,
    field: FieldName,
    interop: Option<Interop>,
    beacon_bits: BeaconBits,
}

impl FieldSpec {
    /// The field `field` of the entities of `kind`, read by no other reader, and with beacons of
    /// [`BeaconBits::DEFAULT`].
    pub const fn new(kind: EntityKind, field: FieldName) -> Self {
        Self {
            kind,
            field,
            interop: None,
            beacon_bits: BeaconBits::DEFAULT,
        }
    }

    /// The same field, read by `interop` as well.
    pub const fn with_interop(mut self, interop: Interop) -> Self {
        self.interop = Some(interop);
        self
    }

    /// The same field, with beacons that keep `bits` bits of their HMAC. A field's beacons and
    /// the probes that look them up use the same bits.
    pub const fn with_beacon_bits(mut self, bits: BeaconBits) -> Self {
        self.beacon_bits = bits;
        self
    }

    /// The bits the field's beacons keep.
    pub(crate) fn beacon_bits(&self) -> BeaconBits {
        self.beacon_bits
    }

    /// `<kind>/<field>` as UTF-8: the field, without an entity id, as its deterministic AAD and
    /// its beacon context name it.
    pub(crate) fn context(&self) -> Vec<u8> {
        [&*self.kind.0, &*self.field.0].join("/").into_bytes()
    }

    /// The AAD of the field's value in the entity `id`: `<kind>/<id>/<field>` as UTF-8, for
    /// example `user/42/email`, which SQL rebuilds as `CONCAT('user/', id, '/email')`.
    pub fn aad(&self, id: &EntityId) -> FieldAad {
        FieldAad {
            bytes: [&*self.kind.0, id.0.as_str(), &*self.field.0]
                .join("/")
                .into_bytes(),
            interop: self.interop,
        }
    }

    /// The AAD of the field's value as `bytes` of the application's own choosing, with no
    /// structure, in place of the default one. It binds a value to neither its field nor its row
    /// unless `bytes` do. Encrypting with it checks the field's [`Interop`] as with the default
    /// AAD.
    ///
    /// # Errors
    ///
    /// [`KeyringError::CustomAadUnsupported`] on a field that [`Interop::BigQuery`] reads: SQL
    /// rebuilds the default AAD and cannot rebuild other bytes.
    pub fn custom_aad(&self, bytes: &(impl AsRef<[u8]> + ?Sized)) -> KeyringResult<FieldAad> {
        match self.interop {
            Some(interop @ Interop::BigQuery) => Err(KeyringError::CustomAadUnsupported(interop)),
            Some(Interop::Tink) | None => Ok(FieldAad {
                bytes: bytes.as_ref().to_vec(),
                interop: self.interop,
            }),
        }
    }

    /// The AAD of the field's deterministic values: `<kind>/<field>`, for example `user/email`.
    /// It holds no entity id, so that equal plaintexts in different rows give equal values.
    pub fn deterministic_aad(&self) -> DeterministicAad {
        DeterministicAad {
            bytes: self.context(),
            interop: self.interop,
        }
    }
}

/// The associated data of one randomised value, built by [`FieldSpec::aad`] or
/// [`FieldSpec::custom_aad`] so that it carries the field's [`Interop`]. A value decrypts only with
/// the AAD it was encrypted with.
///
/// `Debug` shows nothing of the bytes and hides their length as well: the default AAD holds an
/// entity id.
pub struct FieldAad {
    pub(crate) bytes: Vec<u8>,
    pub(crate) interop: Option<Interop>,
}

impl FieldAad {
    /// Appends `/` and `context`, any bytes; a value encrypted with a context decrypts only with
    /// the same context. `context` may itself hold `/`, so two contexts can produce the same AAD
    /// from different splits: the caller owns both sides of its AAD and keeps them apart.
    pub fn with_context(mut self, context: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.bytes.push(b'/');
        self.bytes.extend_from_slice(context.as_ref());
        self
    }

    /// The bytes, for a reader that rebuilds the AAD elsewhere, such as in a SQL query.
    pub fn value(&self) -> &[u8] {
        &self.bytes
    }
}

impl Debug for FieldAad {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FieldAad").finish_non_exhaustive()
    }
}

/// The associated data of one deterministic value, `<kind>/<field>`. It reaches AES-SIV as one
/// associated-data item, as Tink and BigQuery compute it.
///
/// There is no constructor from arbitrary bytes: a deterministic value exists to be queried, and
/// the query rebuilds its AAD. A value with this AAD decrypts in any row of the same kind and
/// field. Never let a deterministic field decide identity or authorisation on its own.
///
/// `Debug` shows nothing of the bytes.
pub struct DeterministicAad {
    pub(crate) bytes: Vec<u8>,
    #[cfg_attr(
        not(feature = "deterministic"),
        expect(dead_code, reason = "only the deterministic calls encrypt")
    )]
    pub(crate) interop: Option<Interop>,
}

impl DeterministicAad {
    /// Appends `/` and `context`. A context that differs per row defeats equality across rows,
    /// so it is a constant, such as a tenant.
    pub fn with_context(mut self, context: &(impl AsRef<[u8]> + ?Sized)) -> Self {
        self.bytes.push(b'/');
        self.bytes.extend_from_slice(context.as_ref());
        self
    }

    /// The bytes, for a reader that rebuilds the AAD elsewhere, such as the literal of a
    /// BigQuery `DETERMINISTIC_DECRYPT_STRING`.
    pub fn value(&self) -> &[u8] {
        &self.bytes
    }
}

impl Debug for DeterministicAad {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeterministicAad").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_ID: &str = "4711-personal";

    fn email() -> KeyringResult<FieldSpec> {
        Ok(FieldSpec::new(
            EntityKind::try_from("user")?,
            FieldName::try_from("email")?,
        ))
    }

    #[test]
    fn the_default_aad_is_kind_id_field() -> KeyringResult<()> {
        let aad = email()?.aad(&EntityId::try_from("42")?);
        assert_eq!(aad.value(), b"user/42/email");
        assert_eq!(aad.with_context(b"eu/1").value(), b"user/42/email/eu/1");
        Ok(())
    }

    #[test]
    fn the_deterministic_aad_leaves_the_entity_id_out() -> KeyringResult<()> {
        let aad = email()?.deterministic_aad();
        assert_eq!(aad.value(), b"user/email");
        assert_eq!(
            aad.with_context(b"tenant-7").value(),
            b"user/email/tenant-7"
        );
        Ok(())
    }

    #[test]
    fn aad_parts_refuse_separators_and_control_characters() {
        for part in ["user/admin", "a\0b", "line\nbreak", "\u{7f}"] {
            assert!(matches!(
                EntityId::try_from(part),
                Err(KeyringError::InvalidIdentifier(error))
                    if error.identifier == Identifier::EntityId
                        && error.rule == IdentifierRule::Character
            ));
        }
    }

    #[test]
    fn aad_parts_are_one_to_255_bytes() -> KeyringResult<()> {
        EntityKind::try_from("é".repeat(127))?;
        for part in [String::new(), "x".repeat(256)] {
            assert!(matches!(
                FieldName::try_from(part),
                Err(KeyringError::InvalidIdentifier(error))
                    if error.identifier == Identifier::FieldName
                        && error.rule == IdentifierRule::Length
            ));
        }
        Ok(())
    }

    #[test]
    fn a_bigquery_field_refuses_a_custom_aad() -> KeyringResult<()> {
        let spec = email()?.with_interop(Interop::BigQuery);
        assert!(matches!(
            spec.custom_aad(b"tenant-7/42"),
            Err(KeyringError::CustomAadUnsupported(Interop::BigQuery))
        ));
        Ok(())
    }

    #[test]
    #[should_panic]
    fn a_static_aad_part_is_checked_like_any_other() {
        FieldName::from_static("contact/email");
    }

    #[test]
    fn field_aad_debug_carries_no_aad_bytes() -> KeyringResult<()> {
        let spec = email()?;
        let aad = spec.aad(&EntityId::try_from(USER_ID)?);
        let deterministic = spec.deterministic_aad().with_context(USER_ID.as_bytes());
        for debug in [format!("{aad:?}"), format!("{deterministic:?}")] {
            assert!(!debug.contains(USER_ID), "{debug}");
            assert!(!debug.contains("117, 115, 101, 114"), "{debug}");
            assert!(
                !debug.contains(&b"user/4711-personal/email".len().to_string()),
                "{debug}"
            );
        }
        Ok(())
    }
}
