//! [`KeyringAdmin`]: the calls that change a keyring's record or export its keys, behind the
//! `admin` feature.

use std::time::Duration;

use jiff::Timestamp;
use kms_aead::backends::AeadBackend;
use kms_aead::providers::KmsKeyVersion;
use kms_aead::{EncryptedDataEncryptionKey, KmsAeadDecryptionProvider};

use crate::errors::KeyringResult;
use crate::purpose::unreserved_key_id;
use crate::record::{NewVersion, RecordEdit};
use crate::record_cache::SignedWrite;
use crate::record_signing::{MaybeRecordSigner, NoRecordSigner, RecordSigner};
use crate::spans;
use crate::store::KeyringStore;
use crate::{
    Compromise, KeyAlgorithm, KeyId, KeyVersion, KeyVersionState, Keyring, KeyringRecord, Purpose,
};

mod export;
pub use export::{EncryptedKeyset, KeysetSelection};

/// The administrative handle on one keyring of a [`KeyringRegistry`](crate::KeyringRegistry),
/// which its [`create`](crate::KeyringRegistry::create),
/// [`open_or_create`](crate::KeyringRegistry::open_or_create) and
/// [`admin`](crate::KeyringRegistry::admin) return: the lifecycle calls that write the record, and
/// the keyset exports. It needs the `admin` feature.
///
/// The lifecycle calls write the record, which needs write access to the store, and `rotate`,
/// `change_algorithm`, `mark_compromised` and `reencrypt_deks`, like the registry's `create`,
/// encrypt DEKs too. The exports decrypt the exported keys and encrypt the keyset. An
/// administrative handle therefore runs under a principal with the KMS's encrypt and decrypt rights
/// and write access to the store, such as an infrastructure job. The application builds without the
/// feature and holds the decrypt right and read access only.
///
/// It holds a [`Keyring`] of the same keyring, [`keyring`](Self::keyring), for the calls it shares
/// with the application: `id`, `record`, `reload`, encryption and sweeps. The handles of one
/// keyring in a registry share its cached record and watch, so a write through this one is seen
/// by every `Keyring` at once. Its writes retry
/// [`cas_retries`](crate::KeyringOptions::cas_retries) conflicts of the registry's
/// [`keyring`](crate::KeyringRegistryOptions::keyring) options.
///
/// # Record signing
///
/// `R` is the admin's record signer: [`NoRecordSigner`], the default, or a
/// [`RecordSigner`](crate::RecordSigner) that [`with_record_signer`](Self::with_record_signer),
/// [`KeyringRegistry::create_signed`](crate::KeyringRegistry::create_signed) or
/// [`KeyringRegistry::open_or_create_signed`](crate::KeyringRegistry::open_or_create_signed)
/// sets. A signing admin's writes re-sign a signed record they read, and refuse to write over an
/// unsigned one with [`KeyringError::RecordUnsigned`](crate::KeyringError::RecordUnsigned):
/// only [`sign_record`](Self::sign_record) signs an unsigned record, as an operator's decision.
/// Before the compare-and-swap, it verifies the signature it is about to write under the
/// signer's own key on `B`. A `NoRecordSigner` admin refuses to write over a signed record with
/// [`KeyringError::RecordSignerMissing`](crate::KeyringError::RecordSignerMissing), except through
/// [`dangerously_unsign_record`](Self::dangerously_unsign_record). Under
/// [`RecordSignaturePolicy::Required`](crate::RecordSignaturePolicy::Required) such an admin writes
/// nothing, `dangerously_unsign_record` included, and refuses before any KMS or store call. Every
/// refusal comes before any store write.
///
/// Every write refuses a record that holds members this release does not know, which a later
/// release can write, with [`KeyringError::RecordInvalid`](crate::KeyringError::RecordInvalid)
/// and the reason
/// [`UnknownMembers`](crate::errors::RecordInvalidReason::UnknownMembers), before the
/// compare-and-swap: the record it writes would drop them.
pub struct KeyringAdmin<S: KeyringStore, P, B, R = NoRecordSigner> {
    keyring: Keyring<S, P, B>,
    signer: R,
}

impl<S, P, B> KeyringAdmin<S, P, B, NoRecordSigner>
where
    S: KeyringStore,
    P: KmsAeadDecryptionProvider + 'static,
    B: AeadBackend,
{
    /// The same admin, signing every record it writes with `signer`.
    ///
    /// # Errors
    ///
    /// `SIGNING_KEY_UNKNOWN`, before any call to the KMS or the store, when the registry's
    /// [`RecordSignaturePolicy`](crate::RecordSignaturePolicy) does not hold the signer's
    /// [`verifying_key`](RecordSigner::verifying_key): the admin's next write would refuse its
    /// own record.
    pub fn with_record_signer<R: RecordSigner>(
        self,
        signer: R,
    ) -> KeyringResult<KeyringAdmin<S, P, B, R>> {
        self.keyring
            .cache
            .verifier()
            .ensure_trusts(signer.verifying_key())?;
        Ok(KeyringAdmin {
            keyring: self.keyring,
            signer,
        })
    }

    /// Rewrites the record without its signature, with no other change: the one write a
    /// `NoRecordSigner` admin makes over a signed record, for an administration that stops signing
    /// a keyring. Switch every reader from `Required` to `VerifyIfSigned` first, the registry of
    /// this admin included; running readers under `VerifyIfSigned` refuse the result with
    /// `RECORD_SIGNATURE_REMOVED` until they restart.
    ///
    /// # Errors
    ///
    /// [`KeyringError::RecordSignerMissing`](crate::KeyringError::RecordSignerMissing) under
    /// `Required`, before any store call; the store's errors, and the errors of a write as for
    /// [`rotate`](Self::rotate).
    pub async fn dangerously_unsign_record(&self) -> KeyringResult<()> {
        let keyring = &self.keyring;
        keyring
            .cache
            .write(
                keyring.options.cas_retries,
                &self.signer,
                SignedWrite::Unsign,
                async |_: &mut RecordEdit| Ok(()),
            )
            .await
    }
}

impl<S, P, B, R> KeyringAdmin<S, P, B, R>
where
    S: KeyringStore,
    P: KmsAeadDecryptionProvider + 'static,
    B: AeadBackend,
    R: MaybeRecordSigner,
{
    pub(crate) fn new(keyring: Keyring<S, P, B>, signer: R) -> Self {
        if keyring.provider.encrypts_with_public_key() && signer.signer_key().is_none() {
            spans::unsigned_admin_over_asymmetric_kek(keyring.id());
        }
        Self { keyring, signer }
    }

    /// Rewrites the record signed by this admin's signer, with no other change: for the
    /// transition to signed records, and after a signing key rotation once every reader holds
    /// the new public key. The one write of a signing admin that signs a record it read
    /// unsigned: run it on a keyring whose record was signed before only after checking the
    /// record against a backup.
    ///
    /// # Errors
    ///
    /// [`KeyringError::RecordSignerMissing`](crate::KeyringError::RecordSignerMissing) on a
    /// `NoRecordSigner` admin;
    /// [`KeyringError::RecordSignatureRemoved`](crate::KeyringError::RecordSignatureRemoved)
    /// when the admin holds a signed record and the store now holds an unsigned one; the
    /// signer's errors, and the errors of a write as for [`rotate`](Self::rotate).
    pub async fn sign_record(&self) -> KeyringResult<()> {
        let keyring = &self.keyring;
        keyring
            .cache
            .write(
                keyring.options.cas_retries,
                &self.signer,
                SignedWrite::Sign,
                async |_: &mut RecordEdit| Ok(()),
            )
            .await
    }

    /// The handle on the same keyring for the calls an application makes, with the same provider
    /// and options.
    pub fn keyring(&self) -> &Keyring<S, P, B> {
        &self.keyring
    }

    /// Stages a new version of `purpose`, with the record's algorithm for it, and returns its
    /// key id. The version is [`Pending`](KeyVersionState::Pending): every process decrypts under
    /// it once its record refreshes, and none encrypts under it until
    /// [`promote`](Self::promote) makes it active.
    ///
    /// Promote it only after the longest time any process may run without a successful refresh
    /// of its record, from [`staged_at`](KeyVersion::staged_at): a process that has not seen the
    /// pending version reads a value under it as an unknown key id, and reloads its record first.
    ///
    /// # Errors
    ///
    /// - the provider's and the store's errors;
    /// - [`KeyringError::NoAlgorithm`](crate::KeyringError::NoAlgorithm) for a purpose the record
    ///   names no algorithm for;
    /// - [`KeyringError::InvalidTransition`](crate::KeyringError::InvalidTransition) with
    ///   [`Transition::Rotate`](crate::Transition::Rotate) naming the pending version when the
    ///   purpose has one already;
    /// - [`KeyringError::RecordRegressed`](crate::KeyringError::RecordRegressed) when the stored
    ///   record moves backwards from the cached one;
    /// - [`KeyringError::RecordInvalid`](crate::KeyringError::RecordInvalid) with `UnknownMembers`
    ///   when the stored record holds members this release does not know;
    /// - [`KeyringError::RecordConflict`](crate::KeyringError::RecordConflict) after
    ///   [`cas_retries`](crate::KeyringOptions::cas_retries) conflicts;
    /// - the refusals of [Record signing](KeyringAdmin#record-signing).
    pub async fn rotate(&self, purpose: Purpose) -> KeyringResult<KeyId> {
        let keyring = &self.keyring;
        spans::in_span(spans::rotate(keyring.id(), purpose), async {
            // Refused here, before the KMS call, as well as in `write`, before any store call.
            keyring
                .cache
                .verifier()
                .check_writer(&self.signer, keyring.id())?;
            let algorithm = keyring.record().algorithm_of(purpose)?;
            let new = NewVersion::generate::<P, B>(algorithm, &keyring.provider).await?;
            let staged = keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| {
                        let algorithm = edit.record().algorithm_of(purpose)?;
                        let new = if algorithm == new.algorithm {
                            new.clone()
                        } else {
                            // Another writer changed the purpose's algorithm since the key was
                            // made.
                            NewVersion::generate::<P, B>(algorithm, &keyring.provider).await?
                        };
                        edit.stage(new, Timestamp::now())
                    },
                )
                .await?;
            spans::record_rotation(None, staged);
            Ok(staged)
        })
        .await
    }

    /// Makes the pending version `key_id` the active version of its purpose; the version it
    /// replaces decrypts only. Processes on the old record keep encrypting under the previous
    /// version until their record refreshes, and those values decrypt.
    ///
    /// It refuses until the registry's [`record_ttl`](crate::KeyringRegistryOptions::record_ttl)
    /// has passed since the version was [staged](KeyVersion::staged_at). A process whose record
    /// revalidates sees the version within that time, while one that has not seen it reads a value
    /// under it as an unknown key id and reloads its record first. A process whose revalidations
    /// fail keeps its cached record for longer, so the wait is the least a promotion needs and does
    /// not prove that every process has the version. [`promote_now`](Self::promote_now) skips the
    /// wait.
    ///
    /// The wait is the `record_ttl` of the registry this admin was opened from, since the record
    /// does not carry the TTL of the processes that read it: the administrative job's registry
    /// needs the longest `record_ttl` in the fleet. The wait is counted on this host's clock from
    /// the `staged_at` the staging host's clock wrote, so a skew between the two shortens or
    /// lengthens it.
    ///
    /// # Errors
    ///
    /// - [`KeyringError::ReservedKeyId`](crate::KeyringError::ReservedKeyId), before any store
    ///   call, for a reserved key id;
    /// - the store's errors;
    /// - [`KeyringError::KeyVersionUnknown`](crate::KeyringError::KeyVersionUnknown);
    /// - [`KeyringError::InvalidTransition`](crate::KeyringError::InvalidTransition) for a version
    ///   that is not pending;
    /// - [`KeyringError::PromotionTooEarly`](crate::KeyringError::PromotionTooEarly) with the time
    ///   left before the record TTL has passed, checked against the record as the store holds it;
    /// - the errors of a write as for [`rotate`](Self::rotate).
    pub async fn promote(&self, key_id: KeyId) -> KeyringResult<Rotation> {
        self.promote_after(key_id, self.keyring.cache.record_ttl())
            .await
    }

    /// Promotes the pending version `key_id` as [`promote`](Self::promote) does, without waiting
    /// for the record TTL to pass since it was staged.
    ///
    /// It is safe when every process is known to have refreshed its record since the version was
    /// staged, such as a single process or a fleet restarted since. It is also the call when a
    /// compromise forces the rotation and values must stop going under the old version at once. A
    /// process that has not seen the version yet reloads its record when it reads a value under it,
    /// and fails the read with `KeyVersionUnknown` when the store does not answer.
    ///
    /// # Errors
    ///
    /// As [`promote`](Self::promote), without
    /// [`KeyringError::PromotionTooEarly`](crate::KeyringError::PromotionTooEarly).
    pub async fn promote_now(&self, key_id: KeyId) -> KeyringResult<Rotation> {
        self.promote_after(key_id, Duration::ZERO).await
    }

    /// Promotes `key_id`, refusing while less than `wait` has passed since it was staged.
    async fn promote_after(&self, key_id: KeyId, wait: Duration) -> KeyringResult<Rotation> {
        unreserved_key_id(key_id)?;
        let keyring = &self.keyring;
        spans::in_span(spans::promote(keyring.id(), key_id), async {
            let rotation = keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| {
                        let now = Timestamp::now();
                        edit.ensure_staged_for(key_id, wait, now)?;
                        edit.promote(key_id, now)
                    },
                )
                .await?;
            spans::record_rotation(rotation.previous, rotation.current);
            Ok(rotation)
        })
        .await
    }

    /// Makes `algorithm` the one new versions of its purpose use, and stages a version of it as
    /// [`rotate`](Self::rotate) does, returning its key id.
    ///
    /// # Errors
    ///
    /// As [`rotate`](Self::rotate), and `UNSUPPORTED_ALGORITHM` from kms-aead when the backend
    /// does not implement `algorithm`.
    pub async fn change_algorithm(&self, algorithm: KeyAlgorithm) -> KeyringResult<KeyId> {
        let keyring = &self.keyring;
        spans::in_span(spans::rotate(keyring.id(), algorithm.purpose()), async {
            keyring
                .cache
                .verifier()
                .check_writer(&self.signer, keyring.id())?;
            let new = NewVersion::generate::<P, B>(algorithm, &keyring.provider).await?;
            let staged = keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| {
                        let now = Timestamp::now();
                        edit.set_algorithm(algorithm, now);
                        edit.stage(new.clone(), now)
                    },
                )
                .await?;
            spans::record_rotation(None, staged);
            Ok(staged)
        })
        .await
    }

    /// Flags the version `key_id` compromised, for good, and drops its key from this process's
    /// [`DekCache`](kms_aead::cache::DekCache) before returning; other processes drop it when
    /// their record refreshes.
    ///
    /// For the active version, it also adds a new version in the same write, active at once
    /// rather than pending, and returns the rotation. Every encryption under the compromised key
    /// then stops as soon as each process refreshes, and the processes that have not seen the new
    /// version yet reload their record when they read a value under it. The replacement does not
    /// wait for the record TTL as [`promote`](Self::promote) does, since a wait would leave the
    /// compromised key encrypting new values for that long. A pending version of the purpose stays
    /// pending. When the KMS cannot encrypt the new key, during an outage or without the encrypt
    /// right, it writes the flag alone, logs a `WARN` naming the error and returns `Ok(None)`. The
    /// purpose then has no active version, and an encryptor's `encrypt` fails with
    /// `NoActiveVersion` until a version is promoted. Once the KMS answers,
    /// [`rotate`](Self::rotate) and [`promote_now`](Self::promote_now), or `promote_now` on the
    /// pending version, restore one without waiting out the record TTL. For any other version it
    /// returns `Ok(None)`.
    ///
    /// # Errors
    ///
    /// - [`KeyringError::ReservedKeyId`](crate::KeyringError::ReservedKeyId), before any store
    ///   call, for a reserved key id;
    /// - the store's errors;
    /// - [`KeyringError::KeyVersionUnknown`](crate::KeyringError::KeyVersionUnknown);
    /// - [`KeyringError::InvalidTransition`](crate::KeyringError::InvalidTransition) for a pending,
    ///   destroyed or already compromised version;
    /// - the errors of a write as for [`rotate`](Self::rotate).
    ///
    /// A pending version never encrypted a value: [`destroy`](Self::destroy) it instead.
    pub async fn mark_compromised(
        &self,
        key_id: KeyId,
        note: Option<String>,
    ) -> KeyringResult<Option<Rotation>> {
        unreserved_key_id(key_id)?;
        let keyring = &self.keyring;
        spans::in_span(spans::mark_compromised(keyring.id(), key_id), async {
            keyring
                .cache
                .verifier()
                .check_writer(&self.signer, keyring.id())?;
            // `None` when the cached record has no active `key_id`, and `Some(None)` when the
            // replacement's key could not be encrypted, which is not tried again in the write.
            let cached = keyring.record();
            let prepared = match cached.version(key_id) {
                Some(version) if version.state() == KeyVersionState::Active => {
                    Some(self.replacement(&cached, version).await)
                }
                _ => None,
            };
            let rotation = keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| {
                        let record = edit.record();
                        let replacement = match record.version(key_id) {
                            Some(version) if version.state() == KeyVersionState::Active => {
                                match &prepared {
                                    Some(Some(new))
                                        if record.algorithms().of(new.algorithm.purpose())
                                            == Some(new.algorithm) =>
                                    {
                                        Some(new.clone())
                                    }
                                    Some(None) => None,
                                    // The record changed since the cached one: another writer
                                    // promoted this version or changed its purpose's algorithm.
                                    _ => self.replacement(record, version).await,
                                }
                            }
                            _ => None,
                        };
                        let now = Timestamp::now();
                        edit.mark_compromised(
                            key_id,
                            Compromise::new(now, note.clone()),
                            replacement,
                            now,
                        )
                    },
                )
                .await?;
            if let Some(rotation) = &rotation {
                spans::record_rotation(None, rotation.current);
            }
            Ok(rotation)
        })
        .await
    }

    /// Moves a decrypt-only version to `Retired`, once a sweep found no value left under it:
    /// reads under it fail from then on, and [`reinstate`](Self::reinstate) undoes it.
    ///
    /// # Errors
    ///
    /// - [`KeyringError::ReservedKeyId`](crate::KeyringError::ReservedKeyId), before any store
    ///   call, for a reserved key id;
    /// - the store's errors;
    /// - [`KeyringError::KeyVersionUnknown`](crate::KeyringError::KeyVersionUnknown);
    /// - [`KeyringError::InvalidTransition`](crate::KeyringError::InvalidTransition) for any
    ///   version that is not decrypt-only;
    /// - the errors of a write as for [`rotate`](Self::rotate).
    pub async fn retire(&self, key_id: KeyId) -> KeyringResult<()> {
        unreserved_key_id(key_id)?;
        let keyring = &self.keyring;
        spans::in_span(spans::retire(keyring.id(), key_id), async {
            keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| edit.retire(key_id, Timestamp::now()),
                )
                .await
        })
        .await
    }

    /// Moves a retired version back to `DecryptOnly`, for a value that turned up after all. A
    /// compromised flag stays.
    ///
    /// # Errors
    ///
    /// As [`retire`](Self::retire), for any version that is not retired.
    pub async fn reinstate(&self, key_id: KeyId) -> KeyringResult<()> {
        unreserved_key_id(key_id)?;
        let keyring = &self.keyring;
        spans::in_span(spans::reinstate(keyring.id(), key_id), async {
            keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| edit.reinstate(key_id, Timestamp::now()),
                )
                .await
        })
        .await
    }

    /// Removes a retired or pending version's encrypted DEK from the record: the values under it
    /// can never be read again, from this record. The version stays, so that its id is never
    /// reused.
    ///
    /// # Errors
    ///
    /// As [`retire`](Self::retire), for any version that is neither retired nor pending.
    pub async fn destroy(&self, key_id: KeyId) -> KeyringResult<()> {
        unreserved_key_id(key_id)?;
        let keyring = &self.keyring;
        spans::in_span(spans::destroy(keyring.id(), key_id), async {
            keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| edit.destroy(key_id, Timestamp::now()),
                )
                .await
        })
        .await
    }

    /// Destroys every version of every purpose in one write, whatever its state. Their encrypted
    /// DEKs leave the record, and from then on the keyring encrypts nothing and decrypts nothing,
    /// except through a stream encryptor or decryptor already made, which holds the key derived for
    /// its value until it is dropped. The call cannot be undone from this record, and it is the
    /// shredding of one keyring's values under a KEK that other keyrings share.
    ///
    /// A backup of the record still holds the encrypted DEKs, which the KMS decrypts for as long
    /// as the KEK version that encrypted them exists. The record's backups are therefore deleted
    /// too, or the KEK is rotated, every other keyring under it runs
    /// [`reencrypt_deks`](Self::reencrypt_deks), and the previous KEK version is destroyed.
    ///
    /// # Errors
    ///
    /// The store's errors, and the errors of a write as for [`rotate`](Self::rotate).
    pub async fn dangerously_destroy_all_versions(&self) -> KeyringResult<()> {
        let keyring = &self.keyring;
        spans::in_span(spans::destroy_all_versions(keyring.id()), async {
            keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| {
                        edit.destroy_all(Timestamp::now());
                        Ok(())
                    },
                )
                .await
        })
        .await
    }

    /// Crypto-shreds the keyring: destroys every version in one write, as
    /// [`dangerously_destroy_all_versions`](Self::dangerously_destroy_all_versions) does, then
    /// deletes the record, through [`KeyringStore::delete`] at the revision that write left, with
    /// the earlier versions of the record the store keeps.
    ///
    /// The keyring's handles in this process then hold its record with every version destroyed,
    /// and the registry's next open of the id reads the store again and fails with
    /// [`KeyringError::RecordMissing`](crate::KeyringError::RecordMissing). Every other process
    /// takes the destroyed record or the deletion at its next revalidation, and evicts the
    /// keyring's keys from its DEK cache then.
    ///
    /// A shred that fails is run again: a record whose every version is destroyed already is
    /// deleted without a write, and a record already gone returns `Ok`. The write follows the
    /// record-signing rules of every write, so only a signing admin shreds a signed record.
    ///
    /// It leaves the KMS untouched, and every copy of the record outside the store's API: its
    /// backups, the keysets exported from it, and what the store keeps of a deleted record for a
    /// time, see [Crypto-shredding](https://kms-aead-rust.abdolence.dev/use-cases/erase-a-tenant.html#crypto-shredding).
    ///
    /// # Errors
    ///
    /// The store's errors, the errors of a write as for [`rotate`](Self::rotate), and
    /// [`KeyringError::RecordConflict`](crate::KeyringError::RecordConflict) after
    /// [`cas_retries`](crate::KeyringOptions::cas_retries) conflicts of the write or the delete.
    pub async fn dangerously_shred(&self) -> KeyringResult<()> {
        let keyring = &self.keyring;
        spans::in_span(
            spans::shred(keyring.id()),
            keyring
                .cache
                .shred(keyring.options.cas_retries, &self.signer),
        )
        .await
    }

    /// Decrypts and encrypts again the key of every version that holds one, so that all of them are
    /// encrypted under the KEK's current version after the KEK rotated in the KMS. No value
    /// changes. The provider decrypts every key, and these decryptions bypass the
    /// [`DekCache`](kms_aead::cache::DekCache).
    ///
    /// Returns what moved, one entry per version encrypted again: the KEK version its DEK was
    /// under and the one the KMS encrypted it with now, which the record keeps, see
    /// [`KeyringRecord::kek_versions_in_use`]. Under a KMS that is still propagating a rotation,
    /// such as Cloud KMS, an entry may name the old version again, and the call is repeated once
    /// the rotation has propagated.
    ///
    /// # Errors
    ///
    /// The provider's errors, and the errors of a write as for [`rotate`](Self::rotate).
    pub async fn reencrypt_deks(&self) -> KeyringResult<Vec<DekReencryption>> {
        let keyring = &self.keyring;
        spans::in_span(spans::reencrypt_deks(keyring.id()), async {
            keyring
                .cache
                .verifier()
                .check_writer(&self.signer, keyring.id())?;
            let mut reencrypted = Vec::new();
            for (_, encrypted_dek) in keyring.record().encrypted_deks() {
                let new_encrypted_dek = self.reencrypted(&encrypted_dek).await?;
                reencrypted.push((encrypted_dek, new_encrypted_dek));
            }
            let reencryptions = keyring
                .cache
                .write(
                    keyring.options.cas_retries,
                    &self.signer,
                    SignedWrite::Change,
                    async |edit: &mut RecordEdit| {
                        let encrypted_deks = edit.record().encrypted_deks();
                        let mut reencryptions = Vec::with_capacity(encrypted_deks.len());
                        for (key_id, encrypted_dek) in encrypted_deks {
                            let prepared = reencrypted
                                .iter()
                                .find(|(held, _)| *held == encrypted_dek)
                                .map(|(_, new_encrypted_dek)| new_encrypted_dek.clone());
                            let new_encrypted_dek = match prepared {
                                Some(new_encrypted_dek) => new_encrypted_dek,
                                // A version that another writer added or encrypted again meanwhile.
                                None => self.reencrypted(&encrypted_dek).await?,
                            };
                            reencryptions.push(DekReencryption {
                                key_id,
                                previous_kek_version: encrypted_dek.kek_version().cloned(),
                                kek_version: new_encrypted_dek.kek_version().cloned(),
                            });
                            edit.replace_dek(key_id, new_encrypted_dek, Timestamp::now())?;
                        }
                        Ok(reencryptions)
                    },
                )
                .await?;
            spans::record_versions(reencryptions.len());
            Ok(reencryptions)
        })
        .await
    }

    /// A new version to replace `replaced`, the active version of `record` being flagged
    /// compromised, or `None`, with a `WARN`, when its key cannot be encrypted: the flag goes in
    /// without it.
    async fn replacement(
        &self,
        record: &KeyringRecord,
        replaced: &KeyVersion,
    ) -> Option<NewVersion> {
        let new = match record.algorithm_of(replaced.algorithm().purpose()) {
            Ok(algorithm) => NewVersion::generate::<P, B>(algorithm, &self.keyring.provider).await,
            Err(error) => Err(error),
        };
        new.inspect_err(|error| {
            spans::compromised_without_rotation(self.keyring.id(), replaced.id(), error)
        })
        .ok()
    }

    /// `encrypted_dek` decrypted through the provider and encrypted again. What the KMS decrypts
    /// is the serialised Tink key it encrypted, so it is encrypted again as it is.
    async fn reencrypted(
        &self,
        encrypted_dek: &EncryptedDataEncryptionKey,
    ) -> KeyringResult<EncryptedDataEncryptionKey> {
        let provider = &self.keyring.provider;
        let dek = provider.decrypt_data_encryption_key(encrypted_dek).await?;
        Ok(provider.encrypt_data_encryption_key(&dek).await?)
    }
}

/// What [`KeyringAdmin::reencrypt_deks`] did to the encrypted DEK of one version.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DekReencryption {
    /// The version whose DEK was encrypted again.
    pub key_id: KeyId,
    /// The KEK version the DEK was under before, as the record held it.
    pub previous_kek_version: Option<KmsKeyVersion>,
    /// The KEK version the KMS encrypted the DEK with now, which the record holds from then on.
    pub kek_version: Option<KmsKeyVersion>,
}

/// What a promotion, or the replacement of a compromised active version, did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rotation {
    /// The purpose rotated.
    pub purpose: Purpose,
    /// The version that was active before, and decrypts only now.
    pub previous: Option<KeyId>,
    /// The new active version.
    pub current: KeyId,
}
