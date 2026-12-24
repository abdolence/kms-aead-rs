//! The stores of keyring records: the [`KeyringStore`] trait and the store of each store feature.
//! The memory store, for tests, is
//! [`testing::MemoryKeyringStore`](crate::testing::MemoryKeyringStore).

#[cfg(any(feature = "gcs", feature = "s3"))]
use std::borrow::Cow;
use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::errors::KeyringResult;
use crate::{KeyringId, KeyringRecord};

#[cfg(feature = "firestore")]
mod firestore;
#[cfg(feature = "firestore")]
pub use self::firestore::*;

#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "postgres")]
pub use postgres::*;

#[cfg(feature = "gcs")]
mod gcs;
#[cfg(feature = "gcs")]
pub use gcs::*;

#[cfg(feature = "s3")]
mod s3;
#[cfg(feature = "s3")]
pub use s3::*;

/// The prefix of the object names of an object store's records, such as `kms-keyrings/`: the
/// object of a keyring is `<prefix><keyring id>.json`. A prefix that should read as a folder ends
/// with `/`, and an empty one puts the records at the top of the bucket. The characters and the
/// length an object name allows are the service's to check.
#[cfg(any(feature = "gcs", feature = "s3"))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectPrefix(Cow<'static, str>);

#[cfg(any(feature = "gcs", feature = "s3"))]
impl ObjectPrefix {
    /// `prefix`, for a constant.
    pub const fn from_static(prefix: &'static str) -> Self {
        Self(Cow::Borrowed(prefix))
    }
}

#[cfg(any(feature = "gcs", feature = "s3"))]
impl From<String> for ObjectPrefix {
    fn from(prefix: String) -> Self {
        Self(Cow::Owned(prefix))
    }
}

#[cfg(any(feature = "gcs", feature = "s3"))]
impl Display for ObjectPrefix {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A store of keyring records, one per keyring id, with a compare-and-swap on each.
///
/// The record's integrity rests on the store's access control: only the administrative principal
/// writes the record, and the application's principal reads it. A process accepts a record that
/// moves a version backwards only at startup, when it holds no record to compare it with.
///
/// # Implementing a store
///
/// - Write each method as an `async fn`. Its future must be `Send`, so that a keyring runs on a
///   multi-threaded runtime. A keyring is generic over its store: the trait has no `dyn` form.
/// - Read a stored document with [`KeyringRecord::from_json`] and write one with
///   [`KeyringRecord::to_json`], so that every store keeps the same document and every read
///   checks it.
/// - Return the client's errors as [`KeyringError::Store`](crate::KeyringError::Store) with the
///   client's error as the root cause. Never format the record or the request into an error,
///   and never log either: both carry encrypted data encryption keys.
pub trait KeyringStore: Send + Sync + 'static {
    /// The store's change marker for one record, such as a counter or an update time. Equal
    /// revisions mean an unchanged record, so a store never gives one id the same revision twice,
    /// not even across a [delete](Self::delete) and a create. A counter that restarts at 1 for a
    /// created record would let a process that missed the deletion keep the deleted record.
    /// `Display` gives the `revision` span field.
    type Revision: Clone + Eq + Debug + Display + Send + Sync + 'static;

    /// The store, for the `store` span field and for errors.
    const KIND: StoreKind;

    /// The record of `id` and its revision, or `None` when the store holds none.
    ///
    /// # Errors
    ///
    /// [`KeyringError::Store`](crate::KeyringError::Store) when the store fails, and
    /// [`KeyringError::RecordInvalid`](crate::KeyringError::RecordInvalid) when the stored
    /// document is no valid record of `id`.
    fn load(
        &self,
        id: &KeyringId,
    ) -> impl Future<Output = KeyringResult<Option<Stored<Self::Revision>>>> + Send;

    /// [`Revalidation::Unchanged`] when the stored revision is `known`, otherwise the current
    /// record, or [`Revalidation::Missing`] when there is none. A store with a conditional read
    /// sends no record when it is unchanged.
    ///
    /// # Errors
    ///
    /// As [`load`](Self::load).
    fn revalidate(
        &self,
        id: &KeyringId,
        known: &Self::Revision,
    ) -> impl Future<Output = KeyringResult<Revalidation<Self::Revision>>> + Send;

    /// Writes the whole `record` when the stored revision of its id is `expected`, and returns
    /// the new revision. `None` creates the record. [`Swap::Conflict`] when the stored revision
    /// is another, or when `None` finds a record, or `Some` none.
    ///
    /// # Errors
    ///
    /// As [`load`](Self::load).
    fn compare_and_swap(
        &self,
        record: &KeyringRecord,
        expected: Option<&Self::Revision>,
    ) -> impl Future<Output = KeyringResult<Swap<Self::Revision>>> + Send;

    /// Deletes the record of `id` when its stored revision is `expected`, with every earlier
    /// version of it the store keeps, such as the noncurrent versions of a versioned bucket.
    /// [`Deletion::Deleted`] once the store holds no record of `id`, also when it held none, and
    /// [`Deletion::Conflict`] when the stored revision is another: the live record then stays,
    /// though a store that checks the revision after the earlier versions may have removed them.
    /// The keyring deletes a record only in a shred, once every version of it is destroyed, so the
    /// earlier versions hold only keys the shred destroys. A store that cannot delete them in one
    /// step with the live record removes them first: a record gone from the store reads as
    /// shredded, and no shred deletes it again.
    ///
    /// A copy the store keeps outside the reach of its API, such as a backup or a soft-deleted
    /// object, is the operator's to delete. A store with push signals the deletion as a change.
    ///
    /// # Errors
    ///
    /// As [`load`](Self::load). A delete that fails may have removed part of the earlier versions
    /// already: the call is repeated with the same `expected`.
    fn delete(
        &self,
        id: &KeyringId,
        expected: &Self::Revision,
    ) -> impl Future<Output = KeyringResult<Deletion>> + Send;

    /// Change signals for `id`, or `None` for a store that has no push, or one that was
    /// [shut down](Self::shutdown). A signal carries no record: the keyring revalidates when it
    /// receives one. The keyring calls it only on a tokio runtime, so an implementation may
    /// spawn its listener with `tokio::spawn`.
    ///
    /// # Errors
    ///
    /// [`KeyringError::Store`](crate::KeyringError::Store) when the listener cannot start.
    fn watch(
        &self,
        id: &KeyringId,
    ) -> impl Future<Output = KeyringResult<Option<KeyringWatch>>> + Send;

    /// Stops the store's background work for good, such as the listener behind its watches, and
    /// waits for it: every live watch then ends, and a later [`watch`](Self::watch) returns
    /// `None`. Loads and writes keep working. Work that outlives `timeout` is aborted, at once
    /// for a zero timeout; `None` waits for it to finish. A second call returns at once, and a
    /// cancelled call leaves what it did not join to the next one.
    ///
    /// [`KeyringRegistry::shutdown`](crate::KeyringRegistry::shutdown) calls it. The default does
    /// nothing, which fits a store without push.
    fn shutdown(&self, timeout: Option<Duration>) -> impl Future<Output = ()> + Send {
        let _ = timeout;
        std::future::ready(())
    }
}

/// Joins every task of `tasks`, as [`KeyringStore::shutdown`] does with its own: the tasks still
/// running at `deadline` are aborted, at once when it has passed, and `None` waits for all of
/// them. Returns how many it aborted. A cancelled call leaves the tasks it did not join in
/// `tasks`.
pub(crate) async fn join_tasks_until(tasks: &mut JoinSet<()>, deadline: Option<Instant>) -> usize {
    let finished = {
        let drained = async { while tasks.join_next().await.is_some() {} };
        match deadline {
            None => {
                drained.await;
                true
            }
            Some(deadline) => {
                deadline > Instant::now()
                    && tokio::time::timeout_at(deadline, drained).await.is_ok()
            }
        }
    };
    if finished {
        return 0;
    }
    tasks.abort_all();
    let mut aborted = 0;
    while let Some(joined) = tasks.join_next().await {
        if joined.is_err_and(|error| error.is_cancelled()) {
            aborted += 1;
        }
    }
    aborted
}

/// A record and the revision it was read or written at.
#[derive(Debug)]
#[non_exhaustive]
pub struct Stored<R> {
    /// The record.
    pub record: KeyringRecord,
    /// Its revision in the store.
    pub revision: R,
}

impl<R> Stored<R> {
    /// `record` at `revision`, as a store's [`load`](KeyringStore::load) or
    /// [`revalidate`](KeyringStore::revalidate) returns it.
    pub fn new(record: KeyringRecord, revision: R) -> Self {
        Self { record, revision }
    }
}

/// What [`KeyringStore::revalidate`] found.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a revalidation moves one record once per TTL, and a box would change the type every \
              store implementation returns"
)]
pub enum Revalidation<R> {
    /// The stored revision is the known one.
    Unchanged,
    /// The record changed: here it is.
    Changed(Stored<R>),
    /// The store holds no record for the id.
    Missing,
}

/// What [`KeyringStore::compare_and_swap`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Swap<R> {
    /// The record was written at this revision.
    Written(R),
    /// The stored revision was not the expected one, and nothing was written.
    Conflict,
}

/// What [`KeyringStore::delete`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion {
    /// The store holds no record of the id: the delete removed it, or there was none.
    Deleted,
    /// The stored revision was not the expected one, and the record stays.
    Conflict,
}

/// The change signals of one keyring's record, from a store's listener.
///
/// The listener holds the sender and stops when the watch is dropped: it ends once
/// [`Sender::closed`](mpsc::Sender::closed) resolves or a send fails.
#[derive(Debug)]
pub struct KeyringWatch {
    pub(crate) events: mpsc::Receiver<WatchEvent>,
}

impl KeyringWatch {
    /// The signals `events` receives.
    pub fn new(events: mpsc::Receiver<WatchEvent>) -> Self {
        Self { events }
    }

    /// The next signal, or `None` once the listener has stopped.
    pub async fn next(&mut self) -> Option<WatchEvent> {
        self.events.recv().await
    }
}

/// A signal from a store's listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchEvent {
    /// The record may have changed.
    Changed,
    /// The listener lost its connection; changes are not signalled until it reconnects.
    Disconnected,
    /// The listener is connected again, and changes made while it was not may have been missed.
    Reconnected,
}

/// A kind of keyring store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreKind {
    /// [`MemoryKeyringStore`](crate::testing::MemoryKeyringStore).
    Memory,
    /// `FirestoreKeyringStore`, of the `firestore` feature.
    Firestore,
    /// `PostgresKeyringStore`, of the `postgres` feature.
    Postgres,
    /// `GcsKeyringStore`, of the `gcs` feature.
    Gcs,
    /// `S3KeyringStore`, of the `s3` feature.
    S3,
    /// An application's own store, by the name it gives.
    Other(&'static str),
}

/// `memory`, `firestore`, `postgres`, `gcs`, `s3`, or the application's name: the value of the
/// `store` span field.
impl Display for StoreKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StoreKind::Memory => "memory",
            StoreKind::Firestore => "firestore",
            StoreKind::Postgres => "postgres",
            StoreKind::Gcs => "gcs",
            StoreKind::S3 => "s3",
            StoreKind::Other(name) => name,
        })
    }
}

/// An operation of [`KeyringStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreOperation {
    /// [`KeyringStore::load`].
    Load,
    /// [`KeyringStore::revalidate`].
    Revalidate,
    /// [`KeyringStore::compare_and_swap`].
    CompareAndSwap,
    /// [`KeyringStore::delete`].
    Delete,
    /// [`KeyringStore::watch`].
    Watch,
}

/// `load`, `revalidate`, `compare and swap`, `delete`, `watch`.
impl Display for StoreOperation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StoreOperation::Load => "load",
            StoreOperation::Revalidate => "revalidate",
            StoreOperation::CompareAndSwap => "compare and swap",
            StoreOperation::Delete => "delete",
            StoreOperation::Watch => "watch",
        })
    }
}
