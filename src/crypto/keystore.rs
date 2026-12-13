//! The keystore: each subject's wrapped DEK, in a local redb file.
//!
//! The keystore is separate from blobasaur on purpose. Deleting a subject's DEK here makes
//! their envelopes unreadable (crypto-shredding) without touching blobasaur, where a deleted
//! row could linger in SQLite pages. (redb is copy-on-write too, so a deleted record can
//! survive in old pages of this file and in backups; it is still wrapped under the master
//! key. See the threat model.)
//!
//! One table, `deks`: subject id (bytes) → [`WrappedDek`] record. Unwrapped DEKs are kept in
//! a bounded in-memory cache, so most reads need no redb access and no ML-KEM decapsulation.
//!
//! **Blocking.** redb is synchronous and commits with fsync. Call [`Keystore::get`],
//! [`Keystore::get_or_create`] and [`Keystore::delete`] from `spawn_blocking`;
//! [`Keystore::cached`] only touches memory and is fine on the async side.
//!
//! **Concurrency.**
//! - redb allows one write transaction at a time (`begin_write` waits for the previous one).
//!   `get_or_create` reads and inserts inside one write transaction, so two first writes for
//!   the same subject at the same moment end up with one key: the second sees the first's.
//! - The *shred lock* keeps a deletion and a cache fill from interleaving. Without it, a fill
//!   could read a DEK from redb, a `delete` could then remove it and evict the cache, and the
//!   fill would put the deleted DEK back into the cache. `get` and `get_or_create` hold the
//!   lock shared from their redb access until their cache insert; `delete` holds it
//!   exclusively across the redb delete and the eviction. Cache hits take no lock: a hit
//!   racing a delete is simply ordered before it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, PoisonError, RwLock};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};

use super::kem::{self, WrappedDek};
use super::{CryptoError, Dek, KeyId, MasterKey};

const DEKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("deks");

/// A subject's current DEK and its id.
#[derive(Debug, Clone)]
pub struct SubjectKey {
    pub key_id: KeyId,
    pub dek: Dek,
}

pub struct Keystore {
    db: Database,
    master: MasterKey,
    cache: Mutex<HashMap<Vec<u8>, SubjectKey>>,
    cache_limit: usize,
    shred_lock: RwLock<()>,
    /// Test hook: when set, the next cache fill signals on this channel and pauses just
    /// before inserting, so a test can run `delete` inside that window.
    #[cfg(test)]
    pause_next_fill: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl std::fmt::Debug for Keystore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keystore(cache_limit = {})", self.cache_limit)
    }
}

impl Keystore {
    /// Open (or create) the keystore file at `path`. The file is locked: a second process
    /// can't open it at the same time. `cache_entries` = 0 disables the DEK cache.
    pub fn open(
        path: &Path,
        master: MasterKey,
        cache_entries: usize,
    ) -> Result<Keystore, CryptoError> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| CryptoError::Keystore(e.to_string()))?;
        }
        let db = Database::create(path).map_err(db_error)?;
        // Create the table now, so read transactions never meet a missing table.
        let txn = db.begin_write().map_err(db_error)?;
        txn.open_table(DEKS).map_err(db_error)?;
        txn.commit().map_err(db_error)?;
        Ok(Keystore {
            db,
            master,
            cache: Mutex::new(HashMap::new()),
            cache_limit: cache_entries,
            shred_lock: RwLock::new(()),
            #[cfg(test)]
            pause_next_fill: Mutex::new(None),
        })
    }

    /// The subject's DEK if it is in the in-memory cache. Never blocks on I/O.
    pub fn cached(&self, subject: &[u8]) -> Option<SubjectKey> {
        self.cache_guard().get(subject).cloned()
    }

    /// The subject's DEK, or `None` if the subject has none (never had one, or it was
    /// deleted). Blocking: redb read plus, on a cache miss, one ML-KEM decapsulation.
    pub fn get(&self, subject: &[u8]) -> Result<Option<SubjectKey>, CryptoError> {
        if let Some(key) = self.cached(subject) {
            return Ok(Some(key));
        }
        let _fill = self
            .shred_lock
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let txn = self.db.begin_read().map_err(db_error)?;
        let table = txn.open_table(DEKS).map_err(db_error)?;
        let Some(record) = table.get(subject).map_err(db_error)? else {
            return Ok(None);
        };
        let key = self.unwrap(subject, record.value())?;
        self.before_cache_fill();
        self.cache_insert(subject, &key);
        Ok(Some(key))
    }

    /// The subject's DEK, creating (and durably storing) a new one if there is none.
    /// Blocking.
    pub fn get_or_create(&self, subject: &[u8]) -> Result<SubjectKey, CryptoError> {
        if let Some(key) = self.cached(subject) {
            return Ok(key);
        }
        let _fill = self
            .shred_lock
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let txn = self.db.begin_write().map_err(db_error)?;
        let key = {
            let mut table = txn.open_table(DEKS).map_err(db_error)?;
            let existing = table
                .get(subject)
                .map_err(db_error)?
                .map(|record| record.value().to_vec());
            match existing {
                Some(record) => self.unwrap(subject, &record)?,
                None => {
                    let key = SubjectKey {
                        key_id: KeyId::generate()?,
                        dek: Dek::generate()?,
                    };
                    let wrapped = kem::wrap_dek(
                        self.master.encapsulation_key(),
                        key.key_id,
                        subject,
                        &key.dek,
                    )?;
                    table
                        .insert(subject, wrapped.to_bytes().as_slice())
                        .map_err(db_error)?;
                    key
                }
            }
        };
        txn.commit().map_err(db_error)?;
        self.before_cache_fill();
        self.cache_insert(subject, &key);
        Ok(key)
    }

    /// Delete the subject's DEK. Returns the deleted key's id, or `None` if there was none.
    /// When this returns, the DEK is gone from redb and from the cache. Blocking.
    pub fn delete(&self, subject: &[u8]) -> Result<Option<KeyId>, CryptoError> {
        let _shred = self
            .shred_lock
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let txn = self.db.begin_write().map_err(db_error)?;
        let removed = {
            let mut table = txn.open_table(DEKS).map_err(db_error)?;
            table
                .remove(subject)
                .map_err(db_error)?
                .map(|record| record.value().to_vec())
        };
        txn.commit().map_err(db_error)?;
        self.cache_guard().remove(subject);
        removed
            .map(|record| WrappedDek::from_bytes(&record).map(|w| w.key_id))
            .transpose()
    }

    /// Empty the DEK cache (benchmarks and tests measure the uncached path with it).
    pub fn clear_cache(&self) {
        self.cache_guard().clear();
    }

    /// Number of cached DEKs.
    pub fn cache_len(&self) -> usize {
        self.cache_guard().len()
    }

    fn unwrap(&self, subject: &[u8], record: &[u8]) -> Result<SubjectKey, CryptoError> {
        let wrapped = WrappedDek::from_bytes(record)?;
        let dek = kem::unwrap_dek(self.master.decapsulation_key(), &wrapped, subject)?;
        Ok(SubjectKey {
            key_id: wrapped.key_id,
            dek,
        })
    }

    /// Empty outside tests; see `pause_next_fill`.
    fn before_cache_fill(&self) {
        #[cfg(test)]
        if let Some(signal) = self
            .pause_next_fill
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = signal.send(());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Add to the cache. When it is full, one arbitrary entry is evicted: simpler than LRU,
    /// and a miss only costs one redb read and one decapsulation.
    fn cache_insert(&self, subject: &[u8], key: &SubjectKey) {
        if self.cache_limit == 0 {
            return;
        }
        let mut cache = self.cache_guard();
        if cache.len() >= self.cache_limit && !cache.contains_key(subject) {
            let victim = cache.keys().next().cloned();
            if let Some(victim) = victim {
                cache.remove(&victim);
            }
        }
        cache.insert(subject.to_vec(), key.clone());
    }

    /// A panic while holding the lock can't leave the map half-updated (every change is a
    /// single insert or remove), so a poisoned lock is still safe to use.
    fn cache_guard(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, SubjectKey>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn db_error(e: impl Into<redb::Error>) -> CryptoError {
    CryptoError::Keystore(e.into().to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Barrier;

    use super::*;
    use crate::crypto::masterkey::KdfParams;

    const FAST: KdfParams = KdfParams {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
    const PASSPHRASE: &str = "synthetic passphrase 1";

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            MasterKey::create_with_params(&dir.path().join("master.key"), PASSPHRASE, FAST)
                .unwrap();
            Fixture { dir }
        }

        fn open(&self, cache: usize) -> Keystore {
            let master = MasterKey::load(&self.dir.path().join("master.key"), PASSPHRASE).unwrap();
            Keystore::open(&self.dir.path().join("data").join("ks.redb"), master, cache).unwrap()
        }
    }

    #[test]
    fn get_or_create_twice_returns_the_same_key() {
        let fx = Fixture::new();
        let ks = fx.open(100);
        let a = ks.get_or_create(b"42").unwrap();
        ks.clear_cache();
        let b = ks.get_or_create(b"42").unwrap();
        assert_eq!(a.key_id, b.key_id);
        assert_eq!(a.dek.as_bytes(), b.dek.as_bytes());
        assert_ne!(a.key_id, ks.get_or_create(b"43").unwrap().key_id);
    }

    #[test]
    fn get_of_an_unknown_subject_is_none() {
        let fx = Fixture::new();
        assert!(fx.open(100).get(b"nobody").unwrap().is_none());
    }

    #[test]
    fn concurrent_first_writes_get_one_key() {
        let fx = Fixture::new();
        let ks = fx.open(100);
        let start = Barrier::new(8);
        let ids: HashSet<KeyId> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        ks.get_or_create(b"new-subject").unwrap().key_id
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn delete_removes_the_key_and_evicts_the_cache() {
        let fx = Fixture::new();
        let ks = fx.open(100);
        let old = ks.get_or_create(b"42").unwrap().key_id;
        assert!(ks.cached(b"42").is_some());

        assert_eq!(ks.delete(b"42").unwrap(), Some(old));
        assert!(ks.cached(b"42").is_none(), "evicted from the cache");
        assert!(ks.get(b"42").unwrap().is_none(), "gone from redb");
        assert_eq!(ks.delete(b"42").unwrap(), None, "deleting twice is fine");

        let new = ks.get_or_create(b"42").unwrap().key_id;
        assert_ne!(new, old);
    }

    #[test]
    fn keys_survive_closing_and_reopening() {
        let fx = Fixture::new();
        let (id, dek) = {
            let ks = fx.open(100);
            let key = ks.get_or_create(b"42").unwrap();
            (key.key_id, key.dek)
        };
        let ks = fx.open(100);
        let key = ks.get(b"42").unwrap().unwrap();
        assert_eq!(key.key_id, id);
        assert_eq!(key.dek.as_bytes(), dek.as_bytes());
    }

    #[test]
    fn another_master_key_cannot_read_the_keystore() {
        let fx = Fixture::new();
        fx.open(100).get_or_create(b"42").unwrap();
        let other = MasterKey::generate().unwrap();
        let ks = Keystore::open(&fx.dir.path().join("data").join("ks.redb"), other, 100).unwrap();
        assert!(matches!(ks.get(b"42"), Err(CryptoError::Decrypt)));
    }

    #[test]
    fn the_file_is_locked_against_a_second_open() {
        let fx = Fixture::new();
        let _first = fx.open(100);
        let master = MasterKey::generate().unwrap();
        let second = Keystore::open(&fx.dir.path().join("data").join("ks.redb"), master, 100);
        assert!(second.is_err());
    }

    #[test]
    fn the_cache_never_grows_past_its_limit() {
        let fx = Fixture::new();
        let ks = fx.open(3);
        let mut ids = Vec::new();
        for i in 0..10 {
            ids.push(ks.get_or_create(format!("s{i}").as_bytes()).unwrap().key_id);
            assert!(ks.cache_len() <= 3);
        }
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(
                ks.get(format!("s{i}").as_bytes()).unwrap().unwrap().key_id,
                *id
            );
        }
        assert_eq!(ks.cache_len(), 3);
    }

    #[test]
    fn a_zero_sized_cache_caches_nothing() {
        let fx = Fixture::new();
        let ks = fx.open(0);
        let id = ks.get_or_create(b"42").unwrap().key_id;
        assert_eq!(ks.cache_len(), 0);
        assert_eq!(ks.get(b"42").unwrap().unwrap().key_id, id);
    }

    /// A delete racing a cache fill on the same subject. Each round, a filler reads the
    /// subject's existing key and pauses just before putting it in the cache; `delete` runs
    /// during that pause. Once `delete` returns, and after the filler finishes, the deleted
    /// key id must not be in the cache. (Remove the shred lock and this fails: the filler
    /// puts the deleted key back.) Rounds alternate `get_or_create` and `get` as the filler.
    #[test]
    fn delete_racing_a_cache_fill_never_leaves_the_deleted_key_cached() {
        let fx = Fixture::new();
        let ks = fx.open(100);
        let subject = b"raced";
        for round in 0..10 {
            let old = ks.get_or_create(subject).unwrap().key_id;
            ks.clear_cache(); // so the filler takes the redb path
            let (in_window, filler_paused) = std::sync::mpsc::channel();
            *ks.pause_next_fill.lock().unwrap() = Some(in_window);

            std::thread::scope(|s| {
                s.spawn(|| {
                    if round % 2 == 0 {
                        ks.get_or_create(subject).unwrap();
                    } else {
                        ks.get(subject).unwrap();
                    }
                });
                filler_paused.recv().unwrap();
                assert_eq!(ks.delete(subject).unwrap(), Some(old), "round {round}");
                let cached = ks.cached(subject).map(|k| k.key_id);
                assert_ne!(cached, Some(old), "round {round}: deleted key still cached");
            });

            let cached = ks.cached(subject).map(|k| k.key_id);
            assert_ne!(
                cached,
                Some(old),
                "round {round}: filler re-cached a deleted key"
            );
            assert!(ks.get(subject).unwrap().is_none());
        }
    }
}
