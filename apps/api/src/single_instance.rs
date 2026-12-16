//! Single-instance enforcement for the API server (Pakem 001,
//! slice 5, finding B4).
//!
//! `reset_stuck_claims` (see `apply.rs` and
//! `iris_database::sending`) assumes one process serves this API:
//! it unconditionally returns every `sending` row to `pending`.
//! A second process starting up would resurrect live claims held
//! by the first one, and the same row could then be sent twice.
//! The assumption used to live only in code comments; this module
//! enforces it, before the sweeper spawns.
//!
//! Mechanism: an `flock` exclusive, non-blocking lock on a file
//! next to the database (`<db-path>.lock`, via
//! `std::fs::File::try_lock`: no new dependency, stdlib first).
//! The kernel releases an `flock` when the holding process exits
//! (or the file is closed), so a crash can never leave a stale
//! lock behind: there is no pid file and nothing to clean up by
//! hand. The lock file itself stays on disk, empty; only the
//! kernel lock on it matters.
//!
//! The lock is taken only by the server path in `main`: the CLI
//! modes (`integration-key`, `cleanup-once`) return before it, so
//! the retention timer can run `cleanup-once` while the server
//! is up.

use std::fmt;
use std::fs::File;
use std::path::PathBuf;

/// The live single-instance lock. Hold it for the whole process
/// lifetime: dropping it (or exiting) releases the lock.
#[derive(Debug)]
pub struct SingleInstanceLock {
    _file: File,
}

/// Why the server refuses to start.
#[derive(Debug)]
pub enum SingleInstanceError {
    /// Another IRIS API process already holds the lock for this
    /// database.
    AlreadyRunning(PathBuf),
    /// The lock cannot be used at all (unusable URL, or the lock
    /// file cannot be created).
    Unusable(String),
}

impl fmt::Display for SingleInstanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SingleInstanceError::AlreadyRunning(path) => write!(
                f,
                "another IRIS API process is already running with this database (lock held: {})",
                path.display()
            ),
            SingleInstanceError::Unusable(reason) => {
                write!(f, "single-instance lock unusable: {reason}")
            }
        }
    }
}

/// The database file path for a `sqlite:` database URL.
///
/// Accepted forms: `sqlite:iris.db`, `sqlite://rel/path.db`,
/// `sqlite:///abs/path.db?mode=rwc` (query and fragment are
/// ignored). An in-memory database has no file, so it is refused.
/// Backup staging and the single-instance lock both derive their
/// sibling file paths from this, never from client input.
pub fn database_path_for_url(database_url: &str) -> Result<PathBuf, SingleInstanceError> {
    let rest = database_url.strip_prefix("sqlite:").ok_or_else(|| {
        SingleInstanceError::Unusable(format!(
            "unsupported database URL (expected sqlite:...): {database_url}"
        ))
    })?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let path_part = rest.split(['?', '#']).next().unwrap_or("");
    if path_part.is_empty() || path_part == ":memory:" {
        return Err(SingleInstanceError::Unusable(
            "in-memory database has no file; a file-backed DATABASE_URL is required".to_string(),
        ));
    }
    Ok(PathBuf::from(path_part))
}

/// The lock file for a `sqlite:` database URL: the database path
/// with `.lock` appended, in the same directory.
pub fn lock_path_for_database_url(database_url: &str) -> Result<PathBuf, SingleInstanceError> {
    let mut lock = database_path_for_url(database_url)?.into_os_string();
    lock.push(".lock");
    Ok(PathBuf::from(lock))
}

/// Take the single-instance lock for this database, or refuse.
/// Non-blocking: a second process gets `AlreadyRunning` at once
/// instead of waiting. The returned guard must be kept alive for
/// the whole process; dropping it releases the lock.
pub fn acquire_single_instance_lock(
    database_url: &str,
) -> Result<SingleInstanceLock, SingleInstanceError> {
    let path = lock_path_for_database_url(database_url)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| {
            SingleInstanceError::Unusable(format!("cannot open lock file {}: {e}", path.display()))
        })?;
    // std's try_lock is the exclusive, non-blocking flock; a
    // second process gets WouldBlock at once instead of waiting.
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => SingleInstanceError::AlreadyRunning(path.clone()),
        other => SingleInstanceError::Unusable(format!("cannot lock {}: {other}", path.display())),
    })?;
    Ok(SingleInstanceLock { _file: file })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn unique_lock_path(tag: &str) -> (String, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("iris-single-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("iris.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        (url, db.with_extension("db.lock"))
    }

    fn remove_lock(path: &Path) {
        let _ = std::fs::remove_file(path);
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }

    #[test]
    fn second_acquire_fails_while_first_is_held() {
        let (url, lock_path) = unique_lock_path("second-fails");
        let first = acquire_single_instance_lock(&url).unwrap();
        let second = acquire_single_instance_lock(&url);
        assert!(
            matches!(second, Err(SingleInstanceError::AlreadyRunning(_))),
            "second process must be refused while the first holds the lock, got {second:?}"
        );
        assert_eq!(lock_path_for_database_url(&url).unwrap(), lock_path);
        drop(first);
        remove_lock(&lock_path);
    }

    #[test]
    fn lock_releases_when_guard_drops() {
        let (url, lock_path) = unique_lock_path("release");
        {
            let _held = acquire_single_instance_lock(&url).unwrap();
        }
        // The guard dropped, so the kernel lock is gone and a new
        // process may start: a second acquire must succeed.
        let again = acquire_single_instance_lock(&url).unwrap();
        drop(again);
        remove_lock(&lock_path);
    }

    #[test]
    fn lock_path_forms() {
        assert_eq!(
            lock_path_for_database_url("sqlite:iris.db").unwrap(),
            PathBuf::from("iris.db.lock")
        );
        assert_eq!(
            lock_path_for_database_url("sqlite://rel/path.db").unwrap(),
            PathBuf::from("rel/path.db.lock")
        );
        assert_eq!(
            lock_path_for_database_url("sqlite:///abs/path.db?mode=rwc").unwrap(),
            PathBuf::from("/abs/path.db.lock")
        );
    }

    #[test]
    fn in_memory_database_is_refused() {
        assert!(matches!(
            lock_path_for_database_url("sqlite::memory:"),
            Err(SingleInstanceError::Unusable(_))
        ));
        assert!(matches!(
            lock_path_for_database_url("postgres://localhost/iris"),
            Err(SingleInstanceError::Unusable(_))
        ));
    }
}
