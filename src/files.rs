//! The configuration lock and the durable writes that go with it.
//!
//! `config.lock` serializes every rewrite of `config.toml` and
//! `enrollment.toml`. Writers hold it exclusively across load, modify and
//! save; readers hold it shared while they read both files, so a reader sees a
//! concurrent change entirely or not at all.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dpapi_store::Commit;

use crate::api::ApiError;
use crate::config::config_dir;

/// How long a process waits for the configuration lock.
pub const LOCK_WAIT: Duration = Duration::from_secs(10);

const LOCK_FILE: &str = "config.lock";

const RETRY_HINT: &str = "retry in a moment";

fn lock_timeout(what: &str) -> ApiError {
    ApiError::Other(format!(
        "another servicenow process is changing {what}; {RETRY_HINT}"
    ))
}

/// Whether `error` is a lock timeout from this module.
pub fn is_lock_timeout(error: &ApiError) -> bool {
    matches!(error, ApiError::Other(message) if message.contains(RETRY_HINT))
}

fn lock_path() -> Result<PathBuf, ApiError> {
    config_dir()
        .map(|dir| dir.join(LOCK_FILE))
        .ok_or_else(|| ApiError::Other("no configuration directory is available".into()))
}

/// Polls `attempt` with a growing pause until it takes the lock or `wait`
/// passes.
fn poll_lock(
    wait: Duration,
    what: &str,
    mut attempt: impl FnMut() -> Result<(), TryLockError>,
) -> Result<(), ApiError> {
    let deadline = Instant::now() + wait;
    let mut pause = Duration::from_millis(5);
    loop {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(lock_timeout(what));
                }
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(100));
            }
            Err(TryLockError::Error(error)) => {
                return Err(ApiError::Other(format!(
                    "failed to lock the configuration: {error}"
                )));
            }
        }
    }
}

/// Proof that the process holds `config.lock` exclusively. The lock is not
/// re-entrant: a second handle in the same process waits on the first, so
/// only top-level entry points take it and every writer takes a reference.
#[derive(Debug)]
pub struct ConfigLock {
    _file: File,
}

impl ConfigLock {
    pub fn acquire() -> Result<Self, ApiError> {
        Self::acquire_within(LOCK_WAIT)
    }

    pub fn acquire_within(wait: Duration) -> Result<Self, ApiError> {
        crate::hooks::pause("config-lock-wait")?;
        let path = lock_path()?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|error| {
            ApiError::Other(format!("failed to create {}: {error}", parent.display()))
        })?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|error| {
                ApiError::Other(format!("failed to open {}: {error}", path.display()))
            })?;
        poll_lock(wait, "the configuration", || file.try_lock())?;
        Ok(Self { _file: file })
    }
}

/// A shared hold on `config.lock`, or none where no writer can exist.
#[derive(Debug)]
pub struct SharedLock {
    _file: Option<File>,
}

/// Takes the shared lock a paired read of `config.toml` and `enrollment.toml`
/// needs. A missing configuration directory is never created: with none,
/// nothing is locked. A directory that cannot hold the lock file (read only)
/// is read unlocked, since every writer must create that file first.
pub fn shared_lock() -> Result<SharedLock, ApiError> {
    let path = lock_path()?;
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(SharedLock { _file: None });
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .or_else(|_| File::open(&path));
    let Ok(file) = file else {
        return Ok(SharedLock { _file: None });
    };
    crate::hooks::pause("config-lock-wait")?;
    poll_lock(LOCK_WAIT, "the configuration", || file.try_lock_shared())?;
    Ok(SharedLock { _file: Some(file) })
}

/// Takes `<dir>/cache.lock` for a cache rewrite, waiting up to `LOCK_WAIT`.
pub fn cache_lock(dir: &Path) -> Result<File, ApiError> {
    std::fs::create_dir_all(dir)
        .map_err(|error| ApiError::Other(format!("failed to create {}: {error}", dir.display())))?;
    let path = dir.join("cache.lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|error| ApiError::Other(format!("failed to open {}: {error}", path.display())))?;
    poll_lock(LOCK_WAIT, "the metadata cache", || file.try_lock())?;
    Ok(file)
}

/// Replaces `path` with `bytes` through the crate's durable write, under the
/// configuration lock `_lock`. Every writer of these files holds that lock,
/// so a staged copy seen here belongs to an interrupted earlier write and is
/// removed whatever its age: it may hold a plaintext secret.
pub fn persist(path: &Path, bytes: &[u8], _lock: &ConfigLock) -> Result<Commit, ApiError> {
    if let Ok(copies) = dpapi_store::durable::staged_copies(path) {
        for copy in copies {
            let _ = std::fs::remove_file(copy);
        }
    }
    let key = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    write_keyed(&key, path, bytes)
}

/// The durable write every tool-owned file goes through. `key` names the file
/// for the write-fault hook.
pub fn write_keyed(key: &str, path: &Path, bytes: &[u8]) -> Result<Commit, ApiError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| {
        ApiError::Other(format!("failed to create {}: {error}", parent.display()))
    })?;
    // A failure to clear old staged copies never blocks the write itself.
    let _ = dpapi_store::durable::remove_stale_staged(path);
    if let Some(commit) = crate::hooks::write_fault(key, path, bytes)? {
        return Ok(commit);
    }
    dpapi_store::durable::write_atomic(path, bytes)
        .map_err(|error| ApiError::Other(format!("failed to write {}: {error}", path.display())))
}
