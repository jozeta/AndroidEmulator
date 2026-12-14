//! Single-instance guard: an exclusive lock on a file in the data folder.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

const LOCK_FILE: &str = "instance.lock";

/// Held while this app instance runs; the lock is released when dropped
/// (or when the process ends, also after a crash).
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

/// Takes the instance lock in `root` (created if missing). `Ok(None)` means
/// another instance holds it.
pub fn acquire_instance_lock(root: &Path) -> io::Result<Option<InstanceLock>> {
    std::fs::create_dir_all(root)?;
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(root.join(LOCK_FILE))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(InstanceLock { _file: file })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_is_refused_until_the_first_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("new-root");
        let first = acquire_instance_lock(&root).unwrap();
        assert!(first.is_some());
        assert!(acquire_instance_lock(&root).unwrap().is_none());
        drop(first);
        assert!(acquire_instance_lock(&root).unwrap().is_some());
    }
}
