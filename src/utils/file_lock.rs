use fs2::FileExt;
use std::{
    fs::File,
    io::{self},
    path::Path,
};

pub struct FileLock {
    file: File,
}

impl FileLock {
    #[allow(dead_code)]
    pub fn lock<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;

        file.lock_exclusive()?;

        Ok(FileLock { file })
    }

    pub fn try_lock<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;

        file.try_lock_exclusive()?;

        Ok(FileLock { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_lock_path() -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "slowkey-lock-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn try_lock_is_exclusive_until_dropped() {
        let path = temp_lock_path();
        let first = FileLock::try_lock(&path).expect("first lock");
        assert!(FileLock::try_lock(&path).is_err());
        drop(first);
        FileLock::try_lock(&path).expect("lock after drop");
        let _ = std::fs::remove_file(path);
    }
}
