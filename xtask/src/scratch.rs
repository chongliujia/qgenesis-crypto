//! Exclusive temporary directories for public, disposable host-tool data.

use crate::Result;
use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new() -> Result<Self> {
        let parent = env::temp_dir().canonicalize()?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..128 {
            // A fresh name for concurrent callers. Exclusivity comes from mkdir.
            let i = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("qgenesis-xtask-{}-{i}", process::id()));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("cannot reserve a fresh temporary directory".into())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("temporary directory cleanup failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_and_removed() -> Result<()> {
        let first = Scratch::new()?;
        fs::write(first.path().join("keep"), b"public")?;
        let path = {
            let second = Scratch::new()?;
            assert_ne!(first.path(), second.path());
            assert!(fs::read_dir(second.path())?.next().is_none());
            fs::write(second.path().join("discard"), [])?;
            second.path().to_owned()
        };
        assert!(!path.try_exists()?);
        assert_eq!(fs::read(first.path().join("keep"))?, b"public");
        Ok(())
    }
}
