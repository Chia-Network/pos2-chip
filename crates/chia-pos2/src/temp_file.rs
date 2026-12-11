use std::fs::{File, OpenOptions, remove_file};
use std::io::{ErrorKind, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TempPath(PathBuf);

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = remove_file(&self.0);
    }
}

pub struct TempFile {
    // Fields drop in order. Close the file before removing its path on Windows.
    pub file: File,
    path: TempPath,
}

impl TempFile {
    pub fn new() -> Result<Self> {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        loop {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("chia-pos2-{pid}-{id}.gplot"));
            match options.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        file,
                        path: TempPath(path),
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path.0
    }
}
