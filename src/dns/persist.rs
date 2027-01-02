//! Dns's persistence helpers: a line-based set file (`PersistedSet`) and
//! a JSON settings-override file (`OverrideStore`). Each module keeps its own
//! copy — no shared helpers.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::de::DeserializeOwned;
use serde::Serialize;

use super::error::{Error, Result};

pub trait Entry: Sized {
    fn parse(line: &str) -> Option<Self>;
    fn format(&self) -> String;
}

pub struct PersistedSet<T> {
    entries: RwLock<Vec<T>>,
    path: PathBuf,
    header: &'static str,
}

impl<T: Entry + Clone> PersistedSet<T> {
    pub fn load(path: PathBuf, header: &'static str, normalize: impl FnOnce(&mut Vec<T>)) -> Self {
        let mut entries: Vec<T> =
            read_file(&path).map(|t| parse_lines(&path, &t)).unwrap_or_default();
        normalize(&mut entries);
        Self { entries: RwLock::new(entries), path, header }
    }

    pub fn read<R>(&self, f: impl FnOnce(&[T]) -> R) -> R {
        f(&self.entries.read().expect("persisted set lock"))
    }

    pub fn snapshot(&self) -> Vec<T> {
        self.entries.read().expect("persisted set lock").clone()
    }

    pub fn mutate<R>(&self, f: impl FnOnce(&mut Vec<T>) -> (R, bool)) -> Result<R> {
        let mut entries = self.entries.write().expect("persisted set lock");
        let mut next = entries.clone();
        let (out, changed) = f(&mut next);
        if changed {
            self.persist(&next)?;
            *entries = next;
        }
        Ok(out)
    }

    fn persist(&self, entries: &[T]) -> Result<()> {
        let body = format!(
            "{}\n{}\n",
            self.header,
            entries.iter().map(Entry::format).collect::<Vec<_>>().join("\n")
        );
        write_file(&self.path, body.as_bytes()).map_err(Error::Config)
    }
}

pub struct OverrideStore<T> {
    path: PathBuf,
    _overrides: std::marker::PhantomData<fn() -> T>,
}

impl<T: Default + Serialize + DeserializeOwned> OverrideStore<T> {
    pub fn new(path: PathBuf) -> Self {
        Self { path, _overrides: std::marker::PhantomData }
    }

    pub fn load(&self) -> T {
        let Some(text) = read_file(&self.path) else { return T::default() };
        serde_json::from_str(&text).unwrap_or_else(|e| {
            tracing::error!(error = %e, file = %self.path.display(), "damaged dns settings file, using defaults");
            T::default()
        })
    }

    pub fn save(&self, overrides: &T) -> std::result::Result<(), String> {
        let body = serde_json::to_string_pretty(overrides).map_err(|e| e.to_string())?;
        write_file(&self.path, body.as_bytes())
    }

    /// Create the file populated with `default` when it does not exist yet, so a
    /// fresh install starts with a full, editable settings file. An existing file
    /// is left untouched.
    pub fn ensure(&self, default: &T) {
        if !self.path.exists() {
            let _ = self.save(default);
        }
    }

    pub fn reset(&self) -> std::result::Result<(), String> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("removing {}: {e}", self.path.display())),
        }
    }
}

/// A missing file is normal. Any other failure is logged, because the program
/// then goes on as if nothing was saved.
fn read_file(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::error!(error = %e, file = %path.display(), "reading a dns settings file");
            None
        }
    }
}

/// Written beside the real file and renamed over it, so a crash cannot leave half
/// a file.
fn write_file(path: &Path, body: &[u8]) -> std::result::Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let replaced = std::fs::File::create(&tmp)
        .and_then(|mut file| {
            if let Ok(old) = std::fs::metadata(path) {
                file.set_permissions(old.permissions())?;
            }
            file.write_all(body)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    let written = match replaced {
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            if only_writable_in_place(&e) { std::fs::write(path, body) } else { Err(e) }
        }
        Ok(()) => Ok(()),
    };
    written.map_err(|e| format!("writing {}: {e}", path.display()))
}

/// A file mounted on its own, or in a folder that is closed to us, can only be
/// written to, not replaced. After any other failure, such as a full disk, writing
/// to it would lose the old content too.
fn only_writable_in_place(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::ResourceBusy | ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    )
}

fn parse_lines<T: Entry>(path: &Path, text: &str) -> Vec<T> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let entry = T::parse(l);
            if entry.is_none() {
                tracing::error!(line = l, file = %path.display(), "skipping a line that is not valid");
            }
            entry
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_save_replaces_the_file_whole_and_a_damaged_file_reads_as_defaults() {
        let dir = std::env::temp_dir().join("proxy-dns-persist");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("s.json");
        let store: OverrideStore<Vec<u32>> = OverrideStore::new(path.clone());
        store.save(&vec![1]).unwrap();
        let first = std::fs::File::open(&path).unwrap();
        store.save(&vec![2, 3]).unwrap();

        // A reader that had the old file open still sees all of it.
        assert_eq!(serde_json::from_reader::<_, Vec<u32>>(first).unwrap(), vec![1]);
        assert_eq!(store.load(), vec![2, 3]);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary file is left");

        std::fs::write(&path, "[2, 3").unwrap();
        assert!(store.load().is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[2, 3", "the damaged file is kept");
    }
}
