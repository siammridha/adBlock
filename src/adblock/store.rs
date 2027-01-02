//! Storage for downloaded filter list text: on disk in production, in memory
//! for tests.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use crate::adblock::error::{Error, Result};

use super::disk::write_whole;
use super::CUSTOM_LIST;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListId(String);

impl ListId {
    pub fn of(name: &str) -> Self {
        Self(name.to_lowercase())
    }

    pub fn raw(key: &str) -> Self {
        Self(key.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Display for ListId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub struct StoredList {
    pub id: ListId,
    pub origin: String,
    pub text: String,
}

pub trait ListStore: Send + Sync {
    fn load(&self) -> Vec<StoredList>;
    fn persist(&self, id: &ListId, text: &str) -> Result<()>;
    fn remove(&self, id: &ListId);
    fn age(&self, id: &ListId) -> Option<Duration>;
    /// Where the compiled engine built from these lists may be cached, if the
    /// store keeps anything on disk. A store that does not (the in-memory one)
    /// answers `None` and the engine is rebuilt from the rules every time.
    fn engine_cache(&self) -> Option<PathBuf> {
        None
    }
}

pub struct DiskStore {
    dir: PathBuf,
}

impl DiskStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, id: &ListId) -> PathBuf {
        self.dir.join(format!("{id}.txt"))
    }

    /// The user's own rules are written again at every start, so a file that could
    /// not be read in full is moved out of the way of that.
    fn set_aside(&self, path: &std::path::Path) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let kept = path.with_extension(format!("unreadable-{}", now.as_secs()));
        match std::fs::rename(path, &kept) {
            Ok(()) => tracing::warn!(path = %kept.display(), "your own rules could not be read in full; the file is kept here"),
            Err(e) => tracing::warn!(path = %path.display(), error = %e, "keeping the unreadable file"),
        }
    }
}

impl ListStore for DiskStore {
    fn load(&self) -> Vec<StoredList> {
        let mut out = Vec::new();
        let Ok(dir) = std::fs::read_dir(&self.dir) else {
            return out;
        };
        for f in dir.flatten() {
            let path = f.path();
            if path.extension().and_then(|e| e.to_str()) != Some("txt") {
                continue;
            }
            let id = ListId::raw(path.file_stem().and_then(|s| s.to_str()).unwrap_or(""));
            let bytes = std::fs::read(&path);
            let damaged = !bytes.as_ref().is_ok_and(|b| std::str::from_utf8(b).is_ok());
            if damaged && id == ListId::of(CUSTOM_LIST) {
                self.set_aside(&path);
            }
            let text = match bytes {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "skipping list");
                    continue;
                }
            };
            out.push(StoredList {
                id,
                origin: path.display().to_string(),
                text,
            });
        }
        out
    }

    fn persist(&self, id: &ListId, text: &str) -> Result<()> {
        write_whole(&self.path(id), text.as_bytes()).map_err(Error::Config)
    }

    fn remove(&self, id: &ListId) {
        let path = self.path(id);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(path = %path.display(), error = %e, "removing list");
            }
            _ => {}
        }
    }

    fn age(&self, id: &ListId) -> Option<Duration> {
        self.path(id)
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
    }

    // Sits beside the lists it was compiled from. `load` only picks up `.txt`,
    // so this file is never mistaken for a blocklist.
    fn engine_cache(&self) -> Option<PathBuf> {
        Some(self.dir.join("engine.dat"))
    }
}

#[derive(Default)]
pub struct MemoryListStore {
    lists: Mutex<BTreeMap<ListId, String>>,
}

impl MemoryListStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed(&self, key: &str, text: &str) {
        self.lists
            .lock()
            .expect("store lock")
            .insert(ListId::raw(key), text.to_string());
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.lists
            .lock()
            .expect("store lock")
            .get(&ListId::raw(key))
            .cloned()
    }
}

impl ListStore for MemoryListStore {
    fn load(&self) -> Vec<StoredList> {
        self.lists
            .lock()
            .expect("store lock")
            .iter()
            .map(|(id, text)| StoredList {
                id: id.clone(),
                origin: format!("memory:{id}"),
                text: text.clone(),
            })
            .collect()
    }

    fn persist(&self, id: &ListId, text: &str) -> Result<()> {
        self.seed(id.as_str(), text);
        Ok(())
    }

    fn remove(&self, id: &ListId) {
        self.lists.lock().expect("store lock").remove(id);
    }

    fn age(&self, _id: &ListId) -> Option<Duration> {
        None
    }
}
