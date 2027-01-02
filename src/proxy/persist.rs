//! Proxy's persistence helpers: a line-based set file (`PersistedSet`) and
//! a JSON settings-override file (`OverrideStore`). Each module keeps its own
//! copy — no shared helpers.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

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
    /// Why the file could not be read. Saving over it would lose what it holds.
    unreadable: Option<String>,
}

impl<T: Entry + Clone> PersistedSet<T> {
    pub fn load(path: PathBuf, header: &'static str, normalize: impl FnOnce(&mut Vec<T>)) -> Self {
        let (text, unreadable) = match read_file(&path) {
            Ok(text) => (text.unwrap_or_default(), None),
            Err(e) => {
                tracing::error!("{e}; it is ignored and will not be overwritten");
                (String::new(), Some(e))
            }
        };
        let mut entries: Vec<T> = parse_lines(&text);
        normalize(&mut entries);
        Self { entries: RwLock::new(entries), path, header, unreadable }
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
        if let Some(e) = &self.unreadable {
            return Err(Error::Config(format!("not saved: {e}")));
        }
        let body = format!(
            "{}\n{}\n",
            self.header,
            entries.iter().map(Entry::format).collect::<Vec<_>>().join("\n")
        );
        replace_file(&self.path, &body).map_err(Error::Config)
    }
}

/// `None` when there is no file yet. Anything else that stops it from being read
/// is an error, so a damaged file is not mistaken for an empty one.
fn read_file(path: &Path) -> std::result::Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

/// Written beside the real file and renamed over it, so a crash or a full disk
/// can't lose what was saved before.
fn replace_file(path: &Path, body: &str) -> std::result::Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    // A link keeps pointing at the file it points at now.
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let mut tmp = path.clone().into_os_string();
    tmp.push(".tmp");
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        if let Ok(old) = std::fs::metadata(&path) {
            file.set_permissions(old.permissions())?;
        }
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)
    };
    let written = write().or_else(|e| {
        let _ = std::fs::remove_file(&tmp);
        if only_writable_in_place(&e) { std::fs::write(&path, body) } else { Err(e) }
    });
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

/// Held from reading a settings file to writing it back: several settings groups
/// share one file.
static SAVING: Mutex<()> = Mutex::new(());

pub struct OverrideStore<T> {
    path: PathBuf,
    _overrides: std::marker::PhantomData<fn() -> T>,
}

impl<T: Default + Serialize + DeserializeOwned> OverrideStore<T> {
    pub fn new(path: PathBuf) -> Self {
        Self { path, _overrides: std::marker::PhantomData }
    }

    pub fn load(&self) -> T {
        match self.read() {
            Ok((_, overrides)) => overrides,
            Err(e) => {
                tracing::error!("{e}; using the defaults, and the file will not be overwritten");
                T::default()
            }
        }
    }

    /// Write these keys into the file, leaving every other key it holds alone.
    /// Several settings groups share one file, each writing only what it owns.
    pub fn save(&self, overrides: &T) -> std::result::Result<(), String> {
        let _saving = SAVING.lock().expect("settings file lock");
        let (mut merged, _) = self.read()?;
        let next = serde_json::to_value(overrides).map_err(|e| e.to_string())?;
        merge(&mut merged, next);
        self.write(&merged)
    }

    /// Fill in `default` for the keys the file does not have yet, so a fresh
    /// install starts with a full, editable settings file. Values already in the
    /// file win.
    pub fn ensure(&self, default: &T) {
        let _saving = SAVING.lock().expect("settings file lock");
        let Ok((existing, _)) = self.read() else { return };
        let Ok(mut merged) = serde_json::to_value(default) else { return };
        merge(&mut merged, existing);
        let _ = self.write(&merged);
    }

    /// The file as raw JSON, and the keys this group owns. A missing or empty file
    /// is `Null`.
    fn read(&self) -> std::result::Result<(serde_json::Value, T), String> {
        let Some(text) = read_file(&self.path)?.filter(|t| !t.trim().is_empty()) else {
            return Ok((serde_json::Value::Null, T::default()));
        };
        let parse = || Ok((serde_json::from_str(&text)?, serde_json::from_str(&text)?));
        parse().map_err(|e: serde_json::Error| {
            format!("damaged file {}: {e}", self.path.display())
        })
    }

    fn write(&self, value: &serde_json::Value) -> std::result::Result<(), String> {
        // No path means no settings file — an in-memory policy, nothing to do.
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        let body = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
        replace_file(&self.path, &body)
    }
}

/// Copy `next`'s keys over `base`. Only objects merge; anything else replaces.
fn merge(base: &mut serde_json::Value, next: serde_json::Value) {
    match (base.as_object_mut(), next) {
        (Some(base), serde_json::Value::Object(next)) => base.extend(next),
        (_, serde_json::Value::Null) => {}
        (_, next) => *base = next,
    }
}

fn parse_lines<T: Entry>(text: &str) -> Vec<T> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(T::parse)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    struct Kv(String, u32);

    impl Entry for Kv {
        fn parse(line: &str) -> Option<Self> {
            let (k, v) = line.split_once('=')?;
            Some(Kv(k.trim().to_string(), v.trim().parse().ok()?))
        }

        fn format(&self) -> String {
            format!("{}={}", self.0, self.1)
        }
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("proxy-persist-test-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("set.conf")
    }

    fn load(path: std::path::PathBuf) -> PersistedSet<Kv> {
        PersistedSet::load(path, "# test set", |_| {})
    }

    #[test]
    fn roundtrips_through_the_file_and_applies_normalize_on_load() {
        let path = temp_path("roundtrip");
        let set = load(path.clone());
        assert!(set.read(<[Kv]>::is_empty), "absent file is an empty set");

        set.mutate(|v| {
            v.push(Kv("b".into(), 2));
            v.push(Kv("a".into(), 1));
            ((), true)
        })
        .unwrap();

        let reloaded = PersistedSet::<Kv>::load(path, "# test set", |v| {
            v.sort_by(|x, y| x.0.cmp(&y.0));
        });
        assert_eq!(reloaded.snapshot(), vec![Kv("a".into(), 1), Kv("b".into(), 2)]);
    }

    #[test]
    fn comments_blanks_and_malformed_lines_drop_not_fatal() {
        let path = temp_path("tolerant");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "# header comment\n\na=1\nbogus line without equals\nb=2  # trailing comment\nc=not-a-number\n",
        )
        .unwrap();
        let set = load(path);
        assert_eq!(
            set.snapshot(),
            vec![Kv("a".into(), 1), Kv("b".into(), 2)],
            "malformed lines mean stale, not fatal"
        );
    }

    #[test]
    fn a_failed_write_leaves_the_served_set_untouched() {
        let dir = std::env::temp_dir().join("proxy-persist-test-rollback");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, "file, not dir").unwrap();

        let set = load(blocker.join("set.conf"));
        let err = set
            .mutate(|v| {
                v.push(Kv("a".into(), 1));
                ((), true)
            })
            .unwrap_err();
        assert!(err.to_string().contains("not-a-dir"), "err: {err}");
        assert!(set.read(<[Kv]>::is_empty), "a rejected change must not be served");
    }

    #[test]
    fn a_file_in_a_closed_folder_can_still_be_saved() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("closed");
        let dir = path.parent().unwrap();
        replace_file(&path, "one").unwrap();
        let set = |mode| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        set(0o555);
        let saved = replace_file(&path, "two");
        set(0o755);
        saved.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
    }

    #[test]
    fn a_save_replaces_the_file_whole_and_leaves_no_copy() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("replace");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "a=1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        // Still readable afterwards, so the old file was not written into.
        let before = std::fs::File::open(&path).unwrap();

        load(path.clone()).mutate(|v| (v.push(Kv("b".into(), 2)), true)).unwrap();

        assert_eq!(std::io::read_to_string(before).unwrap(), "a=1\n");
        assert_eq!(load(path.clone()).snapshot().len(), 2);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_damaged_list_is_not_overwritten() {
        let path = temp_path("damaged");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"a=1\n\xff\xfe").unwrap();
        let set = load(path.clone());
        let err = set.mutate(|v| (v.push(Kv("b".into(), 2)), true)).unwrap_err();
        assert!(err.to_string().contains("not saved"), "err: {err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"a=1\n\xff\xfe");
    }

    #[test]
    fn unchanged_mutations_write_nothing() {
        let path = temp_path("nochange");
        let set = load(path.clone());
        let looked = set.mutate(|v| (v.len(), false)).unwrap();
        assert_eq!(looked, 0);
        assert!(!path.exists(), "no change, no file");
    }

    #[derive(Default, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
    struct Knobs {
        speed: Option<u32>,
    }

    #[test]
    fn override_store_treats_absent_or_corrupt_as_no_overrides() {
        let dir = std::env::temp_dir().join("proxy-persist-test-overrides");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("knobs.json");
        let store: OverrideStore<Knobs> = OverrideStore::new(path.clone());

        assert_eq!(store.load(), Knobs::default(), "absent file = no overrides");
        store.save(&Knobs { speed: Some(9) }).unwrap();
        assert_eq!(store.load(), Knobs { speed: Some(9) });

        for damaged in ["{ not json", r#"{"speed": "fast"}"#] {
            std::fs::write(&path, damaged).unwrap();
            assert_eq!(store.load(), Knobs::default(), "corrupt file = no overrides, not a crash");
            store.ensure(&Knobs { speed: Some(1) });
            assert!(store.save(&Knobs { speed: Some(2) }).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged, "left for its owner to fix");
        }
    }

    #[derive(Default, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
    struct OtherKnobs {
        colour: Option<String>,
    }

    #[test]
    fn two_settings_groups_share_one_file_without_wiping_each_other() {
        let dir = std::env::temp_dir().join("proxy-persist-test-shared");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        let speed: OverrideStore<Knobs> = OverrideStore::new(path.clone());
        let colour: OverrideStore<OtherKnobs> = OverrideStore::new(path.clone());

        speed.ensure(&Knobs { speed: Some(1) });
        colour.ensure(&OtherKnobs { colour: Some("red".into()) });
        speed.save(&Knobs { speed: Some(9) }).unwrap();

        assert_eq!(speed.load().speed, Some(9));
        assert_eq!(colour.load().colour, Some("red".into()), "the other group survived");

        colour.save(&OtherKnobs { colour: Some("blue".into()) }).unwrap();
        assert_eq!(speed.load().speed, Some(9), "still there after the other group wrote");

        speed.ensure(&Knobs { speed: Some(1) });
        assert_eq!(speed.load().speed, Some(9), "ensure never overwrites a saved value");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
