//! The compiled engine: built from the lists, kept on disk so the next start is
//! quick, and swapped in whole when a list changes.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use adblock::lists::{FilterSet, ParseOptions};
use adblock::resources::{PermissionMask, Resource};
use adblock::Engine;

use super::rules::{custom_generic_selectors, usable_rules, ListEntry, RuleOrigins};
use super::scriptlets::{self, ScriptletLibrary};

pub(super) struct EngineCore {
    pub(super) enabled: bool,
    pub(super) rules: RwLock<Arc<Rules>>,
    pub(super) lists: Mutex<Vec<ListEntry>>,
    /// Held for a whole edit, so edits happen one after the other. Nothing that
    /// answers a request takes it.
    pub(super) editing: Mutex<()>,
    pub(super) scriptlets: ScriptletLibrary,
    pub(super) engine_cache: Option<Arc<EngineCache>>,
}

/// The rules in use, with what has to be known about them while browsing. Made
/// once per change of the lists and swapped in whole.
pub(super) struct Rules {
    pub(super) engine: Arc<Engine>,
    pub(super) origins: RuleOrigins,
    /// The user's own `##selector` rules that name no site.
    pub(super) custom_generic: Vec<String>,
}

impl EngineCore {
    pub(super) fn rules(&self) -> Arc<Rules> {
        self.rules.read().expect("rules lock").clone()
    }

    pub(super) fn edit(&self) -> ListEdit<'_> {
        let turn = self.editing.lock().expect("list edit lock");
        let lists = self.read(<[ListEntry]>::to_vec);
        ListEdit { core: self, _turn: turn, lists }
    }

    pub(super) fn read<R>(&self, f: impl FnOnce(&[ListEntry]) -> R) -> R {
        f(&self.lists.lock().expect("lists lock"))
    }
}

/// Rules ready to be put in use, and the key to cache their engine under when it
/// is not in the cache yet.
pub(super) struct Compiled {
    pub(super) rules: Rules,
    pub(super) unsaved: Option<u64>,
}

pub(super) fn compile(lists: &[ListEntry], scriptlets: &ScriptletLibrary, cache: Option<&EngineCache>) -> Compiled {
    let (engine, unsaved) =
        build_engine(lists, &scriptlets.resources(), cache.map(|c| c.path.as_path()));
    Compiled {
        rules: Rules {
            engine: Arc::new(engine),
            origins: RuleOrigins::new(lists),
            custom_generic: custom_generic_selectors(lists),
        },
        unsaved,
    }
}

/// One change of the lists. Made on a copy, so requests are answered with the old
/// rules until `finish`, and dropping it changes nothing.
pub(super) struct ListEdit<'a> {
    pub(super) core: &'a EngineCore,
    pub(super) _turn: std::sync::MutexGuard<'a, ()>,
    pub(super) lists: Vec<ListEntry>,
}

impl ListEdit<'_> {
    pub(super) fn compile(&self) -> Compiled {
        compile(&self.lists, &self.core.scriptlets, self.core.engine_cache.as_deref())
    }

    pub(super) fn finish(self, compiled: Compiled) {
        let engine = compiled.rules.engine.clone();
        *self.core.rules.write().expect("rules lock") = Arc::new(compiled.rules);
        *self.core.lists.lock().expect("lists lock") = self.lists;
        if let Some(cache) = &self.core.engine_cache {
            cache.save_in_background(compiled.unsaved, engine);
        }
    }
}

/// Bump when what goes into the engine changes in a way the rules themselves do
/// not show — the parse options, the debug/optimize flags, or an upgrade of the
/// `adblock` dependency. Every cached engine written under an older number is
/// then ignored and rebuilt.
pub(super) const ENGINE_CACHE_FORMAT: u32 = 3;

/// The enabled lists in a fixed order, so the same rules always give the same
/// engine and the same cache key however the store handed them over. The disk
/// store lists a directory, and that order is not stable — writing the cache
/// file into it is enough to change it — so an order taken as given would miss
/// the cache on every start and rewrite it every time.
pub(super) fn enabled_in_order(lists: &[ListEntry]) -> Vec<&ListEntry> {
    let mut out: Vec<&ListEntry> = lists.iter().filter(|l| l.enabled).collect();
    // Names are unique once reconciled; the text breaks a tie so the order is
    // total either way.
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.text.cmp(&b.text)));
    out
}

/// Compiling the lists costs seconds; reading back the compiled form costs
/// milliseconds. The key covers every rule that went in, so any edit to a list —
/// its text, its name, where it came from, or its enabled flag — misses the cache and the engine is
/// built from the rules again.
pub(super) fn engine_key(lists: &[ListEntry]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ENGINE_CACHE_FORMAT.hash(&mut h);
    for l in enabled_in_order(lists) {
        l.name.hash(&mut h);
        l.text.hash(&mut h);
        l.trusted().hash(&mut h);
    }
    h.finish()
}

/// The engine, and the key to cache it under when it had to be built from the
/// rules. `None` means it came out of the cache and is already on disk.
pub(super) fn build_engine(
    lists: &[ListEntry],
    resources: &[Resource],
    cache: Option<&Path>,
) -> (Engine, Option<u64>) {
    let key = engine_key(lists);
    if let Some(path) = cache {
        if let Some(mut engine) = load_cached_engine(path, key) {
            if !resources.is_empty() {
                engine.use_resources(resources.iter().cloned());
            }
            tracing::info!(path = %path.display(), "engine loaded from cache");
            return (engine, None);
        }
    }

    let mut filter_set = FilterSet::new(true);
    for l in enabled_in_order(lists) {
        let permissions = if l.trusted() { scriptlets::TRUSTED } else { PermissionMask::default() };
        filter_set.add_filter_list(usable_rules(l), ParseOptions { permissions, ..Default::default() });
    }
    // Not optimized: the rules are kept as written rather than combined, so a
    // matched rule can be reported as it was typed.
    let mut engine = Engine::new_with_filter_set_no_optimize(filter_set);
    if !resources.is_empty() {
        engine.use_resources(resources.iter().cloned());
    }
    (engine, cache.map(|_| key))
}

/// `None` whenever the cache cannot be used — missing, truncated, written for a
/// different set of rules, or in a format this build of the `adblock` crate does
/// not read. Every one of those just means building the engine from the rules.
pub(super) fn load_cached_engine(path: &Path, key: u64) -> Option<Engine> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() < 8 || u64::from_le_bytes(bytes[..8].try_into().ok()?) != key {
        return None;
    }
    let mut engine = Engine::default();
    match engine.deserialize(&bytes[8..]) {
        Ok(()) => Some(engine),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = ?e, "ignoring unreadable engine cache");
            None
        }
    }
}

/// Writing the cache takes seconds, and rebuilding the engine also happens when
/// a list is added, removed, or switched over from the admin UI — so the write
/// runs on its own thread and nobody waits for it. The engine is already in use
/// by then; the cache only matters to the next start.
///
/// One write runs at a time and only the newest engine waits its turn: each
/// engine is hundreds of megabytes, and a start that updates several lists
/// rebuilds it several times over.
pub(super) struct EngineCache {
    /// Where the compiled engine is cached, as the list store reports it.
    pub(super) path: std::path::PathBuf,
    pub(super) waiting: Mutex<Option<(u64, Arc<Engine>)>>,
    pub(super) writing: Mutex<()>,
}

impl EngineCache {
    pub(super) fn new(path: std::path::PathBuf) -> Arc<Self> {
        remove_unfinished_writes(&path);
        Arc::new(Self { path, waiting: Mutex::new(None), writing: Mutex::new(()) })
    }

    /// `unsaved` is `build_engine`'s answer: `None` when the engine came from
    /// the cache, which also drops an older engine still waiting to replace it.
    pub(super) fn save_in_background(self: &Arc<Self>, unsaved: Option<u64>, engine: Arc<Engine>) {
        *self.waiting.lock().expect("engine cache lock") = unsaved.map(|key| (key, engine));
        if unsaved.is_none() {
            return;
        }
        let cache = self.clone();
        std::thread::spawn(move || {
            let _turn = cache.writing.lock().expect("engine cache write lock");
            let newest = cache.waiting.lock().expect("engine cache lock").take();
            if let Some((key, engine)) = newest {
                save_cached_engine(&cache.path, key, engine);
            }
        });
    }
}

/// A process killed mid-write leaves its `engine.<key>.tmp` behind, and the next
/// write has another key, so nothing would ever replace it.
pub(super) fn remove_unfinished_writes(path: &Path) {
    let Some(entries) = path.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("engine.") && name.ends_with(".tmp") {
            if let Err(e) = std::fs::remove_file(entry.path()) {
                tracing::warn!(path = %entry.path().display(), error = %e, "removing unfinished engine cache");
            }
        }
    }
}

/// Best effort: a cache that cannot be written costs startup time and nothing
/// else, so a failure is logged and the engine is used as built.
pub(super) fn save_cached_engine(path: &Path, key: u64, engine: Arc<Engine>) {
    // Scriptlet and `$redirect` resources are not part of the serialized form;
    // they are applied to the engine again on the way back in.
    let body = engine.serialize();
    // The write below is the slow part; a replaced engine need not outlive it.
    drop(engine);
    let started = std::time::Instant::now();
    // Write beside the target and rename, so an interrupted write leaves the
    // previous cache in place instead of a half-written one.
    let tmp = path.with_extension(format!("{key:x}.tmp"));
    let written = std::fs::File::create(&tmp)
        .and_then(|mut file| {
            file.write_all(&key.to_le_bytes())?;
            file.write_all(&body)
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    match written {
        Ok(()) => tracing::info!(
            path = %path.display(),
            bytes = size_of_val(&key) + body.len(),
            ms = started.elapsed().as_millis(),
            "engine cached"
        ),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "writing engine cache");
            let _ = std::fs::remove_file(&tmp);
        }
    }
}
