//! Managing the set of filter lists: add, remove, rename, and update rules,
//! kept in sync with the list store.

use std::sync::Arc;

use crate::adblock::error::{Error, Result};

use super::scriptlets::ScriptletLibrary;
use super::store::{ListId, ListStore, StoredList};
use super::{count_rules, unusable_rule, EngineCore, ListEdit, ListEntry, CUSTOM_LIST, CUSTOM_SOURCE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RulesUpdate {
    Append,
    Replace,
}

pub struct ListCuration {
    core: Arc<EngineCore>,
    store: Arc<dyn ListStore>,
}

impl ListCuration {
    pub(super) fn new(core: Arc<EngineCore>, store: Arc<dyn ListStore>) -> Self {
        Self { core, store }
    }

    pub fn lists(&self) -> Vec<ListEntry> {
        self.core.read(|lists| lists.to_vec())
    }

    /// One list by name, or `None` if there is no such list. Adblock owns the
    /// collection, so looking a list up in it is Adblock's job.
    pub fn list(&self, name: &str) -> Option<ListEntry> {
        self.core.read(|lists| lists.iter().find(|l| l.name == name).cloned())
    }

    pub fn stale_url_lists(&self, max_age: std::time::Duration) -> Vec<(String, String)> {
        self.core.read(|lists| {
            lists
                .iter()
                .filter(|l| l.source.starts_with("http://") || l.source.starts_with("https://"))
                .filter(|l| {
                    self.store
                        .age(&ListId::of(&l.name))
                        .is_none_or(|age| age > max_age)
                })
                .map(|l| (l.name.clone(), l.source.clone()))
                .collect()
        })
    }

    pub fn add_list(&self, name: &str, source: &str, text: String) -> Result<ListEntry> {
        self.put_list(self.core.edit(), name, source, text, &[])
    }

    /// Put a list in, in place of the one of that name and of the ones named in
    /// `replaces`. Compiled and saved before anything old is given up, so a list
    /// that cannot be either changes nothing.
    fn put_list(
        &self,
        mut edit: ListEdit<'_>,
        name: &str,
        source: &str,
        text: String,
        replaces: &[String],
    ) -> Result<ListEntry> {
        let name = sanitize_name(name);
        if name.is_empty() {
            return Err(Error::Config("blocklist name is empty".into()));
        }
        for (i, line) in text.lines().enumerate() {
            if let Some(why) = unusable_rule(line) {
                return Err(Error::Config(format!("line {} is {why}", i + 1)));
            }
        }
        let id = ListId::of(&name);
        let same = |l: &ListEntry| ListId::of(&l.name) == id;
        // Re-adding a list (a refresh, an auto-update) must not silently switch
        // a disabled list back on.
        let old = edit.lists.iter().find(|l| same(l) || replaces.contains(&l.name));
        let enabled = old.is_none_or(|l| l.enabled);
        let entry = ListEntry {
            name,
            source: source.to_string(),
            rules: count_rules(&text),
            enabled,
            text: text.into(),
        };
        edit.lists.retain(|l| !same(l) && !replaces.contains(&l.name));
        edit.lists.push(entry.clone());
        let compiled = edit.compile();

        self.store.persist(&id, &stored_text(source, enabled, &entry.text))?;
        for old in replaces.iter().map(|name| ListId::of(name)).filter(|old| *old != id) {
            self.store.remove(&old);
        }
        edit.finish(compiled);
        tracing::info!(name = %entry.name, %source, rules = entry.rules, "blocklist added, engine rebuilt");
        Ok(entry)
    }

    pub fn apply_rules(&self, name: Option<&str>, rules: &str, update: RulesUpdate) -> Result<ListEntry> {
        let name = match name {
            Some(n) if !n.trim().is_empty() => n,
            _ => CUSTOM_LIST,
        };
        let source = if name == CUSTOM_LIST { CUSTOM_SOURCE } else { "web ui" };
        match update {
            RulesUpdate::Replace => self.add_list(name, source, rules.to_string()),
            RulesUpdate::Append => self.append_rules(name, source, rules),
        }
    }

    pub fn append_rules(&self, name: &str, source: &str, rules: &str) -> Result<ListEntry> {
        let edit = self.core.edit();
        let id = ListId::of(&sanitize_name(name));
        let text = match edit.lists.iter().find(|l| ListId::of(&l.name) == id) {
            Some(l) => format!("{}\n{rules}", l.text),
            None => rules.to_string(),
        };
        self.put_list(edit, name, source, text, &[])
    }

    /// Switch one list off (its rules leave the engine) or back on. `false`
    /// when there is no such list.
    pub fn set_list_enabled(&self, name: &str, enabled: bool) -> Result<bool> {
        let mut edit = self.core.edit();
        let Some(list) = edit.lists.iter_mut().find(|l| l.name == name) else {
            return Ok(false);
        };
        list.enabled = enabled;
        let stored = stored_text(&list.source, enabled, &list.text);
        let compiled = edit.compile();
        self.store.persist(&ListId::of(name), &stored)?;
        edit.finish(compiled);
        tracing::info!(%name, enabled, "blocklist switched, engine rebuilt");
        Ok(true)
    }

    pub fn remove_list(&self, name: &str) -> Result<bool> {
        let mut edit = self.core.edit();
        let before = edit.lists.len();
        edit.lists.retain(|l| l.name != name);
        if edit.lists.len() == before {
            return Ok(false);
        }
        let compiled = edit.compile();
        self.store.remove(&ListId::of(name));
        edit.finish(compiled);
        Ok(true)
    }

    pub fn install_downloaded(
        &self,
        given_url: &str,
        url: &str,
        text: String,
    ) -> Result<ListEntry> {
        if text.trim_start().starts_with('<') {
            return Err(Error::Config(format!(
                "{url} returned an HTML page, not a filter list — use the raw file URL"
            )));
        }
        if count_rules(&text) == 0 {
            return Err(Error::Config(format!(
                "no rules found in list fetched from {url}"
            )));
        }
        let mut name = list_title(&text).unwrap_or_else(|| name_from_url(url));
        if is_custom(&name) {
            name.push_str("-list");
        }
        let edit = self.core.edit();
        let (same_source, others): (Vec<&ListEntry>, Vec<&ListEntry>) =
            edit.lists.iter().partition(|l| l.source == url || l.source == given_url);
        // The name comes from the downloaded text, so a list could otherwise take
        // the place of any other.
        let id = ListId::of(&sanitize_name(&name));
        if let Some(other) = others.iter().find(|l| ListId::of(&l.name) == id) {
            return Err(Error::Config(format!(
                "there is already a list called {} from {} — remove it first",
                other.name, other.source
            )));
        }
        let stale: Vec<String> = same_source.iter().map(|l| l.name.clone()).collect();
        self.put_list(edit, &name, url, text, &stale)
    }

    pub fn scriptlets(&self) -> &ScriptletLibrary {
        &self.core.scriptlets
    }

    /// Replace the scriptlet resource file with a freshly made one.
    pub fn install_scriptlet_resources(&self, file: &[u8]) -> Result<usize> {
        let edit = self.core.edit();
        let count = self.core.scriptlets.install(file)?;
        let compiled = edit.compile();
        edit.finish(compiled);
        tracing::info!(count, "scriptlet resources replaced, engine rebuilt");
        Ok(count)
    }
}

/// The user's own rules were once kept under this name too.
const OLD_CUSTOM_LIST: &str = "custom-web";

/// Whether a list of this name would be stored as the user's own rules, which a
/// downloaded list must not replace.
fn is_custom(name: &str) -> bool {
    let id = ListId::of(&sanitize_name(name));
    id == ListId::of(CUSTOM_LIST) || id == ListId::of(OLD_CUSTOM_LIST)
}

pub(super) struct Reconciled {
    pub(super) custom_lines: Vec<String>,
    pub(super) custom_enabled: bool,
    pub(super) remove: Vec<ListId>,
}

pub(super) fn reconcile(lists: &mut Vec<ListEntry>, stored: Vec<StoredList>) -> Reconciled {
    let mut custom_lines = Vec::new();
    let mut custom_enabled = true;
    let mut remove = Vec::new();
    let mut loaded_ids: std::collections::HashMap<String, ListId> =
        std::collections::HashMap::new();

    for s in stored {
        if is_custom(s.id.as_str()) {
            let (_, enabled, text) = split_header(&s.text);
            custom_enabled &= enabled;
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() {
                    custom_lines.push(t.to_string());
                }
            }
            if s.id == ListId::of(OLD_CUSTOM_LIST) {
                remove.push(s.id);
            }
            continue;
        }
        let entry = entry_from_text(s.id.as_str(), &s.origin, &s.text);
        if let Some(prev) = lists.iter().position(|l| l.name == entry.name) {
            if s.id == ListId::of(&entry.name) {
                if let Some(old_id) = loaded_ids.get(&entry.name) {
                    remove.push(old_id.clone());
                }
                loaded_ids.insert(entry.name.clone(), s.id);
                lists[prev] = entry;
            } else {
                remove.push(s.id);
            }
            continue;
        }
        loaded_ids.insert(entry.name.clone(), s.id);
        lists.push(entry);
    }

    Reconciled {
        custom_lines,
        custom_enabled,
        remove,
    }
}

/// The `! disabled` line right under the source header marks a list that is
/// stored but kept out of the engine.
const DISABLED_MARK: &str = "! disabled\n";

/// A list as it is stored: a header saying where it came from and whether it is
/// switched off, then its text.
pub(super) fn stored_text(source: &str, enabled: bool, text: &str) -> String {
    let off = if enabled { "" } else { DISABLED_MARK };
    format!("! source: {source}\n{off}{text}")
}

/// The source, whether the list is on, and the text, as `stored_text` put them
/// together.
fn split_header(stored: &str) -> (Option<&str>, bool, &str) {
    let (source, text) = match stored.strip_prefix("! source: ") {
        Some(rest) => {
            let (source, text) = rest.split_once('\n').unwrap_or((rest, ""));
            (Some(source), text)
        }
        None => (None, stored),
    };
    match text.strip_prefix(DISABLED_MARK) {
        Some(text) => (source, false, text),
        None => (source, true, text),
    }
}

fn entry_from_text(fallback_name: &str, fallback_source: &str, stored: &str) -> ListEntry {
    let (source, enabled, text) = split_header(stored);
    let name = list_title(text)
        .map(|t| sanitize_name(&t))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| fallback_name.to_string());
    ListEntry {
        name,
        rules: count_rules(text),
        source: source.unwrap_or(fallback_source).to_string(),
        enabled,
        text: text.into(),
    }
}

fn list_title(text: &str) -> Option<String> {
    text.lines()
        .take(30)
        .filter(|l| l.starts_with('!') || l.starts_with('#'))
        .find_map(|l| {
            let rest = l.trim_start_matches(['!', '#']).trim_start();
            rest.strip_prefix("Title:").or_else(|| rest.strip_prefix("title:"))
        })
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty() && !is_custom(t))
}

fn sanitize_name(name: &str) -> String {
    let name = name.trim().trim_end_matches(".txt");
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub(crate) fn normalize_list_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://github.com/") {
        let parts: Vec<&str> = rest.splitn(4, '/').collect();
        if parts.len() == 4 && parts[2] == "blob" {
            return format!(
                "https://raw.githubusercontent.com/{}/{}/{}",
                parts[0], parts[1], parts[3]
            );
        }
    }
    url.to_string()
}

fn name_from_url(url: &str) -> String {
    url.rsplit('/')
        .find(|s| !s.is_empty() && !s.contains(':'))
        .unwrap_or("list")
        .trim_end_matches(".txt")
        .to_string()
}
