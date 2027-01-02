//! The filter lists as text: what a list is, which of its lines are rules, which
//! rules are too dangerous to use, and which list a rule came from.

use std::sync::Arc;

use super::{BlockAttribution, CUSTOM_LIST, CUSTOM_SOURCE};

#[derive(Clone, Debug)]
pub struct ListEntry {
    pub name: String,
    pub source: String,
    pub rules: usize,
    /// A disabled list stays stored and listed, but none of its rules reach the
    /// engine.
    pub enabled: bool,
    pub(super) text: Arc<str>,
}

/// Where uBlock Origin publishes its own lists. Only its main branch: GitHub also
/// serves, under the same name, what anyone proposes in a pull request.
pub(super) const UBLOCK_ORIGIN: [&str; 5] = [
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/",
    "https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/",
    "https://ublockorigin.github.io/uAssets/",
    "https://ublockorigin.github.io/uAssetsCDN/",
    "https://ublockorigin.pages.dev/",
];

impl ListEntry {
    /// Whether its rules may use the `trusted-*` scriptlets: the user's own rules
    /// and uBlock Origin's lists.
    pub(super) fn trusted(&self) -> bool {
        let source = self.source.as_str();
        let leaves_folder = source.contains("..") || source.to_ascii_lowercase().contains("%2e");
        (self.name == CUSTOM_LIST && source == CUSTOM_SOURCE)
            || (!leaves_folder && UBLOCK_ORIGIN.iter().any(|from| source.starts_with(from)))
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn categories(&self) -> (usize, usize, usize) {
        rule_categories(&self.text)
    }
}

pub(super) fn rule_categories(text: &str) -> (usize, usize, usize) {
    let (mut network, mut cosmetic, mut exception) = (0usize, 0usize, 0usize);
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('!') || l.starts_with('[') {
            continue;
        }
        if l.starts_with("@@") {
            exception += 1;
        } else if l.contains("##") || l.contains("#@#") || l.contains("#?#") {
            cosmetic += 1;
        } else {
            network += 1;
        }
    }
    (network, cosmetic, exception)
}

pub(super) fn rule_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
}

pub(crate) fn count_rules(text: &str) -> usize {
    rule_lines(text).count()
}

/// The longest rule in the lists people use is under 14,000 bytes, and the most
/// deeply nested has 17 open brackets.
pub(super) const MAX_RULE_BYTES: usize = 128 * 1024;
pub(super) const MAX_RULE_DEPTH: usize = 100;

/// Why a rule must not reach the engine, if it must not. The engine reads a
/// selector by calling itself once per bracket, so one nested thousands deep
/// uses up the stack and ends the whole program.
pub(super) fn unusable_rule(line: &str) -> Option<String> {
    if line.len() > MAX_RULE_BYTES {
        return Some(format!("longer than {MAX_RULE_BYTES} bytes"));
    }
    let mut depth = 0usize;
    for b in line.bytes() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth > MAX_RULE_DEPTH {
            return Some(format!("more than {MAX_RULE_DEPTH} brackets inside each other"));
        }
    }
    None
}

/// A list's text without the rules `unusable_rule` names. Adding a list with one is
/// refused; this is for a list that is already on the disk.
pub(super) fn usable_rules(list: &ListEntry) -> String {
    let usable = |line: &&str| unusable_rule(line).is_none();
    if list.text.lines().all(|line| usable(&line)) {
        return list.text.to_string();
    }
    tracing::warn!(list = %list.name, "leaving out rules that are too long or too deeply nested");
    list.text.lines().filter(usable).collect::<Vec<_>>().join("\n")
}

pub(super) fn custom_generic_selectors(lists: &[ListEntry]) -> Vec<String> {
    let Some(custom) = lists.iter().find(|l| l.name == CUSTOM_LIST && l.enabled) else {
        return Vec::new();
    };
    custom
        .text
        .lines()
        .filter(|line| unusable_rule(line).is_none())
        .filter_map(|line| line.trim().strip_prefix("##"))
        .filter(|sel| !sel.is_empty() && !sel.starts_with("+js(") && !sel.starts_with('^'))
        .map(str::to_string)
        .collect()
}

/// Which list each rule came from. Keyed by a hash of the rule, because a copy of
/// every rule would take as much memory as the lists. Two sorted arrays and not a
/// map, which would take more than twice the memory for over a million rules.
pub(super) struct RuleOrigins {
    pub(super) names: Vec<String>,
    /// Sorted, each once.
    pub(super) rules: Box<[u64]>,
    /// The place in `names` of the first list with the rule at the same place in
    /// `rules`.
    pub(super) lists: Box<[u16]>,
}

impl RuleOrigins {
    pub(super) fn new(lists: &[ListEntry]) -> Self {
        let mut names = Vec::new();
        let mut found = Vec::new();
        for l in lists.iter().filter(|l| l.enabled) {
            let at = names.len() as u16;
            names.push(l.name.clone());
            found.extend(rule_lines(&l.text).map(|line| (Self::key(line), at)));
        }
        found.sort_unstable();
        found.dedup_by_key(|(rule, _)| *rule);
        Self {
            names,
            rules: found.iter().map(|(rule, _)| *rule).collect(),
            lists: found.iter().map(|(_, list)| *list).collect(),
        }
    }

    pub(super) fn key(rule: &str) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        rule.hash(&mut h);
        h.finish()
    }

    pub(super) fn list_of(&self, rule: &str) -> Option<String> {
        let at = self.rules.binary_search(&Self::key(rule.trim())).ok()?;
        self.names.get(usize::from(self.lists[at])).cloned()
    }

    /// The `||name^` rule for the host or a domain above it, unless a
    /// `$badfilter` rule cancels it.
    pub(super) fn plain_host_rule(&self, host: &str) -> Option<BlockAttribution> {
        host_and_parents(host).find_map(|name| {
            let rule = format!("||{name}^");
            let list = self.list_of(&rule)?;
            self.list_of(&format!("{rule}$badfilter"))
                .is_none()
                .then_some(BlockAttribution { rule: Some(rule), list: Some(list) })
        })
    }
}

pub(super) fn host_and_parents(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |name| name.split_once('.').map(|(_, parent)| parent))
}

/// Whether the rule is written for this host or a domain above it, as
/// `||tracker.example^` is for `x.tracker.example`.
pub(super) fn names_host(rule: &str, host: &str) -> bool {
    let Some(pattern) = rule.strip_prefix("||") else { return false };
    let end = pattern.find(['^', '/', '|', '$']).unwrap_or(pattern.len());
    host_and_parents(host).any(|name| name.eq_ignore_ascii_case(&pattern[..end]))
}
