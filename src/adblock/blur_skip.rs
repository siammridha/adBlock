//! Picture addresses the server-side blur leaves alone.

use std::path::PathBuf;
use std::sync::RwLock;

const FILE_HEADER: &str = "# Pictures the server-side blur skips. Managed by the admin UI; one per line.\n\
                           # host or host/start-of-path; * stands for any text. A leading ! switches\n\
                           # the entry off.";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct BlurSkip {
    pub url: String,
    pub enabled: bool,
}

pub(super) struct BlurSkipList {
    entries: RwLock<Vec<BlurSkip>>,
    path: PathBuf,
}

impl BlurSkipList {
    pub fn load(path: PathBuf) -> Self {
        let mut entries: Vec<BlurSkip> = Vec::new();
        // A damaged line is dropped on its own; the next save keeps all the others.
        let saved = std::fs::read(&path).unwrap_or_else(|e| {
            if e.kind() != std::io::ErrorKind::NotFound && !path.as_os_str().is_empty() {
                tracing::warn!(path = %path.display(), error = %e, "reading the blur skip list");
            }
            Vec::new()
        });
        for line in String::from_utf8_lossy(&saved).lines() {
            let (url, enabled) = match line.trim().strip_prefix('!') {
                Some(rest) => (rest, false),
                None => (line, true),
            };
            if let Ok(url) = normalize(url) {
                if !entries.iter().any(|e| e.url == url) {
                    entries.push(BlurSkip { url, enabled });
                }
            }
        }
        Self { entries: RwLock::new(entries), path }
    }

    pub fn list(&self) -> Vec<BlurSkip> {
        self.entries.read().expect("blur skip lock").clone()
    }

    pub fn matches(&self, url: &str) -> bool {
        let entries = self.entries.read().expect("blur skip lock");
        if entries.is_empty() {
            return false;
        }
        let (host, path) = split(url);
        entries.iter().filter(|e| e.enabled).any(|e| {
            let (want_host, want_path) = split(&e.url);
            glob(&format!("{want_path}*"), path)
                && std::iter::successors(Some(host.as_str()), |h| h.split_once('.').map(|(_, rest)| rest))
                    .any(|h| glob(&want_host, h))
        })
    }

    /// Apply one raw edit: `{url}` adds, with `delete: true` removes, with
    /// `enabled` switches on or off.
    pub fn edit(&self, body: &[u8]) -> Result<(), String> {
        let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let url = normalize(v.get("url").and_then(serde_json::Value::as_str).ok_or("expected 'url'")?)?;
        let enabled = v.get("enabled").and_then(serde_json::Value::as_bool);

        let mut entries = self.entries.write().expect("blur skip lock");
        let mut next = entries.clone();
        let at = next.iter().position(|e| e.url == url);
        if v.get("delete").and_then(serde_json::Value::as_bool) == Some(true) {
            next.retain(|e| e.url != url);
        } else {
            match (at, enabled) {
                (Some(i), Some(on)) => next[i].enabled = on,
                (None, Some(_)) => return Err(format!("'{url}' is not in the list")),
                (Some(_), None) => {}
                (None, None) => next.push(BlurSkip { url, enabled: true }),
            }
        }
        if *entries != next {
            self.save(&next)?;
            *entries = next;
        }
        Ok(())
    }

    fn save(&self, entries: &[BlurSkip]) -> Result<(), String> {
        let mut text = format!("{FILE_HEADER}\n");
        for e in entries {
            text.push_str(if e.enabled { "" } else { "!" });
            text.push_str(&e.url);
            text.push('\n');
        }
        super::disk::write_whole(&self.path, text.as_bytes())
    }
}

/// A pasted address in the form the list stores: no scheme, port or fragment.
fn normalize(input: &str) -> Result<String, String> {
    let input = input.trim();
    let (host, path) = split(input);
    if host.is_empty() || !host.chars().all(|c| c.is_alphanumeric() || "-_.*".contains(c)) {
        return Err(format!("'{input}' is not a site or picture address"));
    }
    if path.contains(char::is_whitespace) {
        return Err("an address can't contain spaces".into());
    }
    Ok(format!("{host}{}", if path == "/" { "" } else { path }))
}

/// The lower-case host, and the path with its query.
fn split(url: &str) -> (String, &str) {
    let url = url.split('#').next().unwrap_or("");
    let lower = url.to_ascii_lowercase();
    let rest = match lower.starts_with("https://") || lower.starts_with("http://") {
        true => &url[url.find("//").map_or(0, |i| i + 2)..],
        false => url,
    };
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    (authority.split(':').next().unwrap_or("").to_ascii_lowercase(), path)
}

/// Whether `text` fits `pattern`, where `*` stands for any text, even none.
fn glob(pattern: &str, text: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(mut text) = text.strip_prefix(start) else {
        return false;
    };
    let mut parts: Vec<&str> = rest.split('*').collect();
    let end = parts.pop().unwrap_or("");
    for part in parts {
        match text.find(part) {
            Some(i) => text = &text[i + part.len()..],
            None => return false,
        }
    }
    text.ends_with(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_line_does_not_lose_the_others() {
        let path = std::env::temp_dir().join(format!("blur-skip-damaged-{}.conf", std::process::id()));
        std::fs::write(&path, b"a.example\n\xff\xfe\n!b.example\n").unwrap();
        let urls: Vec<String> = BlurSkipList::load(path.clone()).list().into_iter().map(|e| e.url).collect();
        assert_eq!(urls, ["a.example", "b.example"]);
        std::fs::remove_file(path).unwrap();
    }

    fn temp_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("blur-skip-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("blur-skip.conf")
    }

    #[test]
    fn an_entry_matches_by_host_path_start_and_star() {
        for (entry, url, want) in [
            ("example.com", "https://example.com/a.jpg", true),
            ("example.com", "https://img.example.com:8443/a.jpg", true),
            ("example.com", "https://notexample.com/a.jpg", false),
            ("example.com", "https://other.test/?u=example.com/a.jpg", false),
            ("*.example.com", "https://img.example.com/a.jpg", true),
            ("*.example.com", "https://example.com/a.jpg", false),
            ("khms*.google.com", "https://khms3.google.com/kh/v=1018?x=1", true),
            ("khms*.google.com", "https://www.google.com/kh/v=1018", false),
            ("khms*.google.com", "https://khms.evil.test/x.google.com", false),
            ("google.com/maps", "https://www.google.com/maps/vt/pb=!1m4", true),
            ("google.com/maps", "https://www.google.com/images/maps", false),
            ("example.com/*.png", "https://example.com/tiles/7.png?v=2", true),
            ("example.com/*.png", "https://example.com/tiles/7.jpg", false),
            ("HTTPS://Example.com:443/Tiles/#top", "https://example.com/Tiles/1", true),
            ("example.com/Tiles", "https://example.com/tiles/1", false),
        ] {
            let list = BlurSkipList::load(temp_path("match"));
            list.edit(serde_json::json!({ "url": entry }).to_string().as_bytes()).unwrap();
            assert_eq!(list.matches(url), want, "{entry} against {url}");
        }
    }

    #[test]
    fn edits_survive_a_reload_and_a_switched_off_entry_does_not_match() {
        let path = temp_path("edit");
        let list = BlurSkipList::load(path.clone());
        list.edit(br#"{"url":"a.test"}"#).unwrap();
        list.edit(br#"{"url":"https://a.test/"}"#).unwrap();
        list.edit(br#"{"url":"b.test/x"}"#).unwrap();
        list.edit(br#"{"url":"a.test","enabled":false}"#).unwrap();

        let list = BlurSkipList::load(path.clone());
        assert_eq!(
            list.list(),
            [
                BlurSkip { url: "a.test".into(), enabled: false },
                BlurSkip { url: "b.test/x".into(), enabled: true },
            ]
        );
        assert!(!list.matches("https://a.test/1.jpg"));
        assert!(list.matches("https://b.test/x.jpg"));

        list.edit(br#"{"url":"b.test/x","delete":true}"#).unwrap();
        assert_eq!(BlurSkipList::load(path.clone()).list().len(), 1);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_bad_edit_is_refused() {
        let list = BlurSkipList::load(temp_path("bad"));
        for body in [
            "not json",
            "{}",
            r#"{"url":" "}"#,
            r#"{"url":"/only/a/path"}"#,
            r#"{"url":"!a.test"}"#,
            r#"{"url":"a.test/b c"}"#,
            r#"{"url":"a.test\nb.test"}"#,
            r#"{"url":"missing.test","enabled":true}"#,
        ] {
            assert!(list.edit(body.as_bytes()).is_err(), "{body}");
        }
        assert!(list.list().is_empty());
    }
}
