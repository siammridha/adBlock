//! The saved logins, and the swap of a placeholder for the real token.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hyper::header::{HeaderMap, HeaderValue, AUTHORIZATION, HOST};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct Login {
    name: String,
    token: String,
    placeholder: String,
    sites: Vec<String>,
    #[serde(default = "on")]
    enabled: bool,
}

/// Logins saved before the switch existed stay on.
fn on() -> bool {
    true
}

/// A login as it may be shown: everything but the real token.
#[derive(Serialize)]
pub struct LoginView {
    pub name: String,
    pub placeholder: String,
    pub sites: Vec<String>,
    pub enabled: bool,
}

#[derive(Deserialize)]
struct Edit {
    name: String,
    /// The saved login being edited, under the name it has now.
    editing: Option<String>,
    #[serde(default)]
    token: String,
    #[serde(default)]
    sites: String,
    enabled: Option<bool>,
    #[serde(default)]
    delete: bool,
}

pub struct Credentials {
    path: PathBuf,
    logins: RwLock<Vec<Login>>,
}

impl Credentials {
    /// A file that cannot be read is an error, not an empty list: the next save
    /// would overwrite every login in it.
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join("settings").join("credentials.json");
        let logins = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} line {}: not a valid logins file", path.display(), e.line()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("reading {}: {e}", path.display())),
        };
        Ok(Self { path, logins: RwLock::new(logins) })
    }

    pub fn list(&self) -> Vec<LoginView> {
        self.logins
            .read()
            .expect("logins lock")
            .iter()
            .map(|l| LoginView {
                name: l.name.clone(),
                placeholder: l.placeholder.clone(),
                sites: l.sites.clone(),
                enabled: l.enabled,
            })
            .collect()
    }

    /// Add, change, switch on or off, or delete one login. Errors never repeat the token.
    pub fn edit(&self, body: &[u8]) -> Result<(), String> {
        let edit: Edit =
            serde_json::from_slice(body).map_err(|_| "send a name, a token and its sites".to_string())?;
        let name = edit.name.trim();
        if name.is_empty() {
            return Err("give the login a name".into());
        }

        let mut logins = self.logins.write().expect("logins lock");
        let mut next = logins.clone();
        let find = |name: &str| next.iter().position(|l| l.name == name);
        let at = match &edit.editing {
            Some(old) if old != name && find(name).is_some() => {
                return Err(format!("there is already a login named '{name}'"));
            }
            Some(old) => Some(find(old).ok_or_else(|| format!("no login named '{old}'"))?),
            None => find(name),
        };

        if edit.delete {
            next.remove(at.ok_or_else(|| format!("no login named '{name}'"))?);
        } else if let Some(enabled) = edit.enabled {
            next[at.ok_or_else(|| format!("no login named '{name}'"))?].enabled = enabled;
        } else {
            let sites = parse_sites(&edit.sites)?;
            let token = edit.token.trim();
            if !token.chars().all(|c| c.is_ascii_graphic()) {
                return Err("the token has a space or an unusual character in it".into());
            }
            match at {
                Some(i) => {
                    let new_sites = !sites.is_empty() && sites != next[i].sites;
                    if !token.is_empty() {
                        next[i].token = token.into();
                    } else if new_sites {
                        // Otherwise anyone who can open the dashboard could point a
                        // saved token at a site of their own and read it there.
                        return Err("type the token again to change its sites".into());
                    } else if edit.editing.is_none() {
                        return Err("type the token".into());
                    }
                    next[i].name = name.into();
                    if new_sites {
                        next[i].sites = sites;
                    }
                }
                None if token.is_empty() => return Err("type the token".into()),
                None if sites.is_empty() => return Err("add at least one site".into()),
                None => next.push(Login {
                    name: name.into(),
                    token: token.into(),
                    placeholder: new_placeholder()?,
                    sites,
                    enabled: true,
                }),
            }
        }

        save(&self.path, &next).map_err(|e| format!("writing {}: {e}", self.path.display()))?;
        *logins = next;
        Ok(())
    }

    /// Put the real token where the login header carries a placeholder. `Err` says
    /// why the request must not be sent. A header without a placeholder is left
    /// alone. The answer is whether a token was put in.
    pub fn swap(&self, host: &str, https: bool, headers: &mut HeaderMap) -> Result<bool, String> {
        // The connection goes to `host`, but a shared server picks the site by the
        // Host header, so both have to be the listed site.
        let same_host =
            headers.get_all(HOST).iter().all(|h| h.to_str().is_ok_and(|h| names_site(h, host)));
        let logins = self.logins.read().expect("logins lock");
        let mut swapped_one = false;
        for (header, value) in headers.iter_mut() {
            if header != AUTHORIZATION {
                continue;
            }
            let Some((login, real)) = swapped(value, &logins) else { continue };
            if !login.enabled {
                return Err(format!("login '{}' is turned off", login.name));
            }
            if !same_host || !login.sites.iter().any(|s| s.eq_ignore_ascii_case(host)) {
                return Err(format!("login '{}' is not for this site", login.name));
            }
            if !https {
                return Err(format!("login '{}' needs https", login.name));
            }
            let mut real = HeaderValue::from_str(&real)
                .map_err(|_| format!("login '{}' has an unusable token", login.name))?;
            real.set_sensitive(true);
            *value = real;
            swapped_one = true;
        }
        Ok(swapped_one)
    }
}

/// Whether a `Host` header is this site, alone or with a port number.
fn names_site(header: &str, host: &str) -> bool {
    let name = match header.split_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok() => name,
        _ => header,
    };
    name.eq_ignore_ascii_case(host)
}

/// The login whose placeholder this header carries, and the header with the real
/// token in its place.
fn swapped<'a>(value: &HeaderValue, logins: &'a [Login]) -> Option<(&'a Login, String)> {
    let (scheme, sent) = value.to_str().ok()?.split_once(' ')?;
    let sent = sent.trim();
    if !scheme.eq_ignore_ascii_case("basic") {
        let login = logins.iter().find(|l| l.placeholder == sent)?;
        return Some((login, format!("{scheme} {}", login.token)));
    }
    // Git sends `user:token`; some tools put the token in the user's place.
    let pair = String::from_utf8(STANDARD.decode(sent).ok()?).ok()?;
    let (user, pass) = pair.split_once(':')?;
    let login = logins.iter().find(|l| l.placeholder == user || l.placeholder == pass)?;
    let [user, pass] =
        [user, pass].map(|part| if part == login.placeholder { &login.token } else { part });
    let pair = format!("{user}:{pass}");
    Some((login, format!("{scheme} {}", STANDARD.encode(pair))))
}

fn parse_sites(text: &str) -> Result<Vec<String>, String> {
    let mut sites = Vec::new();
    for site in text.split([',', ' ', '\n', '\t']).filter(|s| !s.is_empty()) {
        let plain = site.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        if !plain || site.starts_with('.') || site.ends_with('.') {
            return Err(format!("'{site}' is not a plain site name like api.github.com"));
        }
        let site = site.to_ascii_lowercase();
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    Ok(sites)
}

fn new_placeholder() -> Result<String, String> {
    let mut random = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut random)
        .map_err(|_| "no random numbers available".to_string())?;
    Ok(random.iter().fold("proxy-".to_string(), |s, b| s + &format!("{b:02x}")))
}

/// Written beside the real file and renamed over it, so a crash cannot lose the
/// saved logins, and readable by the owner only from the start.
fn save(path: &Path, logins: &[Login]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(logins)?)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const REAL: &str = "ghp_realtoken";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("credentials-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn with_github(dir: &TempDir) -> (Credentials, String) {
        let c = Credentials::load(&dir.0).unwrap();
        let add = format!(r#"{{"name":"github","token":"{REAL}","sites":"GitHub.com, api.github.com"}}"#);
        c.edit(add.as_bytes()).unwrap();
        let placeholder = c.list()[0].placeholder.clone();
        (c, placeholder)
    }

    fn auth(value: &str) -> HeaderMap {
        HeaderMap::from_iter([(AUTHORIZATION, value.parse().unwrap())])
    }

    #[test]
    fn swaps_every_form_the_clients_send() {
        let dir = TempDir::new("forms");
        let (c, fake) = with_github(&dir);
        let basic = |pair: String| format!("Basic {}", STANDARD.encode(pair));
        for (sent, want) in [
            (format!("token {fake}"), format!("token {REAL}")),
            (format!("Bearer {fake}"), format!("Bearer {REAL}")),
            (basic(format!("x-access-token:{fake}")), basic(format!("x-access-token:{REAL}"))),
            (basic(format!("{fake}:")), basic(format!("{REAL}:"))),
        ] {
            let mut h = auth(&sent);
            assert!(c.swap("api.github.com", true, &mut h).unwrap());
            assert_eq!(h[AUTHORIZATION], want.as_str());
            assert!(h[AUTHORIZATION].is_sensitive());
        }
        for other in ["Bearer someone-elses", "Basic not-base64!", "odd"] {
            let mut h = auth(other);
            assert!(!c.swap("anything.example", false, &mut h).unwrap());
            assert_eq!(h[AUTHORIZATION], other);
        }
    }

    #[test]
    fn refuses_to_send_the_token_anywhere_else() {
        let dir = TempDir::new("refuse");
        let (c, fake) = with_github(&dir);
        let sent = format!("Bearer {fake}");
        let refused = |host: &str, https: bool, host_header: &str| {
            let mut h = auth(&sent);
            h.insert(HOST, host_header.parse().unwrap());
            let out = c.swap(host, https, &mut h);
            assert_eq!(h[AUTHORIZATION], sent.as_str(), "header must stay as sent");
            out.is_err()
        };
        assert!(refused("evil.example", true, "evil.example"));
        assert!(refused("gist.github.com", true, "gist.github.com"), "subdomains are not covered");
        assert!(refused("github.com", false, "github.com"), "plain http");
        assert!(refused("github.com", true, "evil.example"), "another site in the Host header");
        for odd in ["github.com:x@evil.example", "github.com:443@evil.example", "github.com:"] {
            assert!(refused("github.com", true, odd), "{odd}");
        }

        let mut h = auth(&sent);
        h.insert(HOST, "github.com:443".parse().unwrap());
        c.swap("github.com", true, &mut h).unwrap();
    }

    #[test]
    fn changing_sites_needs_the_token_and_keeps_the_placeholder() {
        let dir = TempDir::new("edit");
        let (c, fake) = with_github(&dir);
        assert!(c.edit(br#"{"name":"github","sites":"evil.example"}"#).is_err());
        assert_eq!(c.list()[0].sites, ["github.com", "api.github.com"]);

        c.edit(br#"{"name":"github","token":"new"}"#).unwrap();
        assert_eq!(c.list()[0].sites, ["github.com", "api.github.com"]);
        assert_eq!(c.list()[0].placeholder, fake);

        for bad in [
            r#"{"name":"a","token":"s3cret","sites":"*.example.com"}"#,
            r#"{"name":"a","token":"s3cret","sites":"https://example.com"}"#,
            r#"{"name":"a","token":"s3cret"}"#,
            r#"{"name":"a","token":"s3cret s3cret","sites":"example.com"}"#,
            r#"{"name":"a","token":["s3cret"],"sites":"example.com"}"#,
            r#"{"name":"a","sites":"example.com"}"#,
            r#"{"name":" ","token":"s3cret","sites":"example.com"}"#,
        ] {
            let err = c.edit(bad.as_bytes()).unwrap_err();
            assert!(!err.contains("s3cret"), "{err}");
        }
        assert_eq!(c.list().len(), 1);

        c.edit(br#"{"name":"github","delete":true}"#).unwrap();
        assert!(c.list().is_empty());
    }

    #[test]
    fn editing_renames_without_the_token_but_never_moves_it() {
        let dir = TempDir::new("rename");
        let (c, fake) = with_github(&dir);
        c.edit(br#"{"name":"other","token":"t","sites":"example.com"}"#).unwrap();

        c.edit(br#"{"editing":"github","name":"work","sites":"github.com, api.github.com"}"#).unwrap();
        assert_eq!(c.list().len(), 2);
        assert_eq!((c.list()[0].name.as_str(), &c.list()[0].placeholder), ("work", &fake));
        let mut h = auth(&format!("Bearer {fake}"));
        c.swap("github.com", true, &mut h).unwrap();
        assert_eq!(h[AUTHORIZATION], format!("Bearer {REAL}").as_str(), "token kept");

        for bad in [
            r#"{"editing":"work","name":"work","sites":"evil.example"}"#,
            r#"{"editing":"work","name":"new","sites":"evil.example"}"#,
            r#"{"editing":"work","name":"other"}"#,
            r#"{"editing":"gone","name":"new","token":"t","sites":"example.com"}"#,
        ] {
            assert!(c.edit(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(c.list()[0].name, "work");
        assert_eq!(c.list()[0].sites, ["github.com", "api.github.com"]);

        c.edit(br#"{"editing":"work","name":"work","token":"new","sites":"github.com"}"#).unwrap();
        assert_eq!(c.list()[0].sites, ["github.com"]);
    }

    #[test]
    fn a_login_turned_off_is_refused_until_it_is_turned_on_again() {
        let dir = TempDir::new("switch");
        let (c, fake) = with_github(&dir);
        let sent = format!("Bearer {fake}");

        c.edit(br#"{"name":"github","enabled":false}"#).unwrap();
        let c = Credentials::load(&dir.0).unwrap();
        assert!(!c.list()[0].enabled, "still off after a restart");
        let mut h = auth(&sent);
        assert!(c.swap("github.com", true, &mut h).unwrap_err().contains("turned off"));
        assert_eq!(h[AUTHORIZATION], sent.as_str());

        c.edit(br#"{"name":"github","token":"new"}"#).unwrap();
        assert!(!c.list()[0].enabled, "a new token does not turn it on");

        c.edit(br#"{"name":"github","enabled":true}"#).unwrap();
        c.swap("github.com", true, &mut h).unwrap();
        assert_eq!(h[AUTHORIZATION], "Bearer new");
        assert!(c.edit(br#"{"name":"nobody","enabled":true}"#).is_err());

        let old = r#"[{"name":"a","token":"t","placeholder":"p","sites":["example.com"]}]"#;
        std::fs::write(dir.0.join("settings/credentials.json"), old).unwrap();
        assert!(Credentials::load(&dir.0).unwrap().list()[0].enabled, "saved before the switch");
    }

    #[test]
    fn saved_for_the_owner_only_and_a_broken_file_is_not_overwritten() {
        let dir = TempDir::new("file");
        let (_, fake) = with_github(&dir);
        let path = dir.0.join("settings/credentials.json");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

        let again = Credentials::load(&dir.0).unwrap();
        assert_eq!(again.list()[0].placeholder, fake);
        let shown = serde_json::to_string(&again.list()).unwrap();
        assert!(!shown.contains(REAL));

        std::fs::write(&path, "{broken").unwrap();
        assert!(Credentials::load(&dir.0).is_err());
    }
}
