//! Rebuilds the scriptlet resource file from the newest uBlock Origin release.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::fetch::HttpClient;

use super::ListCuration;

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

pub const UBO_TARBALL_PAGE: &str = "https://github.com/gorhill/uBlock";
/// The newest finished release, without the betas. Not the main branch, where any
/// change would reach every page the moment somebody made it.
const UBO_RELEASE_URL: &str = "https://api.github.com/repos/gorhill/uBlock/releases/latest";

pub trait ScriptletSource: Send + Sync {
    fn fetch(&self) -> BoxFuture<'_, std::result::Result<Vec<u8>, String>>;
}

pub struct UboShellSource {
    client: Arc<HttpClient>,
}

impl ScriptletSource for UboShellSource {
    fn fetch(&self) -> BoxFuture<'_, std::result::Result<Vec<u8>, String>> {
        Box::pin(async move {
            let tmp = temp_folder();
            // Not `create_dir_all`: that would also take a folder somebody else put there.
            tokio::fs::create_dir(&tmp)
                .await
                .map_err(|e| format!("creating {}: {e}", tmp.display()))?;
            let made = self.make_in(&tmp).await;
            if let Err(e) = tokio::fs::remove_dir_all(&tmp).await {
                tracing::warn!(path = %tmp.display(), error = %e, "removing the uBO download");
            }
            made
        })
    }
}

impl UboShellSource {
    async fn make_in(&self, tmp: &Path) -> std::result::Result<Vec<u8>, String> {
        let release = self
            .client
            .get_bytes(UBO_RELEASE_URL, 1024 * 1024)
            .await
            .map_err(|e| format!("look up the newest uBO release: {e}"))?;
        let tag = release_tag(&release)?;
        tracing::info!(%tag, "downloading uBO");
        let tarball = self
            .client
            .get_bytes(&format!("{UBO_TARBALL_PAGE}/archive/refs/tags/{tag}.tar.gz"), 128 * 1024 * 1024)
            .await
            .map_err(|e| format!("download uBO: {e}"))?;
        let tar_path = tmp.join("ubo.tar.gz");
        tokio::fs::write(&tar_path, &tarball)
            .await
            .map_err(|e| format!("writing {}: {e}", tar_path.display()))?;
        run_step(
            "extract uBO",
            "tar",
            &["xzf", &tar_path.to_string_lossy(), "-C", &tmp.to_string_lossy()],
        )
        .await?;

        let checkout = tmp.join(format!("uBlock-{tag}"));
        let tmp_out = tmp.join("scriptlets.json");
        run_step(
            "convert scriptlets",
            &js_runtime(),
            &[
                "tools/convert-ubo-scriptlets.mjs",
                &checkout.to_string_lossy(),
                &tmp_out.to_string_lossy(),
            ],
        )
        .await?;

        tokio::fs::read(&tmp_out).await.map_err(|e| format!("reading converter output: {e}"))
    }
}

/// The release's name becomes part of an address and a folder, so only a plain
/// version number is taken.
fn release_tag(release: &[u8]) -> std::result::Result<String, String> {
    let release: serde_json::Value =
        serde_json::from_slice(release).map_err(|e| format!("reading the uBO release: {e}"))?;
    let tag = release["tag_name"].as_str().unwrap_or_default();
    let plain = tag.starts_with(|c: char| c.is_ascii_digit())
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
    if !plain {
        return Err(format!("the newest uBO release has an unexpected name: {tag:?}"));
    }
    Ok(tag.to_string())
}

/// A new name every time, so two updates never share a folder and nobody can put
/// files in it beforehand.
fn temp_folder() -> PathBuf {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    std::env::temp_dir().join(format!("proxy-ubo-update-{}-{}", std::process::id(), now.as_nanos()))
}

fn js_runtime() -> String {
    if on_path("llrt") {
        return "llrt".into();
    }
    "node".into()
}

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .any(|dir| std::fs::metadata(dir.join(bin)).map(|m| m.is_file()).unwrap_or(false))
        })
        .unwrap_or(false)
}

async fn run_step(what: &str, cmd: &str, args: &[&str]) -> std::result::Result<(), String> {
    let out = tokio::process::Command::new(cmd)
        .args(args)
        .output()
        .await
        .map_err(|e| format!("{what}: spawning {cmd}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{what}: {cmd} failed: {}", err.trim()));
    }
    Ok(())
}

pub struct ScriptletUpdater {
    source: Box<dyn ScriptletSource>,
}

impl ScriptletUpdater {
    pub fn ubo(client: Arc<HttpClient>) -> Self {
        Self::with_source(Box::new(UboShellSource { client }))
    }

    pub fn with_source(source: Box<dyn ScriptletSource>) -> Self {
        Self { source }
    }

    pub fn file_stale(&self, curation: &ListCuration, max_age: Duration) -> bool {
        let path = curation.scriptlets().path();
        if path.as_os_str().is_empty() {
            return false;
        }
        std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > max_age)
    }

    pub async fn refresh(&self, curation: &Arc<ListCuration>) -> std::result::Result<usize, String> {
        if curation.scriptlets().path().as_os_str().is_empty() {
            return Err("adblock.scriptlet_resources is not configured".into());
        }
        let bytes = self.source.fetch().await?;
        if bytes.len() < 10_000 {
            return Err(format!(
                "converter output suspiciously small ({} bytes)",
                bytes.len()
            ));
        }
        let c = curation.clone();
        tokio::task::spawn_blocking(move || c.install_scriptlet_resources(&bytes))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adblock::MemoryListStore;
    use crate::adblock::AdblockConfig;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    struct CannedSource(std::result::Result<Vec<u8>, String>);

    impl ScriptletSource for CannedSource {
        fn fetch(&self) -> BoxFuture<'_, std::result::Result<Vec<u8>, String>> {
            let out = self.0.clone();
            Box::pin(async move { out })
        }
    }

    fn canned_resources(name: &str) -> Vec<u8> {
        let js = format!("function cannedFn(){{}} // {}", " ".repeat(12_000));
        serde_json::json!([{
            "name": name,
            "kind": {"mime": "application/javascript"},
            "content": STANDARD.encode(js),
        }])
        .to_string()
        .into_bytes()
    }

    fn curation_with_resource_file(dir: &std::path::Path) -> Arc<ListCuration> {
        let res_path = dir.join("resources.json");
        std::fs::write(&res_path, canned_resources("initial.js")).unwrap();
        let cfg = AdblockConfig {
            enabled: true,
            custom_rules: Vec::new(),
            data_dir: std::path::PathBuf::from("/nonexistent-for-tests"),
            auto_update_hours: 0,
            inject_scriptlets: true,
            scriptlet_resources: res_path,
        };
        super::super::with_store(&cfg, Arc::new(MemoryListStore::new())).unwrap().1
    }

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sp-updater-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn refresh_writes_the_file_and_reloads_the_library() {
        let dir = temp_dir();
        let curation = curation_with_resource_file(&dir);
        let updater =
            ScriptletUpdater::with_source(Box::new(CannedSource(Ok(canned_resources("fresh.js")))));

        let count = updater.refresh(&curation).await.unwrap();
        assert_eq!(count, 1);
        let on_disk = std::fs::read_to_string(curation.scriptlets().path()).unwrap();
        assert!(on_disk.contains("fresh.js"));
        let names: Vec<String> = curation.scriptlets().library().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["fresh.js"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn refresh_rejects_suspiciously_small_output() {
        let dir = temp_dir();
        let curation = curation_with_resource_file(&dir);
        let updater = ScriptletUpdater::with_source(Box::new(CannedSource(Ok(b"[]".to_vec()))));

        let err = updater.refresh(&curation).await.unwrap_err();
        assert!(err.contains("suspiciously small"), "err: {err}");
        let on_disk = std::fs::read_to_string(curation.scriptlets().path()).unwrap();
        assert!(on_disk.contains("initial.js"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn refresh_keeps_the_old_file_when_the_new_one_cannot_be_read() {
        let dir = temp_dir();
        let curation = curation_with_resource_file(&dir);
        let updater =
            ScriptletUpdater::with_source(Box::new(CannedSource(Ok(vec![b'x'; 20_000]))));

        assert!(updater.refresh(&curation).await.unwrap_err().contains("parsing"));
        let on_disk = std::fs::read_to_string(curation.scriptlets().path()).unwrap();
        assert!(on_disk.contains("initial.js"));
        assert_eq!(curation.scriptlets().library()[0].name, "initial.js");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_damaged_resource_file_does_not_stop_the_start() {
        let dir = temp_dir();
        let cfg = AdblockConfig {
            data_dir: dir.clone(),
            scriptlet_resources: dir.join("resources.json"),
            ..Default::default()
        };
        std::fs::write(&cfg.scriptlet_resources, b"[{\"name\": \xff").unwrap();
        let (blocker, _) =
            super::super::with_store(&cfg, Arc::new(MemoryListStore::new())).unwrap();
        assert!(!blocker.scriptlets_enabled());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn only_a_version_number_is_taken_as_a_release() {
        let tag = |tag: &str| release_tag(format!(r#"{{"tag_name":"{tag}"}}"#).as_bytes());
        assert_eq!(tag("1.78.2").unwrap(), "1.78.2");
        for bad in ["", "../1", "1/../../x", "master", "1.0?x"] {
            assert!(tag(bad).is_err(), "{bad}");
        }
        assert!(release_tag(b"{}").is_err());
        assert!(release_tag(b"rate limited").is_err());
    }

    #[test]
    fn every_update_has_its_own_folder() {
        let first = temp_folder();
        std::thread::sleep(Duration::from_millis(1));
        assert_ne!(first, temp_folder());
    }

    #[tokio::test]
    async fn refresh_requires_a_configured_resource_path() {
        let cfg = AdblockConfig {
            enabled: true,
            custom_rules: Vec::new(),
            data_dir: std::path::PathBuf::from("/nonexistent-for-tests"),
            auto_update_hours: 0,
            inject_scriptlets: false,
            scriptlet_resources: std::path::PathBuf::new(),
        };
        let curation =
            super::super::with_store(&cfg, Arc::new(MemoryListStore::new())).unwrap().1;
        let updater =
            ScriptletUpdater::with_source(Box::new(CannedSource(Ok(canned_resources("x.js")))));
        assert!(updater.refresh(&curation).await.unwrap_err().contains("not configured"));
    }

    #[test]
    fn staleness_needs_an_existing_file() {
        let dir = temp_dir();
        let curation = curation_with_resource_file(&dir);
        let updater = ScriptletUpdater::with_source(Box::new(CannedSource(Ok(Vec::new()))));
        assert!(!updater.file_stale(&curation, Duration::from_secs(3600)));
        assert!(updater.file_stale(&curation, Duration::ZERO));
        std::fs::remove_dir_all(dir).ok();
    }
}
