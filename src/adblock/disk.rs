//! Writing Adblock's own files so that a crash or a full disk never leaves half
//! a file behind.

use std::path::Path;
use std::sync::Mutex;

/// One write at a time, so two callers never share a temporary file.
static WRITING: Mutex<()> = Mutex::new(());

/// Put `body` at `path`, making its folder when there is none. The old file stays
/// as it was until the new one is complete.
pub(super) fn write_whole(path: &Path, body: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let _turn = WRITING.lock().expect("file write lock");
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::File::create(&tmp)
        .and_then(|mut f| f.write_all(body).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("writing {}: {e}", path.display())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_write_leaves_the_old_file_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("adblock-disk-test-{}", std::process::id()));
        let path = dir.join("sub").join("a.txt");
        write_whole(&path, b"one").unwrap();
        write_whole(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");

        // A folder in the temporary file's place makes the write fail.
        std::fs::create_dir(path.with_extension("txt.tmp")).unwrap();
        assert!(write_whole(&path, b"three").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
