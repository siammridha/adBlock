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
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::File::create(&tmp)
        .and_then(|mut f| {
            if let Ok(old) = std::fs::metadata(path) {
                f.set_permissions(old.permissions())?;
            }
            f.write_all(body)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path))
        .or_else(|e| {
            let _ = std::fs::remove_file(&tmp);
            if only_writable_in_place(&e) { std::fs::write(path, body) } else { Err(e) }
        })
        .map_err(|e| format!("writing {}: {e}", path.display()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_in_a_closed_folder_can_still_be_saved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("adblock-closed-folder-{}", std::process::id()));
        let path = dir.join("a.txt");
        write_whole(&path, b"one").unwrap();
        let set = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        set(0o555);
        let saved = write_whole(&path, b"two");
        set(0o755);
        saved.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
