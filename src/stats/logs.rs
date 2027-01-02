//! Rotating log file: one current file plus one old file.
//!
//! Writes never touch the disk on the caller's thread. `append` hands the line
//! to a dedicated writer thread over a channel and returns immediately, so the
//! proxy's request path never blocks on (possibly slow) file I/O. Reads share a
//! mutex with the writer so a page can't observe a half-done
//! rotation.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

/// A file of this size is rotated even when it is not old enough yet. About five
/// million rows, so that only a flood of requests gets there first.
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// How much a page reads from disk at a time.
const BLOCK: u64 = 64 * 1024;

pub(super) struct RotatingLog {
    shared: Arc<Shared>,
    tx: Sender<Cmd>,
}

/// State the writer thread and the readers share. The mutex guards the open
/// file and rotation bookkeeping; the paths never change after construction.
struct Shared {
    path: PathBuf,
    old_path: PathBuf,
    inner: Mutex<Inner>,
}

struct Inner {
    file: Option<File>,
    started_ms: Option<u64>,
    rotate_ms: u64,
    bytes: u64,
    max_bytes: u64,
}

enum Cmd {
    /// A line to append, tagged with its timestamp for rotation timing.
    Line { ts_ms: u64, line: String },
    /// Barrier: the writer drains everything queued before it, then acks. Only
    /// tests construct this (to wait for the disk); the writer still handles it.
    #[cfg_attr(not(test), allow(dead_code))]
    Flush(Sender<()>),
    /// Delete both files, and say how that went.
    Clear(Sender<std::io::Result<()>>),
}

impl RotatingLog {
    pub(super) fn open(path: PathBuf, rotate_hours: u32) -> Self {
        let old_path = path.with_extension("old.jsonl");
        let started_ms = first_line_ts(&path);
        let bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
        let shared = Arc::new(Shared {
            path,
            old_path,
            inner: Mutex::new(Inner {
                file: None,
                started_ms,
                rotate_ms: hours_ms(rotate_hours),
                bytes,
                max_bytes: MAX_FILE_BYTES,
            }),
        });
        let (tx, rx) = mpsc::channel();
        let writer = Arc::clone(&shared);
        // A named OS thread owns the actual writing. It lives until the channel
        // closes (when this RotatingLog drops).
        std::thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || writer_loop(&writer, rx))
            .expect("spawn log writer thread");
        Self { shared, tx }
    }

    pub(super) fn set_rotate_hours(&self, hours: u32) {
        self.shared.inner.lock().expect("log lock").rotate_ms = hours_ms(hours);
    }

    /// Queue a line for the writer thread. Non-blocking: the disk write happens
    /// off this thread. A dropped send (writer gone) silently discards the line.
    pub(super) fn append(&self, ts_ms: u64, mut line: String) {
        line.push('\n');
        let _ = self.tx.send(Cmd::Line { ts_ms, line });
    }

    /// Block until the writer has flushed everything queued so far. After this
    /// returns, all earlier `append`s are on disk. Used by tests; production
    /// reads tolerate the tiny lag and don't call it.
    #[cfg(test)]
    pub(super) fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(Cmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Delete every line queued or written so far. The writer does it, so a line
    /// from before the call can't turn up afterwards.
    ///
    /// Waits for the disk, so not for an async thread.
    pub(super) fn clear(&self) -> std::io::Result<()> {
        let (ack_tx, ack_rx) = mpsc::channel();
        let gone = |_| std::io::Error::other("the log writer stopped");
        self.tx.send(Cmd::Clear(ack_tx)).map_err(|_| gone(mpsc::RecvError))?;
        ack_rx.recv().map_err(gone)?
    }

    /// Up to `limit` lines, newest first, whose `seq_of(line)` is below
    /// `before` (all of them when `before` is `None`). Reads the current file
    /// then the rotated-out file, each back to front. Lines that fail
    /// `seq_of` — blanks, or older lines predating the field — are skipped.
    ///
    /// Reads the disk, so not for an async thread.
    pub(super) fn page(
        &self,
        before: Option<u64>,
        limit: usize,
        seq_of: impl Fn(&str) -> Option<u64>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        if limit == 0 {
            return out;
        }
        // Open both under the lock, so a rotation can't fall in between. An open
        // file stays readable after that, whatever it is renamed to.
        let files = {
            let _g = self.shared.inner.lock().expect("log lock");
            [&self.shared.path, &self.shared.old_path].map(|path| {
                let file = File::open(path).ok()?;
                let len = file.metadata().ok()?.len();
                Some((file, len))
            })
        };
        for (file, len) in files.into_iter().flatten() {
            let read = end_before(&file, len, before, &seq_of).and_then(|end| {
                lines_backwards(&file, end, |line| {
                    if seq_of(line).is_some_and(|seq| before.is_none_or(|b| seq < b)) {
                        out.push(line.to_string());
                    }
                    out.len() < limit
                })
            });
            if let Err(e) = read {
                tracing::warn!(error = %e, path = %self.shared.path.display(), "reading log");
            }
            if out.len() >= limit {
                break;
            }
        }
        out
    }
}

/// Where to start reading backwards for lines below `before`: every line after
/// the returned offset is at or above it. Lines are in `seq` order, so this halves
/// the file until little is left to skip.
fn end_before(
    file: &File,
    len: u64,
    before: Option<u64>,
    seq_of: impl Fn(&str) -> Option<u64>,
) -> std::io::Result<u64> {
    let Some(before) = before else { return Ok(len) };
    let (mut low, mut high) = (0, len);
    while high - low > BLOCK {
        let middle = low + (high - low) / 2;
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(middle))?;
        let start = middle + reader.read_until(b'\n', &mut Vec::new())? as u64;
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line)?;
        let seq = std::str::from_utf8(&line).ok().and_then(&seq_of);
        if start < high && seq.is_some_and(|seq| seq >= before) {
            high = start;
        } else {
            low = middle;
        }
    }
    Ok(high)
}

/// Hand over the lines in front of `end`, last one first, until `take` answers
/// false.
fn lines_backwards(
    mut file: &File,
    mut end: u64,
    mut take: impl FnMut(&str) -> bool,
) -> std::io::Result<()> {
    // The start of a line whose beginning is in an earlier block, in pieces from
    // last to first.
    let mut rest: Vec<Vec<u8>> = Vec::new();
    while end > 0 {
        let start = end.saturating_sub(BLOCK);
        let mut block = vec![0; (end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut block)?;
        end = start;
        while let Some(at) = block.iter().rposition(|b| *b == b'\n') {
            rest.push(block.split_off(at + 1));
            block.pop();
            if !take_line(&mut rest, &mut take) {
                return Ok(());
            }
        }
        rest.push(block);
    }
    take_line(&mut rest, &mut take);
    Ok(())
}

fn take_line(pieces: &mut Vec<Vec<u8>>, take: &mut impl FnMut(&str) -> bool) -> bool {
    pieces.reverse();
    let line = pieces.concat();
    pieces.clear();
    std::str::from_utf8(&line).map_or(true, take)
}

fn writer_loop(shared: &Shared, rx: Receiver<Cmd>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Line { ts_ms, line } => shared.write_line(ts_ms, &line),
            Cmd::Flush(ack) => {
                let _ = ack.send(());
            }
            Cmd::Clear(ack) => {
                let _ = ack.send(shared.clear());
            }
        }
    }
}

impl Shared {
    fn clear(&self) -> std::io::Result<()> {
        let mut g = self.inner.lock().expect("log lock");
        for path in [&self.old_path, &self.path] {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        g.file = None;
        g.started_ms = None;
        g.bytes = 0;
        Ok(())
    }

    fn write_line(&self, ts_ms: u64, line: &str) {
        let mut g = self.inner.lock().expect("log lock");
        let old = g.started_ms.is_some_and(|s| ts_ms.saturating_sub(s) >= g.rotate_ms);
        if old || g.bytes >= g.max_bytes {
            g.file = None;
            if let Err(e) = std::fs::rename(&self.path, &self.old_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %e, path = %self.path.display(), "rotating log");
                }
            }
            g.started_ms = None;
            g.bytes = 0;
        }
        if g.file.is_none() {
            match OpenOptions::new().create(true).append(true).open(&self.path) {
                Ok(f) => g.file = Some(f),
                Err(e) => {
                    tracing::warn!(error = %e, path = %self.path.display(), "opening log");
                    return;
                }
            }
        }
        g.started_ms.get_or_insert(ts_ms);
        g.bytes += line.len() as u64;
        if let Some(f) = &mut g.file {
            if let Err(e) = f.write_all(line.as_bytes()) {
                tracing::warn!(error = %e, path = %self.path.display(), "appending log");
                g.file = None;
            }
        }
    }
}

fn hours_ms(hours: u32) -> u64 {
    u64::from(hours) * 3_600_000
}

fn first_line_ts(path: &std::path::Path) -> Option<u64> {
    let mut line = String::new();
    BufReader::new(File::open(path).ok()?).read_line(&mut line).ok()?;
    serde_json::from_str::<serde_json::Value>(&line).ok()?.get("ts_ms")?.as_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("proxy-rotlog-test-{tag}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn lines(p: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn appends_accumulate_and_survive_reopen() {
        let d = dir("append");
        let path = d.join("request-log.jsonl");
        let log = RotatingLog::open(path.clone(), 24);
        log.append(1_000, r#"{"ts_ms":1000,"url":"a"}"#.into());
        log.append(2_000, r#"{"ts_ms":2000,"url":"b"}"#.into());
        log.flush();
        assert_eq!(lines(&path).len(), 2);
        drop(log);
        let log = RotatingLog::open(path.clone(), 24);
        log.append(3_000, r#"{"ts_ms":3000,"url":"c"}"#.into());
        log.flush();
        assert_eq!(lines(&path).len(), 3);
    }

    #[test]
    fn rotation_moves_the_aged_file_aside_and_starts_fresh() {
        let d = dir("rotate");
        let path = d.join("query-log.jsonl");
        let old = d.join("query-log.old.jsonl");
        let log = RotatingLog::open(path.clone(), 1);
        log.append(0, r#"{"ts_ms":0,"q":"first"}"#.into());
        log.append(3_599_999, r#"{"ts_ms":3599999,"q":"second"}"#.into());
        log.flush();
        assert_eq!(lines(&path).len(), 2);
        assert!(!old.exists());
        log.append(3_600_000, r#"{"ts_ms":3600000,"q":"third"}"#.into());
        log.flush();
        assert_eq!(lines(&path).len(), 1);
        assert_eq!(lines(&old).len(), 2);
        log.append(7_200_001, r#"{"ts_ms":7200001,"q":"fourth"}"#.into());
        log.flush();
        assert_eq!(lines(&old).len(), 1);
        assert!(lines(&old)[0].contains("third"));
    }

    fn seq_of(line: &str) -> Option<u64> {
        serde_json::from_str::<serde_json::Value>(line).ok()?.get("seq")?.as_u64()
    }

    #[test]
    fn page_walks_newest_first_across_both_files_honoring_the_cursor() {
        let d = dir("page");
        let path = d.join("request-log.jsonl");
        let log = RotatingLog::open(path.clone(), 1);
        // seq 1,2 land, then rotation pushes them aside; seq 3,4 are current.
        log.append(0, r#"{"seq":1,"ts_ms":0}"#.into());
        log.append(1, r#"{"seq":2,"ts_ms":1}"#.into());
        log.append(3_600_000, r#"{"seq":3,"ts_ms":3600000}"#.into());
        log.append(3_600_001, r#"{"seq":4,"ts_ms":3600001}"#.into());
        log.flush();

        // Newest first, spanning current then the rotated-out file.
        let all = log.page(None, 10, seq_of);
        let seqs: Vec<u64> = all.iter().filter_map(|l| seq_of(l)).collect();
        assert_eq!(seqs, vec![4, 3, 2, 1]);

        // Limit stops the walk early.
        assert_eq!(log.page(None, 2, seq_of).len(), 2);

        // The cursor excludes seqs at or above it.
        let older = log.page(Some(3), 10, seq_of);
        assert_eq!(older.iter().filter_map(|l| seq_of(l)).collect::<Vec<_>>(), vec![2, 1]);
    }

    #[test]
    fn clearing_removes_both_files_and_logging_goes_on() {
        let d = dir("clear");
        let path = d.join("request-log.jsonl");
        let log = RotatingLog::open(path.clone(), 1);
        log.clear().expect("nothing to remove yet");
        log.append(1, r#"{"ts_ms":1,"seq":1}"#.into());
        log.append(3_600_001, r#"{"ts_ms":3600001,"seq":2}"#.into());
        log.clear().unwrap();
        assert!(!path.exists() && !path.with_extension("old.jsonl").exists());

        log.append(3_600_002, r#"{"ts_ms":3600002,"seq":3}"#.into());
        log.flush();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn a_big_file_is_rotated_before_its_time() {
        let d = dir("size");
        let path = d.join("request-log.jsonl");
        let log = RotatingLog::open(path.clone(), 24);
        log.shared.inner.lock().unwrap().max_bytes = 40;
        for seq in 1..=5 {
            log.append(seq, format!(r#"{{"seq":{seq},"ts_ms":{seq}}}"#));
        }
        log.flush();
        // Each line is 20 bytes with its line break, so two fit in a file.
        assert_eq!(lines(&path).len(), 1);
        assert_eq!(lines(&d.join("request-log.old.jsonl")).len(), 2);
        assert_eq!(log.shared.inner.lock().unwrap().bytes, 20);
    }

    #[test]
    fn a_page_from_a_long_log_is_the_same_wherever_it_starts() {
        let d = dir("long");
        let path = d.join("request-log.jsonl");
        // Lines of very different lengths, one longer than several blocks, and
        // letters of more than one byte that a block can cut in two.
        let text: String = (1..=3_000u64)
            .map(|seq| {
                let fill = "é".repeat(if seq == 1_500 { 150_000 } else { seq as usize % 97 });
                format!("{{\"seq\":{seq},\"ts_ms\":1,\"url\":\"{fill}\"}}\n")
            })
            .collect();
        std::fs::write(&path, text).unwrap();
        let log = RotatingLog::open(path, 24);
        for before in [1, 2, 700, 1_500, 1_501, 1_502, 2_999, 3_001, 9_000] {
            let got: Vec<u64> =
                log.page(Some(before), 700, seq_of).iter().filter_map(|l| seq_of(l)).collect();
            let want: Vec<u64> = (1..before.min(3_001)).rev().take(700).collect();
            assert_eq!(got, want, "before {before}");
        }
        assert_eq!(log.page(None, 5_000, seq_of).len(), 3_000);
    }

    #[test]
    fn restart_rotation_uses_the_first_lines_timestamp() {
        let d = dir("restart");
        let path = d.join("request-log.jsonl");
        std::fs::write(&path, "{\"ts_ms\":1000,\"url\":\"old\"}\n").unwrap();
        let log = RotatingLog::open(path.clone(), 1);
        log.append(3_601_001, r#"{"ts_ms":3601001,"url":"new"}"#.into());
        log.flush();
        assert_eq!(lines(&path).len(), 1, "aged file rotated on first append");
        assert!(lines(&d.join("request-log.old.jsonl"))[0].contains("old"));
    }
}
