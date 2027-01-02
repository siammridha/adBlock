//! Bounded in-memory error log, optionally mirrored to a file.
//!
//! A thread of its own writes the file, so reporting an error never waits for
//! the disk.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;

use super::persist::replace_file;
use super::Event;

pub(super) const ERROR_LOG_CAP: usize = 300;

pub(super) struct ErrorLog {
    inner: Mutex<ErrorLogInner>,
}

struct ErrorLogInner {
    ring: VecDeque<Event>,
    file_lines: usize,
    /// The writer thread, when there is a file. Used under the lock, so the file
    /// gets everything in the order the ring did.
    tx: Option<Sender<Cmd>>,
}

enum Cmd {
    Append(String),
    /// Replace the whole file.
    Rewrite(String),
    Clear,
    #[cfg(test)]
    Flush(Sender<()>),
}

impl ErrorLog {
    pub(super) fn memory() -> Self {
        Self {
            inner: Mutex::new(ErrorLogInner { ring: VecDeque::new(), file_lines: 0, tx: None }),
        }
    }

    pub(super) fn load(path: PathBuf) -> Self {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let file_lines = text.lines().count();
        let mut ring: VecDeque<Event> =
            text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        while ring.len() > ERROR_LOG_CAP {
            ring.pop_front();
        }
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("error-log-writer".into())
            .spawn(move || writer_loop(&path, rx))
            .expect("spawn error log writer thread");
        Self { inner: Mutex::new(ErrorLogInner { ring, file_lines, tx: Some(tx) }) }
    }

    pub(super) fn push(&self, event: &Event) {
        let mut g = self.inner.lock().expect("error log lock");
        g.ring.push_back(event.clone());
        while g.ring.len() > ERROR_LOG_CAP {
            g.ring.pop_front();
        }
        let Some(tx) = g.tx.clone() else { return };
        let cmd = if g.file_lines >= ERROR_LOG_CAP * 2 {
            g.file_lines = g.ring.len();
            Cmd::Rewrite(g.ring.iter().map(line).collect())
        } else {
            g.file_lines += 1;
            Cmd::Append(line(event))
        };
        let _ = tx.send(cmd);
    }

    pub(super) fn snapshot(&self) -> Vec<Event> {
        self.inner.lock().expect("error log lock").ring.iter().cloned().collect()
    }

    pub(super) fn clear(&self) -> usize {
        let mut g = self.inner.lock().expect("error log lock");
        let n = g.ring.len();
        g.ring.clear();
        g.file_lines = 0;
        if let Some(tx) = &g.tx {
            let _ = tx.send(Cmd::Clear);
        }
        n
    }

    /// Wait until everything reported so far is in the file.
    #[cfg(test)]
    pub(super) fn flush(&self) {
        let tx = self.inner.lock().expect("error log lock").tx.clone();
        let (ack_tx, ack_rx) = mpsc::channel();
        if tx.is_some_and(|tx| tx.send(Cmd::Flush(ack_tx)).is_ok()) {
            let _ = ack_rx.recv();
        }
    }
}

fn line(event: &Event) -> String {
    let mut line = serde_json::to_string(event).expect("event serializes");
    line.push('\n');
    line
}

fn writer_loop(path: &Path, rx: Receiver<Cmd>) {
    while let Ok(cmd) = rx.recv() {
        let result = match cmd {
            Cmd::Append(line) => OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
                .and_then(|mut f| f.write_all(line.as_bytes())),
            Cmd::Rewrite(body) => replace_file(path, &body, 0o600),
            Cmd::Clear => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            #[cfg(test)]
            Cmd::Flush(ack) => {
                let _ = ack.send(());
                Ok(())
            }
        };
        if let Err(e) = result {
            tracing::warn!(error = %e, path = %path.display(), "writing error log");
        }
    }
}
