//! How a caller says it no longer wants an answer. The caller holds a
//! `Waiting`; dropping it hangs up, and the work Adblock is doing for that
//! caller — including a model run already in progress — stops.

use ort::session::RunOptions;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Line {
    gone: AtomicBool,
    run: Mutex<Option<Arc<RunOptions>>>,
}

/// Held by the caller for as long as it wants the answer. Dropping it is the
/// hang-up.
pub struct Waiting(Hangup);

/// What Adblock listens to. Cloned off a `Waiting`; `default()` is a line
/// nobody hangs up.
#[derive(Clone, Default)]
pub struct Hangup(Arc<Line>);

impl Waiting {
    pub fn new() -> Self {
        Self(Hangup::default())
    }

    pub fn hangup(&self) -> Hangup {
        self.0.clone()
    }
}

impl Default for Waiting {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let line = &(self.0).0;
        line.gone.store(true, Ordering::SeqCst);
        if let Some(run) = line.run.lock().ok().and_then(|r| r.clone()) {
            let _ = run.terminate();
        }
    }
}

impl Hangup {
    pub(crate) fn gone(&self) -> bool {
        self.0.gone.load(Ordering::SeqCst)
    }

    /// Make `run` the model run a hang-up has to stop. Checked after it is
    /// stored, so a hang-up that landed just before still ends this run.
    pub(crate) fn attach(&self, run: &Arc<RunOptions>) {
        if let Ok(mut slot) = self.0.run.lock() {
            *slot = Some(run.clone());
        }
        if self.gone() {
            let _ = run.terminate();
        }
    }

    pub(crate) fn detach(&self) {
        if let Ok(mut slot) = self.0.run.lock() {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_the_waiting_hangs_up_every_clone() {
        let waiting = Waiting::new();
        let (a, b) = (waiting.hangup(), waiting.hangup());
        assert!(!a.gone() && !b.gone());
        drop(waiting);
        assert!(a.gone() && b.gone());
    }

    #[test]
    fn a_default_line_is_never_hung_up() {
        assert!(!Hangup::default().gone());
    }
}
