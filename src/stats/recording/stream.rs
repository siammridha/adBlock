//! The page's end of a capture: unpacks what is waiting, one piece at a time, as
//! fast as the page takes it.
//!
//! A frame is two big-endian `u32` lengths, a JSON head and a payload.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::FutureExt;
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{interval, Interval, MissedTickBehavior};

use super::inflate::{Trouble, Unpacker};
use super::websocket::Reader;
use super::{Msg, Part, Recorder, Session};

/// How often the page hears how much is waiting. It also takes a quiet
/// connection as lost when this stops.
const STATUS_EVERY: Duration = Duration::from_secs(1);

/// What the last message left to do.
enum Work {
    Body { id: u64, part: Part, at: u64 },
    Socket { id: u64, from_client: bool, at: u64 },
    End { id: u64, head: String },
}

/// A running capture. Dropping it ends the capture.
pub struct CaptureStream {
    recorder: Arc<Recorder>,
    session: Arc<Session>,
    rx: UnboundedReceiver<Msg>,
    status: Interval,
    bodies: HashMap<(u64, Part), Unpacker>,
    /// The client's side of a connection, then the server's.
    sockets: HashMap<u64, [Reader; 2]>,
    work: Option<Work>,
    /// Size of the message being worked on.
    taking: u64,
    ready: VecDeque<Bytes>,
    over: bool,
}

impl Drop for CaptureStream {
    fn drop(&mut self) {
        self.recorder.release(&self.session);
    }
}

fn frame(head: &str, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(8 + head.len() + payload.len());
    out.put_u32(head.len() as u32);
    out.put_u32(payload.len() as u32);
    out.put_slice(head.as_bytes());
    out.put_slice(payload);
    out.freeze()
}

fn side(from_client: bool) -> &'static str {
    if from_client {
        "client"
    } else {
        "server"
    }
}

fn note(id: u64, part: Value, note: &str) -> Bytes {
    frame(&json!({ "t": "note", "id": id, "part": part, "note": note }).to_string(), &[])
}

impl CaptureStream {
    pub(super) fn new(
        recorder: Arc<Recorder>,
        session: Arc<Session>,
        rx: UnboundedReceiver<Msg>,
    ) -> Self {
        let mut status = interval(STATUS_EVERY);
        status.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            recorder,
            session,
            rx,
            status,
            bodies: HashMap::new(),
            sockets: HashMap::new(),
            work: None,
            taking: 0,
            ready: VecDeque::new(),
            over: false,
        }
    }

    /// The next frame for the page, or `None` when the capture is over.
    pub async fn next(&mut self) -> Option<Bytes> {
        loop {
            if self.status.tick().now_or_never().is_some() {
                return Some(self.status());
            }
            if let Some(frame) = self.ready.pop_front() {
                return Some(frame);
            }
            if self.over {
                return None;
            }
            if let Some(work) = self.work.take() {
                if let Some(frame) = self.carry_on(&work) {
                    self.work = Some(work);
                    return Some(frame);
                }
                if let Work::End { head, .. } = work {
                    self.ready.push_back(frame(&head, &[]));
                }
                self.taken();
                continue;
            }
            tokio::select! {
                _ = self.status.tick() => return Some(self.status()),
                msg = self.rx.recv() => match msg {
                    Some(msg) => self.take(msg),
                    None => self.over = true,
                },
            }
        }
    }

    fn status(&self) -> Bytes {
        let tunnels: Vec<_> = self
            .session
            .open_tunnels()
            .iter()
            .map(|(id, n)| (*id, n[0].load(Ordering::Relaxed), n[1].load(Ordering::Relaxed)))
            .collect();
        let waiting = self.session.waiting.load(Ordering::Relaxed);
        let head = json!({ "t": "status", "waiting": waiting, "tunnels": tunnels });
        frame(&head.to_string(), &[])
    }

    fn take(&mut self, msg: Msg) {
        self.taking = msg.size();
        match msg {
            Msg::Frame(head) => self.ready.push_back(frame(&head, &[])),
            Msg::Opened { id, part, encoding } => {
                self.bodies.insert((id, part), Unpacker::new(&encoding));
            }
            Msg::Body { id, part, at, bytes } => {
                self.bodies.entry((id, part)).or_default().push(bytes);
                self.work = Some(Work::Body { id, part, at });
            }
            Msg::Switched { id, websocket, extensions } => {
                let reader = |from_client| match websocket {
                    true => Reader::websocket(&extensions, from_client),
                    false => Reader::raw(),
                };
                self.sockets.insert(id, [reader(true), reader(false)]);
            }
            Msg::Carried { id, from_client, at, bytes } => {
                if let Some(readers) = self.sockets.get_mut(&id) {
                    readers[usize::from(!from_client)].push(&bytes);
                }
                self.work = Some(Work::Socket { id, from_client, at });
            }
            Msg::End { id, head } => self.work = Some(Work::End { id, head }),
            Msg::Done => {
                self.ready.push_back(frame(&json!({ "t": "done" }).to_string(), &[]));
                self.over = true;
                self.recorder.release(&self.session);
            }
        }
        if self.work.is_none() {
            self.taken();
        }
    }

    fn taken(&mut self) {
        self.session.waiting.fetch_sub(self.taking, Ordering::Relaxed);
        self.taking = 0;
    }

    /// The next frame this work gives, `None` when it is finished.
    fn carry_on(&mut self, work: &Work) -> Option<Bytes> {
        match *work {
            Work::Body { id, part, at } => self.body_piece(id, part, Some(at)),
            Work::Socket { id, from_client, at } => {
                let readers = self.sockets.get_mut(&id)?;
                let piece = readers[usize::from(!from_client)].next()?;
                let head = json!({
                    "t": "ws",
                    "id": id,
                    "at": at,
                    "from": side(from_client),
                    "kind": piece.kind,
                    "last": piece.last,
                });
                Some(frame(&head.to_string(), &piece.bytes))
            }
            Work::End { id, .. } => {
                for part in Part::ALL {
                    let Some(body) = self.bodies.get_mut(&(id, part)) else { continue };
                    body.finish();
                    if let Some(frame) = self.body_piece(id, part, None) {
                        return Some(frame);
                    }
                    let trouble = self.bodies.remove(&(id, part)).and_then(|b| b.trouble());
                    if let Some(trouble) = trouble {
                        let what = match trouble {
                            Trouble::Packed => "raw",
                            Trouble::Cut => "cut",
                        };
                        return Some(note(id, json!(part), what));
                    }
                }
                let readers = self.sockets.remove(&id)?;
                for (reader, from_client) in readers.iter().zip([true, false]) {
                    if reader.partial() {
                        self.ready.push_back(note(id, json!(side(from_client)), "cut"));
                    }
                }
                None
            }
        }
    }

    fn body_piece(&mut self, id: u64, part: Part, at: Option<u64>) -> Option<Bytes> {
        let piece = self.bodies.get_mut(&(id, part))?.next()?;
        let head = json!({ "t": "data", "id": id, "part": part, "at": at });
        Some(frame(&head.to_string(), &piece))
    }
}
