//! Connections to sites that wait between requests, to be used again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::handshake::{H2Conn, Sender};

pub(super) type PoolKey = (String, u16, bool);

/// A connection that can wait in the pool between requests.
pub(super) trait Idle {
    fn is_live(&self) -> bool;
}

/// A sender, and whether its handshake used ECH.
impl Idle for (Sender, bool) {
    fn is_live(&self) -> bool {
        !self.0.is_closed()
    }
}

impl Idle for H2Conn {
    fn is_live(&self) -> bool {
        !self.0.is_closed()
    }
}

pub(super) struct Waiting<C> {
    pub(super) conn: C,
    pub(super) since: Instant,
}

impl<C: Idle> Waiting<C> {
    pub(super) fn new(conn: C) -> Self {
        Self { conn, since: Instant::now() }
    }

    pub(super) fn usable(&self) -> bool {
        self.conn.is_live() && self.since.elapsed() < IDLE_TIMEOUT
    }
}

pub(super) struct Pool<C = (Sender, bool)> {
    pub(super) idle: Mutex<HashMap<PoolKey, Vec<Waiting<C>>>>,
}

const MAX_IDLE_PER_HOST: usize = 8;
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// The longest wait after which a connection is still used for a request that can't
/// be sent twice. Servers close connections left idle for longer than this.
pub(super) const FRESH: Duration = Duration::from_secs(2);

impl<C: Idle> Pool<C> {
    pub(super) fn new() -> Self {
        Self { idle: Mutex::new(HashMap::new()) }
    }

    /// The newest connection that still works, unless it waited `max_idle` or longer.
    pub(super) fn checkout(&self, key: &PoolKey, max_idle: Duration) -> Option<C> {
        let mut idle = self.idle.lock().expect("pool lock");
        let v = idle.get_mut(key)?;
        if v.last()?.since.elapsed() >= max_idle {
            return None;
        }
        std::iter::from_fn(|| v.pop()).find(Waiting::usable).map(|w| w.conn)
    }

    pub(super) fn park(&self, key: PoolKey, conn: C) {
        let mut idle = self.idle.lock().expect("pool lock");
        idle.retain(|_, v| {
            v.retain(Waiting::usable);
            !v.is_empty()
        });
        let v = idle.entry(key).or_default();
        if v.len() < MAX_IDLE_PER_HOST {
            v.push(Waiting::new(conn));
        }
    }
}

impl Pool {
    pub(super) fn park_when_ready(self: &Arc<Self>, key: PoolKey, mut sender: Sender, ech: bool) {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            if sender.ready().await.is_ok() && !sender.is_closed() {
                pool.park(key, (sender, ech));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeConn {
        id: u32,
        live: bool,
    }

    impl Idle for FakeConn {
        fn is_live(&self) -> bool {
            self.live
        }
    }

    fn key() -> PoolKey {
        ("h.example".into(), 443, true)
    }

    #[test]
    fn checkout_is_newest_first_and_skips_closed_connections() {
        let pool: Pool<FakeConn> = Pool::new();
        for (id, live) in [(1, true), (2, true), (3, false)] {
            pool.park(key(), FakeConn { id, live });
        }
        assert_eq!(pool.checkout(&key(), IDLE_TIMEOUT).unwrap().id, 2);
        assert_eq!(pool.checkout(&key(), IDLE_TIMEOUT).unwrap().id, 1);
        assert!(pool.checkout(&key(), IDLE_TIMEOUT).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connections_expire_and_take_their_site_with_them() {
        let pool: Pool<FakeConn> = Pool::new();
        pool.park(key(), FakeConn { id: 1, live: true });
        tokio::time::advance(FRESH).await;
        assert!(pool.checkout(&key(), FRESH).is_none(), "too old for a POST");
        assert_eq!(pool.checkout(&key(), IDLE_TIMEOUT).unwrap().id, 1);

        pool.park(key(), FakeConn { id: 2, live: true });
        tokio::time::advance(IDLE_TIMEOUT).await;
        pool.park(("other.example".into(), 443, true), FakeConn { id: 3, live: true });
        assert_eq!(pool.idle.lock().unwrap().len(), 1);
    }

    #[test]
    fn park_caps_idle_connections_per_host() {
        let pool: Pool<FakeConn> = Pool::new();
        for i in 0..2 * MAX_IDLE_PER_HOST as u32 {
            pool.park(key(), FakeConn { id: i, live: true });
        }
        let mut count = 0;
        while pool.checkout(&key(), IDLE_TIMEOUT).is_some() {
            count += 1;
        }
        assert_eq!(count, MAX_IDLE_PER_HOST);
    }
}
