//! LRU cache for DNS responses with TTL tracking.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::Record;
use lru::LruCache;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct CacheStatus {
    pub entries: usize,
    pub capacity: usize,
    pub override_min_ttl_secs: u32,
    pub override_max_ttl_secs: u32,
    pub hits: u64,
    pub misses: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    name: String,
    qtype: u16,
    qclass: u16,
}

impl Key {
    pub fn of(query: &Query) -> Self {
        Self {
            name: query.name().to_ascii().to_ascii_lowercase(),
            qtype: query.query_type().into(),
            qclass: query.query_class().into(),
        }
    }
}

struct Entry {
    response: Arc<Message>,
    bytes: usize,
    stored: Instant,
    expires: Instant,
}

const EMPTY_RESPONSE_TTL: Duration = Duration::from_secs(30);
/// The longest an answer is kept when no maximum is set.
const DEFAULT_MAX_TTL: u32 = 24 * 60 * 60;
/// The most memory the answers may take, whatever number of entries is allowed.
const MAX_BYTES: usize = 64 * 1024 * 1024;

struct Entries {
    lru: LruCache<Key, Entry>,
    /// 0 switches the cache off.
    capacity: usize,
    bytes: usize,
}

impl Entries {
    fn insert(&mut self, key: Key, entry: Entry) {
        self.bytes += entry.bytes;
        if let Some(old) = self.lru.put(key, entry) {
            self.bytes -= old.bytes;
        }
        self.trim();
    }

    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.lru.pop(key) {
            self.bytes -= old.bytes;
        }
    }

    fn trim(&mut self) {
        while self.lru.len() > self.capacity || self.bytes > MAX_BYTES {
            let Some((_, old)) = self.lru.pop_lru() else { break };
            self.bytes -= old.bytes;
        }
    }
}

pub struct DnsCache {
    entries: Mutex<Entries>,
    min_ttl: AtomicU32,
    max_ttl: AtomicU32,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl DnsCache {
    pub fn new(capacity: usize, min_ttl: u32, max_ttl: u32) -> Self {
        Self {
            entries: Mutex::new(Entries { lru: LruCache::unbounded(), capacity, bytes: 0 }),
            min_ttl: AtomicU32::new(min_ttl),
            max_ttl: AtomicU32::new(max_ttl),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn set_config(&self, capacity: usize, min_ttl: u32, max_ttl: u32) {
        self.min_ttl.store(min_ttl, Ordering::Relaxed);
        self.max_ttl.store(max_ttl, Ordering::Relaxed);
        let mut entries = self.entries.lock().expect("dns cache lock");
        entries.capacity = capacity;
        entries.trim();
    }

    pub fn get(&self, key: &Key) -> Option<Message> {
        let hit = {
            let mut entries = self.entries.lock().expect("dns cache lock");
            match entries.lru.get(key) {
                Some(e) if e.expires > Instant::now() => Some((e.response.clone(), e.stored)),
                Some(_) => {
                    entries.remove(key);
                    None
                }
                None => None,
            }
        };
        match &hit {
            Some(_) => self.hits.fetch_add(1, Ordering::Relaxed),
            None => self.misses.fetch_add(1, Ordering::Relaxed),
        };
        let (response, stored) = hit?;
        let age = stored.elapsed().as_secs() as u32;
        let mut msg = Arc::unwrap_or_clone(response);
        for r in records_mut(&mut msg) {
            r.ttl = r.ttl.saturating_sub(age).max(1);
        }
        Some(msg)
    }

    pub fn put(&self, key: Key, mut response: Arc<Message>) {
        if response.metadata.truncation
            || !matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            return;
        }
        // A minimum of 0 leaves short TTLs alone.
        let min_ttl = self.min_ttl.load(Ordering::Relaxed);
        let max_ttl = match self.max_ttl.load(Ordering::Relaxed) {
            0 => DEFAULT_MAX_TTL.max(min_ttl),
            max => max,
        };
        let clamped = |ttl: u32| ttl.max(min_ttl).min(max_ttl);
        if records(&response).any(|r| clamped(r.ttl) != r.ttl) {
            for r in records_mut(Arc::make_mut(&mut response)) {
                r.ttl = clamped(r.ttl);
            }
        }
        let now = Instant::now();
        let expires = match records(&response).map(|r| r.ttl).min() {
            Some(ttl) => now + Duration::from_secs(u64::from(ttl)),
            None => now + EMPTY_RESPONSE_TTL,
        };
        let bytes = memory_use(&response);
        self.entries
            .lock()
            .expect("dns cache lock")
            .insert(key, Entry { response, bytes, stored: now, expires });
    }

    pub fn clear(&self) -> usize {
        let mut entries = self.entries.lock().expect("dns cache lock");
        let n = entries.lru.len();
        entries.lru.clear();
        entries.bytes = 0;
        n
    }

    fn len(&self) -> usize {
        self.entries.lock().expect("dns cache lock").lru.len()
    }

    pub fn capacity(&self) -> usize {
        self.entries.lock().expect("dns cache lock").capacity
    }

    pub fn min_ttl(&self) -> u32 {
        self.min_ttl.load(Ordering::Relaxed)
    }

    pub fn max_ttl(&self) -> u32 {
        self.max_ttl.load(Ordering::Relaxed)
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> CacheStatus {
        CacheStatus {
            entries: self.len(),
            capacity: self.capacity(),
            override_min_ttl_secs: self.min_ttl(),
            override_max_ttl_secs: self.max_ttl(),
            hits: self.hits(),
            misses: self.misses(),
        }
    }
}

/// Roughly what an unpacked answer takes in memory, which is far more than its
/// size on the wire.
fn memory_use(msg: &Message) -> usize {
    let wire = msg.to_vec().map_or(0, |w| w.len());
    size_of::<Entry>() + size_of::<Message>() + records(msg).count() * size_of::<Record>() + 2 * wire
}

fn records(msg: &Message) -> impl Iterator<Item = &Record> {
    msg.answers.iter().chain(&msg.authorities).chain(&msg.additionals)
}

fn records_mut(msg: &mut Message) -> impl Iterator<Item = &mut Record> {
    msg.answers
        .iter_mut()
        .chain(msg.authorities.iter_mut())
        .chain(msg.additionals.iter_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, RecordType};
    use std::str::FromStr;

    fn query(name: &str, qtype: RecordType) -> Query {
        Query::query(Name::from_str(name).unwrap(), qtype)
    }

    fn response(name: &str, ttl: u32) -> Arc<Message> {
        let mut msg = Message::response(1, OpCode::Query);
        msg.add_answer(Record::from_rdata(
            Name::from_str(name).unwrap(),
            ttl,
            RData::A(A::new(93, 184, 216, 34)),
        ));
        Arc::new(msg)
    }

    #[test]
    fn hit_returns_stored_response_and_counts() {
        let cache = DnsCache::new(8, 0, 3600);
        let q = query("example.com.", RecordType::A);
        assert!(cache.get(&Key::of(&q)).is_none());
        cache.put(Key::of(&q), response("example.com.", 300));
        let hit = cache.get(&Key::of(&q)).expect("cached");
        assert_eq!(hit.answers.len(), 1);
        assert!(hit.answers[0].ttl <= 300 && hit.answers[0].ttl > 0);
        assert_eq!((cache.hits(), cache.misses()), (1, 1));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn keys_are_case_insensitive_but_type_specific() {
        let cache = DnsCache::new(8, 0, 3600);
        let q = query("Example.COM.", RecordType::A);
        cache.put(Key::of(&q), response("example.com.", 300));
        assert!(cache.get(&Key::of(&query("example.com.", RecordType::A))).is_some());
        assert!(cache.get(&Key::of(&query("example.com.", RecordType::AAAA))).is_none());
    }

    #[test]
    fn ttl_clamps_apply_on_store() {
        let cache = DnsCache::new(8, 60, 120);
        let q = query("short.example.", RecordType::A);
        cache.put(Key::of(&q), response("short.example.", 5));
        assert!(cache.get(&Key::of(&q)).unwrap().answers[0].ttl >= 59);
        let q = query("long.example.", RecordType::A);
        cache.put(Key::of(&q), response("long.example.", 979_999));
        assert!(cache.get(&Key::of(&q)).unwrap().answers[0].ttl <= 120);
    }

    #[test]
    fn zero_bounds_leave_record_ttl_untouched_up_to_a_day() {
        // With max_ttl 0 the ceiling is one day; min_ttl 0 disables the floor.
        let cache = DnsCache::new(8, 0, 0);
        let q = query("big.example.", RecordType::A);
        cache.put(Key::of(&q), response("big.example.", 80_000));
        assert!(cache.get(&Key::of(&q)).unwrap().answers[0].ttl >= 79_999);
        let forever = query("forever.example.", RecordType::A);
        cache.put(Key::of(&forever), response("forever.example.", u32::MAX));
        assert!(cache.get(&Key::of(&forever)).unwrap().answers[0].ttl <= DEFAULT_MAX_TTL);

        // Only the floor active: a short TTL is raised, a long one is left alone.
        let cache = DnsCache::new(8, 60, 0);
        let short = query("short.example.", RecordType::A);
        cache.put(Key::of(&short), response("short.example.", 5));
        assert!(cache.get(&Key::of(&short)).unwrap().answers[0].ttl >= 59);
        let long = query("long.example.", RecordType::A);
        cache.put(Key::of(&long), response("long.example.", 80_000));
        assert!(cache.get(&Key::of(&long)).unwrap().answers[0].ttl >= 79_999);
    }

    #[test]
    fn servfail_and_truncated_are_not_cached() {
        let cache = DnsCache::new(8, 0, 3600);
        let q = query("down.example.", RecordType::A);
        let mut bad = response("down.example.", 300);
        Arc::make_mut(&mut bad).metadata.response_code = ResponseCode::ServFail;
        cache.put(Key::of(&q), bad);
        assert!(cache.get(&Key::of(&q)).is_none());
        let mut trunc = response("down.example.", 300);
        Arc::make_mut(&mut trunc).metadata.truncation = true;
        cache.put(Key::of(&q), trunc);
        assert!(cache.get(&Key::of(&q)).is_none());
    }

    #[test]
    fn zero_capacity_disables_the_cache() {
        let cache = DnsCache::new(0, 0, 3600);
        let q = query("example.com.", RecordType::A);
        cache.put(Key::of(&q), response("example.com.", 300));
        assert!(cache.get(&Key::of(&q)).is_none());
        assert_eq!((cache.len(), cache.capacity()), (0, 0));
    }

    #[test]
    fn set_config_resizes_live_keeping_entries_and_counters() {
        let cache = DnsCache::new(8, 0, 3600);
        for name in ["a.example.", "b.example.", "c.example."] {
            cache.put(Key::of(&query(name, RecordType::A)), response(name, 300));
        }
        assert!(cache.get(&Key::of(&query("a.example.", RecordType::A))).is_some());

        cache.set_config(2, 60, 120);
        assert_eq!((cache.len(), cache.capacity()), (2, 2));
        assert_eq!(cache.hits(), 1);
        assert_eq!((cache.min_ttl(), cache.max_ttl()), (60, 120));
        cache.put(Key::of(&query("d.example.", RecordType::A)), response("d.example.", 5));
        assert!(cache.get(&Key::of(&query("d.example.", RecordType::A))).unwrap().answers[0].ttl >= 59);

        cache.set_config(0, 60, 120);
        assert_eq!((cache.len(), cache.capacity()), (0, 0));
        cache.put(Key::of(&query("e.example.", RecordType::A)), response("e.example.", 300));
        assert!(cache.get(&Key::of(&query("e.example.", RecordType::A))).is_none());
        cache.set_config(4, 60, 120);
        assert_eq!((cache.len(), cache.capacity()), (0, 4));
    }

    #[test]
    fn lru_evicts_oldest_when_full() {
        let cache = DnsCache::new(2, 0, 3600);
        for name in ["a.example.", "b.example.", "c.example."] {
            cache.put(Key::of(&query(name, RecordType::A)), response(name, 300));
        }
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&Key::of(&query("a.example.", RecordType::A))).is_none());
        assert!(cache.get(&Key::of(&query("c.example.", RecordType::A))).is_some());
    }

    #[test]
    fn large_answers_are_dropped_by_memory_use_not_by_count() {
        let cache = DnsCache::new(100_000, 0, 3600);
        let mut big = Message::response(1, OpCode::Query);
        for i in 0..4000u32 {
            big.add_answer(Record::from_rdata(
                Name::from_str("big.example.").unwrap(),
                300,
                RData::A(A(i.into())),
            ));
        }
        let big = Arc::new(big);
        let fits = MAX_BYTES / memory_use(&big);
        for i in 0..fits + 20 {
            let q = query(&format!("n{i}.example."), RecordType::A);
            cache.put(Key::of(&q), big.clone());
        }
        assert_eq!(cache.len(), fits);
        assert!(cache.entries.lock().unwrap().bytes <= MAX_BYTES);
        cache.clear();
        assert_eq!(cache.entries.lock().unwrap().bytes, 0);
    }
}
