use bytes::Bytes;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::SystemTime;

pub const DEFAULT_RAM_CACHE_MAX_BYTES: i64 = 96 << 20;
pub const DEFAULT_RAM_CACHE_MAX_ITEM_BYTES: i64 = 512 << 10;

#[derive(Debug, Clone)]
pub struct RamEntry {
    pub key: String,
    pub url: String,
    pub header: BTreeMap<String, Vec<String>>,
    pub body: Bytes,
    pub mod_time: SystemTime,
    pub last_access: SystemTime,
    pub loose_query: bool,
    pub size: i64,
}

#[derive(Debug)]
struct Node {
    entry: RamEntry,
    protected: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Default)]
struct ListEnds {
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    bytes: i64,
}

struct SlruInner {
    max_bytes: i64,
    max_item_bytes: i64,
    prob_limit: i64,
    prot_limit: i64,
    prob: ListEnds,
    prot: ListEnds,
    nodes: Vec<Option<Node>>,
    free: Vec<usize>,
    index: HashMap<String, usize>,
}

impl SlruInner {
    fn list_mut(&mut self, protected: bool) -> &mut ListEnds {
        if protected {
            &mut self.prot
        } else {
            &mut self.prob
        }
    }

    fn detach(&mut self, id: usize) {
        let (protected, prev, next, sz) = {
            let n = self.nodes[id].as_ref().expect("valid node");
            (n.protected, n.prev, n.next, n.entry.size)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().expect("prev").next = next;
        } else {
            self.list_mut(protected).head = next;
        }
        if let Some(nx) = next {
            self.nodes[nx].as_mut().expect("next").prev = prev;
        } else {
            self.list_mut(protected).tail = prev;
        }
        {
            let l = self.list_mut(protected);
            l.len -= 1;
            l.bytes -= sz;
        }
        let n = self.nodes[id].as_mut().expect("valid node");
        n.prev = None;
        n.next = None;
    }

    fn push_front(&mut self, id: usize, protected: bool) {
        let old_head = self.list_mut(protected).head;
        let sz = {
            let n = self.nodes[id].as_mut().expect("valid node");
            n.protected = protected;
            n.prev = None;
            n.next = old_head;
            n.entry.size
        };
        if let Some(h) = old_head {
            self.nodes[h].as_mut().expect("head").prev = Some(id);
        } else {
            self.list_mut(protected).tail = Some(id);
        }
        let l = self.list_mut(protected);
        l.head = Some(id);
        l.len += 1;
        l.bytes += sz;
    }

    fn remove_node(&mut self, id: usize) {
        self.detach(id);
        let key = self.nodes[id].take().expect("node").entry.key;
        self.index.remove(&key);
        self.free.push(id);
    }

    fn enforce_budget(&mut self) {
        while self.prot.bytes > self.prot_limit {
            let Some(tail_id) = self.prot.tail else {
                break;
            };
            self.detach(tail_id);
            self.push_front(tail_id, false);
        }
        while self.prob.bytes + self.prot.bytes > self.max_bytes {
            if let Some(tail_id) = self.prob.tail {
                self.remove_node(tail_id);
            } else if let Some(tail_id) = self.prot.tail {
                self.remove_node(tail_id);
            } else {
                break;
            }
        }
    }
}

pub struct SlruCache {
    inner: Mutex<SlruInner>,
}

impl SlruCache {
    pub fn new(max_bytes: i64, max_item_bytes: i64) -> Self {
        let max_bytes = max_bytes.max(0);
        let max_item_bytes = max_item_bytes.max(0);
        let prot_limit = (max_bytes * 3) / 4;
        let prob_limit = max_bytes - prot_limit;
        Self {
            inner: Mutex::new(SlruInner {
                max_bytes,
                max_item_bytes,
                prob_limit,
                prot_limit,
                prob: ListEnds::default(),
                prot: ListEnds::default(),
                nodes: Vec::new(),
                free: Vec::new(),
                index: HashMap::new(),
            }),
        }
    }

    pub fn max_item_bytes(&self) -> i64 {
        self.inner.lock().expect("ram lock").max_item_bytes
    }

    pub fn get(&self, key: &str) -> Option<RamEntry> {
        let mut g = self.inner.lock().expect("ram lock");
        if g.max_bytes <= 0 {
            return None;
        }
        let &id = g.index.get(key)?;
        let protected = g.nodes[id].as_ref()?.protected;
        g.detach(id);
        g.push_front(id, true);
        if !protected {
            g.enforce_budget();
        }
        g.nodes.get(id)?.as_ref().map(|n| n.entry.clone())
    }

    pub fn put(
        &self,
        key: String,
        raw_url: String,
        header: BTreeMap<String, Vec<String>>,
        body: Bytes,
        mod_time: SystemTime,
        loose_query: bool,
    ) {
        let sz = body.len() as i64;
        let mut g = self.inner.lock().expect("ram lock");
        if sz <= 0 || g.max_bytes <= 0 || g.max_item_bytes <= 0 || sz > g.max_item_bytes || sz > g.max_bytes {
            if let Some(&old_id) = g.index.get(&key) {
                g.remove_node(old_id);
            }
            return;
        }
        if let Some(&old_id) = g.index.get(&key) {
            g.remove_node(old_id);
        }
        let entry = RamEntry {
            key: key.clone(),
            url: raw_url,
            header,
            body,
            mod_time,
            last_access: SystemTime::now(),
            loose_query,
            size: sz,
        };
        let node = Node {
            entry,
            protected: false,
            prev: None,
            next: None,
        };
        let id = if let Some(slot) = g.free.pop() {
            g.nodes[slot] = Some(node);
            slot
        } else {
            let slot = g.nodes.len();
            g.nodes.push(Some(node));
            slot
        };
        g.index.insert(key, id);
        g.push_front(id, false);
        g.enforce_budget();
    }

    pub fn touch(&self, key: &str, mod_time: SystemTime) {
        let mut g = self.inner.lock().expect("ram lock");
        if g.max_bytes <= 0 {
            return;
        }
        if let Some(&id) = g.index.get(key) {
            if let Some(n) = g.nodes[id].as_mut() {
                n.entry.mod_time = mod_time;
                if mod_time > n.entry.last_access {
                    n.entry.last_access = mod_time;
                }
            }
        }
    }

    pub fn touch_access(&self, key: &str, access_time: SystemTime) {
        let mut g = self.inner.lock().expect("ram lock");
        if g.max_bytes <= 0 {
            return;
        }
        if let Some(&id) = g.index.get(key) {
            if let Some(n) = g.nodes[id].as_mut() {
                if access_time > n.entry.last_access {
                    n.entry.last_access = access_time;
                }
            }
        }
    }

    pub fn delete(&self, key: &str) {
        let mut g = self.inner.lock().expect("ram lock");
        if let Some(&id) = g.index.get(key) {
            g.remove_node(id);
        }
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().expect("ram lock");
        g.prob = ListEnds::default();
        g.prot = ListEnds::default();
        g.nodes.clear();
        g.free.clear();
        g.index.clear();
    }

    pub fn stats(&self) -> (usize, i64, i64) {
        let g = self.inner.lock().expect("ram lock");
        (g.index.len(), g.prob.bytes + g.prot.bytes, g.max_bytes)
    }

    #[allow(dead_code)]
    pub fn prob_limit(&self) -> i64 {
        self.inner.lock().expect("ram lock").prob_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slru_promotion_and_eviction() {
        let c = SlruCache::new(100, 60);
        let now = SystemTime::now();
        c.put("k1".into(), "u1".into(), BTreeMap::new(), Bytes::from(vec![1u8; 40]), now, false);
        c.put("k2".into(), "u2".into(), BTreeMap::new(), Bytes::from(vec![2u8; 40]), now, false);
        // k1 promoted to protected (40 bytes <= 75 prot_limit)
        assert!(c.get("k1").is_some());
        // Adding k3 (40 bytes) brings total 120 > 100 -> evicts k2 from probation, keeps k1!
        c.put("k3".into(), "u3".into(), BTreeMap::new(), Bytes::from(vec![3u8; 40]), now, false);
        assert!(c.get("k1").is_some());
        assert!(c.get("k2").is_none());
        assert!(c.get("k3").is_some());
        let (items, used, max) = c.stats();
        assert_eq!(items, 2);
        assert_eq!(used, 80);
        assert_eq!(max, 100);
    }
}
