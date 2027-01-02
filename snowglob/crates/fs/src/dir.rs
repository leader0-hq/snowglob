//! Persistent directory: a radix trie over a 63-bit hash of the name whose leaves are flat arrays,
//! split when they overflow. A small directory is one leaf (two memcpys to copy), a big one shares
//! all but one path. Iteration is in hash order and the hash is the readdir cookie, so cookies stay
//! valid whatever is inserted or removed.
use crate::{Ino, Kind};
use snowglob_flake::held::Held;
use std::sync::Arc;

const LEAF_MAX: usize = 64;

/// SipHash-1-3 with a fixed key: deterministic across hosts, and not known to allow cheap
/// multi-collisions, so a guest cannot degrade the trie.
pub fn siphash13(data: &[u8]) -> u64 {
    let (k0, k1) = (0x6d6f_7465_2d66_732du64, 0x6469_722d_6861_7368u64);
    let mut v = [k0 ^ 0x736f_6d65_7073_6575, k1 ^ 0x646f_7261_6e64_6f6d, k0 ^ 0x6c79_6765_6e65_7261, k1 ^ 0x7465_6462_7974_6573];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[2] = v[2].wrapping_add(v[3]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[1]);
        v[0] = v[0].wrapping_add(v[3]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].rotate_left(32);
    }
    let (chunks, remainder) = data.as_chunks::<8>();
    for c in chunks {
        let m = u64::from_le_bytes(*c);
        v[3] ^= m;
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = [0u8; 8];
    last[..remainder.len()].copy_from_slice(remainder);
    last[7] = data.len() as u8;
    let m = u64::from_le_bytes(last);
    v[3] ^= m;
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    round(&mut v);
    round(&mut v);
    round(&mut v);
    v[0] ^ v[1] ^ v[2] ^ v[3]
}
/// Trie key of a name. The low bit is clear and the value is above the keys of "." and "..".
pub fn key(name: &[u8]) -> u64 {
    (siphash13(name) & !1).max(8)
}

#[derive(Clone, Copy)]
struct Ent {
    key: u64,
    ino: Ino,
    off: u32,
    len: u8,
    kind: Kind,
}
#[derive(Clone, Default)]
struct Leaf {
    ents: Vec<Ent>,
    names: Vec<u8>,
    held: Held,
}
impl Leaf {
    fn find(&self, k: u64) -> Result<usize, usize> {
        self.ents.binary_search_by_key(&k, |e| e.key)
    }
    fn name(&self, e: &Ent) -> &[u8] {
        &self.names[e.off as usize..][..e.len as usize]
    }
    fn put(&mut self, at: usize, key: u64, name: &[u8], ino: Ino, kind: Kind) {
        let off = self.names.len() as u32;
        self.names.extend_from_slice(name);
        self.ents.insert(at, Ent { key, ino, off, len: name.len() as u8, kind });
        self.held.set(size_of::<Node>() + self.ents.capacity() * size_of::<Ent>() + self.names.capacity());
    }
}
#[derive(Clone)]
enum Node {
    Inner([Option<Arc<Node>>; 16]),
    Leaf(Leaf),
}
fn digit(k: u64, depth: u32) -> usize {
    (k >> (60 - 4 * depth)) as usize & 15
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub key: u64,
    pub name: &'a [u8],
    pub ino: Ino,
    pub kind: Kind,
}

#[derive(Clone, Default)]
pub struct Dir {
    root: Option<Arc<Node>>,
    len: usize,
}

impl Dir {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn same(&self, o: &Dir) -> bool {
        match (&self.root, &o.root) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
    pub fn by_key(&self, k: u64) -> Option<Entry<'_>> {
        let mut n = self.root.as_deref()?;
        let mut depth = 0;
        loop {
            match n {
                Node::Inner(c) => n = c[digit(k, depth)].as_deref()?,
                Node::Leaf(l) => {
                    let e = &l.ents[l.find(k).ok()?];
                    return Some(Entry { key: k, name: l.name(e), ino: e.ino, kind: e.kind });
                }
            }
            depth += 1;
        }
    }
    pub fn get(&self, name: &[u8]) -> Option<(Ino, Kind)> {
        self.by_key(key(name)).filter(|e| e.name == name).map(|e| (e.ino, e.kind))
    }

    /// Point `name` at `ino`, adding it if needed. Fails only if another name has the same key.
    pub fn insert(&mut self, name: &[u8], ino: Ino, kind: Kind) -> Result<(), ()> {
        debug_assert!(name.len() <= 255);
        let k = key(name);
        if self.by_key(k).is_some_and(|e| e.name != name) {
            return Err(());
        }
        let mut n = Arc::make_mut(self.root.get_or_insert_with(|| Arc::new(Node::Leaf(Leaf::default()))));
        let mut depth = 0;
        loop {
            // 16 distinct keys at most share the 60 bits above the last digit.
            if matches!(n, Node::Leaf(l) if l.ents.len() >= LEAF_MAX && l.find(k).is_err()) {
                *n = split(n, depth);
            }
            match n {
                Node::Inner(c) => {
                    n = Arc::make_mut(c[digit(k, depth)].get_or_insert_with(|| Arc::new(Node::Leaf(Leaf::default()))));
                    depth += 1;
                }
                Node::Leaf(l) => {
                    match l.find(k) {
                        Ok(i) => (l.ents[i].ino, l.ents[i].kind) = (ino, kind),
                        Err(i) => {
                            l.put(i, k, name, ino, kind);
                            self.len += 1;
                        }
                    }
                    return Ok(());
                }
            }
        }
    }

    pub fn remove(&mut self, name: &[u8]) -> Option<(Ino, Kind)> {
        let r = self.get(name)?;
        if rm(Arc::make_mut(self.root.as_mut()?), key(name), 0) {
            self.root = None;
        }
        self.len -= 1;
        Some(r)
    }

    /// Whether adding `name` would fail because another name has its key.
    pub fn clashes(&self, name: &[u8]) -> bool {
        self.by_key(key(name)).is_some_and(|e| e.name != name)
    }

    /// Entries added or changed since `old`, then keys removed. Shared subtrees are skipped.
    pub fn diff<'a>(&'a self, old: &'a Dir) -> (Vec<Entry<'a>>, Vec<u64>) {
        let (mut put, mut del) = (Vec::new(), Vec::new());
        diff(self.root.as_ref(), old.root.as_ref(), &mut put, &mut del);
        (put, del)
    }

    /// Entries whose key is at least `from`, ascending.
    pub fn iter_from(&self, from: u64) -> Iter<'_> {
        Iter { dir: self, leaf: self.root.as_deref().and_then(|r| seek(r, from, 0)) }
    }
}
fn split(n: &Node, depth: u32) -> Node {
    let mut c: [Option<Arc<Node>>; 16] = std::array::from_fn(|_| None);
    if let Node::Leaf(l) = n {
        for run in l.ents.chunk_by(|a, b| digit(a.key, depth) == digit(b.key, depth)) {
            let mut k = Leaf::default();
            for e in run {
                k.put(k.ents.len(), e.key, l.name(e), e.ino, e.kind);
            }
            c[digit(run[0].key, depth)] = Some(Arc::new(Node::Leaf(k)));
        }
    }
    Node::Inner(c)
}
/// Remove a key known to exist; true if the node is now empty.
fn rm(n: &mut Node, k: u64, depth: u32) -> bool {
    match n {
        Node::Leaf(l) => {
            if let Ok(i) = l.find(k) {
                let e = l.ents.remove(i);
                l.names.drain(e.off as usize..e.off as usize + e.len as usize);
                l.ents.iter_mut().filter(|x| x.off > e.off).for_each(|x| x.off -= e.len as u32);
            }
            l.ents.is_empty()
        }
        Node::Inner(c) => {
            let d = digit(k, depth);
            if let Some(child) = &mut c[d] {
                if rm(Arc::make_mut(child), k, depth + 1) {
                    c[d] = None;
                }
            }
            c.iter().all(Option::is_none)
        }
    }
}
fn all<'a>(n: Option<&'a Arc<Node>>, out: &mut Vec<Entry<'a>>) {
    match n.map(|n| &**n) {
        None => {}
        Some(Node::Leaf(l)) => out.extend(l.ents.iter().map(|e| Entry { key: e.key, name: l.name(e), ino: e.ino, kind: e.kind })),
        Some(Node::Inner(c)) => c.iter().for_each(|k| all(k.as_ref(), out)),
    }
}
fn diff<'a>(a: Option<&'a Arc<Node>>, b: Option<&'a Arc<Node>>, put: &mut Vec<Entry<'a>>, del: &mut Vec<u64>) {
    if let (Some(x), Some(y)) = (a, b) {
        if Arc::ptr_eq(x, y) {
            return;
        }
        if let (Node::Inner(x), Node::Inner(y)) = (&**x, &**y) {
            return x.iter().zip(y).for_each(|(x, y)| diff(x.as_ref(), y.as_ref(), put, del));
        }
    }
    let (mut new, mut old) = (Vec::new(), Vec::new());
    all(a, &mut new);
    all(b, &mut old);
    // Both are sorted by key.
    del.extend(old.iter().filter(|e| new.binary_search_by_key(&e.key, |n| n.key).is_err()).map(|e| e.key));
    put.extend(new.into_iter().filter(|e| old.binary_search_by_key(&e.key, |o| o.key).map_or(true, |i| old[i] != *e)));
}
/// First entry with key >= `from` below `n`.
fn seek(n: &Node, from: u64, depth: u32) -> Option<(&Leaf, usize)> {
    match n {
        Node::Leaf(l) => {
            let i = l.ents.partition_point(|e| e.key < from);
            (i < l.ents.len()).then_some((l, i))
        }
        Node::Inner(c) => {
            let d = digit(from, depth);
            let hit = c[d].as_deref().and_then(|k| seek(k, from, depth + 1));
            hit.or_else(|| c[d + 1..].iter().flatten().find_map(|k| seek(k, 0, depth + 1)))
        }
    }
}

#[derive(Clone)]
pub struct Iter<'a> {
    dir: &'a Dir,
    leaf: Option<(&'a Leaf, usize)>,
}
impl<'a> Iterator for Iter<'a> {
    type Item = Entry<'a>;
    fn next(&mut self) -> Option<Entry<'a>> {
        let (l, i) = self.leaf?;
        let e = &l.ents[i];
        self.leaf =
            if i + 1 < l.ents.len() { Some((l, i + 1)) } else { e.key.checked_add(1).and_then(|k| seek(self.dir.root.as_deref()?, k, 0)) };
        Some(Entry { key: e.key, name: l.name(e), ino: e.ino, kind: e.kind })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn matches_btreemap_across_clones() {
        let mut s = 88172645463325252u64;
        let mut rnd = move |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        };
        let mut live: Vec<(Dir, BTreeMap<Vec<u8>, u64>)> = vec![Default::default()];
        for step in 0..200_000u64 {
            let i = rnd(live.len() as u64) as usize;
            let grow = step / 50_000 % 2 == 0;
            let name = format!("n{}{}", rnd(5000), "x".repeat(rnd(3) as usize)).into_bytes();
            if rnd(10) < if grow { 6 } else { 3 } {
                live[i].0.insert(&name, step, Kind::File).unwrap();
                live[i].1.insert(name, step);
            } else {
                assert_eq!(live[i].0.remove(&name).map(|x| x.0), live[i].1.remove(&name));
            }
            if rnd(300) == 0 {
                let c = live[i].clone();
                if live.len() < 5 {
                    live.push(c)
                } else {
                    live[(i + 1) % 5] = c
                }
            }
            if step % 4999 == 0 {
                let (a, b) = (&live[i], &live[(i + 1) % live.len()]);
                let mut patched = b.0.clone();
                let (put, del) = a.0.diff(&b.0);
                for k in del {
                    let n = b.0.by_key(k).unwrap().name;
                    patched.remove(n).unwrap();
                }
                put.iter().for_each(|e| patched.insert(e.name, e.ino, e.kind).unwrap());
                assert!(patched.iter_from(0).eq(a.0.iter_from(0)));
                for (d, m) in &live {
                    assert_eq!(d.len(), m.len());
                    let v: Vec<_> = d.iter_from(0).collect();
                    assert!(v.windows(2).all(|w| w[0].key < w[1].key));
                    let got: BTreeMap<_, _> = v.iter().map(|e| (e.name.to_vec(), e.ino)).collect();
                    assert_eq!(&got, m);
                    // Resuming anywhere gives the same tail.
                    if !v.is_empty() {
                        let at = rnd(v.len() as u64) as usize;
                        assert!(d.iter_from(v[at].key + 1).eq(v[at + 1..].iter().copied()));
                    }
                }
            }
        }
    }
}
