use std::ops::Range;
use std::sync::{Arc, OnceLock};

use crate::arena::{release_raw, retain_raw};
use crate::slab::{Local, Slab};
use crate::{Frame, Unread, PAGE_SIZE};
// Proven with Verus: verify/map/README.md.
#[cfg(verus_keep_ghost)]
use crate::prelude::{View as _, *};
#[cfg(verus_keep_ghost)]
include!("../../../verify/map/spec.rs");

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BITS: u32 = 6;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const FAN: usize = 1 << BITS;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_HEIGHT: u32 = 6;
/// Page indices must be below this (256 TiB of address space or file).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PAGES: u64 = 1 << (BITS * MAX_HEIGHT);

// Leaf slots. Larger values are frame indices that own one reference.
#[cfg_attr(verus_keep_ghost, verus_verify)]
const INHERIT: u32 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const HOLE: u32 = 1;

/// A tree node: 64 slots of frame indices (leaves) or node indices (inner nodes, 0 = absent).
/// Node 0 is permanently all zero, so lookups walk through absent subtrees without branching.
type Slots = [u32; FAN];

fn nodes() -> &'static Slab {
    static S: OnceLock<Slab> = OnceLock::new();
    S.get_or_init(|| Slab::new(std::mem::size_of::<Slots>(), 1 << 28, 1, false))
}
thread_local!(static LOCAL: Local = Local::new(nodes()));
/// Memory of nodes that nobody uses goes back to the host. Returns bytes.
pub fn give_back_nodes() -> usize {
    nodes().give_back()
}

#[inline]
fn slots(n: u32) -> &'static Slots {
    // SAFETY: callers hold a reference to `n` (or n is 0), and nobody mutates a node they do not
    // own uniquely. The lifetime is only used within calls that borrow the owning tree.
    unsafe { &*nodes().ptr(n).cast() }
}
/// # Safety
/// The caller owns `n` uniquely and has exclusive access to the tree that holds it.
#[inline]
unsafe fn slots_mut(n: u32) -> &'static mut Slots {
    // SAFETY: as the caller says.
    unsafe { &mut *nodes().ptr(n).cast() }
}

// What the proof knows of the two slabs, nodes and frames: each of these is one call to them, and the proof takes what it says for granted
// (ASSUMPTIONS.md). The store that they name exists for the proof only.

/// Slot `i` of node `n`; node 0 reads as zeros. Of a node not in use nothing is known.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => with Tracked(st): Tracked<&Store>
    requires i < FAN ensures n == 0 || st.kids.contains_key(n) ==> r == st.child(n, i as int)))]
#[inline]
fn child(n: u32, i: usize) -> u32 {
    slots(n)[i]
}
/// Slot `i` of node `n` becomes `v`.
///
/// # Safety
/// The caller has node `n` alone, as the tree that it is in. If the slot held a reference, the caller has taken it over; if `v` is one, it
/// moves into the slot.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(with Tracked(st): Tracked<&mut Store>
    requires old(st).kids.contains_key(n), i < FAN
    ensures *final(st) == (Store { kids: old(st).kids.insert(n, old(st).kids[n].update(i as int, v)), ..*old(st) })))]
#[inline]
unsafe fn set_child(n: u32, i: usize, v: u32) {
    // SAFETY: as the caller says.
    unsafe { slots_mut(n)[i] = v }
}
/// The slots of node `n`.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => with Tracked(st): Tracked<&Store>
    requires st.kids.contains_key(n) ensures r@ == st.kids[n]))]
#[inline]
fn kids(n: u32) -> Slots {
    *slots(n)
}
/// A new node at `level`, with one reference and these slots.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => with Tracked(st): Tracked<&mut Store>, Ghost(level): Ghost<nat>
    ensures r != 0, !old(st).rc.contains_key(r), s@.len() == FAN, (forall|i: int| 0 <= i < FAN ==> s[i] == 0) ==> s@ == zeros(),
        *final(st) == (Store { rc: old(st).rc.insert(r, 1), kids: old(st).kids.insert(r, s@), level: old(st).level.insert(r, level), ..*old(st) })))]
#[inline]
fn new_node(s: &Slots) -> u32 {
    let n = nodes().alloc(&LOCAL);
    // SAFETY: just made, so nobody else has it.
    unsafe { nodes().ptr(n).cast::<Slots>().write(*s) };
    n
}
/// Has node `n` one reference? Nobody else changes counts meanwhile (ASSUMPTIONS.md).
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => with Tracked(st): Tracked<&Store>
    requires st.rc.contains_key(n) ensures r == (st.rc[n] == 1)))]
#[inline]
fn node_unique(n: u32) -> bool {
    nodes().unique(n)
}
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(with Tracked(st): Tracked<&mut Store>
    requires old(st).rc.contains_key(n) ensures *final(st) == (Store { rc: old(st).rc.insert(n, old(st).rc[n] + 1), ..*old(st) })))]
#[inline]
fn node_incref(n: u32) {
    nodes().incref(n)
}
/// Give up one reference to node `n`. True if it was the last: the caller has it alone and frees it.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => with Tracked(st): Tracked<&mut Store>
    ensures old(st).rc.contains_key(n) ==> r == (old(st).rc[n] == 1),
        old(st).rc.contains_key(n) && !r ==> *final(st) == (Store { rc: old(st).rc.insert(n, (old(st).rc[n] - 1) as nat), ..*old(st) }),
        old(st).rc.contains_key(n) && r ==> last_decref(*old(st), *final(st), n)))]
#[inline]
fn node_decref(n: u32) -> bool {
    nodes().decref(n)
}
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(with Tracked(st): Tracked<&mut Store>
    ensures *final(st) == old(st).removed(n)))]
#[inline]
fn node_free(n: u32) {
    nodes().free(&LOCAL, n)
}
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(with Tracked(st): Tracked<&mut Store>
    ensures *final(st) == (Store { frc: old(st).frc.insert(f, old(st).frc[f] + 1), ..*old(st) })))]
#[inline]
fn frame_incref(f: u32) {
    retain_raw(f)
}
/// Give up one reference to frame `f`; the last one frees it. While a CPU may still map what this thread gives up (`limbo`), the reference
/// goes to a list instead, and the count stays.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(with Tracked(st): Tracked<&mut Store>
    ensures *final(st) == (Store { frc: old(st).frc.insert(f, (old(st).frc[f] - 1) as nat), ..*old(st) }) || *final(st) == *old(st)))]
#[inline]
fn frame_decref(f: u32) {
    release_raw(f)
}
/// Has frame `f` one reference? Nobody else adds one meanwhile (ASSUMPTIONS.md).
#[cfg(feature = "native")]
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => with Tracked(st): Tracked<&Store> ensures r ==> st.frc[f] == 1))]
#[inline]
fn frame_unique(f: u32) -> bool {
    crate::arena::is_unique_raw(f)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r => requires level <= MAX_HEIGHT ensures r as int == digit_of(idx, level as nat), r < FAN))]
#[inline]
fn digit(idx: u64, level: u32) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_fan(); lemma_digit_exec(idx, level); }
    (idx >> (BITS * level)) as usize & (FAN - 1)
}
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires level <= MAX_HEIGHT ensures r == span_of(level as nat)))]
#[inline]
fn span(level: u32) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! { assert(BITS * level <= 36); }
    1 << (BITS * level)
}

/// Drop one reference to a node whose children sit at `level` (0: they are frames).
#[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st): Tracked<&mut Store>
    ensures n == 0 ==> *final(st) == *old(st),
        n != 0 && old(st).rc.contains_key(n) && old(st).rc[n] > 1 ==> *final(st) == (Store { rc: old(st).rc.insert(n, (old(st).rc[n] - 1) as nat), ..*old(st) }),
        n != 0 && old(st).wf() && old(st).empty(n) && old(st).rc[n] == 1 && old(st).level[n] == level ==>
            *final(st) == old(st).removed(n),
        n != 0 && old(st).wf() && old(st).rc.contains_key(n) && !old(st).empty(n) && old(st).rc[n] == 1 && old(st).level[n] == 0 && level == 0 ==>
            final(st).rc =~= old(st).rc.remove(n) && final(st).kids =~= old(st).kids.remove(n) &&
            final(st).level =~= old(st).level.remove(n)
    decreases level))]
pub(crate) fn release(n: u32, level: u32) {
    if n == 0 {
        return;
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost before = *st; }
    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
    let last = node_decref(n);
    if last {
        #[cfg(verus_keep_ghost)]
        proof! {
            if before.wf() && before.rc.contains_key(n) && !before.empty(n) && before.rc[n] == 1 && before.level[n] == 0 && level == 0 {
                assert(last_decref(before, *st, n));
                assert(st.kids =~= before.kids);
                assert(st.level =~= before.level);
                assert(st.rc =~= before.rc || st.rc =~= before.rc.insert(n, 0));
            }
        }
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant
            i <= FAN,
            before.wf() && before.empty(n) && before.rc[n] == 1 && before.level[n] == level ==> last_decref(before, *st, n),
            before.wf() && before.rc.contains_key(n) && !before.empty(n) && before.rc[n] == 1 && before.level[n] == 0 && level == 0 ==>
                st.kids =~= before.kids && st.level =~= before.level &&
                (st.rc =~= before.rc || st.rc =~= before.rc.insert(n, 0))
            decreases FAN - i))]
        while i < FAN {
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&*st)))]
            let c = child(n, i);
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_fan();
                if before.wf() && before.empty(n) && before.rc[n] == 1 && before.level[n] == level {
                    assert(st.kids.contains_key(n));
                    assert(c == before.kids[n][i as int]);
                    assert(!is_ref(level as nat, c));
                    assert(level > 0 ==> c == 0);
                    assert(level == 0 ==> c <= HOLE);
                }
            }
            if level > 0 {
                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                release(c, level - 1);
            } else if c > HOLE {
                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                frame_decref(c);
            }
            i += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost middle = *st; }
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
        node_free(n);
        #[cfg(verus_keep_ghost)]
        proof! {
            if before.wf() && before.empty(n) && before.rc[n] == 1 && before.level[n] == level {
                assert(*st == middle.removed(n));
                lemma_remove_last(before, middle, *st, n);
            }
            if before.wf() && before.rc.contains_key(n) && !before.empty(n) && before.rc[n] == 1 && before.level[n] == 0 && level == 0 {
                assert(middle.kids =~= before.kids);
                assert(middle.level =~= before.level);
                assert(middle.rc =~= before.rc || middle.rc =~= before.rc.insert(n, 0));
                assert(before.rc.insert(n, 0).remove(n) =~= before.rc.remove(n));
                assert(st.rc =~= middle.rc.remove(n));
                assert(st.kids =~= middle.kids.remove(n));
                assert(st.level =~= middle.level.remove(n));
                assert(st.rc =~= before.rc.remove(n));
                assert(st.kids =~= before.kids.remove(n));
                assert(st.level =~= before.level.remove(n));
            }
        }
    }
}

/// Make the node named by `slot` exist and belong to this tree alone: a copy if others have it too. Its references are counted exactly: the
/// copy holds one more of each thing that the node holds, and the node one less.
///
/// # Safety
/// `slot` owns its reference, and the caller has the tree that holds it alone.
#[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st): Tracked<&mut Store>
    requires old(st).wf(), level < MAX_HEIGHT, *old(slot) == 0 || old(st).rc.contains_key(*old(slot)) && old(st).level[*old(slot)] == level
    ensures final(st).wf(), owned(*old(st), *final(st), *old(slot), *final(slot), level as nat)))]
#[inline]
unsafe fn own(slot: &mut u32, level: u32) {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_fan(); }
    if *slot == 0 {
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st), Ghost(level as nat)))]
        let n = new_node(&[0; FAN]);
        *slot = n;
        #[cfg(verus_keep_ghost)]
        proof! { assert(st.rc.dom() =~= st.kids.dom()); assert(st.kids.dom() =~= st.level.dom()); }
        return;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&*st)))]
    let u = node_unique(*slot);
    if !u {
        let old = *slot;
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&*st)))]
        let from = kids(old);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost before = *st; }
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant
            st.wf(), i <= FAN, from@ == before.kids[old], st.kids == before.kids, st.level == before.level, st.rc.dom() == before.rc.dom(),
            before.wf(), before.rc.contains_key(old), before.level[old] == level, before.rc[old] > 1, level < MAX_HEIGHT,
            level > 0 ==> st.frc == before.frc && forall|x: u32| #[trigger] st.rc.contains_key(x) ==> st.rc[x] == before.rc[x] + refs(from@.take(i as int), level as nat, x),
            level == 0 ==> st.rc == before.rc && forall|x: u32| #[trigger] st.frc[x] == before.frc[x] + refs(from@.take(i as int), 0, x),
        decreases FAN - i))]
        while i < FAN {
            let c = from[i];
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(before.kids[old][i as int] == c);
                lemma_refs_push(from@, level as nat, c, i as int);
                assert forall|x: u32| x != c implies refs(from@.take(i + 1), level as nat, x) == refs(from@.take(i as int), level as nat, x) by {
                    lemma_refs_push(from@, level as nat, x, i as int);
                }
            }
            if level == 0 {
                if c > HOLE {
                    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                    frame_incref(c);
                }
            } else if c != 0 {
                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                node_incref(c);
                #[cfg(verus_keep_ghost)]
                proof! { assert(st.rc.dom() =~= before.rc.dom()); }
            }
            i += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(from@.take(FAN as int) =~= from@);
            if level > 0 {
                lemma_refs_level(before, old, old);
            }
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st), Ghost(level as nat)))]
        let n = new_node(&from);
        *slot = n;
        #[cfg(verus_keep_ghost)]
        proof! { assert(st.rc.dom() =~= st.kids.dom()); assert(st.kids.dom() =~= st.level.dom()); }
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
        release(old, level);
        #[cfg(verus_keep_ghost)]
        proof! { assert(st.rc.dom() =~= before.rc.dom().insert(n)); assert(st.rc.dom() =~= st.kids.dom()); }
    }
}

/// Persistent radix tree. Its height grows with the largest index, so small files need one node.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Default)]
struct Tree {
    root: u32,
    height: u32,
}
impl Clone for Tree {
    fn clone(&self) -> Tree {
        if self.root != 0 {
            nodes().incref(self.root);
        }
        Tree { ..*self }
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        #[cfg(feature = "native")]
        if self.root != 0 && crate::arena::limbo::keep_map(self.root, self.height - 1) {
            return;
        }
        if self.root != 0 {
            release(self.root, self.height - 1);
        }
    }
}
impl Tree {
    #[inline]
    fn slot(&self, idx: u64) -> &u32 {
        if idx >= span(self.height) || self.height == 0 {
            return &slots(0)[0];
        }
        let mut n = self.root;
        for level in (1..self.height).rev() {
            n = slots(n)[digit(idx, level)];
        }
        &slots(n)[digit(idx, 0)]
    }
    #[inline]
    fn slot_mut(&mut self, idx: u64) -> &mut u32 {
        let n = self.leaf_mut(idx);
        // SAFETY: the leaf belongs to this tree alone, which is exclusively borrowed, and so does every node above it.
        unsafe { &mut slots_mut(n)[digit(idx, 0)] }
    }
    /// Reset covered slots to "inherit"; returns how many frames were dropped.
    fn clear(&mut self, r: &Range<u64>) -> usize {
        match self.root {
            0 => 0,
            // SAFETY: this tree is exclusively borrowed.
            _ => unsafe { clear(&mut self.root, self.height - 1, 0, r) },
        }
    }
    fn view(&self) -> View {
        View { node: self.root, height: self.height }
    }
}

/// A panic if the number is too high.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(ensures idx < MAX_PAGES))]
#[inline]
fn in_range(idx: u64) {
    assert!(idx < MAX_PAGES, "page index out of range");
}
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Tree {
    /// The leaf that holds page `idx`, made ours alone on the way down, and every node above it. A panic if the number is too high.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => with Tracked(st): Tracked<&mut Store>
        requires old(st).wf(), old(st).holds(*old(self))
        ensures final(st).wf(), final(st).holds(*final(self)), idx < MAX_PAGES, final(self).height > 0, idx < span_of(final(self).height as nat),
            r == final(st).on_way(*final(self), 0, idx),
            forall|x: u32| #![trigger old(st).frc_in(x)] x > HOLE && !old(st).frc_in(x) ==> !final(st).frc_in(x) && final(st).frc[x] == old(st).frc[x],
            forall|l: nat| l < final(self).height ==> final(st).rc.contains_key(#[trigger] final(st).on_way(*final(self), l, idx))
                && final(st).rc[final(st).on_way(*final(self), l, idx)] == 1 && final(st).level[final(st).on_way(*final(self), l, idx)] == l))]
    fn leaf_mut(&mut self, idx: u64) -> u32 {
        in_range(idx);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost s0 = *st; }
        #[cfg(verus_keep_ghost)]
        proof! { lemma_fan(); }
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant st.wf(), st.holds(*self), idx < MAX_PAGES,
            forall|x: u32| #![trigger s0.frc_in(x)] x > HOLE && !s0.frc_in(x) ==> !st.frc_in(x) && st.frc[x] == s0.frc[x]
        decreases MAX_HEIGHT - self.height))]
        while self.height == 0 || idx >= span(self.height) {
            #[cfg(verus_keep_ghost)]
            proof! { lemma_fan(); lemma_span(self.height as nat); }
            if self.root != 0 {
                // The old root moves into a new one above it, with its reference.
                let mut top = 0;
                #[cfg(verus_keep_ghost)]
                proof_decl! { let ghost a = *st; }
                // SAFETY: `top` is a local slot, and empty.
                unsafe {
                    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                    own(&mut top, self.height);
                }
                #[cfg(verus_keep_ghost)]
                proof_decl! { let ghost b = *st; }
                // SAFETY: the new node is ours alone; the reference of the root moves into it.
                unsafe {
                    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                    set_child(top, 0, self.root);
                }
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert forall|x: u32| #![trigger s0.frc_in(x)] x > HOLE && !s0.frc_in(x) implies !st.frc_in(x) && st.frc[x] == s0.frc[x] by {
                        lemma_own_frc(a, b, 0, top, self.height as nat, x);
                        lemma_set_frc(b, *st, top, 0, self.root, x);
                    }
                }
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(st.rc.dom() =~= st.kids.dom());
                    assert forall|i: int| 0 <= i < FAN && #[trigger] st.kids[top][i] != 0 implies i == 0 by {}
                    lemma_wf_set(*st, top);
                }
                self.root = top;
            }
            self.height += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! { lemma_span(self.height as nat); }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost a = *st; let ghost r0 = self.root; }
        // SAFETY: the root owns its reference, and the tree is borrowed alone.
        unsafe {
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
            own(&mut self.root, self.height - 1);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|x: u32| #![trigger s0.frc_in(x)] x > HOLE && !s0.frc_in(x) implies !st.frc_in(x) && st.frc[x] == s0.frc[x] by {
                lemma_own_frc(a, *st, r0, self.root, (self.height - 1) as nat, x);
            }
        }
        let mut n = self.root;
        let mut level = self.height - 1;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant st.wf(), st.holds(*self), self.height > 0, level < self.height, n == st.on_way(*self, level as nat, idx),
            idx < span_of(self.height as nat), idx < MAX_PAGES,
            forall|x: u32| #![trigger s0.frc_in(x)] x > HOLE && !s0.frc_in(x) ==> !st.frc_in(x) && st.frc[x] == s0.frc[x],
            forall|l: nat| level <= l < self.height ==> st.rc.contains_key(#[trigger] st.on_way(*self, l, idx))
                && st.rc[st.on_way(*self, l, idx)] == 1 && st.level[st.on_way(*self, l, idx)] == l
            decreases level))]
        while level > 0 {
            #[cfg(verus_keep_ghost)]
            proof! { lemma_fan(); }
            let d = digit(idx, level);
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&*st)))]
            let was = child(n, d);
            let mut c = was;
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost s = *st; let ghost c0 = c; }
            #[cfg(verus_keep_ghost)]
            proof! { assert(s.kids[n][d as int] == c0); }
            // SAFETY: `c` is a copy of the slot, which owns its reference; `n` is ours alone, and so is the tree.
            unsafe {
                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                own(&mut c, level - 1);
            }
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost s1 = *st; }
            if c != was {
                // SAFETY: `n` is ours alone; `own` gave up the reference of the old child when it made a new one, whose reference moves in.
                unsafe {
                    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
                    set_child(n, d, c);
                }
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                if c == was {
                    assert(s1.kids[n] == s.kids[n]);
                    assert(s1.kids[n].update(d as int, c) =~= s1.kids[n]);
                    assert(s1.kids.insert(n, s1.kids[n].update(d as int, c)) =~= s1.kids);
                }
                lemma_step(s, *st, *self, n, c0, c, level as nat, idx);
                assert forall|x: u32| #![trigger s0.frc_in(x)] x > HOLE && !s0.frc_in(x) implies !st.frc_in(x) && st.frc[x] == s0.frc[x] by {
                    lemma_own_frc(s, s1, c0, c, (level - 1) as nat, x);
                    lemma_set_frc(s1, *st, n, d as int, c, x);
                }
            }
            n = c;
            level -= 1;
        }
        n
    }
    /// Frame `f` goes into the slot of page `idx`, with its reference; what was there comes back, with its reference. The page is ours alone
    /// afterwards if nobody else has `f`.
    ///
    /// # Safety
    /// `f` is a frame of which the caller gives up one reference.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => with Tracked(st): Tracked<&mut Store>
        requires old(st).wf(), old(st).holds(*old(self)), f > HOLE
        ensures final(st).wf(), final(st).holds(*final(self)), idx < MAX_PAGES, final(st).slot_of(*final(self), idx) == f,
            old(st).frc[f] == 1 && !old(st).frc_in(f) ==> final(st).alone(*final(self), idx)))]
    unsafe fn put(&mut self, idx: u64, f: u32) -> u32 {
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
        let n = self.leaf_mut(idx);
        let d = digit(idx, 0);
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&*st)))]
        let old = child(n, d);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost s1 = *st; }
        // SAFETY: the leaf is ours alone; what the slot held goes to the caller, and `f` comes in with its reference.
        unsafe {
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
            set_child(n, d, f);
        }
        #[cfg(verus_keep_ghost)]
        proof! { lemma_put(s1, *st, *self, n, f, idx); }
        old
    }
    /// Is page `idx` ours alone: its frame and every node above it have one reference? A `true` says so; a `false` may be wrong, as
    /// another CPU may give up its reference at any time.
    #[cfg(feature = "native")]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => with Tracked(st): Tracked<&Store> requires st.wf(), st.holds(*self) ensures r ==> st.alone(*self, idx)))]
    fn alone(&self, idx: u64) -> bool {
        if self.height == 0 || idx >= span(self.height) {
            return false;
        }
        let mut n = self.root;
        let mut level = self.height;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant st.wf(), st.holds(*self), level <= self.height, 0 < self.height,
            idx < span_of(self.height as nat), level > 0 ==> n == st.on_way(*self, (level - 1) as nat, idx),
            forall|l: nat| level <= l < self.height ==> st.rc.contains_key(#[trigger] st.on_way(*self, l, idx)) && st.rc[st.on_way(*self, l, idx)] == 1,
            level == 0 ==> n == st.slot_of(*self, idx)
            decreases level))]
        while level > 0 {
            level -= 1;
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_way_same(*st, *st, self.root, (self.height - 1) as nat, level as nat, idx);
                if level > 0 {
                    lemma_below_step(*st, self.root, (self.height - 1) as nat, (level - 1) as nat, idx);
                }
            }
            if n == 0 {
                return false;
            }
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
            let u = node_unique(n);
            if !u && !shared_is_ours() {
                return false;
            }
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
            let c = child(n, digit(idx, level));
            n = c;
        }
        if n <= HOLE {
            return false;
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]
        let u = frame_unique(n);
        u
    }
}
unsafe fn clear(slot: &mut u32, level: u32, at: u64, r: &Range<u64>) -> usize {
    let step = span(level);
    let lo = r.start.saturating_sub(at) / step;
    let hi = r.end.saturating_sub(at).div_ceil(step).min(FAN as u64);
    let hit = lo.min(hi) as usize..hi as usize;
    if slots(*slot)[hit.clone()].iter().all(|&c| c == 0) {
        return 0;
    }
    let mut freed = 0;
    own(slot, level);
    // SAFETY: `own` made it ours alone, and the caller has the tree exclusively.
    let s = slots_mut(*slot);
    for i in hit {
        let start = at + i as u64 * step;
        if level == 0 {
            let old = std::mem::replace(&mut s[i], INHERIT);
            if old > HOLE {
                release_raw(old);
                freed += 1;
            }
        } else if s[i] != 0 {
            freed += clear(&mut s[i], level - 1, start, r);
            // Page by page, even where all of it goes: a page that another map shares has to wait (`limbo`), which giving up
            // a shared node would skip. An empty node says the same as none. Left standing, a program that maps and unmaps at
            // ever new addresses, as V8 does, would collect tens of thousands, and every walk visits them.
            if slots(s[i]).iter().all(|&c| c == 0) {
                release(std::mem::replace(&mut s[i], 0), level - 1);
            }
        }
    }
    freed
}

/// A subtree seen as if it had any greater height, so trees of different heights can be compared.
#[derive(Clone, Copy, PartialEq)]
struct View {
    node: u32,
    height: u32,
}
impl View {
    /// Slot `i` of the virtual node at `level`; at level 0 use `leaf` instead.
    fn child(self, level: u32, i: usize) -> View {
        if self.height > level {
            View { node: slots(self.node)[i], height: level }
        } else if i == 0 {
            self
        } else {
            View { node: 0, height: 0 }
        }
    }
    fn leaf(self) -> &'static Slots {
        slots(self.node)
    }
}
/// Visit frames of `d` layered over `b` in index order.
fn walk(d: View, b: View, level: u32, at: u64, r: &Range<u64>, f: &mut impl FnMut(u64, &Frame)) {
    if d.node == 0 && b.node == 0 {
        return;
    }
    for i in 0..FAN {
        let start = at + i as u64 * span(level);
        if start >= r.end || start + span(level) <= r.start {
            continue;
        }
        if level > 0 {
            walk(d.child(level, i), b.child(level, i), level - 1, start, r, f);
        } else if let Some(fr) = pick(&d.leaf()[i], &b.leaf()[i]) {
            f(start, fr);
        }
    }
}
fn diff(a: View, b: View, level: u32, at: u64, out: &mut Vec<u64>) {
    if a.node == b.node && (a.node == 0 || a.height == b.height) {
        return;
    }
    for i in 0..FAN {
        let start = at + i as u64 * span(level);
        if level > 0 {
            diff(a.child(level, i), b.child(level, i), level - 1, start, out);
        } else if a.leaf()[i] != b.leaf()[i] {
            out.push(start);
        }
    }
}
#[inline]
fn pick<'a>(delta: &'a u32, base: &'a u32) -> Option<&'a Frame> {
    let s = if *delta == INHERIT { base } else { delta };
    // SAFETY: Frame is a transparent u32, and slots above HOLE own a reference.
    (*s > HOLE).then(|| unsafe { &*(s as *const u32).cast::<Frame>() })
}

/// PK_SHAREDOWN=1, in builds for tests only: the control of `pk snap`, a page below a node that a copy of the map has too is taken for ours.
/// The proof is of the product, where it is false.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures !r))]
fn shared_is_ours() -> bool {
    #[cfg(feature = "hostile")]
    {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| crate::switch("PK_SHAREDOWN").is_ok())
    }
    #[cfg(not(feature = "hostile"))]
    false
}

/// Persistent sparse map from page index to frame. `Clone` is O(1).
///
/// The optional base layer is shared by every machine started from a template. Lookups in it touch
/// no reference counts, so cores booting from the same template do not contend.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Default)]
pub struct PageMap {
    base: Option<Arc<Tree>>,
    delta: Tree,
    /// Frames held by the delta. Shared frames are counted once per map.
    own: usize,
}

impl PageMap {
    pub fn new() -> PageMap {
        PageMap::default()
    }
    #[inline]
    pub fn get(&self, idx: u64) -> Option<&Frame> {
        pick(self.delta.slot(idx), self.base.as_ref().map_or(&0, |b| b.slot(idx)))
    }

    /// `own_ptr`, only for pages in memory that no guest writes meanwhile: see `Frame::bytes`.
    ///
    /// # Safety
    /// The page is in memory and nobody else reads or writes it while the returned slice is in use.
    pub unsafe fn get_mut(&mut self, idx: u64) -> &mut [u8; PAGE_SIZE] {
        // SAFETY: a page that belongs to this map alone; the caller keeps other readers and writers away.
        unsafe { &mut *self.own_ptr(idx).expect("a page in memory").cast() }
    }
    /// Where to write the page at `idx`: allocates zeroes if absent, copies if shared. If it can't be read nothing has changed.
    pub fn own_ptr(&mut self, idx: u64) -> Result<*mut u8, Unread> {
        let PageMap { base, delta, own } = self;
        let s = delta.slot_mut(idx);
        if *s <= HOLE {
            let below = base.as_ref().and_then(|b| pick(s, b.slot(idx)));
            *s = below.map_or_else(|| Ok(Frame::zeroed()), Frame::copy)?.into_raw();
            *own += 1;
        }
        // SAFETY: the slot holds a frame, Frame is a transparent u32, and writing the handle
        // through own_ptr keeps the slot's ownership of exactly one reference.
        unsafe { &mut *(s as *mut u32).cast::<Frame>() }.own_ptr()
    }

    pub fn remove(&mut self, idx: u64) {
        self.remove_range(idx..idx.saturating_add(1));
    }
    /// Drop every page in `r`. Cost follows the number of present pages, not the range length.
    pub fn remove_range(&mut self, r: Range<u64>) {
        if r.start >= r.end {
            return;
        }
        self.own -= self.delta.clear(&r);
        if let Some(b) = &self.base {
            let v = b.view();
            let delta = &mut self.delta;
            if v.height > 0 {
                walk(View { node: 0, height: 0 }, v, v.height - 1, 0, &r, &mut |i, _| {
                    *delta.slot_mut(i) = HOLE;
                });
            }
        }
    }

    /// Frames in this map's private delta (an upper bound on what it adds over its template).
    pub fn own_frames(&self) -> usize {
        self.own
    }

    /// Visit all present pages in index order.
    pub fn for_each(&self, r: Range<u64>, mut f: impl FnMut(u64, &Frame)) {
        let d = self.delta.view();
        let b = self.base.as_ref().map_or(View { node: 0, height: 0 }, |b| b.view());
        if let Some(top) = d.height.max(b.height).checked_sub(1) {
            walk(d, b, top, 0, &r, &mut f);
        }
    }

    /// Indices whose contents may differ from `old`, in order, pruning shared subtrees. `None` when
    /// the maps have different templates, so everything must be treated as changed.
    pub fn diff(&self, old: &PageMap) -> Option<Vec<u64>> {
        match (&self.base, &old.base) {
            (None, None) => {}
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => {}
            _ => return None,
        }
        let mut out = Vec::new();
        if let Some(top) = self.delta.height.max(old.delta.height).checked_sub(1) {
            diff(self.delta.view(), old.delta.view(), top, 0, &mut out);
        }
        out.retain(|&i| self.get(i).map(Frame::index) != old.get(i).map(Frame::index));
        Some(out)
    }

    /// Fold everything into a new immutable base layer. Do this once when sealing a template.
    pub fn freeze(&self) -> PageMap {
        let tree = match &self.base {
            None => self.delta.clone(),
            Some(b) if self.delta.root == 0 => return PageMap { base: Some(b.clone()), ..PageMap::new() },
            Some(_) => {
                let mut flat = PageMap::new();
                self.for_each(0..MAX_PAGES, |i, f| flat.insert(i, f.clone()));
                std::mem::take(&mut flat.delta)
            }
        };
        PageMap { base: Some(Arc::new(tree)), ..PageMap::new() }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl PageMap {
    /// Would `get_mut` return the present page without copying anything? Only if it is ours alone (`Tree::alone`).
    #[cfg(feature = "native")]
    pub fn is_owned(&self, idx: u64) -> bool {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked st = entry(self); }
        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&st)))]
        let r = self.delta.alone(idx);
        r
    }
    /// `f` becomes the page at `idx`; the frame that was there loses the reference of this map. A panic if the number is too high.
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures idx < MAX_PAGES, final(self).frames() <= old(self).frames() + 1))]
    pub fn insert(&mut self, idx: u64, f: Frame) {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked mut st = entry(self); }
        // Before `f` gives up its reference: a panic drops it, and nothing is kept by nobody.
        in_range(idx);
        let f = f.into_raw();
        // SAFETY: the reference of `f` moves into the map.
        let old = unsafe {
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&mut st)))]
            let old = self.delta.put(idx, f);
            old
        };
        if old > HOLE {
            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&mut st)))]
            frame_decref(old);
        } else {
            self.own += 1;
        }
    }
}

/// The frames that only these maps hold, in ascending order. What anybody else has too, by a copy of a map or in any other way, is left out: a node or a
/// frame counts only if all references to it were found, coming from nodes that count themselves or from `held`: frames the caller has one more reference
/// to each, which nobody uses meanwhile.
#[cfg(feature = "native")]
pub fn only_in<'a>(maps: impl Iterator<Item = &'a PageMap>, held: &[u32]) -> Vec<u32> {
    use std::collections::HashMap;
    // PK_TAKEALL=1, the control of the server's test `copies_of_machines_on_the_disk`: what others have too counts as well.
    static ALL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let all = *ALL.get_or_init(|| crate::switch("PK_TAKEALL").is_ok());
    let mut at: Vec<HashMap<u32, u32>> = vec![HashMap::new(); MAX_HEIGHT as usize];
    for m in maps.filter(|m| m.delta.root != 0) {
        *at[m.delta.height as usize - 1].entry(m.delta.root).or_default() += 1;
    }
    let mut found: HashMap<u32, u32> = HashMap::new();
    for level in (0..MAX_HEIGHT as usize).rev() {
        let (low, high) = at.split_at_mut(level);
        for (&n, _) in high[0].iter().filter(|(&n, &c)| all || nodes().count(n) == c) {
            let to = low.last_mut().unwrap_or(&mut found);
            slots(n).iter().filter(|&&c| c > if level == 0 { HOLE } else { 0 }).for_each(|&c| *to.entry(c).or_default() += 1);
        }
    }
    held.iter().for_each(|&i| *found.entry(i).or_default() += 1);
    let mut v: Vec<u32> = found.into_iter().filter(|&(i, c)| all || crate::arena::count_raw(i) == c).map(|f| f.0).collect();
    v.sort_unstable();
    v
}
/// `(live, ever touched)` map nodes, for leak checks and memory accounting.
pub fn node_stats() -> (usize, usize) {
    nodes().stats()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Everything is given back, even when maps are dropped on other threads.
    #[test]
    fn no_leaks_across_threads() {
        // Counters are process-wide, so run the check alone in a child process.
        if std::env::var_os("SNOWGLOB_LEAK_CHILD").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "map::tests::no_leaks_across_threads"])
                .env("SNOWGLOB_LEAK_CHILD", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
            return;
        }
        let mut t = PageMap::new();
        // Miri takes minutes for as much as we do otherwise.
        let (pages, rounds) = if cfg!(miri) { (300, 6) } else { (5000, 300) };
        (0..pages).for_each(|i| unsafe { t.get_mut(i * 37) }[0] = i as u8);
        t = t.freeze();
        std::thread::scope(|s| {
            for k in 0..4u64 {
                let t = &t;
                s.spawn(move || {
                    for n in 0..rounds {
                        let mut a = t.clone();
                        (0..pages / 25).for_each(|i| unsafe { a.get_mut((i * 41 + n) % 185_000) }[1] = k as u8);
                        let mut b = a.clone();
                        a.remove_range(n * 50..n * 90);
                        unsafe { b.get_mut(41 + n)[2] = 9 };
                        assert!(a.diff(&b).is_some());
                        std::thread::spawn(move || drop(b)).join().unwrap();
                    }
                });
            }
        });
        drop(t);
        assert_eq!((crate::arena_stats().0, node_stats().0), (0, 0));
    }

    #[test]
    fn unmapped_places_leave_no_nodes() {
        let mut m = PageMap::new();
        m.insert(1, Frame::zeroed());
        // A second map shares the nodes: neither may lose what the other has.
        for i in 1..1000u64 {
            let at = (i * 0x9e37_79b9) % (1 << 35);
            m.insert(at, Frame::zeroed());
            let other = m.clone();
            m.remove_range(at..at + 1);
            assert!(m.get(at).is_none() && other.get(at).is_some() && other.get(1).is_some());
        }
        fn nodes(n: u32, level: u32) -> usize {
            1 + if level == 0 { 0 } else { slots(n).iter().filter(|&&c| c != 0).map(|&c| nodes(c, level - 1)).sum() }
        }
        assert_eq!((nodes(m.delta.root, m.delta.height - 1), m.own), (m.delta.height as usize, 1));
    }
    #[test]
    fn clone_isolates_writes() {
        let mut a = PageMap::new();
        unsafe { a.get_mut(5)[0] = 1 };
        let mut b = a.clone();
        unsafe { b.get_mut(5)[0] = 2 };
        assert_eq!((unsafe { a.get(5).unwrap().bytes() }[0], unsafe { b.get(5).unwrap().bytes() }[0]), (1, 2));
        assert_eq!(b.diff(&a), Some(vec![5]));
    }

    /// What a copy of a fork point is charged for (`own_frames`, the memory limit and `own_kib`): only what it writes itself. The pages of
    /// the fork point are shared by all its copies, as those of the template are; if each copy paid for them again, a session that used
    /// most of its memory would leave its copies almost nothing.
    #[test]
    fn a_copy_of_a_fork_point_owns_only_what_it_writes() {
        let mut template = PageMap::new();
        (0..100u64).for_each(|i| unsafe { template.get_mut(i) }[0] = i as u8);
        let template = template.freeze();
        let mut session = template.clone();
        (0..40u64).for_each(|i| unsafe { session.get_mut(i) }[0] = 200);
        assert_eq!(session.own_frames(), 40);
        let mut copy = session.freeze().clone();
        assert_eq!(copy.own_frames(), 0, "a copy of a fork point pays for pages it shares with its siblings");
        unsafe { copy.get_mut(3)[0] = 1 };
        unsafe { copy.get_mut(70)[0] = 1 };
        assert_eq!(copy.own_frames(), 2);
        copy.remove(3);
        copy.remove(5);
        assert_eq!(copy.own_frames(), 1);
        let first = |i| unsafe { copy.get(i).unwrap().bytes() }[0];
        assert_eq!((first(4), first(70), first(80)), (200, 1, 80));
        assert!(copy.get(5).is_none());
    }

    /// Random operations against a plain-map model, across clones and freezes.
    #[test]
    fn matches_model() {
        type Model = BTreeMap<u64, u8>;
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut live: Vec<(PageMap, Model)> = vec![Default::default()];
        for step in 0..60_000u64 {
            let k = rnd(live.len() as u64) as usize;
            let idx = if rnd(4) == 0 { MAX_PAGES - 1 - rnd(300) } else { rnd(700) };
            match rnd(100) {
                0..=59 => {
                    unsafe { live[k].0.get_mut(idx)[7] = step as u8 };
                    live[k].1.insert(idx, step as u8);
                }
                60..=79 => {
                    let end = (idx + rnd(100)).min(MAX_PAGES);
                    live[k].0.remove_range(idx..end);
                    live[k].1.retain(|i, _| !(idx..end).contains(i));
                }
                80..=89 => {
                    let c = live[k].clone();
                    if live.len() < 12 {
                        live.push(c)
                    } else {
                        live[(k + 1) % 12] = c
                    }
                }
                90 => live[k].0 = live[k].0.freeze(),
                _ => {
                    let got = live[k].0.get(idx).map(|f| unsafe { f.bytes() }[7]);
                    assert_eq!(got, live[k].1.get(&idx).copied(), "step {step} idx {idx}");
                }
            }
            if step % 997 == 0 {
                let mut seen = Model::new();
                live[k].0.for_each(0..MAX_PAGES, |i, f| {
                    seen.insert(i, unsafe { f.bytes() }[7]);
                });
                assert_eq!(seen, live[k].1);
                let j = rnd(live.len() as u64) as usize;
                if let Some(d) = live[k].0.diff(&live[j].0) {
                    for i in (0..700).chain(MAX_PAGES - 300..MAX_PAGES) {
                        if live[k].1.get(&i) != live[j].1.get(&i) {
                            assert!(d.contains(&i));
                        }
                    }
                }
            }
        }
    }
}
#[cfg(all(test, feature = "native"))]
mod waits {
    use super::*;
    /// What the proof of the kernel's pagestate.rs takes for granted: a change of one page, or of a range, leaves every other page ours alone
    /// if it was, and makes none so. Otherwise a process could write into what somebody else has, and nobody would have told it.
    #[test]
    fn a_change_leaves_whose_the_other_pages_are() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        // Two parts far from each other, so that nodes of every level are shared, copied and made.
        const FAR: u64 = MAX_PAGES - 300;
        let all = || (0..700).chain(FAR..MAX_PAGES);
        let (mut m, mut copies, mut seen) = (PageMap::new(), Vec::new(), [0; 2]);
        for step in 0..6000 {
            let i = if rnd(4) == 0 { FAR + rnd(300) } else { rnd(700) };
            let end = (i + 1 + rnd(40)).min(MAX_PAGES);
            let was: Vec<bool> = all().map(|j| m.is_owned(j)).collect();
            let what = rnd(100);
            let changed = match what {
                0..=39 => m.own_ptr(i).map(|_| i..i + 1).unwrap(),
                40..=79 => {
                    m.insert(i, Frame::zeroed());
                    i..i + 1
                }
                80..=94 => {
                    m.remove_range(i..end);
                    i..end
                }
                95..=97 => {
                    copies.push(m.clone());
                    continue;
                }
                98 => {
                    copies.pop();
                    continue;
                }
                _ => {
                    copies.push(m.freeze());
                    m = copies.last().unwrap().clone();
                    continue;
                }
            };
            for (j, was) in all().zip(was).filter(|(j, _)| !changed.contains(j)) {
                seen[was as usize] += 1;
                assert_eq!(m.is_owned(j), was, "step {step}: page {j}, by a change ({what}) of {changed:?}");
            }
        }
        assert!(seen.iter().all(|&n| n > 100_000), "too few of one kind to say anything: {seen:?}");
    }
    /// A CPU may still have the page mapped for the process that unmapped it: until then the other one must not write in place.
    #[test]
    fn a_shared_page_waits_when_its_whole_node_goes() {
        for n in [1u64, 64, 4096] {
            let mut a = PageMap::new();
            (0..n + 1).for_each(|i| a.insert(i, Frame::zeroed()));
            let mut b = a.clone();
            crate::limbo();
            a.remove_range(0..n);
            // What only `a` had above no longer matters; `b` touches its page.
            assert!(!b.is_owned(0), "{n} pages: still mapped by a CPU, and already writable in place");
            let at = b.get(0).unwrap().ptr();
            assert_ne!(unsafe { b.get_mut(0) }.as_ptr(), at.cast_const().cast(), "{n} pages: written in place");
            crate::end_limbo();
        }
    }
    #[test]
    fn a_page_number_that_is_too_high_keeps_the_frame_whole() {
        let mut m = PageMap::new();
        let f = Frame::zeroed();
        let kept = f.clone();
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.insert(MAX_PAGES, f)));
        std::panic::set_hook(hook);
        assert!(r.is_err(), "a page number from MAX_PAGES on is refused");
        assert_eq!(crate::arena::count_raw(kept.index()), 1, "the refused frame is given back, not kept by nobody");
    }
    #[test]
    fn a_shared_page_waits_when_its_whole_map_goes() {
        let mut a = PageMap::new();
        (0..64).for_each(|i| a.insert(i, Frame::zeroed()));
        let b = a.clone();
        crate::limbo();
        drop(a);
        assert!(!b.is_owned(0), "still mapped by a CPU, and already writable in place");
        crate::end_limbo();
        assert!(b.is_owned(0));
    }
}
