// The specification of map.rs, inside of its module so that it sees the private fields. README.md says what is proven.
verus! {
global size_of usize == 8;

/// The nodes and frames as the proof sees them. It exists only for the proof: the counts are those of the two slabs.
pub(crate) tracked struct Store {
    /// Count of each node in use.
    pub ghost rc: Map<u32, nat>,
    /// What the 64 slots of a node in use hold.
    pub ghost kids: Map<u32, Seq<u32>>,
    /// How far above the frames a node is: 0 for a leaf.
    pub ghost level: Map<u32, nat>,
    /// Count of each frame.
    pub ghost frc: Map<u32, nat>,
}

/// Whether slot value `x` of a node at `level` is a reference: to a node, or at level 0 to a frame.
spec fn is_ref(level: nat, x: u32) -> bool {
    if level == 0 { x > HOLE } else { x != 0 }
}
/// How many references to `x` the slots `s` of a node at `level` hold.
spec fn refs(s: Seq<u32>, level: nat, x: u32) -> nat
    decreases s.len()
{
    if s.len() == 0 { 0 } else { refs(s.drop_last(), level, x) + if s.last() == x && is_ref(level, x) { 1nat } else { 0nat } }
}
spec fn zeros() -> Seq<u32> { Seq::new(FAN as nat, |i: int| 0u32) }

impl Store {
    /// Slot `i` of node `n`; node 0 is all zeros.
    spec fn child(self, n: u32, i: int) -> u32 {
        if self.kids.contains_key(n) { self.kids[n][i] } else { 0 }
    }
    pub(crate) closed spec fn empty(self, n: u32) -> bool {
        self.rc.contains_key(n) && forall|i: int| 0 <= i < FAN ==> !is_ref(self.level[n], #[trigger] self.kids[n][i])
    }
    pub(crate) closed spec fn removed(self, n: u32) -> Store {
        Store { rc: self.rc.remove(n), kids: self.kids.remove(n), level: self.level.remove(n), ..self }
    }
    /// Every node in use has a count, 64 slots and a level below 6, and its slots name nodes in use one level below.
    pub(crate) closed spec fn wf(self) -> bool {
        &&& self.rc.dom() == self.kids.dom() && self.kids.dom() == self.level.dom()
        &&& !self.rc.contains_key(0)
        &&& forall|n: u32| #[trigger] self.rc.contains_key(n) ==> self.rc[n] > 0 && self.kids[n].len() == FAN && self.level[n] < MAX_HEIGHT
        &&& forall|n: u32, i: int| self.rc.contains_key(n) && self.level[n] > 0 && 0 <= i < FAN && #[trigger] self.kids[n][i] != 0
            ==> self.rc.contains_key(self.kids[n][i]) && self.level[self.kids[n][i]] == self.level[n] - 1
    }
    /// What the slots of a new node at `level` may hold.
    spec fn fit(self, s: Seq<u32>, level: nat) -> bool {
        s.len() == FAN && (level > 0 ==> forall|i: int| 0 <= i < FAN && s[i] != 0 ==> #[trigger] self.rc.contains_key(s[i]) && self.level[s[i]] == level - 1)
    }
    /// The tree hangs in the store: its root is a node in use at the level below its height, or there is none.
    spec fn holds(self, t: Tree) -> bool {
        &&& t.height <= MAX_HEIGHT
        &&& t.root != 0 ==> t.height > 0 && self.rc.contains_key(t.root) && self.level[t.root] == t.height - 1
    }
    /// The node at `to` on the way from `n`, at level `from`, to page `idx`.
    spec fn below(self, n: u32, from: nat, to: nat, idx: u64) -> u32
        decreases from - to
    {
        if from <= to { n } else { self.below(self.child(n, digit_of(idx, from)), (from - 1) as nat, to, idx) }
    }
    /// The node of tree `t` at `level` on the way to page `idx`.
    spec fn on_way(self, t: Tree, level: nat, idx: u64) -> u32 { self.below(t.root, (t.height - 1) as nat, level, idx) }
    /// The slot of page `idx` in tree `t`.
    spec fn slot_of(self, t: Tree, idx: u64) -> u32 {
        if t.height == 0 || idx >= span_of(t.height as nat) { 0 } else { self.child(self.on_way(t, 0, idx), digit_of(idx, 0)) }
    }
    /// Some node in use names frame `f`.
    spec fn frc_in(self, f: u32) -> bool {
        exists|n: u32, i: int| self.rc.contains_key(n) && self.level[n] == 0 && 0 <= i < FAN && #[trigger] self.kids[n][i] == f
    }
    /// Page `idx` of tree `t` is there, and nobody but this tree has it: its frame has one reference, and so has every node above it.
    spec fn alone(self, t: Tree, idx: u64) -> bool {
        &&& t.height > 0 && idx < span_of(t.height as nat)
        &&& forall|l: nat| l < t.height ==> self.rc.contains_key(#[trigger] self.on_way(t, l, idx)) && self.rc[self.on_way(t, l, idx)] == 1
        &&& self.slot_of(t, idx) > HOLE && self.frc[self.slot_of(t, idx)] == 1
    }
}
spec fn last_decref(before: Store, after: Store, n: u32) -> bool {
    after == before || after == (Store { rc: before.rc.insert(n, 0), ..before })
}
proof fn lemma_remove_last(before: Store, middle: Store, after: Store, n: u32)
    requires before.empty(n), last_decref(before, middle, n), after == middle.removed(n)
    ensures after == before.removed(n)
{
    assert(after.rc =~= before.rc.remove(n));
    assert(after.kids =~= before.kids.remove(n));
    assert(after.level =~= before.level.remove(n));
    assert(after.frc == before.frc);
}
spec fn digit_of(idx: u64, level: nat) -> int { ((idx >> (6 * level) as u64) & 63) as int }
spec fn span_of(level: nat) -> u64 { (1u64 << (6 * level) as u64) }

impl PageMap {
    /// Frames that this map is charged for.
    pub closed spec fn frames(&self) -> nat { self.own as nat }
}
/// What the store is when a call comes in from code that no proof looks at yet: the real state of the slabs, with every count exact (both only
/// in words: ASSUMPTIONS.md, row `entry`), whole, and the tree in it.
#[verifier::external_body]
proof fn entry(m: &PageMap) -> (tracked st: Store)
    ensures st.wf(), st.holds(m.delta), m.own < usize::MAX
{
    unimplemented!()
}

proof fn lemma_refs_push(s: Seq<u32>, level: nat, x: u32, i: int)
    requires 0 <= i < s.len()
    ensures refs(s.take(i + 1), level, x) == refs(s.take(i), level, x) + if s[i] == x && is_ref(level, x) { 1nat } else { 0nat }
{
    assert(s.take(i + 1).drop_last() =~= s.take(i));
}
proof fn lemma_refs_zeros(level: nat, x: u32, n: int)
    requires 0 <= n <= FAN
    ensures level > 0 ==> refs(zeros().take(n), level, x) == 0
    decreases n
{
    if n > 0 {
        lemma_refs_zeros(level, x, n - 1);
        lemma_refs_push(zeros(), level, x, n - 1);
    }
}
/// The way down only reads nodes above `to`: if those are the same in another store, so is the way.
proof fn lemma_way_same(a: Store, b: Store, n: u32, from: nat, to: nat, idx: u64)
    requires
        a.wf(),
        n == 0 || a.rc.contains_key(n) && a.level[n] == from,
        !b.kids.contains_key(0),
        forall|m: u32| #[trigger] a.rc.contains_key(m) && a.level[m] > to ==> b.kids.contains_key(m) && b.kids[m] == a.kids[m],
    ensures
        b.below(n, from, to, idx) == a.below(n, from, to, idx),
        from >= to ==> (a.below(n, from, to, idx) == 0 || a.rc.contains_key(a.below(n, from, to, idx)) && a.level[a.below(n, from, to, idx)] == to),
    decreases from - to
{
    if from > to {
        lemma_fan();
        lemma_digit(idx, from);
        let c = a.child(n, digit_of(idx, from));
        if n != 0 {
            assert(a.rc.contains_key(n));
            assert(a.kids[n].len() == FAN);
            assert(a.kids[n][digit_of(idx, from)] == c);
            assert(c != 0 ==> a.rc.contains_key(c) && a.level[c] == from - 1);
        }
        assert(b.child(n, digit_of(idx, from)) == c);
        lemma_way_same(a, b, c, (from - 1) as nat, to, idx);
    }
}
proof fn lemma_digit(idx: u64, level: nat)
    ensures 0 <= digit_of(idx, level) < 64
{
    let s = (6 * level) as u64;
    assert((idx >> s) & 63 < 64) by (bit_vector);
}
}
verus! {
/// What `own` does to the store: the node that `slot` names afterwards has one reference, and every count is exact.
spec fn owned(a: Store, b: Store, was: u32, now: u32, level: nat) -> bool {
    &&& b.rc.contains_key(now) && b.rc[now] == 1 && b.level[now] == level
    // It is ours alone: nothing changes.
    &&& was != 0 && a.rc[was] == 1 ==> now == was && b == a
    // There was none: a new one, empty.
    &&& was == 0 ==> !a.rc.contains_key(now) && b == (Store { rc: a.rc.insert(now, 1), kids: a.kids.insert(now, zeros()), level: a.level.insert(now, level), ..a })
    // Others have it too: a copy, which holds one more reference to each thing that it holds, and the node one less.
    &&& was != 0 && a.rc[was] > 1 ==> {
        &&& !a.rc.contains_key(now) && b.kids == a.kids.insert(now, a.kids[was]) && b.level == a.level.insert(now, level)
        &&& b.rc.dom() == a.rc.dom().insert(now) && b.rc[was] == a.rc[was] - 1
        &&& forall|x: u32| #[trigger] a.rc.contains_key(x) && x != was ==> b.rc[x] == a.rc[x] + if level > 0 { refs(a.kids[was], level, x) } else { 0 }
        &&& forall|x: u32| #[trigger] b.frc[x] == a.frc[x] + if level == 0 { refs(a.kids[was], 0, x) } else { 0 }
    }
}
proof fn lemma_refs_none(s: Seq<u32>, level: nat, x: u32)
    requires forall|i: int| 0 <= i < s.len() ==> !(s[i] == x && is_ref(level, x))
    ensures refs(s, level, x) == 0
    decreases s.len()
{
    if s.len() > 0 {
        lemma_refs_none(s.drop_last(), level, x);
    }
}
}
verus! {
proof fn lemma_span(h: nat)
    requires h <= MAX_HEIGHT
    ensures h == MAX_HEIGHT ==> span_of(h) == MAX_PAGES, h < MAX_HEIGHT ==> span_of(h) < span_of(h + 1)
{
    let s = (6 * h) as u64;
    assert(s <= 36);
    assert(s <= 30 ==> (1u64 << s) < (1u64 << ((s + 6) as u64))) by (bit_vector);
    assert(1u64 << 36u64 == 0x10_0000_0000u64) by (bit_vector);
}
}
verus! {
proof fn lemma_digit_exec(idx: u64, level: u32)
    requires level <= MAX_HEIGHT
    ensures ((idx >> (BITS * level) as u64) as usize & (FAN - 1) as usize) as int == digit_of(idx, level as nat),
        ((idx >> (BITS * level) as u64) as usize & (FAN - 1) as usize) < 64
{
    let s = (6 * level) as u64;
    lemma_fan();
    assert((BITS * level) as u64 == s);
    assert(((idx >> s) as usize & 63usize) as u64 == (idx >> s) & 63u64) by (bit_vector);
    assert((idx >> s) as usize & 63usize < 64) by (bit_vector);
}
}
verus! {
proof fn lemma_fan()
    ensures FAN == 64, BITS == 6, MAX_HEIGHT == 6
{
    assert((1usize << 6u32) == 64) by (bit_vector);
}
}
verus! {
/// A node of which only slot 0 may name another, at the level below, is whole.
proof fn lemma_wf_set(st: Store, top: u32)
    requires
        st.rc.dom() == st.kids.dom(), st.kids.dom() == st.level.dom(), !st.rc.contains_key(0),
        st.rc.contains_key(top), st.rc[top] > 0, st.kids[top].len() == FAN, st.level[top] < MAX_HEIGHT, st.level[top] > 0,
        st.kids[top][0] != 0 ==> st.rc.contains_key(st.kids[top][0]) && st.level[st.kids[top][0]] == st.level[top] - 1,
        forall|i: int| 0 <= i < FAN && #[trigger] st.kids[top][i] != 0 ==> i == 0,
        forall|n: u32| #[trigger] st.rc.contains_key(n) && n != top ==> st.rc[n] > 0 && st.kids[n].len() == FAN && st.level[n] < MAX_HEIGHT,
        forall|n: u32, i: int| st.rc.contains_key(n) && n != top && st.level[n] > 0 && 0 <= i < FAN && #[trigger] st.kids[n][i] != 0
            ==> st.rc.contains_key(st.kids[n][i]) && st.level[st.kids[n][i]] == st.level[n] - 1,
    ensures st.wf()
{
}
/// The way down from `n` at `from` to `to`, one step further.
proof fn lemma_below_step(st: Store, n: u32, from: nat, to: nat, idx: u64)
    requires to < from
    ensures st.below(n, from, to, idx) == st.child(st.below(n, from, to + 1, idx), digit_of(idx, to + 1))
    decreases from - to
{
    reveal_with_fuel(Store::below, 2);
    if to + 1 < from {
        lemma_below_step(st, st.child(n, digit_of(idx, from)), (from - 1) as nat, to, idx);
    }
}
/// No node at another level than one below `m` is named by it.
proof fn lemma_refs_level(st: Store, m: u32, x: u32)
    requires st.wf(), st.rc.contains_key(m), st.level[m] > 0, !(st.rc.contains_key(x) && st.level[x] == st.level[m] - 1)
    ensures refs(st.kids[m], st.level[m], x) == 0
{
    lemma_fan();
    assert forall|j: int| 0 <= j < st.kids[m].len() implies !(st.kids[m][j] == x && is_ref(st.level[m], x)) by {
        if st.kids[m][j] != 0 {
            assert(st.rc.contains_key(st.kids[m][j]));
        }
    }
    lemma_refs_none(st.kids[m], st.level[m], x);
}
/// One step of the way down in `leaf_mut`: slot `digit` of `n`, at `level`, held `c0` and holds `c` now, which `own` made ours alone.
proof fn lemma_step(s0: Store, s2: Store, t: Tree, n: u32, c0: u32, c: u32, level: nat, idx: u64)
    requires
        s0.wf(), s0.holds(t), t.height > 0, 0 < level < t.height, n == s0.on_way(t, level, idx), idx < MAX_PAGES,
        forall|l: nat| level <= l < t.height ==> s0.rc.contains_key(#[trigger] s0.on_way(t, l, idx))
            && s0.rc[s0.on_way(t, l, idx)] == 1 && s0.level[s0.on_way(t, l, idx)] == l,
        c0 == s0.child(n, digit_of(idx, level)),
        exists|s1: Store| {
            &&& #[trigger] s1.wf() && owned(s0, s1, c0, c, (level - 1) as nat)
            &&& s2 == (Store { kids: s1.kids.insert(n, s1.kids[n].update(digit_of(idx, level), c)), ..s1 })
        },
    ensures
        s2.wf(), s2.holds(t), c == s2.on_way(t, (level - 1) as nat, idx),
        forall|l: nat| (level - 1) as nat <= l < t.height ==> s2.rc.contains_key(#[trigger] s2.on_way(t, l, idx))
            && s2.rc[s2.on_way(t, l, idx)] == 1 && s2.level[s2.on_way(t, l, idx)] == l,
{
    lemma_fan();
    lemma_digit(idx, level);
    let d = digit_of(idx, level);
    let s1 = choose|s1: Store| #[trigger] s1.wf() && owned(s0, s1, c0, c, (level - 1) as nat)
        && s2 == (Store { kids: s1.kids.insert(n, s1.kids[n].update(d, c)), ..s1 });
    // What was in use still is, at the same level, and its slots are those of before but where `own` made a new node.
    assert(s0.rc.dom().subset_of(s1.rc.dom()));
    assert forall|m: u32| #[trigger] s0.rc.contains_key(m) implies s1.level[m] == s0.level[m] && s1.kids[m] == s0.kids[m] by {}
    assert(s2.kids.dom() =~= s1.kids.dom());
    assert forall|m: u32, i: int| s2.rc.contains_key(m) && s2.level[m] > 0 && 0 <= i < FAN && #[trigger] s2.kids[m][i] != 0
        implies s2.rc.contains_key(s2.kids[m][i]) && s2.level[s2.kids[m][i]] == s2.level[m] - 1 by {
        if m != n {
            assert(s2.kids[m] == s1.kids[m]);
        } else if i != d {
            assert(s2.kids[m][i] == s1.kids[m][i]);
        }
    }
    assert(s2.wf());
    // The way down to `n` is the same.
    assert forall|l: nat| level <= l < t.height implies s2.on_way(t, l, idx) == #[trigger] s0.on_way(t, l, idx) by {
        assert forall|m: u32| #[trigger] s0.rc.contains_key(m) && s0.level[m] > l implies s2.kids.contains_key(m) && s2.kids[m] == s0.kids[m] by {
            assert(m != n);
        }
        lemma_way_same(s0, s2, t.root, (t.height - 1) as nat, l, idx);
    }
    // And one step further, `c`.
    lemma_below_step(s2, t.root, (t.height - 1) as nat, (level - 1) as nat, idx);
    assert(s2.on_way(t, level, idx) == n);
    assert(s2.kids[n][d] == c);
    // Nobody on the way above lost or gained a reference.
    assert forall|l: nat| (level - 1) as nat <= l < t.height implies s2.rc.contains_key(#[trigger] s2.on_way(t, l, idx))
        && s2.rc[s2.on_way(t, l, idx)] == 1 && s2.level[s2.on_way(t, l, idx)] == l by {
        if l >= level {
            let x = s0.on_way(t, l, idx);
            assert(s2.on_way(t, l, idx) == x);
            assert(s0.rc.contains_key(x) && s0.rc[x] == 1 && s0.level[x] == l);
            if c0 != 0 && s0.rc[c0] > 1 {
                assert(x != c0);
                if level - 1 > 0 {
                    lemma_refs_level(s0, c0, x);
                }
            }
        }
    }
}
}
verus! {
/// `own` names no frame that no leaf named before, and changes no count of one.
proof fn lemma_own_frc(a: Store, b: Store, was: u32, now: u32, level: nat, x: u32)
    requires a.wf(), was == 0 || a.rc.contains_key(was) && a.level[was] == level, owned(a, b, was, now, level), x > HOLE, !a.frc_in(x)
    ensures !b.frc_in(x), b.frc[x] == a.frc[x]
{
    lemma_fan();
    if was != 0 && a.rc[was] > 1 {
        if level == 0 {
            assert forall|j: int| 0 <= j < a.kids[was].len() implies !(a.kids[was][j] == x && is_ref(0, x)) by {
                if a.kids[was][j] == x {
                    assert(a.frc_in(x));
                }
            }
            lemma_refs_none(a.kids[was], 0, x);
        }
        if b.frc_in(x) {
            let (n, i) = choose|n: u32, i: int| b.rc.contains_key(n) && b.level[n] == 0 && 0 <= i < FAN && #[trigger] b.kids[n][i] == x;
            if n == now {
                assert(a.kids[was][i] == x);
                assert(a.frc_in(x));
            } else {
                assert(a.kids[n][i] == x);
                assert(a.frc_in(x));
            }
        }
    }
    if was == 0 && b.frc_in(x) {
        let (n, i) = choose|n: u32, i: int| b.rc.contains_key(n) && b.level[n] == 0 && 0 <= i < FAN && #[trigger] b.kids[n][i] == x;
        if n != now {
            assert(a.kids[n][i] == x);
            assert(a.frc_in(x));
        }
    }
}
/// A slot of a node above the leaves names no frame.
proof fn lemma_set_frc(a: Store, b: Store, n: u32, i: int, v: u32, x: u32)
    requires a.wf(), a.rc.contains_key(n), a.level[n] > 0, 0 <= i < FAN, b == (Store { kids: a.kids.insert(n, a.kids[n].update(i, v)), ..a }),
        !a.frc_in(x)
    ensures !b.frc_in(x), b.frc[x] == a.frc[x]
{
    if b.frc_in(x) {
        let (m, j) = choose|m: u32, j: int| b.rc.contains_key(m) && b.level[m] == 0 && 0 <= j < FAN && #[trigger] b.kids[m][j] == x;
        assert(m != n);
        assert(a.kids[m][j] == x);
        assert(a.frc_in(x));
    }
}
/// What `put` does after `leaf_mut`: the slot of the page holds `f`, the way down is the same, and the store is whole.
proof fn lemma_put(s1: Store, s2: Store, t: Tree, n: u32, f: u32, idx: u64)
    requires
        s1.wf(), s1.holds(t), t.height > 0, idx < span_of(t.height as nat), idx < MAX_PAGES, n == s1.on_way(t, 0, idx),
        forall|l: nat| l < t.height ==> s1.rc.contains_key(#[trigger] s1.on_way(t, l, idx)) && s1.rc[s1.on_way(t, l, idx)] == 1
            && s1.level[s1.on_way(t, l, idx)] == l,
        s2 == (Store { kids: s1.kids.insert(n, s1.kids[n].update(digit_of(idx, 0), f)), ..s1 }),
    ensures
        s2.wf(), s2.holds(t), s2.slot_of(t, idx) == f,
        forall|l: nat| l < t.height ==> s2.rc.contains_key(#[trigger] s2.on_way(t, l, idx)) && s2.rc[s2.on_way(t, l, idx)] == 1,
{
    lemma_fan();
    lemma_digit(idx, 0);
    assert(s1.rc.contains_key(s1.on_way(t, 0, idx)));
    assert(s2.kids.dom() =~= s1.kids.dom());
    assert forall|m: u32, i: int| s2.rc.contains_key(m) && s2.level[m] > 0 && 0 <= i < FAN && #[trigger] s2.kids[m][i] != 0
        implies s2.rc.contains_key(s2.kids[m][i]) && s2.level[s2.kids[m][i]] == s2.level[m] - 1 by {
        assert(m != n);
        assert(s2.kids[m] == s1.kids[m]);
    }
    assert(s2.wf());
    assert forall|l: nat| l < t.height implies s2.on_way(t, l, idx) == #[trigger] s1.on_way(t, l, idx) by {
        assert forall|m: u32| #[trigger] s1.rc.contains_key(m) && s1.level[m] > l implies s2.kids.contains_key(m) && s2.kids[m] == s1.kids[m] by {
            assert(m != n);
        }
        lemma_way_same(s1, s2, t.root, (t.height - 1) as nat, l, idx);
    }
    assert(s2.on_way(t, 0, idx) == n);
    assert(s2.kids[n][digit_of(idx, 0)] == f);
    assert forall|l: nat| l < t.height implies s2.rc.contains_key(#[trigger] s2.on_way(t, l, idx)) && s2.rc[s2.on_way(t, l, idx)] == 1 by {
        assert(s2.on_way(t, l, idx) == s1.on_way(t, l, idx));
    }
}
}
