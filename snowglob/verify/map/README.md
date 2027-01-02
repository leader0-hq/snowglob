# map.rs: the page map's counts, and who may write a page

`PageMap` in [map.rs](../../crates/flake/src/map.rs) is a tree of nodes of 64 slots, shared between copies of an address space: a copy
shares the root, and a write copies what is shared on the way down to the page. Nodes and frames carry reference counts. A page may be
written in place only if nobody else has it, and [pagestate](../pagestate/README.md) takes that, as `has_alone` and `is_owned`, for
granted. This is the first piece of the proof under it.

**Proven** with Verus for the file as it is shipped, for all trees and pages, under the [assumptions](../ASSUMPTIONS.md): the
functions of the slabs (a new cell is one not in use, counts go up and down by one), and `entry`, which says that when a call comes in the
store is the slabs' real state, every count is exact, and the store is whole.

1. **A copy counts exactly** (`own`). When the way down to a page meets a node that others have too, the copy has one reference, the
   node one less, and everything the node names, nodes or frames, one more for each slot that names it. No other count changes. A node
   that was ours alone stays as it is; where there was none, a new empty one with one reference comes.
2. **On the way to a page that is written, every node is ours alone** (`Tree::leaf_mut`): afterwards each node from the root to the
   leaf has one reference, the tree is high enough for the page, and a number from `MAX_PAGES` on is refused with a panic.
3. **`insert`** (`PageMap::insert`, `Tree::put`) puts the frame into the slot of the page, with its reference, and the page is ours
   alone afterwards if nobody else had the frame; the count of frames goes up by at most one.
4. **`is_owned` says "yes" only for a page that is ours alone** (`Tree::alone`): it has a frame, and the frame and every node above it
   have one reference. In a build for tests, `PK_SHAREDOWN` makes it lie on purpose; the proof is of the product, where that switch is
   not there (`shared_is_ours`).
5. **`release`** of a node that others have too takes one off its count and changes nothing else.
6. **`release` of a last reference to an empty node** (`Store::empty`, `lemma_remove_last`): if the store is whole, the node has one
   reference at the given level and no slot holds a reference, the final store is exactly the initial one without that node's count,
   slots and level. Every frame and every other node is unchanged. The slab may leave the count at 1 or 0 between the last `decref`
   and `free`; the proof covers both. This is an exact removal result, not a claim that `wf` is preserved when incoming holders exist:
   those holders are not modeled yet.
7. **`release` of a last reference to a nonempty leaf node** (level 0): if the store is whole, the node is in use, has one reference,
   sits at level 0 and at least one slot holds a frame, the final store has that node's count, slots and level removed, and every
   other node's count, slots and level unchanged. What happens to the counts of the frames in the node's slots is stated by
   `frame_decref` alone (each either goes down by one or stays, for `limbo`); the proof does not constrain them. This is a structural
   removal result, not a claim about frame counts or about `wf` with incoming holders.
8. The store stays whole through items 1–5: every node in use has a count above 0, 64 slots and a level below 6, and names only
   nodes in use one level below.

"Ours alone" is with one reference, and that means one owner only because the counts are exact: item 1 shows that the copy keeps them
so, and `entry` assumes it, in so many words, for whatever the other functions did before. `entry` also assumes that the store is the
real state of the slabs, and that it is whole ([ASSUMPTIONS.md](../ASSUMPTIONS.md), row `entry`). Exactness can't go into the
specification yet: the store would have to know every holder of a reference, the other trees, the `Frame`s and the lists of `limbo`. Another CPU may give up a reference at any moment, which can make a
page ours alone, never the other way: a node with one reference is named by this tree only, so nobody else can add one.

`heart.py map` takes about 4 seconds. `heart.py --plant map` puts 26 faults into a copy, in about a minute: 23 must make the proof
fail (a copy that doesn't count what it names, counts it twice, keeps the old reference or isn't hung in; a shared node taken for ours;
one level short on the way down; a frame in another slot; `is_owned` without asking the frame or the root; the control of the tests on
in the product; a replaced page counted twice; a last empty node not freed, freed under another index, made to drop a frame or given an
invented child; a last nonempty node has a slot overwritten during its release), and 3 are found by a search in the file: a count
changed, or a node written, where no proof looks, and a function without a specification.

**How the file helps.** Every call to the slabs of nodes and frames goes through one small function with a specification (`child`,
`set_child`, `new_node`, `node_incref`, ...); the store that they change exists for the proof only and costs nothing at run time.
`heart.py` counts the words that change a count or write into a node (`nodes().incref(`, `slots_mut(`, ...), so a new one outside of the
proven functions is noticed, and refuses a function without a specification that isn't in its list.

**Not proven yet**, in the order in which it is to come:

* That the pages of a tree are the same after a write but for the one that changed, and that the other pages stay ours alone
  (`a_change_leaves_whose_the_other_pages_are` tests it). That needs a view of the tree as a map from page to frame.
* That the other functions that change a tree or a count keep the store whole and the counts exact: `clear` and `remove_range`,
  `release` of a last reference to a node with outgoing references at a level above 0 (which frees the node and what only it named),
  `Tree::clone` and `Drop`, `freeze`, `own_ptr` (the write of a page, `mine` in pagestate), and the lists of `limbo`. The empty-node
  case of `release` and the nonempty leaf-node (level 0) case are proven above; the nonempty case at a level above 0, which recurses
  into child nodes, is not. Once the rest are, `entry` can go, and pagestate can take the specifications proven here in place of what
  it assumes of `PageMap`.
* The slab (crates/flake/src/slab.rs and bits.rs): that an index stays below the number of cells and is never handed out twice, through
  the lists of each thread and the bitmap. Today `new_node` and `into_raw` take that for granted.
* `get`, `for_each`, `diff` and `only_in`, which read the tree.

**Specification:** [spec.rs](spec.rs) and the `verus_spec` lines in the file. Not yet approved by a second reviewer.
