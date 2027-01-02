#!/usr/bin/env python3
"""The proofs with Verus, each on a file as it is shipped: place/README.md, pagestate/README.md and map/README.md.

  heart.py [NAME]           the proofs, or one
  heart.py --plant [NAME]   the controls: each fault below, put into a copy, must make the proof fail

A proof whose files, command and prover are those of an earlier run isn't run again (proven.py); --no-cache runs it.
Needs Verus as tools.sh installs it; without it: exit status 77.
"""
import functools
import inspect
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import proven

SNOWGLOB = HERE.parent
VERUS = Path(os.environ.get("SNOWGLOB_VERIFY_TOOLS") or Path.home() / ".cache/snowglob-verify") / "verus"
SRC = VERUS / "src/source"
# In place of the function that must fail: `doors` must refuse it.
DOOR = "a way around the proof"
PROOFS = {
    "place": {
        "file": "crates/flurry/src/place.rs",
        # So many functions and lemmas are shown now. Fewer means that something fell out of the proof.
        "count": 31,
        # Words that make such a thing, or guard a function whose callers nobody proves, and how often they stand in the file.
        "makes": (("Empty {", 3), ("Clean {", 6), ("Place {", 8), ("assert!(i < LANES as usize);", 1)),
        # Functions without a specification: Verus says nothing about them. A new one may be a way around the proof.
        "skipped": "range has one word set read write len atomic ours guarded pretend parts left freed bury settle mourn new take look",
        # Name, code, what stands there instead, function that must fail.
        "faults": [
            # name, code, what stands there instead, function that must fail
            ("only the head of the commands is wiped", "erase(self.at[CMD], part_len(CMD))", "erase(self.at[CMD], 4096)", "wipe"),
            ("only the control pages of the first lane are wiped", "erase(self.at[CTL], part_len(CTL))", "erase(self.at[CTL], CTL_SIZE as usize)", "wipe"),
            ("one part is wiped twice, the other never", "erase(self.at[CMD], part_len(CMD))", "erase(self.at[CTL], part_len(CMD))", "wipe"),
            ("a used place is handed on as it is", "        let Some(ctl) = erase(self.at[CTL], part_len(CTL)) else { return Err(self) };\n",
             "        let ctl = Empty { at: self.at[CTL], len: part_len(CTL) };\n", "wipe"),
            ("handed on although the host refused", "Err(p) => self.stuck.push(p),", "Err(p) => return Some(Clean { n: p.n, ctl: Empty { at: p.at[0], len: part_len(0) }, cmd: Empty { at: p.at[1], len: part_len(1) }, right: p.right }),", "clean"),
            ("a number is given out and not counted", "        self.next += 1;\n", "", "first"),
            ("each new place has the number 0", "        let n = self.next;\n", "        let n = 0;\n", "first"),
            ("a place given back stays in the list, for the next one too", "if let Some(p) = self.free.pop() {\n            return Some(p);",
             "if let Some(p) = self.free.last() {\n            let (n, at) = (p.n, p.at);\n            return Some(Place { n, at, right: new_right(&mut self.rights, n) });", "find"),
            ("the same without a right", "if let Some(p) = self.free.pop() {\n            return Some(p);",
             "if let Some(p) = self.free.last() {\n            return Some(Place { n: p.n, at: p.at });", "missing field `right`"),
            ("the same with the right of the other", "if let Some(p) = self.free.pop() {\n            return Some(p);",
             "if let Some(p) = self.free.last() {\n            return Some(Place { n: p.n, at: p.at, right: p.right });", "cannot move out of `p.right`"),
            ("another number than that of the place", "if let Some(p) = self.free.pop() {\n            return Some(p);",
             "if let Some(p) = self.free.pop() {\n            return Some(Place { n: p.n / 2, at: p.at, right: p.right });", "find"),
            ("the memory of another place", "if let Some(p) = self.free.pop() {\n            return Some(p);",
             "if let Some(p) = self.free.pop() {\n            return Some(Place { n: p.n, at: self.at, right: p.right });", "find"),
            ("one place more than there are", "            if self.next < MOST {", "            if self.next <= MOST {", "find"),
            ("the other side is told the number of another place", "        self.n as u64\n", "        self.n as u64 / 2\n", "number"),
            ("a function without a specification behind a loop", "/// For the proofs in `native`", "pub fn any(all: &mut Places) -> Option<Place> {\n    all.free.pop()\n}\n/// For the proofs in `native`", DOOR),
            ("a lane that doesn't exist is given out", "        assert!(i < LANES as usize);\n        (Pages", "        (Pages", DOOR),
            ("places overlap in one part", "n * part_len(CMD))]", "n * part_len(CTL))]", "first"),
            ("a lane sees half of the next one", "len: CTL_SIZE as usize }, CTL_VA", "len: CTL_SIZE as usize * 3 / 2 }, CTL_VA", "lane"),
            ("the other side is told another lane", "CTL_VA + lane_off(i) as u64)", "CTL_VA)", "lane"),
        ],
    },
    "pagestate": {
        "file": "crates/flurry/src/pagestate.rs",
        "count": 26,
        # Who empties the list of what is to be forgotten, but for tests: `catch_up`, and where all that was mapped goes anyway.
        # Another `Pages` in its place empties it too: a loan in `write_ahead`.
        "outside": {
            r"\btake_told\b": {"follow.rs": 2, "layout.rs": 1, "slots_native.rs": 2},
            # Who says that he has changed all that is remembered of a page: `near` in ahead.rs, for whoever takes the pages from there; mm.rs, for
            # whoever calls `entered` (guest.rs and native.rs; lib.rs has the empty one); hands.rs, in `forget`, after an unmap, and in `fork`, after it took all rights to write.
            r"\ball_know(?:_rights)?\b": {"ahead.rs": 1, "hands.rs": 2, "mm.rs": 1},
            r"\bentered\(": {"guest.rs": 1, "lib.rs": 1, "mm.rs": 1, "native.rs": 1},
            r"(?:\.|\*)pages\s*=[^=]|mem::(?:take|replace|swap)\([^;]*\.pages\b(?!\.)|&mut (?:\w+\.)*pages\b(?!\.)|\bpages\.clone_from\(": {"ahead.rs": 1},
            # Whoever keeps a frame of a page shares it, and the page can't be written any more: a move and the new order of the arena,
            # which both put it back through the door. `ahead.rs` keeps numbers only.
            r"for_each\([^;]*\bf\.clone\(\)|\bpages\.get\([^;]*\bclone[d(]": {"layout.rs": 2, "mm.rs": 1},
            # Who says which host page a guest page is; in mm.rs one function, whose head is counted too, and in lib.rs the type itself. Its fields are private to the engine.
            r"\bHostPage \{ ?(?!$)|^    HostPage \{$": {"ahead.rs": 4, "lib.rs": 1, "slots_native.rs": 1, "mm.rs": 2},

        },
        "outside-faults": [
            ("the list is emptied by its full name", "layout.rs", "            mm.wrote = Default::default();\n", "        crate::pagestate::Pages::take_told(&mut mm.pages);\n            mm.wrote = Default::default();\n"),
            ("other pages in the place of these", "layout.rs", "            mm.wrote = Default::default();\n", "        mm.pages = Default::default();\n            mm.wrote = Default::default();\n"),
            ("a caller settles what he has not changed", "layout.rs", "            mm.wrote = Default::default();\n", "        mm.pages.all_know(0, 1);\n            mm.wrote = Default::default();\n"),
            ("a frame is kept, and its page is shared without a word", "mm.rs", "        self.freed += self.pages.unmap(", "        self.pages.for_each(r.clone(), |_, f| std::mem::forget(f.clone()));\n        self.freed += self.pages.unmap("),
            ("the pages are replaced by clone_from", "layout.rs", "            mm.wrote = Default::default();\n", "        mm.pages.clone_from(&Default::default());\n            mm.wrote = Default::default();\n"),
            ("a frame is kept, by get", "layout.rs", "            mm.wrote = Default::default();\n", "        std::mem::forget(mm.pages.get(0).cloned());\n            mm.wrote = Default::default();\n"),
            ("a right that nobody gave", "guest.rs", "                cpu.fill_tlb(va, p);\n", "                cpu.fill_tlb(va, crate::HostPage { writable: true, ..p });\n"),
            ("the pages are taken away", "layout.rs", "            mm.wrote = Default::default();\n", "        drop(std::mem::take(&mut mm.pages));\n            mm.wrote = Default::default();\n"),
        ],
        "makes": (("Pages { map", 2), ("self.told", 9), ("self.all", 5), ("self.rights", 7), ("    map: PageMap", 1), ("&mut self.map", 3), ("&mut PageMap", 3), ("DerefMut", 0)),
        "skipped": "deref",
        "faults": [
            ("a new frame is not told: whoever reads the old one goes on", "        Ok(Write::Moved(p))\n", "        Ok(Write::Own(p))\n", "write"),
            ("a shared page is taken for our own", "        if owned(&self.map, idx) {\n", "        if true {\n", "write"),
            ("a page that is shared can be written when it was read", "may_write && owned(&self.map, idx)", "may_write", "read"),
            ("a page of a mapping that may only be read can be written", "may_write && owned(&self.map, idx)", "owned(&self.map, idx)", "read"),
            ("the right to write is remembered although the page is shared", "(!writable || owned(&self.map, idx))", "true", "still"),
            ("a page in another frame is taken for the remembered one", "f.index() == frame && (", "(", "still"),
            ("a second door: the map itself, to change it", "    pub fn freeze(&mut self)", "    pub fn raw(&mut self) -> &mut PageMap {\n        &mut self.map\n    }\n    pub fn freeze(&mut self)", DOOR),
            ("a second door in other words", "    pub fn freeze(&mut self)", "    pub fn raw(&mut self, f: impl Fn(&mut Pages)) {\n        f(self)\n    }\n    pub fn freeze(&mut self)", DOOR),
            ("a second door: DerefMut", "#[cfg_attr(verus_keep_ghost, verus_verify)]\nimpl Pages {\n", "#[cfg(not(verus_keep_ghost))]\nimpl std::ops::DerefMut for Pages {\n    fn deref_mut(&mut self) -> &mut PageMap {\n        &mut self.map\n    }\n}\n#[cfg_attr(verus_keep_ghost, verus_verify)]\nimpl Pages {\n", DOOR),
            ("a replaced page counts twice, as it did in write_ahead", "        if self.map.get(idx).is_none() {\n", "        {\n", "place"),
            ("the new frame does not get what the page held", "Some(o) => filled(f, Some(o))?,", "Some(_) => filled(f, below)?,", "renew"),
            ("a page of a file begins with zeros", "None => filled(f, below)?,", "None => filled(f, None)?,", "renew"),
            ("a page that can't be read becomes one of zeros", "Some(o) => filled(f, Some(o))?,", "Some(o) => if o.ready().is_err() { filled(f, None)? } else { filled(f, Some(o))? },", "renew"),
            ("a page that can't be read is said to be missing", "let p = mine(&mut self.map, idx)?;", "let Ok(p) = mine(&mut self.map, idx) else { return Ok(Write::Missing) };", "write"),
            ("the place of the old frame is given back", "        let p = f.ptr();\n        self.place(idx, f);\n",
             "        let p = match self.map.get(idx) { Some(o) => o.ptr(), None => f.ptr() };\n        self.place(idx, f);\n", "put"),
            ("one page too few is dropped", "self.map.remove_range(s..e);", "self.map.remove_range(s..e.saturating_sub(1));", "unmap"),
            ("dropped pages still count", "        self.present -= n;\n", "", "unmap"),
            ("more frames than allowed", "if self.map.own_frames() >= most {", "if self.map.own_frames() > most {", "write"),
            ("the copy for a child has another count", "Pages { map, present: self.present,", "Pages { map, present: 0,", "share_all"),
            ("a sealed page can still be written", "        layer(&mut self.map);\n        self.rights = true;\n", "        layer(&mut self.map);\n", "freeze"),
            ("a child doesn't hear what is to be forgotten", "let told = copy_of(&self.told);", "let told = Vec::new();", "share_all"),
            ("a full list loses the page", "            self.all = true;\n", "", "put_down"),
            ("the list grows without an end", "if self.told.len() < TOLD_MAX {", "if true {", "put_down"),
            ("a full list says that it isn't", "Told { pages, all, rights }", "Told { pages, all: false, rights }", "take_told"),
            ("nobody asks whether the list was full", "self.all || self.rights || !", "self.rights || !", "is_told"),
            ("nobody asks for the rights", "self.all || self.rights || !", "self.all || !", "is_told"),
            ("a page that is replaced ends what others were told", "        self.map.insert(idx, f);\n", "        self.map.insert(idx, f);\n        self.told.clear();\n", "place"),
            ("a page is replaced and nobody hears of it, as in write_ahead", "        self.map.insert(idx, f);\n        self.tell(idx, idx + 1);\n", "        self.map.insert(idx, f);\n", "place"),
            ("only who had a page of his own hears of a new one", "        self.map.insert(idx, f);\n        self.tell(idx, idx + 1);\n", "        let had = self.map.get(idx).is_some();\n        self.map.insert(idx, f);\n        if had {\n            self.tell(idx, idx + 1);\n        }\n", "place"),
            ("a shared page is copied and nobody hears of it", "        let p = mine(&mut self.map, idx)?;\n        self.tell(idx, idx + 1);\n", "        let p = mine(&mut self.map, idx)?;\n", "write"),
            ("dropped pages are still remembered", "            self.tell(s, e);\n", "            self.tell(s, s + 1);\n", "unmap"),
            ("a parent keeps the right to write to what the child has", "        self.rights = true;\n        let told", "        let told", "share_all"),
            ("the rights are forgotten when the list is taken", "(self.all, self.rights) = (false, false);", "(self.all, self.rights) = (false, self.rights);", "take_told"),
            ("two pieces are made one, and what lies between is lost", "Some((a, b)) if a <= s && b == s && s <= e => (a, e),", "Some((_, b)) if b == s && s <= e => (s, e),", "tell"),
            ("who settles one page takes those before with it", "            } else if a < s {\n                self.put_down((a, s));\n", "", "all_know"),
            ("who settles takes the last piece, whatever it is", "if b != e || s < a {", "if s < a {", "all_know"),
            # The first six are a second reviewer's: the first specification let them pass.
            ("rights that are gone are there again when another page changes", "        self.map.insert(idx, f);\n", "        let o = &mut *self;\n        o.rights = false;\n        self.map.insert(idx, f);\n", "place"),
            ("the same when pages are dropped", "        self.map.remove_range(s..e);\n", "        let o = &mut *self;\n        o.rights = false;\n        self.map.remove_range(s..e);\n", "unmap"),
            ("the same when a page is copied", "        let p = mine(&mut self.map, idx)?;\n", "        let p = mine(&mut self.map, idx)?;\n        let o = &mut *self;\n        o.rights = false;\n", "write"),
            ("a change of one page shares all others without a word", "        self.map.insert(idx, f);\n", "        let o = &mut *self;\n        let _kept = twin(&mut o.map);\n        self.map.insert(idx, f);\n", "place"),
            ("the same when pages are dropped, all others are shared", "        self.map.remove_range(s..e);\n", "        let o = &mut *self;\n        let _kept = twin(&mut o.map);\n        self.map.remove_range(s..e);\n", "unmap"),
            ("the same when a page is copied, all others are shared", "        let p = mine(&mut self.map, idx)?;\n", "        let o = &mut *self;\n        let _kept = twin(&mut o.map);\n        let p = mine(&mut self.map, idx)?;\n", "write"),
            ("dropping nothing says that the rights are back", "            self.tell(s, e);\n        }\n        n\n", "            self.tell(s, e);\n        } else {\n            self.rights = false;\n        }\n        n\n", "unmap"),
            ("a new page keeps the rights gone only if the list is full", "        self.map.insert(idx, f);\n", "        self.map.insert(idx, f);\n        self.rights = self.all;\n", "place"),
            ("rights are back when a page is renewed", "        Ok(self.put(idx, f))\n", "        self.rights = false;\n        Ok(self.put(idx, f))\n", "renew"),
            ("a copy of the list has one piece less", "while r.len() < v.len() {", "while r.len() + 1 < v.len() {", "copy_of"),
        ],
    },
    "map": {
        "file": "crates/flake/src/map.rs",
        "count": 48,
        # Whatever changes a count, or writes into a node, outside of the functions that the proof looks at, and where the store comes in.
        "makes": (("nodes().incref(", 2), ("nodes().decref(", 1), ("nodes().alloc(", 1), ("nodes().free(", 1), ("retain_raw(", 1), ("release_raw(", 2),
                  ("slots_mut(", 4), ("entry(", 5), ("own += ", 2), ("own -= ", 1), ("shared_is_ours()", 2)),
        "skipped": "nodes give_back_nodes slots slots_mut clone drop slot slot_mut clear clear view child leaf walk diff diff pick new get get_mut own_ptr is_owned remove "
                   "remove_range own_frames for_each freeze only_in node_stats",
        "faults": [
            ("a copy doesn't count the nodes that it names", "                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n                node_incref(c);\n", "", "own"),
            ("a copy doesn't count the frames that it names", "                    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n                    frame_incref(c);\n", "", "own"),
            ("a copy counts a node twice", "                node_incref(c);\n", "                node_incref(c);\n                node_incref(c);\n", "own"),
            ("the node that was copied keeps its reference", "        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        release(old, level);\n", "", "own"),
            ("a shared node is taken for ours", "    if !u {\n", "    if false {\n", "own"),
            ("the slot keeps naming the shared node", "        let n = new_node(&from);\n        *slot = n;\n", "        let n = new_node(&from);\n", "own"),
            ("the last reference is given up where it was not the last", "    if last {\n", "    if true {\n", "release"),
            ("a last empty node is not freed", "        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        node_free(n);\n", "", "release"),
            ("a last empty node frees another node", "        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        node_free(n);\n", "        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        node_free(0);\n", "release"),
            ("a last empty node drops a frame", "        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        node_free(n);\n", "        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        frame_decref(2);\n        #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n        node_free(n);\n", "release"),
            ("a last empty node invents a child", "            #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(&*st)))]\n            let c = child(n, i);\n", "            let c = 2;\n", "release"),
            ("a last nonempty node has a slot overwritten during release", "            } else if c > HOLE {\n                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n                frame_decref(c);\n            }\n",
             "            } else if c > HOLE {\n                #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n                frame_decref(c);\n                unsafe {\n                    #[cfg_attr(verus_keep_ghost, verus_spec(with Tracked(st)))]\n                    set_child(n, i, 0);\n                }\n            }\n", "release"),
            ("a copied node is not hung into its parent", "set_child(n, d, c);", "set_child(n, d, 0);", "leaf_mut"),
            ("a new node is hung in only where it is the old one", "            if c != was {\n", "            if c == was {\n", "leaf_mut"),
            ("one level short on the way down", "        while level > 0 {\n            #[cfg(verus_keep_ghost)]\n            proof! { lemma_fan(); }",
             "        while level > 1 {\n            #[cfg(verus_keep_ghost)]\n            proof! { lemma_fan(); }", "leaf_mut"),
            ("the tree is one level too low for the page", "while self.height == 0 || idx >= span(self.height) {", "while self.height == 0 || idx > span(self.height) {", "leaf_mut"),
            ("the root is not made ours", "own(&mut self.root, self.height - 1);", "own(&mut 0, self.height - 1);", "leaf_mut"),
            ("the frame goes into another slot", "set_child(n, d, f);", "set_child(n, 0, f);", "put"),
            ("a page below a shared node is taken for ours", "if !u && !shared_is_ours() {", "if false {", "alone"),
            ("nobody asks whether the frame is shared", "        let u = frame_unique(n);\n        u\n", "        let u = frame_unique(n);\n        u || n > HOLE\n", "alone"),
            ("the root is not asked", "        let mut level = self.height;\n", "        let mut level = self.height - 1;\n", "alone"),
            ("the control of the tests is on in the product", "    #[cfg(not(feature = \"hostile\"))]\n    false\n", "    #[cfg(not(feature = \"hostile\"))]\n    true\n", "shared_is_ours"),
            ("a replaced page counts twice", "            self.own += 1;\n", "            self.own += 2;\n", "insert"),
            ("a count changed where no proof looks", "    pub fn own_frames(&self) -> usize {\n", "    pub fn own_frames(&self) -> usize {\n        nodes().incref(self.delta.root);\n", DOOR),
            ("a node written where no proof looks", "    pub fn own_frames(&self) -> usize {\n", "    pub fn own_frames(&self) -> usize {\n        unsafe { slots_mut(self.delta.root)[0] = 0 };\n", DOOR),
            ("a function without a specification that changes the tree", "/// A panic if the number is too high.",
             "fn more(t: &mut Tree) {\n    t.root = 0;\n}\n/// A panic if the number is too high.", DOOR),
        ],
    },
}


def doors(name, text):
    """Verus doesn't look at functions that aren't marked. So the file is searched for new ones, and for other ways around the proof."""
    proof, bad = PROOFS[name], []
    for word, n in proof["makes"]:
        if text.count(word) != n:
            bad.append(f"`{word}` stands {text.count(word)} times in {proof['file']} instead of {n}")
    text = re.split(r"^#\[cfg\(test\)\]\nmod ", text, flags=re.M)[0]
    # What only Kani compiles is no way into the product.
    text = re.sub(r"^#\[cfg\(kani\)\]\n(?:pub(?:\([^)]*\))? )?(?:fn|mod) .*?^}\n", "", text, flags=re.M | re.S)
    # A specification belongs to the next function after its brackets, if nothing but attributes and comments stands between: that of a
    # loop belongs to none.
    fn, marked = re.compile(r"^\s*(?:pub(?:\([^)]*\))? )?(?:(?:const|unsafe|async|extern(?: \"\w+\")?) )*fn (\w+)", re.M), set()
    for m in re.finditer(r"verus_spec\(", text):
        at, depth = m.end(), 1
        while depth:
            depth += {"(": 1, ")": -1}.get(text[at], 0)
            at += 1
        f = fn.search(text, at)
        if f and re.fullmatch(r"\)*\]\s*(?:(?://.*|#\[.*\])\s*)*", text[at:f.start()]):
            marked.add(f.start(1))
    got = [f[1] for f in fn.finditer(text) if f.start(1) not in marked]
    want = proof["skipped"].split()
    if sorted(got) != sorted(want):
        bad.append(f"functions without a specification: new {sorted(set(got) - set(want))}, gone {sorted(set(want) - set(got))}, {len(got)} instead of {len(want)}")
    return "; ".join(bad)


def outside(name, change=lambda f, text: text):
    """What matches stands only where it is known to, tests left out. No crate but these two sees the pages of an address space. The proven file itself is for `doors`."""
    bad, own = [], SNOWGLOB / PROOFS[name]["file"]
    for what, want in PROOFS[name].get("outside", {}).items():
        got = {}
        for f in sorted(f for c in ("flurry", "crystal") for f in (SNOWGLOB / "crates" / c).rglob("*.rs")):
            text = re.split(r"^#\[cfg\(test\)\]\nmod ", change(f, f.read_text()), flags=re.M)[0]
            if f != own and (n := len(re.findall(what, text))):
                got[f.name] = got.get(f.name, 0) + n
        if got != want:
            bad.append(f"`{what}` stands in {got} instead of {want}")
    return "; ".join(bad)


def reads(root, name):
    """What the proof takes in, followed from its root.rs."""
    todo, out = [root / "verify" / name / "root.rs", root / "crates/dome/stub/abi.h"], {}
    while todo:
        f = todo.pop()
        if (rel := str(f.relative_to(root))) in out:
            continue
        out[rel] = f.read_text()
        for n in re.findall(r'#\[path = "([^"]+)"\]|\binclude!\("([^"]+)"\)', out[rel]):
            todo.append(Path(os.path.normpath(f.parent / (n[0] or n[1]))))
    return out


@functools.cache
def verus():
    built = SRC / "target-verus/release"
    return proven.tool(*sorted(f for f in built.iterdir() if f.is_file() and f.suffix != ".d"), SRC / "z3", VERUS / "liblibc.rlib")


def prove(root, name, right):
    """Verus's exit status, what it said, and whether that is from an earlier run. `right` says whether it is as expected: only that is kept."""
    files = reads(root, name)
    k = proven.key(files, prover=verus(), how=inspect.getsource(run), proof=[name, PROOFS[name]["file"]], rust=os.environ.get("RUSTUP_TOOLCHAIN"))
    if (old := proven.get(k)) and right(*old):
        return *old, " (as before)"
    with tempfile.TemporaryDirectory(prefix="proof.") as d:
        for f, text in files.items():
            (Path(d) / f).parent.mkdir(parents=True, exist_ok=True)
            (Path(d) / f).write_text(text)
        said = run(Path(d), name)
    if right(*said):
        proven.put(k, said)
    return *said, ""


def run(root, name):
    with tempfile.TemporaryDirectory(prefix="abi.") as d:
        # As crates/flurry/build.rs makes it from the same file, but so that Verus looks at it.
        abi = "".join(f"pub const {m[1]}: u64 = {m[2]};\n" for m in re.finditer(r"^#define (\w+) (\d\S*)$", (root / "crates/dome/stub/abi.h").read_text(), re.M))
        (Path(d) / "abi.rs").write_text("use vstd::prelude::*;\nverus! {\n" + abi + "}\n")
        env = os.environ | {"OUT_DIR": d, "VERUS_Z3_PATH": str(SRC / "z3")}
        cmd = [SRC / "target-verus/release/verus", "--edition", "2021", "--extern", f"libc={VERUS}/liblibc.rlib", "--cfg", 'feature="native"', "root.rs"]
        r = subprocess.run(cmd, cwd=root / "verify" / name, env=env, capture_output=True, text=True)
    # Verus counts the numbers of abi.h as functions, where the file takes them in: a new one there is no news here.
    out = r.stdout + r.stderr
    more = abi.count("pub const") if "/abi.rs" in (root / PROOFS[name]["file"]).read_text() else 0
    return r.returncode, re.sub(r"(results:: )(\d+)", lambda m: m[1] + str(int(m[2]) - more), out)


def noticed(where, code, out):
    """The proof must fail, and not the compiler, unless the types alone are to refuse it: then `where` is what rustc says."""
    r = re.search(r"verification results:: (\d+) verified, (\d+) errors", out)
    ok = bool(code != 0 and r and int(r[2]) > 0)
    why = re.search(r"^error: (.*)", out, re.M)
    if not ok and " " in where:
        why = re.search(rf"^error\[E\d+\]: ({re.escape(where)}.*)", out, re.M)
        ok, where = code != 0 and bool(why), "doesn't compile"
    return ok, why, where


def plant(name):
    bad = 0
    with tempfile.TemporaryDirectory(prefix="plant.") as d:
        root, proof = Path(d), PROOFS[name]
        for x in ("crates/flurry/src", "crates/flake/src", "crates/dome/stub", "crates/crystal/src", "crates/seal/src", f"verify/{name}"):
            shutil.copytree(SNOWGLOB / x, root / x)
        f = root / proof["file"]
        whole = f.read_text()
        if why := outside(name):
            bad += 1
            print(f"WRONG {name}: without a fault: {why}")
        for what, file, old, new in proof.get("outside-faults", []):
            there = (SNOWGLOB / "crates/flurry/src" / file).read_text().count(old) == 1
            why = there and outside(name, lambda f, text: text.replace(old, new) if f.name == file else text)
            bad += not why
            print(f"{'ok   ' if why else 'WRONG'} {name}: {what}: {why or 'not noticed, or the code to change is gone'}")
        for what, old, new, where in proof["faults"]:
            if whole.count(old) != 1:
                bad += 1
                print(f"WRONG {name}: {what}: the code to change is there {whole.count(old)} times")
                continue
            if where == DOOR:
                why = doors(name, whole.replace(old, new))
                bad += not why
                print(f"{'ok   ' if why else 'WRONG'} {name}: {what}: {why or 'not noticed'}")
                continue
            f.write_text(whole.replace(old, new))
            code, out, old = prove(root, name, lambda code, out: noticed(where, code, out)[0])
            f.write_text(whole)
            ok, why, where = noticed(where, code, out)
            bad += not ok
            print(f"{'ok   ' if ok else 'WRONG'} {name}: {what}: " + (f"{where}: {why[1]}{old}" if ok else f"not noticed, status {code}\n{out[-1500:]}"), flush=True)
    return bad


def show(name):
    proof = PROOFS[name]
    text = (SNOWGLOB / proof["file"]).read_text()
    if why := doors(name, text) or outside(name):
        print(f"WRONG {name}: is there a new way around the proof? {why}")
        return 1
    t = time.time()
    results = lambda out: re.search(r"verification results:: (\d+) verified, (\d+) errors", out)
    right = lambda code, out: not code and bool(r := results(out)) and int(r[1]) == proof["count"]
    code, out, old = prove(SNOWGLOB, name, right)
    if not right(code, out):
        r = results(out)
        print(f"WRONG {name}: {r[0] if r else ''}, {proof['count']} expected\n{out[-4000:]}")
        return 1
    print(f"ok    {name}: {proof['count']} functions and lemmas of {proof['file']}, {time.time() - t:.0f} s{old}")
    return 0


def main():
    if not (SRC / "target-verus/release/verus").exists():
        print("skipped: Verus is missing, see verify/tools.sh")
        return 77
    proven.ANEW |= "--no-cache" in sys.argv
    names = [a for a in sys.argv[1:] if not a.startswith("--")] or list(PROOFS)
    return sum((plant if "--plant" in sys.argv else show)(n) for n in names) > 0


if __name__ == "__main__":
    sys.exit(main())
