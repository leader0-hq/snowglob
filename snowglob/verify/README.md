# Formal verification

What is proven about snowglob, piece by piece, and how to run it.
A piece says for which file, which sizes and under which [assumptions](ASSUMPTIONS.md) it holds. Nobody can say from this that snowglob as a whole is verified.

| Folder | What it shows | Tool | Step of `check.sh` |
|---|---|---|---|
| [place/](place/README.md) | A new confined process gets shared pages only after all of them were wiped, and nobody else's | Verus, on the shipped `place.rs` | `heart`, `heart-planted` |
| [pagestate/](pagestate/README.md) | A private page is written to only where the page map has it and only by the one who has it alone, and a page that got another frame is reported | Verus, on the shipped `pagestate.rs` | `heart`, `heart-planted` |
| [map/](map/README.md) | The page map counts references exactly when it copies a shared node, every node on the way to a page that is written is ours alone, `is_owned` says yes only for a page whose frame and nodes have one reference, and releasing a last reference to an empty node removes exactly that node. The first piece under `pagestate`; what is left is in its README | Verus, on the shipped `map.rs` | `heart`, `heart-planted` |
| [pages/](pages/README.md) | A **model**, not the code: no program sees a page that isn't its own, while others fork, unmap, end and are copied | TLC | `model` |
| [wal/](wal/README.md) | A **model**, not the code: an acknowledged write is never lost, a start shows nothing that wasn't written, and a failed checkpoint never loses the newest acknowledged state, across repeated crashes and failed flushes; after the loss of one file or block a start shows it all or refuses, but for D2.1 of the contract | TLC | `walmodel` |
| [pages/trace.py](pages/README.md#the-way-of-the-real-kernel) | A real run of our kernel is one that the model can go | TLC | part `model` of `tests/native/test.sh` |
| [book/](book/README.md) | Not a proof: while tests run, no program can reach a free page, or write to one that somebody else has | a check at run time | `unit`, and part `book` of `tests/native/test.sh` |
| – | Every assumption is listed | [cheats.py](cheats.py) | `cheats` |

[tools.sh](tools.sh) installs the provers, each at one version and checked by hash. Without them a step is skipped, and says so.

| Tool | Version | From |
|---|---|---|
| Verus, Z3 | 0.2026.12.23, 4.16.0 | built from source; Z3 from PyPI |
| Kani, Z3 | 0.69.0, 4.16.0 | crates.io and Kani's GitHub release; Z3 from PyPI. Crystal's arithmetic proofs use Z3 |
| TLC (TLA+) | 1.8.0, cc8aa01 | built from source. It takes the place of Quint, which fetches its checker from a GitHub release while running, without a hash of ours |

**A proof whose inputs are unchanged isn't run again.** Each keeps its answer by the contents of everything it reads, its command, its program and the prover: `edges/kani.py` in `~/.cache/snowglob-kani`, `heart.py` with its planted faults and `pages/run.py` in `~/.cache/snowglob-proofs` ([proven.py](proven.py), `SNOWGLOB_PROOF_CACHE`). Kept is only what was as expected, and it is judged again each time; the output says "(as before)". `--no-cache` or `SNOWGLOB_PROOFS_ANEW=1` asks the prover again. `edges/kani-test.py` and `proven-test.py` (step `tools` of `check.sh`) try what must change the key. `heart.py` compares the text of the shipped files with the doors on every run, kept or not.
The proofs of small crates (`snowglob-seal`, `snowglob-net`; step `small`) run for every change that lands, the others at least every night.

## The last run of everything

On ecdb01c3 (main with the big step), 26 December 2026, on a virtual machine with 4 CPUs (Xeon, 2.3 GHz). All as expected; no proof broke in the join.

| What | Result | Time |
|---|---|---|
| `heart.py` | `place` 46, `pagestate` 19 functions and lemmas | 3 s |
| `heart.py --plant` | 37 faults noticed | 49 s |
| `edges/kani.py` | 30 proofs | 410 s |
| `edges/kani.py --plant` | 60 faults noticed | 786 s |
| `pages/run.py` | 36: three quick searches, 21 faults, 12 situations that must be reached | 251 s |
| `test.sh`, part `model` | the model follows a real run; both controls noticed | 50 s |
| `test.sh`, parts `book` and `trace` | 20 pass, 1 and 4 CPUs | 119 s |
| `cheats.py`, `cheats.py --plant`, `edges/places.py` | every assumption and place is listed; 5 faults noticed | 2 s |

Not run there: the long searches of the model, whose bounds stand in [pages/](pages/README.md), and `run.sh` of the [filters](filters/README.md). The proofs of the store `tree` weren't on main yet.
Whoever runs all of it again on a newer commit replaces this table.

**Do our files compile with the other Rust versions?** `place.rs` does with 1.100.1 (Verus) as it stands, and the crates `cpu` and `net` do with the 1.102 beta of Kani. The product itself uses 1.97. More was not tried.

Attributes behind `cfg_attr(verus_keep_ghost, ...)` in the product's files are what Verus reads. For every other compiler they are not there, and the product depends on nothing new.
