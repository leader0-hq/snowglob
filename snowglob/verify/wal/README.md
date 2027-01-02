# A model of the log's writes, checkpoints and recovery across crashes

[Wal.tla](Wal.tla) describes the protocol of `crates/storage/src/wal.rs` and what `crates/base-server/src/keep.rs` does with it: segment write, flush, a flush that fails, witness, acknowledgement, checkpoint, cutting the log, and recovery at start, across crashes as [STORAGE_CONTRACT.md](../../docs/STORAGE_CONTRACT.md) describes them. TLC tries every order of steps for small logs. **It is a model, written by hand from the code:** it finds faults in the design, and in the code only where the model is like it.

**What must hold** in every state:

| Name | In words |
|---|---|
| `NoLostAck` | every record that anybody was ever told of is on the disk for certain in the log, or in a good checkpoint file, whatever was cut, whichever checkpoint or flush failed, and however often a start was cut short. What was told is kept in a set of its own (`acked`) that no step lowers, and what a good file holds (`img`) apart from what the server believes (`ck`) |
| `Shown` | a start that goes on shows all of it. After damage it shows it or refuses; the one exception is D2.1 of the contract, below |
| `NoInvented` | a start shows nothing that wasn't placed there |
| `NoFalseRefusal` | without damage no start refuses |
| `WitnessHonest` | `wal-end` never says more than is on the disk, nor that the log begins later than the checkpoint files allow |
| `Witnessed` | nobody is told of records in a new segment before a witness of it is flushed, and once all is noted the witness covers all that was told |
| `OneNumber` | a log with something in it never gets another number (`wal-id`, #263) |
| `Monotonic` | nobody is told of what isn't written |

**What the disk does.** A kill leaves what was written in the page cache, of a write under way a beginning. A loss of power leaves of each place that no flush confirmed the new bytes, nothing, or bytes that the checksum refuses; of each name that no flush of the directory confirmed the old or the new; of each of the two places of `wal-end` the old or the new. After a failed flush the next process still reads the bytes, and no later flush confirms them. **Damage**, once, while nobody runs: a segment is gone, a block of one can't be read, `wal-end` is gone, or `wal-id` is. A record that was told and is lost with it is excused only if nothing else tells of it (D2.1): no `wal-end` that was ever flushed covers it and, for a block, no mark stands behind it in the file.

Every failure may come at every write and flush, also of a start, and every crash at every moment, also during a start: between writing the last batch again and its flush, before the names are flushed, before the new segment is there.

## What was searched

`run.py` searches these to the end, then asks for what must be reached, then for the planted faults. It took 14 minutes on 4 CPUs that others used too; `run.py --quick` leaves out all searches without a fault but the first.

| | Sessions | Places | Segment after | Crashes | Failures | Damage | States | Steps deep |
|---|--:|--:|--:|--:|--:|---|--:|--:|
| one of everything | 1 | 6 | 2 | 1 | 1 | any of the four | 830,089 | 34 |
| batches in one file, damage | 1 | 7 | 6 | 1 | 0 | any of the four | 671,873 | 30 |
| two sessions | 2 | 6 | 2 | 1 | 1 | none | 602,402 | 29 |
| repeated crashes | 1 | 7 | 2 | 2 | 0 | none | 1,291,362 | 37 |
| repeated failures | 1 | 6 | 2 | 1 | 3 | none | 454,961 | 33 |
| a segment lost between crashes | 1 | 6 | 2 | 2 | 1 | a segment | 1,462,949 | 36 |

A place is a record or a mark; each start places a mark and a record of its own (`rec::VERSION`), so seven places are three starts and a record. "Crashes" and "failures" are the most in the life of the directory. **What lies beyond these sizes is open**, as are the combinations that no line has: three crashes, two sessions with damage, or a lost block, `wal-end` or `wal-id` followed by another crash. Segments are not bounded by themselves: at most one begins at each place.

`run.py --long S` searches larger sizes (any damage between two crashes, two crashes with eight places) for S seconds each and says whether it came to the end.

**Reached**, or the search would show nothing: a start refuses, the log is cut, a start that was cut short is made again, a third start runs, a failed segment is replaced under its own name, damage takes something that only D2.1 excuses.

| Planted | Found by |
|---|---|
| a record is acknowledged before its flush (`ackbeforeflush`) | `NoLostAck` |
| after a failed flush the same file is flushed again (`flushagain`) | `NoLostAck` |
| the log is cut before every checkpoint covers it (`retireearly`) | `NoLostAck` |
| a failed checkpoint counts as good, and the log is cut by it (`failedckpt`) | `NoLostAck` |
| a checkpoint gets its name before the log is durable that far (`ckptahead`) | `NoFalseRefusal` |
| a start doesn't write again what it read, or only flushes it (`resumeearly`, `settleflush`) | `NoLostAck` |
| the last segment goes on though the new one may come back (`segmentreturns`) | `NoLostAck` |
| a segment is deleted though the one before it may come back (`cutunsure`) | `NoFalseRefusal` |
| the log is cut, and `wal-end` doesn't say that it begins later (`beginunsaid`) | `NoFalseRefusal` |
| `wal-end` says more than was durable (`witnesslie`) | `WitnessHonest` |
| records in a new segment are acknowledged without a witness (`newsegnowitness`) | `Witnessed` |
| a start ignores `wal-end` (`nowitness`) | `Shown` |
| a start ignores the marks behind the damage (`nomark`) | `Shown` |
| a start goes on though acknowledged records are missing (`norefuse`) | `Shown` |
| a start stops too early and goes on, with or without `wal-end` (`shortread`) | `Shown` |
| a log without its number gets a new one (`newnumber`) | `OneNumber` |

Each is searched with that one invariant alone, so none is found by a neighbour.

## What the model leaves out

* **Bytes.** A record is one place, whole, missing or refused by its checksum; lengths, and a checksum that fits by chance, are not modelled. Nor is a record larger than a segment.
* **`--accept-loss`**: a log that goes on behind a gap, a mark that says where it came from, segments put aside as `.bad`.
* **Checkpoint files as files.** One is there whole or not at all: `store_in_order` is one step, and a failure between its name and the flush of the directory counts as no new file. That a file is lost or damaged, and the list of the sessions that would tell (`rec::ROLL`), is not modelled; nor are generations, deletion of a session, and a session beyond its share, which is stored without records. The code also waits with the first cut after a start until every session was stored again (`unsure`); the model doesn't wait, which allows more.
* **A flush of the directory that works confirms all its names**, also after one that failed, as `retire` and `insist` take it. That a later flush proves nothing is modelled for the contents of files only.
* **Damage:** one place, once, while nobody runs. Not modelled: a file as it was earlier, one place of `wal-end`, a damaged `wal-id` (the code refuses it as it stands), damage while the server runs, a second damage. That `wal-end` has two places is in the model, but no property here needs the second: a sector is there or as before, so a crash alone never takes both the old and the new.
* **After damage `NoLostAck` asks only that a record can be read in the log.** Whether it is still there after the next crash, or the next start refuses, is asked by `Shown`, so as far as the crashes searched go.
* **Time.** That a quiet log is noted within half a second, and the patience of who waits, are not modelled: the model may do it at any moment or not at all.
* **Group commit, bounds of the buffer, the reserve on a full disk, `my_turn`, `placed`.** They decide when a batch is written and how large it is; the model may write at any moment.
* **The second reading of the log at a start**, and a log that changes between the two.

**Approved** by somebody else, who also plants faults that the author doesn't know: not yet for this version. A review of the first version planted six, of which that version noticed one. All six are in the list above.
