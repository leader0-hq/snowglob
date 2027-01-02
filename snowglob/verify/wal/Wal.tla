------------------------------- MODULE Wal -------------------------------
(* A model of the log in crates/storage/src/wal.rs, and of what keep.rs does   *)
(* with it: segment write, flush, a failed flush, witness, acknowledgement,    *)
(* checkpoint, cutting the log, and recovery at start, across kills, losses of *)
(* power and the loss of one file or block. One step here is one step of the   *)
(* code that a crash or the other thread can see in the middle. It is a model, *)
(* written by hand from the code: it finds faults in the design, and in the    *)
(* code only where the model is like it. README.md says what is left out. Each *)
(* name in Faults puts one mistake in; with Faults = {} all invariants hold.   *)
EXTENDS Integers, Sequences, FiniteSets, TLC
CONSTANTS Session,   \* 1..n, n <= 6: sessions that place records and are checkpointed
          MaxPos,    \* places in the log; nothing is placed behind them
          SegSize,   \* a segment with so many is followed by a new one
          MaxCrash,  \* kills and losses of power together, those during a start included
          MaxFail,   \* writes and flushes that fail, in the life of the directory
          Damages,   \* what the disk may lose, once: subset of {"segment", "block", "end", "id"}
          Faults     \* planted faults
ASSUME /\ Session = 1..Cardinality(Session) /\ Cardinality(Session) \in 1..6
       /\ MaxPos \in Nat /\ SegSize \in Nat \ {0} /\ MaxCrash \in Nat /\ MaxFail \in Nat
       /\ Damages \subseteq {"segment", "block", "end", "id"}

P    == 0..(MaxPos - 1)
Inf  == MaxPos + 1
Max(S) == CHOOSE x \in S : \A y \in S : x >= y
Min(S) == CHOOSE x \in S : \A y \in S : x <= y
Fault(x) == x \in Faults

(* What lies at a place: 0 is nothing (zeros), else 10 * (which start wrote    *)
(* it) + what it is. A start that uses a place again writes something else     *)
(* there, so old bytes are never taken for new ones unseen. A MARK has a place *)
(* of its own, as in the code.                                                 *)
Cell(e, k) == 10 * e + k
Kind(c)    == c % 10
Epoch(c)   == c \div 10
MARK == 1       \* begins each batch
BOOT == 2       \* rec::VERSION: the first record after a start
JUNK == 9       \* bytes that the checksum refuses
Rec(s) == 2 + s
IsRec(c)    == Kind(c) \in {Rec(s) : s \in Session}
Readable(c) == c # 0 /\ Kind(c) # JUNK

(* A file: for each place from its beginning on <<what a read sees (the page   *)
(* cache), how sure it is>>. 0: it is on the disk. 1: written, the next good   *)
(* flush confirms it. 2: written, but the flush failed: a read sees it, the    *)
(* kernel counts it as written, and no later flush confirms it. Behind the     *)
(* last of them there are zeros.                                               *)
Zero == [p \in P |-> 0]
Written(b) == [i \in 1..Len(b) |-> <<b[i], 1>>]
Flushed(f) == [i \in 1..Len(f) |-> IF f[i][2] = 1 THEN <<f[i][1], 0>> ELSE f[i]]
Failed(f)  == [i \in 1..Len(f) |-> IF f[i][2] = 1 THEN <<f[i][1], 2>> ELSE f[i]]
(* The same bytes again in the same place (`settle`): what the disk has stays. *)
Again(f, from) == [i \in 1..Len(f) |-> IF i > from /\ f[i][2] = 2 THEN <<f[i][1], 1>> ELSE f[i]]
Sure(f) == \A i \in 1..Len(f) : f[i][2] = 0
NoNote  == [num |-> 0, pos |-> 0, first |-> 0]

VARIABLES
  \* --- on the disk ---
  seg,      \* [some of P -> file]: the segments, each under the place where it begins
  alt,      \* <<name, whether there is one, file>>: what a loss of power may put under that name instead
  slot,     \* the two places of wal-end: what a read sees, and what the disk may have
  endOk,    \* the name wal-end is certain
  idf,      \* wal-id: the number of the log, 0 if there is none
  img,      \* [Session -> what its last good checkpoint file really holds]
  \* --- in memory ---
  phase,    \* "down", "settle", "names", "open", "run", "refused"
  buf,      \* placed, not yet taken by the flusher
  m,        \* the flusher: pc, batch, cur (its segment), pos, fresh, durable, noted, half, given, map
  ret,      \* the cut under way: how far, 0 for none
  ck,       \* [Session -> how far the server believes that its checkpoint file goes]
  \* --- kept for the invariants, no step of the code reads them ---
  hist,     \* [P -> what was placed there last]
  acked,    \* every record anybody was told of, with its place. NO STEP LOWERS IT
  excused,  \* those of them that damage took while nothing else told of them (D2.1)
  vouched,  \* how far a durable wal-end has ever said that the log goes
  epoch, num, crashes, fails, damage
disk  == <<seg, alt, slot, endOk, idf, img>>
ghost == <<hist, acked, excused, vouched, epoch, num, crashes, damage>>
vars  == <<disk, phase, buf, m, ret, ck, ghost, fails>>

Idle  == [pc |-> "idle", batch |-> <<>>, cur |-> 0, pos |-> 0, fresh |-> FALSE, durable |-> 0,
          noted |-> 0, half |-> 1, given |-> 0, map |-> {}]
NoCk  == [s \in Session |-> 0]

Live == DOMAIN seg
With(s, f) == [x \in Live \cup {s} |-> IF x = s THEN f ELSE seg[x]]
Without(s) == [x \in Live \ {s} |-> seg[x]]
At(s, p)   == IF p - s + 1 \in 1..Len(seg[s]) THEN seg[s][p - s + 1] ELSE <<0, 0>>
End  == m.pos + Len(m.batch) + Len(buf)        \* the next free place
Recs(h, upto) == {<<p, h[p]>> : p \in {q \in P : q < upto /\ IsRec(h[q])}}
Of(R, s) == {x \in R : Kind(x[2]) = Rec(s)}

------------------------------------------------------------------------------
(* Names. Every flush of the directory makes all names in it certain.          *)
(* Until then a loss of power may bring back what was there (`Before`).        *)
Before(s) == {IF s \in Live THEN <<s, TRUE, seg[s]>> ELSE <<s, FALSE, <<>>>>}

(* wal-end (`note`). The place that is written in turn is written and flushed; *)
(* `ok` says whether that and, for a new file, the flush of the directory went *)
(* well. Otherwise the disk has the old or the new, and the same place is      *)
(* written again. A kill between the write and the flush is a failure and then *)
(* a kill.                                                                     *)
First == IF m.map = {} THEN 0 ELSE Min(m.map)
Note(pos0, first0, given, ok) ==
  LET pos == IF Fault("witnesslie") THEN End ELSE Max({pos0, m.noted})
      v   == [num |-> idf, pos |-> pos, first |-> Max({first0, given})]
      new == slot[1].cur = NoNote /\ slot[2].cur = NoNote
  IN /\ slot' = [slot EXCEPT ![m.half] = [cur |-> v, may |-> IF ok THEN {v} ELSE @.may \cup {v}]]
     /\ endOk' = (ok \/ (endOk /\ ~new))
     /\ alt' = IF ok /\ (new \/ ~endOk) THEN {} ELSE alt
     /\ vouched' = IF ok THEN Max({vouched, pos}) ELSE vouched

------------------------------------------------------------------------------
(* Placing a record (`put`): only memory. Into an empty buffer a MARK goes     *)
(* first; it is written only after everything before it is durable.            *)
Place(s) ==
  /\ phase = "run"
  /\ LET b == (IF buf = <<>> THEN <<Cell(epoch, MARK)>> ELSE <<>>) \o <<Cell(epoch, Rec(s))>>
     IN /\ End + Len(b) <= MaxPos
        /\ buf' = buf \o b
        /\ hist' = [p \in P |-> IF p \in End..(End + Len(b) - 1) THEN b[p - End + 1] ELSE hist[p]]
  /\ UNCHANGED <<disk, phase, m, ret, ck, acked, excused, vouched, epoch, num, crashes, damage>>

(* Whoever waits is told at once: the sooner, the more has to be kept.         *)
Told(pos) == acked' = acked \cup {x \in Recs(hist, pos) : x[1] >= m.durable}
Next1(pos, cur) == IF pos - cur >= SegSize THEN "newseg" ELSE "idle"

(* The flusher takes the buffer and writes it behind what is durable.          *)
Take ==
  /\ phase = "run" /\ m.pc = "idle" /\ buf # <<>>
  /\ seg' = [seg EXCEPT ![m.cur] = @ \o Written(buf)]
  /\ buf' = <<>>
  /\ IF Fault("ackbeforeflush")
     THEN m' = [m EXCEPT !.pc = "sync", !.batch = buf, !.durable = m.pos + Len(buf)] /\ Told(m.pos + Len(buf))
     ELSE m' = [m EXCEPT !.pc = "sync", !.batch = buf] /\ UNCHANGED acked
  /\ UNCHANGED <<alt, slot, endOk, idf, img, phase, ret, ck, hist, excused, vouched, epoch, num, crashes, damage>>

(* The flush worked. In a file that has no witness yet nobody is told before   *)
(* there is one (`witness`).                                                   *)
SyncOk ==
  /\ phase = "run" /\ m.pc = "sync"
  /\ seg' = [seg EXCEPT ![m.cur] = Flushed(@)]
  /\ LET pos == m.pos + Len(m.batch)
     IN IF m.fresh /\ ~Fault("newsegnowitness")
        THEN m' = [m EXCEPT !.pc = "note", !.batch = <<>>, !.pos = pos] /\ UNCHANGED acked
        ELSE /\ m' = [m EXCEPT !.pc = Next1(pos, m.cur), !.batch = <<>>, !.pos = pos, !.fresh = FALSE, !.durable = pos]
             /\ Told(pos)
  /\ UNCHANGED <<alt, slot, endOk, idf, img, phase, buf, ret, ck, hist, excused, vouched, epoch, num, crashes, damage>>

(* It failed: what was written can be read, but no later flush proves that it  *)
(* is on the disk. The batch is kept for a new file (`insist`).                *)
SyncFails ==
  /\ phase = "run" /\ m.pc = "sync"
  /\ seg' = [seg EXCEPT ![m.cur] = Failed(@)]
  /\ m' = [m EXCEPT !.pc = IF Fault("flushagain") THEN "sync" ELSE "insist"]
  /\ UNCHANGED <<alt, slot, endOk, idf, img, phase, buf, ret, ck, ghost>>

(* `insist`: a new file that begins where the durable part ends, which may be  *)
(* the name of the one that failed, and the same bytes into it. Until the name *)
(* is certain nothing is written, and it is tried again.                       *)
Insist(ok) ==
  /\ phase = "run" /\ m.pc = "insist" /\ m.pos \in P
  /\ seg' = With(m.pos, IF ok THEN Written(m.batch) ELSE <<>>)
  /\ alt' = IF ok THEN {} ELSE alt \cup Before(m.pos)
  /\ m' = IF ok THEN [m EXCEPT !.pc = IF m.batch = <<>> THEN "idle" ELSE "sync", !.cur = m.pos, !.fresh = TRUE, !.map = @ \cup {m.pos}] ELSE m
  /\ UNCHANGED <<slot, endOk, idf, img, phase, buf, ret, ck, ghost>>

(* The witness of a new file: until it is flushed nobody is told.              *)
FreshNote(ok) ==
  /\ phase = "run" /\ m.pc = "note"
  /\ Note(m.pos, First, m.given, ok)
  /\ IF ok
     THEN /\ m' = [m EXCEPT !.pc = Next1(m.pos, m.cur), !.fresh = FALSE, !.durable = m.pos, !.noted = Max({m.noted, m.pos}), !.half = 3 - @]
          /\ Told(m.pos)
     ELSE UNCHANGED <<m, acked>>
  /\ UNCHANGED <<seg, idf, img, phase, buf, ret, ck, hist, excused, epoch, num, crashes, damage>>

(* And when the log has been quiet for a moment, and at a stop.                *)
QuietNote(ok) ==
  /\ phase = "run" /\ m.pc = "idle" /\ buf = <<>> /\ m.noted < m.pos
  /\ Note(m.pos, First, m.given, ok)
  /\ m' = IF ok THEN [m EXCEPT !.noted = m.pos, !.half = 3 - @] ELSE m
  /\ UNCHANGED <<seg, idf, img, phase, buf, ret, ck, hist, acked, excused, epoch, num, crashes, damage>>

(* A new segment when the last one is full. If there is none, the last one     *)
(* goes on (`no_segment`), but only once the new name is gone for good;        *)
(* otherwise the new file has to be the one that goes on.                      *)
NewSegment ==
  /\ phase = "run" /\ m.pc = "newseg" /\ m.pos \in P
  /\ seg' = With(m.pos, <<>>) /\ alt' = {}
  /\ m' = [m EXCEPT !.pc = "idle", !.cur = m.pos, !.fresh = TRUE, !.map = @ \cup {m.pos}]
  /\ UNCHANGED <<slot, endOk, idf, img, phase, buf, ret, ck, ghost>>
NoSegment(back) ==         \* back: it was taken back for good, or never made
  /\ phase = "run" /\ m.pc = "newseg" /\ m.pos \in P
  /\ alt' = IF back THEN alt ELSE alt \cup {<<m.pos, TRUE, <<>>>>}
  /\ m' = [m EXCEPT !.pc = IF back \/ Fault("segmentreturns") THEN "idle" ELSE "insist"]
  /\ UNCHANGED <<seg, slot, endOk, idf, img, phase, buf, ret, ck, ghost>>

------------------------------------------------------------------------------
(* A checkpoint (keep.rs, `write_checkpoint`; files.rs, `store_in_order`): a   *)
(* file of its own with all of the session up to one of its records, `upto`,   *)
(* which was its newest when the writing began. It gets its name only when the *)
(* log is durable that far. Until then nothing can be seen of it, so that it   *)
(* is being written is no state of its own, nor is a crash meanwhile.          *)
Last(s) == Max({0} \cup {x[1] + 1 : x \in Of(Recs(hist, MaxPos), s)})
Stores(s) == {x[1] + 1 : x \in Of(Recs(hist, IF Fault("ckptahead") THEN MaxPos ELSE m.durable), s)} \ 0..ck[s]
GoodCheckpoint(s) ==
  /\ phase = "run"
  /\ \E upto \in Stores(s) :
       /\ img' = [img EXCEPT ![s] = [lsn |-> upto, has |-> Of(Recs(hist, upto), s)]]
       /\ ck' = [ck EXCEPT ![s] = upto]
  /\ UNCHANGED <<seg, alt, slot, endOk, idf, phase, buf, m, ret, ghost>>
(* It fails: the good file before it stays (`img`), and so does what the       *)
(* server believes (`ck`); so nothing changes, except with the planted fault.  *)
FailedCheckpoint(s) ==
  /\ phase = "run"
  /\ \E upto \in Stores(s) : ck' = IF Fault("failedckpt") THEN [ck EXCEPT ![s] = upto] ELSE ck
  /\ UNCHANGED <<disk, phase, buf, m, ret, ghost>>

------------------------------------------------------------------------------
(* Cutting the log (files.rs, `cut_at`; wal.rs, `retire`): first wal-end says  *)
(* where the log begins from now on, then whole files go, from the front, each *)
(* for good before the next. A thread of its own.                              *)
CutAt ==
  LET held(s) == IF Last(s) <= ck[s] THEN m.durable
                 ELSE IF ck[s] = 0 THEN Min({x[1] : x \in Of(Recs(hist, MaxPos), s)}) ELSE ck[s]
  IN IF Fault("retireearly") THEN m.durable ELSE Min({m.durable} \cup {held(s) : s \in Session})
Retire(ok) ==
  /\ phase = "run" /\ ret = 0
  /\ \E s \in m.map : s <= CutAt /\ s > First
  /\ LET begin == Max({s \in m.map : s <= CutAt})
     IN /\ IF Fault("beginunsaid")
           THEN UNCHANGED <<slot, endOk, alt, vouched>> /\ m' = m
           ELSE /\ Note(m.durable, begin, m.given, ok)
                /\ m' = [m EXCEPT !.given = Max({@, begin}), !.noted = IF ok THEN Max({@, m.durable}) ELSE @, !.half = IF ok THEN 3 - @ ELSE @]
        /\ ret' = IF ok THEN begin ELSE 0
  /\ UNCHANGED <<seg, idf, img, phase, buf, ck, hist, acked, excused, epoch, num, crashes, damage>>
Delete(ok) ==
  /\ phase = "run" /\ ret > 0
  /\ seg' = Without(First)
  /\ LET lasts == ok \/ Fault("cutunsure")
         rest  == IF lasts THEN m.map \ {First} ELSE m.map
     IN /\ m' = [m EXCEPT !.map = rest]
        /\ ret' = IF lasts /\ Min(rest) < ret THEN ret ELSE 0
  /\ alt' = IF ok THEN {} ELSE alt \cup Before(First)
  /\ UNCHANGED <<slot, endOk, idf, img, phase, buf, ck, ghost>>

------------------------------------------------------------------------------
(* Crashes, at every moment, also during a start, again and again.             *)
Down == phase' = "down" /\ buf' = <<>> /\ m' = Idle /\ ret' = 0 /\ ck' = NoCk
Crashed == crashes < MaxCrash /\ crashes' = crashes + 1
(* What was placed and is in no file any more can't be read again: forgotten,  *)
(* so that crashes that leave the same disk are one state. `acked` keeps all.  *)
StillThere(h, files) == [p \in P |-> IF \E x \in files : p - x[1] + 1 \in 1..Len(x[2]) /\ x[2][p - x[1] + 1][1] = h[p] THEN h[p] ELSE 0]
Files(g) == {<<s, g[s]>> : s \in DOMAIN g}

(* The process is killed: the next one sees what was written, though it may    *)
(* still go. Of a write under way it sees a beginning.                         *)
Kill ==
  /\ phase \notin {"down", "refused"} /\ Crashed
  /\ IF phase = "run" /\ m.pc = "sync"
     THEN \E n \in 0..Len(m.batch) :
            seg' = [seg EXCEPT ![m.cur] = SubSeq(@, 1, Len(@) - n)]
     ELSE UNCHANGED seg
  /\ Down
  /\ hist' = StillThere(hist, Files(seg') \cup {<<x[1], x[3]>> : x \in alt})
  /\ UNCHANGED <<alt, slot, endOk, idf, img, acked, excused, vouched, epoch, num, damage>>

(* The power fails. Of what no flush confirmed, each place by itself is there, *)
(* as before, or torn; each name that isn't certain is the old or the new; of  *)
(* each place of wal-end (one sector) the old or the new. Torn bytes and none  *)
(* are the same to a start, except to one that has lost wal-id (`NoNumber`);   *)
(* so they are told apart only where that can be.                              *)
Left(f) ==
  LET U == {i \in 1..Len(f) : f[i][2] # 0}
  IN {[i \in 1..Len(f) |-> IF i \notin U \/ w[i] = 0 THEN <<f[i][1], 0>> ELSE IF w[i] = 1 THEN <<0, 0>> ELSE <<Cell(Epoch(f[i][1]), JUNK), 0>>]
       : w \in [U -> IF "id" \in Damages THEN 0..2 ELSE 0..1]}
RECURSIVE Mix(_, _)
Mix(Q, G) ==     \* every combination of what may be under the names Q
  IF Q = {} THEN G
  ELSE LET s == Min(Q)
           now  == (IF s \in Live THEN {<<s, TRUE, seg[s]>>} ELSE {<<s, FALSE, <<>>>>}) \cup {x \in alt : x[1] = s}
           some == UNION {Left(x[3]) : x \in {y \in now : y[2]}}
           put(g, f) == [x \in DOMAIN g \cup {s} |-> IF x = s THEN f ELSE g[x]]
           none == IF \E x \in now : ~x[2] THEN {[x \in DOMAIN g \ {s} |-> g[x]] : g \in G} ELSE {}
       IN Mix(Q \ {s}, {put(g, f) : g \in G, f \in some} \cup none)
Power ==
  /\ phase # "refused" /\ Crashed
  /\ seg' \in Mix({s \in Live : ~Sure(seg[s])} \cup {x[1] : x \in alt}, {seg})
  /\ alt' = {}
  /\ \/ \E a \in slot[1].may, b \in slot[2].may : slot' = <<[cur |-> a, may |-> {a}], [cur |-> b, may |-> {b}]>>
     \/ ~endOk /\ slot' = [i \in 1..2 |-> [cur |-> NoNote, may |-> {NoNote}]]
  /\ endOk' = TRUE
  /\ Down
  /\ hist' = StillThere(hist, Files(seg'))
  /\ UNCHANGED <<idf, img, acked, excused, vouched, epoch, num, damage>>

(* Damage, once, while nobody runs: a whole file is gone, or a block of a      *)
(* segment. What was told and is lost is excused only if nothing else on the   *)
(* disk tells of it: STORAGE_CONTRACT, D2.1. For a block that is a mark behind *)
(* it; for a file, wal-end.                                                    *)
Gone(lost) == excused' = excused \cup {x \in acked : x \in lost /\ x[1] >= vouched}
Damage ==
  /\ phase = "down" /\ damage = "none"
  /\ \/ /\ "segment" \in Damages
        /\ \E s \in Live :
             /\ seg' = Without(s) /\ alt' = {x \in alt : x[1] # s}
             /\ Gone({<<p, At(s, p)[1]>> : p \in P})
        /\ damage' = "segment" /\ UNCHANGED <<slot, endOk, idf>>
     \/ /\ "block" \in Damages
        /\ \E s \in Live : \E p \in P :
             /\ At(s, p)[1] # 0 /\ At(s, p)[2] = 0
             /\ seg' = [seg EXCEPT ![s][p - s + 1] = <<Cell(Epoch(@[1]), JUNK), 0>>]
             \* All behind it in the file can't be read either.
             /\ IF \E q \in P : q > p /\ Kind(At(s, q)[1]) = MARK /\ At(s, q)[2] = 0
                THEN UNCHANGED excused
                ELSE Gone({<<q, At(s, q)[1]>> : q \in {z \in P : z >= p}})
        /\ damage' = "block" /\ UNCHANGED <<alt, slot, endOk, idf>>
     \/ /\ "end" \in Damages /\ \E i \in 1..2 : slot[i].cur # NoNote
        /\ slot' = [i \in 1..2 |-> [cur |-> NoNote, may |-> {NoNote}]] /\ endOk' = TRUE
        /\ damage' = "end" /\ UNCHANGED <<seg, alt, idf, excused>>
     \/ /\ "id" \in Damages /\ idf # 0
        /\ idf' = 0
        /\ damage' = "id" /\ UNCHANGED <<seg, alt, slot, endOk, excused>>
  /\ hist' = StillThere(hist, Files(seg') \cup {<<x[1], x[3]>> : x \in alt'})
  /\ UNCHANGED <<img, phase, buf, m, ret, ck, acked, vouched, epoch, num, crashes>>

------------------------------------------------------------------------------
(* What a start reads (`read_inner`): file after file, each as far as it can   *)
(* be read and not beyond the beginning of the next one, whose bytes count. A  *)
(* file that doesn't begin where the one before ended: something is missing.   *)
(* `known` is how far everything was acknowledged, by wal-end, by such a file, *)
(* and by every mark behind the damage in the last one.                        *)
Said == {slot[i].cur : i \in {j \in 1..2 : idf # 0 /\ slot[j].cur.num = idf}}
Noted == IF Said = {} \/ Fault("nowitness") THEN 0 ELSE Max({v.pos : v \in Said})
Began == IF Said = {} \/ Fault("nowitness") THEN Inf ELSE Max({v.first : v \in Said})
RECURSIVE Walk(_, _)
Walk(S, a) ==
  IF S = {} THEN a
  ELSE LET s    == Min(S)
           next == IF S = {s} THEN Inf ELSE Min(S \ {s})
           c(p) == At(s, p)[1]
           full == Max({q \in s..MaxPos : q <= next /\ \A p \in s..(q - 1) : Readable(c(p))})
           n    == IF Fault("shortread") /\ full > s THEN full - 1 ELSE full
           marks == {p \in s..(n - 1) : Kind(c(p)) = MARK}
           behind == IF next # Inf \/ Fault("nomark") THEN {} ELSE {p \in P : p > n /\ Kind(c(p)) = MARK /\ Epoch(c(p)) >= num}
       IN IF s # a.end THEN [a EXCEPT !.known = Max({@, s})]
          ELSE Walk(S \ {s}, [end   |-> n,
                              known |-> Max({a.known} \cup behind),
                              shown |-> a.shown \cup {<<p, c(p)>> : p \in s..(n - 1)},
                              last  |-> IF n = s THEN a.last ELSE [file |-> s, from |-> IF marks = {} THEN s ELSE Max(marks), to |-> n]])
Log == Walk(Live, [end |-> IF Live = {} THEN 0 ELSE Min(Live), known |-> Noted, shown |-> {}, last |-> [file |-> 0, from |-> 0, to |-> 0]])
Top == Max({img[s].lsn : s \in Session})
Goes(L) == IF Live = {} THEN Top ELSE L.end      \* where the log goes on
NoNumber == idf = 0 /\ ((\E s \in Live : \E i \in 1..Len(seg[s]) : seg[s][i][1] # 0) \/ \E i \in 1..2 : slot[i].cur # NoNote)
Missing(L) == \/ L.known > L.end                              \* `whole`
              \/ Live # {} /\ Min(Live) > Began               \* `headless`
              \/ Live # {} /\ Top > L.end                     \* keep.rs: a checkpoint is never ahead of the log

(* The start refuses and changes nothing, or writes the last batch again       *)
(* (`settle`): it may be in the page cache only.                               *)
Start ==
  /\ phase = "down"
  /\ LET L == Log
     IN \/ /\ (NoNumber /\ ~Fault("newnumber")) \/ (Missing(L) /\ ~Fault("norefuse"))
           /\ phase' = "refused" /\ UNCHANGED <<seg, excused>>
        \/ /\ ~(NoNumber /\ ~Fault("newnumber")) /\ (~Missing(L) \/ Fault("norefuse"))
           /\ phase' = IF Live = {} THEN "open" ELSE "settle"
           /\ seg' = IF L.last.to = 0 \/ Fault("resumeearly") \/ Fault("settleflush") THEN seg
                     ELSE [seg EXCEPT ![L.last.file] = Again(@, L.last.from - L.last.file)]
  /\ UNCHANGED <<alt, slot, endOk, idf, img, buf, m, ret, ck, ghost>>
Settle(ok) ==
  /\ phase = "settle"
  /\ LET f == Log.last.file
     IN seg' = IF Log.last.to = 0 \/ Fault("resumeearly") THEN seg ELSE [seg EXCEPT ![f] = IF ok THEN Flushed(@) ELSE Failed(@)]
  /\ IF ok THEN phase' = "names" /\ UNCHANGED <<buf, m, ret, ck>> ELSE Down
  /\ UNCHANGED <<alt, slot, endOk, idf, img, ghost>>
SettleNames(ok) ==
  /\ phase = "names"
  /\ IF ok THEN phase' = "open" /\ alt' = {} /\ endOk' = TRUE /\ UNCHANGED <<buf, m, ret, ck>>
           ELSE Down /\ UNCHANGED <<alt, endOk>>
  /\ UNCHANGED <<seg, slot, idf, img, ghost>>

(* A log has its number before its first segment (`open_after`).               *)
DrawNumber ==
  /\ phase = "open" /\ idf = 0
  /\ idf' = epoch + 1 /\ num' = epoch + 1
  /\ UNCHANGED <<seg, alt, slot, endOk, img, phase, buf, m, ret, ck, hist, acked, excused, vouched, epoch, crashes, damage>>

(* A new segment where the log ended, in place of one that holds nothing that  *)
(* can be read. Then the server runs, shows what it read, so that counts as    *)
(* told (C4), and places its first record.                                     *)
Open(ok) ==
  /\ phase = "open" /\ idf # 0
  /\ LET L == Log
         e == Goes(L)
         knows == L.shown \cup UNION {img[s].has : s \in Session}   \* what the server has of it, and nothing else
     IN /\ e + 2 <= MaxPos
        /\ seg' = With(e, <<>>)
        /\ IF ok
           THEN /\ alt' = {}
                /\ phase' = "run"
                /\ epoch' = epoch + 1
                /\ buf' = <<Cell(epoch + 1, MARK), Cell(epoch + 1, BOOT)>>
                /\ m' = [Idle EXCEPT !.cur = e, !.pos = e, !.fresh = TRUE, !.durable = e, !.noted = e, !.map = Live \cup {e}]
                /\ ck' = [s \in Session |-> img[s].lsn]
                /\ hist' = [p \in P |-> IF p < e THEN (IF \E x \in knows : x[1] = p THEN (CHOOSE x \in knows : x[1] = p)[2] ELSE 0)
                                        ELSE IF p < e + 2 THEN Cell(epoch + 1, p - e + 1) ELSE 0]
                /\ acked' = acked \cup {x \in L.shown : IsRec(x[2])}
                /\ UNCHANGED ret
           ELSE Down /\ alt' = alt \cup Before(e) /\ UNCHANGED <<epoch, hist, acked>>
  /\ UNCHANGED <<slot, endOk, idf, img, excused, vouched, num, crashes, damage>>

------------------------------------------------------------------------------
(* An empty directory.                                                         *)
Init ==
  /\ seg = << >> /\ alt = {}
  /\ slot = [i \in 1..2 |-> [cur |-> NoNote, may |-> {NoNote}]] /\ endOk = TRUE
  /\ idf = 0 /\ img = [s \in Session |-> [lsn |-> 0, has |-> {}]]
  /\ phase = "down" /\ buf = <<>> /\ m = Idle /\ ret = 0 /\ ck = NoCk
  /\ hist = Zero /\ acked = {} /\ excused = {} /\ vouched = 0
  /\ epoch = 0 /\ num = 0 /\ crashes = 0 /\ fails = 0 /\ damage = "none"

CanFail(ok) == \/ Insist(ok) \/ FreshNote(ok) \/ QuietNote(ok) \/ Retire(ok) \/ Delete(ok)
               \/ Settle(ok) \/ SettleNames(ok) \/ Open(ok)
Next ==
  \/ /\ fails' = fails
     /\ \/ CanFail(TRUE) \/ Take \/ SyncOk \/ NewSegment
        \/ \E s \in Session : Place(s) \/ GoodCheckpoint(s) \/ FailedCheckpoint(s)
        \/ Kill \/ Power \/ Damage \/ Start \/ DrawNumber
  \/ /\ fails < MaxFail /\ fails' = fails + 1
     /\ CanFail(FALSE) \/ SyncFails \/ \E back \in BOOLEAN : NoSegment(back)
Spec == Init /\ [][Next]_vars

------------------------------------------------------------------------------
(* What must hold.                                                             *)
InImage(x) == \E s \in Session : x \in img[s].has
(* On the disk for certain, in the file where a start looks for it. Once there *)
(* was damage it is only asked that it can be read there; whether it is there  *)
(* after the next crash, or missed, is asked by `Shown`.                       *)
InLog(x) ==
  LET S == {s \in Live : s <= x[1]}
  IN S # {} /\ LET s == Max(S) IN /\ At(s, x[1])[1] = x[2] /\ (At(s, x[1])[2] = 0 \/ damage # "none")
                                     /\ \A y \in alt : y[1] # s
Starting == phase \in {"settle", "names", "open"}

(* 1. What was ever acknowledged is in the log or in a good checkpoint file,   *)
(*    at every moment, whatever was cut and whichever checkpoint failed        *)
(*    (CONTRIBUTING, rule 3; A1). After damage: once a start goes on.          *)
NoLostAck ==
  phase = "refused" \/ (damage # "none" /\ phase \in {"down", "settle"}) \/ \A x \in acked \ excused : InLog(x) \/ InImage(x)
(* 2. And a start that goes on shows all of it (C2, D1).                       *)
Shown ==
  Starting => LET L == Log IN \A x \in acked \ excused : x \in L.shown \/ InImage(x)
(* 3. It shows nothing that wasn't placed there (C5).                          *)
NoInvented ==
  Starting => LET L == Log IN \A x \in L.shown : hist[x[1]] = x[2]
(* 4. Without damage no start refuses, however many crashes there were (C1).   *)
NoFalseRefusal == phase = "refused" => damage # "none"
(* 5. wal-end never says more than is on the disk, nor that the log begins     *)
(*    later than where the checkpoint files need it.                           *)
WitnessHonest ==
  phase = "run" => \A i \in 1..2 : slot[i].cur.pos <= m.pos 
                                     /\ \A x \in acked \ excused : x[1] < slot[i].cur.first => InImage(x)
(* 6. Whoever is told of records in a segment: its loss would be noticed. And  *)
(*    when the log is quiet and all is noted, the loss of anything would (D2.1).*)
Witnessed ==
  phase = "run" => /\ m.durable > m.cur => vouched > m.cur
                   /\ m.pc = "idle" /\ buf = <<>> /\ m.noted >= m.pos => vouched >= m.durable
(* 7. No log with something in it gets another number.                         *)
OneNumber == \A s \in Live : \A i \in 1..Len(seg[s]) : seg[s][i][1] # 0 => Epoch(seg[s][i][1]) >= num
(* 8. Nobody is told of what isn't written, and no place is used twice at once.*)
Monotonic ==
  phase = "run" => m.durable <= m.pos /\ End <= MaxPos /\ m.cur <= m.pos /\ Min(Live) <= m.cur

(* Not invariants: each of these must be reached, or the search shows nothing. *)
NeverRefused      == phase # "refused"
NeverCut          == ~(phase = "run" /\ First > 0 /\ acked # {})
NeverStarted3     == ~(phase = "run" /\ epoch = 3)
NeverKilledSettle == ~(phase = "settle" /\ crashes >= 2 /\ acked # {})
NeverRenewed      == ~(\E x \in alt : x[1] > 0 /\ x[3] # <<>> /\ x[1] \in Live)
NeverExcused      == excused = {}
=============================================================================
