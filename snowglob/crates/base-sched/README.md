# snowglob-base-sched: who runs when, and who waits

Two parts, both without input or output where they decide:

* [`sched`](src/sched.rs): execution slots (one per core), the queue of machines that are ready, jobs of the server, and the
  timers of each machine. `Sched<M: Machine>` is generic: the server's session is a `Machine`, a test can bring its own.
  What a worker takes next is the pure function `pick(ready, jobs, since_job)`; which of the ready machines goes is `take_ready`,
  which takes turns between keys, each with a queue of its own: a key that had nothing to run waits for one turn of each key that
  had (`a_machine_of_another_key_waits_for_one_turn_of_each_busy_key`), and the machines of one key go first come first served. Whether a machine may be stored now is `may_store(storing, slots)`: storing may hold every slot but one. Who of those that wait
  goes is `store_first`: a key that holds fewer turns, then the older ticket. A machine that finds no turn keeps its ticket and
  asks again 100 ms later (`STORE_AGAIN` in the server's session.rs); a ticket that nobody asked with for 1 s is dropped
  (`STORE_TICKET_FOR`), and one whose machine was stored before an answer is given back (`store_withdraw`). An ask compares only
  the oldest ticket of each key and drops stale tickets from a map ordered by time: with 10,000 waiting, 10,000 asks take about
  4 ms (`many_that_wait_cost_little`); looking at all tickets each time took 430 ms, and held the lock beyond 4 CPUs (a review).
* Why an order: a review found that turns without one let a machine of another key wait as long as all of the many of one key take
  (its model starve.py, kept with the review's results: median 18.9 s, at most
  172.6 s), and its synced state stay unstored beyond `SYNC_WITHIN` (1 s). `a_store_of_another_key_waits_for_one_store_at_most`
  runs that model with the rule itself: with `store_first` the other key's machine waited at most 2.8 s, one store of 3 s; the
  control, `may_store` alone, up to 54.6 s. What it costs: in `memory.py` the neighbour's own store now gets a turn at once, at
  30 s, and its next command waits for it. Its slowest command took 626 to 719 ms in 5 rounds, against 441 to 568 ms without
  the order (alternating, on the same host), and at most 966 ms in 9 runs, beside the script's bound of 1 s.
* What it is for: a session that ran and that nobody looked at is stored `late` (30 s) afterwards, and so are all copies of one key
  that began together. Storing 96 MiB whose pages were sent to the disk first took seconds per machine; on 4 slots the 50 copies of
  `packaging/memory.py` made a neighbour of another key wait 6.2 to 7.8 s for one command, in every run longer than 30 s, until
  `may_store`. The control is `SNOWGLOB_STORE_ALL=1` in a build with `hostile`. With it, 40 s and 90 s runs: 471 to 618 ms. Not limited by it:
  a machine that somebody looks at is stored before its answer (`show`), in the request of whoever asked. Four requests of one
  key at the same moment, each for a large machine that was not stored yet, could still hold all four slots. Not measured.
* Waking up: the thread that reads the connections to services hands each message for a sleeping machine to a worker (issue
  #335), and a worker that sleeps takes 20 µs and more to wake up on a virtual machine. While messages come less than `WARM`
  (1 ms) apart, `Sched::warm` keeps one worker that has nothing to do awake for twice the last gap (`warm_for`). If the next
  message is still far, going by the last gap, it dozes until `LEAD` (120 µs) before it, and spins from then on. Work given to it
  (`wake_one`) needs no wake-up when it spins, and an unpark when it dozes. Spinning is bounded per server by a token bucket:
  `SPIN_BUDGET` (25 ms) in each `SPIN_WINDOW` (100 ms), a quarter of one core at most, whatever the clients send
  (`a_client_cannot_make_the_workers_spin_beyond_the_budget`, with a control that lifts the budget). After a longer gap, with no
  messages and on one core nothing spins (`a_worker_spins_only_while_warm`, `spin_after_short_gaps_only`). The connections
  thread keeps its own 40 µs poll. With `--multi` every tenant is a server of its own, so N tenants whose clients all send
  faster than every millisecond may spin N quarters of a core. Each such client already costs its server a third of a core and
  more without any spin. A worker that sleeps until the first timer watches the timers; another one is woken only if none does
  (`timers_ring_on_time_while_a_worker_is_stuck`). The cost and the gain: `examples/servicetrips.rs` of the server, and the pull
  request that closed #335.
* [`room`](src/room.rs): memory. How much the host has left (`Room` looks at `/proc` and the control groups on a thread of its
  own), and who may have more of it at `--tenant-mib` and `--key-memory-mib`: `usage` adds up what was counted, `judge` and
  `judge_running` decide, `may_come` says whether a new machine may come and wait, `Full::blame` who has to give something back,
  `level` how much is left for all.
