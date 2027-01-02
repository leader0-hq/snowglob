//! The host's memory, split among the workers of a server with several tenants (`--multi`).
//!
//! Each worker judges its own machines (room.rs), and reacts when memory is short: its machines wait, or go to the disk. Several workers
//! that each judge by what they see of the host all react to the same moment: when room is freed, every one of them lets its machines
//! grow into it, and Linux ends processes (row 1 of SECURITY_FINDINGS.md). So the front, which alone sees all workers, gives each one a
//! limit for all it holds, as room.rs counts it (frames, heap, buffers and spare frames), and the limits together are no more than the
//! host has beyond its reserve.
//!
//! What a worker says it holds is written by the worker, which runs guests: hostile. It is clamped, and nothing here overflows. A worker
//! that a guest took over can take memory from the host directly, without asking anybody, so what it can do with a wrong report is
//! less: say more than it holds, and get as much as an honest one that holds that much; say less, and get less itself. Only Linux,
//! which ends a worker's process before the front's (`oom_score_adj`), stands against such a one.

/// What a worker is taken to hold, KiB: what it says, but no more than it was given last, and no less than the front measured of it
/// itself (`measured`, from Linux: its anonymous and shared memory); never more than `cap`. Saying more than it holds gets a worker
/// at most what it was given anyway; saying less, no less than Linux shows.
pub fn worth(said: u64, last: u64, measured: u64, cap: u64) -> u64 {
    said.min(last).max(measured).min(cap)
}
/// What Linux shows of a process in /proc/PID/status, KiB: its anonymous memory and its shared memory, which holds the frames it has
/// mapped. Not its files: the program's pages are the same for all workers. None if neither is there.
pub fn measured(status: &str) -> Option<u64> {
    let field = |name: &str| {
        let l = status.lines().find(|l| l.starts_with(name))?;
        l[name.len()..].trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
    };
    match (field("RssAnon:"), field("RssShmem:")) {
        (None, None) => None,
        (a, s) => Some(a.unwrap_or(0).saturating_add(s.unwrap_or(0))),
    }
}
/// The budget of all workers, KiB: the host's total beyond its reserve and the front's own memory, and never more than is truly left
/// beyond the reserve plus what the workers say they hold (clamped to `cap`), so that other programs of the host count too.
pub fn budget(total: u64, reserve: u64, front: u64, left: Option<u64>, said: &[u64], cap: u64) -> u64 {
    let by_total = total.saturating_sub(reserve).saturating_sub(front);
    let held = said.iter().map(|&s| s.min(cap)).fold(0, u64::saturating_add);
    left.map_or(by_total, |l| by_total.min(held.saturating_add(l)))
}

/// The limit of each worker, KiB, from what each says it holds. Each asks for what it holds and `grow` more, at most `cap`
/// (`--tenant-mib`); the budget is filled from the smallest wish up: whoever asks for no more than an even part gets it, and those who
/// ask for more share the rest evenly. So a tenant that holds little can always have a little more, and when the budget is used up
/// those that hold the most get less than they hold, and give back by their own judgement, as room.rs has it.
/// `floor`: what admission promised each (`admits`), which reading pages of an image needs before a worker holds anything.
pub fn limits(budget: u64, said: &[u64], cap: u64, grow: u64, floor: u64) -> Vec<u64> {
    // Whoever asks for less than the floor gets it all the same: from the smallest up, each gets the floor while the rest of the
    // budget is at least the floor for each that is left, as admission kept it.
    let want: Vec<u64> = said.iter().map(|&s| s.min(cap).saturating_add(grow).max(floor).min(cap)).collect();
    let mut order: Vec<usize> = (0..want.len()).collect();
    order.sort_by_key(|&i| want[i]);
    let (mut left, mut out) = (budget, vec![0; want.len()]);
    for (k, &i) in order.iter().enumerate() {
        let give = want[i].min(left / (want.len() - k) as u64);
        out[i] = give;
        left -= give;
    }
    out
}

/// The limit of each worker when what it has now may not be taken back. `needed` is reserved first; only what remains is
/// distributed as `limits` distributes spare room.
pub fn reserving(budget: u64, needed: &[u64], cap: u64, grow: u64) -> Vec<u64> {
    let base: Vec<u64> = needed.iter().map(|&n| n.min(cap)).collect();
    let reserved = base.iter().fold(0u64, |sum, &n| sum.saturating_add(n));
    if reserved > budget {
        return limits(budget, &base, cap, 0, 0);
    }
    let room: Vec<u64> = base.iter().map(|&base| grow.min(cap.saturating_sub(base))).collect();
    let extra = limits(budget - reserved, &room, cap, 0, 0);
    base.into_iter().zip(extra).map(|(base, extra)| base.saturating_add(extra).min(cap)).collect()
}

/// Whether another worker may start, which holds at least `floor` as soon as it is there: its program, its template and its spare
/// frames, which nobody judges. Only if each of all, the new one too, could have that much, so that no tenant is held below what it
/// needs to answer at all.
pub fn admits(budget: u64, workers: usize, floor: u64) -> bool {
    budget / (workers as u64 + 1) >= floor
}

#[cfg(test)]
mod tests {
    use super::*;
    const MIB: u64 = 1 << 10;

    fn rnd() -> impl FnMut(u64) -> u64 {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n.max(1)
        }
    }

    /// Whatever the workers say, the limits together are no more than the budget, nobody is above `cap`, and whoever asks for no more
    /// than an even part gets what it asks for.
    #[test]
    fn the_limits_together_are_never_more_than_the_budget() {
        let mut rnd = rnd();
        for _ in 0..100_000 {
            let n = 1 + rnd(20) as usize;
            let cap = 1 + rnd(4096 * MIB);
            let said: Vec<u64> = (0..n).map(|_| if rnd(10) == 0 { u64::MAX - rnd(9) } else { rnd(2 * cap) }).collect();
            let (b, grow) = (rnd(8192 * MIB), rnd(128 * MIB));
            let l = limits(b, &said, cap, grow, 0);
            assert!(l.iter().sum::<u64>() <= b, "{b} {said:?} {cap}: {l:?}");
            for (l, s) in l.iter().zip(&said) {
                let want = s.min(&cap).saturating_add(grow).min(cap);
                assert!(*l <= want && (want > b / n as u64 || *l == want), "{b} {said:?} {cap} {grow}: {l} of {want}");
            }
        }
    }
    /// Admission let each in only if each could have the floor: so each gets it, whatever it holds or says, taken from the headroom of
    /// others, and the limits together stay within the budget. A new tenant holds almost nothing, and was given 64 MiB, of which the
    /// pages of its image could have 20 while its template was made: it was never made (30 December 2026).
    #[test]
    fn whoever_was_let_in_gets_the_floor() {
        let mut rnd = rnd();
        for _ in 0..100_000 {
            let n = 1 + rnd(20) as usize;
            let cap = 1 + rnd(4096 * MIB);
            let floor = rnd(cap);
            let said: Vec<u64> = (0..n).map(|_| if rnd(10) == 0 { u64::MAX - rnd(9) } else { rnd(2 * cap) }).collect();
            let grow = rnd(128 * MIB);
            let b = floor * n as u64 + rnd(4096 * MIB);
            assert!(admits(b, n - 1, floor));
            let l = limits(b, &said, cap, grow, floor);
            assert!(l.iter().sum::<u64>() <= b, "{b} {said:?} {cap}: {l:?}");
            assert!(l.iter().all(|&x| x >= floor), "floor {floor} of {b} for {n}, {said:?} {cap} {grow}: {l:?}");
        }
    }
    /// Six that fill all and a neighbour that holds little: the neighbour gets what it asks for, and the six share the rest, less than
    /// they hold, so that they give back.
    #[test]
    fn a_neighbour_that_holds_little_may_still_grow_when_others_fill_all() {
        let (cap, grow) = (768 * MIB, 64 * MIB);
        let mut said = vec![200 * MIB; 6];
        said.push(130 * MIB);
        let b = 1368 * MIB;
        let l = limits(b, &said, cap, grow, 0);
        assert_eq!(l[6], 194 * MIB);
        assert!(l[..6].iter().all(|&x| x.abs_diff(l[0]) <= 1 && x < 200 * MIB), "{l:?}");
        assert!(l.iter().sum::<u64>() <= b);
    }
    #[test]
    fn the_reserve_is_not_taken_off_twice() {
        let (total, reserve, front, cap) = (1000, 100, 50, 1000);
        let said = [300];
        assert_eq!(budget(total, reserve, front, None, &said, cap), 850);
        assert_eq!(budget(total, reserve, front, Some(200), &said, cap), 500);
        assert_eq!(budget(total, reserve, front, Some(0), &said, cap), 300);
    }

    /// A worker that says more than it holds doesn't make the budget larger than the host's total beyond the reserve, and with what
    /// is truly left counted, other programs of the host count.
    #[test]
    fn a_wrong_report_does_not_make_the_budget_larger_than_the_host() {
        let (total, reserve, front, cap) = (1536 * MIB, 153 * MIB, 15 * MIB, 768 * MIB);
        let honest = [120 * MIB; 9];
        let mut liar = honest;
        liar[0] = u64::MAX;
        for left in [None, Some(400 * MIB), Some(0), Some(u64::MAX)] {
            let lb = budget(total, reserve, front, left, &liar, cap);
            assert!(lb <= total - reserve - front, "{left:?}: {lb}");
            assert!(limits(lb, &liar, cap, 64 * MIB, 0).iter().sum::<u64>() <= lb);
        }
        assert_eq!(budget(total, reserve, front, Some(100 * MIB), &honest, cap), (9 * 120 + 100) * MIB);
        assert_eq!(budget(total, reserve, front, Some(1500 * MIB), &honest, cap), total - reserve - front);
    }
    /// A worker that says less than it holds is taken at what Linux shows of it; one that says more, at no more than it was given.
    #[test]
    fn a_worker_is_taken_at_no_less_than_linux_shows_and_no_more_than_it_was_given() {
        assert_eq!(worth(10, u64::MAX, 300, 1000), 300, "says less");
        assert_eq!(worth(u64::MAX, 400, 300, 1000), 400, "says more than it was given");
        assert_eq!(worth(350, 400, 300, 1000), 350);
        assert_eq!(worth(u64::MAX, u64::MAX, u64::MAX, 1000), 1000);
        assert_eq!(worth(0, 0, 0, 1000), 0);
    }
    /// What Linux writes in /proc/PID/status, and garbage.
    #[test]
    fn what_linux_shows_of_a_process_is_read() {
        let s = "Name:\tsnowglob\nVmRSS:\t  400000 kB\nRssAnon:\t   150000 kB\nRssFile:\t  140000 kB\nRssShmem:\t  110000 kB\n";
        assert_eq!(measured(s), Some(260_000));
        assert_eq!(measured("RssAnon:\t 5 kB\n"), Some(5));
        assert_eq!(measured("Name: x\nRssAnon: lots\n"), None);
        assert_eq!(measured("RssAnon: 99999999999999999999999 kB\nRssShmem: 18446744073709551615 kB"), Some(u64::MAX));
        assert_eq!(measured(""), None);
        let own = std::fs::read_to_string("/proc/self/status").unwrap();
        assert!(measured(&own).is_some_and(|k| k > 0), "{own}");
    }
    /// A share may grow, but distributing spare room must not take back what a worker has now.
    #[test]
    fn spare_capacity_never_takes_back_a_current_need() {
        let needed = [1, 100];
        assert_eq!(reserving(101, &needed, 1000, 64), needed);
        let given = reserving(201, &needed, 1000, 64);
        assert!(given.iter().zip(needed).all(|(&g, n)| g >= n), "{given:?}");
        assert!(given.iter().sum::<u64>() <= 201, "{given:?}");
        assert_eq!(reserving(1000, &[100], 1000, 64), [164], "only one growth allowance is given");
        assert_eq!(reserving(50, &[100], 1000, 64), [50], "an impossible budget stays within itself");
        assert!(reserving(100, &[], 1000, 64).is_empty());
    }

    #[test]
    fn reserving_never_exceeds_the_budget_cap_or_growth_allowance() {
        let mut rnd = rnd();
        for _ in 0..100_000 {
            let n = rnd(20) as usize;
            let cap = 1 + rnd(4096);
            let budget = rnd(8192);
            let grow = rnd(128);
            let needed: Vec<u64> = (0..n).map(|_| if rnd(10) == 0 { u64::MAX - rnd(9) } else { rnd(2 * cap) }).collect();
            let given = reserving(budget, &needed, cap, grow);
            let base: Vec<u64> = needed.iter().map(|&n| n.min(cap)).collect();
            let reserved = base.iter().fold(0u64, |sum, &n| sum.saturating_add(n));
            assert_eq!(given.len(), n);
            assert!(given.iter().fold(0u64, |sum, &n| sum.saturating_add(n)) <= budget, "{budget} {needed:?} {cap}: {given:?}");
            for (&given, &base) in given.iter().zip(&base) {
                assert!(given <= base.saturating_add(grow).min(cap), "{given} of {base}, grow {grow}, cap {cap}");
                if reserved <= budget {
                    assert!(given >= base, "{given} below the need {base}: {budget} {needed:?} {cap} {grow}");
                }
            }
        }
    }

    /// With 1.5 GiB and workers that need 192 MiB each at least, seven may be there and an eighth is refused.
    #[test]
    fn a_worker_is_refused_while_the_others_could_not_keep_what_they_need() {
        let b = 1536 * MIB - 153 * MIB - 15 * MIB;
        assert!(admits(b, 6, 192 * MIB));
        assert!(!admits(b, 7, 192 * MIB));
        assert!(admits(b, 0, 0) && admits(0, 1000, 0) && !admits(0, 0, 1));
    }
}
