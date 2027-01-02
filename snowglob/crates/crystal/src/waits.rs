//! Whether the threads of a machine that was read wait for what their calls wait for. A wake goes to whom the list of waits names. An
//! entry that names a thread in another call, or in the same one for something else, can only come from damage, and the thread whose
//! entry it was would sleep for ever (issue 282). Nothing outside of the guest hangs on it, but a machine that is silently wrong is
//! none to go on with.
//!
//! A thread goes to wait in one place (`K::block`), with the registers, the files that its call looked up (`Task::held`) and the
//! entries of the same call, and a wake takes all its entries at once. So each entry can be held against the call.
use std::collections::BTreeMap;

use crate::io::EP_CHAN;
use crate::kern::Machine;
use crate::state::*;

/// The call that a thread is in, as `dispatch` numbers it, and its arguments.
pub(crate) fn call(t: &Task) -> (u64, [u64; 6]) {
    let x = &t.regs.x;
    crate::arch::translate(x[17], [x[10], x[11], x[12], x[13], x[14], x[15]])
}

/// Every thread that sleeps waits for what its call waits for, and who is on a list sleeps.
pub(crate) fn fit(m: &Machine) -> bool {
    let mut on = BTreeMap::<u32, Vec<Chan>>::new();
    m.waiters.iter().for_each(|&(c, t)| on.entry(t).or_default().push(c));
    let places = m.futexes.iter().map(|w| w.tid).collect::<std::collections::BTreeSet<_>>();
    on.keys().all(|&t| m.tasks.get(t).is_some_and(|t| t.run == Run::Blocked))
        && m.tasks.iter().filter(|(_, t)| t.run == Run::Blocked).all(|(id, t)| {
            let on = on.get(&id).map_or(&[][..], |v| v);
            let (nr, a) = call(t);
            t.in_sys
                && match nr {
                    // epoll_pwait, pselect6, ppoll, epoll_pwait2, poll, select: for anything or nothing. What was polled may be gone by
                    // now, if another thread closed it.
                    22 | 72 | 73 | 441 | 2007 | 2023 => on.iter().all(|&c| polled(c, t)),
                    // futex, which has a list of its own. Who was woken while a tracer looks at it has left that.
                    98 => on.is_empty() && (places.contains(&id) || t.trace.halt.sig != 0 && t.trace.woken.is_some()),
                    // nanosleep, clock_nanosleep, rt_sigsuspend: for time and signals.
                    101 | 115 | 133 => on.is_empty(),
                    _ => !on.is_empty() && on.iter().all(|&c| waits(m, t, nr, a[0], c)),
                }
        })
}

/// What poll and its kin wait for.
fn polled(c: Chan, t: &Task) -> bool {
    use Chan::*;
    match c {
        PipeR(_) | PipeW(_) | SockR(_) | SockW(_) | SockQ(_) | Event(_) | Timer(_) | TtyR(_) | TtyW(_) | Exit(_) | MqR(_) | MqW(_) => true,
        Signal(p) => p == t.pid,
        Child(_) | Vfork(_) | Lock | Fifo(_) | Sem(_) | MsgR(_) | MsgW(_) | MqRecv(_) => false,
    }
}

/// Whether the call `nr` of `t`, whose first argument is `first`, waits for `c`.
fn waits(m: &Machine, t: &Task, nr: u64, first: u64, c: Chan) -> bool {
    // read, readv, pread64, preadv, preadv2, and their like.
    let (read, write) = (matches!(nr, 63 | 65 | 67 | 69 | 286), matches!(nr, 64 | 66 | 68 | 70 | 287));
    // sendto, sendmsg, sendmmsg.
    let send = write || matches!(nr, 206 | 211 | 269);
    // sendfile, splice, tee.
    let (copy, pipes) = (matches!(nr, 71 | 76), matches!(nr, 76 | 77));
    // The files stay with the call while it waits, whatever becomes of the descriptors.
    let holds = |f: &dyn Fn(&FileKind) -> bool| t.held.iter().any(|h| m.files.get(h.1).is_some_and(|x| f(&x.kind)));
    match c {
        Chan::PipeR(i) => (read || pipes) && holds(&|k| matches!(*k, FileKind::Pipe(p, true, _) if p == i)),
        Chan::PipeW(i) => (write || copy || pipes) && holds(&|k| matches!(*k, FileKind::Pipe(p, _, true) if p == i)),
        // recvfrom, recvmsg, recvmmsg, accept, accept4.
        Chan::SockR(i) => (read || matches!(nr, 202 | 207 | 212 | 242 | 243)) && holds(&|k| *k == FileKind::Sock(i)),
        // connect waits for the one that listens, or for the outside. When a socket goes, who waits for it is woken.
        Chan::SockW(i) if nr == 203 => m.socks.get(i).is_some(),
        Chan::SockW(i) => (send || copy) && holds(&|k| *k == FileKind::Sock(i)),
        Chan::SockQ(i) => send && m.socks.get(i).is_some(),
        Chan::Event(i) => i & EP_CHAN == 0 && (read || write) && holds(&|k| *k == FileKind::Event(i)),
        Chan::Timer(i) => read && holds(&|k| *k == FileKind::Timer(i)),
        Chan::TtyR(i) => read && holds(&|k| *k == FileKind::Tty(i)),
        // Also who reads at the other end.
        Chan::TtyW(i) => write && holds(&|k| *k == FileKind::Tty(i)) || read && holds(&|k| *k == FileKind::Ptm(i)),
        // rt_sigtimedwait, or a signalfd.
        Chan::Signal(p) => p == t.pid && (nr == 137 || read && holds(&|k| matches!(k, FileKind::Signal(_)))),
        // waitid, wait4.
        Chan::Child(p) => p == t.pid && matches!(nr, 95 | 260),
        // clone, clone3. Its end wakes its maker.
        Chan::Vfork(p) => p == t.vfork && (m.tasks.get(p).is_some() || m.procs.get(p).is_some_and(|p| p.exit.is_none())),
        // fcntl, flock.
        Chan::Lock => matches!(nr, 25 | 32),
        // openat. Not which FIFO: a version before could let it wait at another one than where it is counted (`at_their_fifos`).
        Chan::Fifo(_) => nr == 56,
        // semtimedop, semop, msgrcv, msgsnd. Who waits for what is removed is woken.
        Chan::Sem(i) => matches!(nr, 192 | 193) && crate::sysv::names(&m.sems, first, i),
        Chan::MsgR(i) => nr == 188 && crate::sysv::names(&m.msgqs, first, i),
        Chan::MsgW(i) => nr == 189 && crate::sysv::names(&m.msgqs, first, i),
        // mq_timedsend, mq_timedreceive.
        Chan::MqW(i) => nr == 182 && holds(&|k| *k == FileKind::PosixMsgQ(i)),
        Chan::MqRecv(i) => nr == 183 && holds(&|k| *k == FileKind::PosixMsgQ(i)),
        // These are only polled.
        Chan::MqR(_) | Chan::Exit(_) => false,
    }
}

/// Who waits for a semaphore is once on the list of its set, from which `semctl` counts; entries of others there are stale.
pub(crate) fn sems(m: &Machine) -> bool {
    let set = |w: &(Chan, u32)| if let Chan::Sem(i) = w.0 { Some(((i, w.1), 0u32)) } else { None };
    let mut wait: BTreeMap<(u32, u32), u32> = m.waiters.iter().filter_map(set).collect();
    for (i, s) in m.sems.iter() {
        for w in &s.waits {
            if w.1 as usize >= s.sems.len() {
                return false;
            }
            wait.entry((i, w.0)).and_modify(|n| *n = n.saturating_add(1));
        }
    }
    wait.into_values().all(|n| n == 1)
}

/// Only clone and clone3 wait for a vfork child. A thread that has one hears no signal but SIGKILL, and its next clone makes nobody.
pub(crate) fn vforks(m: &Machine) -> bool {
    m.tasks.iter().all(|(_, t)| t.vfork == 0 || t.in_sys && matches!(call(t).0, 220 | 435))
}
