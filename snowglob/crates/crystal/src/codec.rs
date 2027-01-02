//! Serialization of whole machines.
use std::collections::VecDeque;

use snowglob_fs::{Fs, PageSink, PageSource};

use crate::kern::Machine;
use crate::mm::Mm;
use crate::state::*;
use crate::util::{Codec, FAR, R, W};
use crate::{codec, Event};

macro_rules! fields {
    ($do:ident) => {
        $do!(
            proc_ino,
            boot_id,
            hostname,
            mem_limit,
            max_procs,
            icount,
            time_base,
            wall_off,
            rng,
            tasks,
            procs,
            files,
            pipes,
            socks,
            epolls,
            eventfds,
            inotifies,
            fasync,
            cookie,
            nameless,
            used,
            turns,
            load,
            load_was,
            load_at,
            tracing,
            gone,
            timerfds,
            ttys,
            shms,
            sems,
            msgqs,
            posix_msgqs,
            locks,
            seals,
            waiters,
            futexes,
            runq,
            cur,
            seed,
            fork_salt,
            slice_start,
            slice_end,
            reservation,
            next_timer,
            conns,
            next_conn,
            stdin,
            host_ttys,
            next_pid,
            next_port,
            next_shm,
            syscalls,
            out,
            out_bytes,
            outbound,
            queries,
            next_query,
            users,
            pidns,
            nets,
            utses,
            ipcs,
            cgroups,
            mntns,
            mounts,
            fscs,
            fdts,
            nr_open,
            ns_serial,
            ep_serial
        )
    };
}

/// Raise the last number when a type below `Machine` is stored in another way; the machine's own fields count by themselves.
const MAGIC: u64 = 0x6d6f_7465_0032 | layout(NAMES) << 48;
const NAMES: &str = {
    macro_rules! names { ($($f:ident),*) => { concat!($(stringify!($f), ","),*) }; }
    fields!(names)
};
const fn layout(names: &str) -> u64 {
    let (b, mut h, mut i) = (names.as_bytes(), 0xcbf2_9ce4_8422_2325u64, 0);
    while i < b.len() {
        h = (h ^ b[i] as u64).wrapping_mul(0x100_0000_01b3);
        i += 1;
    }
    (h ^ h >> 16 ^ h >> 32 ^ h >> 48) & 0xffff
}

codec!(enum Event { 0 => Output { pid, fd, data }, 1 => Exit { pid, status, cwd }, 2 => Listen { port }, 3 => Unlisten { port },
    4 => Accepted { conn }, 5 => ConnData { conn, data }, 6 => ConnClosed { conn }, 7 => Sync, 8 => Dial { conn, addr },
    9 => Datagram { id, to, data }, 10 => ConnGone { conn } });

pub fn encode(m: &Machine, base: Option<&Machine>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
    let mut fs = Vec::new();
    m.fs.encode_pages(base.map(|b| &b.fs), &mut fs, sink);
    let mut w = W { out, sink };
    MAGIC.enc(&mut w);
    base.is_some().enc(&mut w);
    fs.len().enc(&mut w);
    w.out.extend_from_slice(&fs);
    let (slots, free) = m.mms.raw();
    slots.len().enc(&mut w);
    for s in slots {
        s.is_some().enc(&mut w);
        if let Some(mm) = s {
            mm.enc(base.filter(|_| mm.origin != 0).and_then(|b| b.mms.get(mm.origin - 1)), &mut w);
        }
    }
    free.enc(&mut w);
    macro_rules! put { ($($f:ident),*) => { $(m.$f.enc(&mut w);)* }; }
    fields!(put);
}

pub fn decode(base: Option<&Machine>, inp: &[u8], src: &mut dyn PageSource) -> Option<Machine> {
    let mut r = R { inp, src };
    if u64::dec(&mut r)? != MAGIC || bool::dec(&mut r)? != base.is_some() {
        return None;
    }
    let n = usize::dec(&mut r)?;
    let fs = Fs::decode_pages(base.map(|b| &b.fs), r.inp.get(..n)?, r.src)?;
    r.inp = &r.inp[n..];
    let n = usize::dec(&mut r)?;
    if n > r.inp.len() {
        return None;
    }
    let mut slots = Vec::new();
    for _ in 0..n {
        let have = bool::dec(&mut r)?;
        slots.push(if have { Some(Mm::dec(|o| base?.mms.get(o.checked_sub(1)?).cloned(), &mut r)?) } else { None });
    }
    let mms = crate::util::Table::from_raw(slots, Codec::dec(&mut r)?)?;
    let mem_used = mms.iter().map(|m: (u32, &Mm)| m.1.charged).sum();
    macro_rules! get { ($($f:ident),*) => { Machine { fs, mms, mem_used, tables: 0, #[cfg(feature = "native")] kept: Default::default(), swept: 0, over: Default::default(), xinos: None, pinos: None, generator: Default::default(), #[cfg(feature = "native")] hints: Default::default(), freed: 0, on: Default::default(), driven: Default::default(), halting: Vec::new(), prefer: 0, pinned: true, turn: 0, attn: false, clocks: Default::default(), clock_ino: 0, watched: Default::default(), drawn: None, #[cfg(feature = "native")] busy: 0, tlb: crate::slots::TlbState::new(), $($f: Codec::dec(&mut r)?),* } }; }
    let mut m = fields!(get);
    // What limits a queue is what it says it holds.
    if m.socks.iter().any(|(_, s)| s.rq_bytes != s.rq.iter().map(|q| q.data.len() + crate::net::MSG_COST).sum::<usize>())
        || m.msgqs.iter().any(|(_, q)| q.bytes != q.msgs.iter().map(|x| x.1.len()).sum::<usize>())
        || m.posix_msgqs.iter().any(|(_, q)| !q.sound())
    {
        return None;
    }
    if !r.inp.is_empty() {
        return None;
    }
    // The control of `pk damage`.
    #[cfg(feature = "native")]
    let credulous = *CREDULOUS.get_or_init(|| snowglob_flurry::mem::switch("PK_CREDULOUS").is_ok());
    #[cfg(not(feature = "native"))]
    let credulous = false;
    if !credulous && !sane(&m) {
        return None;
    }
    recount(&mut m);
    // PK_LOSTSIGNAL=1, a fault: who was woken by a signal in the middle of a call, and had no turn before the save, is not told why.
    #[cfg(feature = "hostile")]
    if crate::slots::fault("PK_LOSTSIGNAL") {
        for id in m.tasks.keys() {
            m.tasks.get_mut(id).filter(|t| t.in_sys).into_iter().for_each(|t| t.check = false);
        }
    }
    // A version before kept the number of a process that was reaped as it was.
    m.forget_reaped(|m, p| m.procs.get(p).is_none());
    at_their_fifos(&mut m);
    m.part_lost();
    m.watched = m
        .epolls
        .iter()
        .flat_map(|e| e.1.iter())
        .filter_map(|i| match m.files.get(i.file)?.kind {
            FileKind::Epoll(e) => Some(e),
            _ => None,
        })
        .collect();
    m.share_filters();
    m.share_texts();
    m.share_creds();
    m.order_undo();
    m.count_tables();
    m.share_memory();
    // It holds them from now on, whether it ever runs or not.
    #[cfg(feature = "native")]
    m.count_kept();
    Some(m)
}

impl Machine {
    /// Undo entries are searched as an ordered list; machines saved before they were kept so have them as they came.
    fn order_undo(&mut self) {
        let unordered = |p: &Proc| !p.sem_undo.is_sorted_by_key(|u| (u.0, u.1));
        for id in self.procs.iter().filter(|p| unordered(p.1)).map(|p| p.0).collect::<Vec<_>>() {
            if let Some(p) = self.procs.get_mut(id) {
                p.sem_undo.sort_unstable_by_key(|u| (u.0, u.1));
            }
        }
    }
    /// And each thread's credentials and their list of groups: a thousand threads may have saved one long list.
    fn share_creds(&mut self) {
        use crate::creds::Creds;
        use std::sync::Arc;
        let mut lists = std::collections::BTreeSet::<Arc<[u32]>>::new();
        let mut seen = std::collections::BTreeMap::<(*const u32, u32, u32, u64), Vec<Arc<Creds>>>::new();
        let mut one = |c: &mut Arc<Creds>| {
            let groups = &c.cred().groups;
            match lists.get(groups) {
                Some(first) if !Arc::ptr_eq(first, groups) => *c = Arc::new(c.with_groups(first.clone())),
                Some(_) => {}
                None => _ = lists.insert(groups.clone()),
            }
            let like = seen.entry((c.cred().groups.as_ptr(), c.cred().uid, c.ruid(), c.cred().caps)).or_default();
            match like.iter().find(|o| **o == *c) {
                Some(first) => *c = first.clone(),
                None => like.push(c.clone()),
            }
        };
        for id in self.tasks.keys() {
            if let Some(t) = self.tasks.get_mut(id) {
                one(&mut t.creds);
            }
        }
        for id in self.procs.keys() {
            if let Some(c) = self.procs.get_mut(id).and_then(|p| p.left.as_mut()) {
                one(c);
            }
        }
    }
    /// A saved machine holds each process's texts by itself. Equal ones become one again, as with filter programs.
    fn share_texts(&mut self) {
        let mut texts = std::collections::BTreeSet::<std::sync::Arc<[u8]>>::new();
        let long: Vec<u32> =
            self.procs.iter().filter(|p| p.1.texts().iter().any(|t| crate::kern::text_bytes(t) > 0)).map(|p| p.0).collect();
        for id in long {
            let Some(p) = self.procs.get_mut(id) else { continue };
            for t in [&mut p.exe_path, &mut p.cmdline, &mut p.environ] {
                match texts.get(t) {
                    Some(first) => *t = first.clone(),
                    None => _ = texts.insert(t.clone()),
                }
            }
        }
    }
}

#[cfg(feature = "native")]
static CREDULOUS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// The one look at a whole machine that was read: what no running kernel can have made is refused, whatever would become of it.
/// What is wrong with a single value by itself is refused where that is read. Code that runs looks things up with checks all the same.
fn sane(m: &Machine) -> bool {
    if !files_ok(m) || !pids_ok(m) || !crate::ptrace::tracers_ok(m) || crate::tables::fault(m).is_some() {
        return false;
    }
    let held_ok = |t: &Task| {
        (t.held.is_empty() || t.in_sys)
            && t.held.len() <= crate::kern::MAX_HELD_FDS
            && t.held.iter().map(|h| h.0).collect::<std::collections::BTreeSet<_>>().len() == t.held.len()
            && t.sending.as_ref().is_none_or(|s| t.in_sys && s.files.len() <= crate::cmsg::SCM_MAX)
            && t.mmsg < 1024
    };
    let task_ok = |(id, t): (u32, &Task)| {
        t.tid == id && id != 0 && held_ok(t) && m.procs.get(t.pid).is_some_and(|p| p.exit.is_none() && p.threads.contains(&id))
    };
    let proc_ok = |(id, p): (u32, &Proc)| {
        let alive = p.exit.is_none();
        p.pid == id
            && p.actions.len() == 65
            && p.rlimits.len() == 16
            && p.threads.iter().all(|t| m.tasks.get(*t).is_some_and(|t| t.pid == id))
            && alive != p.threads.is_empty()
            && (!alive || m.mms.get(p.mm).is_some())
            // A parent lives, for its children get another when it ends. One that is missing could come into being later and close a circle.
            && (p.ppid == 0 || m.procs.get(p.ppid).is_some_and(|q| q.exit.is_none()))
            && spaces_ok(m, p)
    };
    if !m.nets.iter().all(|(id, n)| n.sane(id)) {
        return false;
    }
    // No file is mapped executable here and shared writable there; see `alias_ok`.
    let (mut code, mut data) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    for v in m.mms.iter().flat_map(|m| m.1.vmas()) {
        let w = v.shared() && v.prot & crate::mm::WR != 0;
        if v.prot & crate::mm::X != 0 {
            code.insert((v.ino, w));
        }
        if w {
            data.insert(v.ino);
        }
    }
    // Mappings refer to files that exist, and address spaces know how many processes use them.
    let users = |id: u32| m.procs.iter().filter(|p| p.1.exit.is_none() && p.1.mm == id).count();
    if !m.mms.iter().all(|(id, mm)| mm.users as usize == users(id) && mm.vmas().iter().all(|v| v.ino == 0 || m.fs.stat(v.ino).is_ok())) {
        return false;
    }
    // Following parents must end.
    let mut ends = std::collections::BTreeSet::new();
    for (pid, _) in m.procs.iter() {
        let (mut at, mut path) = (pid, vec![]);
        while let Some(p) = m.procs.get(at).filter(|_| !ends.contains(&at)) {
            if path.len() > m.procs.len() {
                return false;
            }
            path.push(at);
            at = p.ppid;
        }
        ends.extend(path);
    }
    let shares = |id: u32| m.tasks.iter().filter(|t| m.procs.get(t.1.pid).is_some_and(|p| p.exit.is_none()) && t.1.fsc == id).count();
    if !counts_ok(m) || !trees_end(m) || !m.fscs.iter().all(|(id, c)| c.users as usize == shares(id) && c.users > 0) {
        return false;
    }
    let queued: &VecDeque<u32> = &m.runq;
    m.tasks.iter().all(task_ok)
        && m.procs.iter().all(proc_ok)
        // Who is to be told about a message lives.
        && m.posix_msgqs.iter().all(|(_, q)| q.notify.is_none() || m.procs.get(q.notify_pid).is_some_and(|p| p.exit.is_none()))
        && (m.cur == 0 || m.tasks.get(m.cur).is_some_and(|t| t.run == Run::Ready) && !queued.contains(&m.cur))
        && m.max_procs <= 16384
        && (crate::vfs::NR_OPEN_MIN..=crate::vfs::NR_OPEN_MAX).contains(&m.nr_open)
        && m.queries.len() <= crate::net::QUERIES_MAX
        // Kernel-internal codes must not come back as a socket's error.
        && m.socks.iter().all(|(id, s)| (0..=crate::net::ERRNO_MAX).contains(&s.err)
            && !matches!(s.peer, Peer::Dialing(c) if !m.conns.contains(&(c, id))))
        && (cfg!(feature = "native") || !code.iter().any(|&(ino, w)| w || (ino != 0 && data.contains(&ino))))
        // They run without a look at each instruction.
        && m.tasks.iter().all(|t| t.1.filters.iter().all(|f| crate::filter::valid(f)))
        && m.tasks.iter().all(|t| t.1.name.len() == 16 && !t.1.pending.q.iter().any(|s| !(1..=64).contains(&s.sig)))
        && m.procs.iter().all(|p| !p.1.pending.q.iter().any(|s| !(1..=64).contains(&s.sig)))
}

/// A version before looked the path of an open that waits at a FIFO up again when it was woken, and could let it wait at another FIFO than
/// where it is counted. It waits where it is counted.
fn at_their_fifos(m: &mut Machine) {
    let Machine { waiters, tasks, .. } = m;
    for (c, t) in waiters.iter_mut() {
        if let (Chan::Fifo(at), Some((p, ..))) = (c, tasks.get(*t).and_then(|t| crate::io::opening(t.done, 0))) {
            *at = p;
        }
    }
}
/// How many bytes wait in a queue is counted here, not believed.
fn recount(m: &mut Machine) {
    let queued = |s: &Sock| s.rq.iter().map(|m| m.data.len() + crate::net::MSG_COST).sum::<usize>();
    for (i, n) in m.socks.iter().map(|(i, s)| (i, queued(s))).collect::<Vec<_>>() {
        m.socks.get_mut(i).into_iter().for_each(|s| s.rq_bytes = n);
    }
    let held = |q: &crate::sysv::MsgQ| q.msgs.iter().map(|m| m.1.len()).sum::<usize>();
    for (i, n) in m.msgqs.iter().map(|(i, q)| (i, held(q))).collect::<Vec<_>>() {
        m.msgqs.get_mut(i).into_iter().for_each(|q| q.bytes = n);
    }
}
/// Numbers that only grow by use are nowhere near their end, and others are in the range that the calls keep them in, so the code may
/// calculate with them without a look. `pk damage` found the first of them as sums that ran over. Times are not among them: a guest
/// may set any.
fn counts_ok(m: &Machine) -> bool {
    let long = |v: &[u64]| v.iter().all(|&n| n < FAR);
    let short = |v: &[u32]| v.iter().all(|&n| n < 1 << 30);
    let sem = |v: i32, least: i32| (least..=crate::sysv::SEM_MAX).contains(&v);
    let runs = |v: &[(u32, u32, u32)]| v.iter().all(|r| r.0.checked_add(r.2).is_some() && r.1.checked_add(r.2).is_some());
    // The most pages an address space held: no more than it can map. `getrusage` tells it in KiB.
    let peak = |c: &Count| c.peak <= snowglob_flurry::VA_LIMIT >> 12;
    long(&[m.icount, m.time_base, m.slice_start, m.next_conn, m.next_query, m.syscalls])
        // They are counted in pages and in bytes.
        && m.mem_limit < 1 << 50
        && m.out_bytes < 1 << 50
        && m.eventfds.iter().all(|(_, e)| e.notes.as_ref().is_none_or(|n| n.last <= i32::MAX as u32))
        && m.tasks.iter().all(|(_, t)| long(&[t.cpu, t.done & !crate::kern::BUSY]) && peak(&t.count))
        && m.procs.iter().all(|(_, p)| long(&[p.cpu, p.child_cpu, p.started]) && peak(&p.count) && peak(&p.child_count) && (-20..=19).contains(&p.nice) && p.threads.iter().all(|&t| m.tasks.get(t).is_none_or(|t| (-20..=19).contains(&t.nice))) && p.sem_undo.iter().all(|u| sem(u.2, -crate::sysv::SEM_MAX)))
        && m.sems.iter().all(|(_, s)| s.sems.iter().all(|v| sem(v.0, 0)))
        && m.locks.iter().all(|l| l.start < l.end)
        && m.users.iter().all(|(_, n)| short(&[n.level]) && runs(&n.uid) && runs(&n.gid))
        && m.pidns.iter().all(|(_, n)| short(&[n.level]))
}
/// Every descriptor that stands for an open file: in a process's table, on its way over a socket, or held by a call that waits.
fn holders(m: &Machine) -> impl Iterator<Item = u32> + '_ {
    let sent = m.socks.iter().flat_map(|(_, s)| s.anc.iter().flat_map(|a| &a.1).chain(s.rq.iter().flat_map(|q| &q.files)));
    let open = m.fdts.iter().flat_map(|(_, t)| t.fds.iter().flatten().map(|f| &f.file));
    let waited = m.tasks.iter().flat_map(|(_, t)| t.held.iter().map(|h| &h.1).chain(t.sending.iter().flat_map(|s| &s.files)));
    sent.chain(open).chain(waited).copied()
}
/// In debug builds, after every call: an open file is counted at least as often as it is held. Counted too rarely it is
/// freed under somebody, and the next one to be opened takes its place under their descriptor. From first review's
/// prototype (827d188b).
#[cfg(debug_assertions)]
pub(crate) fn count_fault(m: &Machine) -> Option<String> {
    // The same for what is charged by itself: the total is what the objects weigh now.
    let weigh: usize = m.epolls.iter().map(|(_, v)| crate::util::Weight::weight(v)).sum();
    if m.epolls.weighed() != weigh {
        return Some(format!("epoll sets: {} bytes charged, {weigh} held", m.epolls.weighed()));
    }
    let weigh: usize = m.ttys.iter().map(|(_, t)| crate::util::Weight::weight(t)).sum();
    if m.ttys.weighed() != weigh {
        return Some(format!("terminals: {} bytes charged, {weigh} held", m.ttys.weighed()));
    }
    let weigh: usize = m.procs.iter().map(|(_, p)| crate::util::Weight::weight(p)).sum();
    if m.procs.weighed() != weigh {
        return Some(format!("process tables: {} bytes charged, {weigh} held", m.procs.weighed()));
    }
    let weigh: usize = m.fdts.iter().map(|(_, t)| crate::util::Weight::weight(t)).sum();
    if m.fdts.weighed() != weigh {
        return Some(format!("descriptor tables: {} bytes charged, {weigh} held", m.fdts.weighed()));
    }
    if let Some(rule) = crate::tables::due(m).then(|| crate::tables::fault(m)).flatten() {
        return Some(format!("no longer true: {rule}"));
    }
    let mut held = std::collections::BTreeMap::<u32, u32>::new();
    holders(m).for_each(|f| *held.entry(f).or_default() += 1);
    held.into_iter().find_map(|(f, n)| {
        let refs = m.files.get(f).map_or(0, |f| f.refs);
        (refs < n).then(|| format!("file {f}: counted {refs} times, held {n} times"))
    })
}
/// What an open file stands for is there, and each count is at least that of the holders: a file, a pipe or a terminal that ends too early
/// would leave descriptors that lead to whatever gets its number next. A count that is too high only keeps something for too long.
fn files_ok(m: &Machine) -> bool {
    use std::collections::BTreeMap;
    let (mut held, mut ends, mut alone) =
        (BTreeMap::<u32, u32>::new(), BTreeMap::<(u32, u8), u32>::new(), std::collections::BTreeSet::new());
    holders(m).for_each(|f| *held.entry(f).or_default() += 1);
    let mut there = true;
    for (_, f) in m.files.iter() {
        let mut end = |i: u32, k: u8| *ends.entry((i, k)).or_default() += 1;
        there &= match f.kind {
            FileKind::Pipe(i, r, w) => {
                r.then(|| end(i, 0));
                w.then(|| end(i, 1));
                m.pipes.get(i).is_some()
            }
            // Only of the two files made as they are read, and never more left over than a record can be.
            FileKind::Maps(p, _, ref rest) => crate::kern::K::is_maps(p).is_some() && rest.len() <= 1 << 16,
            FileKind::PosixMsgQ(i) => {
                end(i, 4);
                m.posix_msgqs.get(i).is_some()
            }
            FileKind::Tty(i) => {
                end(i, 2);
                m.ttys.get(i).is_some()
            }
            FileKind::Ptm(i) => {
                end(i, 3);
                m.ttys.get(i).is_some()
            }
            // These end with their only file.
            FileKind::Sock(i) => m.socks.get(i).is_some() && alone.insert((i, 0)),
            FileKind::Epoll(i) => m.epolls.get(i).is_some() && alone.insert((i, 1)),
            FileKind::Event(i) => m.eventfds.get(i).is_some() && alone.insert((i, 2)),
            FileKind::Timer(i) => m.timerfds.get(i).is_some() && alone.insert((i, 3)),
            _ => true,
        };
    }
    // An open that waits at a FIFO counts there, and goes on with it.
    for (_, t) in m.tasks.iter().filter(|(_, t)| t.in_sys && t.done != 0) {
        let (56, a) = crate::waits::call(t) else { continue };
        let Some((p, r, w)) = crate::io::opening(t.done, a[2] as u32) else { return false };
        there &= m.pipes.get(p).is_some_and(|p| p.fifo != 0);
        r.then(|| *ends.entry((p, 0)).or_default() += 1);
        w.then(|| *ends.entry((p, 1)).or_default() += 1);
    }
    // The host's end of what it feeds, and connections that nobody has accepted yet.
    m.stdin.iter().for_each(|s| *ends.entry((s.1, 1)).or_default() += 1);
    let waits = m.socks.iter().flat_map(|s| &s.1.accept).all(|&i| m.socks.get(i).is_some() && alone.insert((i, 0)));
    let enough = |(&(i, k), &n): (&(u32, u8), &u32)| match k {
        0 => m.pipes.get(i).is_some_and(|p| p.readers >= n),
        1 => m.pipes.get(i).is_some_and(|p| p.writers >= n),
        2 => m.ttys.get(i).is_some_and(|t| t.slaves >= n),
        4 => m.posix_msgqs.get(i).is_some_and(|q| q.refs >= n),
        _ => m.ttys.get(i).is_some_and(|t| t.masters >= n),
    };
    there
        && waits
        && held.iter().all(|(&f, &n)| m.files.get(f).is_some_and(|f| f.refs >= n))
        && ends.iter().all(enough)
        && m.eventfds.iter().filter(|e| e.1.notes.is_some()).count() == m.inotifies as usize
        && crate::fasync::sane(m)
}
/// Process 1 of a namespace is there as long as others can come. Its parent, and theirs, are outside: else a process could become its
/// own parent when its parent ends, and following parents would not end.
fn pids_ok(m: &Machine) -> bool {
    let inside = |mut ns: u32, top: u32| {
        // Levels fall on the way up; see `trees_end`, which comes later.
        for _ in 0..=m.pidns.len() {
            if ns == top || ns == 0 {
                break;
            }
            ns = m.pidns.get(ns).map_or(0, |n| n.parent);
        }
        ns == top
    };
    let first = |(i, n): (u32, &crate::nspace::PidNs)| {
        let here = |p: &Proc| p.ns.pid == i && m.procs.get(p.ppid).is_none_or(|q| q.ns.pid != i);
        match m.procs.get(n.init) {
            Some(p) => here(p),
            // The first namespace goes on without; numbers below 300 are given out once only.
            None if i == 0 => n.init == 1 && (m.next_pid > 1 || m.procs.len() == 0),
            None => n.dead || n.init == 0,
        }
    };
    (1..=32767).contains(&m.next_pid)
        && m.pidns.iter().all(first)
        && m.pidns.iter().all(|(i, n)| if i == 0 { n.next == 0 && n.map.is_empty() } else { (1..=32767).contains(&n.next) && (n.init != 0 || n.next == 1 && n.map.is_empty()) })
        // A process is in the namespace of its parent or below it.
        && m.procs.iter().all(|(_, p)| m.procs.get(p.ppid).is_none_or(|q| inside(p.ns.pid, q.ns.pid)))
        // Who has filters asks them about every call.
        && m.tasks.iter().filter(|t| t.1.strict || !t.1.filters.is_empty()).all(|t| m.procs.get(t.1.pid).and_then(|p| m.mms.get(p.mm)).is_none_or(|mm| mm.filtered))
}

/// The namespaces of a process exist, and its ids are translated as its user namespace says.
fn spaces_ok(m: &Machine, p: &Proc) -> bool {
    let s = &p.ns;
    let user = |c: &crate::creds::Creds| {
        let (ns, map) = (c.cred().ns, &c.cred().map);
        m.users.get(ns).is_some_and(|n| match map {
            None => ns == 0,
            Some(c) => ns != 0 && c.uid == n.uid && c.gid == n.gid,
        })
    };
    // It has its leader or what the leader left.
    (m.tasks.get(p.pid).is_some_and(|t| t.pid == p.pid) || p.left.is_some())
        && p.left.as_deref().is_none_or(user)
        && p.threads.iter().filter_map(|&t| m.tasks.get(t)).all(|t| user(&t.creds))
        && m.pidns.get(s.pid).is_some()
        && m.pidns.get(s.pid_kids).is_some()
        && m.nets.get(s.net).is_some()
        && (p.exit.is_some()
            || p.threads.iter().filter_map(|&t| m.tasks.get(t)).all(|t| m.fscs.get(t.fsc).is_some())
                && m.utses.get(s.uts).is_some()
                && m.ipcs.get(s.ipc).is_some()
                && m.cgroups.get(s.cgroup).is_some()
                && m.mntns.get(s.mnt).is_some())
}
/// Number 0 of each kind is there, parents come to an end at it, and mounts hang on mounts.
fn trees_end(m: &Machine) -> bool {
    let first = m.users.get(0).is_some()
        && m.pidns.get(0).is_some()
        && m.nets.get(0).is_some()
        && m.mntns.get(0).is_some()
        && m.mounts.get(0).is_some();
    // Each step up lowers the level, so there is an end.
    let users = m.users.iter().all(|(i, n)| i == 0 || m.users.get(n.parent).is_some_and(|p| p.level < n.level));
    let sorted = |v: &[(u32, u32)]| v.windows(2).all(|w| w[0].0 < w[1].0);
    let pids = m.pidns.iter().all(|(i, n)| {
        sorted(&n.map) && (1..=32768).contains(&n.next) | (i == 0) && (i == 0 || m.pidns.get(n.parent).is_some_and(|p| p.level < n.level))
    });
    let ends = |mut at: u32| {
        for _ in 0..=m.mounts.len() {
            match m.mounts.get(at) {
                Some(x) if x.parent == at => return true,
                Some(x) => at = x.parent,
                None => return false,
            }
        }
        false
    };
    first && users && pids && m.mounts.iter().all(|x| ends(x.0) && m.fs.stat(x.1.top).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::{Vma, R as READ, WR};
    use crate::procfs::{CHILDREN, PID_FILES, ROOT_FILES};
    use snowglob_flurry::mem::Frame;
    use snowglob_flurry::VA_LIMIT;
    #[derive(Default)]
    struct Pages(Vec<Frame>);
    impl PageSink for Pages {
        fn page(&mut self, f: &Frame) -> u64 {
            self.0.push(f.clone());
            self.0.len() as u64 - 1
        }
    }
    impl PageSource for Pages {
        fn page(&mut self, n: u64) -> Option<Frame> {
            self.0.get(n as usize).cloned()
        }
    }
    fn again(m: &Machine) -> Option<Machine> {
        let (mut v, mut p) = (vec![], Pages::default());
        m.encode(None, &mut v, &mut p);
        Machine::decode(None, &v, &mut p)
    }
    /// A machine with a pipe, a file of /proc and an address space, to which `f` does something.
    fn with(f: impl FnOnce(&mut Machine)) -> bool {
        let mut m = Machine::new(
            Fs::new(),
            crate::Config { hostname: "t".into(), mem_limit_frames: 16384, max_procs: 100, seed: [7; 32], wall_ns: 0 },
        );
        let file = |kind| File {
            refs: 1,
            flags: 0,
            pos: 0,
            ino: 0,
            m: NO_MOUNT,
            kind,
            owner: 0,
            owner_kind: 0,
            sig: 0,
            owner_ids: (0, 0),
            own: None,
        };
        m.pipes.insert(crate::pipe::Pipe::open(1));
        m.files.insert(file(FileKind::Pipe(0, true, true)));
        m.files.insert(file(FileKind::ProcFile(P::PidFile(1, 3))));
        let mut mm = Mm::new();
        mm.users = 0;
        mm.vmas_mut().push(Vma { start: 1 << 30, end: (1 << 30) + (64 << 20), ino: 0, off: 0, shm: 0, mnt: 0, prot: READ | WR, flags: 0 });
        m.mms.insert(mm);
        assert!(again(&m).is_some(), "the machine is refused as it is");
        f(&mut m);
        again(&m).is_some()
    }
    fn kind(k: FileKind) -> bool {
        with(|m| m.files.get_mut(1).unwrap().kind = k)
    }
    /// A machine stored by a version that kept the number of a reaped process in its pidfds: they don't lead to whoever gets it.
    #[test]
    fn a_stored_pidfd_of_no_process_is_read_as_reaped() {
        let mut m = Machine::new(
            Fs::new(),
            crate::Config { hostname: "t".into(), mem_limit_frames: 16384, max_procs: 100, seed: [7; 32], wall_ns: 0 },
        );
        let kinds = [FileKind::Pidfd(1000), FileKind::ProcDir(P::Pid(1000))];
        let ids = kinds.map(|k| m.new_file(k, 0, 0).unwrap());
        let (mut v, mut pages) = (vec![], Pages::default());
        m.encode(None, &mut v, &mut pages);
        let m = Machine::decode(None, &v, &mut pages).unwrap();
        let read = ids.map(|i| m.files.get(i).unwrap().kind.clone());
        assert_eq!(read, [FileKind::Pidfd(1000 | REAPED), FileKind::ProcDir(P::Pid(1000 | REAPED))]);
    }
    /// An open that waits at a FIFO goes on with the pipe where it is counted: a stored machine where that isn't so is refused. One of a
    /// version that could let it wait at another FIFO is taken, and it waits where it is counted.
    #[test]
    fn a_stored_open_waits_at_the_fifo_that_counts_it() {
        // The pipe that the thread remembers, whether that one counts a reader, and whether it is that of a FIFO.
        let read = |p: u32, counted: bool, fifo: bool| {
            let mut at = None;
            let taken = with(|m| {
                traced(m, |_, _| 0, 0);
                let ino = m.fs.anon_inode(true).unwrap();
                m.fs.incref(ino);
                let mut pipe = if fifo { crate::pipe::Pipe::named(1, ino) } else { crate::pipe::Pipe::open(1) };
                (pipe.readers, pipe.ropens) = (counted as u32, 1);
                m.pipes.insert(pipe);
                let t = m.tasks.iter().next().unwrap().0;
                asleep(m, t, call::OPENAT, 0, &[Chan::Fifo(0)]);
                m.tasks.get_mut(t).unwrap().done = (p as u64 + 1) << 32;
                at = again(m).map(|m| m.waiters.iter().filter(|w| w.1 == t).map(|w| w.0).collect::<Vec<_>>());
            });
            assert_eq!(taken, at.is_some());
            at
        };
        assert_eq!(read(1, true, true), Some(vec![Chan::Fifo(1)]));
        assert_eq!(read(1, false, true), None, "counted nowhere");
        assert_eq!(read(1, true, false), None, "a pipe without a name");
        assert_eq!(read(9, true, true), None, "no pipe");
    }
    /// A process stops while a thread of it waits for a writer at a FIFO. If none came, the thread leaves the FIFO and begins its open
    /// again later. If one came, the open has succeeded, though the writer has gone again and the thread had no turn since: it stays
    /// counted, or the pipe would end, and what was written into it.
    #[test]
    fn a_stop_leaves_an_open_whose_partner_came_as_it_is() {
        for came in [false, true] {
            with(|m| {
                traced(m, |_, _| 0, 0);
                let ino = m.fs.anon_inode(true).unwrap();
                m.fs.incref(ino);
                let mut pipe = crate::pipe::Pipe::named(1, ino);
                (pipe.readers, pipe.ropens, pipe.wopens) = (1, 1, 7);
                let p = m.pipes.insert(pipe);
                let t = m.tasks.iter().next().unwrap().0;
                asleep(m, t, call::OPENAT, 0, &[Chan::Fifo(p)]);
                let done = (p as u64 + 1) << 32 | 7;
                m.tasks.get_mut(t).unwrap().done = done;
                if came {
                    m.pipes.get_mut(p).unwrap().wopens += 1;
                    m.wake(Chan::Fifo(p));
                }
                let pid = m.tasks.get(t).unwrap().pid;
                m.stop_calls(pid);
                let (now, run) = (m.tasks.get(t).unwrap().done, m.tasks.get(t).unwrap().run);
                let readers = m.pipes.get(p).map(|p| p.readers);
                assert_eq!((now, readers, run), if came { (done, Some(1), Run::Ready) } else { (0, None, Run::Ready) }, "came: {came}");
            });
        }
    }
    /// A machine stored by a version that left the end of a TCP connection the number of a partner that was gone: it is read as an end
    /// whose partner has closed, and the socket that has that number now keeps its own partner. Two that have each other stay so.
    #[test]
    fn a_stored_tcp_end_without_its_partner_is_read_as_closed_by_it() {
        let mut m = Machine::new(
            Fs::new(),
            crate::Config { hostname: "t".into(), mem_limit_frames: 16384, max_procs: 100, seed: [7; 32], wall_ns: 0 },
        );
        // 0 and 1 have each other; 2 names 0, and 3 a number that nobody has.
        for p in [1, 0, 0, 9] {
            let s = m.socks.insert(Sock { peer: Peer::Sock(p), ..Sock::new(crate::net::INET, 1, (0, 0, 0), 0) });
            m.new_file(FileKind::Sock(s), 0, 0).unwrap();
        }
        let m = again(&m).expect("what a version before made");
        let read: Vec<_> = m.socks.iter().map(|(_, s)| (s.peer, s.eof)).collect();
        assert_eq!(read, [(Peer::Sock(1), false), (Peer::Sock(0), false), (Peer::Gone, true), (Peer::Gone, true)]);
    }
    /// Counts that are only shown stay at their end, and don't begin again: a stored machine may bring any, and is not refused for them.
    #[test]
    fn counts_stay_at_their_end() {
        let full = crate::state::Count { waits: u64::MAX, turns: u64::MAX, faults: u64::MAX, peak: 1, io: [u64::MAX; 4] };
        let mut c = full;
        c.add(&full);
        assert_eq!((c.waits, c.turns, c.faults, c.peak, c.io), (u64::MAX, u64::MAX, u64::MAX, 1, [u64::MAX; 4]));
        // A fault of a process loaded with its count at the end stopped the machine (issue 252).
        c.fault();
        assert_eq!(c.faults, u64::MAX);
    }
    #[test]
    fn a_waiting_call_keeps_its_files_after_a_load() {
        let mut m = Machine::new(
            Fs::new(),
            crate::Config { hostname: "t".into(), mem_limit_frames: 16384, max_procs: 100, seed: [7; 32], wall_ns: 0 },
        );
        traced(&mut m, |_, _| 0, 0);
        let tid = m.tasks.iter().next().unwrap().0;
        let file = m.new_file(FileKind::Null, 0, 0).unwrap();
        let sent = m.new_file(FileKind::Null, 0, 0).unwrap();
        let t = m.tasks.get_mut(tid).unwrap();
        t.in_sys = true;
        t.held = vec![(7, file)];
        t.sending = Some(crate::cmsg::Sending { files: vec![sent], cred: Some((1, 2, 3)) });
        let loaded = again(&m).unwrap();
        assert_eq!(loaded.tasks.get(tid).unwrap().held, vec![(7, file)]);
        let s = loaded.tasks.get(tid).unwrap().sending.as_ref().unwrap();
        assert_eq!((&s.files, s.cred), (&vec![sent], Some((1, 2, 3))));
        assert!(loaded.files.get(sent).is_some());
        assert!(loaded.files.get(file).is_some());
        assert!(again(&loaded).is_some());
    }
    /// A long environment that processes share by fork is charged once, also in a machine that was saved and read again.
    #[test]
    fn a_shared_text_is_counted_once_after_a_load() {
        assert!(with(|m| {
            traced(m, |_, _| 0, 0);
            let environ: std::sync::Arc<[u8]> = vec![b'x'; 1 << 20].into();
            for id in m.procs.iter().map(|p| p.0).collect::<Vec<_>>() {
                m.procs.get_mut(id).unwrap().environ = environ.clone();
            }
            m.count_tables();
            let before = m.mem_tables();
            assert!((256..512).contains(&before), "{before} frames");
            assert_eq!(again(m).unwrap().mem_tables(), before);
        }));
    }
    /// A machine read from disk holds its queues and tables before it has run, and they count from then on.
    #[cfg(feature = "native")]
    #[test]
    fn what_a_loaded_machine_keeps_counts_before_it_runs() {
        assert!(with(|m| {
            traced(m, |_, _| 0, 0);
            let id = m.procs.iter().next().unwrap().0;
            m.procs.get_mut(id).unwrap().environ = vec![b'x'; 1 << 20].into();
            m.count_tables();
            // A number that no other test counts on.
            let _for = snowglob_flurry::mem::count_on(60_001);
            let loaded = again(m).unwrap();
            let held = snowglob_flurry::mem::costs(60_001).1;
            assert!(held >= 256, "{held} pages counted for a machine that holds {}", loaded.mem_tables());
            drop(loaded);
            assert_eq!(snowglob_flurry::mem::costs(60_001).1, 0, "and it goes with the machine");
        }));
    }
    /// Threads that share a long list of groups are charged for it once, also in a machine that was saved and read again.
    #[test]
    fn equal_credentials_are_one_again_after_a_load() {
        assert!(with(|m| {
            traced(m, |_, _| 0, 0);
            let ids: Vec<u32> = m.tasks.keys();
            let first = m.tasks.get(ids[0]).unwrap().creds.clone();
            let many = std::sync::Arc::new(first.with_groups(vec![7; 1 << 16].into()));
            for &id in &ids {
                m.tasks.get_mut(id).unwrap().creds = many.clone();
            }
            m.count_tables();
            let before = m.mem_tables();
            let loaded = again(m).unwrap();
            assert_eq!(loaded.mem_tables(), before);
            assert!(std::sync::Arc::ptr_eq(&loaded.tasks.get(ids[0]).unwrap().creds, &loaded.tasks.get(ids[1]).unwrap().creds));
        }));
    }
    #[test]
    fn undo_entries_are_ordered_after_a_load() {
        assert!(with(|m| {
            traced(m, |_, _| 0, 0);
            let id = m.procs.iter().next().unwrap().0;
            m.procs.get_mut(id).unwrap().sem_undo = vec![(2, 0, 1), (1, 5, 1), (1, 3, 1)];
            assert_eq!(again(m).unwrap().procs.get(id).unwrap().sem_undo, [(1, 3, 1), (1, 5, 1), (2, 0, 1)]);
        }));
    }
    /// Two processes of one thread; the first is traced by `by` and stands still for `sig`. Its number and that of the second.
    fn traced(m: &mut Machine, by: impl Fn(u32, u32) -> u32, sig: i32) {
        let root = snowglob_fs::Cred::root();
        let mut b = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0".to_vec();
        b.extend_from_slice(&(crate::arch::MACHINE as u16).to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        [0x400078u64, 64, 0].iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        b.extend_from_slice(&0u32.to_le_bytes());
        [64u16, 56, 1, 64, 0, 0].iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        [1u32, 5].iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        [0u64, 0x400000, 0x400000, 128, 128, 4096].iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        b.resize(128, 0x90);
        let f = m.fs.create(snowglob_fs::ROOT, b"p", 0o755, &root).unwrap();
        m.fs.write_at(f, 0, &b).unwrap();
        let mut one = || {
            let s = crate::Spawn {
                argv: vec![b"/p".to_vec()],
                env: vec![],
                cwd: b"/".to_vec(),
                uid: 0,
                gid: 0,
                groups: vec![],
                stdin: crate::Io::Null,
                stdout: crate::Io::Null,
                stderr: crate::Io::Null,
                tty: false,
            };
            m.spawn(s).unwrap()
        };
        let (a, b) = (one(), one());
        m.tracing = true;
        let t = &mut m.tasks.get_mut(a).unwrap().trace;
        (t.by, t.halt.sig) = (by(a, b), sig);
    }
    /// A System V message queue with one message of 8 bytes, to which `f` does something.
    fn msgq(m: &mut Machine, f: fn(&mut crate::sysv::MsgQ)) {
        let mut q = crate::sysv::MsgQ {
            perm: Default::default(),
            msgs: [(1, vec![0; 8])].into(),
            bytes: 8,
            max: crate::sysv::MSG_BYTES,
            times: (0, 0, 0),
            pids: (0, 0),
        };
        f(&mut q);
        m.msgqs.insert(q);
    }
    const MSG_MAX: usize = crate::sysv::MSG_MAX as usize;
    /// `n` messages of `len` bytes, and nothing else.
    fn fill(q: &mut crate::sysv::MsgQ, n: usize, len: usize) {
        q.msgs = vec![(1, vec![0; len]); n].into();
        q.bytes = n * len;
    }
    /// A process whose count of pages at most is one more than it can map.
    fn most(m: &mut Machine, count: fn(&mut Proc) -> &mut crate::state::Count) {
        traced(m, |_, _| 0, 0);
        let p = m.procs.iter().next().unwrap().0;
        count(m.procs.get_mut(p).unwrap()).peak = (VA_LIMIT >> 12) + 1;
    }
    /// The same, and the tracer gave it `sig` to go on with.
    fn given(m: &mut Machine, sig: i32) {
        traced(m, |_, b| b, 0);
        let t = m.tasks.iter().find(|(_, t)| t.trace.by != 0).unwrap().0;
        m.tasks.get_mut(t).unwrap().trace.give.sig = sig;
    }
    /// What no running kernel can have made is refused, whatever would become of it. Each of these was accepted once.
    #[test]
    fn what_we_cannot_have_made_is_refused() {
        #[cfg(feature = "native")]
        let ns = |next, init| crate::nspace::PidNs { parent: 0, level: 1, user: 0, serial: 9, init, dead: false, next, map: vec![] };
        let mm = |f: fn(&mut Mm)| with(|m| f(m.mms.get_mut(0).unwrap()));
        #[cfg_attr(not(feature = "native"), allow(unused_mut))]
        let mut all = vec![
            ("a file of /proc/PID past the end", kind(FileKind::ProcFile(P::PidFile(1, PID_FILES.len() as u8)))),
            ("a file of /proc/PID/task past the end", kind(FileKind::ProcFile(P::TaskFile(1, 1, PID_FILES.len() as u8)))),
            ("the children of a process instead of a thread", kind(FileKind::ProcFile(P::PidFile(1, CHILDREN)))),
            ("a folder of /proc past the end", kind(FileKind::ProcDir(P::File(ROOT_FILES.len() as u8)))),
            ("the status read as a list of mappings", kind(FileKind::Maps(P::PidFile(1, 3), 0, [].into()))),
            ("more left of a record than a record can be", kind(FileKind::Maps(P::PidFile(1, 9), 0, vec![0; 1 << 17].into()))),
            ("a namespace past the end", kind(FileKind::Path(Loc::proc(NO_MOUNT, P::Ns(1, 7))))),
            ("a pipe that is not there", kind(FileKind::Pipe(1, true, false))),
            ("a socket that is not there", kind(FileKind::Sock(0))),
            ("an epoll that is not there", kind(FileKind::Epoll(u32::MAX))),
            ("an eventfd that is not there", kind(FileKind::Event(0))),
            ("a timer that is not there", kind(FileKind::Timer(0))),
            ("a terminal that is not there", kind(FileKind::Tty(0))),
            (
                "a call that ended with held files",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    m.tasks.get_mut(t).unwrap().held = vec![(0, 0)];
                }),
            ),
            (
                "a descriptor held twice by one call",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    let t = m.tasks.get_mut(t).unwrap();
                    t.in_sys = true;
                    t.held = vec![(0, 0), (0, 0)];
                }),
            ),
            (
                "too many descriptors held by one call",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    let t = m.tasks.get_mut(t).unwrap();
                    t.in_sys = true;
                    t.held = (0..=crate::kern::MAX_HELD_FDS as u64).map(|fd| (fd, 0)).collect();
                }),
            ),
            (
                "a call that ended with files to send",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    m.tasks.get_mut(t).unwrap().sending = Some(crate::cmsg::Sending { files: vec![], cred: None });
                }),
            ),
            (
                "too many files to send",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    let t = m.tasks.get_mut(t).unwrap();
                    t.in_sys = true;
                    t.sending = Some(crate::cmsg::Sending { files: vec![0; crate::cmsg::SCM_MAX + 1], cred: None });
                }),
            ),
            (
                "a file to send that is not there",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    let t = m.tasks.get_mut(t).unwrap();
                    t.in_sys = true;
                    t.sending = Some(crate::cmsg::Sending { files: vec![999], cred: None });
                }),
            ),
            (
                "a sendmmsg further than any call goes",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    let t = m.tasks.get_mut(t).unwrap();
                    (t.in_sys, t.mmsg) = (true, 1024);
                }),
            ),
            ("a file that nobody holds", with(|m| m.files.get_mut(1).unwrap().refs = 0)),
            ("a pipe with fewer readers than files", with(|m| m.pipes.get_mut(0).unwrap().readers = 0)),
            (
                "a file with fewer holders than descriptors",
                with(|m| {
                    let mut s = Sock::new(1, 1, (0, 0, 0), 0);
                    s.anc.push_back((0, vec![0, 0], 1, None));
                    m.files.get_mut(1).unwrap().kind = FileKind::Sock(m.socks.insert(s));
                }),
            ),
            (
                "a socket with two files",
                with(|m| {
                    let s = m.socks.insert(Sock::new(1, 1, (0, 0, 0), 0));
                    [0, 1].iter().for_each(|&f| m.files.get_mut(f).unwrap().kind = FileKind::Sock(s));
                }),
            ),
            ("more inotify instances than there are", with(|m| m.inotifies = 1)),
            ("signal-driven I/O on a file that is not there", with(|m| m.fasync.push((1000, 3)))),
            ("signal-driven I/O on a file without O_ASYNC", with(|m| m.fasync.push((0, 3)))),
            (
                "signal-driven I/O on a file twice",
                with(|m| {
                    m.files.get_mut(0).unwrap().flags |= crate::vfs::O_ASYNC;
                    m.fasync.extend([(0, 3), (0, 4)]);
                }),
            ),
            ("F_SETSIG with another signal", with(|m| m.files.get_mut(0).unwrap().sig = 10)),
            ("a limit of descriptors below the least there is", with(|m| m.nr_open = 63)),
            ("a limit of descriptors past what we support", with(|m| m.nr_open = (1 << 16) + 1)),
            ("a tracer that is not there", with(|m| traced(m, |_, b| b + 1, 0))),
            ("a thread that stands still for nobody", with(|m| traced(m, |_, _| 0, 19))),
            ("a thread that traces itself", with(|m| traced(m, |a, _| a, 0))),
            // `bit` shifts by the number: beyond 64 another signal would be taken for it.
            ("a halt for a signal that does not exist", with(|m| traced(m, |_, b| b, 100))),
            ("a halt for a signal below all", with(|m| traced(m, |_, b| b, -5))),
            ("a signal from the tracer that does not exist", with(|m| given(m, 100))),
            ("a signal from the tracer below all", with(|m| given(m, -5))),
            (
                "a tracer that nobody looks for",
                with(|m| {
                    traced(m, |_, b| b, 19);
                    m.tracing = false
                }),
            ),
            (
                "an end to be told to a tracer that is not there",
                with(|m| {
                    m.tracing = true;
                    m.gone.push(crate::ptrace::Gone { by: 9, ..Default::default() })
                }),
            ),
            ("the next process is 0", with(|m| m.next_pid = 0)),
            ("the next process is 32768", with(|m| m.next_pid = 32768)),
            ("process 1 is one that may come", with(|m| m.pidns.get_mut(0).unwrap().init = 300)),
            ("the next process of a namespace is 32768", with(|m| _ = m.pidns.insert(ns(32768, 0)))),
            ("process 1 of a namespace is one that may come", with(|m| _ = m.pidns.insert(ns(2, 300)))),
            ("more memory than there can be", with(|m| m.mem_limit = 1 << 52)),
            ("a count at its end", with(|m| m.pipes.get_mut(0).unwrap().rgen = u64::MAX)),
            // Its weight was added up while it was read, before anything looked at it, and stopped (issue 252).
            ("a System V queue that holds fewer bytes than it says", with(|m| msgq(m, |q| q.bytes = usize::MAX))),
            ("a System V queue with more room than msgctl gives", with(|m| msgq(m, |q| q.max = crate::sysv::MSG_BYTES + 1))),
            ("a System V queue without room", with(|m| msgq(m, |q| q.max = 0))),
            // msgsnd refuses them, so msgrcv never has to give them (issue 282).
            ("a System V message of type 0", with(|m| msgq(m, |q| q.msgs[0].0 = 0))),
            ("a System V message of a type below 0", with(|m| msgq(m, |q| q.msgs[0].0 = -1))),
            ("a System V message longer than MSG_MAX", with(|m| msgq(m, |q| fill(q, 1, MSG_MAX + 1)))),
            ("a System V queue that holds more than any has room for", with(|m| msgq(m, |q| fill(q, 3, MSG_MAX)))),
            // `getrusage` multiplied it by 4 and stopped (issue 252).
            ("more pages at most than a process can map", with(|m| most(m, |p| &mut p.count))),
            ("more pages at most than a reaped child could map", with(|m| most(m, |p| &mut p.child_count))),
            (
                "more pages at most than a thread's process can map",
                with(|m| {
                    traced(m, |_, _| 0, 0);
                    let t = m.tasks.iter().next().unwrap().0;
                    m.tasks.get_mut(t).unwrap().count.peak = (VA_LIMIT >> 12) + 1;
                }),
            ),
            ("a mapping past the end of its file", mm(|m| m.vmas_mut()[0].off = i64::MAX as u64 & !4095)),
            ("a page above all mappings", mm(|m| m.add_page(VA_LIMIT >> 12, Frame::zeroed()))),
            ("a page far above", mm(|m| m.add_page(snowglob_flurry::mem::MAX_PAGES - 1, Frame::zeroed()))),
        ];
        #[cfg(feature = "native")]
        all.extend([
            ("a pool over the end", mm(|m| m.pool = crate::mm::MMAP_TOP - 4096)),
            ("a pool where nothing is mapped", mm(|m| m.pool = 2 << 30)),
            ("a pool although calls are filtered", mm(|m| (m.pool, m.filtered) = (1 << 30, true))),
        ]);
        #[cfg(feature = "native")]
        assert!(mm(|m| m.pool = 1 << 30));
        let bad: Vec<&str> = all.iter().filter(|a| a.1).map(|a| a.0).collect();
        assert!(bad.is_empty(), "accepted: {bad:#?}");
        // Not everything is refused.
        assert!(with(|m| traced(m, |_, b| b, 19)) && with(|m| traced(m, |_, _| 0, 0)));
        assert!(with(|m| _ = m.pidns.insert(ns(1, 0))) && with(|m| m.files.get_mut(0).unwrap().refs = 2));
        assert!(with(|m| msgq(m, |_| ())) && with(|m| msgq(m, |q| q.max = 1)));
        // The longest messages, in a queue whose room was made smaller after they came.
        assert!(with(|m| {
            msgq(m, |q| {
                fill(q, 2, MSG_MAX);
                (q.msgs[0].0, q.max) = (i64::MAX, 1);
            })
        }));
        assert!(with(|m| {
            traced(m, |_, _| 0, 0);
            let p = m.procs.iter().next().unwrap().0;
            m.procs.get_mut(p).unwrap().child_count.peak = VA_LIMIT >> 12;
        }));
        assert!(with(|m| m.next_pid = 32767) && kind(FileKind::ProcFile(P::TaskFile(1, 1, PID_FILES.len() as u8 - 1))));
        assert!(with(|m| {
            let f = m.files.get_mut(0).unwrap();
            (f.flags, f.sig) = (crate::vfs::O_ASYNC, crate::signal::SIGIO);
            m.fasync.push((0, 3));
        }));
    }
    #[test]
    fn mq_damaged_queues_are_refused() {
        fn q() -> crate::state::PosixMsgQ {
            crate::state::PosixMsgQ {
                name: b"q".to_vec(),
                ns: 0,
                uid: 0,
                gid: 0,
                mode: 0o600,
                msgs: Default::default(),
                bytes: 0,
                max_msgs: 10,
                max_msgsize: 16,
                notify: None,
                notify_pid: 0,
                times: (0, 0, 0),
                unlinked: false,
                refs: 1,
                payer: 0,
                gens: (0, 0),
            }
        }
        let made = |f: fn(&mut crate::state::PosixMsgQ)| {
            with(|m| {
                let mut x = q();
                f(&mut x);
                let i = m.posix_msgqs.insert(x);
                m.files.get_mut(1).unwrap().kind = FileKind::PosixMsgQ(i);
            })
        };
        assert!(made(|_| ()), "a sound one is refused");
        let all = [
            ("a queue that is not there", kind(FileKind::PosixMsgQ(7))),
            ("fewer references than files", made(|q| q.refs = 0)),
            ("fewer bytes than it holds", made(|q| q.msgs.push_back((0, vec![0; 16])))),
            ("more bytes than it holds", made(|q| q.bytes = usize::MAX)),
            ("negative limits", made(|q| (q.max_msgs, q.max_msgsize) = (-1, -1))),
            ("limits beyond the hard ones", made(|q| q.max_msgs = 65537)),
            (
                "more messages than fit",
                made(|q| {
                    q.max_msgs = 1;
                    q.msgs.push_back((0, vec![]));
                    q.msgs.push_back((0, vec![]))
                }),
            ),
            (
                "priorities out of order",
                made(|q| {
                    q.msgs.push_back((0, vec![]));
                    q.msgs.push_back((5, vec![]))
                }),
            ),
            ("a priority that there is not", made(|q| q.msgs.push_back((32768, vec![])))),
            ("a notification for nobody", made(|q| q.notify = Some(MqNotify::Signal(10, 0)))),
            ("a notification for one that is not there", made(|q| (q.notify, q.notify_pid) = (Some(MqNotify::Signal(10, 0)), 999))),
            ("a signal that there is not", made(|q| (q.notify, q.notify_pid) = (Some(MqNotify::Signal(65, 0)), 1))),
            (
                "an unlinked queue that nobody holds",
                with(|m| {
                    let mut x = q();
                    (x.refs, x.unlinked) = (0, true);
                    m.posix_msgqs.insert(x);
                }),
            ),
        ];
        let bad: Vec<&str> = all.iter().filter(|a| a.1).map(|a| a.0).collect();
        assert!(bad.is_empty(), "accepted: {bad:#?}");
    }
    /// One damaged example at least for each rule of `tables`, refused for that rule.
    #[test]
    fn tables_that_do_not_fit_together_are_refused() {
        type Harm = Box<dyn FnOnce(&mut Machine)>;
        fn first(m: &mut Machine) -> &mut Proc {
            let id = m.procs.iter().next().unwrap().0;
            m.procs.get_mut(id).unwrap()
        }
        fn first_task(m: &mut Machine) -> &mut Task {
            let id = m.tasks.iter().next().unwrap().0;
            m.tasks.get_mut(id).unwrap()
        }
        fn first_table(m: &mut Machine) -> &mut FdTable {
            let id = m.tasks.iter().next().unwrap().1.fdt;
            m.fdts.get_mut(id).unwrap()
        }
        fn tid(m: &Machine) -> u32 {
            m.tasks.iter().next().unwrap().0
        }
        fn block(m: &mut Machine) -> u32 {
            let t = tid(m);
            m.tasks.get_mut(t).unwrap().run = Run::Blocked;
            m.runq.retain(|x| *x != t);
            t
        }
        /// The first thread waits in futex, as amd64 numbers it.
        fn in_futex(m: &mut Machine) -> u32 {
            let t = block(m);
            let t = m.tasks.get_mut(t).unwrap();
            (t.in_sys, t.regs.x[17]) = (true, 202);
            t.tid
        }
        fn open(m: &mut Machine, kind: FileKind) -> u32 {
            m.new_file(kind, 0, 0).unwrap()
        }
        fn epoll(m: &mut Machine, files: &[u32]) -> u32 {
            let v = files.iter().map(|&file| EpItem { fd: 5, file, events: 1, data: 0, seen: (0, 0), salt: 0, base: 0 }).collect();
            let e = m.epolls.insert(v);
            open(m, FileKind::Epoll(e))
        }
        fn notes(watches: &'static [(u32, u64)], events: &'static [&'static [u8]], count: u64) -> Harm {
            Box::new(move |m| {
                let n = crate::inotify::Inotify::with(watches, events.iter().map(|e| e.to_vec()).collect());
                let e = m.eventfds.insert(EventFd { count, notes: Some(Box::new(n)), ..Default::default() });
                m.inotifies = 1;
                open(m, FileKind::Event(e));
            })
        }
        fn lock(m: &mut Machine, start: u64, end: u64, excl: bool, owner: LockOwner) {
            std::sync::Arc::make_mut(&mut m.locks).push(Lock { ino: 1, start, end, excl, owner, pid: 0 });
        }
        fn futex(tid: u32) -> FutexWait {
            FutexWait { key: FutexKey { shared: false, space: 0, off: 64 }, tid, mask: 1, pi: 0 }
        }
        fn segment(ino: u64) -> Shm {
            #[rustfmt::skip]
            let s = Shm { key: 7, ns: 0, ino, size: 4096, mode: 0, uid: 0, gid: 0, cuid: 0, cgid: 0, cpid: 0, lpid: 0, atime: 0, dtime: 0, ctime: 0, dead: false, seq: 0 };
            s
        }
        fn shared(m: &mut Machine, shm: u32) {
            m.mms.get_mut(0).unwrap().vmas_mut()[0].shm = shm;
        }
        const EVENT: &[u8] = &[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        const SHORT: &[u8] = &[0; 15];
        const LONGER: &[u8] = &[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0];
        /// A file opened as `memfd_create` opens it, with or without the seals that make its inode a memfd.
        fn memfd(m: &mut Machine, sealed: bool) -> u32 {
            let i = m.fs.anon_inode(true).unwrap();
            if sealed {
                std::sync::Arc::make_mut(&mut m.seals).push((i, 0));
            }
            m.new_file(FileKind::Reg, crate::vfs::O_RDWR | MEMFD_OWN, i).unwrap()
        }
        fn harm(f: impl FnOnce(&mut Machine) + 'static) -> Harm {
            Box::new(f)
        }
        let all: Vec<(&str, Harm)> = vec![
            ("seals", harm(|m| m.seals = vec![(9, 1), (4, 1)].into())),
            ("seals", harm(|m| m.seals = vec![(4, 1), (4, 0)].into())),
            // The mark of a memfd's own descriptor on a file read and written that is no memfd: a writer's file could be run.
            ("seals", harm(|m| _ = memfd(m, false))),
            ("inotify", notes(&[(1, 9), (2, 4)], &[], 0)),
            ("inotify", notes(&[(1, 4), (1, 9)], &[], 0)),
            ("inotify", notes(&[(0, 4)], &[], 0)),
            ("inotify", notes(&[], &[EVENT], 0)),
            ("inotify", notes(&[], &[EVENT, SHORT], 2)),
            ("inotify", notes(&[], &[LONGER], 1)),
            ("epoll", harm(|m| _ = epoll(m, &[99]))),
            ("epoll", harm(|m| _ = epoll(m, &[0, 0]))),
            (
                "epoll",
                harm(|m| {
                    // Six sets in a chain: one edge more than the four Linux allows.
                    let mut prev = epoll(m, &[]);
                    for _ in 0..5 {
                        prev = epoll(m, &[prev]);
                    }
                }),
            ),
            ("threads wait for their turn", harm(|m| m.runq.push_back(tid(m)))),
            ("threads wait for their turn", harm(|m| m.runq.push_back(9999))),
            ("threads wait for their turn", harm(|m| m.runq.clear())),
            (
                "threads of a process",
                harm(|m| {
                    let p = first(m);
                    p.threads.push(p.threads[0]);
                }),
            ),
            ("descriptors", harm(|m| first_table(m).fd_hint = 4)),
            ("tables of descriptors", harm(|m| first_table(m).users += 1)),
            ("tables of descriptors", harm(|m| first_task(m).fdt = 7)),
            (
                "descriptors",
                harm(|m| {
                    let f = first_table(m).fds[1].unwrap().file;
                    m.files.get_mut(f).unwrap().refs += 1; // too high a count is no fault
                    first_table(m).fds[1] = None;
                }),
            ),
            (
                "timers",
                harm(|m| {
                    #[rustfmt::skip]
                    let t = |id| PosixTimer { id, sig: 14, tid: 0, val: 0, realtime: false, cpu: None, t: Itimer::default(), over: 0 };
                    first(m).timers = vec![t(1), t(0)];
                }),
            ),
            ("a semaphore", harm(|m| first(m).sem_undo = vec![(1, 5, 1), (1, 3, 1), (1, 5, 2)])),
            ("who waits", harm(|m| m.waiters.push((Chan::Lock, tid(m))))),
            ("who waits", harm(|m| m.waiters.push((Chan::Lock, 9999)))),
            ("who waits", harm(|m| m.futexes.push(futex(tid(m))))),
            (
                "who waits",
                harm(|m| {
                    let t = in_futex(m);
                    m.futexes.extend([futex(t), futex(t)]);
                }),
            ),
            // A thread in read, with the place of one that waits in futex.
            (
                "who waits",
                harm(|m| {
                    let t = in_futex(m);
                    m.tasks.get_mut(t).unwrap().regs.x[17] = 0;
                    m.futexes.push(futex(t));
                }),
            ),
            ("shared segments", harm(|m| shared(m, 1))),
            (
                "shared segments",
                harm(|m| {
                    m.shms.insert(segment(1));
                    m.fs.incref(1);
                    shared(m, 1);
                }),
            ),
            ("shared segments", harm(|m| _ = m.shms.insert(segment(12345)))),
            ("a key", harm(|m| m.two_with_key(5))),
            ("mounts", harm(|m| m.mounts.get_mut(0).unwrap().ns = 3)),
            ("mounts", harm(|m| m.mntns.get_mut(0).unwrap().root = 999)),
            ("locks", harm(|m| lock(m, 0, 9, true, LockOwner::Table(9999)))),
            ("locks", harm(|m| lock(m, 0, 9, true, LockOwner::File(99)))),
            (
                "locks",
                harm(|m| {
                    lock(m, 0, 9, false, LockOwner::File(0));
                    lock(m, 8, 20, true, LockOwner::File(1));
                }),
            ),
            (
                "locks",
                harm(|m| {
                    lock(m, 0, 90, true, LockOwner::Flock(0));
                    lock(m, 8, 20, false, LockOwner::Flock(1));
                }),
            ),
            (
                "locks",
                harm(|m| {
                    lock(m, 0, 9, false, LockOwner::File(0));
                    lock(m, 3, 5, false, LockOwner::File(0));
                }),
            ),
            ("connections", harm(|m| m.conns.push((1, 99)))),
            ("connections", harm(|m| m.queries.push((1, 99)))),
            (
                "connections",
                harm(|m| {
                    let s = m.socks.insert(Sock::new(2, 1, (0, 0, 0), 0));
                    m.conns.push((1, s));
                }),
            ),
            ("terminals", harm(|m| m.host_ttys.push((1, 99)))),
            ("terminals", harm(|m| first(m).tty = Some(99))),
            (
                "terminals",
                harm(|m| {
                    let t = m.ttys.insert(Tty { lines: vec![3, usize::MAX].into(), ..Tty::new() });
                    open(m, FileKind::Ptm(t));
                    m.ttys.get_mut(t).unwrap().masters = 1;
                }),
            ),
            ("files are held", harm(|m| m.files.get_mut(1).unwrap().ino = 7)),
            (
                "files are held",
                harm(|m| {
                    let e = first(m).exe;
                    m.fs.decref(e);
                }),
            ),
        ];
        let sound = with(|m| traced(m, |_, _| 0, 0));
        assert!(sound, "refused before it is damaged");
        for (i, (rule, f)) in all.into_iter().enumerate() {
            let mut said = None;
            let taken = with(|m| {
                traced(m, |_, _| 0, 0);
                f(m);
                said = crate::tables::fault(m);
            });
            assert!(said.is_some_and(|s| s.starts_with(rule)), "example {i}, {rule}: {said:?}");
            assert!(!taken, "example {i}, {rule}: accepted");
        }
        // What looks like it and is right.
        assert!(with(|m| {
            traced(m, |_, _| 0, 0);
            let t = in_futex(m);
            m.futexes.push(futex(t));
            let one = epoll(m, &[0, 1]);
            epoll(m, &[one]);
            m.seals = vec![(4, 1), (9, 0)].into();
            lock(m, 0, 9, false, LockOwner::File(0));
            lock(m, 3, 20, false, LockOwner::File(1));
            lock(m, 20, 30, true, LockOwner::File(0));
            lock(m, 0, 30, true, LockOwner::Flock(0));
            m.two_with_key(0);
            let t = m.tasks.iter().nth(1).unwrap().0;
            asleep(m, t, call::READ, 0, &[Chan::PipeR(0), Chan::PipeR(0)]);
        }));
        assert!(with(|m| _ = memfd(m, true)), "a memfd with the mark of its own descriptor");
    }
    /// Calls as amd64 numbers them.
    mod call {
        pub const READ: u64 = 0;
        pub const WRITE: u64 = 1;
        pub const POLL: u64 = 7;
        pub const NANOSLEEP: u64 = 35;
        pub const GETPID: u64 = 39;
        pub const CONNECT: u64 = 42;
        pub const ACCEPT: u64 = 43;
        pub const SENDTO: u64 = 44;
        pub const CLONE: u64 = 56;
        pub const WAIT4: u64 = 61;
        pub const SEMOP: u64 = 65;
        pub const MSGSND: u64 = 69;
        pub const MSGRCV: u64 = 70;
        pub const FLOCK: u64 = 73;
        pub const SIGTIMEDWAIT: u64 = 128;
        pub const FUTEX: u64 = 202;
        pub const MQ_SEND: u64 = 242;
        pub const MQ_RECEIVE: u64 = 243;
        pub const OPENAT: u64 = 257;
        pub const SPLICE: u64 = 275;
    }
    /// The thread `t` waits in the call `nr` with `arg` first, for `chans`. Its call holds file 0, both ends of pipe 0.
    fn asleep(m: &mut Machine, t: u32, nr: u64, arg: u64, chans: &[Chan]) {
        m.runq.retain(|x| *x != t);
        m.files.get_mut(0).unwrap().refs += 1;
        let x = m.tasks.get_mut(t).unwrap();
        (x.run, x.in_sys, x.held) = (Run::Blocked, true, vec![(3, 0)]);
        (x.regs.x[17], x.regs.x[10]) = (nr, arg);
        m.waiters.extend(chans.iter().map(|&c| (c, t)));
    }
    /// Who is woken is who the list names: an entry of a thread that waits for something else leaves the one that waits for this
    /// asleep for ever (issue 282). Here one thread waits, in a call and for what the example says, and the other runs.
    #[test]
    fn a_wait_that_its_thread_does_not_have_is_refused() {
        use Chan::*;
        /// Is a machine taken in which the first thread, `t`, waits like this, after `f`?
        fn taken(nr: u64, arg: u64, chans: &[Chan], f: impl FnOnce(&mut Machine, u32)) -> bool {
            with(|m| {
                traced(m, |_, _| 0, 0);
                // Each kind once, as number 0; a second pipe and a second queue, which the call does not wait for.
                m.pipes.insert(crate::pipe::Pipe::open(1));
                [0, 1].iter().for_each(|_| msgq(m, |_| ()));
                let sems = vec![(0, 0); 2];
                m.sems.insert(crate::sysv::SemSet { perm: Default::default(), sems, otime: 0, ctime: 0, waits: vec![] });
                let t = m.tasks.iter().next().unwrap().0;
                asleep(m, t, nr, arg, chans);
                f(m, t);
            })
        }
        /// The call holds a socket, number 0, instead.
        fn sock(m: &mut Machine, t: u32) {
            let s = m.socks.insert(Sock::new(1, 1, (0, 0, 0), 0));
            let f = m.new_file(FileKind::Sock(s), 0, 0).unwrap();
            m.tasks.get_mut(t).unwrap().held = vec![(3, f)];
        }
        fn nothing(_: &mut Machine, _: u32) {}
        fn on_list(m: &mut Machine, v: Vec<(u32, u32, bool)>) {
            m.sems.get_mut(0).unwrap().waits = v;
        }
        fn futex(m: &mut Machine, tid: u32) {
            m.futexes.push(FutexWait { key: FutexKey { shared: false, space: 0, off: 64 }, tid, mask: 1, pi: 0 });
        }
        let mut pids = vec![];
        with(|m| {
            traced(m, |_, _| 0, 0);
            pids = m.procs.keys();
        });
        let (me, other) = (pids[0], pids[1]);
        let child = |of: u32| move |m: &mut Machine, t: u32| m.tasks.get_mut(t).unwrap().vfork = of;
        let good = [
            ("read of a pipe", taken(call::READ, 3, &[PipeR(0)], nothing)),
            ("write to a pipe", taken(call::WRITE, 3, &[PipeW(0)], nothing)),
            ("splice", taken(call::SPLICE, 3, &[PipeR(0)], nothing)),
            ("poll of much", taken(call::POLL, 0, &[PipeR(1), PipeW(0), Exit(other), Signal(me), MqR(0)], nothing)),
            ("poll of a file that is gone", taken(call::POLL, 0, &[PipeR(77)], nothing)),
            ("poll of nothing", taken(call::POLL, 0, &[], nothing)),
            ("nanosleep", taken(call::NANOSLEEP, 0, &[], nothing)),
            ("accept", taken(call::ACCEPT, 3, &[SockR(0)], sock)),
            ("sendto, for the queue of another", taken(call::SENDTO, 3, &[SockQ(0)], sock)),
            ("connect, for the listener", taken(call::CONNECT, 3, &[SockW(0)], sock)),
            ("open of a FIFO", taken(call::OPENAT, 0, &[Fifo(7)], nothing)),
            ("wait4", taken(call::WAIT4, 0, &[Child(me)], nothing)),
            ("flock", taken(call::FLOCK, 3, &[Lock], nothing)),
            ("sigtimedwait", taken(call::SIGTIMEDWAIT, 0, &[Signal(me)], nothing)),
            ("msgrcv", taken(call::MSGRCV, 1, &[MsgR(1)], nothing)),
            ("msgsnd", taken(call::MSGSND, 1, &[MsgW(1)], nothing)),
            ("semop", taken(call::SEMOP, 0, &[Sem(0)], |m, t| on_list(m, vec![(other, 0, true), (t, 1, false)]))),
            ("futex", taken(call::FUTEX, 64, &[], futex)),
            ("vfork", taken(call::CLONE, 0x4111, &[Vfork(other)], child(other))),
        ];
        let refused: Vec<&str> = good.iter().filter(|a| !a.1).map(|a| a.0).collect();
        assert!(refused.is_empty(), "refused: {refused:#?}");
        let bad = [
            ("a wait for a message in read", taken(call::READ, 3, &[MsgR(0)], nothing)),
            ("a wait for a pipe in msgrcv", taken(call::MSGRCV, 0, &[PipeR(0)], nothing)),
            ("a wait for a pipe in nanosleep", taken(call::NANOSLEEP, 0, &[PipeR(0)], nothing)),
            ("a wait for a pipe in futex", taken(call::FUTEX, 64, &[PipeR(0)], futex)),
            ("a wait for a pipe in a call that never waits", taken(call::GETPID, 0, &[PipeR(0)], nothing)),
            ("a wait for a message in poll", taken(call::POLL, 0, &[MsgR(0)], nothing)),
            ("a wait for room in msgrcv", taken(call::MSGRCV, 0, &[MsgW(0)], nothing)),
            ("a wait for a message in msgsnd", taken(call::MSGSND, 0, &[MsgR(0)], nothing)),
            ("a wait for data in write", taken(call::WRITE, 3, &[PipeR(0)], nothing)),
            ("a second wait, of another call", taken(call::READ, 3, &[PipeR(0), Lock], nothing)),
            ("a receive in a send to a queue", taken(call::MQ_SEND, 3, &[MqRecv(0)], nothing)),
            // The same call, for something else.
            ("a wait for another queue", taken(call::MSGRCV, 0, &[MsgR(1)], nothing)),
            ("a wait for a queue that is not there", taken(call::MSGRCV, 5, &[MsgR(5)], nothing)),
            ("a wait for another pipe", taken(call::READ, 3, &[PipeR(1)], nothing)),
            ("a wait for a queue that the call does not hold", taken(call::MQ_RECEIVE, 3, &[MqRecv(0)], nothing)),
            ("a wait for a FIFO in read", taken(call::READ, 3, &[Fifo(0)], nothing)),
            ("a wait for a socket that is not there", taken(call::SENDTO, 3, &[SockQ(9)], sock)),
            ("a wait for another's children", taken(call::WAIT4, 0, &[Child(other)], nothing)),
            ("a wait for another's signals", taken(call::SIGTIMEDWAIT, 0, &[Signal(other)], nothing)),
            ("a poll for another's signals", taken(call::POLL, 0, &[Signal(other)], nothing)),
            ("a wait for another vfork child", taken(call::CLONE, 0x4111, &[Vfork(me)], child(other))),
            // Nothing would ever wake them: the entry that was theirs names somebody else, or is gone.
            ("read without a wait", taken(call::READ, 3, &[], nothing)),
            ("msgrcv without a wait", taken(call::MSGRCV, 0, &[], nothing)),
            ("futex without a place", taken(call::FUTEX, 64, &[], nothing)),
            (
                "a wait outside of any call",
                taken(call::NANOSLEEP, 0, &[], |m, t| {
                    let x = m.tasks.get_mut(t).unwrap();
                    (x.in_sys, x.held) = (false, vec![]);
                }),
            ),
            // semctl counts who waits by this list.
            ("semop that is not on the list of its set", taken(call::SEMOP, 0, &[Sem(0)], nothing)),
            ("semop twice on the list", taken(call::SEMOP, 0, &[Sem(0)], |m, t| on_list(m, vec![(t, 0, true), (t, 1, false)]))),
            ("a wait for a semaphore past the end", taken(call::SEMOP, 0, &[Sem(0)], |m, t| on_list(m, vec![(t, 2, false)]))),
            // It is deaf to signals, and its next clone would make nobody and wait for this one.
            ("a vfork child of a thread in read", taken(call::READ, 3, &[PipeR(0)], child(other))),
            ("a vfork child of a thread that runs", taken(call::READ, 3, &[PipeR(0)], |m, _| child(7)(m, other))),
        ];
        let accepted: Vec<&str> = bad.iter().filter(|a| a.1).map(|a| a.0).collect();
        assert!(accepted.is_empty(), "accepted: {accepted:#?}");
    }
    /// A name longer than a device's would be copied past the end of an `ifreq`; the rest no kernel can have made either.
    #[test]
    fn addresses_that_no_kernel_gave_are_refused() {
        use crate::nspace::NetNs;
        let sane = |net: u32, addrs: &[(&str, [u8; 4])]| {
            let addrs: Vec<_> = addrs.iter().map(|a| (a.0.as_bytes().into(), a.1)).collect();
            NetNs { user: 0, serial: 1, up: true, given: !addrs.is_empty(), addrs }.sane(net)
        };
        let good: (&str, [u8; 4]) = ("lo:0123456789ab", [8, 7, 6, 5]);
        assert!(sane(1, &[good, ("lo", [127, 0, 0, 1])]) && sane(0, &[]));
        assert!(!sane(0, &[good]), "the first network's are fixed");
        for bad in ["lo:0123456789abc", "eth0", "lo0", "lo:\0"] {
            assert!(!sane(1, &[(bad, [8, 7, 6, 5])]), "{bad:?}");
        }
        for bad in [[0, 1, 2, 3], [0; 4], [224, 0, 0, 1], [255; 4]] {
            assert!(!sane(1, &[("lo:0", bad)]), "{bad:?}");
        }
        assert!(!sane(1, &[good, ("lo:1", good.1)]), "one address twice");
        let many: Vec<(String, [u8; 4])> = (0..65).map(|i| (format!("lo:{i}"), [8, 0, 0, i])).collect();
        let many: Vec<(&str, [u8; 4])> = many.iter().map(|a| (a.0.as_str(), a.1)).collect();
        assert!(sane(1, &many[..64]) && !sane(1, &many));
    }
    /// And the whole machine is asked, when it is read.
    #[test]
    fn a_stored_machine_with_such_an_address_is_refused() {
        let lo = |a| move |m: &mut Machine| m.nets.get_mut(0).unwrap().addrs.push((b"lo:0".as_slice().into(), a));
        assert!(!with(lo([8, 7, 6, 5])));
    }
    #[test]
    fn another_layout_is_refused() {
        assert_ne!(super::layout("tasks,procs,"), super::layout("tasks,cookie,procs,"));
        assert_eq!(super::MAGIC & 0xffff_ffff_ffff, 0x6d6f_7465_0032);
        assert!(super::NAMES.starts_with("proc_ino,") && super::NAMES.ends_with("ep_serial,"));
    }
}
