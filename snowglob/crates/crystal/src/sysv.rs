//! System V semaphores and message queues. Shared memory is in `memsys`.
use crate::guest::Memory;
use crate::guest::Reach;
use snowglob_fs::{cap, Cred, Errno};

use crate::codec;
use crate::kern::{Machine, Res, K};
use crate::nspace::{gid_seen, uid_seen};
use crate::state::*;
use crate::time::Limit;
use crate::util::Table;
use std::collections::VecDeque;

/// Limits per machine: sets and queues, semaphores in all sets together, bytes per queue.
const OBJECTS: usize = 4096;
const SEMS: usize = 65536;
pub(crate) const MSG_BYTES: usize = 16384;
pub(crate) const MSG_MAX: u64 = 8192;
const MESSAGES: usize = 1 << 16;
pub(crate) const SEM_MAX: i32 = 32767;

const CREAT: u32 = 0o1000;
const EXCL: u32 = 0o2000;
const NOWAIT: u64 = 0o4000;
const ENOMSG: Errno = Errno(42);
const EIDRM: Errno = Errno(43);
const UNDO: i16 = 0x1000;

#[derive(Clone, Default)]
pub struct Perm {
    /// IPC namespace.
    pub ns: u32,
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u32,
    pub seq: u32,
}
codec!(struct Perm { ns, key, uid, gid, cuid, cgid, mode, seq });

#[derive(Clone)]
pub struct SemSet {
    pub perm: Perm,
    /// (value, last process to operate on it)
    pub sems: Vec<(i32, u32)>,
    pub otime: u64,
    pub ctime: u64,
    /// (thread, semaphore, waits for zero); entries of threads that no longer wait are stale.
    pub waits: Vec<(u32, u32, bool)>,
}
codec!(struct SemSet { perm, sems, otime, ctime, waits });

#[derive(Clone)]
pub struct MsgQ {
    pub perm: Perm,
    pub msgs: VecDeque<(i64, Vec<u8>)>,
    pub bytes: usize,
    pub max: usize,
    /// Times of the last send, receive and change, in seconds.
    pub times: (u64, u64, u64),
    pub pids: (u32, u32),
}
codec!(struct MsgQ { perm, msgs, bytes, max, times, pids } if msgq_ok);
/// What it holds is what its messages hold, for its weight is added up as soon as it is read; and its room is what msgctl can give.
/// It can be less than what the queue holds, for msgctl may lower it later, but what it holds had room once. Each message is one
/// that msgsnd takes.
fn msgq_ok(q: &MsgQ) -> bool {
    q.bytes == q.msgs.iter().map(|m| m.1.len()).sum::<usize>()
        && q.bytes <= MSG_BYTES
        && (1..=MSG_BYTES).contains(&q.max)
        && q.msgs.iter().all(|m| m.0 >= 1 && m.1.len() as u64 <= MSG_MAX)
}

pub(crate) trait Obj: 'static {
    fn perm(&self) -> &Perm;
}
impl Obj for SemSet {
    fn perm(&self) -> &Perm {
        &self.perm
    }
}
impl Obj for MsgQ {
    fn perm(&self) -> &Perm {
        &self.perm
    }
}

impl Perm {
    fn new(key: i32, mode: u32, c: &Who, seq: u32) -> Perm {
        Perm { ns: c.ns, key, uid: c.c.uid, gid: c.c.gid, cuid: c.c.uid, cgid: c.c.gid, mode: mode & 0o777, seq }
    }
    /// `want` is 4 to read and 2 to change.
    fn check(&self, c: &Who, want: u32) -> Result<(), Errno> {
        let shift = if c.c.uid == self.uid || c.c.uid == self.cuid {
            6
        } else if c.c.in_group(self.gid) || c.c.in_group(self.cgid) {
            3
        } else {
            0
        };
        if c.any || self.mode >> shift & want == want {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }
    fn owner(&self, c: &Who) -> Result<(), Errno> {
        if c.admin || c.c.uid == self.uid || c.c.uid == self.cuid {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }
    fn id(&self, i: u32) -> u64 {
        ((self.seq & 0x7fff) << 16 | i) as u64
    }
    /// struct ipc64_perm, 48 bytes.
    fn write(&self, b: &mut [u8], c: &Who) {
        let (u, g) = (|u| uid_seen(&c.c, u), |g| gid_seen(&c.c, g));
        let f = [self.key as u32, u(self.uid), g(self.gid), u(self.cuid), g(self.cgid), self.mode, self.seq & 0xffff];
        for (i, v) in f.into_iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// Who asks: its credentials, IPC namespace, and whether it may do everything there.
pub struct Who {
    pub c: Cred,
    pub ns: u32,
    pub any: bool,
    pub admin: bool,
}

/// The object an id names, unless it has been removed since.
fn find<T: Obj + Clone>(t: &Table<T>, id: u64, ns: u32) -> Result<(u32, &T), Errno> {
    find_any(t, id).and_then(|o| if o.1.perm().ns == ns { Ok(o) } else { Err(Errno::EINVAL) })
}
fn find_any<T: Obj + Clone>(t: &Table<T>, id: u64) -> Result<(u32, &T), Errno> {
    let i = id as u32 & 0xffff;
    let o = t.get(i).filter(|o| o.perm().id(i) == id as u32 as u64).ok_or(Errno::EINVAL)?;
    Ok((i, o))
}
/// Whether `id` names the object in place `i`.
pub(crate) fn names<T: Obj + Clone>(t: &Table<T>, id: u64, i: u32) -> bool {
    find_any(t, id).is_ok_and(|o| o.0 == i)
}
/// `Ok(Some)` for an existing object, `Ok(None)` when one should be made.
fn lookup<'a, T: Obj + Clone>(t: &'a Table<T>, key: i32, fl: u32, c: &Who) -> Result<Option<(u64, &'a T)>, Errno> {
    if key != 0 {
        if let Some((i, o)) = t.iter().find(|(_, o)| o.perm().key == key && o.perm().ns == c.ns) {
            if fl & (CREAT | EXCL) == CREAT | EXCL {
                return Err(Errno::EEXIST);
            }
            o.perm().check(c, (fl | fl >> 3 | fl >> 6) & 6)?;
            return Ok(Some((o.perm().id(i), o)));
        }
        if fl & CREAT == 0 {
            return Err(Errno::ENOENT);
        }
    }
    if t.len() >= OBJECTS {
        Err(Errno::ENOSPC)
    } else {
        Ok(None)
    }
}

impl K<'_> {
    pub fn ipc(&self) -> u32 {
        self.proc().ns.ipc
    }
    pub fn who(&self) -> Who {
        let ns = self.ipc();
        let user = self.m.ipcs.get(ns).map_or(0, |n| n.user);
        Who { c: self.creds().cred().clone(), ns, any: self.capable_in(user, cap::IPC_OWNER), admin: self.capable_in(user, cap::SYS_ADMIN) }
    }
    fn secs(&self) -> u64 {
        self.wall() / 1_000_000_000
    }
    fn next_seq(&mut self) -> u32 {
        self.m.next_shm = self.m.next_shm.wrapping_add(1);
        self.m.next_shm
    }
    /// An id that vanished while the call was waiting.
    fn gone(&self, e: Errno) -> Errno {
        if self.resumed {
            EIDRM
        } else {
            e
        }
    }

    // ---- semaphores ----
    pub fn sys_semget(&mut self, key: u64, n: u64, fl: u64) -> Res {
        let (c, n) = (self.who(), n as i32);
        if !(0..=32000).contains(&n) {
            return Err(Errno::EINVAL);
        }
        if let Some((id, s)) = lookup(&self.m.sems, key as i32, fl as u32, &c)? {
            return if n as usize > s.sems.len() { Err(Errno::EINVAL) } else { Ok(id) };
        }
        if n == 0 {
            return Err(Errno::EINVAL);
        }
        if self.m.sems.iter().map(|s| s.1.sems.len()).sum::<usize>() + n as usize > SEMS {
            return Err(Errno::ENOSPC);
        }
        let perm = Perm::new(key as i32, fl as u32, &c, self.next_seq());
        let s = SemSet { sems: vec![(0, 0); n as usize], otime: 0, ctime: self.secs(), waits: vec![], perm: perm.clone() };
        Ok(perm.id(self.m.sems.insert(s)))
    }
    pub fn sys_semop(&mut self, id: u64, ops: u64, n: u64, ts: u64) -> Res {
        self.timeout(|k| k.rel_timeout(Limit::Timespec(ts)))?;
        let (i, s) = find(&self.m.sems, id, self.ipc()).map_err(|e| self.gone(e))?;
        match n {
            0 => return Err(Errno::EINVAL),
            1..=500 => {}
            _ => return Err(Errno::E2BIG),
        }
        let (perm, len) = (s.perm.clone(), s.sems.len());
        let mut b = vec![0u8; n as usize * 6];
        self.get(ops, &mut b)?;
        let ops: Vec<(usize, i32, i16)> = b
            .as_chunks::<6>()
            .0
            .iter()
            .map(|o| (u16::from_le_bytes([o[0], o[1]]) as usize, i16::from_le_bytes([o[2], o[3]]) as i32, i16::from_le_bytes([o[4], o[5]])))
            .collect();
        if ops.iter().any(|o| o.0 >= len) {
            return Err(Errno::EFBIG);
        }
        perm.check(&self.who(), if ops.iter().any(|o| o.1 != 0) { 2 } else { 4 })?;
        let (tid, pid, now, late) = (self.m.cur, self.pid(), self.secs(), self.timed_out());
        // What has to be given back at the end is memory of the machine, and there may be none left for it.
        let undo = &self.proc().sem_undo;
        let more = ops
            .iter()
            .filter(|o| o.2 & UNDO != 0 && o.1 != 0 && undo.binary_search_by_key(&(id as u32, o.0 as u32), |u| (u.0, u.1)).is_err())
            .count();
        let held = crate::kern::undo_bytes(undo.len());
        self.m.room_for(crate::kern::undo_bytes(undo.len().saturating_add(more)).saturating_sub(held))?;
        let set = self.m.sems.get_mut(i).ok_or(Errno::EINVAL)?;
        set.waits.retain(|w| w.0 != tid);
        // All or nothing.
        let mut new = Vec::with_capacity(ops.len());
        let mut stuck = None;
        for &(k, d, fl) in &ops {
            let v = new.iter().rev().find(|x: &&(usize, i32)| x.0 == k).map_or(set.sems[k].0, |x| x.1);
            if (d == 0 && v != 0) || v + d < 0 {
                stuck = Some((k, d == 0, fl));
                break;
            }
            if v + d > SEM_MAX {
                return Err(Errno::ERANGE);
            }
            new.push((k, v + d));
        }
        if let Some((k, zero, fl)) = stuck {
            if fl as u64 & NOWAIT != 0 || late {
                return Err(Errno::EAGAIN);
            }
            set.waits.push((tid, k as u32, zero));
            return Err(self.block_on(Chan::Sem(i)));
        }
        for ((k, v), op) in new.into_iter().zip(&ops) {
            set.sems[k] = (v, if op.1 != 0 { pid } else { set.sems[k].1 });
        }
        set.otime = now;
        for (k, d, _) in ops.iter().filter(|o| o.2 & UNDO != 0 && o.1 != 0) {
            let u = &mut self.proc_mut().sem_undo;
            // In order of set and semaphore: there can be one for each semaphore in the machine.
            match u.binary_search_by_key(&(id as u32, *k as u32), |u| (u.0, u.1)) {
                Ok(at) => u[at].2 = (u[at].2 - d).clamp(-SEM_MAX, SEM_MAX),
                Err(at) => u.insert(at, (id as u32, *k as u32, -d)),
            }
        }
        if ops.iter().any(|o| o.1 != 0) {
            self.m.wake(Chan::Sem(i));
        }
        Ok(0)
    }
    pub fn sys_semctl(&mut self, id: u64, num: u64, cmd: u64, arg: u64) -> Res {
        let (c, now, pid) = (self.who(), self.secs(), self.pid());
        let cmd = cmd & !0x100;
        if matches!(cmd, 3 | 19) {
            let mut b = [0u8; 40];
            let mine = || self.m.sems.iter().filter(|s| s.1.perm.ns == c.ns);
            let used: usize = mine().map(|s| s.1.sems.len()).sum();
            let (sets, last) = (mine().count(), mine().last().map_or(0, |s| s.0));
            let info = [SEMS, OBJECTS, SEMS, SEMS, 32000, 500, 500, sets, SEM_MAX as usize, used];
            for (i, v) in info.into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes());
            }
            self.put(arg, &b)?;
            return Ok(last as u64);
        }
        let (i, s) = if matches!(cmd, 18 | 20) {
            (id as u32, self.m.sems.get(id as u32).filter(|s| s.perm.ns == c.ns).ok_or(Errno::EINVAL)?)
        } else {
            find(&self.m.sems, id, c.ns)?
        };
        let n = num as u32 as usize;
        let one = || s.sems.get(n).copied().ok_or(Errno::EINVAL);
        let waiting = |zero: bool| {
            let on = |t: u32| self.m.waiters.iter().any(|w| (w.0, w.1) == (Chan::Sem(i), t));
            one().map(|_| s.waits.iter().filter(|w| w.1 as usize == n && w.2 == zero && on(w.0)).count() as u64)
        };
        match cmd {
            0 | 1 => {
                s.perm.owner(&c)?;
                if cmd == 0 {
                    self.m.sems.remove(i);
                    self.m.wake(Chan::Sem(i));
                } else {
                    let w = self.ipc_set(arg, crate::arch::SEMID.0)?;
                    if let Some(s) = self.m.sems.get_mut(i) {
                        (s.perm.uid, s.perm.gid, s.perm.mode, s.ctime) = (w.0, w.1, w.2, now);
                    }
                }
                Ok(0)
            }
            2 | 18 | 20 => {
                if cmd != 20 {
                    s.perm.check(&c, 4)?;
                }
                let (len, at) = crate::arch::SEMID;
                let mut b = vec![0u8; len];
                s.perm.write(&mut b, &c);
                for (o, v) in at.into_iter().zip([s.otime, s.ctime, s.sems.len() as u64]) {
                    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
                }
                let r = if cmd == 2 { 0 } else { s.perm.id(i) };
                self.put(arg, &b)?;
                Ok(r)
            }
            11..=15 => {
                s.perm.check(&c, 4)?;
                match cmd {
                    11 => Ok(self.vp(one()?.1) as u64),
                    12 => Ok(one()?.0 as u64),
                    14 => waiting(false),
                    15 => waiting(true),
                    _ => {
                        let b: Vec<u8> = s.sems.iter().flat_map(|v| (v.0 as u16).to_le_bytes()).collect();
                        self.put(arg, &b)?;
                        Ok(0)
                    }
                }
            }
            16 | 17 => {
                s.perm.check(&c, 2)?;
                let len = s.sems.len();
                let vals = if cmd == 16 {
                    one()?;
                    vec![(n, arg as i32)]
                } else {
                    let mut b = vec![0u8; len * 2];
                    self.get(arg, &mut b)?;
                    b.as_chunks::<2>().0.iter().map(|v| u16::from_le_bytes([v[0], v[1]]) as i32).enumerate().collect()
                };
                if vals.iter().any(|v| !(0..=SEM_MAX).contains(&v.1)) {
                    return Err(Errno::ERANGE);
                }
                // Setting a value cancels everybody's undo for it.
                let old: Vec<u32> = self.m.procs.iter().filter(|p| p.1.sem_undo.iter().any(|u| u.0 == id as u32)).map(|p| p.0).collect();
                for p in old {
                    if let Some(p) = self.m.procs.get_mut(p) {
                        p.sem_undo.retain(|u| u.0 != id as u32 || !(cmd == 17 || u.1 as usize == n));
                    }
                }
                if let Some(s) = self.m.sems.get_mut(i) {
                    vals.into_iter().for_each(|(k, v)| s.sems[k] = (v, pid));
                    s.ctime = now;
                }
                self.m.wake(Chan::Sem(i));
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }
    /// uid, gid and mode for IPC_SET, from a structure of `size` bytes. All of it has to be there.
    pub fn ipc_set(&mut self, at: u64, size: usize) -> Result<(u32, u32, u32), Errno> {
        let mut b = [0u8; 120];
        self.get(at, &mut b[..size.min(120)])?;
        let w = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        Ok((self.ruid(w(4))?, self.rgid(w(8))?, w(20) & 0o777))
    }

    // ---- message queues ----
    pub fn sys_msgget(&mut self, key: u64, fl: u64) -> Res {
        let c = self.who();
        if let Some((id, _)) = lookup(&self.m.msgqs, key as i32, fl as u32, &c)? {
            return Ok(id);
        }
        let perm = Perm::new(key as i32, fl as u32, &c, self.next_seq());
        let max = MSG_BYTES.min(self.m.buf_cap());
        let q = MsgQ { perm: perm.clone(), msgs: VecDeque::new(), bytes: 0, max, times: (0, 0, self.secs()), pids: (0, 0) };
        Ok(perm.id(self.m.msgqs.insert(q)))
    }
    pub fn sys_msgsnd(&mut self, id: u64, at: u64, len: u64, fl: u64) -> Res {
        if len > MSG_MAX {
            return Err(Errno::EINVAL);
        }
        let ty = self.get_u64(at)? as i64;
        if ty < 1 {
            return Err(Errno::EINVAL);
        }
        let (i, q) = find(&self.m.msgqs, id, self.ipc()).map_err(|e| self.gone(e))?;
        q.perm.check(&self.who(), 2)?;
        // Empty messages take memory too, so their number is limited over all queues. Counting them
        // is worth it only for long ones.
        let q_bytes = q.bytes;
        let many = || self.m.msgqs.iter().map(|q| q.1.msgs.len()).sum::<usize>() >= MESSAGES;
        if q.bytes + len as usize > q.max || (q.msgs.len() >= 16 && many()) {
            return Err(if fl & NOWAIT != 0 { Errno::EAGAIN } else { self.block_on(Chan::MsgW(i)) });
        }
        self.m.weigh();
        if !self.m.message_fits(len as usize, q_bytes) {
            return Err(Errno::ENOMEM);
        }
        let mut b = vec![0u8; len as usize];
        self.get(at.wrapping_add(8), &mut b)?;
        let (now, pid) = (self.secs(), self.pid());
        let q = self.m.msgqs.get_mut(i).ok_or(Errno::EINVAL)?;
        q.bytes += b.len();
        q.msgs.push_back((ty, b));
        (q.times.0, q.pids.0) = (now, pid);
        self.m.wake(Chan::MsgR(i));
        Ok(0)
    }
    pub fn sys_msgrcv(&mut self, id: u64, at: u64, len: u64, ty: u64, fl: u64) -> Res {
        const NOERROR: u64 = 0o10000;
        const EXCEPT: u64 = 0o20000;
        const COPY: u64 = 0o40000;
        let ty = ty as i64;
        if len > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        if fl & COPY != 0 {
            return Err(Errno::ENOSYS);
        }
        let (i, q) = find(&self.m.msgqs, id, self.ipc()).map_err(|e| self.gone(e))?;
        q.perm.check(&self.who(), 4)?;
        let hit = match ty {
            0 => (!q.msgs.is_empty()).then_some(0),
            1.. => q.msgs.iter().position(|m| (m.0 == ty) != (fl & EXCEPT != 0)),
            _ => {
                let low = q.msgs.iter().map(|m| m.0).min().filter(|&t| t as u64 <= ty.unsigned_abs());
                low.and_then(|t| q.msgs.iter().position(|m| m.0 == t))
            }
        };
        let Some(k) = hit else {
            return Err(if fl & NOWAIT != 0 { ENOMSG } else { self.block_on(Chan::MsgR(i)) });
        };
        let (ty, data) = q.msgs[k].clone();
        if data.len() as u64 > len && fl & NOERROR == 0 {
            return Err(Errno::E2BIG);
        }
        let n = data.len().min(len as usize);
        self.put_u64(at, ty as u64)?;
        self.put(at.wrapping_add(8), &data[..n])?;
        let (now, pid) = (self.secs(), self.pid());
        let q = self.m.msgqs.get_mut(i).ok_or(Errno::EINVAL)?;
        q.msgs.remove(k);
        q.bytes = q.bytes.saturating_sub(data.len());
        (q.times.1, q.pids.1) = (now, pid);
        self.m.wake(Chan::MsgW(i));
        Ok(n as u64)
    }
    pub fn sys_msgctl(&mut self, id: u64, cmd: u64, arg: u64) -> Res {
        let (c, now) = (self.who(), self.secs());
        let cmd = cmd & !0x100;
        if matches!(cmd, 3 | 12) {
            let mut b = [0u8; 32];
            for (i, v) in [0, 0, MSG_MAX as u32, MSG_BYTES as u32, OBJECTS as u32, 16, 0].into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
            self.put(arg, &b)?;
            return Ok(self.m.msgqs.iter().filter(|q| q.1.perm.ns == c.ns).last().map_or(0, |q| q.0) as u64);
        }
        let (i, q) = if matches!(cmd, 11 | 13) {
            (id as u32, self.m.msgqs.get(id as u32).filter(|q| q.perm.ns == c.ns).ok_or(Errno::EINVAL)?)
        } else {
            find(&self.m.msgqs, id, c.ns)?
        };
        match cmd {
            0 => {
                q.perm.owner(&c)?;
                self.m.msgqs.remove(i);
                self.m.wake(Chan::MsgR(i));
                self.m.wake(Chan::MsgW(i));
                Ok(0)
            }
            1 => {
                q.perm.owner(&c)?;
                let w = self.ipc_set(arg, 120)?;
                let max = self.get_u64(arg.wrapping_add(88))?;
                if max == 0 || max > MSG_BYTES as u64 {
                    return Err(Errno::EPERM);
                }
                if let Some(q) = self.m.msgqs.get_mut(i) {
                    (q.perm.uid, q.perm.gid, q.perm.mode, q.times.2, q.max) = (w.0, w.1, w.2, now, max as usize);
                }
                self.m.wake(Chan::MsgW(i));
                Ok(0)
            }
            2 | 11 | 13 => {
                if cmd != 13 {
                    q.perm.check(&c, 4)?;
                }
                let mut b = [0u8; 120];
                q.perm.write(&mut b, &c);
                let f = [q.times.0, q.times.1, q.times.2, q.bytes as u64, q.msgs.len() as u64, q.max as u64];
                for (k, v) in f.into_iter().enumerate() {
                    b[48 + k * 8..56 + k * 8].copy_from_slice(&v.to_le_bytes());
                }
                b[96..100].copy_from_slice(&self.vp(q.pids.0).to_le_bytes());
                b[100..104].copy_from_slice(&self.vp(q.pids.1).to_le_bytes());
                let r = if cmd == 2 { 0 } else { q.perm.id(i) };
                self.put(arg, &b)?;
                Ok(r)
            }
            _ => Err(Errno::EINVAL),
        }
    }
}

impl Machine {
    #[cfg(test)]
    pub(crate) fn two_with_key(&mut self, key: i32) {
        for seq in 0..2 {
            let perm = Perm { key, seq, ..Default::default() };
            self.sems.insert(SemSet { sems: vec![(0, 0)], otime: 0, ctime: 0, waits: vec![], perm });
        }
    }
    /// No two objects of a kind have one key in a namespace, which there is.
    pub(crate) fn keys_ok(&self) -> bool {
        let one = |v: Vec<(u32, i32)>| {
            let mut seen = std::collections::BTreeSet::new();
            v.into_iter().all(|(ns, key)| self.ipcs.get(ns).is_some() && (key == 0 || seen.insert((ns, key))))
        };
        let names = {
            let mut seen = std::collections::BTreeSet::new();
            self.posix_msgqs
                .iter()
                .filter(|(_, q)| !q.unlinked)
                .all(|(_, q)| self.ipcs.get(q.ns).is_some() && seen.insert((q.ns, q.name.clone())))
        };
        one(self.sems.iter().map(|s| (s.1.perm.ns, s.1.perm.key)).collect())
            && one(self.msgqs.iter().map(|q| (q.1.perm.ns, q.1.perm.key)).collect())
            && one(self.shms.iter().filter(|s| !s.1.dead).map(|s| (s.1.ns, s.1.key)).collect())
            && names
    }
    /// Remove all objects of an IPC namespace that nobody is in any more.
    pub fn drop_ipc(&mut self, ns: u32) {
        for i in self.sems.iter().filter(|s| s.1.perm.ns == ns).map(|s| s.0).collect::<Vec<_>>() {
            self.sems.remove(i);
            self.wake(Chan::Sem(i));
        }
        for i in self.msgqs.iter().filter(|q| q.1.perm.ns == ns).map(|q| q.0).collect::<Vec<_>>() {
            self.msgqs.remove(i);
            self.wake(Chan::MsgR(i));
            self.wake(Chan::MsgW(i));
        }
        for i in self.posix_msgqs.iter().filter(|q| q.1.ns == ns).map(|q| q.0).collect::<Vec<_>>() {
            // Who still has a descriptor goes on using it; the name and the slot are what go.
            if let Some(q) = self.posix_msgqs.get_mut(i) {
                (q.unlinked, q.ns) = (true, u32::MAX);
                if q.refs == 0 {
                    self.mq_remove(i);
                }
            }
        }
        let shm: Vec<u32> = self.shms.iter().filter(|s| s.1.ns == ns).map(|s| s.0).collect();
        for &i in &shm {
            if let Some(s) = self.shms.get_mut(i) {
                (s.dead, s.key) = (true, 0);
            }
        }
        self.shm_detached(&shm);
    }
    /// Apply SEM_UNDO of a process that ended.
    pub fn undo_sems(&mut self, p: Vec<(u32, u32, i32)>) {
        for (id, n, d) in p {
            let Ok((i, _)) = find_any(&self.sems, id as u64) else { continue };
            if let Some(v) = self.sems.get_mut(i).and_then(|s| s.sems.get_mut(n as usize)) {
                v.0 = (v.0 + d).clamp(0, SEM_MAX);
            }
            self.wake(Chan::Sem(i));
        }
    }
    /// A robust futex: `Proc` died while holding the lock.
    const DIED: u32 = 0x4000_0000;
    /// Mark the robust mutexes a thread still holds. Bounded, as the list is the guest's.
    pub fn robust_exit(&mut self, mm: u32, tid: u32, head: u64) {
        let Some([first, off, pending]) = self.mm_read3(mm, head) else { return };
        let mut at = first;
        for _ in 0..2048 {
            // Bit 0 says priority inheritance; the kernel passes such a lock on itself.
            if at & !1 == head {
                break;
            }
            let next = self.mm_read3(mm, at & !1).map(|n| n[0]);
            if at != pending {
                self.robust_one(mm, tid, (at & !1).wrapping_add(off));
            }
            match next {
                Some(n) => at = n,
                None => break,
            }
        }
        if pending & !1 != 0 {
            self.robust_one(mm, tid, (pending & !1).wrapping_add(off));
        }
    }
    /// Give a priority inheritance lock to the first that waits for it. False if nobody does.
    pub fn pi_pass(&mut self, key: FutexKey, died: u32) -> bool {
        while let Some(i) = self.futexes.iter().position(|w| w.pi != 0 && w.key == key) {
            let w = self.futexes.remove(i);
            let more = self.futexes.iter().any(|x| x.pi != 0 && x.key == key);
            let Some((mm, ns)) = self.tasks.get(w.tid).and_then(|t| self.procs.get(t.pid)).map(|p| (p.mm, p.ns.pid)) else { continue };
            let seen = self.vpid(ns, w.tid);
            if self.mm_update(mm, w.pi, |_| Some(seen | died | if more { PI_WAITERS } else { 0 })).is_ok() {
                self.futex_done(w.tid, 0);
                return true;
            }
            self.futex_done(w.tid, -(Errno::EFAULT.0 as i64) as u64);
        }
        false
    }
    /// A thread ended: the locks of this kind that others wait for go to the next, marked.
    pub fn pi_exit(&mut self, tid: u32) {
        let mut seen: Vec<FutexKey> = Vec::new();
        for w in self.futexes.clone() {
            if w.pi == 0 || seen.contains(&w.key) {
                continue;
            }
            seen.push(w.key);
            let Some((mm, ns)) = self.tasks.get(w.tid).and_then(|t| self.procs.get(t.pid)).map(|p| (p.mm, p.ns.pid)) else { continue };
            let seen = self.vpid(ns, tid);
            let mut b = [0; 4];
            if seen != 0 && self.mm_read(mm, w.pi, &mut b).is_ok() && u32::from_le_bytes(b) & PI_TID == seen {
                self.pi_pass(w.key, PI_DIED);
            }
        }
    }
    fn mm_read3(&mut self, mm: u32, at: u64) -> Option<[u64; 3]> {
        let mut b = [0u8; 24];
        // Only the first word is needed for list entries, which may end at a page's end.
        self.mm_read(mm, at, &mut b[..8]).ok()?;
        let _ = self.mm_read(mm, at.wrapping_add(8), &mut b[8..]);
        Some(std::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap())))
    }
    fn robust_one(&mut self, mm: u32, tid: u32, at: u64) {
        if at & 3 != 0 {
            return;
        }
        let old = self.mm_update(mm, at, |v| (v & 0x3fff_ffff == tid).then_some(v & 0x8000_0000 | Self::DIED));
        if old.is_ok_and(|v| v & 0x8000_0000 != 0) {
            if let Some(k) = self.futex_key(mm, at) {
                if !self.pi_pass(k, PI_DIED) {
                    self.futex_wake(k, 1, u32::MAX);
                }
            }
        }
    }
}

/// Whether waiting for a lock of the table `owner` would close a cycle back to the table `me`.
pub fn lock_cycle(m: &Machine, me: u32, owner: u32) -> bool {
    let mut at = owner;
    for _ in 0..1000 {
        if at == me {
            return true;
        }
        let waits = m.waiters.iter().filter(|w| w.0 == Chan::Lock).filter_map(|w| m.tasks.get(w.1));
        match waits.filter(|t| t.fdt == at).find_map(|t| t.lock_on.checked_sub(1)) {
            Some(next) => at = next,
            None => return false,
        }
    }
    false
}
