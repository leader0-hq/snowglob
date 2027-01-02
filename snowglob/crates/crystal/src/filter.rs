//! Filters on system calls (seccomp), as programs of classic BPF that a thread puts on itself for good.
//!
//! Everything a guest asks for passes `K::syscall`, so that is where they are asked. The one exception is the pool of
//! small mappings, which the confined process answers itself: an address space with a filtered thread has none.
//! Not here: handing calls to another process (`SECCOMP_FILTER_FLAG_NEW_LISTENER` is refused).
use crate::guest::Reach;
use crate::kern::regs;
use std::sync::Arc;

use snowglob_fs::{cap, Errno};

use crate::kern::{Res, DONE, K};
use crate::signal::{SIGKILL, SIGSYS};
use crate::state::SigInfo;

/// `code | jt << 16 | jf << 24 | k << 32`, as in memory.
pub type Prog = Vec<u64>;
/// Oldest first.
pub type Chain = Arc<Vec<Arc<Prog>>>;

const ARCH: u32 = crate::arch::AUDIT;
const MOST: usize = 4096;
/// Of a whole chain, each program counting four more. Linux counts after its own translation, so it stops earlier.
const PATH: usize = 32768;
const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x3_0000;
const ERRNO: u32 = 0x5_0000;
const NOTIFY: u32 = 0x7fc0_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
const ALLOW: u32 = 0x7fff_0000;

fn parts(i: u64) -> (u16, usize, usize, u32) {
    (i as u16, (i >> 16 & 0xff) as usize, (i >> 24 & 0xff) as usize, (i >> 32) as u32)
}

fn jump_valid(code: u16, jt: usize, jf: usize, k: u32, left: usize) -> bool {
    match code {
        0x05 => (k as usize) < left,
        0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => jt < left && jf < left,
        _ => true,
    }
}

/// What Linux accepts: known instructions, jumps forward and inside, no use of a word never written, a return at the end.
pub(crate) fn valid(p: &[u64]) -> bool {
    let n = p.len();
    if n == 0 || n > MOST || !matches!(parts(p[n - 1]).0, 0x06 | 0x16) {
        return false;
    }
    let mut masks = vec![u16::MAX; n];
    let mut have = 0u16;
    for (at, i) in p.iter().enumerate() {
        let (code, jt, jf, k) = parts(*i);
        let left = n - at - 1;
        have &= masks[at];
        match code {
            0x20 if k >= 64 || k & 3 != 0 => return false,
            0x34 if k == 0 => return false,
            0x64 | 0x74 if k >= 32 => return false,
            0x02 | 0x03 if k < 16 => have |= 1 << k,
            0x60 | 0x61 if k < 16 && have >> k & 1 != 0 => {}
            0x05 if jump_valid(code, jt, jf, k, left) => {
                masks[at + 1 + k as usize] &= have;
                have = u16::MAX;
            }
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d if jump_valid(code, jt, jf, k, left) => {
                masks[at + 1 + jt] &= have;
                masks[at + 1 + jf] &= have;
                have = u16::MAX;
            }
            0x20 | 0x80 | 0x81 | 0x00 | 0x01 | 0x07 | 0x87 | 0x06 | 0x16 | 0x84 => {}
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c | 0x44 | 0x4c | 0x54 | 0x5c | 0x64 | 0x6c | 0x74 | 0x7c | 0xa4 | 0xac => {
            }
            _ => return false,
        }
    }
    true
}

struct State {
    a: u32,
    x: u32,
    m: [u32; 16],
    at: usize,
}

#[inline(always)]
fn jump(at: &mut usize, yes: bool, jt: usize, jf: usize) {
    *at += if yes { jt } else { jf };
}

#[inline(always)]
fn step(i: u64, data: &[u32; 16], s: &mut State) -> Option<u32> {
    let (code, jt, jf, k) = parts(i);
    s.at += 1;
    let v = if code & 8 != 0 { s.x } else { k };
    match code {
        0x20 => s.a = data[(k as usize / 4) & 15],
        0x15 | 0x1d => jump(&mut s.at, s.a == v, jt, jf),
        0x25 | 0x2d => jump(&mut s.at, s.a > v, jt, jf),
        0x35 | 0x3d => jump(&mut s.at, s.a >= v, jt, jf),
        0x45 | 0x4d => jump(&mut s.at, s.a & v != 0, jt, jf),
        0x05 => s.at += k as usize,
        0x06 => return Some(k),
        0x16 => return Some(s.a),
        0x54 | 0x5c => s.a &= v,
        0x44 | 0x4c => s.a |= v,
        0xa4 | 0xac => s.a ^= v,
        0x04 | 0x0c => s.a = s.a.wrapping_add(v),
        0x14 | 0x1c => s.a = s.a.wrapping_sub(v),
        0x24 | 0x2c => s.a = s.a.wrapping_mul(v),
        0x34 | 0x3c => {
            if v == 0 {
                return Some(0);
            }
            s.a /= v;
        }
        0x94 | 0x9c => {
            if v == 0 {
                return Some(0);
            }
            s.a %= v;
        }
        0x64 | 0x6c => s.a = s.a.wrapping_shl(v),
        0x74 | 0x7c => s.a = s.a.wrapping_shr(v),
        0x84 => s.a = s.a.wrapping_neg(),
        0x00 => s.a = k,
        0x01 => s.x = k,
        0x80 => s.a = 64,
        0x81 => s.x = 64,
        0x60 => s.a = s.m[k as usize & 15],
        0x61 => s.x = s.m[k as usize & 15],
        0x02 => s.m[k as usize & 15] = s.a,
        0x03 => s.m[k as usize & 15] = s.x,
        0x07 => s.x = s.a,
        0x87 => s.a = s.x,
        _ => return Some(KILL_PROCESS),
    }
    None
}

/// The answer to one call. `data` is `struct seccomp_data`. Whatever `valid` lets through ends here, without a panic.
fn run(p: &[u64], data: &[u32; 16]) -> u32 {
    let mut s = State { a: 0, x: 0, m: [0; 16], at: 0 };
    while let Some(i) = p.get(s.at) {
        if let Some(r) = step(*i, data, &mut s) {
            return r;
        }
    }
    KILL_PROCESS
}

#[cfg(kani)]
mod proofs {
    use super::*;

    enum Expected {
        Next(u32),
        Return(u32),
    }

    fn instruction(code: u16, jt: usize, jf: usize, k: u32) -> u64 {
        code as u64 | (jt as u64) << 16 | (jf as u64) << 24 | (k as u64) << 32
    }

    fn forms(base: u16) -> (u16, bool) {
        let x: bool = kani::any();
        (base | if x { 8 } else { 0 }, x)
    }

    fn source(code: u16, x: u32, k: u32) -> u32 {
        if code & 8 != 0 {
            x
        } else {
            k
        }
    }

    fn reference(code: u16, a: u32, x: u32, k: u32) -> Expected {
        let v = source(code, x, k);
        match code {
            0x04 | 0x0c => Expected::Next((a as u64 + v as u64) as u32),
            0x14 | 0x1c => Expected::Next((a as u64).wrapping_sub(v as u64) as u32),
            0x24 | 0x2c => Expected::Next((a as u64 * v as u64) as u32),
            0x34 | 0x3c | 0x94 | 0x9c if v == 0 => Expected::Return(0),
            0x34 | 0x3c => Expected::Next(a / v),
            0x94 | 0x9c => Expected::Next(a % v),
            0x54 | 0x5c => Expected::Next(a & v),
            0x44 | 0x4c => Expected::Next(a | v),
            0xa4 | 0xac => Expected::Next(a ^ v),
            0x64 | 0x6c => Expected::Next(((a as u64) << (v & 31)) as u32),
            0x74 | 0x7c => Expected::Next(a >> (v & 31)),
            0x84 => Expected::Next(((!a) as u64 + 1) as u32),
            _ => unreachable!(),
        }
    }

    fn check_alu(code: u16, a: u32, x: u32, k: u32) {
        let mut s = State { a, x, m: [0; 16], at: 0 };
        let r = step(instruction(code, 0, 0, k), &[0; 16], &mut s);
        match reference(code, a, x, k) {
            Expected::Next(want) => assert!(r.is_none() && s.a == want && s.at == 1),
            Expected::Return(want) => assert!(r == Some(want) && s.at == 1),
        }
    }

    #[kani::proof]
    fn filter_alu_add() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0x04, a, x, k);
        check_alu(0x0c, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_sub() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0x14, a, x, k);
        check_alu(0x1c, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_mul() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0x24, a, x, k);
        check_alu(0x2c, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_div() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        kani::assume(k != 0);
        check_alu(0x34, a, x, k);
        let (ax, xx, kx) = (kani::any(), kani::any(), kani::any());
        check_alu(0x3c, ax, xx, kx);
        kani::cover!(k == 1);
        kani::cover!(xx == 0);
        kani::cover!(kx == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_mod() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        kani::assume(k != 0);
        check_alu(0x94, a, x, k);
        let (ax, xx, kx) = (kani::any(), kani::any(), kani::any());
        check_alu(0x9c, ax, xx, kx);
        kani::cover!(k == 1);
        kani::cover!(xx == 0);
        kani::cover!(kx == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_and() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0x54, a, x, k);
        check_alu(0x5c, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_or() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0x44, a, x, k);
        check_alu(0x4c, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_xor() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0xa4, a, x, k);
        check_alu(0xac, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_lsh() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        kani::assume(k < 32);
        check_alu(0x64, a, x, k);
        let (ax, xx, kx) = (kani::any(), kani::any(), kani::any());
        check_alu(0x6c, ax, xx, kx);
        kani::cover!(k == 31);
        kani::cover!(xx >= 32);
        kani::cover!(kx == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_rsh() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        kani::assume(k < 32);
        check_alu(0x74, a, x, k);
        let (ax, xx, kx) = (kani::any(), kani::any(), kani::any());
        check_alu(0x7c, ax, xx, kx);
        kani::cover!(k == 31);
        kani::cover!(xx >= 32);
        kani::cover!(kx == u32::MAX);
    }

    #[kani::proof]
    fn filter_alu_neg() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        check_alu(0x84, a, x, k);
        kani::cover!(a == 0);
        kani::cover!(a == u32::MAX);
    }

    fn load_valid(code: u16, k: u32) -> bool {
        valid(&[instruction(code, 0, 0, k), instruction(0x06, 0, 0, ALLOW)])
    }

    #[kani::proof]
    fn filter_load_checks_div_and_shifts() {
        let (div, div_x) = forms(0x34);
        let (lsh, lsh_x) = forms(0x64);
        let (rsh, rsh_x) = forms(0x74);
        let k: u32 = kani::any();
        assert!(load_valid(div, k) == (div_x || k != 0));
        assert!(load_valid(lsh, k) == (lsh_x || k < 32));
        assert!(load_valid(rsh, k) == (rsh_x || k < 32));
        let div_zero_x = div_x && k == 0;
        let div_zero_k = !div_x && k == 0;
        let lsh_top = !lsh_x && k == 31;
        let rsh_large = !rsh_x && k == 32;
        kani::cover!(div_zero_x);
        kani::cover!(div_zero_k);
        kani::cover!(lsh_top);
        kani::cover!(rsh_large);
    }

    #[kani::proof]
    fn filter_load_refuses_mod_and_neg_x() {
        let (mod_code, mod_x) = forms(0x94);
        let k: u32 = kani::any();
        assert!(!load_valid(mod_code, k));
        assert!(!load_valid(0x8c, k));
        assert!(load_valid(0x84, k));
        kani::cover!(mod_x);
        kani::cover!(!mod_x && k == 0);
    }

    #[kani::proof]
    fn filter_load_checks_jumps() {
        let (code, _) = forms([0x15, 0x25, 0x35, 0x45][kani::any::<u8>() as usize & 3]);
        let (jt, jf, k) = (kani::any::<u8>() as usize, kani::any::<u8>() as usize, kani::any::<u32>());
        let end = instruction(0x06, 0, 0, ALLOW);
        assert!(valid(&[instruction(code, jt, jf, k), end, end]) == (jt < 2 && jf < 2));
        assert!(valid(&[instruction(0x05, jt, jf, k), end, end]) == (k < 2));
        kani::cover!(jt == 1 && jf == 1 && k == 1);
        kani::cover!(jt == 2);
        kani::cover!(k == 2);
    }

    fn condition(code: u16, a: u32, x: u32, k: u32) -> bool {
        let v = source(code, x, k);
        match code {
            0x15 | 0x1d => a == v,
            0x25 | 0x2d => a > v,
            0x35 | 0x3d => a >= v,
            0x45 | 0x4d => a & v != 0,
            _ => unreachable!(),
        }
    }

    fn check_conditional(code: u16, a: u32, x: u32, k: u32, jt: usize, jf: usize, at: usize, left: usize) {
        kani::assume(at < MOST && left < MOST - at);
        kani::assume(jump_valid(code, jt, jf, k, left));
        let mut s = State { a, x, m: [0; 16], at };
        let r = step(instruction(code, jt, jf, k), &[0; 16], &mut s);
        let offset = if condition(code, a, x, k) { jt } else { jf };
        assert!(r.is_none() && s.at as u64 == at as u64 + 1 + offset as u64);
        assert!(s.at <= at + left);
    }

    fn conditional(base: u16) {
        let (code, x_form) = forms(base);
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        let (jt, jf) = (kani::any::<u8>() as usize, kani::any::<u8>() as usize);
        let (at, left) = (kani::any(), kani::any());
        check_conditional(code, a, x, k, jt, jf, at, left);
        kani::cover!(x_form);
        kani::cover!(!x_form);
        kani::cover!(condition(code, a, x, k));
        kani::cover!(!condition(code, a, x, k));
        kani::cover!(jt == 0 && jf == 0);
    }

    #[kani::proof]
    fn filter_jump_eq() {
        conditional(0x15);
    }

    #[kani::proof]
    fn filter_jump_gt() {
        conditional(0x25);
    }

    #[kani::proof]
    fn filter_jump_ge() {
        conditional(0x35);
    }

    #[kani::proof]
    fn filter_jump_set() {
        conditional(0x45);
    }

    #[kani::proof]
    fn filter_jump_always() {
        let (k, at, left) = (kani::any::<u32>(), kani::any::<usize>(), kani::any::<usize>());
        kani::assume(at < MOST && left < MOST - at);
        kani::assume(jump_valid(0x05, 0, 0, k, left));
        let mut s = State { a: kani::any(), x: kani::any(), m: [0; 16], at };
        let r = step(instruction(0x05, 0, 0, k), &[0; 16], &mut s);
        assert!(r.is_none() && s.at as u64 == at as u64 + 1 + k as u64);
        assert!(s.at <= at + left);
        kani::cover!(k == 0);
        kani::cover!(k > 0);
    }

    #[kani::proof]
    fn filter_step_preserves_the_program_bounds() {
        let (code, jt, jf, k) = (kani::any::<u16>(), kani::any::<u8>(), kani::any::<u8>(), kani::any::<u32>());
        let (at, left) = (kani::any::<usize>(), kani::any::<usize>());
        kani::assume(at < MOST && left < MOST - at);
        kani::assume(jump_valid(code, jt as usize, jf as usize, k, left));
        let mut s = State { a: kani::any(), x: kani::any(), m: kani::any(), at };
        let data: [u32; 16] = kani::any();
        let _ = step(instruction(code, jt as usize, jf as usize, k), &data, &mut s);
        assert!(s.at > at && s.at <= at + left + 1);
        kani::cover!(code == 0x20);
        kani::cover!(code == 0x05 && k == 0);
        kani::cover!(code == 0x15 && jt == 0 && jf == 0);
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn filter_run_is_safe_for_accepted_programs() {
        let (a, x, k) = (kani::any(), kani::any(), kani::any());
        let (alu, x_form) = forms(0x04);
        let arithmetic: bool = kani::any();
        let p = if arithmetic {
            [instruction(0x00, 0, 0, a), instruction(0x01, 0, 0, x), instruction(alu, 0, 0, k), instruction(0x16, 0, 0, 0)]
        } else {
            [instruction(0x00, 0, 0, a), instruction(0x15, 1, 0, k), instruction(0x00, 0, 0, x), instruction(0x16, 0, 0, 0)]
        };
        assert!(valid(&p));
        let data: [u32; 16] = kani::any();
        let got = run(&p, &data);
        if arithmetic {
            assert!(got == (a as u64 + source(alu, x, k) as u64) as u32);
        } else {
            assert!(got == if a == k { a } else { x });
        }
        let arithmetic_x = arithmetic && x_form;
        let arithmetic_k = arithmetic && !x_form;
        let jump_equal = !arithmetic && a == k;
        let jump_unequal = !arithmetic && a != k;
        kani::cover!(arithmetic_x);
        kani::cover!(arithmetic_k);
        kani::cover!(jump_equal);
        kani::cover!(jump_unequal);
    }
}

impl K<'_> {
    /// Ask the filters of this thread about the call it makes. `None`: carry it out.
    #[cold]
    pub fn ask_filters(&mut self, nr: u64, a: [u64; 6]) -> Option<Res> {
        if self.task().strict {
            if matches!(nr as u32, 0 | 1 | 15 | 60) {
                return None;
            }
            return Some(self.end_thread(SIGKILL, SIGKILL));
        }
        let pc = regs!(self).pc;
        let mut d = [0u32; 16];
        (d[0], d[1], d[2], d[3]) = (nr as u32, ARCH, pc as u32, (pc >> 32) as u32);
        for (i, v) in a.iter().enumerate() {
            (d[4 + 2 * i], d[5 + 2 * i]) = (*v as u32, (*v >> 32) as u32);
        }
        // All are asked, the newest first; the strictest answer counts, and of equals the newest.
        let mut r = ALLOW;
        for p in self.task().filters.clone().iter().rev() {
            let v = run(p, &d);
            if ((v & 0xffff_0000) as i32) < (r & 0xffff_0000) as i32 {
                r = v;
            }
        }
        let data = r & 0xffff;
        Some(match r & 0xffff_0000 {
            ALLOW | LOG => return None,
            // As a value: as an `Errno` a guest could name our own marks, such as `BLOCK`.
            ERRNO => Ok(-(data.min(4095) as i64) as u64),
            // Nobody traces, nobody listens.
            TRACE | NOTIFY => Err(Errno::ENOSYS),
            TRAP => {
                self.fault_signal(SigInfo { sig: SIGSYS, code: 1, pid: data, uid: nr as u32, val: pc });
                Err(DONE)
            }
            KILL_THREAD => self.end_thread(SIGSYS, SIGSYS | 0x80),
            _ => {
                let pid = self.pid();
                self.m.exit_group(pid, SIGSYS | 0x80);
                Err(DONE)
            }
        })
    }
    fn end_thread(&mut self, status: i32, alone: i32) -> Res {
        let (pid, tid) = (self.pid(), self.m.cur);
        if self.proc().threads.len() == 1 {
            self.m.exit_group(pid, alone);
        } else {
            self.m.exit_task(tid, status);
        }
        Err(DONE)
    }
    /// 0: none, 1: strict, 2: filters.
    pub fn filter_mode(&self) -> u64 {
        let t = self.task();
        if t.strict {
            1
        } else {
            2 * !t.filters.is_empty() as u64
        }
    }
    pub fn sys_seccomp(&mut self, op: u64, flags: u64, arg: u64) -> Res {
        match op as u32 {
            0 if flags as u32 != 0 || arg != 0 => Err(Errno::EINVAL),
            0 => self.go_strict(),
            1 => self.add_filter(flags as u32, arg),
            2 if flags as u32 != 0 => Err(Errno::EINVAL),
            2 => match self.get_u32(arg)? {
                KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | TRACE | LOG | ALLOW => Ok(0),
                _ => Err(Errno::ENOTSUP),
            },
            _ => Err(Errno::EINVAL),
        }
    }
    pub fn go_strict(&mut self) -> Res {
        if self.filter_mode() == 2 {
            return Err(Errno::EINVAL);
        }
        self.without_pool()?;
        self.task_mut().strict = true;
        Ok(0)
    }
    /// Small mappings must come to us from now on.
    fn without_pool(&mut self) -> Result<(), Errno> {
        #[cfg(feature = "native")]
        if self.mm().pool != 0 {
            self.leave_pool()?;
        }
        self.mm().filtered = true;
        Ok(())
    }
    pub fn add_filter(&mut self, flags: u32, arg: u64) -> Res {
        const TSYNC: u32 = 1;
        const TSYNC_ESRCH: u32 = 16;
        // 2: log, 4: leave speculation as it is; there is nothing to do for either.
        if flags & !(TSYNC | 2 | 4 | TSYNC_ESRCH) != 0 {
            return Err(Errno::EINVAL);
        }
        let len = self.get_n::<2>(arg).map(u16::from_le_bytes)? as usize;
        let at = self.get_u64(arg.wrapping_add(8))?;
        if len == 0 || len > MOST || at == 0 {
            return Err(Errno::EINVAL);
        }
        if !self.creds().no_new_privs() && !self.capable(cap::SYS_ADMIN) {
            return Err(Errno::EACCES);
        }
        let mut b = vec![0u8; len * 8];
        self.get(at, &mut b)?;
        let p: Prog = b.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        if !valid(&p) || self.task().strict {
            return Err(Errno::EINVAL);
        }
        let mine = self.task().filters.clone();
        let others: Vec<u32> =
            if flags & TSYNC != 0 { self.proc().threads.iter().copied().filter(|t| *t != self.m.cur).collect() } else { vec![] };
        for &o in &others {
            // Others may only have what we have too, from the start on.
            if self.m.tasks.get(o).is_some_and(|t| t.strict || !mine.starts_with(&t.filters)) {
                return if flags & TSYNC_ESRCH != 0 { Err(Errno::ESRCH) } else { Ok(self.vp(o) as u64) };
            }
        }
        if len + mine.iter().map(|f| f.len() + 4).sum::<usize>() > PATH {
            return Err(Errno::ENOMEM);
        }
        // The path has its limit; many threads with a path each have the machine's share.
        if len + self.m.filter_words() > self.m.kernel_share() / 8 {
            return Err(Errno::ENOMEM);
        }
        self.without_pool()?;
        let mut all = (*mine).clone();
        all.push(Arc::new(p));
        let all = Arc::new(all);
        // As Linux's `seccomp_sync_threads`: the others get no_new_privs too where the caller has it, or one of them could exec a
        // program that raises its rights under a filter it never agreed to.
        let nnp = self.creds().no_new_privs();
        for o in others {
            if let Some(t) = self.m.tasks.get_mut(o) {
                t.filters = all.clone();
                if nnp && !t.creds.no_new_privs() {
                    t.creds = Arc::new(t.creds.no_more_privs());
                }
            }
        }
        self.task_mut().filters = all;
        Ok(0)
    }
}

impl crate::kern::Machine {
    /// Instructions of all filter programs in the machine. A program that threads share counts once.
    /// A saved machine holds each thread's chain by itself. Equal programs and chains become one again, or a machine that
    /// shared them would take more memory, and be counted as more, when it comes back.
    pub(crate) fn share_filters(&mut self) {
        let mut programs: std::collections::BTreeMap<Prog, Arc<Prog>> = Default::default();
        let mut chains: std::collections::BTreeMap<Vec<*const Prog>, Chain> = Default::default();
        for id in self.tasks.iter().filter(|t| !t.1.filters.is_empty()).map(|t| t.0).collect::<Vec<_>>() {
            let Some(t) = self.tasks.get_mut(id) else { continue };
            let chain: Vec<Arc<Prog>> =
                t.filters.iter().map(|p| programs.entry((**p).clone()).or_insert_with(|| p.clone()).clone()).collect();
            let key = chain.iter().map(Arc::as_ptr).collect();
            t.filters = chains.entry(key).or_insert_with(|| Arc::new(chain)).clone();
        }
    }
    fn filter_words(&self) -> usize {
        let mut chains = std::collections::BTreeSet::new();
        let mut programs = std::collections::BTreeMap::new();
        for (_, t) in self.tasks.iter() {
            if !t.filters.is_empty() && chains.insert(Arc::as_ptr(&t.filters)) {
                programs.extend(t.filters.iter().map(|p| (Arc::as_ptr(p), p.len())));
            }
        }
        programs.values().sum()
    }
}
