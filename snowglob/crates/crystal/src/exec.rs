//! Loading programs: ELF, `#!` scripts, the initial stack.
use crate::guest::Reach;
use crate::kern::regs;
use crate::vfs::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use std::sync::Arc;

use snowglob_fs::{Cred, Errno, Fs, Ino, Kind};

use crate::caps::{after_exec, Caps, NewCred};
use crate::kern::{Machine, Res, DONE, K};
use crate::mm::*;
use crate::mount::*;
use crate::nspace::{gid_seen, uid_seen};
use crate::signal::SIG_IGN;
use crate::state::*;
use crate::trace;
use crate::vfs::AT_FDCWD;
use snowglob_flurry::mem::Frame;
use std::sync::OnceLock;

/// Total size of arguments and environment.
const ARG_MAX: usize = 2 << 20;
const STACK_SIZE: u64 = 8 << 20;
/// A program image ready to replace a process's memory.
pub struct Image {
    pub mm: Mm,
    pub pc: u64,
    pub sp: u64,
    pub exe: Ino,
    /// How it was found, after `#!` lines.
    pub path: Vec<u8>,
    pub exe_m: u32,
    pub cmdline: Vec<u8>,
    pub auxv: Vec<u8>,
    pub environ: Vec<u8>,
    /// Set-user-ID and set-group-ID results.
    pub who: NewCred,
}

struct Elf {
    entry: u64,
    phdr: u64,
    phnum: u64,
    interp: Option<Vec<u8>>,
    segs: Vec<[u64; 6]>, // flags, offset, vaddr, filesz, memsz, align
    pie: bool,
}

fn u16_at(b: &[u8], o: usize) -> u64 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u64
}
fn u32_at(b: &[u8], o: usize) -> u64 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as u64
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn parse(fs: &Fs, ino: Ino) -> Result<Elf, Errno> {
    let mut h = [0u8; 64];
    if fs.read_at(ino, 0, &mut h)? < 64 || h[..4] != *b"\x7fELF" || h[4] != 2 || h[5] != 1 || u16_at(&h, 18) != crate::arch::MACHINE {
        return Err(Errno::ENOEXEC);
    }
    let (ty, phoff, phnum) = (u16_at(&h, 16), u64_at(&h, 32), u16_at(&h, 56));
    if !(2..=3).contains(&ty) || u16_at(&h, 54) != 56 || phnum == 0 || phnum > 64 {
        return Err(Errno::ENOEXEC);
    }
    let mut ph = vec![0u8; phnum as usize * 56];
    if fs.read_at(ino, phoff, &mut ph)? < ph.len() {
        return Err(Errno::ENOEXEC);
    }
    let mut e = Elf { entry: u64_at(&h, 24), phdr: 0, phnum, interp: None, segs: Vec::new(), pie: ty == 3 };
    for p in ph.as_chunks::<56>().0.iter() {
        let (off, va, filesz, memsz) = (u64_at(p, 8), u64_at(p, 16), u64_at(p, 32), u64_at(p, 40));
        match u32_at(p, 0) {
            1 if memsz > 0 => {
                let fits = |a: u64, b: u64| a.checked_add(b).is_some_and(|e| e < VA_END);
                if filesz > memsz
                    || !fits(va, memsz)
                    || off.checked_add(filesz).is_none_or(|e| e > i64::MAX as u64)
                    || (off ^ va) & 0xfff != 0
                {
                    return Err(Errno::ENOEXEC);
                }
                if off <= phoff && phoff < off + filesz {
                    e.phdr = va + (phoff - off);
                }
                e.segs.push([u32_at(p, 4), off, va, filesz, memsz, u64_at(p, 48)]);
            }
            3 => {
                if !(2..=4096).contains(&filesz) {
                    return Err(Errno::ENOEXEC);
                }
                let mut b = vec![0u8; filesz as usize];
                fs.read_at(ino, off, &mut b)?;
                let n = b.iter().position(|&c| c == 0).ok_or(Errno::ENOEXEC)?;
                b.truncate(n);
                e.interp = Some(b);
            }
            _ => {}
        }
    }
    if e.segs.is_empty() || e.segs.windows(2).any(|w| w[1][2] < w[0][2] + w[0][4]) {
        return Err(Errno::ENOEXEC);
    }
    Ok(e)
}

/// `parse` on a file with this content, for the fuzz target `crystal_elf` in `fuzz/`. It reads the headers and maps nothing. No caller in
/// the product.
#[doc(hidden)]
pub fn fuzz_elf(data: &[u8]) -> Result<(), Errno> {
    let mut fs = Fs::new();
    let ino = fs.create(snowglob_fs::ROOT, b"elf", 0o755, &Cred::root())?;
    fs.write_at(ino, 0, data)?;
    parse(&fs, ino).map(|_| ())
}

const VA_END: u64 = MMAP_TOP;

/// Map the segments of `e` displaced by `bias`.
fn load(mm: &mut Mm, fs: &mut Fs, ino: Ino, e: &Elf, bias: u64) -> Result<u64, Errno> {
    let mut top = 0;
    for &[fl, off, va, filesz, memsz, _] in &e.segs {
        let va = va + bias;
        let prot = (fl & 4) as u8 >> 2 | (fl & 2) as u8 | ((fl & 1) as u8) << 2;
        let start = va & !0xfff;
        let file_end = (va + filesz + 0xfff) & !0xfff;
        let end = (va + memsz + 0xfff) & !0xfff;
        if start < MIN_ADDR || end > VA_END {
            return Err(Errno::ENOEXEC);
        }
        // Segments may share a page only if a linker did something odd; later ones win.
        mm.remove(start, end, fs)?;
        if filesz > 0 {
            mm.insert(Vma { start, end: file_end, ino, off: off & !0xfff, shm: 0, mnt: 0, prot, flags: 0 }, fs)?;
            let tail = va + filesz;
            if memsz > filesz && tail & 0xfff != 0 {
                let zero = [0u8; 4096];
                // To the end of the page, past p_memsz: glibc's ld.so allocates from there and expects zeros.
                let n = file_end - tail;
                mm.poke(tail, &zero[..n as usize], fs)?;
            }
        }
        let anon = if filesz > 0 { file_end } else { start };
        if end > anon {
            mm.insert(Vma { start: anon, end, ino: 0, off: 0, shm: 0, mnt: 0, prot, flags: 0 }, fs)?;
        }
        top = top.max(end);
    }
    Ok(top)
}

impl Machine {
    /// The program behind a path, and its mount.
    pub fn program(&self, me: Me, cred: &Cred, root: Loc, cwd: Loc, p: &[u8]) -> Result<(u32, Ino), Errno> {
        let l = self.find_path(me, cred, root, cwd, p, true)?;
        if let At::Fs(i) = l.at {
            Ok((l.m, i))
        } else {
            Err(Errno::EACCES)
        }
    }
    /// Whether the set-id bits of a file count: its owners exist here, and whoever mounted it could have made it.
    fn may_setid(&self, m: u32, mnt: u32, cred: &Cred, st: &snowglob_fs::Stat) -> bool {
        let Some(x) = self.mounts.get(m) else { return false };
        let mut at = cred.ns;
        while at != x.user && at != 0 {
            at = self.users.get(at).map_or(0, |n| n.parent);
        }
        let known = |c: &snowglob_fs::IdMap| {
            snowglob_fs::IdMap::inside(&c.uid, st.uid).is_some() && snowglob_fs::IdMap::inside(&c.gid, st.gid).is_some()
        };
        x.flags & MS_NOSUID == 0 && x.ns == mnt && at == x.user && cred.map.as_ref().is_none_or(|c| known(c))
    }
    /// Build the memory image for running `ino`. `path` is what the program sees as its name. `cred` is who looks for files,
    /// `own` the effective ids, which are others after setfsuid: those the program runs with.
    #[allow(clippy::too_many_arguments)]
    pub fn build_image(
        &mut self,
        (mut m, mut ino): (u32, Ino),
        path: &[u8],
        argv: &[Vec<u8>],
        env: &[Vec<u8>],
        cred: &Cred,
        caps: Caps,
        ruid: (u32, u32),
        own: (u32, u32),
        no_new_privs: bool,
        mnt: u32,
        find: &mut dyn FnMut(&mut Machine, &[u8]) -> Result<(u32, Ino), Errno>,
    ) -> Result<Image, Errno> {
        let mut argv = argv.to_vec();
        let mut path = path.to_vec();
        let mut setid = (None, None);
        // Follow #! lines.
        for depth in 0.. {
            let st = self.fs.stat(ino)?;
            if st.kind != Kind::File {
                return Err(Errno::EACCES);
            }
            self.fs.access(ino, 1, cred)?;
            if st.mode & 0o111 == 0 || self.mnt_flags(m) & MS_NOEXEC != 0 {
                return Err(Errno::EACCES);
            }
            let mut own = MEMFD_OWN;
            // The control of a test (PK_MEMFDWRITER=1): a memfd's own descriptor counts as a writer, as it did before.
            if snowglob_flurry::mem::switch("PK_MEMFDWRITER").is_ok() {
                own = 0;
            }
            let writer = |f: &File| f.ino == ino && f.kind == FileKind::Reg && f.flags & 3 != 0 && f.flags & own == 0;
            if self.files.iter().any(|(_, f)| writer(f)) {
                return Err(Errno::ETXTBSY);
            }
            setid = if self.may_setid(m, mnt, cred, st) {
                ((st.mode & 0o4000 != 0).then_some(st.uid), (st.mode & 0o2010 == 0o2010).then_some(st.gid))
            } else {
                (None, None)
            };
            let mut b = [0u8; 256];
            let n = self.fs.read_at(ino, 0, &mut b)?;
            if !b[..n].starts_with(b"#!") {
                break;
            }
            if depth >= 5 {
                return Err(Errno::ELOOP);
            }
            let line = b[2..n].split(|&c| c == b'\n').next().unwrap_or(&[]);
            let line = line.trim_ascii();
            let cut = line.iter().position(|c| matches!(c, b' ' | b'\t')).unwrap_or(line.len());
            let interp = line[..cut].to_vec();
            let arg = line[cut..].trim_ascii().to_vec();
            if interp.is_empty() {
                return Err(Errno::ENOEXEC);
            }
            let mut v = vec![interp.clone()];
            if !arg.is_empty() {
                v.push(arg);
            }
            v.push(path);
            v.extend(argv.into_iter().skip(1));
            argv = v;
            (m, ino) = find(self, &interp)?;
            path = interp;
        }
        let mut mm = Mm::new();
        let who =
            after_exec(&Cred { uid: own.0, gid: own.1, ..cred.clone() }, caps, ruid, setid, no_new_privs, self.root_uid(cred.ns), cred.gid);
        match self.fill_image(&mut mm, ino, &path, &argv, env, cred, ruid, &who, find) {
            Ok((pc, sp, cmdline, environ, auxv)) => {
                // The kernel keeps both for /proc, whatever becomes of the program's own pages.
                let kept = crate::kern::text_bytes(&cmdline).saturating_add(crate::kern::text_bytes(&environ));
                if let Err(e) = self.room_for(kept) {
                    mm.release(&mut self.fs);
                    return Err(e);
                }
                mm.charged = 0;
                Ok(Image { mm, pc, sp, exe: ino, exe_m: m, path, cmdline, environ, auxv, who })
            }
            Err(e) => {
                mm.release(&mut self.fs);
                Err(e)
            }
        }
    }
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn fill_image(
        &mut self,
        mm: &mut Mm,
        ino: Ino,
        path: &[u8],
        argv: &[Vec<u8>],
        env: &[Vec<u8>],
        cred: &Cred,
        ruid: (u32, u32),
        who: &NewCred,
        find: &mut dyn FnMut(&mut Machine, &[u8]) -> Result<(u32, Ino), Errno>,
    ) -> Result<(u64, u64, Vec<u8>, Vec<u8>, Vec<u8>), Errno> {
        let e = parse(&self.fs, ino)?;
        let bias = if e.pie { PIE_BASE } else { 0 };
        if !self.alias_ok(ino, false, X) {
            return Err(Errno::EACCES);
        }
        let top = load(mm, &mut self.fs, ino, &e, bias)?;
        (mm.brk0, mm.brk) = (top, top);
        let mut base = 0;
        let mut pc = e.entry.wrapping_add(bias);
        if let Some(i) = &e.interp {
            let (lm, li) = find(self, i)?;
            if self.mnt_flags(lm) & MS_NOEXEC != 0 {
                return Err(Errno::EACCES);
            }
            self.fs.access(li, 1, cred)?;
            if !self.alias_ok(li, false, X) {
                return Err(Errno::EACCES);
            }
            let l = parse(&self.fs, li)?;
            let size = (l.segs.iter().map(|s| s[2] + s[4]).max().unwrap_or(0) + 0xfff) & !0xfff;
            base = if l.pie { mm.find_gap(size).ok_or(Errno::ENOMEM)? } else { 0 };
            load(mm, &mut self.fs, li, &l, base)?;
            pc = l.entry.wrapping_add(base);
        }
        // In a recording of the native engine time is what the guest did: only our kernel may tell it.
        let page = !cfg!(feature = "native") || snowglob_flurry::mem::switch("NK_REPLAY").is_err();
        if page {
            for (at, prot) in [(VVAR_VA, R), (VDSO_VA, R | X)] {
                mm.insert(Vma { start: at, end: at + PAGE, ino: 0, off: 0, shm: 0, mnt: 0, prot, flags: VDSO }, &mut self.fs)?;
            }
            mm.show(VDSO_VA >> 12, vdso().clone());
            // Without it (no memory for its page), the vDSO asks our kernel: vvar says so.
            if let Some((ino, new)) = if cfg!(feature = "native") { self.clock_file() } else { None } {
                let v = Vma {
                    start: CLOCK_VA,
                    end: CLOCK_VA + PAGE,
                    ino,
                    off: 0,
                    shm: 0,
                    mnt: 0,
                    prot: R | WR,
                    flags: SHARED | MAYWRITE | VDSO,
                };
                let done = mm.insert(v, &mut self.fs);
                // From here on the mapping holds a new one.
                if new {
                    self.fs.decref(ino);
                }
                done?;
            }
            mm.show(VVAR_VA >> 12, vvar(self.wall_off, mm));
        }
        mm.insert(
            Vma { start: STACK_TOP - STACK_SIZE, end: STACK_TOP, ino: 0, off: 0, shm: 0, mnt: 0, prot: R | WR, flags: STACK },
            &mut self.fs,
        )?;
        // Strings at the top, then the vectors below them.
        let total: usize = argv.iter().chain(env).map(|s| s.len() + 9).sum::<usize>() + path.len();
        if total > ARG_MAX {
            return Err(Errno::E2BIG);
        }
        let mut strings: Vec<u8> = Vec::with_capacity(total);
        let mut offs = Vec::new();
        for s in argv.iter().chain(env) {
            offs.push(strings.len() as u64);
            strings.extend_from_slice(s);
            strings.push(0);
        }
        let args_end = argv.iter().map(|s| s.len() + 1).sum::<usize>();
        let (cmdline, environ) = (strings[..args_end].to_vec(), strings[args_end..].to_vec());
        let execfn = strings.len() as u64;
        self.freed += execfn / crate::mm::PAGE; // copied several times, so about as dear as pages
        strings.extend_from_slice(path);
        strings.push(0);
        let platform = strings.len() as u64;
        strings.extend_from_slice(crate::arch::NAME);
        strings.push(0);
        let mut rnd = [0u8; 16];
        self.rng.fill(&mut rnd);
        let random = strings.len() as u64;
        strings.extend_from_slice(&rnd);
        let at = (STACK_TOP - 16 - strings.len() as u64) & !15;
        let aux = [
            (3, if e.phdr != 0 { e.phdr + bias } else { 0 }),
            (4, 56),
            (5, e.phnum),
            (6, 4096),
            (7, base),
            (8, 0),
            (9, e.entry.wrapping_add(bias)),
            (11, uid_seen(cred, ruid.0) as u64),
            (12, uid_seen(cred, who.cred.uid) as u64),
            (13, gid_seen(cred, ruid.1) as u64),
            (14, gid_seen(cred, who.cred.gid) as u64),
            (15, at + platform),
            (16, crate::arch::HWCAP),
            (17, 100),
            (23, who.secure as u64),
            (25, at + random),
            (31, at + execfn),
        ];
        let mut v: Vec<u64> = vec![argv.len() as u64];
        v.extend(offs[..argv.len()].iter().map(|o| at + o));
        v.push(0);
        v.extend(offs[argv.len()..].iter().map(|o| at + o));
        v.push(0);
        let vectors =
            aux.iter().chain(crate::arch::AUX.iter().filter(|a| page || a.1 != VDSO_VA)).chain(&[(0, 0)]).flat_map(|a| [a.0, a.1]);
        let auxv: Vec<u8> = vectors.clone().flat_map(|x| x.to_le_bytes()).collect();
        v.extend(vectors);
        let sp = (at - v.len() as u64 * 8) & !15;
        let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
        mm.poke(sp, &bytes, &self.fs)?;
        mm.poke(at, &strings, &self.fs)?;
        Ok((pc, sp, cmdline, environ, auxv))
    }
    pub fn comm(path: &[u8]) -> [u8; 16] {
        let n = path.rsplit(|&c| c == b'/').next().unwrap_or(path);
        let mut c = [0u8; 16];
        let k = n.len().min(15);
        c[..k].copy_from_slice(&n[..k]);
        c
    }
}

impl Machine {
    /// The file of the clock page that all processes of this machine share. Their mappings hold it, nothing else: once nobody maps it,
    /// it is gone, and the next program gets another. Its page is there from the start, so that writing it needs no memory later.
    /// True: a new one, which the caller holds until it is mapped.
    fn clock_file(&mut self) -> Option<(Ino, bool)> {
        if let Some(ino) = self.clock_ino() {
            return Some((ino, false));
        }
        let ino = self.fs.anon_inode(true).ok()?;
        self.fs.incref(ino);
        if self.fs.add_frames(ino, 0, vec![Frame::zeroed()], PAGE).is_err() {
            self.fs.decref(ino);
            return None;
        }
        self.clock_ino = ino;
        Some((ino, true))
    }
    /// Only a page of the vDSO's kind at `CLOCK_VA` says which file it is: a number that was ours may belong to another file since.
    pub(crate) fn clock_ino(&mut self) -> Option<Ino> {
        let ours = |m: &Machine, ino: Ino| {
            m.mms.iter().any(|(_, mm)| mm.find(CLOCK_VA).is_some_and(|v| v.flags & VDSO != 0 && v.start == CLOCK_VA && v.ino == ino))
        };
        if self.clock_ino != 0 && ours(self, self.clock_ino) {
            return Some(self.clock_ino);
        }
        let found = self
            .mms
            .iter()
            .find_map(|(_, mm)| mm.find(CLOCK_VA).filter(|v| v.flags & VDSO != 0 && v.start == CLOCK_VA && v.ino != 0).map(|v| v.ino));
        self.clock_ino = found.unwrap_or(0);
        found
    }
    /// Where the host sees the word that the processes share for their clock: the most that any of them read, in ns of the machine's
    /// monotonic clock. Any process may have written anything there. As the engine finds it: see `snowglob_flurry::mm::clock_word`.
    pub fn clock_word(&mut self) -> Option<*mut u64> {
        snowglob_flurry::mm::clock_word(&self.mms, &mut self.fs)
    }
}
/// Code every process sees; see vdso/vdso.S.
fn vdso() -> &'static Frame {
    static PAGE: OnceLock<Frame> = OnceLock::new();
    PAGE.get_or_init(|| Frame::from_slice(crate::arch::VDSO))
}
/// The data page the vDSO reads: realtime minus monotonic time, and whether the page at `CLOCK_VA` is there. A process of an older
/// copy has none.
pub fn vvar(wall_off: u64, mm: &Mm) -> Frame {
    let clock = mm.find(CLOCK_VA).is_some_and(|v| v.flags & VDSO != 0) as u64;
    Frame::from_slice(&[wall_off.to_le_bytes(), clock.to_le_bytes()].concat())
}

impl K<'_> {
    fn str_list(&mut self, va: u64) -> Result<Vec<Vec<u8>>, Errno> {
        let mut v = Vec::new();
        let mut total = 0;
        if va == 0 {
            return Ok(v);
        }
        loop {
            let p = self.get_u64(va.wrapping_add(v.len() as u64 * 8))?;
            if p == 0 {
                return Ok(v);
            }
            let s = self.get_str(p, 131071, Errno::E2BIG)?;
            total += s.len() + 9;
            if total > ARG_MAX {
                return Err(Errno::E2BIG);
            }
            v.push(s);
        }
    }
    pub fn sys_execve(&mut self, dfd: u64, path: u64, argv: u64, envp: u64, flags: u64) -> Res {
        if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
            return Err(Errno::EINVAL);
        }
        let name = if path == 0 { Vec::new() } else { self.get_path(path)? };
        let place = self.at_place(dfd, path, flags)?;
        if flags & AT_SYMLINK_NOFOLLOW != 0 && self.m.fs.stat(place.1)?.kind == snowglob_fs::Kind::Symlink {
            return Err(Errno::ELOOP);
        }
        let mut args = self.str_list(argv)?;
        let env = self.str_list(envp)?;
        if args.is_empty() {
            args.push(Vec::new());
        }
        let name = if name.is_empty() { format!("/dev/fd/{}", dfd as u32).into_bytes() } else { name };
        let cred = self.cred();
        let (ruid, rgid) = (self.creds().ruid(), self.creds().rgid());
        let own = (self.creds().cred().uid, self.creds().cred().gid);
        let (c, me, mnt) = (self.fsc().clone(), self.me(), self.proc().ns.mnt);
        let (caps, no_new_privs) = (*self.creds().caps(), self.creds().no_new_privs() || self.held_down());
        let mut find = |m: &mut Machine, p: &[u8]| m.program(me, &cred, c.root, c.cwd, p);
        // A table that others than the threads of this process have is copied below, after which nothing can fail.
        let table = self.task().fdt;
        let ours = self.proc().threads.iter().filter(|&&t| self.m.tasks.get(t).is_some_and(|t| t.fdt == table)).count();
        if self.fdt().users as usize > ours {
            self.room_to_own_fds()?;
        }
        let img = self.m.build_image(place, &name, &args, &env, &cred, caps, (ruid, rgid), own, no_new_privs, mnt, &mut find)?;
        if crate::tracing() {
            let a: Vec<_> = args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect();
            trace!("[{}] exec {} {a:?}", self.m.cur, String::from_utf8_lossy(&name));
        }
        self.install_image(img, &name);
        Err(DONE)
    }
    /// The point of no return of execve.
    fn install_image(&mut self, img: Image, name: &[u8]) {
        let (pid, tid) = (self.pid(), self.m.cur);
        for t in self.proc().threads.clone() {
            if t != tid {
                self.m.exit_task(t, 0);
            }
        }
        if tid != pid {
            // The surviving thread takes over the process id.
            if let Some(mut t) = self.m.tasks.remove(tid) {
                t.tid = pid;
                self.m.tasks.insert(pid, t);
                self.m.cur = pid;
                #[cfg(feature = "native")]
                self.m.clocks.renamed(tid, pid);
                // SIGCONT may have queued it while it ran here. The leader's own place went when it was reaped above.
                self.m.runq.iter_mut().filter(|q| **q == tid).for_each(|q| *q = pid);
                self.proc_mut().threads = vec![pid];
                // Whom it traces knows it by its new number, and so do the children it made.
                self.m.trace_renumber(tid, pid);
                self.m.parent_renumber(pid, tid);
                // Its old number is gone, as when a thread ends: what was mounted on its places in /proc comes off, as in Linux,
                // where the old leader is released with that number. The first thread's places now show this one and keep theirs.
                self.m.unmount_on_proc(pid, tid);
            }
        }
        // As Linux: a table of one's own, then close-on-exec. The thread may have the process's number by now.
        self.own_fds();
        let table = self.task().fdt;
        self.m.close_fds(table, pid, |_, f| f.cloexec);
        self.m.mq_exec(pid);
        self.m.fs.incref(img.exe);
        let readable = self.m.fs.access(img.exe, 4, &self.cred()).is_ok();
        let seen = Loc::fs(img.exe_m, img.exe);
        let p = self.proc();
        // A file with several names: the one it was found by. Only where paths are those of the whole machine.
        let exe_path = if self.m.whole_view(p) {
            let cwd = if let At::Fs(i) = self.fsc().cwd.at { i } else { snowglob_fs::ROOT };
            match (self.m.fs.opened_as(cwd, &img.path, img.exe), p.exe == img.exe) {
                (Some(n), _) => n,
                (None, true) => p.exe_path.to_vec(), // /proc/self/exe
                _ => self.m.fs.path_of(img.exe).unwrap_or_else(|_| name.to_vec()),
            }
        } else {
            self.m.path_seen(seen, self.fsc().root).map_or_else(|_| name.to_vec(), |p| p.0)
        };
        let (who, old_facts) = (self.creds(), self.creds().facts());
        let gained = img.who.caps.permitted & !who.caps().permitted != 0;
        let (ruid, rgid) = (who.ruid(), who.rgid());
        let new = who.execed(img.who.cred.clone(), img.who.caps);
        let own = img.mm.cost();
        let mut mm = img.mm;
        mm.filtered = self.filter_mode() != 0;
        mm.guess = self.m.hints.begin(img.exe);
        let id = self.m.mms.insert(mm);
        self.m.xinos = None;
        self.m.space_came(id);
        self.m.recharge(id);
        debug_assert!(own == self.m.mms.get(id).map_or(0, |m| m.charged));
        let p = self.proc_mut();
        let mut long = p.texts().iter().any(|t| crate::kern::text_bytes(t) > 0);
        let (old, exe) = (std::mem::replace(&mut p.mm, id), std::mem::replace(&mut p.exe, img.exe));
        p.exe_m = img.exe_m;
        p.exe_path = exe_path.into();
        p.cmdline = img.cmdline.into();
        p.environ = img.environ.into();
        p.auxv = img.auxv.into();
        long |= p.texts().iter().any(|t| crate::kern::text_bytes(t) > 0);
        p.did_exec = true;
        p.exit_sig = crate::signal::SIGCHLD;
        p.timers.clear();
        // Linux runs two clears at an exec, and snowglob matches their union. begin_new_exec lowers dumpability and
        // drops the parent-death signal for a "secure" exec (bprm->secureexec): one that gains a capability, or
        // whose effective id ends up unequal to the real id -- so the pre-exec context cannot pick the signal
        // the elevated image is sent when its parent dies, nor read its memory just by sharing its real id.
        // This catches an exec that stays elevated without changing ids (euid != ruid before and after), which
        // a change-of-ids rule would miss. commit_creds then drops both on a change of the effective (hence
        // fs) uid or gid, or a capability gain -- so a de-escalating set-uid exec (euid changes but ends equal
        // to the real id, not secure) clears too, which a secureexec-only rule would miss; `raised_from` is
        // that rule, shared with the set*id family. A plain exec (effective == real, no gain, no change) keeps
        // both, as on Linux. Verified against Linux 6.18 by tests/pdeath.rs (s1/s2/s3).
        let secure = gained || (img.who.cred.uid, img.who.cred.gid) != (ruid, rgid);
        p.dumpable = readable && !secure;
        p.left = None;
        if secure {
            p.pdeathsig = 0;
        }
        let now = new.facts();
        p.raised_from(old_facts, now);
        // The one thread there is now.
        self.task_mut().creds = Arc::new(new);
        let p = self.proc_mut();
        if p.actions.iter().any(|a| a.handler > SIG_IGN || a.flags != 0 || a.mask != 0) {
            for a in Arc::make_mut(&mut p.actions) {
                *a = SigAction { handler: if a.handler == SIG_IGN { SIG_IGN } else { 0 }, ..Default::default() };
            }
        }
        if exe != 0 {
            self.m.fs.decref(exe);
        }
        self.m.drop_mm(old);
        if long {
            self.m.count_tables();
        }
        self.m.forget_exit_sigs(pid);
        self.m.wake(Chan::Vfork(pid));
        let t = self.task_mut();
        t.altstack = (0, 0, 2);
        t.clear_tid = 0;
        t.robust = 0;
        t.name = Machine::comm(name);
        regs!(self) = Default::default();
        crate::arch::start(&mut regs!(self), img.pc, img.sp);
        self.use_mm(id);
        #[cfg(feature = "native")]
        self.foresee(id);
        let tr = self.task().trace;
        if tr.by != 0 && tr.opts & 1 << crate::ptrace::EXEC != 0 {
            self.task_mut().trace.due = (crate::ptrace::EXEC, self.for_tracer(tid));
        } else if tr.by != 0 && !tr.seized {
            self.m.send_sig(
                pid,
                Some(pid),
                SigInfo { sig: crate::signal::SIGTRAP, code: crate::signal::SI_USER, pid, ..Default::default() },
            );
        }
    }
    pub fn at_cwd(&self) -> u64 {
        AT_FDCWD as i64 as u64
    }
}
