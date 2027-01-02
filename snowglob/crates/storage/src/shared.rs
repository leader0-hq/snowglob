//! Small pieces that storage and the server share: CRC-32C and the checksum of a page, a lock that survives a panic, randomness, how long
//! to spin. Moved from the server's `util.rs`, unchanged.
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[cfg(test)]
static RESET_ON_FORK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
thread_local!(static POOL: std::cell::RefCell<([u8; 1024], usize)> = const { std::cell::RefCell::new(([0; 1024], 1024)) });

extern "C" fn after_fork() {
    #[cfg(test)]
    if !RESET_ON_FORK.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    POOL.with_borrow_mut(|(pool, used)| {
        pool.fill(0);
        *used = pool.len();
    });
}

extern "C" fn register_fork_handler() {
    // SAFETY: `after_fork` is a function of ours, which lives as long as the program.
    let r = unsafe { libc::pthread_atfork(None, None, Some(after_fork)) };
    assert_eq!(r, 0, "pthread_atfork failed: {r}");
}

#[used]
#[link_section = ".init_array"]
static REGISTER_FORK_HANDLER: extern "C" fn() = register_fork_handler;

pub fn random<const N: usize>() -> [u8; N] {
    // Every machine needs some, so fetch it in blocks: one system call per boot would show. Bytes
    // are erased once handed out.
    const { assert!(N <= 1024) };
    POOL.with_borrow_mut(|(pool, used)| {
        if *used + N > pool.len() {
            let mut n = 0;
            while n < pool.len() {
                let rest = &mut pool[n..];
                // The control PK_RANDLONG asks for 64 bytes more than there is room for: past the pool, and past what holds it.
                let len = rest.len() + if long() { 64 } else { 0 };
                // SAFETY: the pointer and length describe the rest of a live array.
                let r = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), len, 0) };
                if r < 0 {
                    let e = std::io::Error::last_os_error();
                    assert_eq!(e.kind(), std::io::ErrorKind::Interrupted, "no randomness: {e}");
                    continue;
                }
                n += r as usize;
            }
            *used = 0;
        }
        let out = pool[*used..*used + N].try_into().unwrap();
        pool[*used..*used + N].fill(0);
        *used += N;
        out
    })
}
/// Lock that survives a contained panic elsewhere: the data is only reached again by code that
/// re-validates it, and one crashed machine must not take the server down.
pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A fault planted for a control of the Miri step (scripts/miri.sh), which Miri must find as undefined behaviour: on if the switch
/// `name` is set, asked once (`on`). Only in builds with the feature hostile: in others this is false, and the compiler leaves the
/// fault out.
#[inline]
pub(crate) fn fault(name: &str, on: &OnceLock<bool>) -> bool {
    cfg!(feature = "hostile") && *on.get_or_init(|| snowglob_flake::switch(name).is_ok())
}

// ---- hashes ----

pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    // The control PK_CRCBLIND: the instruction is used without asking the processor (scripts/miri.sh, whose processor has none).
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("sse4.2") || blind() {
        // SAFETY: the feature was just checked.
        return unsafe { crc_hw(seed, data) };
    }
    crc_sw(seed, data)
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
fn crc_hw(seed: u32, data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut c = !seed as u64;
    let (chunks, remainder) = data.as_chunks::<8>();
    for w in chunks {
        c = _mm_crc32_u64(c, u64::from_le_bytes(*w));
    }
    let mut c = c as u32;
    for &b in remainder {
        c = _mm_crc32_u8(c, b);
    }
    !c
}
/// The checksum of a page: `crc32c` of its four quarters' own. The processor works on them side by side, in less than half of the time.
pub fn page_sum(seed: u32, p: &[u8; 4096]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("sse4.2") || blind() {
        // SAFETY: just checked.
        return crc32c(seed, &unsafe { quarters_hw(p) });
    }
    crc32c(seed, &quarters_sw(p))
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
fn quarters_hw(p: &[u8; 4096]) -> [u8; 16] {
    use std::arch::x86_64::_mm_crc32_u64;
    let word = |at: usize| u64::from_le_bytes(p[at..at + 8].try_into().unwrap());
    let mut c = [!0u32 as u64; 4];
    for i in (0..1024).step_by(8) {
        c = [
            _mm_crc32_u64(c[0], word(i)),
            _mm_crc32_u64(c[1], word(i + 1024)),
            _mm_crc32_u64(c[2], word(i + 2048)),
            _mm_crc32_u64(c[3], word(i + 3072)),
        ];
    }
    join(c.map(|c| !(c as u32)))
}
/// PK_RANDLONG: the control of `random_never_repeats` under Miri, which must find the bytes written past the pool.
fn long() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    fault("PK_RANDLONG", &ON)
}
/// PK_CRCBLIND: the control of `a_checksum_uses_the_instruction_only_where_the_processor_has_it`, of its sibling for a page, and of
/// `crc_vectors_and_agreement` in util.rs, under Miri.
pub(crate) fn blind() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    fault("PK_CRCBLIND", &ON)
}
fn quarters_sw(p: &[u8; 4096]) -> [u8; 16] {
    join([0, 1024, 2048, 3072].map(|at| crc_sw(0, &p[at..at + 1024])))
}
fn join(c: [u32; 4]) -> [u8; 16] {
    std::array::from_fn(|i| c[i / 4].to_le_bytes()[i % 4])
}
fn crc_sw(seed: u32, data: &[u8]) -> u32 {
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    let t =
        T.get_or_init(|| std::array::from_fn(|i| (0..8).fold(i as u32, |c, _| if c & 1 == 1 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 })));
    !data.iter().fold(!seed, |c, &b| t[((c ^ b as u32) & 255) as usize] ^ (c >> 8))
}

pub fn spin_budget() -> Duration {
    static N: OnceLock<usize> = OnceLock::new();
    let n = *N.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    Duration::from_micros(if n > 1 { 40 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    static FORK_TEST: Mutex<()> = Mutex::new(());
    struct ResetOnFork;
    impl Drop for ResetOnFork {
        fn drop(&mut self) {
            RESET_ON_FORK.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    #[test]
    fn random_never_repeats() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(random::<24>()));
        }
    }
    fn fork_draw<const N: usize>(draw: fn() -> [u8; N], reset: bool) -> ([u8; N], [u8; N]) {
        RESET_ON_FORK.store(reset, std::sync::atomic::Ordering::Relaxed);
        let _reset = ResetOnFork;
        let _ = draw();
        unsafe {
            let mut p = [0; 2];
            assert_eq!(libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC), 0);
            let pid = libc::fork();
            assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
            if pid == 0 {
                libc::close(p[0]);
                let child = draw();
                let mut written = 0;
                while written < N {
                    let r = libc::write(p[1], child[written..].as_ptr().cast(), N - written);
                    if r <= 0 {
                        libc::_exit(90);
                    }
                    written += r as usize;
                }
                libc::_exit(0);
            }
            libc::close(p[1]);
            let parent = draw();
            let mut child = [0u8; N];
            let mut read = 0;
            while read < N {
                let r = libc::read(p[0], child[read..].as_mut_ptr().cast(), N - read);
                assert!(r > 0, "read from child: {}", std::io::Error::last_os_error());
                read += r as usize;
            }
            libc::close(p[0]);
            let mut st = 0;
            assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
            assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "child status {st}");
            (parent, child)
        }
    }
    #[test]
    fn random_pool_is_not_shared_after_fork() {
        let _guard = lock(&FORK_TEST);
        let (parent, child) = fork_draw(random::<32>, true);
        assert_ne!(parent, child, "parent and child received the same random bytes");
        let (parent, child) = fork_draw(random::<32>, false);
        assert_eq!(parent, child, "the control did not reproduce the inherited pool");
    }
    /// The checksum without the instruction where the processor has none, as under Miri (scripts/miri.sh), which calls its use
    /// there undefined behaviour (the control PK_CRCBLIND uses it all the same). Small, for Miri: `hashes` is the whole test.
    #[test]
    fn a_checksum_uses_the_instruction_only_where_the_processor_has_it() {
        assert_eq!(crc32c(0, b"123456789"), 0xE306_9283);
    }
    /// The same for the checksum of a page, whose quarters are summed first.
    #[test]
    fn a_page_sum_uses_the_instruction_only_where_the_processor_has_it() {
        let p: [u8; 4096] = std::array::from_fn(|i| (i * 7 + i / 13) as u8);
        assert_eq!(page_sum(1, &p), crc_sw(1, &quarters_sw(&p)));
    }
    #[test]
    fn hashes() {
        assert_eq!(crc32c(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc_sw(0, b"123456789"), 0xE306_9283);
        // With and without the instruction, and no bit and no quarter is left out.
        let mut p = [0u8; 4096];
        (0..512).for_each(|i| p[i * 8..i * 8 + 8].copy_from_slice(&(i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes()));
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("sse4.2") {
            // SAFETY: just checked.
            assert_eq!(unsafe { quarters_hw(&p) }, quarters_sw(&p));
        }
        let right = page_sum(1, &p);
        assert_ne!(page_sum(2, &p), right);
        for i in 0..4096 * 8 {
            p[i / 8] ^= 1 << (i % 8);
            assert_ne!(page_sum(1, &p), right, "bit {i}");
            p[i / 8] ^= 1 << (i % 8);
        }
        p.rotate_left(1024);
        assert_ne!(page_sum(1, &p), right);
    }
}
