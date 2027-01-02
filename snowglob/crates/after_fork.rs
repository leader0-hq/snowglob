//! For tests of code between `fork` and `exec` in a process that may have threads: whoever held the lock of the allocator at the `fork`
//! isn't there in the child, so a child that allocates may wait for ever. Here is an allocator that notes each call of a forked child.
//! It sees nothing else that isn't async-signal-safe: no lock of ours and no call of the C library.
//!
//! In the crate: `#[cfg(test)] #[path = "../../after_fork.rs"] mod after_fork;`

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, Ordering::*};

struct Noting;
#[global_allocator]
static ALL: Noting = Noting;
/// The process whose children are looked at, 0 for none.
static OF: AtomicI32 = AtomicI32::new(0);
/// How many calls they made, in memory that they share with it.
static SEEN: AtomicPtr<AtomicU32> = AtomicPtr::new(std::ptr::null_mut());

fn look() {
    let of = OF.load(SeqCst);
    // SAFETY: a plain query; `SEEN` was set before `OF` and stays.
    if of != 0 && unsafe { libc::getpid() } != of {
        unsafe { (*SEEN.load(SeqCst)).fetch_add(1, SeqCst) };
    }
}
// SAFETY: the allocator of the system, and a count beside it.
unsafe impl GlobalAlloc for Noting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        look();
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        look();
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        look();
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        look();
        unsafe { System.dealloc(p, l) }
    }
}

/// How often the children that `f` starts called the allocator before they became another program. For a process that runs this test
/// only (`again`): the children of other tests would count too.
pub fn calls(f: impl FnOnce()) -> u32 {
    assert!(std::env::var_os("SNOWGLOB_FORK_ALONE").is_some(), "only in a process of its own");
    // SAFETY: a new mapping, which stays.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), 4096, 3, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0) };
    assert_ne!(p, libc::MAP_FAILED);
    SEEN.store(p.cast(), SeqCst);
    // SAFETY: a plain query.
    OF.store(unsafe { libc::getpid() }, SeqCst);
    f();
    OF.store(0, SeqCst);
    // SAFETY: as above.
    unsafe { (*p.cast::<AtomicU32>()).load(SeqCst) }
}

/// This program once more, for the one test `name`, which finds `here()` true there.
pub fn again(name: &str) -> std::process::Command {
    let mut c = std::process::Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "--include-ignored", "--nocapture", name]).env("SNOWGLOB_FORK_ALONE", "1");
    c
}
pub fn here() -> bool {
    std::env::var_os("SNOWGLOB_FORK_ALONE").is_some()
}
/// Whether the test passed there, and what was said.
pub fn passed(c: &mut std::process::Command) -> (bool, String) {
    let o = c.output().unwrap();
    let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.success() && said.contains("1 passed"), said)
}
