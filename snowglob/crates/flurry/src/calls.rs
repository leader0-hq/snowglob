//! Who makes the host calls that change a confined process's mappings: a second thread in it, which reads them from a page
//! that only we can write. Nothing else knows that. The other side is stub/calls.h. To swap it (ptrace, for example): `Calls::new`, `run`.
use super::enter::Door;
use super::*;
use snowglob_glint::say;

use snowglob_seal::calls::failed;
/// A host call: number, six arguments, unused.
#[derive(Clone, Copy)]
pub(crate) struct Op(pub [u64; 8]);
pub(crate) struct Calls {
    door: Door,
    cmd: Pages,
}
impl Calls {
    /// Waits until the other side is ready. `None`: somebody has ended it.
    pub fn new(fd: OwnedFd, cmd: Pages) -> Option<Calls> {
        let mut door = Door::new(fd, Some(abi::NR_FAIL as i32));
        door.wait()?;
        Some(Calls { door, cmd })
    }
    /// Says that there are `count` commands, whatever is there behind `first`. The number that the other side stops at then, or `None`: it has ended.
    #[cfg(test)]
    pub fn announce(&mut self, count: u64, first: Op) -> Option<i32> {
        self.cmd.set(0, count);
        // SAFETY: plain numbers.
        self.cmd.write(64, unsafe { std::slice::from_raw_parts((&raw const first).cast::<u8>(), std::mem::size_of_val(&first)) });
        self.door.resume().then(|| self.door.wait().map(|n| n.nr))?
    }
    /// All of them in order, while the guest thread stands still. `false`: the host refused one, or the process is gone.
    pub fn run(&mut self, ops: &[Op]) -> bool {
        for c in ops.chunks(self.cmd.len() / 64 - 1) {
            self.cmd.set(0, c.len() as u64);
            // SAFETY: plain numbers.
            self.cmd.write(64, unsafe { std::slice::from_raw_parts(c.as_ptr().cast::<u8>(), std::mem::size_of_val(c)) });
            add(&STATS.batches, 1);
            add(&STATS.ops, c.len() as u64);
            if !self.door.resume() {
                return false;
            }
            match self.door.wait() {
                Some(n) if n.nr == abi::NR_FAIL as i32 => {
                    let bad = failed(n.args[1], c.len());
                    say!("", "worker", "native: host refused {:x?}: {}", c.get(bad).map(|o| o.0), n.args[0] as i64);
                    return false;
                }
                Some(_) => {}
                None => return false,
            }
        }
        true
    }
}
