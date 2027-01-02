//! Where to cut an input short: somewhere else with every change of it, and at the same place whenever it is run again.

/// The beginning of `b` up to a place that follows from all of its bytes (FNV-1a).
pub fn short(b: &[u8]) -> &[u8] {
    let h = b.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &c| (h ^ c as u64).wrapping_mul(0x100_0000_01b3));
    &b[..((h ^ h >> 32) % (b.len() as u64 + 1)) as usize]
}
