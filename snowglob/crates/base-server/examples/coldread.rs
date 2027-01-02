//! What it costs to read the pages of an image from the disk, from the host's cache: `coldread DIR [MIB] [ROUNDS]`. One line per round: ns per page
//! while they are written, while each is read in order, and in a random order. Compare the binaries of two commits, in turn.
#[cfg(feature = "native")]
fn main() {
    use snowglob_flake::PAGE_SIZE;
    use snowglob_mold::Spill;
    let a: Vec<String> = std::env::args().collect();
    let num = |i: usize, d: usize| a.get(i).map_or(d, |s| s.parse().unwrap());
    let (n, rounds) = (num(2, 512) << 8, num(3, 5));
    let mut b = vec![0u8; 256 * PAGE_SIZE];
    for _ in 0..rounds {
        let u = snowglob_base_server::image::disk::Unpacked::new(a[1].as_ref()).unwrap();
        let mut v = vec![];
        let t = std::time::Instant::now();
        for i in 0..n / 256 {
            b.as_chunks_mut::<8>().0.iter_mut().enumerate().for_each(|(k, w)| w.copy_from_slice(&((i * k) as u64).to_le_bytes()));
            v.extend(u.put(&b).unwrap());
        }
        let wrote = t.elapsed();
        let look = |step: usize| {
            let (t, mut to) = (std::time::Instant::now(), [0; PAGE_SIZE]);
            for i in 0..n {
                let k = i * step % n;
                assert!(v[k].peek(&mut to));
                let want = (k / 256 * (k % 256 * 512 + 511)) as u64;
                assert_eq!(to[PAGE_SIZE - 8..], want.to_le_bytes(), "page {k}");
            }
            t.elapsed().as_nanos() / n as u128
        };
        println!("write {} read {} random {}", wrote.as_nanos() / n as u128, look(1), look(7919));
    }
}
#[cfg(not(feature = "native"))]
fn main() {}
