//! Layer semantics and hostile archives.
mod common;
use common::*;
use snowglob_fs::{Cred, Fs, Kind, Limits, ROOT};
use snowglob_mold::{read_file, resolve_user, tar, Error, Unpacker};

fn apply(layers: &[Vec<u8>]) -> Result<Fs, Error> {
    let mut u = Unpacker::new(Fs::new(), 10_000);
    for l in layers {
        u.layer(&l[..])?;
    }
    Ok(u.finish()?.0)
}
fn ino(fs: &Fs, p: &str) -> Option<u64> {
    fs.resolve(ROOT, p.as_bytes(), false, &Cred::root()).ok()
}
fn text(fs: &Fs, p: &str) -> Option<String> {
    read_file(fs, p, 1 << 20).map(|v| String::from_utf8(v).unwrap())
}
fn names(fs: &Fs, p: &str) -> Vec<String> {
    let mut v: Vec<_> = fs
        .readdir(ino(fs, p).unwrap(), 0)
        .unwrap()
        .map(|e| String::from_utf8_lossy(e.name).into_owned())
        .filter(|n| n != "." && n != "..")
        .collect();
    v.sort();
    v
}

#[test]
fn metadata() {
    let long = format!("d/{}", "x".repeat(200));
    let mut dev = header(b"dev/null", b'3', 0, b"", 0o666, (0, 0), 5);
    dev[329..337].copy_from_slice(b"0000001\0");
    dev[337..345].copy_from_slice(b"0000003\0");
    seal(&mut dev);
    // Prefix field, and base-256 uid with a pre-epoch mtime.
    let mut pre = header(b"leaf", b'0', 2, b"", 0o4755, (0, 0), 0);
    pre[345..351].copy_from_slice(b"some/p");
    pre[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0, 1, 0x86, 0xa0]);
    pre[136..148].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]);
    seal(&mut pre);
    let l = T::new()
        .dir("./", 0o700)
        .dir("d/", 0o2750)
        .pax(&[("path", &long), ("mtime", "1700000000.25"), ("uid", "70"), ("gid", "4000000")])
        .file("short", b"hello")
        .raw(header(b"././@LongLink", b'L', 151, b"", 0, (0, 0), 0), &[vec![b'g'; 150], vec![0]].concat())
        .file("ggg", b"gnu")
        .raw(header(b"././@LongLink", b'K', 151, b"", 0, (0, 0), 0), &[vec![b't'; 150], vec![0]].concat())
        .symlink("sl", "ttt")
        .raw(header(b"fifo", b'6', 0, b"", 0o600, (3, 4), 5), b"")
        .raw(dev, b"")
        .raw(pre, b"ok")
        .link("hard", "some/p/leaf")
        .raw(header(b"old/", b'0', 0, b"", 0o711, (0, 0), 7), b"")
        .end();
    let fs = apply(&[l]).unwrap();
    let st = |p: &str| *fs.stat(ino(&fs, p).unwrap()).unwrap();
    assert_eq!((st("/").mode, st("/").mtime), (0o700, 2_000_000_000_000));
    assert_eq!((st("/d").mode, st("/d").mtime), (0o2750, 2_000_000_000_000));
    let s = st(&format!("/{long}"));
    assert_eq!((s.uid, s.gid, s.mtime, s.size, s.mode), (70, 4000000, 1_700_000_000_250_000_000, 5, 0o644));
    assert_eq!(text(&fs, &"g".repeat(150)).as_deref(), Some("gnu"));
    assert_eq!(fs.readlink(ino(&fs, "/sl").unwrap()).unwrap(), "t".repeat(150).as_bytes());
    assert_eq!((st("/fifo").kind, st("/fifo").uid, st("/fifo").gid), (Kind::Fifo, 3, 4));
    assert_eq!((st("/dev/null").kind, st("/dev/null").rdev, st("/dev").mode), (Kind::Char, 0x103, 0o755));
    let s = st("/some/p/leaf");
    assert_eq!((s.uid, s.mode, s.mtime, s.nlink), (100_000, 0o4755, -2_000_000_000, 2));
    assert_eq!(s.ino, st("/hard").ino);
    assert_eq!((st("/old").kind, st("/old").mode), (Kind::Dir, 0o711));
}

#[test]
fn content_and_holes() {
    let mut big: Vec<u8> = (0..700_001u32).map(|i| ((i * 7) >> 3) as u8 | 1).collect();
    big[4096..12288].fill(0);
    big[262_144..300_000].fill(0);
    big[696_320..].fill(0);
    let zeros = vec![0u8; 1_000_000];
    let fs = apply(&[T::new().file("big", &big).file("z", &zeros).file("e", b"").end()]).unwrap();
    assert_eq!(read_file(&fs, "/big", 1 << 20).unwrap(), big);
    assert_eq!(read_file(&fs, "/z", 1 << 20).unwrap(), zeros);
    assert_eq!(read_file(&fs, "/e", 0).unwrap(), b"");
    assert_eq!(fs.stat(ino(&fs, "/z").unwrap()).unwrap().pages, 0);
}

#[test]
fn whiteouts() {
    let base = T::new()
        .file("a/one", b"1")
        .file("a/two", b"2")
        .file("a/sub/deep/x", b"x")
        .file("b/keep", b"k")
        .file("c/old", b"o")
        .file("f", b"f")
        .end();
    let top = T::new()
        .file("a/.wh.one", b"")
        .file("a/.wh.sub", b"")
        // An opaque marker after new content must only hide the old content.
        .file("c/new", b"n")
        .file("c/n2/y", b"y")
        .file("c/.wh..wh..opq", b"")
        .file(".wh.f", b"")
        .file("f", b"again")
        .file("nowhere/.wh.x", b"")
        .file(".wh.missing", b"")
        .file(".wh..wh.plnk", b"")
        .end();
    let fs = apply(&[base.clone(), top]).unwrap();
    assert_eq!(names(&fs, "/"), ["a", "b", "c", "f"]);
    assert_eq!(names(&fs, "/a"), ["two"]);
    assert_eq!(names(&fs, "/c"), ["n2", "new"]);
    assert_eq!(text(&fs, "/f").as_deref(), Some("again"));
    // Whiteout after re-creation in the same layer keeps the new entry, not the old siblings.
    let top = T::new().file("a/sub/new", b"n").file("a/.wh.sub", b"").file("f", b"2").file(".wh.f", b"").end();
    let fs = apply(&[base, top]).unwrap();
    assert_eq!(names(&fs, "/a/sub"), ["new"]);
    assert_eq!(text(&fs, "/f").as_deref(), Some("2"));
    for bad in [".wh.", ".wh...", ".wh.."] {
        assert!(matches!(apply(&[T::new().file(bad, b"").end()]), Err(Error::Layer(_))), "{bad}");
    }
}

#[test]
fn replacing_types() {
    let base =
        T::new().dir("d", 0o755).file("d/x", b"x").file("f", b"f").symlink("s", "d").symlink("bin", "usr/bin").dir("usr/bin", 0o755).end();
    let top = T::new().file("d", b"now a file").dir("f", 0o700).file("s", b"not through the link").file("bin/sh", b"sh").end();
    let fs = apply(&[base, top]).unwrap();
    assert_eq!(text(&fs, "/d").as_deref(), Some("now a file"));
    assert_eq!(fs.stat(ino(&fs, "/f").unwrap()).unwrap().kind, Kind::Dir);
    assert_eq!(fs.stat(ino(&fs, "/s").unwrap()).unwrap().kind, Kind::File);
    assert_eq!(text(&fs, "/usr/bin/sh").as_deref(), Some("sh"));
}

#[test]
fn cannot_leave_the_root() {
    for p in ["../x", "a/../../x", "/../../etc/passwd", ".."] {
        assert!(matches!(apply(&[T::new().file(p, b"").end()]), Err(Error::Layer(_))), "{p}");
    }
    assert!(apply(&[T::new().link("x", "../../etc/passwd").end()]).is_err());
    assert!(apply(&[T::new().link("x", "missing").end()]).is_err());
    assert!(apply(&[T::new().dir("d", 0o755).link("x", "d").end()]).is_err());
    // Symlinks pointing up stop at the image root.
    let fs = apply(&[T::new().symlink("up", "../../../..").file("up/f", b"in").file("a/../g", b"g").file("/abs", b"a").end()]).unwrap();
    assert_eq!(names(&fs, "/"), ["abs", "f", "g", "up"]);
    // Loops and dangling parents are errors, not hangs.
    assert!(apply(&[T::new().symlink("l", "l").file("l/f", b"").end()]).is_err());
    assert!(apply(&[T::new().symlink("l", "nope/x").file("l/f", b"").end()]).is_err());
    assert!(apply(&[T::new().file("f", b"").file("f/g", b"").end()]).is_err());
}

#[test]
fn limits() {
    let mut u = Unpacker::new(Fs::new(), 2);
    assert!(matches!(u.layer(&T::new().file("a", b"").file("b", b"").file("c", b"").end()[..]), Err(Error::Limit(_))));
    let mut fs = Fs::new();
    fs.set_limits(Limits { bytes: 8192, inodes: 100 });
    let mut u = Unpacker::new(fs, 100);
    assert!(matches!(u.layer(&T::new().file("a", &[1; 9000]).end()[..]), Err(Error::Limit(_))));
}

#[test]
fn malformed_archives() {
    let good = T::new().file("a", b"hello").end();
    let mut bad = good.clone();
    bad[0] ^= 1;
    assert!(apply(&[bad]).is_err(), "checksum");
    assert!(apply(&[good[..514].to_vec()]).is_err(), "truncated content");
    assert!(apply(&[good[..300].to_vec()]).is_err(), "truncated header");
    assert!(apply(&[good[..1024].to_vec()]).is_ok(), "missing trailer is tolerated");
    let mut huge = header(b"a", b'0', 0, b"", 0, (0, 0), 0);
    huge[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0x7f, 255, 255, 255, 255, 255, 255, 255]);
    seal(&mut huge);
    assert!(apply(&[T::new().raw(huge, b"").end()]).is_err());
    let pax = |s: &[u8]| T::new().raw(header(b"p", b'x', s.len(), b"", 0, (0, 0), 0), s).file("f", b"").end();
    for s in [
        &b"5 a=b\n"[..],
        b"99 a=b\n",
        b"0 a=b\n",
        b"x",
        b"6 abc\n",
        b"18446744073709551615 a=b\n",
        b"9 size=-1\n",
        b"8 uid=x\n",
        b"22 GNU.sparse.major=1\n\n",
    ] {
        assert!(apply(&[pax(s)]).is_err(), "{}", s.escape_ascii());
    }
    assert!(apply(&[pax(b"6 a=b\n")]).is_ok());
}

/// Mutated and random archives: any result is fine, a panic or hang is not. SNOWGLOB_MOLD_FUZZ sets the rounds (20,000 by default),
/// SNOWGLOB_MOLD_SEED the seed of the random numbers: the same seed makes the same archives, so a longer run needs more rounds or
/// other seeds, not the same run again.
#[test]
fn fuzz() {
    let seed = T::new()
        .dir("d", 0o755)
        .pax(&[("path", "d/long"), ("mtime", "1.5"), ("SCHILY.xattr.user.a", "b")])
        .file("s", &[7; 600])
        .link("h", "d/long")
        .symlink("d/s", "..")
        .file("d/s/q", b"q")
        .file("d/.wh..wh..opq", b"")
        .file(".wh.h", b"")
        .raw(header(b"c", b'3', 0, b"", 0, (1, 1), 1), b"")
        .end();
    let rounds = std::env::var("SNOWGLOB_MOLD_FUZZ").map_or(20_000, |v| v.parse().expect("SNOWGLOB_MOLD_FUZZ: a number"));
    let mut x = std::env::var("SNOWGLOB_MOLD_SEED").map_or(0x9e37_79b9_7f4a_7c15u64, |v| v.parse().expect("SNOWGLOB_MOLD_SEED: a number"));
    eprintln!("SNOWGLOB_MOLD_SEED={x} SNOWGLOB_MOLD_FUZZ={rounds}");
    assert_ne!(x, 0, "xorshift stays at 0");
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as usize
    };
    let mut fine = 0;
    for _ in 0..rounds {
        let mut d = seed.clone();
        for _ in 0..1 + rnd() % 4 {
            let i = rnd() % d.len();
            d[i] = match rnd() % 4 {
                0 => 0,
                1 => 0xff,
                2 => b'0' + (rnd() % 10) as u8,
                _ => rnd() as u8,
            };
        }
        d.truncate(if rnd() % 8 == 0 { rnd() % d.len() } else { d.len() });
        // Fix the checksums so mutations reach the parser proper.
        for h in d.as_chunks_mut::<512>().0.iter_mut() {
            if &h[257..262] == b"ustar" {
                seal(h);
            }
        }
        fine += apply(&[d]).is_ok() as u32;
    }
    assert!(fine > 100, "mutations never survive: {fine}");
    for _ in 0..rounds / 10 {
        let d: Vec<u8> = (0..1536).map(|_| rnd() as u8).collect();
        let mut r = tar::Reader::new(&d[..]);
        while let Ok(Some(_)) = r.next_entry() {}
    }
}

#[test]
fn users() {
    let l = T::new()
        .file("usr/share/passwd", b"root:x:0:0:root:/root:/bin/sh\n\nbroken\npostgres:x:70:71:PG:/var/lib/postgresql:/bin/sh\n")
        .symlink("etc/passwd", "../usr/share/passwd")
        .file("etc/group", b"root:x:0:root\nwheel:x:10:root,postgres\npostgres:x:71:\nssl:x:12:postgres\n")
        .end();
    let fs = apply(&[l]).unwrap();
    let u = |s| resolve_user(&fs, s).map(|u| (u.uid, u.gid, u.groups, u.home));
    assert_eq!(u("").unwrap(), (0, 0, vec![0, 10], "/root".into()));
    assert_eq!(u("postgres").unwrap(), (70, 71, vec![10, 12], "/var/lib/postgresql".into()));
    assert_eq!(u("70").unwrap().1, 71);
    assert_eq!(u("postgres:wheel").unwrap(), (70, 10, vec![], "/var/lib/postgresql".into()));
    assert_eq!(u("1000").unwrap(), (1000, 0, vec![], "/".into()));
    assert_eq!(u("1000:55").unwrap().1, 55);
    for s in ["nobody", "0:nogroup", "-1", "4294967295", "4294967296"] {
        assert!(u(s).is_err(), "{s}");
    }
}

/// Names and extended headers are read whole, whatever is left of them, and a global header counts for each file after it.
#[test]
fn long_headers_are_work() {
    let run = |t: T| {
        let mut u = Unpacker::new(Fs::new(), 210);
        u.layer(&t.end()[..]).map_err(|e| e.to_string())
    };
    let files = |t: T| (0..200).fold(t, |t, i| t.file(&format!("f{i}"), b""));
    run(files(T::new())).unwrap();
    // As much as real images have: a name longer than 100 bytes, and some attributes.
    run((0..200)
        .fold(T::new(), |t, i| t.pax(&[("path", &format!("{}/{i}", "n".repeat(200))), ("SCHILY.xattr.user.a", "b")]).file("x", b"")))
    .unwrap();
    let global = |v: &str| {
        let r = |n: usize| format!("{n} SCHILY.xattr.user.a={v}\n");
        let r = r(r(100_000).len());
        T::new().raw(header(b"g", b'g', r.len(), b"", 0, (0, 0), 0), r.as_bytes())
    };
    let (dots, long) = ("./".repeat(450 << 10), "a".repeat(900 << 10));
    let hostile = [
        ("path", (0..200).fold(T::new(), |t, i| t.pax(&[("path", &format!("{dots}{i}"))]).file("x", b""))),
        ("attribute", (0..200).fold(T::new(), |t, i| t.pax(&[("SCHILY.xattr.user.a", &long)]).file(&format!("{i}"), b""))),
        ("unknown", (0..200).fold(T::new(), |t, i| t.pax(&[("comment", &long)]).file(&format!("{i}"), b""))),
        ("global", files(global(&long))),
    ];
    for (what, t) in hostile {
        let r = run(t);
        assert!(r.as_ref().is_err_and(|e| e.contains("too much work")), "{what}: {r:?}");
    }
}

/// Contents on the way to somewhere else: here they are counted, and kept in memory.
#[derive(Default)]
struct Aside(std::sync::Mutex<Vec<usize>>);
impl snowglob_mold::Spill for Aside {
    fn begin(&self, _: u64, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn put(&self, b: &[u8]) -> Result<Vec<snowglob_flake::Frame>, String> {
        assert!(b.len().is_multiple_of(4096) && !b.is_empty());
        self.0.lock().unwrap().push(b.len());
        if self.0.lock().unwrap().len() > 100 {
            Err("the disk is full".into())
        } else {
            Ok(b.chunks(4096).map(snowglob_flake::Frame::from_slice).collect())
        }
    }
}
/// From a certain size on contents go elsewhere, and the result is the same.
#[test]
fn contents_go_elsewhere() {
    let data = |n: usize| (0..n).map(|i| if i / 4096 % 7 == 3 { 0 } else { (i % 251) as u8 }).collect::<Vec<u8>>();
    let names: Vec<(String, Vec<u8>)> =
        [0, 1, 4095, 4096, 4097, 300_000, 262_144, 20_000].iter().enumerate().map(|(i, n)| (format!("f{i}"), data(*n))).collect();
    let tar = names.iter().fold(T::new(), |t, (n, d)| t.file(n, d)).end();
    let run = |from: u64| {
        let s = std::sync::Arc::new(Aside::default());
        let mut u = snowglob_mold::Unpacker::new(snowglob_fs::Fs::new(), 100);
        u.spill(s.clone(), from);
        u.layer(&tar[..]).unwrap();
        let n: usize = s.0.lock().unwrap().iter().sum();
        (u.finish().unwrap().0, n)
    };
    let plain = apply(std::slice::from_ref(&tar)).unwrap();
    for (from, least) in [(0, 500_000), (100_000, 400_000), (u64::MAX, 0)] {
        let (fs, aside) = run(from);
        assert!(aside >= least && (least > 0 || aside == 0), "{from}: {aside}");
        for (n, d) in &names {
            assert!(read_file(&fs, &format!("/{n}"), 1 << 20).unwrap() == *d, "{n}");
            let st = |fs: &snowglob_fs::Fs| *fs.stat(fs.resolve(1, n.as_bytes(), false, &snowglob_fs::Cred::root()).unwrap()).unwrap();
            assert_eq!((st(&fs).size, st(&fs).pages, st(&fs).mtime), (st(&plain).size, st(&plain).pages, st(&plain).mtime), "{n}");
        }
        assert_eq!(fs.usage().bytes, plain.usage().bytes);
    }
    // Its limit counts what is elsewhere too, and what it says is passed on.
    let refused = |most: u64, n: usize| {
        let mut fs = snowglob_fs::Fs::new();
        fs.set_limits(snowglob_fs::Limits { bytes: most, inodes: 1000 });
        let mut u = snowglob_mold::Unpacker::new(fs, 1000);
        u.spill(std::sync::Arc::new(Aside::default()), 0);
        u.layer(&(0..n).fold(T::new(), |t, i| t.file(&format!("f{i}"), &data(9000))).end()[..]).unwrap_err().to_string()
    };
    assert!(refused(1 << 20, 100).contains("too large"));
    assert!(refused(1 << 30, 101).contains("the disk is full"));
}
/// One layer and one file larger than 4 GiB, with something on both sides of that border.
#[test]
fn a_file_beyond_4_gib() {
    const G4: u64 = 4 << 30;
    let size = G4 + 10_000;
    struct Big(u64, u64);
    fn byte(at: u64) -> u8 {
        if (G4 - 6000..G4 + 6000).contains(&at) || at >= G4 + 9000 {
            (at % 251) as u8 | 1
        } else {
            0
        }
    }
    impl std::io::Read for Big {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = b.len().min((self.1 - self.0) as usize);
            b[..n].fill(0);
            // From here on there may be something; before it only zeroes.
            let from = (G4 - 6000).saturating_sub(self.0).min(n as u64) as usize;
            (from..n).for_each(|i| b[i] = byte(self.0 + i as u64));
            self.0 += n as u64;
            Ok(n)
        }
    }
    let head = T::new().raw(header(b"big", b'0', size as usize, b"", 0o644, (0, 0), 1), b"").0;
    let tail = T::new().file("after", b"it").end();
    let pad = vec![0u8; (512 - size % 512) as usize % 512];
    use std::io::Read;
    let mut u = snowglob_mold::Unpacker::new(snowglob_fs::Fs::new(), 100);
    u.layer((&head[..]).chain(Big(0, size)).chain(&pad[..]).chain(&tail[..])).unwrap();
    let fs = u.finish().unwrap().0;
    let ino = fs.resolve(1, b"big", false, &snowglob_fs::Cred::root()).unwrap();
    assert_eq!((fs.stat(ino).unwrap().size, read_file(&fs, "/after", 9).unwrap()), (size, b"it".to_vec()));
    for at in [0, 1 << 31, (1 << 31) - 100, G4 - 7000, G4 - 4097, G4 - 100, G4, G4 + 5000, G4 + 8000, size - 500] {
        let mut b = [7; 5000];
        let n = fs.read_at(ino, at, &mut b).unwrap();
        assert_eq!(n as u64, 5000.min(size - at));
        (0..n).for_each(|i| assert_eq!(b[i], byte(at + i as u64), "byte {}", at + i as u64));
    }
}
