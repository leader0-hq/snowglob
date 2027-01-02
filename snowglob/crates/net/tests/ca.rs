//! The tenant's certificate authority on disk: machines keep its certificate in their files, and the broker signs with its key, so the
//! two files must always belong together, whenever the broker that wrote them stopped.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use rcgen::{KeyPair, PublicKeyData};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use snowglob_net::ca::Ca;

fn place() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("snowglob-net-ca-{}-{}", std::process::id(), N.fetch_add(1, SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    d
}
/// Whether the public key of `key` is the one the certificate in `crt` names.
fn belong_together(key: &str, crt: &str) -> bool {
    let (Ok(k), Ok(c)) = (KeyPair::from_pem(key), CertificateDer::from_pem_slice(crt.as_bytes())) else { return false };
    let public = k.der_bytes();
    !public.is_empty() && c.windows(public.len()).any(|w| w == public)
}
/// The pair in `d`, read as a reader after the broker sees it.
fn pair(d: &Path) -> (String, String) {
    (std::fs::read_to_string(d.join("ca.key")).unwrap(), std::fs::read_to_string(d.join("ca.crt")).unwrap())
}
fn is_private(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o777 == 0o600)
}

/// A broker that is stopped while it makes the pair, here by a limit on the size of the files it writes (SIGXFSZ), at each
/// size from the first byte to more than both files: the next start reads a key and a certificate that belong together, or makes
/// them; never one without the other, a piece of one, or a pair that doesn't match. And the same pair at each start after that.
#[test]
fn a_stop_while_the_pair_is_written_leaves_a_pair_that_belongs_together() {
    let mut stopped = 0;
    for most in (0..=1500).step_by(50) {
        let d = place();
        // SAFETY: the child has one thread, only makes the pair and ends without returning to the test harness; glibc's fork leaves
        // the allocator usable in it.
        let status = unsafe {
            let pid = libc::fork();
            if pid == 0 {
                let (size, none) = (libc::rlimit { rlim_cur: most, rlim_max: most }, libc::rlimit { rlim_cur: 0, rlim_max: 0 });
                libc::setrlimit(libc::RLIMIT_CORE, &none);
                libc::setrlimit(libc::RLIMIT_FSIZE, &size);
                libc::_exit(Ca::load_or_create(&d).is_ok() as i32);
            }
            let mut st = 0;
            assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
            st
        };
        stopped += (libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGXFSZ) as usize;
        let first = Ca::load_or_create(&d).unwrap_or_else(|e| panic!("stopped after {most} bytes of a file: the next start fails: {e}"));
        let (key, crt) = pair(&d);
        assert!(belong_together(&key, &crt), "stopped after {most} bytes of a file: key and certificate don't belong together");
        assert_eq!(first.certificate(), crt, "stopped after {most} bytes of a file");
        assert!(is_private(&d.join("ca.key")), "stopped after {most} bytes of a file: the key may be read by others");
        assert_eq!(Ca::load_or_create(&d).unwrap().certificate(), crt, "stopped after {most} bytes of a file: changed at the next start");
        std::fs::remove_dir_all(&d).unwrap();
    }
    // Each size that is too small for the key, or for the certificate after it, stops the child.
    assert!(stopped > 5, "only {stopped} of the children were stopped: the limit did nothing");
}

/// The pair is put in place under its names one after the other. A broker stopped between the two has left one of them under the
/// name it was written with (`ca.key.new`, `ca.crt.new`): the next start finishes the work, with the same pair.
#[test]
fn a_stop_between_the_two_names_is_finished_at_the_next_start() {
    for (late, new) in [("ca.key", "ca.key.new"), ("ca.crt", "ca.crt.new")] {
        let d = place();
        let made = Ca::load_or_create(&d).unwrap().certificate().to_string();
        std::fs::rename(d.join(late), d.join(new)).unwrap();
        let again = Ca::load_or_create(&d).unwrap_or_else(|e| panic!("{late} under its new name: {e}"));
        assert_eq!(again.certificate(), made, "{late} under its new name");
        let (key, crt) = pair(&d);
        assert!(belong_together(&key, &crt) && crt == made, "{late}");
        assert!(!d.join(new).exists() && is_private(&d.join("ca.key")), "{late}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}

/// A key and a certificate that don't belong together, as a crash could leave them, or an operator who copied one file of two: refused
/// and left alone. Guests would trust the certificate, and the broker would sign with the other key.
#[test]
fn a_key_and_a_certificate_that_do_not_belong_together_are_refused() {
    let (a, b) = (place(), place());
    Ca::load_or_create(&a).unwrap();
    Ca::load_or_create(&b).unwrap();
    std::fs::copy(b.join("ca.crt"), a.join("ca.crt")).unwrap();
    let before = pair(&a);
    let e = Ca::load_or_create(&a).err().expect("a key and somebody else's certificate are taken");
    assert!(e.to_string().contains("belong together"), "{e}");
    assert_eq!(pair(&a), before, "changed");
    for d in [a, b] {
        std::fs::remove_dir_all(d).unwrap();
    }
}

/// The key is read and written only as a file in its place, never by way of a link: one there would lead the broker to another file.
#[test]
fn the_key_is_not_reached_through_a_link() {
    let (d, other) = (place(), place());
    Ca::load_or_create(&other).unwrap();
    std::fs::create_dir_all(&d).unwrap();
    std::os::unix::fs::symlink(other.join("ca.key"), d.join("ca.key")).unwrap();
    std::fs::copy(other.join("ca.crt"), d.join("ca.crt")).unwrap();
    assert!(Ca::load_or_create(&d).is_err(), "a key read through a link");
    // A link where a new key is written goes nowhere either: the key is made anew in its own file.
    let d = place();
    std::fs::create_dir_all(&d).unwrap();
    let target = other.join("elsewhere");
    std::fs::write(&target, "left alone").unwrap();
    for new in ["ca.key.new", "ca.crt.new"] {
        std::os::unix::fs::symlink(&target, d.join(new)).unwrap();
    }
    Ca::load_or_create(&d).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "left alone");
    let (key, crt) = pair(&d);
    assert!(belong_together(&key, &crt) && is_private(&d.join("ca.key")));
    for d in [d, other] {
        std::fs::remove_dir_all(d).unwrap();
    }
}
/// What is not a plain file where the key or the certificate belongs, also under the names of a start that was stopped: refused at once, with
/// nothing read from it, written or taken away. A pipe that nobody writes to would hold up the start of the broker for ever.
#[test]
fn what_is_not_a_plain_file_is_refused_at_once() {
    use std::os::unix::fs::FileTypeExt;
    for name in ["ca.key", "ca.crt", "ca.key.new", "ca.crt.new"] {
        for kind in ["a pipe", "a directory", "a socket"] {
            let d = place();
            Ca::load_or_create(&d).unwrap();
            // In the place of the one file, or of what a stopped start left of it, with its name not given yet.
            std::fs::remove_file(d.join(name.trim_end_matches(".new"))).unwrap();
            let p = d.join(name);
            match kind {
                "a pipe" => {
                    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
                    // SAFETY: a plain call with a path that ends in a zero.
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                }
                "a directory" => std::fs::create_dir(&p).unwrap(),
                _ => drop(std::os::unix::net::UnixListener::bind(&p).unwrap()),
            }
            let names = || {
                let mut l: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
                l.sort();
                l
            };
            let before = names();
            let (tx, rx) = std::sync::mpsc::channel();
            let at = d.clone();
            std::thread::spawn(move || tx.send(Ca::load_or_create(&at).map(|_| ()).map_err(|e| e.to_string())));
            let got = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap_or_else(|_| panic!("{kind} at {name} is waited for"));
            let e = got.expect_err(&format!("{kind} at {name} is taken"));
            assert!(e.contains(name), "{kind} at {name}: {e}");
            assert_eq!(names(), before, "{kind} at {name}: something was made or taken away");
            let m = std::fs::symlink_metadata(&p).unwrap().file_type();
            assert!(m.is_fifo() || m.is_dir() || m.is_socket(), "{kind} at {name} was replaced");
            std::fs::remove_dir_all(&d).unwrap();
        }
    }
}
/// The control of the test above: opened as before (PK_CA_WAITS=1), a pipe is waited for.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_a_pipe_opened_to_wait_it_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_CA_WAITS", "1");
        }
        let out = c.args(["--exact", "what_is_not_a_plain_file_is_refused_at_once"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("a pipe at ca.key is waited for"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// The control of the test of a stop while the pair is written: with the two written under their names one after the other
/// (PK_CA_IN_PLACE=1), as before the repair, a stop between them leaves a pair that the next start refuses, and the test fails.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_pair_written_in_place_a_stop_between_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_CA_IN_PLACE", "1");
        }
        let out = c.args(["--exact", "a_stop_while_the_pair_is_written_leaves_a_pair_that_belongs_together"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {}", text.lines().find(|l| l.contains("stopped after") || l.contains("test result")).unwrap_or(""));
        (out.status.success() && text.contains("1 passed"), text.contains("the next start fails"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
