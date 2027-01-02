//! The program of the confined processes, stub/: the one that runs, and builds only for tests. Needs gcc for amd64.
fn main() {
    println!("cargo:rerun-if-changed=stub");
    println!("cargo:rerun-if-env-changed=SNOWGLOB_STUB_CFLAGS");
    if std::env::var_os("CARGO_FEATURE_NATIVE").is_none() {
        return;
    }
    let out = std::env::var("OUT_DIR").unwrap();
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap() + "/stub";
    let build = |name: &str, flags: &str| {
        let mut c = std::process::Command::new(dir.clone() + "/build.sh");
        c.arg(format!("{out}/{name}"));
        if !flags.is_empty() {
            c.arg(flags);
        }
        assert!(c.status().unwrap().success(), "cannot build the stub ({name})");
    };
    build("stub.elf", "");
    // Test-only builds that exercise the worker's second lock (stub/stub.c `wall`): one that applies it and probes
    // what a confined worker must never do, and a control with the lock left out. Used by the tests in src/stub.rs.
    build("stub_probe.elf", "-DSNOWGLOB_PROBE");
    build("stub_probe_nowall.elf", "-DSNOWGLOB_PROBE -DSNOWGLOB_NOWALL");
    build("stub_probe_fence.elf", "-DSNOWGLOB_PROBE -DSNOWGLOB_FENCED");
    // The program that runs, without the look at who its parent is, for the control of `the_parent_never_goes_on_as_one_of_its_children`.
    build("stub_any_parent.elf", "-DSNOWGLOB_ANY_PARENT");
    build("stub_memset_probe.elf", "-DSNOWGLOB_MEMSET_PROBE");
    build("stub_memset_probe_control.elf", "-DSNOWGLOB_MEMSET_PROBE -DSNOWGLOB_MEMSET_CONTROL");
}
