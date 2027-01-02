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
    const BUILDS: [(&str, &str); 6] = include!("stub/builds.rs");
    BUILDS.iter().for_each(|(name, flags)| build(name, flags));
}
