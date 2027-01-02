// What build.rs makes of stub.c, and the compiler's flags for it. The first is the program that runs; the others are only for tests (src/stub.rs):
// one that applies the worker's second lock (stub.c `wall`) and probes what a confined worker must never do, a control with the lock left
// out, one that has the zygote's filter too, and the same for memset.
[
    ("stub.elf", ""),
    ("stub_probe.elf", "-DSNOWGLOB_PROBE"),
    ("stub_probe_nowall.elf", "-DSNOWGLOB_PROBE -DSNOWGLOB_NOWALL"),
    ("stub_probe_fence.elf", "-DSNOWGLOB_PROBE -DSNOWGLOB_FENCED"),
    // The program that runs, without the look at who its parent is, for the control of `the_parent_never_goes_on_as_one_of_its_children`.
    ("stub_any_parent.elf", "-DSNOWGLOB_ANY_PARENT"),
    ("stub_memset_probe.elf", "-DSNOWGLOB_MEMSET_PROBE"),
    ("stub_memset_probe_control.elf", "-DSNOWGLOB_MEMSET_PROBE -DSNOWGLOB_MEMSET_CONTROL"),
]
