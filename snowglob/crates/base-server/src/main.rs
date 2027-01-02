//! The `snowglob` command.
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use snowglob_base_server::hub::{Cfg, Durability, Store};
use snowglob_base_server::sched::MakeSlot;
use snowglob_base_server::serve::{serve, Options};
use snowglob_base_server::vm::{Real, Slot, Vm};

const USAGE: &str = "\
snowglob: small Linux machines that start and copy in milliseconds

  snowglob serve [--listen ADDR] [--data DIR] [--socket PATH] [--console] [--demo] [--proxy ADDR,...] [--image IMAGE]
             [--tenant-mib N] [--rps N] [--in-flight N] [--multi]   HTTP API; --console also the web console,
                                             --demo keys for visitors (needs --console); --multi a process per tenant
             [--public-url https://HOST[:PORT]]   where browsers find the console; others may then not use its cookie.
                                                  Needed with --console beyond 127.0.0.1 or with --proxy
             [--network RULES.json] [--network-user UID[:GID] (each 1 to 4294967294)]
                                             what sessions may reach outside, for those that ask; a directory has a TENANT.json for each
  snowglob run IMAGE [-e K=V] [-p HOST:GUEST] [--data DIR] [--name NAME] [--keep-timers]
           [--sample COMMAND]...   things it will often do, tried on a copy beforehand
           [-- ARGS...]
                                             run an image; sleeps while idle, wakes on connections
  snowglob exec [-s SESSION] COMMAND             run a command through a server (SNOWGLOB_URL, SNOWGLOB_API_KEY)
  snowglob pull IMAGE [--data DIR] [--helper]    fetch an image into the cache; --helper does it in a
                                             process of its own, confined, as a server does
  snowglob image load FILE [--name NAME] [--data DIR] [--tenant NAME]
                                             take the images in a file of `docker save`, an OCI layout, or - for the standard input;
                                             use them as local:NAME wherever an image is asked for
  snowglob image (list | rm NAME) [--data DIR] [--tenant NAME]
  snowglob registry (add HOST [--user NAME] [--plain-http] | list | remove HOST) [--data DIR] [--tenant NAME]
                                             registries of your own, private addresses included; the
                                             password or token comes from standard input
  snowglob keys (add LABEL | manager LABEL | admin LABEL | list | revoke ID) [--data DIR] [--tenant NAME]
  snowglob inspect [--data DIR]                  what a data directory contains
  snowglob recover [--data DIR]                  read the log, write checkpoints, exit
  snowglob bench [--image IMAGE] [--save] [--data DIR]
  snowglob check                                 what works on this host, what is slower and what is missing

Common: --slots N (1 to 1024)   --durability delta|acked|off   --expose IP
        --store files|tree (where sessions are kept; tree is experimental, outside the promises for 1.0, and may be removed)
        --store-mib N (1 to 1048576; size of a new tree, a quarter of what is free)
        --memory-mib N (1 to 1048576; per machine, 512)   --tenant-mib N (1 to 1048576; all together, 8192; with --multi for each tenant, at most half of the host's)
        --pause-mib N (0 to 1048576; the most that machines may take on the disk which stand still for want of memory; as much as is free, but for 1 GiB; 0: no disk pause)
        --job-mib N (0 to 1048576; what a new session is expected to need, until some of its template have ended; 0: no reservation)
        --image-mib N (1 to 1048576; the largest image, unpacked, 32768, with --multi or --demo 4096; 4096 at most without --data)
        --image-in-memory-mib N (0 to 1024; what stays in memory of an image's files, 1024 by default; the rest is read when looked at; 0: all on disk)
        --disk-mib N (0 to 1048576; beyond the image, 1024; 0: none beyond the image)   --max-processes N (1 to 16384; 1024)   --output-kib N (1 to 1048576; per command, 8192)
        --key-memory-mib N (0 to 1048576; memory of all machines of one key; 0: no limit)
        --memory-reserve-mib N (0 to 1048576; what stays free on the host, a tenth: 128 to 2048; 0: don't look)
        --session-stored-mib N (0 to 1048576; what a machine and its checkpoints hold on the server's disk, 4 times memory and disk; 0: no limit)
        --key-stored-mib N (0 to 1048576; the same for all machines of one key; 0: no limit)
        --cpu-seconds N (0 to 4294967295; 0: unlimited)   --idle-timeout S (0 to 31536000; 0: unlimited)
        --max-lifetime S (0 to 4294967295; 0: unlimited)   --cpus N (1 to 8; per session, 1)
        --rps N (0.1 to 1000000)   --in-flight N (1 to 100000)
        --accept-loss (start although the disk has lost something that was acknowledged; see the message)
        --allow-no-landlock (run where the kernel cannot restrict file access)   --no-sandbox
        --restrict-branch-speculation (serve: for the processes that run guest code; for hosts with several tenants; slower)

SNOWGLOB_DOCKER_MIRROR=HOST fetches Docker Hub's public images from a mirror you trust, such as mirror.gcr.io
SNOWGLOB_PROXY_GUARDS=1 behind an HTTPS proxy that refuses private addresses itself: also take images from registries, token servers and blob hosts whose names only the proxy can look up";

struct Args(Vec<String>);
impl Args {
    fn flag(&mut self, n: &str) -> bool {
        let at = self.0.iter().position(|a| a == n);
        at.map(|i| self.0.remove(i)).is_some()
    }
    fn opt(&mut self, n: &str) -> Option<String> {
        let i = self.0.iter().position(|a| a == n)?;
        self.0.remove(i);
        if i >= self.0.len() {
            die(&format!("{n} needs a value"));
        }
        Some(self.0.remove(i))
    }
    fn num<T: std::str::FromStr>(&mut self, n: &str) -> Option<T> {
        self.opt(n).map(|v| v.parse().unwrap_or_else(|_| die(&format!("bad value for {n}: {v}"))))
    }
    /// A size in units of `unit` bytes: refused if its bytes don't fit in a number, which is where shifting it would wrap.
    fn size(&mut self, n: &str, unit: u64) -> Option<u64> {
        let v: Option<u64> = self.num(n);
        if v.is_some_and(|v| v.checked_mul(unit).is_none()) {
            die(&format!("{n} is at most {}", u64::MAX / unit));
        }
        v
    }
    fn mib(&mut self, n: &str) -> Option<u64> {
        self.size(n, 1 << 20)
    }
    fn next(&mut self, what: &str) -> String {
        // A lone `-` is the standard input, no option.
        if self.0.is_empty() {
            die(&format!("missing {what}"));
        }
        if self.0[0].starts_with('-') && self.0[0] != "-" {
            die(&format!("unexpected argument {}", self.0[0]));
        }
        self.0.remove(0)
    }
    fn done(&self) {
        if let Some(a) = self.0.first() {
            die(&format!("unexpected argument {a}"));
        }
    }
}

fn values<'a>(args: &'a [String], flag: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    args.iter().enumerate().filter(move |(_, a)| a.as_str() == flag).filter_map(move |(i, _)| args.get(i + 1).map(String::as_str))
}

fn validate_serve_numbers(args: &[String]) {
    for (flag, min, max) in [
        ("--slots", 1, 1024),
        ("--memory-mib", 1, 1_048_576),
        ("--tenant-mib", 1, 1_048_576),
        ("--pause-mib", 0, 1_048_576),
        ("--job-mib", 0, 1_048_576),
        ("--image-mib", 1, 1_048_576),
        ("--image-in-memory-mib", 0, 1024),
        ("--disk-mib", 0, 1_048_576),
        ("--max-processes", 1, 16_384),
        ("--output-kib", 1, 1_048_576),
        ("--key-memory-mib", 0, 1_048_576),
        ("--memory-reserve-mib", 0, 1_048_576),
        ("--session-stored-mib", 0, 1_048_576),
        ("--key-stored-mib", 0, 1_048_576),
        ("--cpu-seconds", 0, 4_294_967_295),
        ("--idle-timeout", 0, 31_536_000),
        ("--max-lifetime", 0, 4_294_967_295),
        ("--cpus", 1, 8),
        ("--store-mib", 1, 1_048_576),
        ("--in-flight", 1, 100_000),
    ] {
        for value in values(args, flag) {
            if let Ok(n) = value.parse::<i128>() {
                if !(min..=max).contains(&n) {
                    die(&format!("{flag} is at least {min} and at most {max}"));
                }
            }
        }
    }
    for value in values(args, "--rps") {
        if let Ok(n) = value.parse::<f64>() {
            if !n.is_finite() || !(0.1..=1_000_000.0).contains(&n) {
                die("--rps is at least 0.1 and at most 1000000");
            }
        }
    }
    for value in values(args, "--network-user") {
        for part in value.split(':') {
            if let Ok(n) = part.parse::<i128>() {
                if !(1..=4_294_967_294i128).contains(&n) {
                    die("--network-user is at least 1 and at most 4294967294 for each UID and GID");
                }
            }
        }
    }
}

fn die(m: &str) -> ! {
    eprintln!("snowglob: {m}\nRun 'snowglob help' for usage.");
    std::process::exit(2)
}
/// `serve` and `run` confine the process first and then ask for a slot; the parent of the confined processes starts here, before that.
fn engine() -> Result<MakeSlot, String> {
    snowglob_base_server::vm::prepare().map_err(|e| e.to_string())?;
    Ok(Box::new(Slot::plain))
}
/// The last commit with the engines for RISC-V programs and with `--durability replay`.
const LAST: &str = "f9de542c";
fn kind() -> Box<dyn Vm> {
    let cfg = snowglob_crystal::Config { hostname: "snowglob".into(), mem_limit_frames: 1, max_procs: 1, seed: [0; 32], wall_ns: 0 };
    Box::new(Real(snowglob_crystal::Machine::new(snowglob_fs::Fs::new(), cfg)))
}
/// The default data directory, and the one of before the rename when only that one is there.
fn default_place() -> (PathBuf, Option<PathBuf>) {
    let base = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
    let base = base.or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))).unwrap_or_else(|| ".".into());
    let (new, old) = (base.join("snowglob"), base.join("mote"));
    let only_old = !new.exists() && old.is_dir();
    (new, only_old.then_some(old))
}
fn default_data() -> PathBuf {
    // The name before the rename: its sessions are not lost by starting an empty server in their stead.
    match default_place() {
        (new, Some(old)) => die(&format!(
            "found the data directory of before the rename, {}, and no {}: give it with --data {0}, or move it there",
            old.display(),
            new.display()
        )),
        (new, None) => new,
    }
}
/// The data directory, or that of one customer of a server with `--multi`, who sees nothing else.
fn of_tenant(data: Option<PathBuf>, tenant: Option<String>) -> PathBuf {
    let dir = data.unwrap_or_else(default_data);
    match tenant {
        Some(t) if !snowglob_base_server::auth::valid_name(&t) => die("tenant names are 1-64 letters, digits, '-', '_' or '.'"),
        Some(t) => snowglob_base_server::front::tenant_dir(&dir, &t),
        None => dir,
    }
}
/// Whether an origin, as `public_origin` writes it, names this host itself.
fn on_this_host(origin: &str) -> bool {
    let host = origin.split_once("://").map_or(origin, |o| o.1);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => host.split(':').next().unwrap_or(host),
    };
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback())
}

fn main() {
    // Started by a server for itself, with an empty environment and only the broker's arguments.
    if std::env::args().nth(1).is_some_and(|a| a == snowglob_base_server::outbound::COMMAND) {
        std::process::exit(snowglob_base_server::outbound::main(&std::env::args().skip(2).collect::<Vec<_>>()));
    }
    // The same for the one image a server fetches in a process of its own: no other argument, and
    // an empty environment. It confines itself before it reads the request that says what to fetch.
    if std::env::args().nth(1).is_some_and(|a| a == snowglob_base_server::sandbox::pull::COMMAND) {
        std::process::exit(snowglob_base_server::pull::helper_main());
    }
    let mut a = Args(std::env::args().skip(1).collect());
    let cmd = if a.0.is_empty() { "help".into() } else { a.0.remove(0) };
    // Whoever reads our lines may stop early, as `head` does. Then these end in silence, as other commands do.
    if matches!(cmd.as_str(), "version" | "--version" | "help" | "check" | "inspect" | "keys" | "registry" | "image" | "exec") {
        // SAFETY: before other threads run.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    let tail = match a.0.iter().position(|x| x == "--") {
        Some(i) => a.0.split_off(i).split_off(1),
        None => vec![],
    };
    // The words of `exec` are the guest's, those of `run` stand behind `--`.
    if cmd != "exec" && a.0.iter().any(|x| x == "--help" || x == "-h") {
        println!("{USAGE}");
        return;
    }
    if cmd == "serve" {
        validate_serve_numbers(&a.0);
    }
    // What workers get from the front's command line: everything but where to listen and store.
    let mut pass = a.0.clone();
    for (n, len) in [("--multi", 1), ("--listen", 2), ("--data", 2), ("--socket", 2)] {
        while let Some(i) = pass.iter().position(|x| x == n) {
            pass.drain(i..(i + len).min(pass.len()));
        }
    }
    let mut cfg = Cfg::default();
    let engine_name = a.opt("--engine").or_else(|| std::env::var("SNOWGLOB_ENGINE").ok());
    match engine_name.as_deref() {
        None | Some("native") => {}
        Some(e @ ("jit" | "interp")) => die(&format!(
            "the engine {e} ran programs for RISC-V and is gone since December 2026; programs for amd64 run natively, without --engine. \
             The last version that had it is commit {LAST}"
        )),
        Some(e) => die(&format!("unknown engine {e}: there is only native")),
    }
    // CPUs of one machine. A template remembers nothing about them but a few files in /sys.
    let cpus: Option<u64> = a.num("--cpus");
    match cpus {
        Some(n) if (1..=8).contains(&n) => snowglob_flurry::host::NCPU.store(n, std::sync::atomic::Ordering::Relaxed),
        None | Some(1) => {}
        Some(_) => die("--cpus is 1 to 8"),
    }
    let data = a.opt("--data").map(PathBuf::from);
    if let Some(n) = a.num("--slots") {
        cfg.slots = std::cmp::max(1, n);
    }
    if let Some(n) = a.mib("--memory-mib") {
        cfg.machine_kib = n << 10;
    }
    match a.mib("--tenant-mib") {
        Some(n) => cfg.tenant_kib = n << 10,
        // One of several tenants doesn't get the whole host.
        None if a.0.iter().any(|x| x == "--worker") => {
            let host = snowglob_base_server::room::Room::new(None).total.unwrap_or(u64::MAX);
            cfg.tenant_kib = cfg.tenant_kib.min(host / 2);
        }
        None => {}
    }
    if let Some(n) = a.mib("--pause-mib") {
        cfg.pause_kib = n.saturating_mul(1 << 10);
    }
    if let Some(n) = a.mib("--job-mib") {
        cfg.job_kib = n << 10;
    }
    for (n, unit, to) in [
        ("--disk-mib", 1 << 20, &mut cfg.disk_mib),
        ("--cpu-seconds", 1, &mut cfg.limits.cpu_s),
        ("--idle-timeout", 1, &mut cfg.limits.idle_s),
        ("--max-lifetime", 1, &mut cfg.limits.life_s),
        ("--output-kib", 1 << 10, &mut cfg.limits.output_kib),
        ("--key-stored-mib", 1 << 20, &mut cfg.key_stored_mib),
        ("--key-memory-mib", 1 << 20, &mut cfg.key_memory_mib),
    ] {
        if let Some(v) = a.size(n, unit) {
            *to = v;
        }
    }
    cfg.memory_reserve_mib = a.mib("--memory-reserve-mib");
    // Whatever one machine can have, for itself and a few named checkpoints.
    cfg.limits.stored_mib = a.mib("--session-stored-mib").unwrap_or(4 * (cfg.disk_mib + (cfg.machine_kib >> 10)));
    // Others than the operator may ask for images there. Only one is made at a time, and it uses the disk of all.
    let shared = cmd == "serve" && a.0.iter().any(|x| matches!(x.as_str(), "--multi" | "--demo" | "--worker"));
    cfg.image_mib = a.mib("--image-mib").unwrap_or(if shared { 4096 } else { cfg.image_mib });
    if let Some(n) = a.num::<u64>("--image-in-memory-mib") {
        if n > snowglob_base_server::image::IN_MEMORY >> 20 {
            die(&format!("--image-in-memory-mib may be {} at most", snowglob_base_server::image::IN_MEMORY >> 20));
        }
        snowglob_base_server::image::set_in_memory(n << 20);
    }
    if let Some(n) = a.num("--max-processes") {
        cfg.max_procs = n;
    }
    if let Some(n) = a.num("--expose") {
        cfg.expose_ip = n;
    }
    let how = a.opt("--durability");
    cfg.durability = match how.as_deref() {
        None | Some("delta" | "acked") => Durability::Delta,
        Some("off") => Durability::Off,
        Some("replay") => die(&format!(
            "--durability replay is gone since December 2026: programs run natively, with the real clock and real parallelism, and nothing \
             makes them do the same again. Use delta, the default, which stores what changed. The last version that had it is commit {LAST}"
        )),
        Some(o) => die(&format!("unknown durability {o}")),
    };
    cfg.acked = how.as_deref() == Some("acked");
    cfg.store = match a.opt("--store").as_deref() {
        None | Some("files") => Store::Files,
        Some("tree") => Store::Tree,
        Some(o) => die(&format!("unknown store {o}")),
    };
    // The owner's decision of 30 December 2026: the tree is outside of what STORAGE_CONTRACT.md promises for 1.0. Workers get the
    // switch from their front, which says it once.
    if cfg.store == Store::Tree && !a.0.iter().any(|x| x == "--worker") {
        eprintln!(
            "snowglob: --store tree is experimental: not covered by the storage contract's promises for 1.0, and it may be removed; \
             --store files, the default, is"
        );
    }
    cfg.store_mib = a.mib("--store-mib");
    cfg.accept_loss = a.flag("--accept-loss");
    if cfg.store == Store::Tree && cfg.durability == Durability::Off {
        die("--store tree stores sessions, and --durability off does not; leave out one of them");
    }
    if cfg.store_mib.is_some_and(|n| cfg.store != Store::Tree || n > u64::MAX >> 20) {
        die("--store-mib is the size of a store made with --store tree");
    }
    let sandbox = !a.flag("--no-sandbox");
    cfg.landlock_optional = a.flag("--allow-no-landlock");
    // Who wants no walls at all doesn't miss this one. With them, `serve::restrict` says it.
    snowglob_flurry::host::ALLOW_NO_LANDLOCK.store(!sandbox || cfg.landlock_optional, std::sync::atomic::Ordering::Relaxed);
    // Workers run where their front has been looking already.
    if matches!(cmd.as_str(), "serve" | "run" | "recover" | "bench") && !a.0.iter().any(|x| x == "--worker") {
        if let Err(e) = snowglob_base_server::check::before_start() {
            eprintln!("snowglob: {e}");
            std::process::exit(1);
        }
    }
    let r = match cmd.as_str() {
        "check" => {
            a.done();
            std::process::exit(snowglob_base_server::check::command(sandbox, cfg.landlock_optional))
        }
        "serve" => {
            cfg.data = Some(data.unwrap_or_else(default_data));
            cfg.demo = a.flag("--demo");
            // Workers have it from their front's command line, and look for themselves.
            if a.flag("--restrict-branch-speculation") {
                if let Err(e) = snowglob_flurry::host::can_restrict_branches() {
                    die(&format!("--restrict-branch-speculation: this host does not let a process restrict it: {e}"));
                }
                snowglob_flurry::host::RESTRICT_BRANCHES.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            cfg.console = a.flag("--console");
            if cfg.demo && !cfg.console {
                die("--demo gives visitors keys for the web console, which is off: add --console");
            }
            if let Some(l) = a.opt("--proxy") {
                let l: Result<Vec<_>, _> = l.split(',').map(|a| a.trim().parse()).collect();
                cfg.proxies = l.unwrap_or_else(|_| die("--proxy wants the addresses of proxies, with commas between"));
            }
            cfg.public = a.opt("--public-url").map(|u| snowglob_base_server::api::public_origin(&u).unwrap_or_else(|e| die(&e)));
            if let Some(i) = a.opt("--image") {
                cfg.default_image = i;
            }
            let mut o = Options { sandbox, socket: a.opt("--socket").map(PathBuf::from), ..Default::default() };
            if let Some(l) = a.num::<SocketAddr>("--listen") {
                o.listen = l;
            }
            if let Some(r) = a.num::<f64>("--rps") {
                (o.limits.rps, o.limits.burst) = (r.max(0.1), (2.0 * r).max(1.0));
            }
            if let Some(n) = a.num("--in-flight") {
                o.limits.in_flight = n;
            }
            let user = a.opt("--network-user").map(|u| {
                let (u, g) = u.split_once(':').unwrap_or((&u, &u));
                match (u.parse(), g.parse()) {
                    (Ok(u @ 1..), Ok(g @ 1..)) => (u, g),
                    _ => die("--network-user takes two numbers above 0, UID:GID"),
                }
            });
            o.network = a.opt("--network").map(|p| (p.into(), user));
            if user.is_some() && o.network.is_none() {
                die("--network-user is for --network");
            }
            o.worker = a.opt("--worker");
            cfg.behind_front = o.worker.is_some();
            // Others reach the console: only the address where their browsers find it says which pages may use it. Workers have it from
            // their front, which has looked.
            let others = if !o.listen.ip().is_loopback() {
                Some(format!("on {}", o.listen))
            } else {
                (!cfg.proxies.is_empty()).then(|| "behind a proxy".to_string())
            };
            if let Some(w) = others.filter(|_| cfg.console && cfg.public.is_none() && o.worker.is_none()) {
                die(&format!(
                    "the console {w} is for others too: say with --public-url where their browsers find it, such as \
                     --public-url https://snowglob.example.com, or listen on 127.0.0.1"
                ));
            }
            // The owner's decision of 2 January 2027: in 1.0 strangers get no machines. Said, not refused: visitors may be one's own people.
            let reached =
                !o.listen.ip().is_loopback() || !cfg.proxies.is_empty() || cfg.public.as_deref().is_some_and(|u| !on_this_host(u));
            if cfg.demo && reached && o.worker.is_none() {
                eprintln!(
                    "snowglob: --demo lets anybody who reaches the console run programs here, without a key. 1.0 is not for strangers' code: \
                     open it only to people whose code you trust (docs/LIMITS.md, \"Whose code\")"
                );
            }
            let multi = a.flag("--multi");
            a.done();
            // Workers get the switch from their front, which says it once.
            if !cfg.console && o.worker.is_none() {
                eprintln!("snowglob: the console is off: its pages, the sign-in and /api/console/ answer 404. --console serves them");
            }
            if multi {
                let root = cfg.data.unwrap();
                let (sandbox, rules) = (sandbox.then_some(cfg.landlock_optional), o.network.map(|n| n.0));
                if let Err(e) = snowglob_base_server::front::run(root, o.listen, 4 * o.max_conns, pass, sandbox, rules) {
                    die(&e.to_string());
                }
                return;
            }
            // What it starts first (the starter below, the parent of the confined processes in
            // `engine`) is started as the server runs: termination signals blocked, all descriptors.
            snowglob_base_server::serve::prepare();
            // Before the server confines itself, which is when it can still start a program: one
            // process whose only task is to start the helper of one image, as the front's starter
            // starts its workers.
            if sandbox {
                let dir = cfg.data.clone().unwrap();
                if let Err(e) = snowglob_base_server::pull::start(&dir, cfg.landlock_optional) {
                    die(&format!("cannot start the image helper: {e}"));
                }
            }
            serve(cfg, o, engine().unwrap_or_else(|e| die(&e)), kind(), |_: &Arc<_>| {}).map_err(|e| e.to_string())
        }
        "run" => {
            let mut spec = snowglob_base_server::run::Spec { sandbox, args: tail, ..Default::default() };
            while let Some(e) = a.opt("-e") {
                let (k, v) = e.split_once('=').unwrap_or_else(|| die("-e takes K=V"));
                spec.env.push((k.into(), v.into()));
            }
            while let Some(p) = a.opt("-p") {
                let (h, g) = p.rsplit_once(':').unwrap_or((&p, &p));
                let (host, h) = h.rsplit_once(':').map_or((None, h), |(ip, h)| (Some(ip), h));
                if let Some(ip) = host {
                    cfg.expose_ip = ip.parse().unwrap_or_else(|_| die("bad address in -p"));
                }
                match (g.parse(), h.parse()) {
                    (Ok(g), Ok(h)) => cfg.publish.push((g, h)),
                    _ => die("-p takes [IP:]HOST:GUEST"),
                }
            }
            spec.name = a.opt("--name");
            spec.keep_timers = a.flag("--keep-timers");
            while let Some(s) = a.opt("--sample") {
                spec.samples.push(s);
            }
            spec.image = a.next("image");
            // Without --data a run keeps nothing and needs no data directory: it only reads the registries' logins there, if any.
            let logins = data.clone().unwrap_or_else(|| match default_place() {
                (new, Some(old)) => {
                    eprintln!(
                        "snowglob: the registries' logins in {} (of before the rename) are not read; give --data {0} for them",
                        old.display()
                    );
                    new
                }
                (new, None) => new,
            });
            spec.registries = snowglob_base_server::registry::list(&logins).unwrap_or_else(|e| die(&e));
            a.done();
            if data.is_none() {
                if cfg.store == Store::Tree {
                    die("--store tree needs a place: --data DIR");
                }
                cfg.durability = Durability::Off;
            }
            cfg.data = data;
            snowglob_base_server::serve::prepare();
            snowglob_base_server::run::run(cfg, spec, engine().unwrap_or_else(|e| die(&e)), kind())
        }
        "exec" => {
            let s = a.opt("-s");
            let c = a.next("command");
            a.done();
            snowglob_base_server::run::client_exec(s, &c)
        }
        "pull" => {
            let image = a.next("image");
            // The same pull as a server makes, in a process of its own: for an operator who wants
            // the separation without a server, and for the measurement that compares the two.
            let helper = a.flag("--helper");
            a.done();
            cfg.data = Some(data.unwrap_or_else(default_data));
            if helper {
                let d = cfg.data.clone().unwrap();
                snowglob_base_server::serve::prepare();
                if let Err(e) = snowglob_base_server::pull::start(&d, cfg.landlock_optional) {
                    die(&format!("cannot start the image helper: {e}"));
                }
                if let Err(e) = snowglob_base_server::serve::confine(&cfg, &[]) {
                    die(&format!("cannot confine the process: {e}"));
                }
            }
            let known = snowglob_base_server::registry::list(cfg.data.as_deref().unwrap()).unwrap_or_else(|e| die(&e));
            snowglob_base_server::tmpl::pull(&image, None, &known, cfg.largest_image(), u64::MAX, cfg.data.as_deref()).map(|i| {
                let u = i.fs.usage();
                println!(
                    "{image}\n  {:?}\n  {} MiB compressed, {} MiB unpacked, {} files",
                    i.digest,
                    i.compressed_bytes >> 20,
                    u.bytes >> 20,
                    u.inodes
                );
            })
        }
        "image" => {
            let data = of_tenant(data, a.opt("--tenant"));
            let op = a.next("load, list or rm");
            match op.as_str() {
                "load" => {
                    let (name, file) = (a.opt("--name"), a.next("file"));
                    a.done();
                    cfg.data = Some(data.clone());
                    let from = if file == "-" { "the standard input" } else { &file };
                    eprintln!("reading the images in {from}; several GB take minutes");
                    snowglob_base_server::tmpl::load(file.as_ref(), name.as_deref(), cfg.largest_image(), &data).map(|l| {
                        for i in l {
                            let (z, u) = (i.compressed_bytes >> 20, i.usage);
                            println!(
                                "local:{}\n  {}\n  {z} MiB compressed, {} MiB unpacked, {} files",
                                i.name,
                                i.digest,
                                u.bytes >> 20,
                                u.inodes
                            );
                        }
                    })
                }
                "list" => {
                    a.done();
                    let l = snowglob_base_server::tmpl::images(&data).list();
                    l.map(|l| l.values().for_each(|i| println!("local:{}  {}", i.name, i.digest))).map_err(|e| e.to_string())
                }
                "rm" => {
                    let name = a.next("name");
                    a.done();
                    match snowglob_base_server::tmpl::images(&data).remove(name.strip_prefix(snowglob_mold::LOCAL).unwrap_or(&name)) {
                        Ok(true) => Ok(()),
                        Ok(false) => Err(format!("no loaded image is named {name}")),
                        Err(e) => Err(e.to_string()),
                    }
                }
                o => die(&format!("unknown operation {o}: load, list or rm")),
            }
        }
        "keys" => {
            let tenant = a.opt("--tenant");
            let op = a.next("operation");
            let arg = if op == "list" { String::new() } else { a.next("label or id") };
            a.done();
            snowglob_base_server::run::keys(&data.unwrap_or_else(default_data), tenant.as_deref(), &op, &arg)
        }
        "registry" => {
            use snowglob_base_server::registry as r;
            let dir = of_tenant(data, a.opt("--tenant"));
            let (user, plain) = (a.opt("--user"), a.flag("--plain-http"));
            let op = a.next("operation: add, list or remove");
            let host = if op == "list" { String::new() } else { a.next("registry") };
            a.done();
            if op != "add" && (plain || user.is_some()) {
                die("--user and --plain-http go with snowglob registry add");
            }
            match op.as_str() {
                "add" => r::add(&dir, &host, user, plain),
                "remove" => r::remove(&dir, &host),
                "list" => r::list(&dir).map(|l| {
                    for k in l {
                        let user = k.login.map_or("no login".into(), |l| format!("user {}", l.0));
                        println!("{}  {user}{}", k.host, if k.plain_http { "  plain HTTP" } else { "" });
                    }
                }),
                _ => die("operations are add, list and remove"),
            }
        }
        "inspect" => {
            a.done();
            snowglob_base_server::run::inspect(&data.unwrap_or_else(default_data))
        }
        "recover" => {
            a.done();
            cfg.data = Some(data.unwrap_or_else(default_data));
            snowglob_base_server::serve::prepare();
            snowglob_base_server::run::recover(cfg, engine().unwrap_or_else(|e| die(&e)), kind())
        }
        "bench" => {
            let image = a.opt("--image");
            let save = a.flag("--save");
            a.done();
            if let Some(i) = image {
                cfg.default_image = i;
            }
            cfg.data = Some(data.unwrap_or_else(default_data));
            snowglob_base_server::bench::bench(cfg, engine().unwrap_or_else(|e| die(&e)), kind(), save)
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        "version" | "--version" => {
            println!("{}", snowglob_base_server::hub::ENGINE);
            // Set by packaging/release.sh.
            if let Some(b) = option_env!("SNOWGLOB_BUILD") {
                println!("{b}");
            }
            // What guests see. packaging/release.sh compares it with the sources it built from.
            println!("guest snowglob-{}/{}", env!("CARGO_PKG_VERSION"), snowglob_crystal::GUEST_VERSION);
            // Two versions with the same line here read each other's machines (docs/OPERATING.md).
            println!("data {}", snowglob_base_server::hub::state());
            Ok(())
        }
        o => die(&format!("unknown command {o}")),
    };
    if let Err(e) = r {
        eprintln!("snowglob: {e}");
        std::process::exit(1);
    }
}
