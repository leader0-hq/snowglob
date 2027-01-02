//! Image configuration: how to start the container.
use crate::error::{Error, Result};
use serde_json::Value;
use snowglob_fs::{Cred, Errno, Fs, Kind, ROOT};

/// Over all protocols together.
const MAX_PORTS: usize = 65536;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageConfig {
    /// In image order, first `=` separates; `PATH` is added if the image does not set one.
    pub env: Vec<(String, String)>,
    /// Absolute; `/` by default. May not exist in the image, see [`ImageConfig::ensure_workdir`].
    pub workdir: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    /// As written in the image (`""`, `postgres`, `70:70`, ...).
    pub user_spec: String,
    /// `user_spec` looked up in the image's own `/etc/passwd` and `/etc/group`.
    pub user: User,
    /// `(port, "tcp" | "udp" | "sctp")`, sorted, each once; at most 65,536.
    pub expose: Vec<(u16, String)>,
    pub volumes: Vec<String>,
    /// Signal number; SIGTERM (15) by default.
    pub stop_signal: i32,
    pub labels: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    pub home: String,
}

impl Default for User {
    fn default() -> User {
        User { uid: 0, gid: 0, groups: vec![], home: "/".into() }
    }
}

impl ImageConfig {
    /// `user` still has to be resolved against the filesystem.
    pub(crate) fn from_json(v: &Value) -> Result<ImageConfig> {
        let c = &v["config"];
        let strings = |k: &str| -> Result<Vec<String>> {
            let bad = || Error::Protocol(format!("image config: {k} is not a list of strings"));
            match &c[k] {
                Value::Null => Ok(vec![]),
                Value::Array(a) => a.iter().map(|s| s.as_str().map(String::from).ok_or_else(bad)).collect(),
                _ => Err(bad()),
            }
        };
        let text = |k: &str| c[k].as_str().unwrap_or("").to_string();
        let keys = |k: &str| c[k].as_object().map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();

        let mut env: Vec<(String, String)> = strings("Env")?
            .iter()
            .map(|e| e.split_once('=').map_or((e.clone(), String::new()), |(k, v)| (k.into(), v.into())))
            .filter(|(k, _): &(String, String)| !k.is_empty())
            .collect();
        if !env.iter().any(|(k, _)| k == "PATH") {
            env.push(("PATH".into(), DEFAULT_PATH.into()));
        }
        let entrypoint = strings("Entrypoint")?;
        let cmd = strings("Cmd")?;
        let nul = |s: &String| s.contains('\0');
        if entrypoint.iter().chain(&cmd).any(nul) || env.iter().any(|(k, v)| nul(k) || nul(v)) {
            return Err(Error::Protocol("image config contains NUL bytes".into()));
        }
        let expose = ports(c["ExposedPorts"].as_object().into_iter().flat_map(|m| m.keys()))?;
        let mut workdir = text("WorkingDir");
        if !workdir.starts_with('/') {
            workdir.insert(0, '/');
        }
        Ok(ImageConfig {
            env,
            workdir,
            entrypoint,
            cmd,
            user_spec: text("User"),
            user: User::default(),
            expose,
            volumes: keys("Volumes"),
            stop_signal: signal(&text("StopSignal")).unwrap_or(15),
            labels: c["Labels"]
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect())
                .unwrap_or_default(),
        })
    }

    /// Command line to run; a non-empty `args` replaces CMD, as `docker run IMAGE args...` does.
    pub fn argv(&self, args: &[String]) -> Vec<String> {
        let tail = if args.is_empty() { &self.cmd } else { args };
        self.entrypoint.iter().chain(tail).cloned().collect()
    }

    /// Create WORKDIR if the image lacks it, as container runtimes do.
    pub fn ensure_workdir(&self, fs: &mut Fs) -> std::result::Result<(), Errno> {
        let cred = Cred::root();
        let mut at = ROOT;
        for part in self.workdir.split('/').filter(|p| !p.is_empty()) {
            at = match fs.resolve(at, part.as_bytes(), true, &cred) {
                Err(Errno::ENOENT) => fs.mkdir(at, part.as_bytes(), 0o755, &cred)?,
                r => r?,
            };
        }
        Ok(())
    }
}

/// `80`, `53/udp`, `8000-8100/tcp`: each port once, sorted. A few bytes can name all ports, and an image can do that a
/// million times, so ranges are merged and counted before anything is made of them.
fn ports<'a>(names: impl Iterator<Item = &'a String>) -> Result<Vec<(u16, String)>> {
    let mut ranges: Vec<(&str, u16, u16)> = names
        .filter_map(|p| {
            let (range, proto) = p.split_once('/').unwrap_or((p, "tcp"));
            let proto = ["sctp", "tcp", "udp"].into_iter().find(|k| proto.eq_ignore_ascii_case(k))?;
            let (a, b) = range.split_once('-').unwrap_or((range, range));
            let (a, b) = (a.parse().ok()?, b.parse().ok()?);
            (a <= b).then_some((proto, a, b))
        })
        .collect();
    ranges.sort_unstable();
    // The control of a test (PK_PORTSRAW=1): ranges are taken one by one, not merged, as before the repair. The count below stays, so
    // that the control can't fill the memory as the fault did.
    // With `count`, the ranges are merged but not counted.
    let raw = snowglob_flake::switch("PK_PORTSRAW");
    let (merge, count) = (raw.is_err(), raw.as_deref() != Ok("count"));
    ranges.dedup_by(|next, last| {
        if !merge && count {
            return false;
        }
        let joins = next.0 == last.0 && next.1 <= last.2.saturating_add(1);
        if joins {
            last.2 = last.2.max(next.2);
        }
        joins
    });
    if count && ranges.iter().map(|r| (r.2 - r.1) as usize + 1).sum::<usize>() > MAX_PORTS {
        return Err(Error::Limit(format!("image exposes more than {MAX_PORTS} ports")));
    }
    let mut out: Vec<(u16, String)> = ranges.iter().flat_map(|&(proto, a, b)| (a..=b).map(move |n| (n, proto.to_string()))).collect();
    out.sort();
    Ok(out)
}

fn signal(s: &str) -> Option<i32> {
    if let Ok(n) = s.parse::<i32>() {
        return (1..=64).contains(&n).then_some(n);
    }
    let s = s.to_ascii_uppercase();
    let s = s.strip_prefix("SIG").unwrap_or(&s);
    const NAMES: [&str; 31] = [
        "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM", "STKFLT",
        "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
    ];
    if let Some(i) = NAMES.iter().position(|n| *n == s) {
        return Some(i as i32 + 1);
    }
    let (base, off) = match (s.strip_prefix("RTMIN"), s.strip_prefix("RTMAX")) {
        (Some(o), _) => (34, o),
        (_, Some(o)) => (64, o),
        _ => return None,
    };
    let off = if off.is_empty() { 0 } else { off.parse::<i32>().ok()? };
    Some(base + off).filter(|n| (34..=64).contains(n))
}

/// Contents of a regular file inside the image (symlinks resolve within the image), up to `max`.
pub fn read_file(fs: &Fs, path: &str, max: usize) -> Option<Vec<u8>> {
    let ino = fs.resolve(ROOT, path.as_bytes(), true, &Cred::root()).ok()?;
    let st = fs.stat(ino).ok()?;
    if st.kind != Kind::File || st.size > max as u64 {
        return None;
    }
    let mut v = vec![0u8; st.size as usize];
    let mut at = 0;
    while at < v.len() {
        match fs.read_at(ino, at as u64, &mut v[at..]) {
            Err(_) | Ok(0) => return None,
            Ok(n) => at += n,
        }
    }
    Some(v)
}

/// Resolve a `USER` value (`""`, `name`, `uid`, `user:group`) with Docker's rules. Numeric ids need
/// no database entry; unknown names are an error.
pub fn resolve_user(fs: &Fs, spec: &str) -> Result<User> {
    let load = |p| String::from_utf8_lossy(&read_file(fs, p, 4 << 20).unwrap_or_default()).into_owned();
    let (passwd, group) = (load("/etc/passwd"), load("/etc/group"));
    if fs.is_unread() {
        // Not the same as an image without users, whose programs run as root.
        return Err(std::io::Error::other(snowglob_flake::Unread).into());
    }
    let (uspec, gspec) = spec.split_once(':').unwrap_or((spec, ""));
    let uspec = if uspec.is_empty() { "0" } else { uspec };
    // u32::MAX means "unchanged" to chown and is never a valid id.
    let id = |s: &str| s.parse::<u32>().ok().filter(|&n| n != u32::MAX);
    let fail = |what: &str, n: &str| Error::Protocol(format!("image runs as unknown {what} {n:?}"));

    let mut user = User::default();
    let row = passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 6 && id(f[2]).is_some() && id(f[3]).is_some() && (f[0] == uspec || Some(id(f[2])) == Some(id(uspec))));
    let mut name = None;
    match row {
        Some(f) => {
            name = Some(f[0].to_string());
            user.uid = id(f[2]).unwrap_or(0);
            user.gid = id(f[3]).unwrap_or(0);
            if f[5].starts_with('/') {
                user.home = f[5].to_string();
            }
        }
        None => user.uid = id(uspec).ok_or_else(|| fail("user", uspec))?,
    }
    let groups = || group.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 3);
    if gspec.is_empty() {
        if let Some(n) = name {
            user.groups = groups().filter(|f| f.get(3).is_some_and(|m| m.split(',').any(|u| u == n))).filter_map(|f| id(f[2])).collect();
        }
    } else {
        let named = groups().find(|f| f[0] == gspec).and_then(|f| id(f[2]));
        user.gid = named.or_else(|| id(gspec)).ok_or_else(|| fail("group", gspec))?;
    }
    Ok(user)
}

/// The image config parser, for the fuzz target in `fuzz/`: JSON bytes, checked as `from_json`
/// checks them. No caller in the product.
#[doc(hidden)]
pub fn fuzz_config(data: &[u8]) -> std::result::Result<(), String> {
    let v: Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let c = ImageConfig::from_json(&v).map_err(|e| e.to_string())?;
    let _ = c.argv(&[]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_config() {
        let c = ImageConfig::from_json(&json!({"config": {
            "Env": ["A=1=2", "B"], "Entrypoint": ["/e"], "Cmd": ["x", "y"], "WorkingDir": "srv", "User": "u",
            "ExposedPorts": {"5432/tcp": {}, "53/udp": {}, "80-82": {}, "junk": {}}, "Volumes": {"/data": {}}, "StopSignal": "SIGINT"
        }}))
        .unwrap();
        assert_eq!(c.env[0], ("A".into(), "1=2".into()));
        assert_eq!(c.env[2].0, "PATH");
        assert_eq!(c.workdir, "/srv");
        assert_eq!(c.argv(&[]), ["/e", "x", "y"]);
        assert_eq!(c.argv(&["z".into()]), ["/e", "z"]);
        assert_eq!(c.expose.iter().map(|p| p.0).collect::<Vec<_>>(), [53, 80, 81, 82, 5432]);
        assert_eq!((c.stop_signal, c.volumes.len()), (2, 1));
        assert_eq!(ImageConfig::from_json(&json!({})).unwrap().workdir, "/");
        assert!(ImageConfig::from_json(&json!({"config": {"Cmd": "x"}})).is_err());
        assert!(ImageConfig::from_json(&json!({"config": {"Cmd": ["a\u{0}b"]}})).is_err());
    }

    #[test]
    fn port_ranges_are_merged_and_bounded() {
        let with = |ports: Vec<String>| {
            let m: serde_json::Map<String, Value> = ports.into_iter().map(|p| (p, json!({}))).collect();
            ImageConfig::from_json(&json!({"config": {"ExposedPorts": m}}))
        };
        // Overlapping, touching and repeated, in every spelling: each port once.
        let c = with(["80-90/tcp", "85-95", "96/TCP", "80", "7-5", "53/udp", "80/udp", "1/icmp"].map(String::from).to_vec()).unwrap();
        let tcp: Vec<u16> = c.expose.iter().filter(|p| p.1 == "tcp").map(|p| p.0).collect();
        assert_eq!(tcp, (80..=96).collect::<Vec<u16>>(), "each port once");
        assert_eq!(c.expose.iter().filter(|p| p.1 != "tcp").map(|p| p.0).collect::<Vec<_>>(), [53, 80]);
        assert!(c.expose.is_sorted());
        // Every port there is, a thousand times over.
        assert_eq!(with((0..1000).map(|n| format!("{n}-65535")).collect()).unwrap().expose.len(), 65536);
        assert!(matches!(with(vec!["0-65535/tcp".into(), "1/udp".into()]), Err(Error::Limit(_))), "more ports than may be");
    }

    /// The control of the test above: with ranges taken one by one (PK_PORTSRAW=1), as I1 of the first outside review found them, ports
    /// come twice and an image that names every port a thousand times is too much, and the test fails.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn without_merging_the_ranges_it_is_noticed() {
        let run = |fault: Option<&str>| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if let Some(how) = fault {
                c.env("PK_PORTSRAW", how);
            }
            let out = c.args(["--exact", "config::tests::port_ranges_are_merged_and_bounded"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            println!("{fault:?}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
            (out.status.success() && text.contains("1 passed"), text.contains("each port once"), text.contains("more ports than may be"))
        };
        assert_eq!(run(None), (true, false, false), "without the fault");
        assert_eq!(run(Some("1")), (false, true, false), "with it");
        // Merged but not counted: the bound is what the test sees.
        assert_eq!(run(Some("count")), (false, false, true), "without the count");
    }

    #[test]
    fn signals() {
        for (s, n) in [("SIGTERM", 15), ("quit", 3), ("9", 9), ("SIGRTMIN+3", 37), ("RTMAX-1", 63), ("WINCH", 28)] {
            assert_eq!(signal(s), Some(n), "{s}");
        }
        for s in ["", "0", "65", "SIGNOPE", "RTMAX+1"] {
            assert_eq!(signal(s), None, "{s}");
        }
    }

    /// Names of users and groups are files of the image, and the description comes with it.
    #[test]
    fn damaged_users_and_descriptions_do_no_harm() {
        let mut r = crate::noise::Noise::new();
        let (passwd, group) = (
            b"root:x:0:0:r:/root:/bin/sh\nweb:x:33:33::/srv:/bin/sh\nodd:x:4294967295:5::/:\nodder:x:5:4294967295::/:\n",
            b"root:x:0:\nweb:x:33:\nlog:x:4:web,root\nodd:x:4294967295:web\n",
        );
        let text = br#"{"config":{"Env":["A=1"],"Cmd":["x"],"User":"web","ExposedPorts":{"80-82/tcp":{}},"StopSignal":"SIGINT"}}"#;
        let words: [&[u8]; 6] = [b"4294967295", b":", b"\n", b"65535-1", b"null", b"99999999999999999999"];
        let mut found = 0;
        for _ in 0..crate::noise::rounds(2000) {
            let mut fs = Fs::new();
            let etc = fs.mkdir(ROOT, b"etc", 0o755, &Cred::root()).unwrap();
            for (name, text) in [(&b"passwd"[..], &passwd[..]), (b"group", group)] {
                let f = fs.create(etc, name, 0o644, &Cred::root()).unwrap();
                fs.write_at(f, 0, &r.damage(text, &words)).unwrap();
            }
            for spec in ["web", "web:log", "33", "7:4", "", "odd", "odder", "4294967295", "7:odd", "7:4294967295"] {
                if let Ok(u) = resolve_user(&fs, spec) {
                    // To chown, that number means: leave it as it is.
                    assert!(u.uid != u32::MAX && u.gid != u32::MAX && !u.groups.contains(&u32::MAX) && u.home.starts_with('/'));
                    found += 1;
                }
            }
            for _ in 0..10 {
                let Ok(v) = serde_json::from_slice(&r.damage(text, &words)) else { continue };
                let Ok(c) = ImageConfig::from_json(&v) else { continue };
                assert!(c.workdir.starts_with('/') && !c.argv(&[]).iter().any(|a| a.contains('\0')));
            }
        }
        assert!(found > 1000, "only {found} users found: this looks at nothing");
    }
}
