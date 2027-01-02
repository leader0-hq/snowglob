//! What a stored machine looks like, taken from the source: the lists of stored fields with their types, and the functions
//! that write. Comments, spacing, checks, tests and everything about reading do not count, so they may change after a release.
//! Nobody has to add a file: whatever is called `encode` or `enc` in the crates below counts, and in the server every use of `Enc`. What
//! writes something else is named in `ELSEWHERE`. Of the store below it (`snowglob_storage::tree`) each function counts that puts numbers down.
//! The other files of that crate are used by no server; they have version numbers of their own, watched by its tests/format.rs.
//! What this cannot see (a number that gets another meaning) needs another number in `STATE` in src/hub.rs.
use std::collections::BTreeMap;

/// Without comments, and with spaces only where two words meet.
pub fn squeeze(s: &str) -> String {
    let (b, mut i, mut out) = (s.as_bytes(), 0, String::new());
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'"';
    let mut gap = false;
    while i < b.len() {
        let rest = &b[i..];
        let n = if rest.starts_with(b"//") {
            gap = true;
            i += rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            continue;
        } else if rest[0].is_ascii_whitespace() {
            gap = true;
            i += 1;
            continue;
        } else if rest.starts_with(b"'\"'") || rest.starts_with(b"'\\''") {
            if rest[1] == b'"' {
                3
            } else {
                4
            }
        } else if rest[0] == b'"' {
            let mut n = 1;
            while n < rest.len() && rest[n] != b'"' {
                n += 1 + (rest[n] == b'\\') as usize;
            }
            (n + 1).min(rest.len())
        } else {
            1
        };
        if gap && word(rest[0]) && out.bytes().last().is_some_and(word) {
            out.push(' ');
        }
        gap = false;
        // Line breaks bring a comma before the end.
        if matches!(rest[0], b'}' | b')' | b']') && out.ends_with(',') {
            out.pop();
        }
        out.push_str(&String::from_utf8_lossy(&rest[..n]));
        i += n;
    }
    out
}
/// From `at` through the end of the first bracket that opens there, or through a `;` before it.
fn item(s: &str, at: usize) -> &str {
    let (mut deep, mut inner, mut text, mut skip) = (0, 0, false, 0);
    for (i, c) in s[at..].char_indices() {
        if i < skip {
            continue;
        }
        let rest = &s[at + i..];
        if text {
            skip = i + 1 + (c == '\\') as usize;
            text = c != '"';
            continue;
        }
        if let Some(n) = ["'{'", "'}'", "';'", "'\"'", "'\\''", "'\\\\'"].iter().find(|x| rest.starts_with(**x)) {
            skip = i + n.len();
            continue;
        }
        match c {
            '"' => {
                text = true;
                continue;
            }
            '{' => deep += 1,
            '}' => deep -= 1,
            ';' if deep == 0 && inner <= 0 => {}
            '(' | '[' => {
                inner += 1;
                continue;
            }
            ')' | ']' => {
                inner -= 1;
                continue;
            }
            _ => continue,
        }
        if deep == 0 {
            return &s[at..=at + i];
        }
    }
    panic!("no end: {:.80}", &s[at..]);
}
/// The parts between commas that are not inside of brackets.
fn parts(s: &str) -> Vec<&str> {
    let (mut deep, mut from, mut out) = (0, 0, vec![]);
    for (i, c) in s.char_indices() {
        match c {
            '(' | '[' | '{' | '<' => deep += 1,
            ')' | ']' | '}' | '>' => deep -= 1,
            ',' if deep == 0 => {
                out.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out
}
/// Name and type of each field of `struct NAME`.
fn fields<'a>(all: &'a [String], name: &str) -> BTreeMap<&'a str, &'a str> {
    let head = format!("struct {name}{{");
    let mut out = BTreeMap::new();
    for s in all {
        for (at, _) in s.match_indices(&head) {
            let body = &item(s, at)[head.len()..];
            for mut f in parts(&body[..body.len() - 1]) {
                while f.starts_with("#[") {
                    f = &f[f.find(']').unwrap() + 1..];
                }
                f = f.strip_prefix("pub(crate)").or(f.strip_prefix("pub ")).unwrap_or(f);
                if let Some((n, t)) = f.split_once(':') {
                    // With and without the feature `native` a field may have two types.
                    out.entry(n).and_modify(|_| panic!("{name}.{n} twice")).or_insert(t);
                }
            }
        }
    }
    out
}

/// Without the modules that are only there for tests, or stand in for a machine in them.
pub fn shipped(mut s: String) -> String {
    for head in ["#[cfg(test)]mod ", "#[cfg(test)]pub mod ", "pub mod fake{"] {
        while let Some(at) = s.find(head) {
            let n = item(&s, at).len();
            s.replace_range(at..at + n, "");
        }
    }
    s
}
/// What is written with an `Enc` outside of a function `encode`: heads of files and records of the log. From where it is made through the
/// end of its block, each statement that hands something to it.
fn written(s: &str) -> Vec<String> {
    let own: Vec<_> = s.match_indices("fn encode(").map(|(at, _)| at..at + item(s, at).len()).collect();
    let mut out = vec![];
    for at in s.match_indices("Enc(").chain(s.match_indices("Enc::default()")).map(|x| x.0) {
        if own.iter().any(|o| o.contains(&at)) || s[..at].ends_with("struct ") {
            continue;
        }
        let from = s[..at].rfind([';', '{', '}']).map_or(0, |i| i + 1);
        // What is handed to it later would not be found.
        assert!(!s[from..at].starts_with("let("), "an Enc needs a `let` of its own: {}", &s[from..at]);
        let name = s[from..at].strip_prefix("let mut ").and_then(|x| x.strip_suffix('='));
        // To the end of the block, or of the bracket it is in.
        let mut deep = 0;
        let end = s[at..].find(|c| {
            deep += matches!(c, '(' | '[' | '{') as i32 - matches!(c, ')' | ']' | '}') as i32;
            deep < 0 || name.is_none() && deep == 0 && matches!(c, ',' | ';')
        });
        let block = &s[at..at + end.expect("a block ends")];
        let Some(name) = name else {
            out.push(block.into());
            continue;
        };
        let (first, uses) = (format!("{name}."), format!("&mut {name})"));
        let mine = block.split(';').enumerate().filter(|(i, l)| {
            let l = l.rsplit(['{', '}']).next().unwrap();
            *i == 0 || l.starts_with(&first) || l.contains(&uses)
        });
        out.push(mine.map(|x| x.1).collect::<Vec<_>>().join(";"));
    }
    out
}
/// Each function that writes numbers down, and the constants named.
pub fn writers(s: &str, consts: &[&str]) -> Vec<String> {
    let all =
        s.match_indices("fn ").filter(|(at, _)| !s[..*at].ends_with(|c: char| c.is_alphanumeric() || c == '_')).map(|(at, _)| item(s, at));
    let mut out: Vec<String> =
        all.filter(|f| f.contains(".to_le_bytes") && (f.contains("extend") || f.contains("copy_from_slice"))).map(String::from).collect();
    for c in consts {
        let at = s.find(&format!("const {c}:")).unwrap_or_else(|| panic!("no constant {c}"));
        out.push(item(s, at).into());
    }
    out
}
/// The numbers in the records of the store.
const TREE: &[&str] = &["LAYOUT", "STATE", "HEAD", "DROP", "MARK", "GEN", "ZERO", "GONE", "PG"];
/// Writers of what is never stored: messages to the broker, which is always of the same version.
const ELSEWHERE: &[&str] = &["net/src/proto.rs"];

pub fn layout(files: &[(String, String)]) -> String {
    let all: Vec<String> = files.iter().map(|(_, s)| shipped(squeeze(s))).collect();
    let mut out = vec![];
    for ((file, _), s) in files.iter().zip(&all) {
        let codec = file.ends_with("codec.rs");
        let mut list = |name: &str, names: &str| {
            let have = fields(&all, name);
            let with: Vec<String> = parts(names)
                .iter()
                .map(|f| format!("{f}:{}", have.get(f).unwrap_or_else(|| panic!("{name} has no field {f}, or not one per line"))))
                .collect();
            out.push(format!("{name}{{{}}}", with.join(",")));
        };
        for (at, _) in s.match_indices("codec!(struct ") {
            let it = item(s, at + 14);
            let (name, f) = it.split_once('{').unwrap();
            list(name, &f[..f.len() - 1]);
        }
        if let Some(at) = s.find("macro_rules!fields{").filter(|_| codec) {
            let it = item(s, at);
            let from = it.find("$do!(").unwrap() + 5;
            list("Machine", &it[from..from + it[from..].find(')').unwrap()]);
        }
        for (at, _) in s.match_indices("codec!(enum ") {
            let (it, name) = (item(s, at + 12), s[at + 12..].split('{').next().unwrap());
            out.push(it.into());
            let head = format!("enum {name}{{");
            out.extend(
                all.iter().filter_map(|s| s.match_indices(&head).map(|m| item(s, m.0)).find(|t| !t.contains("=>"))).map(String::from),
            );
        }
        if ELSEWHERE.iter().any(|e| file.ends_with(e)) {
            continue;
        }
        if file.ends_with("storage/src/tree.rs") {
            out.extend(writers(s, TREE));
            continue;
        }
        if file.contains("base-server/src/") || STORED.iter().any(|f| file.ends_with(f)) {
            out.extend(written(s));
        }
        let words: &[&str] = if codec {
            &["fn enc", "fn put", "const VERSION", "const MAGIC"]
        } else if file.ends_with("storage/src/wal.rs") {
            &["impl Enc{", "fn frame("]
        } else if file.ends_with("storage/src/image.rs") {
            &["impl Iterator for Records{", "const PAGES", "const COMMIT"]
        } else {
            &["fn enc(", "fn encode(", "pub mod rec{"]
        };
        for w in words {
            out.extend(s.match_indices(w).map(|(at, _)| item(s, at).to_string()));
        }
    }
    out.sort();
    out.join("\n")
}
/// FNV-1a.
pub fn hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}
/// Writers that were written anew and still write the same bytes: the hash since then, and the one before, whose name stays. Otherwise an
/// upgrade would refuse every stored session. Any further change to what is stored makes another hash, and the entry counts no more.
/// Only for changes that were tried: directories written by the version before were read by this one (tests/upgrade.py).
const SAME: &[(u64, u64)] = &[
    // 27 December 2026: `mote_cpu` became `mote_engine`, and one field has its name in its type.
    (0x868c_1041_8c6b_f4c4, 0x95d0_8358_1a26_2776),
    // 28 December 2026: the crates got the names of the parts, and two of them stand in what is hashed.
    (0x5ece_7fe5_86d8_f5cb, 0xb008_aa86_7d3b_c1d1),
    // The rename for the publication: the crates' names stand in what is hashed.
    (0xd47a_906a_abff_9b2b, 0xb008_aa86_7d3b_c1d1),
    // 1 January 2027, #304: the head of a state in the log is made in `log_head`, and its variable is called `e` there, not `head`.
    (0xcb5f_40f8_7f0e_883f, 0x676d_7314_6119_6bc8),
    // 2 January 2027: `Machine::encode` and `decode` first ask whether the machine rests, and a machine that is read has a field that is not
    // stored (`driven`).
    (0x0e87_936a_785b_591e, 0xfe0b_4c04_2cc6_7ca7),
    // 2 January 2027, #227: `fetch_update` became `try_update`, `chunks_exact` became `as_chunks`, and similar renames for rustc 1.100's
    // new lints; every writer writes the same bytes as before.
    (0xa037_18d8_26f9_f89a, 0xfe0b_4c04_2cc6_7ca7),
];
/// The name of the layout that is stored now. A change of what is stored gets a new one, here, in the same change. A change that only
/// writes the same bytes in another way (another name for a variable, a writer moved into a function) keeps it, with an entry in `SAME`,
/// once tests/upgrade.py has shown that the directories of the version before are read. tests/layout.rs fails when neither was done.
#[allow(dead_code)] // the build script has no use for it.
pub const NAME: u64 = 0xfe0b_4c04_2cc6_7ca7;
/// The name of a layout.
#[allow(dead_code)]
pub fn name(s: &str) -> u64 {
    let h = hash(s);
    SAME.iter().find(|x| x.0 == h).map_or(h, |x| x.1)
}
/// Files of the storage crate that were the server's and are read as such: what they write is stored.
const STORED: &[&str] = &["storage/src/wal.rs", "storage/src/image.rs"];
pub const SOURCES: &[&str] = &[
    "flurry/src",
    "fs/src",
    "crystal/src",
    "net/src",
    "base-server/src",
    "storage/src/tree.rs",
    "storage/src/wal.rs",
    "storage/src/image.rs",
];
/// The files that decide, from the directory of the crates.
pub fn sources(crates: &std::path::Path) -> Vec<(String, String)> {
    let (mut l, mut todo) = (vec![], SOURCES.iter().map(|d| crates.join(d)).collect::<Vec<_>>());
    while let Some(p) = todo.pop() {
        if p.is_dir() {
            todo.extend(std::fs::read_dir(p).unwrap().map(|e| e.unwrap().path()));
        } else if p.extension().is_some_and(|e| e == "rs") {
            l.push(p);
        }
    }
    l.sort();
    l.into_iter().map(|p| (p.to_str().unwrap().into(), std::fs::read_to_string(&p).unwrap())).collect()
}
