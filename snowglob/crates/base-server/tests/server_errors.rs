#[allow(dead_code, unused_imports)]
mod serving;
use serving::*;

struct Answer<'a> {
    status: u16,
    head: &'a str,
    body: &'a [u8],
}

fn answer(raw: &str) -> Answer<'_> {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no complete HTTP head: {raw:?}"));
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    Answer { status, head, body: body.as_bytes() }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn check(raw: &str, status: u16) -> J {
    let a = answer(raw);
    assert_eq!(a.status, status, "{raw:?}");
    assert_eq!(header(a.head, "content-type"), Some("application/json"), "{raw:?}");
    assert_eq!(header(a.head, "content-length").and_then(|v| v.parse::<usize>().ok()), Some(a.body.len()), "{raw:?}");
    let j = J::parse(a.body).unwrap_or_else(|e| panic!("{e}: {raw:?}"));
    assert_eq!(j.get("ok"), &J::Bool(false), "{raw:?}");
    assert!(j.get("error").str().is_some_and(|e| !e.is_empty()), "{raw:?}");
    if status == 429 || status == 503 {
        let after = j.get("retry_after_s").u64().unwrap_or_else(|| panic!("no retry_after_s: {raw:?}"));
        assert!(after > 0, "{raw:?}");
        assert_eq!(header(a.head, "retry-after").and_then(|v| v.parse::<u64>().ok()), Some(after), "{raw:?}");
    } else {
        assert_eq!(header(a.head, "retry-after"), None, "{raw:?}");
        assert_eq!(j.get("retry_after_s"), &J::Null, "{raw:?}");
    }
    j
}

fn exchange(port: u16, request: &[u8], timeout: u64) -> String {
    let mut t = TcpStream::connect(("127.0.0.1", port)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(timeout))).unwrap();
    t.write_all(request).unwrap();
    let mut b = vec![];
    let _ = t.read_to_end(&mut b);
    String::from_utf8_lossy(&b).into_owned()
}

fn call(s: &Server, method: &str, path: &str, key: Option<&str>, body: &[u8]) -> String {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    if let Some(key) = key {
        head.push_str(&format!("Authorization: Bearer {key}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    exchange(s.port, &request, 15)
}

fn expect(s: &Server, method: &str, path: &str, key: Option<&str>, body: &[u8], status: u16) -> J {
    let raw = call(s, method, path, key, body);
    check(&raw, status)
}

#[test]
fn api_errors_share_the_envelope() {
    let s = Server::new("error-envelope", "delta");
    let key = s.key.as_str();
    let cases: &[(&str, &str, Option<&str>, &[u8], u16)] = &[
        ("GET", "/v1/sessions", None, b"", 401),
        ("GET", "/v1/sessions", Some("wrong"), b"", 401),
        ("GET", "/api/nothing", None, b"", 404),
        ("GET", "/v1/sessions/missing", Some(key), b"", 404),
        ("PUT", "/v1/sessions", Some(key), b"", 405),
        ("GET", "/v1/sessions/a/unknown", Some(key), b"", 405),
        ("GET", "/v1/sessions/a/unknown/deep/more", Some(key), b"", 404),
        ("POST", "/v1/sessions", Some(key), b"{", 400),
        ("POST", "/v1/sessions", Some(key), br#"{"session_id":7}"#, 400),
        ("POST", "/v1/sessions", Some(key), br#"{"session_id":"../bad"}"#, 400),
        ("GET", "/v1/templates/missing", Some(key), b"", 404),
        ("PUT", "/v1/templates", Some(key), b"", 405),
        ("DELETE", "/v1/templates/default", Some(key), b"", 403),
        ("GET", "/api/console/nothing", Some(key), b"", 404),
        ("POST", "/api/console/login", None, br#"{"token":"wrong"}"#, 401),
    ];
    for &(method, path, who, body, status) in cases {
        expect(&s, method, path, who, body, status);
    }

    let login = format!("{{\"token\":\"{key}\"}}");
    let request = format!(
        "POST /api/console/login HTTP/1.1\r\nHost: x\r\nOrigin: http://evil.example\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{login}",
        login.len()
    );
    check(&exchange(s.port, request.as_bytes(), 15), 403);

    let mut c = s.client();
    for name in ["a", "b"] {
        let body = format!("{{\"session_id\":\"{name}\"}}");
        assert_eq!(c.call("POST", "/v1/sessions", body.as_bytes()).unwrap().0, 200);
    }
    expect(&s, "GET", "/v1/sessions/a/files", Some(key), b"", 400);
    expect(&s, "GET", "/v1/sessions/a/files?path=missing", Some(key), b"", 404);
    expect(&s, "POST", "/v1/sessions/a/exec", Some(key), b"{}", 400);
    expect(&s, "POST", "/v1/sessions/a/branch", Some(key), br#"{"name":""}"#, 400);
    expect(&s, "POST", "/v1/sessions/a/checkout", Some(key), br#"{"name":"missing"}"#, 404);
    expect(&s, "POST", "/v1/sessions/a/fork", Some(key), br#"{"session_id":"b"}"#, 409);
    let big = vec![b'x'; (1 << 20) + 1];
    expect(&s, "PUT", "/v1/sessions/a/files?path=big", Some(key), &big, 413);
}

#[test]
fn http_parser_errors_share_the_envelope() {
    let s = Server::new("error-parser", "off");
    let long = format!("GET / HTTP/1.1\r\nHost: x\r\nA: {}\r\n\r\n", "x".repeat(20_000));
    let cases: &[(&str, &[u8], u16)] = &[
        ("malformed request line", b"GET  / HTTP/1.1\r\nHost: x\r\n\r\n", 400),
        ("duplicate Host", b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
        ("HTTP version", b"GET / HTTP/2.0\r\n\r\n", 505),
        ("transfer encoding", b"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n", 501),
        ("body limit", b"POST /v1/sessions HTTP/1.1\r\nHost: x\r\nContent-Length: 8388609\r\n\r\n", 413),
        ("chunk framing", b"POST /v1/sessions HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n\r\n", 400),
        ("head limit", long.as_bytes(), 431),
    ];
    for (name, request, status) in cases {
        let raw = exchange(s.port, request, 15);
        check(&raw, *status);
        assert!(raw.contains("Connection: close"), "{name}: {raw:?}");
    }
}

#[test]
fn door_timeouts_share_the_envelope() {
    let s = Server::new("error-door-timeout", "off");
    let raw = exchange(s.port, b"GET / HTTP/1.1\r\nHost: x\r\n", 15);
    check(&raw, 408);
}

#[test]
fn rate_limits_share_the_envelope_and_retry_delay() {
    let s = Server::new("error-rate-limit", "off");
    let key = s.key.as_str();
    let first = call(&s, "POST", "/api/console/burst", Some(key), br#"{"count":1}"#);
    assert_eq!(answer(&first).status, 200, "{first:?}");
    let second = call(&s, "POST", "/api/console/burst", Some(key), br#"{"count":1}"#);
    check(&second, 429);
}

#[test]
fn unavailable_templates_share_the_envelope_and_retry_delay() {
    let s = Server::new("error-unavailable", "off");
    let key = s.key.as_str();
    let built = call(&s, "POST", "/v1/templates", Some(key), br#"{"name":"broken","image":"127.0.0.1:1/nothing"}"#);
    assert_eq!(answer(&built).status, 202, "{built:?}");
    let used = call(&s, "POST", "/v1/sessions", Some(key), br#"{"session_id":"uses-broken","template":"broken"}"#);
    check(&used, 503);
}

#[test]
fn storage_refusals_share_the_envelope() {
    let mut s = Server::new("error-storage", "delta");
    assert_eq!(exec(&mut s.client(), "old", "echo x").unwrap().0, 0);
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.env("FAKE_TENANT_KIB", "0"));
    expect(&s, "POST", "/v1/sessions", Some(&s.key), br#"{"session_id":"new"}"#, 507);
}

#[test]
fn misdirected_connections_share_the_envelope() {
    let s = Server::new("error-misdirected", "multi");
    let key = tenant(&s, "acme");
    let request = format!(
        "GET /healthz HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\n\r\nGET /healthz HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n"
    );
    let raw = exchange(s.port, request.as_bytes(), 15);
    let body_at = raw.find("\r\n\r\n").unwrap() + 4;
    let length = header(&raw[..body_at], "content-length").unwrap().parse::<usize>().unwrap();
    let second = &raw[body_at + length..];
    check(second, 421);
}

#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn internal_errors_share_the_envelope() {
    let s = Server::new_with("error-internal", "off", |c| _ = c.env("SNOWGLOB_PANIC_SERVER", "1"));
    expect(&s, "POST", "/v1/sessions/a/exec", Some(&s.key), br#"{"command":"x"}"#, 500);
}
