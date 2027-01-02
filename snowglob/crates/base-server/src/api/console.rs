//! The console's own endpoints: signing in, keys, usage, the playground and bursts.
use super::*;

impl Api {
    pub(super) fn console<S: Read + Write>(&self, req: &Request, k: Console, c: &mut Conn<S>, t0: Instant) -> Option<Reply> {
        let hub = &self.hub;
        // Open endpoints.
        match k {
            Console::Login => {
                let token = match door::console::login(&req.body) {
                    Ok(t) => t,
                    Err(e) => return Some(Err(e)),
                };
                // Another page may not sign somebody in either. Programs send no `Origin`.
                if req.header("origin").is_some() && !self.page_is_ours(req) {
                    return Some(fail(403, "cross-origin request refused"));
                }
                let key = token.and_then(|t| hub.auth.lookup(&t)).filter(|k| k.expires_unix.is_none());
                let Some(key) = key else {
                    // Another tenant's key, maybe: a browser signs in on the connection on which it has loaded the page.
                    if hub.cfg.behind_front && c.served > 0 {
                        c.close();
                        return Some(Err((421, NOT_THIS_CONNECTION.into())));
                    }
                    // No pause: it would hold a thread that others need, and a key has 192 random bits. Nobody guesses one.
                    return Some(fail(401, "that is not a valid token"));
                };
                if let Err(e) = manager(&key) {
                    return Some(Err(e));
                }
                let cookie = format!("{}~{}~{}", key.tenant, hex(&random::<32>()), hub.cfg.tag);
                let (mut l, now) = (lock(&self.logins), now_s());
                let mut mine: Vec<_> = l.iter().filter(|(_, v)| v.0 == key.id).map(|(h, v)| (v.2, *h)).collect();
                mine.sort_unstable();
                for (_, h) in &mine[..mine.len().saturating_sub(SIGN_INS - 1)] {
                    self.sign_out(&mut l, h);
                }
                // The front remembers no more of one tenant.
                while l.len() >= crate::front::SIGNED_IN_MAX {
                    let Some(oldest) = l.iter().min_by_key(|(_, v)| v.2).map(|(h, _)| *h) else { break };
                    self.sign_out(&mut l, &oldest);
                }
                let h = sha256(cookie.as_bytes());
                if self.front.get().is_some_and(|f| !f.signed_in(&h, &key.hash)) {
                    return Some(fail(503, "the server is busy; sign in again"));
                }
                l.insert(h, (key.id.clone(), now + COOKIE_LIFE, self.signed_in.fetch_add(1, Relaxed)));
                drop(l);
                let v = format!(
                    "{COOKIE}={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={COOKIE_LIFE}{}",
                    secure(req, hub.cfg.public.as_deref())
                );
                c.json_with(200, &[("Set-Cookie", v)], &obj! {"ok" => true});
                return None;
            }
            Console::Logout => {
                if let Err(e) = door::nothing(&req.body) {
                    return Some(Err(e));
                }
                if req.header("origin").is_some() && !self.page_is_ours(req) {
                    return Some(fail(403, "cross-origin request refused"));
                }
                if let Some(Shown::Cookie(v)) = shown(req) {
                    self.sign_out(&mut lock(&self.logins), &sha256(v.as_bytes()));
                }
                // The connection belongs to the tenant that was signed in.
                if hub.cfg.behind_front {
                    c.close();
                }
                let v = format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}", secure(req, hub.cfg.public.as_deref()));
                c.json_with(200, &[("Set-Cookie", v)], &obj! {"ok" => true});
                return None;
            }
            Console::Me => {
                let k = self.identify(req).ok().filter(|k| k.expires_unix.is_none());
                let l = &hub.auth.limits;
                return Some(Ok((
                    200,
                    match k {
                        None => obj! {"authenticated" => false},
                        Some(k) => obj! {"authenticated" => true, "user" => obj! {
                            "name" => k.tenant.as_str(), "tenant_id" => k.tenant.as_str(), "tier" => "local", "admin" => k.admin,
                            "limits" => obj! {
                                "rate_limit_rps" => l.rps, "burst_capacity" => l.burst, "max_in_flight" => l.in_flight,
                                "max_active_keys" => l.max_keys,
                            },
                        }},
                    },
                )));
            }
            Console::DemoToken => {
                if !hub.cfg.demo {
                    return Some(fail(404, "the demo is switched off; start the server with --demo"));
                }
                let live: Vec<_> = hub.auth.all().into_iter().filter(|k| k.expires_unix.is_some_and(|e| e > now_s())).collect();
                let mut from = lock(&self.visitors);
                from.retain(|id, _| live.iter().any(|k| k.id == *id));
                // Nobody gets more than half of what is left, so there is something left for the next.
                let source = self.source(req, c.source);
                let mine = from.values().filter(|s| **s == source).count();
                // The control of a test (PK_DEMO=often): one visitor may ask as often as it likes, as S2 of the first outside review found it.
                let often = snowglob_flake::switch("PK_DEMO").is_ok_and(|v| v == "often");
                if from.len() >= DEMO_KEYS || (mine > 0 && mine >= (DEMO_KEYS - from.len()) / 2 && !often) {
                    return Some(fail(429, "too many demo visitors right now"));
                }
                let (secret, k) = hub.auth.add("demo", false, Some((DEMO_LIFE, DEMO)));
                from.insert(k.id.clone(), source);
                return Some(Ok((200, obj! {"token" => secret, "expires_at_unix" => k.expires_unix, "api_base" => ""})));
            }
            Console::Comparison => {
                let j = match self.comparison() {
                    Ok(j) => j,
                    Err(e) => return Some(Err(e)),
                };
                // Anybody may ask, without a key: the name of the host is not for them, also not from a comparison that an older
                // version of `snowglob bench --save` wrote with it.
                let none = obj! {"measured_at" => J::Null, "host" => J::Null, "method" => J::Null, "rows" => Vec::<J>::new()};
                let mut j = Arc::unwrap_or_clone(j).unwrap_or(none);
                // The control of a test (PK_CONSOLE=host): a saved comparison is served as it is, as before.
                let kept = snowglob_flake::switch("PK_CONSOLE").is_ok_and(|v| v == "host");
                if let (J::Obj(o), false) = (&mut j, kept) {
                    o.retain(|(k, _)| k != "host");
                    o.push(("host".into(), J::Null));
                }
                return Some(Ok((200, j)));
            }
            _ => {}
        }
        let (key, _pass) = self.admit(req, c)?;
        if key.expires_unix.is_some() {
            return Some(fail(403, "demo tokens cannot use the console"));
        }
        if matches!(
            k,
            Console::Usage | Console::Stats | Console::Sessions | Console::DeleteSession(_) | Console::Playground | Console::Burst
        ) {
            if let Err(e) = manager(&key) {
                return Some(Err(e));
            }
        }
        let mine = |k: &&Arc<Key>| k.tenant == key.tenant && k.expires_unix.is_none();
        Some(match k {
            Console::Keys => manager(&key).map(|_| {
                let all = hub.auth.all();
                let keys = all.iter().filter(mine).filter(|k| !k.admin).map(|k| {
                    obj! {
                        "key_id" => k.id.as_str(), "prefix" => k.prefix.as_str(), "label" => k.label.as_str(),
                        "active" => k.active.load(Relaxed), "rate_limit_rps" => k.limits.rps, "max_in_flight" => k.limits.in_flight,
                        "requests_total" => k.requests.load(Relaxed), "created_unix" => k.created_unix,
                    }
                });
                (200, obj! {"keys" => keys.collect::<Vec<_>>()})
            }),
            Console::MakeKey => door::console::key_ask(&req.body).and_then(|(label, manage)| {
                operator(&key)?;
                manager(&key)?;
                let made = self.on_clerk(move |h| h.auth.make_with(&label, false, manage))?;
                let (secret, k) = made.map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        (409, e.to_string())
                    } else {
                        (507, format!("cannot save the key: {e}"))
                    }
                })?;
                Ok((200, obj! {"api_key" => secret, "key_id" => k.id.as_str()}))
            }),
            Console::RevokeKey(id) => operator(&key).and_then(|_| manager(&key)).and_then(|_| {
                let all = hub.auth.all();
                let k = all.iter().filter(mine).find(|k| k.id == id && !k.admin).cloned().ok_or((404, "no such key".to_string()))?;
                // At once, whether it can be stored or not.
                k.end();
                let saved = self.on_clerk(move |h| h.auth.revoke(&k.id))?;
                saved.map(|_| (200, obj! {})).map_err(|e| (507, format!("revoked until restart; cannot save: {e}")))
            }),
            Console::Usage => {
                let st = &hub.stats;
                let avg = |sum: &std::sync::atomic::AtomicU64, n: u64| {
                    sum.load(Relaxed).checked_div(n).map_or(J::Null, |x| J::Num(x as f64 / 1e3))
                };
                let (b, e) = (st.boots.load(Relaxed), st.execs.load(Relaxed));
                #[allow(unused_mut)]
                let mut u = obj! {
                    "requests_total" => st.requests.load(Relaxed), "errors_total" => st.errors.load(Relaxed),
                    "rate_limited_total" => hub.auth.denied.load(Relaxed),
                    "active_keys" => hub.auth.all().iter().filter(mine).filter(|k| k.active.load(Relaxed) && !k.admin).count(),
                    "avg_summon_us" => avg(&st.summon_ns, b), "avg_exec_us" => avg(&st.exec_ns, e), "avg_wal_us" => avg(&st.wal_ns, e),
                    "avg_summon_ns" => st.summon_ns.load(Relaxed).checked_div(b), "undeleted" => hub.keep().map_or(0, |k| k.undeleted()),
                };
                if let J::Obj(v) = &mut u {
                    v.push(("places_unwiped".into(), snowglob_flurry::host::UNWIPED.load(Relaxed).into()));
                }
                Ok((200, obj! {"usage" => u}))
            }
            Console::Stats => Ok((200, self.stats())),
            Console::Sessions => self.listing(),
            Console::DeleteSession(n) => self.delete_session(n).map(|_| (200, obj! {"deleted" => n})),
            Console::Templates(t) => template_change(&t, &key).and_then(|_| self.templates(t, req)),
            Console::Playground => door::console::playground(&req.body).and_then(|p| self.playground(p, &key, t0)),
            Console::Burst => door::console::burst(&req.body, self.hub.cfg.burst_max).and_then(|n| self.burst(n, &key)),
            // Open, and answered above.
            Console::Login | Console::Logout | Console::Me | Console::DemoToken | Console::Comparison => fail(404, "no such endpoint"),
            Console::NoEndpoint => fail(404, "no such endpoint"),
        })
    }
    /// What `snowglob bench --save` left, if it did. Anybody may ask, without a key, and the clerk does the file work of everybody:
    /// so however many ask, it has one reading to do for them at a time. That one is for all who asked before it began.
    pub(super) fn comparison(&self) -> Result<Arc<Option<J>>, Fail> {
        let (tx, rx) = mpsc::channel();
        let first = {
            let mut g = lock(&self.comparison_for);
            g.push(tx);
            g.len() == 1
        };
        if first {
            let who = self.comparison_for.clone();
            self.hub.defer(move |h| {
                // Before the file is read: who comes from now on gets the next reading.
                let who = std::mem::take(&mut *lock(&who));
                let read = || J::parse(&std::fs::read(h.cfg.data.as_ref()?.join("comparison.json")).ok()?).ok();
                let j = Arc::new(read());
                who.iter().for_each(|t| _ = t.send(j.clone()));
            });
        }
        rx.recv_timeout(Duration::from_secs(60)).map_err(|_| (503, "the clerk did not answer".to_string()))
    }
    /// Where a request comes from (`auth::source`).
    pub(super) fn source(&self, r: &Request, from: u64) -> u64 {
        snowglob_base_edge::auth::source(r, from, &self.hub.cfg.proxies)
    }
    /// A machine as any other of this key: thrown away after the request, or a session as `create_if_missing` makes one.
    pub(super) fn playground(&self, p: door::console::Play, key: &Arc<Key>, t0: Instant) -> Reply {
        let code = p.code();
        let (name, wish) = match p.session().cloned() {
            None => (format!("play-{}", hex(&random::<6>())), "ephemeral"),
            Some(n) => (n, "create_if_missing"),
        };
        let target = match wish {
            "ephemeral" => Target::Ephemeral(TemplateWish::default_one()),
            _ => Target::OrMake(Create::named(&name, key.expires_unix.is_some())),
        };
        let (cell, ephemeral) = self.target(&name, Ok(&target), key)?;
        self.room(&cell, ephemeral)?;
        let kind = if cell.template.python.is_some() {
            OpKind::Rpc { code: Some(code.into()), payload: None, env: vec![] }
        } else {
            OpKind::Exec { cmd: code.into(), env: vec![] }
        };
        let (d, wal) = self.run(&cell, Call { kind, timeout: Duration::from_secs(10) }, ephemeral, t0)?;
        let mut j = obj! {
            "session_id" => name, "backend_id" => backend_id(), "output" => d.output.as_str(), "exit_code" => d.code,
            "summon_us" => d.summon_ns as f64 / 1e3, "exec_us" => d.exec_ns as f64 / 1e3, "wal_sync_us" => wal as f64 / 1e3,
            "summon_ns" => d.summon_ns, "exec_ns" => d.exec_ns,
        };
        if let Some(e) = &d.error {
            j.push("error", e.as_str());
        }
        Ok((200, j))
    }
    /// Boot `count` machines for real: each is cloned, runs a command to completion and is freed.
    pub(super) fn burst(&self, n: usize, key: &Arc<Key>) -> Reply {
        {
            let mut g = lock(&self.last_burst);
            if g.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                return fail(429, "one burst per second");
            }
            *g = Some(Instant::now());
        }
        let t = self.hub.template("default")?;
        let r = burst(&self.hub, &t, n, key.owner());
        self.hub.stats.capacity.fetch_max((n as f64 / r.wall.as_secs_f64()) as u64, Relaxed);
        let us = |v: &[u64]| J::Arr(v.iter().map(|x| J::Num(*x as f64 / 1e3)).collect());
        let pct = |f: f64| {
            let mut s = r.summon.clone();
            s.sort_unstable();
            pick(&s, 0.5).map_or(J::Null, |_| {
                obj! {
                    "p50" => pick(&s, 0.5).unwrap() as f64 / f, "p95" => pick(&s, 0.95).unwrap() as f64 / f,
                    "p99" => pick(&s, 0.99).unwrap() as f64 / f, "max" => *s.last().unwrap() as f64 / f,
                }
            })
        };
        Ok((
            200,
            obj! {
                "count" => n, "failed" => n - r.summon.len(), "wall_us" => r.wall.as_nanos() as f64 / 1e3,
                "samples_us" => us(&r.summon), "samples_ns" => J::Arr(r.summon.iter().map(|x| J::from(*x)).collect()),
                "done_us" => us(&r.done), "hosts" => obj! {backend_id() => r.summon.len()},
                "summon_us" => pct(1e3), "summon_ns" => pct(1.0),
            },
        ))
    }
    pub(super) fn stats(&self) -> J {
        let hub = &self.hub;
        let cells = hub.cells.read().unwrap_or_else(|e| e.into_inner());
        let awake = cells.values().filter(|c| c.mode() != "asleep").count();
        obj! {
            "boots_per_sec" => hub.stats.rate(), "capacity_per_sec" => hub.stats.capacity.load(Relaxed).max(1),
            "boots_total" => hub.stats.boots.load(Relaxed), "crashes_total" => hub.stats.crashes.load(Relaxed), "sessions" => cells.len(), "machines_asleep" => cells.len() - awake,
            "machines_running" => awake, "live_frames_kib" => snowglob_flake::resident() * 4, "processes_kib" => crate::room::processes(), "memory_left_kib" => hub.room.left().map_or(J::Null, J::from), "workers" => hub.sched.slots(),
            "pause" => obj! {"sent" => hub.pause.sent.load(Relaxed), "back" => hub.pause.back.load(Relaxed), "ended" => hub.pause.ended.load(Relaxed), "sent_kib" => hub.pause.kib.load(Relaxed), "in_line" => hub.pause.lined.load(Relaxed)},
            "burst" => obj! {"max_count" => hub.cfg.burst_max, "cooldown_s" => 1},
        }
    }
}

pub fn pick(sorted: &[u64], q: f64) -> Option<u64> {
    sorted.get(((sorted.len() as f64 * q) as usize).min(sorted.len().checked_sub(1)?)).copied()
}
pub struct Burst {
    /// Dispatch to first guest instruction, per machine.
    pub summon: Vec<u64>,
    /// Start of the burst to the command's result, per machine.
    pub done: Vec<u64>,
    pub wall: Duration,
}
/// Boot `n` machines of `owner` on all workers; each runs a trivial command to completion.
pub fn burst(hub: &Arc<Hub>, t: &Arc<Template>, n: usize, owner: &str) -> Burst {
    let (start, ch) = (Instant::now(), Arc::new(Chan::default()));
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..hub.sched.slots() {
        let (hub2, t, ch, next, owner) = (hub.clone(), t.clone(), ch.clone(), next.clone(), owner.to_string());
        hub.sched.job(Box::new(move || {
            while next.fetch_add(1, Relaxed) < n {
                let reply = Arc::new(Chan::default());
                let kind = if t.python.is_some() {
                    OpKind::Rpc { code: Some("print(6*7)".into()), payload: None, env: vec![] }
                } else {
                    OpKind::Exec { cmd: "echo 42".into(), env: vec![] }
                };
                let t0 = Instant::now();
                let Ok(cell) = hub2.ephemeral(&t, &[], &owner) else {
                    ch.send(None);
                    continue;
                };
                let op = Op { kind, timeout: Duration::from_secs(30), t0, stream: false, ephemeral: true, reply: reply.clone() };
                cell.send(&hub2, Msg::Op(op), Mode::Job);
                let r = match reply.recv(Duration::from_secs(40)) {
                    Some(Out::Done(d)) if d.code == 0 && d.output == "42\n" => Some((d.summon_ns, start.elapsed().as_nanos() as u64)),
                    _ => None,
                };
                ch.send(r);
            }
        }));
    }
    let got: Vec<_> = (0..n).filter_map(|_| ch.recv(Duration::from_secs(60)).flatten()).collect();
    Burst { summon: got.iter().map(|g| g.0).collect(), done: got.iter().map(|g| g.1).collect(), wall: start.elapsed() }
}
