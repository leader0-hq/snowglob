//! Sessions: making, listing and deleting them, and what they hold on the disk.
use super::*;

impl Api {
    /// Who holds what on the server's disk.
    pub(super) fn disk(&self) -> J {
        let hub = &self.hub;
        let h = hub.keep().map(|k| k.holdings()).unwrap_or_default();
        let cells: Vec<_> = hub.cells.read().unwrap_or_else(|e| e.into_inner()).values().filter(|c| c.durable).cloned().collect();
        let mut sessions: Vec<(u64, J)> = cells
            .iter()
            .map(|c| {
                // Files belong to one session; the pages of a tree may belong to several.
                let own = c.share.own();
                let alone = h.sessions.get(&c.sid).map_or(own, |n| n.1);
                let j = obj! {
                    "session_id" => c.name.as_str(), "key_id" => Some(c.share.key_id()).filter(|k| !k.is_empty()), "stored_kib" => c.share.all() / 1024,
                    "alone_kib" => alone / 1024, "limit_kib" => Some(c.share.max() / 1024).filter(|n| *n > 0),
                };
                (alone, j)
            })
            .collect();
        sessions.sort_by_key(|s| std::cmp::Reverse(s.0));
        let points: Vec<J> = lock(&hub.forks)
            .iter()
            .filter(|t| t.base.is_some())
            .map(|t| {
                let used_by =
                    cells.iter().filter(|c| c.template.stands_on(t)).map(|c| J::from(c.name.as_str())).take(100).collect::<Vec<_>>();
                let alone = h.points.get(&t.id).map_or(t.share.own(), |n| n.1);
                obj! {"stored_kib" => t.share.own() / 1024, "alone_kib" => alone / 1024, "used_by" => used_by}
            })
            .collect();
        let keys = hub
            .accounts()
            .iter()
            .map(|k| {
                obj! {"key_id" => k.id(), "stored_kib" => k.used() / 1024, "limit_kib" => Some(k.max() / 1024).filter(|n| *n > 0)}
            })
            .collect::<Vec<_>>();
        obj! {
            "keys" => keys, "sessions" => sessions.into_iter().map(|s| s.1).collect::<Vec<_>>(), "copy_points" => points,
            "store" => h.room.map(|(used, all)| obj! {"used_kib" => used / 1024, "size_kib" => all / 1024}),
        }
    }
    pub(super) fn sessions(&self) -> Result<Vec<J>, Fail> {
        let mut v: Vec<_> = self.hub.cells.read().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        self.stored(None, self.hub.left(None))?;
        last_used_first(&mut v, |c| &c.used_ns);
        Ok(v.iter().map(|c| session_json(c, durability(&self.hub, c))).collect())
    }
    /// All of them, and apart those that can't be read and those that only another kind of processor can go on with.
    pub(super) fn listing(&self) -> Reply {
        let mut j = obj! {"sessions" => self.sessions()?};
        let bad: Vec<J> = lock(&self.hub.damaged).keys().map(|n| J::from(&**n)).collect();
        let away: Vec<J> = self.hub.elsewhere.iter().map(|(n, why)| obj! {"session_id" => n.as_str(), "why" => why.as_str()}).collect();
        if let J::Obj(o) = &mut j {
            o.extend(
                [("damaged", bad), ("not_usable_here", away)].into_iter().filter(|l| !l.1.is_empty()).map(|(n, l)| (n.into(), J::Arr(l))),
            );
        }
        Ok((200, j))
    }
    /// `key`: whose session it will be, if anybody's.
    /// `w`: what the door let through, for a demo token (`key`) as such.
    pub(super) fn create(&self, w: Create, key: Option<&Arc<Key>>) -> Result<(Arc<Cell>, bool), Fail> {
        let demo = key.filter(|k| k.expires_unix.is_some());
        let t = self.template(w.template())?;
        let name_owned: Option<String> = w.name().map(|n| n.as_str().to_string());
        let made;
        let name = match (demo, name_owned.as_deref()) {
            (None, n) => n,
            (Some(_), Some(n)) if n.starts_with("demo-") => Some(n),
            (Some(_), Some(_)) => return fail(403, NOT_YOURS),
            (Some(_), None) => {
                made = format!("demo-{}", hex(&random::<8>()));
                Some(&*made)
            }
        };
        let env = w.env().pairs().to_vec();
        let mut limits = limits(w.limits(), Limits::default());
        if demo.is_some() {
            limits = limits.under(Limits { idle_s: 900, cpu_s: 600, ..Default::default() });
        }
        let wish = w.network().map(|n| n.text().to_string());
        let access = Access::new(self.hub.cfg.outbound.as_deref(), None, wish).map_err(|e| (400, format!("'network': {e}")))?;
        if demo.is_some() && access.is_some() {
            return fail(403, "demo sessions have no network");
        }
        // Held until the new session is in it: before that nobody could tell that it's a visitor's.
        let mut held = demo.map(|_| lock(&self.demo));
        if let (Some(g), Some(k), Some(n)) = (&mut held, demo, name) {
            g.retain(|n, o| o.0 != k.id || self.hub.cell(n).is_some_and(|c| c.sid == o.1));
            if self.hub.cell(n).is_none() && g.values().filter(|o| o.0 == k.id).count() >= 16 {
                return fail(429, "too many demo sessions");
            }
        }
        let (cell, new, lsn) = self.hub.create(name, &t, &env, limits, access, demo.is_none(), key.map_or("", |k| k.owner()))?;
        if let (Some(mut g), Some(k), true) = (held.take(), demo, new) {
            g.insert(cell.name.clone(), (k.id.clone(), cell.sid));
        }
        drop(held);
        match demo {
            Some(k) if self.visitor(&cell).as_ref() != Some(&k.id) => return fail(403, NOT_YOURS),
            None if !new => self.not_a_visitors(&cell)?,
            _ => {}
        }
        self.commit(&cell, lsn)?;
        Ok((cell, new))
    }
    /// Before somebody with a real key takes this session for the one they asked for: a visitor's is deleted with the visitor's token.
    pub(super) fn not_a_visitors(&self, c: &Cell) -> Result<(), Fail> {
        if self.visitor(c).is_some() {
            fail(409, format!("'{}' is a demo visitor's session, which is deleted soon", c.name))
        } else {
            Ok(())
        }
    }
    pub(super) fn delete_session(&self, name: &str) -> Result<(), Fail> {
        if self.hub.sound(name).is_err() {
            let n = name.to_string();
            return match self.on_clerk(move |h| h.delete_damaged(&n))? {
                Some(lsn) => self.stored(None, lsn),
                None => self.hub.sound(name),
            };
        }
        let cell = self.cell(name)?;
        let r = self.ask(&cell, Msg::Delete);
        if r.as_ref().is_err_and(|e| e.0 == 503) {
            return r.map(|_| ());
        }
        // Also if this could not be stored yet: the machine is gone, and its files follow when it is.
        self.hub.forget(&cell);
        lock(&self.demo).remove(name);
        r.map(|_| ())
    }
}
