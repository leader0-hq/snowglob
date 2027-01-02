//! Copies of a session.
use super::*;

impl Api {
    pub(super) fn fork(&self, parent: &Arc<Cell>, f: Fork, key: &Arc<Key>) -> Result<J, Fail> {
        let (exact, strict, count, branch) = (f.exact(), f.strict(), f.count(), f.branch().cloned());
        let limits = limits(f.limits(), parent.limits);
        // A copy may reach what its parent may, or less. An exact one would repeat the parent's random numbers and with them the
        // keys of its connections, so it has to ask.
        let access = match (f.network().map(|n| n.text().to_string()), parent.access.as_deref()) {
            (Some(_), None) => return fail(400, "'network': the session itself has none, and a copy cannot have more"),
            (None, _) if exact => None,
            (wish, None) => wish.and(None),
            (wish, p) => Access::new(self.hub.cfg.outbound.as_deref(), p, wish).map_err(|e| (400, format!("'network': {e}")))?,
        };
        let names: Vec<String> = f.names(|| format!("s-{}", hex(&random::<8>())))?.iter().map(|n| n.to_string()).collect();
        names.iter().try_for_each(|n| self.hub.free(Some(n)))?;
        if let Some(n) = names.iter().find(|n| self.hub.cell(n).is_some()) {
            return fail(409, format!("a session named '{n}' exists"));
        }
        names.iter().try_for_each(|n| self.hub.sound(n))?;
        // What the parent holds, its copies hold as well.
        let full = parent.share.no_growth().or_else(|| self.hub.account(key.owner()).filter(|_| parent.durable).and_then(|k| no_more(&k)));
        full.map_or(Ok(()), |why| fail(507, why))?;
        let ch = Arc::new(Chan::default());
        parent.send(&self.hub, Msg::Fork { branch, reply: ch.clone() }, Mode::Net);
        let mut snap = self.wait(&ch)?.map_err(|e| self.missing(parent, e))?;
        let repeats = if exact { vec![] } else { snap.state.vm.repeats() };
        if let Some(why) = crate::session::refusal(&repeats).filter(|_| strict) {
            return fail(409, why);
        }
        // An exact one repeats the secrets by design.
        if !exact {
            self.hub.renew_secrets(parent, &mut snap)?;
        }
        let (p, owner) = (parent.clone(), key.owner().to_string());
        let (cells, lsn) = self.on_clerk(move |h| h.fork(&p, *snap, names, exact, limits, access, &owner))??;
        // One position for all of them, but each may have failed.
        let all = self.commit(parent, lsn).and_then(|_| cells.iter().try_for_each(|f| self.commit(&f.cell, f.cell.last_lsn.load(Relaxed))));
        if let Err(e) = all {
            // The control of a test (PK_FORKKEEPS=1): they are only forgotten, their ports left open, as before the repair.
            if snowglob_flake::switch("PK_FORKKEEPS").is_ok() {
                cells.iter().for_each(|f| self.hub.forget(&f.cell));
                return Err(e);
            }
            // They run already and have ports. All are told before the first is waited for.
            let end = |f: &crate::hub::Forked| {
                let ch = Arc::new(Chan::default());
                f.cell.send(&self.hub, Msg::Delete(ch.clone()), Mode::Request);
                ch
            };
            let told: Vec<_> = cells.iter().map(end).collect();
            for (f, ch) in cells.iter().zip(told) {
                // Whether that is stored is not waited for: the disk takes nothing.
                let _ = self.wait(&ch);
                self.hub.forget(&f.cell);
            }
            return Err(e);
        }
        let mut l = cells.iter().map(|f| {
            let c = &f.cell;
            let ip = self.hub.cfg.expose_ip.to_string();
            let svcs = f.ports.iter().map(|(p, out)| obj! {"port" => *p, "tap_port" => *out, "bind_addr" => ip.as_str()});
            let j = obj! {
                "session_id" => c.name.as_str(), "cwd" => f.cwd.as_str(), "template" => c.template.name.as_str(),
                "fs_disk" => J::Null, "created" => true, "services" => svcs.collect::<Vec<_>>(),
                "shared_secrets" => exact, "expires_after_s" => expires(c),
            };
            crate::session::repeating(j, &repeats)
        });
        Ok(match count {
            None => l.next().unwrap(),
            Some(_) => obj! {"sessions" => l.collect::<Vec<_>>()},
        })
    }
}
