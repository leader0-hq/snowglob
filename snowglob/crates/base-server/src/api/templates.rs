//! Templates: listing, deleting, building one from an image.
use super::*;

impl Api {
    pub(super) fn templates(&self, t: Templates, req: &Request) -> Reply {
        let hub = &self.hub;
        match t {
            Templates::List => {
                let l = lock(&hub.templates).iter().map(|(n, e)| e.json(n)).collect::<Vec<_>>();
                Ok((200, obj! {"templates" => l}))
            }
            Templates::Get(n) => match lock(&hub.templates).get(n) {
                Some(e) => Ok((200, obj! {"template" => e.json(n)})),
                None => fail(404, format!("no template named '{n}'")),
            },
            Templates::DeleteDefault => fail(403, "the built-in template cannot be deleted"),
            Templates::Delete(n) => {
                let name = n.to_string();
                if self.on_clerk(move |h| h.delete_template(&name))?? {
                    Ok((200, obj! {"deleted" => n}))
                } else {
                    fail(404, format!("no template named '{n}'"))
                }
            }
            Templates::Build => {
                let b = door::templates::Build::parse(&req.body, hub.cfg.largest_image())?;
                let name = b.name();
                {
                    let g = lock(&hub.templates);
                    match g.get(name) {
                        Some(e) if e.status == "ready" && e.image.as_deref() == Some(b.image()) && !b.force_rebuild() => {
                            return Ok((200, obj! {"template" => e.json(name)}));
                        }
                        None if g.keys().filter(|k| *k != "default").count() >= MAX_TEMPLATES => {
                            return fail(409, format!("limit of {MAX_TEMPLATES} templates reached"));
                        }
                        _ => {}
                    }
                }
                let rest = b.rest_of()?;
                let disk = b.size_given().then_some(b.size_mib());
                let limits = crate::tmpl::Size { memory_mib: rest.memory_mib(), processes: rest.processes(), disk_mib: disk };
                hub.no_room("")?;
                let ask = BuildRequest {
                    name: b.name().to_string(),
                    image: b.image().to_string(),
                    size_mib: b.size_mib(),
                    auth: b.auth().cloned(),
                    samples: rest.samples().to_vec(),
                    size: limits,
                };
                hub.build(ask).map_err(|e| (429, e.to_string()))?;
                if snowglob_flake::switch("PK_TEMPLATE_GONE").is_ok() {
                    lock(&hub.templates).remove(name);
                }
                match lock(&hub.templates).get(name) {
                    Some(e) => Ok((202, obj! {"template" => e.json(name)})),
                    None => fail(404, format!("no template named '{name}'")),
                }
            }
            Templates::NotAllowed => fail(405, "method not allowed"),
        }
    }

    // ---- sessions ----
}
