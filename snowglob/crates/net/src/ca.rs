//! The tenant's own certificate authority, for the hosts that have a secret and for nothing else.
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::Name;

/// Variables through which programs with a certificate bundle of their own can be pointed at the guest's.
pub const BUNDLE_ENV: &[&str] = &[
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
    "AWS_CA_BUNDLE",
    "DENO_CERT",
];
/// Certificates are made again after this long.
const FRESH: Duration = Duration::from_secs(24 * 3600);

pub struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
    made: Mutex<HashMap<Name, (Instant, Arc<ServerConfig>)>>,
}
fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl Ca {
    /// Machines keep the certificate in their files, so it must stay the same across restarts.
    ///
    /// A reader never sees half a file, or a key and a certificate that don't belong together, wherever the broker that made them
    /// stopped: both are written under new names (`ca.key.new`, `ca.crt.new`) and made durable, then given their names, the
    /// certificate first. A start after a stop between the two gives the second its name, once the pair is checked. Each start checks
    /// that the two belong together. The key is read and written only as a file in its place, never through a link, and only its user
    /// may read it.
    pub fn load_or_create(dir: &Path) -> io::Result<Ca> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let at = |p: &Path, e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", p.display()));
        let names = [(dir.join("ca.key"), dir.join("ca.key.new")), (dir.join("ca.crt"), dir.join("ca.crt.new"))];
        let [(kp, kn), (cp, cn)] = &names;
        match (read(kp).map_err(|e| at(kp, e))?, read(cp).map_err(|e| at(cp, e))?) {
            (Some(k), Some(c)) => return Ca::from_pem(k, c).map_err(|e| at(dir, e)),
            (None, None) => {}
            // Stopped between the two names: the other one is under its new name still.
            (k, c) => {
                let or_new = |f: Option<String>, new: &Path| f.map_or_else(|| read(new).map_err(|e| at(new, e)), |f| Ok(Some(f)));
                let (Some(k), Some(c)) = (or_new(k, kn)?, or_new(c, cn)?) else {
                    return Err(other(format!("{}: ca.key and ca.crt must both be readable, or both be missing", dir.display())));
                };
                let ca = Ca::from_pem(k, c).map_err(|e| at(dir, e))?;
                for (name, new) in &names {
                    if !exists(name)? {
                        std::fs::rename(new, name).map_err(|e| at(new, e))?;
                    }
                }
                sync_dir(dir)?;
                return Ok(ca);
            }
        }
        let (key, cert) = Ca::generate()?;
        std::fs::create_dir_all(dir)?;
        // The control of a test (PK_CA_IN_PLACE=1): written under their names one after the other, as before the repair.
        let in_place = snowglob_flake::switch("PK_CA_IN_PLACE").is_ok();
        for ((name, new), text, mode) in [(&names[0], &key, 0o600), (&names[1], &cert, 0o644)] {
            let p = if in_place { name } else { new };
            // What an earlier start left, or anything else: a link there is removed, not followed.
            match std::fs::remove_file(p) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(at(p, e)),
                _ => {}
            }
            let open = std::fs::File::options().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(p);
            let mut f = open.map_err(|e| at(p, e))?;
            f.write_all(text.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| at(p, e))?;
        }
        if !in_place {
            sync_dir(dir)?;
            // The certificate first: a key alone in its place would be taken for one that lost its certificate.
            for (name, new) in names.iter().rev() {
                std::fs::rename(new, name).map_err(|e| at(new, e))?;
            }
        }
        sync_dir(dir)?;
        Ca::from_pem(key, cert)
    }
    /// The same every time but for the dates, which do not matter to an issuer.
    fn params() -> CertificateParams {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, "snowglob");
        p.distinguished_name.push(DnType::OrganizationName, "snowglob sandbox: requests to this host pass through its operator");
        // May sign servers, not further authorities.
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = time::OffsetDateTime::now_utc();
        (p.not_before, p.not_after) = (now - time::Duration::days(30), now + time::Duration::days(3650));
        p
    }
    fn generate() -> io::Result<(String, String)> {
        let key = KeyPair::generate().map_err(other)?;
        let cert = Ca::params().self_signed(&key).map_err(other)?;
        Ok((key.serialize_pem(), cert.pem()))
    }
    fn from_pem(key: String, pem: String) -> io::Result<Ca> {
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(other)?;
        let key = KeyPair::from_pem(&key).map_err(other)?;
        if !belong_together(&key, der)? {
            return Err(other("ca.key and ca.crt don't belong together: the certificate names another key"));
        }
        let issuer = Issuer::new(Ca::params(), key);
        Ok(Ca { pem, issuer, made: Mutex::default() })
    }
    /// For the guest's bundle of trusted certificates. Public.
    pub fn certificate(&self) -> &str {
        &self.pem
    }
    /// How to answer a guest that connects to `name` with TLS.
    pub(crate) fn server(&self, name: &Name) -> io::Result<Arc<ServerConfig>> {
        let mut made = self.made.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, c)) = made.get(name).filter(|m| m.0.elapsed() < FRESH) {
            return Ok(c.clone());
        }
        let mut p = CertificateParams::new(vec![name.as_str().to_string()]).map_err(other)?;
        p.distinguished_name.push(DnType::CommonName, "snowglob");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Wide, because a guest's clock may be behind.
        let now = time::OffsetDateTime::now_utc();
        (p.not_before, p.not_after) = (now - time::Duration::days(29), now + time::Duration::days(60));
        let key = KeyPair::generate().map_err(other)?;
        let cert = p.signed_by(&key, &self.issuer).map_err(other)?;
        let provider = provider();
        let k = PrivateKeyDer::try_from(key.serialize_der()).map_err(other)?;
        let sign = provider.key_provider.load_private_key(k).map_err(other)?;
        let only = Only { name: name.clone(), key: Arc::new(CertifiedKey::new(vec![cert.der().clone()], sign)) };
        let mut c = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(only));
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        let c = Arc::new(c);
        made.insert(name.clone(), (Instant::now(), c.clone()));
        Ok(c)
    }
}

/// A file's text, or `None` if there is none. Never by way of a link. `O_NONBLOCK`: a pipe in its place is refused at once, not waited for,
/// as for the keys (`secret.rs`) and the operator's file.
fn read(p: &Path) -> io::Result<Option<String>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // The control of a test (PK_CA_WAITS=1): opened as before, when a pipe held up the start.
    let wait = snowglob_flake::switch("PK_CA_WAITS").is_ok();
    let flags = libc::O_NOFOLLOW | if wait { 0 } else { libc::O_NONBLOCK };
    let mut f = match std::fs::File::options().read(true).custom_flags(flags).open(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    if !f.metadata()?.is_file() {
        return Err(other("not a file"));
    }
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    Ok(Some(text))
}
fn exists(p: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
/// Names given and removed in `dir` survive a crash.
fn sync_dir(dir: &Path) -> io::Result<()> {
    std::fs::File::open(dir).and_then(|d| d.sync_all())
}
/// Whether the certificate names the public key of `key`.
fn belong_together(key: &KeyPair, cert: CertificateDer<'_>) -> io::Result<bool> {
    use rcgen::PublicKeyData;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).map_err(other)?;
    // Its value, without the tag and the length in front, as the certificate's is given.
    let info = key.subject_public_key_info();
    let head = match info.get(1) {
        Some(&n) if n < 0x80 => 2,
        Some(&n) => 2 + (n & 0x7f) as usize,
        None => return Ok(false),
    };
    Ok(roots.roots.first().is_some_and(|r| info.get(head..) == Some(&r.subject_public_key_info[..])))
}

pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Answers for exactly one server name.
#[derive(Debug)]
struct Only {
    name: Name,
    key: Arc<CertifiedKey>,
}
impl ResolvesServerCert for Only {
    fn resolve(&self, h: ClientHello) -> Option<Arc<CertifiedKey>> {
        let asked = h.server_name().and_then(|n| Name::parse(n.as_bytes()));
        (asked.as_ref() == Some(&self.name)).then(|| self.key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_the_same_and_keeps_its_key_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("snowglob-net-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let a = Ca::load_or_create(&d).unwrap().certificate().to_string();
        assert_eq!(Ca::load_or_create(&d).unwrap().certificate(), a);
        assert_eq!(std::fs::metadata(d.join("ca.key")).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_file(d.join("ca.crt")).unwrap();
        assert!(Ca::load_or_create(&d).is_err(), "never replaced silently");
        std::fs::remove_dir_all(d).unwrap();
    }
}
