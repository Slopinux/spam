//! Planned state changes of an open store (Stage 8 #5–#7). Every plan audits the
//! old state first and returns a complete, validated database; `Store::publish`
//! then commits it with the single generation-pointer rename.
use crate::{
    aliases,
    database::{Database, Reason},
    fs::{Error, Result},
    resolver,
    store::Store,
    versions::{self, Bare, Spec},
};
use alloc::{collections::BTreeSet, format, vec, vec::Vec};
use crate::{fs, scope};
use sloplibc::ffi;

impl Store {
    // stage10 installs absolute links through the active profile. A link
    // name need not match its target (e.g. /bin/passwd). Do not follow it.
    fn system_roots(&self) -> Result<Vec<bool>> {
        let mut roots = vec![false; self.db.packages.len()];
        if self.path != scope::SYSTEM_STATE || self.target.profile != scope::DEFAULT {
            return Ok(roots);
        }
        let prefix = format!("{}/current/tree/", scope::profile_path(scope::SYSTEM_STATE, scope::DEFAULT));
        let mut targets = BTreeSet::new();
        for path in ["/", "/bin", "/libexec"] {
            let dir = match fs::absolute(path, false) {
                Err(Error::Io(ffi::ENOENT)) => continue,
                other => other?,
            };
            // Older first-boot images link /init straight into the profile.
            let names = if path == "/" { vec![fs::cstr("init")?] } else { dir.raw_children(path)? };
            for name in names {
                let stat = match fs::lstat_raw(&dir, &name) {
                    Err(Error::Io(ffi::ENOENT)) if path == "/" => continue,
                    other => other?,
                };
                if stat.st_mode & ffi::S_IFMT == ffi::S_IFLNK {
                    if let Some(target) = dir.readlink_raw(&name)?.strip_prefix(prefix.as_bytes()) {
                        targets.insert(target.to_vec());
                    }
                }
            }
        }
        for (root, p) in roots.iter_mut().zip(&self.db.packages) {
            *root = self.db.is_default(p)
                && (p.name == "slopbase" || p.files.iter().any(|f| targets.contains(f.path.as_bytes())));
        }
        Ok(roots)
    }
    /// The new merged tree (default versions only), bounds, dependency graph and
    /// every alias tree with its bounds, all before anything is staged.
    pub(crate) fn validated(&self, db: Database) -> Result<Database> {
        self.validated_removal(db, None)
    }
    fn validated_removal(&self, mut db: Database, removed: Option<&resolver::Package>) -> Result<Database> {
        db.owners()?;
        db.check_limits()?;
        let packages = self.packages(&db)?;
        if let Some(old) = removed {
            if packages.iter().any(|p| p.requirements().any(|r| old.satisfies(r))) {
                db.strict = resolver::after_removal(
                    &packages, &db.strict, old, &crate::repo_cli::claims(&self.target)?,
                );
            }
        }
        let graph = resolver::planned_graph(&packages, &mut db.strict)?;
        aliases::layout(&db, &graph)?;
        Ok(db)
    }
    /// Remove one record. A bare NAME must name the only installed version; a
    /// pinned version is refused; a removed default moves to the newest remaining
    /// version, release preferred. Only requirements the removed record could satisfy use the
    /// claimed-name rule of `install` (D-114; issue #180): a requirement on a
    /// name a configured repository lists as a package is satisfied only by a
    /// package of that name, never by another package's `provides`.
    pub fn plan_remove(&self, spec: &Spec, allow_system: bool) -> Result<Database> {
        self.audit()?;
        let at = versions::find(&self.db, spec, Bare::Unique)?;
        if !allow_system && self.system_roots()?[at] {
            let used = &self.db.packages[at];
            let other = self.db.packages.iter().find(|p| p.name == used.name && p.version != used.version);
            return Err(Error::Confirm(match other {
                Some(p) => format!(
                    "{} is the version that the running system uses. To remove it, first switch to the other one: spam use {}",
                    versions::identity(&used.name, &used.version), versions::identity(&p.name, &p.version)
                ),
                None => format!(
                    "{} is part of the running system; removing it may prevent boot. To remove it explicitly pass --allow-remove-system",
                    used.name
                ),
            }));
        }
        let mut db = self.db.clone();
        let removed = db.packages.remove(at);
        db.selections = versions::reselect(&self.db.selections, &db.packages, None)?;
        self.validated_removal(db, Some(&self.metadata(&removed)?))
    }
    /// Keep system roots and their dependencies even after mark-dependency.
    pub fn plan_autoremove(&self) -> Result<Database> {
        self.audit()?;
        let graph = self.graph(&self.db)?;
        let system = self.system_roots()?;
        let roots: Vec<_> = self
            .db
            .packages
            .iter()
            .enumerate()
            .filter(|(i, p)| system[*i] || p.reason == Reason::Explicit || p.protected || self.db.is_pinned(p))
            .map(|(i, _)| i)
            .collect();
        let live = graph.reachable(&roots);
        let mut db = self.db.clone();
        db.packages = db
            .packages
            .into_iter()
            .enumerate()
            .filter(|(i, _)| live[*i])
            .map(|(_, p)| p)
            .collect();
        db.selections = versions::reselect(&self.db.selections, &db.packages, None)?;
        self.validated(db)
    }
    /// Change the base reason or protection of one record (bare NAME: default).
    pub fn plan_reason(
        &self,
        spec: &Spec,
        reason: Option<Reason>,
        protected: Option<bool>,
    ) -> Result<Database> {
        self.audit()?;
        let at = versions::find(&self.db, spec, Bare::Default)?;
        let mut db = self.db.clone();
        let p = &mut db.packages[at];
        if let Some(reason) = reason {
            p.reason = reason;
        }
        if let Some(protected) = protected {
            p.protected = protected;
        }
        Ok(db)
    }
    /// Make the version named by SPEC the default (`use`) or pin it (`pin`).
    /// A pinned name refuses a different version; the new merged tree is
    /// validated before anything is staged.
    pub fn plan_select(&self, spec: &Spec, pin: bool) -> Result<Database> {
        self.audit()?;
        let at = versions::find(&self.db, spec, Bare::Default)?;
        let version = self.db.packages[at].version.clone();
        let mut db = self.db.clone();
        let s = db
            .selections
            .iter_mut()
            .find(|s| s.name == spec.name)
            .ok_or(Error::Invalid("database selection"))?;
        if s.pinned && s.default != version {
            return Err(Error::Pinned(format!(
                "{} is pinned; run spam unpin {} first",
                versions::identity(&s.name, &s.default),
                s.name
            )));
        }
        s.default = version;
        s.pinned |= pin;
        self.validated(db)
    }
    /// Clear a pin; the default version stays.
    pub fn plan_unpin(&self, name: &str) -> Result<Database> {
        self.audit()?;
        let mut db = self.db.clone();
        let s = db
            .selections
            .iter_mut()
            .find(|s| s.name == name)
            .ok_or_else(|| Error::Missing(name.into()))?;
        s.pinned = false;
        Ok(db)
    }
}
