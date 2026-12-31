//! Planned state changes of an open store (Stage 8 #5–#7). Every plan audits the
//! old state first and returns a complete, validated database; `Store::publish`
//! then commits it with the single generation-pointer rename.
use crate::{
    aliases,
    database::{self, Database, File, Reason, Record},
    fs::{Error, Result},
    links::{KERNEL_LINK_LIMIT, TREE_LINKS},
    resolver,
    store::Store,
    versions::{self, Bare, Spec},
};
use alloc::{collections::BTreeSet, ffi::CString, format, string::String, vec, vec::Vec};
use crate::{fs, scope};
use sloplibc::ffi;

/// Follows an absolute path as Linux does until what is left of it is below `prefix`. Returns
/// that rest and the number of links before it; None if the path leads elsewhere or nowhere.
fn into_tree(root: &fs::Fd, path: Vec<u8>, prefix: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
    // `done` has no links any more. It is empty for the root, else it starts with a slash.
    let (mut done, mut left, mut links) = (Vec::new(), path, 0);
    loop {
        let start = left.iter().position(|b| *b != b'/').unwrap_or(left.len());
        left.drain(..start);
        let whole = [&done[..], b"/", &left].concat();
        if let Some(rest) = whole.strip_prefix(prefix) {
            return Ok(Some((rest.to_vec(), links)));
        }
        let end = left.iter().position(|b| *b == b'/').unwrap_or(left.len());
        let name: Vec<u8> = left.drain(..end).collect();
        match name.as_slice() {
            b"" => return Ok(None),
            b"." => continue,
            b".." => {
                done.truncate(done.iter().rposition(|b| *b == b'/').unwrap_or(0));
                continue;
            }
            _ => {}
        }
        let next = [&done[..], b"/", &name].concat();
        let place = CString::new(&next[1..]).map_err(|_| Error::Invalid("NUL in path"))?;
        let stat = match fs::lstat_raw(root, &place) {
            Err(Error::Io(ffi::ENOENT | fs::ENOTDIR | fs::ENAMETOOLONG)) => return Ok(None),
            other => other?,
        };
        if stat.st_mode & ffi::S_IFMT != ffi::S_IFLNK {
            done = next;
            continue;
        }
        links += 1;
        if links > KERNEL_LINK_LIMIT {
            return Ok(None);
        }
        let target = root.readlink_raw(&place)?;
        if target.starts_with(b"/") {
            done.clear();
        }
        left = [target, left].concat(); // the rest is empty or starts with a slash
    }
}

/// Where a link of the system leads in a tree. TREE_LINKS is what one link into the tree leaves;
/// more of them leave less.
fn leads(tree: &database::Tree, (target, before): &(Vec<u8>, usize)) -> Option<String> {
    database::resolve_within(tree, core::str::from_utf8(target).ok()?, (TREE_LINKS + 1).checked_sub(*before)?)
}
/// The regular file there, and whose it is.
fn led_to<'a>(tree: &database::Tree<'a>, link: &(Vec<u8>, usize)) -> Option<(&'a Record, &'a File)> {
    tree.get(leads(tree, link)?.as_str()).copied().filter(|(_, file)| file.kind == "file")
}
/// At most five of the names, and how many more there are.
fn shortened(names: &[String]) -> String {
    let shown = names[..names.len().min(5)].join(", ");
    if names.len() > 5 { format!("{} and {} more", shown, names.len() - 5) } else { shown }
}

impl Store {
    /// Whether links of a system lead to this profile: of the running one, or of the one that
    /// `--sysroot` names.
    fn is_system(&self) -> bool {
        (self.path == scope::SYSTEM_STATE || self.target.sysroot.is_some()) && self.target.profile == scope::DEFAULT
    }
    fn system_name(&self) -> String {
        self.target.sysroot.as_ref().map_or("the running system".into(), |place| format!("the system at {}", place))
    }
    /// The paths of the active tree that links of the running system lead to, each with the
    /// number of links on the way into the tree. stage10 installs absolute links through the
    /// active profile (one link) and relative ones to these, such as /bin/ls -> slopbox (two).
    /// A link name need not match its target (e.g. /bin/passwd).
    fn system_links(&self) -> Result<BTreeSet<(Vec<u8>, usize)>> {
        let place = self.target.sysroot.as_deref().unwrap_or("");
        let root = fs::absolute_with(if place.is_empty() { "/" } else { place }, false, fs::Policy::Shared, false)?;
        let prefix = format!("{}/current/tree/", scope::profile_path(scope::SYSTEM_STATE, scope::DEFAULT));
        let mut targets = BTreeSet::new();
        for path in ["/", "/bin", "/libexec"] {
            let dir = match fs::absolute(&format!("{}{}", place, path), false) {
                Err(Error::Io(ffi::ENOENT)) => continue,
                // Another kind of system may have its programs elsewhere, and the names there are not
                // protected (spam-009). An installed Slopinux has none of these links.
                Err(Error::Invalid(fs::SYMLINK_COMPONENT)) => continue,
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
                    let link = [path.trim_end_matches('/').as_bytes(), b"/", name.to_bytes()].concat();
                    targets.extend(into_tree(&root, link, prefix.as_bytes())?);
                }
            }
        }
        Ok(targets)
    }
    fn system_roots(&self) -> Result<Vec<bool>> {
        let mut roots = vec![false; self.db.packages.len()];
        if !self.is_system() {
            return Ok(roots);
        }
        let links = self.system_links()?;
        let targets: BTreeSet<&[u8]> = links.iter().map(|(target, _)| target.as_slice()).collect();
        for (root, p) in roots.iter_mut().zip(&self.db.packages) {
            *root = self.db.is_default(p)
                && (p.name == "slopbase" || p.files.iter().any(|f| targets.contains(f.path.as_bytes())));
        }
        Ok(roots)
    }
    /// Refuse a change after which a program of the system is missing, or lacks some of its
    /// permissions, unless `allow` (spam-009).
    pub fn keep_system(&self, new: &Database, allow: bool) -> Result<()> {
        let lost = if allow { Vec::new() } else { self.lost_programs(new)? };
        if lost.is_empty() {
            return Ok(());
        }
        Err(Error::Confirm(format!(
            "{} needs programs that this change takes away: {}; without them it may not start again. To make the change anyway pass --allow-remove-system",
            self.system_name(), shortened(&lost)
        )))
    }
    /// The same as a warning, for `rollback`, which is also the way out of a bad change.
    pub fn system_warning(&self, new: &Database) -> Result<Option<String>> {
        let lost = self.lost_programs(new)?;
        Ok((!lost.is_empty()).then(|| format!(
            "{} needs programs that this state does not have: {}; without them it may not start again. If that is not what you want, go back with spam {}rollback {} before you restart it",
            self.system_name(), shortened(&lost),
            self.target.sysroot.as_ref().map_or(String::new(), |place| format!("--sysroot {} ", place)), self.db.id
        )))
    }
    /// The programs that links of the system lead to now, and not with `new`.
    fn lost_programs(&self, new: &Database) -> Result<Vec<String>> {
        if !self.is_system() {
            return Ok(Vec::new());
        }
        let (before, after) = (self.db.owners()?, new.owners()?);
        let mut lost = BTreeSet::new();
        for link in self.system_links()? {
            if let Some((owner, old)) = led_to(&before, &link) {
                if led_to(&after, &link).is_none_or(|(_, new)| old.mode & !new.mode != 0) {
                    lost.insert(format!("{} of {}", old.path, versions::identity(&owner.name, &owner.version)));
                }
            }
        }
        Ok(lost.into_iter().collect())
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
            let others = self.db.packages.iter().any(|p| p.name == used.name && p.version != used.version);
            return Err(Error::Confirm(match self.replacement(at)? {
                Some(version) => format!(
                    "{} is the version that the running system uses. To remove it, first switch to the other one: spam use {}",
                    versions::identity(&used.name, &used.version), versions::identity(&used.name, version)
                ),
                None if others => format!(
                    "{} is the version that the running system uses, and no other installed version can replace it; removing it may prevent boot. To remove it explicitly pass --allow-remove-system",
                    versions::identity(&used.name, &used.version)
                ),
                None => format!(
                    "{} is part of the running system; removing it may prevent boot. To remove it explicitly pass --allow-remove-system",
                    used.name
                ),
            }));
        }
        self.without(&self.db, at)
    }
    fn without(&self, from: &Database, at: usize) -> Result<Database> {
        let mut db = from.clone();
        let removed = db.packages.remove(at);
        db.selections = versions::reselect(&from.selections, &db.packages, None)?;
        self.validated_removal(db, Some(&self.metadata(&removed)?))
    }
    /// The newest other version that can take the place of record `at` in the running
    /// system: `spam use` accepts it, every link of the system then still leads to a
    /// regular file with at least the same permissions, and `at` can be removed after it.
    fn replacement(&self, at: usize) -> Result<Option<&str>> {
        let used = &self.db.packages[at];
        let links = self.system_links()?;
        let old = self.db.owners()?;
        for (i, p) in self.db.packages.iter().enumerate().rev() {
            if p.name != used.name || p.version == used.version {
                continue;
            }
            let Ok(db) = self.selected(i, false) else { continue };
            let new = db.owners()?;
            // A link that leads nowhere already is no reason against a version.
            let kept = links.iter().filter(|link| leads(&old, link).is_some()).all(|link| {
                matches!((led_to(&old, link), led_to(&new, link)), (Some((_, a)), Some((_, b))) if a.mode & !b.mode == 0)
            });
            if kept && self.without(&db, at).is_ok() {
                return Ok(Some(&p.version));
            }
        }
        Ok(None)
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
        self.selected(versions::find(&self.db, spec, Bare::Default)?, pin)
    }
    fn selected(&self, at: usize, pin: bool) -> Result<Database> {
        let Record { name, version, .. } = &self.db.packages[at];
        let mut db = self.db.clone();
        let s = db
            .selections
            .iter_mut()
            .find(|s| s.name == *name)
            .ok_or(Error::Invalid("database selection"))?;
        if s.pinned && s.default != *version {
            return Err(Error::Pinned(format!(
                "{} is pinned; run spam unpin {} first",
                versions::identity(&s.name, &s.default),
                s.name
            )));
        }
        s.default = version.clone();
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
