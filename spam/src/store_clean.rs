//! The part of `spam clean` that frees space (spam-008): packages in the scope's store
//! that nothing needs any more. The store belongs to all profiles, so this looks at all.
//!
//! Needed is what any generation directory of any profile names, listed by `history` or
//! not, except the ones that this clean removes; what a profile's lockfile names; and a
//! build dependency while a build shows it (`hold`). A profile that `profile remove` took
//! away needs nothing: no command can bring it back.
//!
//! The caller holds the scope lock from before the plan to the end, so no other `spam`
//! can begin to use an object meanwhile. The generations go first, and are gone from the
//! disk before the objects are. An object is renamed to a staging name (`stage-HEX`)
//! before anything in it is touched, and that is on the disk before the first file is
//! removed. So under its digest an object is always complete. What a kill or a power cut
//! leaves has a staging name, which every command ignores and the next clean removes, like
//! what an interrupted install left. A program that runs from a removed file goes on: Linux
//! keeps the file until the program ends.
use crate::{
    database,
    fs::{self, Error, Fd, Result},
    history,
    json::Json,
    lockfile,
    scope::{self, Target},
    store::{self, Access, Hook, Presence, Store},
};
use alloc::{
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};
use sloplibc::ffi;

const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

/// A package version in the store that nothing needs.
pub struct Unused {
    pub name: String,
    pub version: String,
    /// The SHA-256 of its archive, the name of its directory.
    pub archive: String,
    /// The space that it takes on the disk.
    pub bytes: u64,
}

/// What `clean` will do in the store.
#[derive(Default)]
pub struct Cleaning {
    pub unused: Vec<Unused>,
    /// Staging directories and what they take.
    pub interrupted: Vec<(String, u64)>,
    /// How many packages stay only for `rollback` or a lockfile, and what they take.
    pub waiting: (usize, u64),
}

impl Cleaning {
    pub fn changes(&self) -> bool {
        !self.unused.is_empty() || !self.interrupted.is_empty()
    }
    /// What will be free afterwards.
    pub fn bytes(&self) -> u64 {
        self.unused.iter().map(|u| u.bytes).chain(self.interrupted.iter().map(|i| i.1)).sum()
    }
    /// The plan entries, in the order of the removal.
    pub fn plan(&self) -> Vec<Json> {
        let text = |s: &str| Json::String(s.to_string());
        let unused = self.unused.iter().map(|u| {
            database::object(&[
                ("action", text("remove-package")),
                ("name", text(&u.name)),
                ("version", text(&u.version)),
                ("archive", text(&u.archive)),
                ("bytes", Json::from_u64(u.bytes)),
            ])
        });
        let interrupted = self.interrupted.iter().map(|(_, bytes)| {
            database::object(&[("action", text("remove-interrupted-package")), ("bytes", Json::from_u64(*bytes))])
        });
        unused.chain(interrupted).collect()
    }
}

/// The digests that generations and lockfiles name, without the generations `leaving` of
/// the target's profile, and those of the packages that are installed now.
fn needed(target: &Target, root: &Fd, leaving: &[String]) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let policy = target.policy();
    let (mut needed, mut installed) = (BTreeSet::new(), BTreeSet::new());
    let absent = |e: &Error| matches!(e, Error::Io(ffi::ENOENT));
    let profiles = match root.managed_dir("profiles", false, policy) {
        Err(e) if absent(&e) => return Ok((needed, installed)),
        other => other?,
    };
    let shown = format!("{}/profiles", target.shown_state());
    for name in profiles.children(&shown)? {
        if name.starts_with('.') {
            continue; // staged or removed: no command reaches it
        }
        if !scope::valid_profile(&name) {
            return Err(Error::Dirty(format!("unmanaged entry in profiles: {shown}/{name}")));
        }
        let own = Target { profile: name.clone(), bin: None, ..target.clone() };
        if store::presence(root, &name)? == Presence::Active {
            // A damaged state must stop the clean, not count as one that needs nothing.
            let s = Store::locked(&own, root.dir(".")?, None, Access::Read)?;
            s.states()?;
            installed.extend(s.db.packages.into_iter().map(|p| p.archive));
        }
        let home = profiles.managed_dir(&name, false, policy)?;
        if let Some(lock) = lockfile::read(&home, policy, &lockfile::shown(&own.shown_profile()))? {
            needed.extend(lock.entries.into_iter().map(|e| e.archive));
        }
        let generations = match home.managed_dir("generations", false, policy) {
            Err(e) if absent(&e) => continue,
            other => other?,
        };
        for id in generations.children(&format!("{}/generations", own.shown_profile()))? {
            if !database::generation(&id) || name == target.profile && leaving.contains(&id) {
                continue;
            }
            match store::read_generation(&generations, &id, policy) {
                Ok(db) => needed.extend(db.packages.into_iter().map(|p| p.archive)),
                Err(Error::Io(n)) if n != ffi::ENOENT => return Err(Error::Io(n)),
                // Not a state of the history, those are sound: an interrupted
                // operation never finished it, so nothing can go back to it.
                Err(_) => {}
            }
        }
    }
    Ok((needed, installed))
}

/// Mark a store object as used by this process until the descriptor is closed. The caller
/// has the scope lock, so no clean is running.
pub fn hold(object: Fd) -> Result<Fd> {
    // SAFETY: an open directory; LOCK_NB never waits.
    fs::cvt(unsafe { ffi::flock(object.0, LOCK_SH | LOCK_NB) })?;
    Ok(object)
}

/// Whether another process holds the object.
fn held(object: &Fd) -> Result<bool> {
    // SAFETY: as in `hold`; closing the descriptor gives the lock back.
    match fs::cvt(unsafe { ffi::flock(object.0, LOCK_EX | LOCK_NB) }) {
        Ok(_) => Ok(false),
        Err(Error::Io(ffi::EAGAIN)) => Ok(true),
        Err(e) => Err(e),
    }
}

/// Look at the whole store of the scope at `root` before anything is removed. An entry that
/// SPAM did not make, or an unused object that is not as SPAM made it, refuses the clean.
pub fn plan(target: &Target, root: &Fd, leaving: &[String]) -> Result<Cleaning> {
    let policy = target.policy();
    let state = target.shown_state();
    let mut cleaning = Cleaning::default();
    let objects = match root.managed_dir("store", false, policy) {
        Err(Error::Io(ffi::ENOENT)) => return Ok(cleaning),
        other => other?,
    };
    let (needed, installed) = needed(target, root, leaving)?;
    let shown = format!("{state}/store");
    for name in objects.children(&shown)? {
        let size = || history::usage(&objects, &name, &shown, policy);
        if store::staging_name(&name) {
            cleaning.interrupted.push((name.clone(), size()?));
        } else if needed.contains(&name) {
            if !installed.contains(&name) {
                cleaning.waiting.0 += 1;
                cleaning.waiting.1 += size()?;
            }
        } else if database::unhex32(&name).is_err() {
            return Err(Error::Dirty(format!("unmanaged entry {shown}/{name}")));
        } else if !held(&objects.managed_dir(&name, false, policy)?)? {
            let record = store::audit_unprofiled_object(&objects, &state, policy, &name)?;
            cleaning.unused.push(Unused { name: record.name, version: record.version, bytes: size()?, archive: name });
        }
    }
    Ok(cleaning)
}

/// Carry out the plan (checkpoints for each object `object-retired`, `object-emptying`
/// after its first entry is removed, and `object-removed`; without the first one for a
/// staging directory).
pub fn apply(cleaning: &Cleaning, target: &Target, root: &Fd, hook: Hook) -> Result<()> {
    if !cleaning.changes() {
        return Ok(());
    }
    let policy = target.policy();
    let shown = format!("{}/store", target.shown_state());
    let objects = root.managed_dir("store", false, policy)?;
    let remove = |name: &str| {
        history::remove_tree(&objects, name, &shown, policy, hook, "object-emptying")?;
        objects.sync()?;
        hook("object-removed")
    };
    for object in &cleaning.unused {
        let retired = fs::random_name("stage-")?;
        objects.rename(&object.archive, &objects, &retired)?;
        objects.sync()?;
        hook("object-retired")?;
        remove(&retired)?;
    }
    cleaning.interrupted.iter().try_for_each(|(name, _)| remove(name))
}
