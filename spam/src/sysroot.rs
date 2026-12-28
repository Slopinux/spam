//! `--sysroot DIR` (spam-001): the system scope of another root, mounted at DIR.
//!
//! The scope's files are opened at `DIR/var/lib/spam`; the links between them are
//! written and checked as `/var/lib/spam/…`, where they are once DIR is `/`
//! (`scope::Target::link_state`). This module opens that state directory for
//! every command, one component at a time and never through a symbolic link, and
//! refuses a DIR that is unsafe or that reaches the running system's own state.
use crate::{
    cache,
    fs::{self, Error, Fd, Policy, Result},
    repos,
    scope::{self, SYSTEM_STATE},
};
use alloc::{format, string::ToString, vec::Vec};
use sloplibc::ffi;

/// A file's identity, the same through every mount of its filesystem.
type Identity = (u64, u64);

/// The directories SPAM keeps directly in a state directory.
const PARTS: [&str; 4] = ["store", "profiles", repos::DIRECTORY, cache::DIRECTORY];

/// The refusal of a system root (code `sysroot`).
fn refused(shown: &str, why: &str) -> Error {
    repos::error("sysroot", format!("--sysroot cannot use {}: {}", shown, why))
}

/// Why `fs::component` refused a directory, in words for this path.
fn reason(why: &'static str) -> &'static str {
    match why {
        "unsafe state path ancestor" => "it must belong to root and be writable only by root",
        "system state path must be searchable by every user" => "it must be searchable by every user",
        fs::SYMLINK_COMPONENT => "it is a symbolic link or not a directory",
        other => other,
    }
}

/// The identity of the running system's directory `path`, links followed; None
/// when there is no such directory.
fn live(path: &str) -> Result<Option<Identity>> {
    let c = fs::cstr(path)?;
    // SAFETY: terminated path; O_PATH opens nothing for reading.
    match fs::cvt(unsafe { ffi::openat(ffi::AT_FDCWD, c.as_ptr(), ffi::O_PATH | ffi::O_DIRECTORY | ffi::O_CLOEXEC) }) {
        Ok(n) => Fd(n).stat().map(|st| Some((st.st_dev, st.st_ino))),
        // Linux ENOTDIR.
        Err(Error::Io(ffi::ENOENT | 20)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The running system's directories that no target may reach: its root, its
/// SPAM state and what is in that. Then the directories above the state, which
/// a target must not have in the same place: a missing state would be created
/// in the running system.
fn running() -> Result<(Vec<Identity>, Vec<Identity>)> {
    let mut own = Vec::new();
    own.extend(live("/")?);
    own.extend(live(SYSTEM_STATE)?);
    for part in PARTS {
        own.extend(live(&format!("{}/{}", SYSTEM_STATE, part))?);
    }
    let mut above = Vec::new();
    for (i, _) in SYSTEM_STATE.match_indices('/').skip(1) {
        above.extend(live(&SYSTEM_STATE[..i])?);
    }
    Ok((own, above))
}

/// Open the root `sysroot` (normalised, `scope::sysroot`) and its state
/// directory. None when the root is fine but holds no state yet, unless
/// `create`; the root itself is never created.
pub fn open_state(sysroot: &str, create: bool) -> Result<Option<Fd>> {
    let (own, above) = running()?;
    let identity = |fd: &Fd| fd.stat().map(|st| (st.st_dev, st.st_ino));
    let slash = c"/";
    // SAFETY: fixed root path, read-only directory flags.
    let mut fd = Fd(fs::cvt(unsafe {
        ffi::openat(ffi::AT_FDCWD, slash.as_ptr(), ffi::O_DIRECTORY | ffi::O_CLOEXEC | ffi::O_NOFOLLOW)
    })?);
    let mut shown = alloc::string::String::new();
    for component in sysroot.split('/').filter(|s| !s.is_empty()) {
        shown = format!("{}/{}", shown, component);
        fd = fs::component(&fd, component, None, false).map_err(|e| match e {
            Error::Io(ffi::ENOENT) => refused(&shown, "it does not exist (create and mount the new system's root first)"),
            Error::Io(n) => refused(&shown, fs::errno_text(n)),
            Error::Invalid(why) => refused(&shown, reason(why)),
            other => other,
        })?;
        if own.contains(&identity(&fd)?) {
            return Err(refused(&shown, "it is the running system's root or SPAM state"));
        }
    }
    let st = fd.stat()?;
    // The group's bits too: they are the only ones that count for its members.
    if st.st_uid != 0 || st.st_mode & 0o022 != 0 || st.st_mode & 0o055 != 0o055 {
        return Err(refused(
            &shown,
            "a system's root must be owned by root, readable and searchable by every user and writable only by root",
        ));
    }
    for component in SYSTEM_STATE.split('/').filter(|s| !s.is_empty()) {
        shown = format!("{}/{}", shown, component);
        fd = match fs::component(&fd, component, create.then_some(Policy::Shared), true) {
            Ok(next) => next,
            Err(Error::Io(ffi::ENOENT)) if !create => return Ok(None),
            Err(Error::Invalid(why)) => return Err(refused(&shown, reason(why))),
            Err(e) => return Err(e),
        };
        let found = identity(&fd)?;
        if own.contains(&found) || above.contains(&found) {
            return Err(refused(&shown, "it is a directory of the running system"));
        }
    }
    for part in PARTS {
        match fs::lstat(&fd, part) {
            Ok(st) if own.contains(&(st.st_dev, st.st_ino)) => {
                return Err(refused(&format!("{}/{}", shown, part), "it is a directory of the running system"));
            }
            Ok(_) | Err(Error::Io(ffi::ENOENT)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(fd))
}

/// The path `--sysroot` was given, normalised, or why it cannot be one.
pub fn path(given: &str) -> core::result::Result<alloc::string::String, &'static str> {
    if !given.starts_with('/') || given.split('/').any(|p| p == "." || p == "..") {
        return Err("--sysroot takes an absolute path without . or .. components");
    }
    let path = scope::normal(given);
    if path == "/" {
        return Err("--sysroot / is the running system; leave --sysroot out to change it");
    }
    Ok(path.to_string())
}
