//! Scopes and profile paths (Stage 8 #8, D-093). Pure: selecting a scope from
//! the caller's uid and flags, validating profile names and building the state,
//! profile and executable-link paths. Nothing here touches the filesystem.
use crate::fs::{Error, Policy, Result};
use alloc::{boxed::Box, format, string::String};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// The system scope's state directory (D-093 decision 3).
pub const SYSTEM_STATE: &str = "/var/lib/spam";
/// The profile that always exists and whose executables are integrated.
pub const DEFAULT: &str = "default";
/// Longest profile name.
pub const MAX_PROFILE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    User,
    System,
}
impl Kind {
    pub fn text(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }
    pub fn policy(self) -> Policy {
        match self {
            Self::User => Policy::Private,
            Self::System => Policy::Shared,
        }
    }
}

/// Why a scope cannot be selected. `Usage` is a command-line error (exit 2);
/// `Refused` is a privilege refusal (exit 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Usage(&'static str),
    Refused(&'static str),
}

/// D-093 decision 7: root without a flag uses the system scope, an ordinary
/// user their user scope; nothing escalates. `--system` needs root for every
/// change; an ordinary user may run read-only queries against it (answer I).
/// `--user` as root is root's own user scope under root's HOME (answer J).
/// Keep this the only place deciding it.
pub fn select(
    uid: u32,
    user: bool,
    system: bool,
    read_only: bool,
) -> core::result::Result<Kind, Refusal> {
    match (user, system) {
        (true, true) => Err(Refusal::Usage("--user and --system cannot be combined")),
        (false, true) if uid != 0 && !read_only => Err(Refusal::Refused(
            "--system requires root to change the system scope; spam never gains privileges itself (run it as root; read-only queries need no root)",
        )),
        (false, true) => Ok(Kind::System),
        (true, false) => Ok(Kind::User),
        (false, false) if uid == 0 => Ok(Kind::System),
        (false, false) => Ok(Kind::User),
    }
}

/// A profile name: 1–64 ASCII letters, digits, `.`, `_` or `-`, starting with a
/// letter or digit (so it is one safe path component and never a staging name).
pub fn valid_profile(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_PROFILE
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}

/// Everything a command needs to find its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub kind: Kind,
    /// The state directory as given (`--root`) or derived.
    pub state: String,
    pub profile: String,
    /// `~/.local/bin` when this target's executables are linked there: the user
    /// scope's default profile at its default state directory only.
    pub bin: Option<String>,
    /// The system scope's own `/var/lib/spam` (not an explicit `--root`): its
    /// path must be searchable by every user, since it is on every PATH.
    pub public: bool,
    /// `--sysroot` (normalised): the root of the system whose scope this is, when
    /// it is not the running one. `state` is then below it.
    pub sysroot: Option<String>,
    /// True for a user scope without `--root`: it inherits the system scope's
    /// configured repositories read-only after its own (issue #11).
    pub inherits_system: bool,
    /// True when an explicit `--root DIR` was given (not `--sysroot`): keeps
    /// the state independent of `/var/lib/spam` and `/etc/spam/channels.toml`.
    pub explicit_root: bool,
}

/// The state path as stored and linked: absolute, single slashes, no trailing one.
pub fn normal(path: &str) -> String {
    let mut out = String::new();
    for part in path.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

impl Target {
    /// Build the target. `home` is $HOME, needed only for the user scope
    /// without `--root`. An explicit `--root` selects an independent state
    /// directory with the same layout and never touches ~/.local/bin.
    pub fn new(kind: Kind, root: Option<&str>, profile: &str, home: Option<&str>) -> Result<Self> {
        if !valid_profile(profile) {
            return Err(Error::Invalid("invalid profile name"));
        }
        let (state, bin) = match (kind, root) {
            (_, Some(root)) => (String::from(root), None),
            (Kind::System, None) => (String::from(SYSTEM_STATE), None),
            (Kind::User, None) => {
                let home = home
                    .filter(|p| p.starts_with('/') && normal(p) != "/")
                    .ok_or(Error::Invalid("HOME names no home directory, so there is no place for your own packages; use --system for those of the system, or --root DIR"))?;
                let home = normal(home);
                (
                    format!("{}/.local/share/spam", home),
                    (profile == DEFAULT).then(|| format!("{}/.local/bin", home)),
                )
            }
        };
        Ok(Self {
            kind,
            public: kind == Kind::System && root.is_none(),
            state,
            profile: String::from(profile),
            bin,
            sysroot: None,
            inherits_system: kind == Kind::User && root.is_none(),
            explicit_root: root.is_some(),
        })
    }
    /// The system scope of the system whose root is mounted at `sysroot`
    /// (normalised, `sysroot::path`; spam-001).
    pub fn beneath(sysroot: &str, profile: &str) -> Result<Self> {
        let state = format!("{}{}", sysroot, SYSTEM_STATE);
        let mut target = Self::new(Kind::System, Some(&state), profile, None)?;
        target.sysroot = Some(String::from(sysroot));
        target.explicit_root = false;
        Ok(target)
    }
    pub fn policy(&self) -> Policy {
        self.kind.policy()
    }
    /// The normalised state path, as this system reaches it: for messages.
    pub fn shown_state(&self) -> String {
        normal(&self.state)
    }
    /// The state path the links in the store's trees are built from: where the
    /// state is when its system runs, so without `--sysroot`.
    pub fn link_state(&self) -> String {
        match self.sysroot {
            Some(_) => String::from(SYSTEM_STATE),
            None => self.shown_state(),
        }
    }
    /// The normalised profile directory.
    pub fn shown_profile(&self) -> String {
        profile_path(&self.shown_state(), &self.profile)
    }
    /// The profile directory under the state path as given.
    pub fn given_profile(&self) -> String {
        profile_path(self.state.trim_end_matches('/'), &self.profile)
    }
}

/// `STATE/profiles/NAME`.
pub fn profile_path(state: &str, profile: &str) -> String {
    format!("{}/profiles/{}", state, profile)
}

/// The text of the link `~/.local/bin/NAME`: a stable path through the default
/// profile's `current` pointer, so a generation switch needs no relinking.
pub fn link_text(state: &str, name: &str) -> String {
    format!("{}/current/tree/bin/{}", profile_path(&normal(state), DEFAULT), name)
}

// Test-only override for the system state path inherited by user scopes
// (issue #11). Only `spam-fault` calls `set_system_state`; production `spam`
// always reads `SYSTEM_STATE` (`/var/lib/spam`) with `Policy::Shared`.
static SYSTEM_STATE_PATH: AtomicPtr<String> = AtomicPtr::new(core::ptr::null_mut());
static SYSTEM_STATE_PRIVATE: AtomicBool = AtomicBool::new(false);

/// Use another system state directory for inherited repositories (test-only).
/// `private`: open with `Policy::Private` (caller-owned, mode 0700/0600) when
/// non-root host tests populate it via `--user --root`.
pub fn set_system_state(path: &str, private: bool) {
    let leaked = Box::into_raw(Box::new(String::from(path)));
    SYSTEM_STATE_PATH.store(leaked, Ordering::Relaxed);
    SYSTEM_STATE_PRIVATE.store(private, Ordering::Relaxed);
}

/// The overridden system state directory and whether it uses `Policy::Private`
/// (`None` in production `spam`).
pub fn system_state_override() -> Option<(String, bool)> {
    let p = SYSTEM_STATE_PATH.load(Ordering::Relaxed);
    if p.is_null() {
        None
    } else {
        // SAFETY: a non-null pointer was leaked by `set_system_state` and is never freed.
        Some((unsafe { (*p).clone() }, SYSTEM_STATE_PRIVATE.load(Ordering::Relaxed)))
    }
}
