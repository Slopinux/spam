//! Official repository channel catalog (`/etc/spam/channels.toml`; issue #28).
//!
//! A channel catalog names the distribution's repositories, their fixed
//! priority order (`order = ["core", "extra", "community", "dev"]`), and the
//! pinned root metadata SHA-256, URL, optional mirrors, optional CA file path,
//! description, and optional warning for each channel:
//!
//! ```toml
//! order = ["core", "extra", "community", "dev"]
//!
//! [core]
//! url = "https://spam.piwo.ovh/core"
//! root_sha256 = "648d..."
//! ca = "/etc/slop/gts-root-r4.pem"
//! description = "Core Slopinux base packages"
//!
//! [dev]
//! url = "https://spam.piwo.ovh/dev"
//! root_sha256 = "c025..."
//! ca = "/etc/slop/gts-root-r4.pem"
//! description = "Development and testing packages"
//! warning = "dev is a testing channel"
//! ```
//!
//! `spam repo enable NAME` enables a channel from this file, inserting it into
//! the scope's repository list at its catalog priority position so catalog
//! channels always take priority in the order `order` specifies regardless of
//! the order they were enabled. `spam repo disable NAME` disables it while
//! keeping its trusted state as retained (preserving rollback protection).
//!
//! Security model matches `config.rs`: the catalog file is read only when it
//! and its directory belong to the expected owner (root in production) and are
//! not writable by group or others, the file is a single-link regular file of
//! at most [`MAX_BYTES`], and no component of its path is a symbolic link.
//! An explicit `--root DIR` never reads the host's `/etc/spam/channels.toml`.
use crate::{
    config::Problem,
    fs::{self, Error, Fd, Result},
    repo_config::{self, Entry},
    repo_metadata,
    repos,
    scope::{self, Target},
    toml,
};
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use sloplibc::ffi;

/// The system channel catalog path.
pub const SYSTEM_FILE: &str = "/etc/spam/channels.toml";
/// The largest channel catalog file read.
pub const MAX_BYTES: usize = 64 * 1024;
/// Longest description string.
pub const MAX_DESCRIPTION: usize = 256;
/// Longest warning string.
pub const MAX_WARNING: usize = 512;

/// One channel entry in the catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub name: String,
    pub url: String,
    pub mirrors: Vec<String>,
    /// Absolute path to the PEM CA file (required iff `url` is `https://`).
    pub ca: Option<String>,
    pub root_sha256: [u8; 32],
    pub description: String,
    pub warning: Option<String>,
}

/// A validated channel catalog in fixed priority order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalog {
    pub channels: Vec<Channel>,
}

impl Catalog {
    /// Parse and validate a channel catalog from TOML bytes (pure; hostile input).
    pub fn parse(text: &[u8]) -> core::result::Result<Catalog, Problem> {
        if text.len() > MAX_BYTES {
            return Err(Problem {
                line: 0,
                column: 0,
                message: format!("is larger than {} bytes", MAX_BYTES),
            });
        }
        let (root, located) = toml::parse_located(text).map_err(|e| Problem {
            line: e.line,
            column: e.column,
            message: format!("{}", e.kind),
        })?;
        let line_of = |key: &str, leaf: Option<&str>| -> u32 {
            let mut table_line = 0;
            for (path, line) in &located {
                if path.first().map(String::as_str) != Some(key) {
                    continue;
                }
                match (leaf, path.get(1).map(String::as_str)) {
                    (None, None) => return *line,
                    (Some(want), Some(got)) if want == got => return *line,
                    (Some(_), None) => table_line = *line,
                    _ => {}
                }
            }
            table_line
        };
        let err = |line: u32, message: String| Problem { line, column: 0, message };

        let order_val = root
            .get("order")
            .ok_or_else(|| err(0, "missing required top-level key order = [...]".to_string()))?;
        let order_line = line_of("order", None);
        let order_arr = order_val
            .as_array()
            .ok_or_else(|| err(order_line, "order must be an array of channel names".to_string()))?;
        if order_arr.is_empty() {
            return Err(err(order_line, "order must list at least one channel".to_string()));
        }
        if order_arr.len() > repo_config::MAX_REPOSITORIES {
            return Err(err(
                order_line,
                format!("order lists more than {} channels", repo_config::MAX_REPOSITORIES),
            ));
        }
        let mut order: Vec<String> = Vec::with_capacity(order_arr.len());
        for item in order_arr {
            let name = item
                .as_str()
                .ok_or_else(|| err(order_line, "every entry in order must be a string".to_string()))?;
            if name == "order" {
                return Err(err(order_line, "channel name cannot be \"order\"".to_string()));
            }
            if !repo_metadata::valid_name(name) {
                return Err(err(order_line, format!("invalid channel name in order: {}", shown(name))));
            }
            if order.iter().any(|n| n == name) {
                return Err(err(order_line, format!("duplicate channel name in order: {}", name)));
            }
            order.push(name.to_string());
        }

        // Every top-level key besides `order` must appear in `order` and be a table.
        for (key, value) in &root {
            if key == "order" {
                continue;
            }
            if !order.iter().any(|n| n == key) {
                return Err(err(
                    line_of(key, None),
                    format!("unknown channel or key {} (not listed in order)", shown(key)),
                ));
            }
            if value.as_table().is_none() {
                return Err(err(line_of(key, None), format!("{} must be a table ([{}])", key, key)));
            }
        }

        let mut channels = Vec::with_capacity(order.len());
        for name in &order {
            let table = root
                .get(name)
                .and_then(toml::Value::as_table)
                .ok_or_else(|| err(order_line, format!("channel {} listed in order has no [{}] table", name, name)))?;
            let tline = line_of(name, None);
            for key in table.keys() {
                if !matches!(
                    key.as_str(),
                    "url" | "root_sha256" | "ca" | "mirrors" | "description" | "warning"
                ) {
                    return Err(err(
                        line_of(name, Some(key)),
                        format!("unknown key {}.{}", name, shown(key)),
                    ));
                }
            }
            let url_raw = table
                .get("url")
                .ok_or_else(|| err(tline, format!("channel {} is missing required key url", name)))?
                .as_str()
                .ok_or_else(|| err(line_of(name, Some("url")), format!("{}.url must be a string", name)))?;
            let url = repo_config::location(url_raw).map_err(|r| {
                err(line_of(name, Some("url")), format!("{}.url: {}", name, r.message()))
            })?;

            let digest_raw = table
                .get("root_sha256")
                .ok_or_else(|| err(tline, format!("channel {} is missing required key root_sha256", name)))?
                .as_str()
                .ok_or_else(|| {
                    err(
                        line_of(name, Some("root_sha256")),
                        format!("{}.root_sha256 must be a string", name),
                    )
                })?;
            let root_sha256 = repo_config::digest(digest_raw).ok_or_else(|| {
                err(
                    line_of(name, Some("root_sha256")),
                    format!("{}.root_sha256 must be 64 lowercase hex digits", name),
                )
            })?;

            let mirrors = match table.get("mirrors") {
                None => Vec::new(),
                Some(v) => {
                    let mline = line_of(name, Some("mirrors"));
                    let arr = v
                        .as_array()
                        .ok_or_else(|| err(mline, format!("{}.mirrors must be an array of strings", name)))?;
                    let mut raw = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item
                            .as_str()
                            .ok_or_else(|| err(mline, format!("{}.mirrors entries must be strings", name)))?;
                        raw.push(s.to_string());
                    }
                    repo_config::mirrors(&url, &raw)
                        .map_err(|r| err(mline, format!("{}.mirrors: {}", name, r.message())))?
                }
            };

            let ca = match table.get("ca") {
                None => None,
                Some(v) => {
                    let cline = line_of(name, Some("ca"));
                    let raw = v
                        .as_str()
                        .ok_or_else(|| err(cline, format!("{}.ca must be a string path", name)))?;
                    let path = check_ca_path(raw)
                        .map_err(|m| err(cline, format!("{}.ca: {}", name, m)))?;
                    Some(path)
                }
            };
            match (repo_config::is_https(&url), ca.is_some()) {
                (true, false) => {
                    return Err(err(
                        tline,
                        format!("channel {} uses https:// and requires a ca file path", name),
                    ))
                }
                (false, true) => {
                    return Err(err(
                        line_of(name, Some("ca")),
                        format!("channel {} is not https:// and must not set ca", name),
                    ))
                }
                _ => {}
            }

            let description = match table.get("description") {
                None => String::new(),
                Some(v) => {
                    let dline = line_of(name, Some("description"));
                    let s = v
                        .as_str()
                        .ok_or_else(|| err(dline, format!("{}.description must be a string", name)))?;
                    if s.len() > MAX_DESCRIPTION || s.chars().any(char::is_control) {
                        return Err(err(
                            dline,
                            format!(
                                "{}.description must be at most {} bytes without control characters",
                                name, MAX_DESCRIPTION
                            ),
                        ));
                    }
                    s.to_string()
                }
            };

            let warning = match table.get("warning") {
                None => None,
                Some(v) => {
                    let wline = line_of(name, Some("warning"));
                    let s = v
                        .as_str()
                        .ok_or_else(|| err(wline, format!("{}.warning must be a string", name)))?;
                    if s.len() > MAX_WARNING || s.chars().any(char::is_control) {
                        return Err(err(
                            wline,
                            format!(
                                "{}.warning must be at most {} bytes without control characters",
                                name, MAX_WARNING
                            ),
                        ));
                    }
                    (!s.is_empty()).then(|| s.to_string())
                }
            };

            channels.push(Channel {
                name: name.clone(),
                url,
                mirrors,
                ca,
                root_sha256,
                description,
                warning,
            });
        }
        Ok(Catalog { channels })
    }

    /// Look up a channel by name.
    pub fn find(&self, name: &str) -> Option<&Channel> {
        self.channels.iter().find(|c| c.name == name)
    }

    /// All channel names in priority order.
    pub fn names(&self) -> Vec<&str> {
        self.channels.iter().map(|c| c.name.as_str()).collect()
    }

    /// Priority rank (0 = highest) of a channel name in this catalog.
    pub fn rank(&self, name: &str) -> Option<usize> {
        self.channels.iter().position(|c| c.name == name)
    }

    /// Priority rank (0 = highest) of an entry if it matches a catalog
    /// channel's trust identity (`name` and `root_sha256`). Unrelated custom
    /// entries that reuse a channel name with a different root fingerprint
    /// return `None` and are never promoted or reordered.
    pub fn entry_rank(&self, entry: &Entry) -> Option<usize> {
        self.channels
            .iter()
            .position(|c| c.name == entry.name && c.root_sha256 == entry.root_sha256)
    }

    /// Where to insert `entry` into `entries`: if `entry` matches a catalog
    /// channel's trust identity (`name` and `root_sha256`), before the first
    /// existing matching official channel of lower priority; otherwise at the
    /// end.
    pub fn insert_index(&self, entries: &[Entry], entry: &Entry) -> usize {
        let Some(my_rank) = self.entry_rank(entry) else {
            return entries.len();
        };
        entries
            .iter()
            .position(|e| self.entry_rank(e).is_some_and(|r| r > my_rank))
            .unwrap_or(entries.len())
    }

    /// Normalize the order of all entries matching a catalog channel's trust
    /// identity (`name` and `root_sha256`) into fixed catalog priority order
    /// in-place, leaving every non-matching custom entry at its exact slot so
    /// custom relative order and positions are preserved.
    pub fn normalize(&self, entries: &mut [Entry]) {
        let mut slots: Vec<usize> = Vec::new();
        let mut ranked: Vec<(usize, Entry)> = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            if let Some(rank) = self.entry_rank(e) {
                slots.push(i);
                ranked.push((rank, e.clone()));
            }
        }
        if slots.len() <= 1 {
            return;
        }
        ranked.sort_by_key(|(rank, _)| *rank);
        for (slot, (_, entry)) in slots.into_iter().zip(ranked) {
            entries[slot] = entry;
        }
    }

    /// Resolve a channel's CA file path for `target`: under `--sysroot DIR`,
    /// prefer `DIR<ca>` if it exists and fall back to `<ca>` on the live host.
    pub fn resolve_ca_path(ca: &str, sysroot: Option<&str>) -> String {
        if let Some(root) = sysroot {
            let under = format!("{}{}", root, ca);
            if let Ok(slash) = fs::absolute("/", false) {
                if !matches!(fs::lstat(&slash, &under), Err(Error::Io(ffi::ENOENT))) {
                    return under;
                }
            }
        }
        ca.to_string()
    }

    /// Load the channel catalog for `target`.
    /// - With explicit `--root DIR`: returns `Ok(None)` (independent state).
    /// - With `--sysroot DIR`: reads `DIR/etc/spam/channels.toml` first; if
    ///   missing (`ENOENT`), falls back to the running system's catalog file.
    /// - Otherwise: reads the system catalog file (`/etc/spam/channels.toml`,
    ///   or the test override in `spam-fault`).
    ///
    /// Returns `Ok(None)` when no catalog file exists; returns an error if a
    /// catalog file exists but cannot be trusted or parsed.
    pub fn load(target: &Target) -> Result<Option<Catalog>> {
        if target.explicit_root {
            return Ok(None);
        }
        if let Some(sysroot) = &target.sysroot {
            // Validate --sysroot before touching `<sysroot>/etc/spam/channels.toml`
            // so a non-directory, missing, or unsafe sysroot reports code `sysroot`.
            crate::sysroot::open_state(sysroot, false)?;
            let under = format!("{}{}", sysroot, SYSTEM_FILE);
            if let Some(cat) = read_catalog(&under, 0)? {
                return Ok(Some(cat));
            }
        }
        Self::load_system()
    }

    /// Load the running system's channel catalog (`/etc/spam/channels.toml`, or
    /// the test override in `spam-fault`).
    pub fn load_system() -> Result<Option<Catalog>> {
        let (path, owner) = system_file();
        read_catalog(&path, owner)
    }
}

fn check_ca_path(path: &str) -> core::result::Result<String, &'static str> {
    if !path.starts_with('/') {
        return Err("must be an absolute file path");
    }
    if path.len() > repo_config::MAX_URL || path.chars().any(char::is_control) {
        return Err("must be at most 4,095 bytes without control characters");
    }
    if path.split('/').any(|c| c == "." || c == "..") {
        return Err("must not contain . or .. components");
    }
    let norm = scope::normal(path);
    if norm == "/" {
        return Err("must name a file, not /");
    }
    Ok(norm)
}

fn shown(key: &str) -> String {
    let mut text = crate::display::line(key);
    if text.chars().count() > 64 {
        text = text.chars().take(64).collect::<String>() + "...";
    }
    text
}

// Test-only override for the system channel catalog path and required owner.
// Only `spam-fault` calls `set_system_file`; production `spam` always reads
// `/etc/spam/channels.toml` owned by root (uid 0).
static SYSTEM_PATH: AtomicPtr<String> = AtomicPtr::new(core::ptr::null_mut());
static SYSTEM_OWNER: AtomicU32 = AtomicU32::new(0);

/// Use another channel catalog file, owned by `owner`, for this process (test-only).
pub fn set_system_file(path: &str, owner: u32) {
    let leaked = Box::into_raw(Box::new(path.to_string()));
    SYSTEM_PATH.store(leaked, Ordering::Relaxed);
    SYSTEM_OWNER.store(owner, Ordering::Relaxed);
}

fn system_file() -> (String, u32) {
    let p = SYSTEM_PATH.load(Ordering::Relaxed);
    if p.is_null() {
        (SYSTEM_FILE.to_string(), 0)
    } else {
        // SAFETY: a non-null pointer was leaked by `set_system_file` and is never freed.
        (unsafe { (*p).clone() }, SYSTEM_OWNER.load(Ordering::Relaxed))
    }
}

fn who(uid: u32) -> String {
    if uid == 0 {
        "root".to_string()
    } else {
        format!("uid {}", uid)
    }
}

fn split(path: &str) -> Option<(&str, &str)> {
    let (dir, leaf) = path.rsplit_once('/')?;
    (!leaf.is_empty() && path.starts_with('/')).then_some((if dir.is_empty() { "/" } else { dir }, leaf))
}

fn failed(path: &str, e: &Error) -> String {
    match e {
        Error::Io(n) => format!("{}: cannot be read: {} (errno {})", path, fs::errno_text(*n), n),
        Error::Invalid("unsafe state path ancestor") => format!(
            "{}: a directory on its path is not owned by root or the caller, or is writable by group or others",
            path
        ),
        Error::Invalid(m) if *m == fs::SYMLINK_COMPONENT => format!(
            "{}: a component of the path is a symbolic link or not a directory (spam never follows symbolic links to its channel catalog)",
            path
        ),
        Error::Invalid(m) => format!("{}: {}", path, m),
        other => format!("{}: {:?}", path, other),
    }
}

fn absent(dir: &str) -> bool {
    let Ok(root) = fs::absolute("/", false) else { return false };
    matches!(fs::lstat(&root, dir), Err(Error::Io(ffi::ENOENT)))
}

fn open_dir(dir: &str, path: &str, owner: u32) -> core::result::Result<Option<Fd>, String> {
    let fd = match fs::absolute(dir, false) {
        Ok(fd) => fd,
        Err(Error::Io(ffi::ENOENT)) => return Ok(None),
        Err(e @ Error::Invalid(m)) if m == fs::SYMLINK_COMPONENT || m == "unsafe state path ancestor" => {
            return if absent(dir) { Ok(None) } else { Err(failed(path, &e)) };
        }
        Err(e) => return Err(failed(path, &e)),
    };
    let st = fd.stat().map_err(|e| failed(path, &e))?;
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{}: the directory must be owned by {} and not writable by group or others",
            path,
            who(owner)
        ));
    }
    Ok(Some(fd))
}

fn read_in(dir: &Fd, path: &str, leaf: &str, owner: u32) -> core::result::Result<Option<Vec<u8>>, String> {
    let fd = match dir.open(leaf, 0) {
        Ok(fd) => fd,
        Err(Error::Io(ffi::ENOENT)) => return Ok(None),
        Err(Error::Io(fs::ELOOP)) => {
            return Err(format!(
                "{}: is a symbolic link (spam never follows links to its channel catalog)",
                path
            ))
        }
        Err(e) => return Err(failed(path, &e)),
    };
    let st = fd.stat().map_err(|e| failed(path, &e))?;
    if st.st_mode & ffi::S_IFMT != ffi::S_IFREG {
        return Err(format!("{}: is not a regular file", path));
    }
    if st.st_nlink != 1 {
        return Err(format!("{}: has more than one hard link", path));
    }
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{}: must be owned by {} and not writable by group or others",
            path,
            who(owner)
        ));
    }
    if st.st_size < 0 || st.st_size as u64 > MAX_BYTES as u64 {
        return Err(format!("{}: is larger than {} bytes", path, MAX_BYTES));
    }
    let bytes = fd.read_to_end(MAX_BYTES).map_err(|e| match e {
        Error::Invalid(_) => format!("{}: is larger than {} bytes", path, MAX_BYTES),
        e => failed(path, &e),
    })?;
    Ok(Some(bytes))
}

fn read_catalog(path: &str, owner: u32) -> Result<Option<Catalog>> {
    let invalid = |m: String| repos::error("invalid", format!("channel catalog cannot be used: {}", m));
    let Some((dir, leaf)) = split(path) else {
        return Err(invalid(format!("{}: not an absolute file path", path)));
    };
    let Some(fd) = open_dir(dir, path, owner).map_err(invalid)? else {
        return Ok(None);
    };
    let Some(bytes) = read_in(&fd, path, leaf, owner).map_err(invalid)? else {
        return Ok(None);
    };
    Catalog::parse(&bytes)
        .map(Some)
        .map_err(|p| invalid(p.at(path)))
}
