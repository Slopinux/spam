//! The repository commands (Stage 8 #9 part 2, D-114): `spam repo add|list|
//! remove|update`, `spam update`, `spam search` and `spam info` for a package
//! that is not installed. Each returns the JSON value and the human text the
//! CLI prints, as `query.rs` does.
//!
//! Changes (`add`, `remove`, `update`) take the scope lock and commit by
//! replacing the repository list (repos.rs). Read-only commands (`repo list`,
//! `search`, `info`) never take the lock: they read the list once and the
//! immutable state files it names, so they see the list before or after a
//! concurrent change, never a mixture; an ordinary user may run them on the
//! system scope (D-093 answer I).
use crate::{
    channels::{self, Catalog, Channel},
    database::{self, Database},
    fs::{self, Error, Fd, Result},
    json::Json,
    query::Answer,
    repo_config::{self, Entry, Retained},
    repo_metadata::{Error as MetaError, Role, Target as Offer, Targets},
    repo_trust::{self, TrustedState},
    repos::{self, Loaded, Repos, View},
    repo_transport::RepoTransport,
    repository::{self, Selection, Transport},
    scope::{self, Target},
    store::{self, Hook},
    version::Version,
    versions::{self, Spec},
};
use alloc::{
    collections::BTreeMap,
    format,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use sloptls::TrustAnchors;
use sloplibc::ffi;

fn text(s: &str) -> Json {
    Json::String(s.to_string())
}

/// The scope root and lock for a change; `create` makes a missing state
/// directory (only `repo add`). None: no state directory.
fn writer(target: &Target, create: bool) -> Result<Option<(Fd, Fd)>> {
    let policy = target.policy();
    if store::reader(policy) {
        return Err(Error::Permission(
            "the system scope's repositories can only be changed by root".to_string(),
        ));
    }
    let Some(root) = store::open_target(target, create)? else {
        return Ok(None);
    };
    let lock = store::lock(&root, true)?;
    store::check_place(target, &root)?;
    Ok(Some((root, lock)))
}

/// Whether nothing at all exists at the absolute path `path` (D-132 question 8:
/// if an ancestor is untrusted—such as `/var` owned by uid 65534 inside a
/// container—and `/var/lib/spam` does not exist at all, there is no system
/// repository list to inherit or refuse).
fn absent_path(path: &str) -> bool {
    let Ok(root) = fs::absolute("/", false) else { return false };
    matches!(fs::lstat(&root, path), Err(Error::Io(ffi::ENOENT)))
}

/// Open the system scope's repositories read-only for inheritance by an
/// ordinary user scope (issue #11). Returns `Ok(None)` when the system state
/// directory does not exist yet.
fn open_system() -> Result<Option<Repos>> {
    let (path, policy, public) = match scope::system_state_override() {
        Some((p, private)) => (p, if private { fs::Policy::Private } else { fs::Policy::Shared }, false),
        None => (scope::SYSTEM_STATE.to_string(), fs::Policy::Shared, true),
    };
    let shown = scope::normal(&path);
    let result = match store::open_root(&path, policy, false, public) {
        Ok(None) => Ok(None),
        Ok(Some(root)) => Repos::open(&root, &shown, policy, false).map(Some),
        Err(e) => Err(e),
    };
    match result {
        Ok(v) => Ok(v),
        Err(Error::Invalid(m))
            if (m == fs::SYMLINK_COMPONENT || m == "unsafe state path ancestor") && absent_path(&path) =>
        {
            Ok(None)
        }
        Err(Error::Io(n)) => Err(repos::error(
            "io",
            format!("{}: {} (errno {})", shown, fs::errno_text(n), n),
        )),
        Err(e) => Err(e),
    }
}

/// The configured repositories and their states for a read-only command, which
/// takes no lock: the list is read once and the states it names are immutable.
/// For a user scope without `--root`, also includes non-duplicate system
/// repositories read-only after the user's own (issue #11). A named state that
/// is missing may have been retired by a writer that committed a newer list in
/// between (states no list names are deleted after a successful update,
/// `repo add`, `repo set-ca` or `repo remove --forget`; D-114 round 2), so the
/// list is read again, up to three times, before such a state is reported as
/// damaged.
pub(crate) fn snapshot(target: &Target, now: u64) -> Result<View> {
    let catalog = Catalog::load(target)?;
    let mut tries = 0;
    loop {
        tries += 1;
        let own = reader(target)?;
        let system = if target.inherits_system { open_system()? } else { None };
        let view = View::new_with_catalog(own, system, catalog.as_ref(), now);
        if tries >= 3 || !view.has_missing() {
            return Ok(view);
        }
    }
}

/// Like `snapshot`, for callers that already opened `own` under their scope's
/// lock (e.g. `install`, `upgrade`, `import`, `build_deps`). Retries up to
/// three times if a concurrent root update retired an inherited system state.
pub(crate) fn view_with_own(target: &Target, own: Repos, now: u64) -> Result<View> {
    let catalog = Catalog::load(target)?;
    view_with_catalog(own, target.inherits_system, catalog.as_ref(), now)
}

/// `view_with_own` taking `inherit_system` and `catalog` explicitly (used by `build_deps`).
pub(crate) fn view_with_catalog(
    mut own: Repos,
    inherit_system: bool,
    catalog: Option<&Catalog>,
    now: u64,
) -> Result<View> {
    if !inherit_system {
        return Ok(View::new_with_catalog(own, None, catalog, now));
    }
    let mut tries = 0;
    loop {
        tries += 1;
        let system = open_system()?;
        let view = View::new_with_catalog(own, system, catalog, now);
        let sys_missing = view
            .loaded
            .states
            .iter()
            .zip(&view.inherited)
            .any(|(s, &inh)| inh && s.as_ref().err().is_some_and(repos::Damage::missing));
        if tries >= 3 || !sys_missing {
            return Ok(view);
        }
        own = view.own;
    }
}

/// Only the target scope's own repositories (no system inheritance), for
/// `spam doctor` health checks of this scope.
fn own_snapshot(target: &Target, now: u64) -> Result<(Repos, Loaded)> {
    let mut tries = 0;
    loop {
        tries += 1;
        let repos = reader(target)?;
        let loaded = Loaded::load(&repos, now);
        if tries >= 3 || !loaded.states.iter().any(|s| s.as_ref().err().is_some_and(repos::Damage::missing)) {
            return Ok((repos, loaded));
        }
    }
}

/// Whether `name` exists in the inherited system scope (for clearer errors when
/// an ordinary user tries to mutate an inherited system repository).
fn inherited_has(target: &Target, name: &str) -> Result<bool> {
    if !target.inherits_system {
        return Ok(false);
    }
    Ok(open_system()?.is_some_and(|s| s.list.find(name).is_some()))
}

fn inherited_refused(name: &str, action: &str) -> Error {
    Error::Permission(format!(
        "repository {} is inherited from the system scope and cannot be {} by an ordinary user (run this command as root)",
        name, action
    ))
}

/// The scope's claimed package names for `spam remove`'s still-needed check
/// (D-114; issue #180). Read without the lock, as `snapshot` does; a removing
/// writer already holds the scope lock.
pub fn claims(target: &Target) -> Result<repos::Claims> {
    let view = snapshot(target, fs::now()?)?;
    Ok(view.loaded.claims())
}

/// The configured repositories for a read-only command (no lock).
fn reader(target: &Target) -> Result<Repos> {
    let policy = target.policy();
    let shown = target.shown_state();
    match store::open_target(target, false)? {
        None => Ok(Repos::none(&shown, policy)),
        Some(root) => Repos::open(&root, &shown, policy, false),
    }
}

fn exists(name: &str) -> Error {
    repos::error(
        "exists",
        format!(
            "repository {} is already configured (to change it, remove it and add it again)",
            name
        ),
    )
}

fn missing(name: &str) -> Error {
    repos::error("not-found", format!("no repository named {} is configured", name))
}

/// The repository's transport (repo_transport.rs chooses it by the URL), with
/// its CA certificates for an `https://` URL (D-120).
fn transport(
    url: &str,
    mirrors: &[String],
    anchors: Option<Rc<TrustAnchors>>,
) -> core::result::Result<RepoTransport, MetaError> {
    RepoTransport::open(url, mirrors, anchors).map_err(|e| MetaError::Transport(Role::Root, e))
}

/// A CA file given to `repo add --ca` (D-120), read by `cli.rs` under the
/// `--key` path rules: its bytes as read (stored as the repository's copy), the
/// CA certificates they yield, and one line per certificate sloptls skipped
/// (`FILE:LINE: certificate skipped: REASON`), shown as warnings.
pub struct CaFile {
    pub bytes: Vec<u8>,
    pub anchors: Rc<TrustAnchors>,
    pub skipped: Vec<String>,
}

/// A metadata error in words; for an error a failed transfer caused (a
/// transport failure, a missing file, a file above its bound or not matching its
/// listing), also every server tried and why (D-118). Other errors never carry a
/// transfer's detail: the 404 that ends the walk over root versions is the
/// transport's last failure, yet unrelated to, say, an expired root.
fn reason(e: MetaError, transport: Option<&RepoTransport>) -> String {
    let text = repo_config::describe(e);
    let caused = matches!(
        e,
        MetaError::Transport(..) | MetaError::Missing(_) | MetaError::Binding(_) | MetaError::Malformed(_)
    );
    match transport.and_then(RepoTransport::failure) {
        Some(detail) if caused => format!("{} ({})", text, detail),
        _ => text,
    }
}

/// Whether a failed update passes to the next server (owners' answer of
/// 2026-12-07, D-118): the copy of a file that one server delivered failed a
/// check that another server's copy could pass (an older or expired release, a
/// signature, version or name check, a malformed file, a root that does not
/// chain). Failures every remaining server already had their turn for (a
/// transport failure, a missing file, a wrong length or SHA-256: the download
/// library tried each server for those) and local ones (the clock, the state)
/// end the update.
pub fn next_server(e: MetaError) -> bool {
    matches!(
        e,
        MetaError::Signature(_)
            | MetaError::Repository(_)
            | MetaError::Version(_)
            | MetaError::Rollback(_)
            | MetaError::Expired(_)
            | MetaError::Malformed(_)
            | MetaError::RootRotation
    )
}

/// One `repo update` of one repository (D-091 workflow), over its servers
/// (D-118): a pass starts at server `k`; when a server's copy of a file fails a
/// check (`next_server`), a new pass starts at the next server after it, from
/// the state the failed pass persisted (each pass is a complete, safe update by
/// itself). Returns the state to persist, the result, and the reasons in words,
/// one per server whose copy failed.
/// Targets naming an archive by a full URL do not fail the update (owners'
/// answer 171.b, 2026-12-11): only that package is unavailable, and install
/// refuses it (`repo_transport::archive_source`).
pub fn update_over(
    old: &TrustedState,
    transport: &mut RepoTransport,
    now: u64,
) -> (TrustedState, core::result::Result<(), MetaError>, String) {
    let mut state = old.clone();
    let mut k = 0;
    let mut reasons: Vec<String> = Vec::new();
    loop {
        if let RepoTransport::Http(h) = transport {
            h.start_at(k);
        }
        let u = repo_trust::update(&state, transport, now);
        state = u.state;
        let e = match u.result {
            Ok(()) => return (state, Ok(()), String::new()),
            Err(e) => e,
        };
        let why = reason(e, Some(transport));
        if let RepoTransport::Http(h) = transport {
            if next_server(e) {
                let from = h.delivered().unwrap_or(k).max(k);
                reasons.push(format!("{}: {}", h.server(from), why));
                if from + 1 < h.servers() {
                    k = from + 1;
                    continue;
                }
                return (state, Err(e), reasons.join("; "));
            }
        }
        reasons.push(why);
        return (state, Err(e), reasons.join("; "));
    }
}

/// `repo list` row of one repository.
fn row(entry: &Entry, state: &TrustedState, now: u64) -> (Json, String) {
    let reason = repos::unavailable(entry, state, now);
    let status = if reason.is_none() { "ok" } else { "unavailable" };
    let versions = repos::versions(state);
    let packages = state.last_targets().map_or(0, |t| t.packages.len());
    let expires = state.current().map(|c| {
        [
            state.root().header.expires,
            c.timestamp.doc.header.expires,
            c.snapshot.doc.header.expires,
            c.targets.doc.header.expires,
        ]
        .into_iter()
        .min()
        .unwrap_or(0)
    });
    let message = reason.map(repo_config::describe);
    let value = database::object(&[
        ("name", text(&entry.name)),
        ("url", text(&entry.url)),
        ("mirrors", mirrors(entry)),
        ("ca_sha256", ca_sha256(entry)),
        ("root_sha256", text(&crate::repo_metadata::hex(&entry.root_sha256))),
        ("status", text(status)),
        ("reason", reason.map_or(Json::Null, |r| text(&repo_config::code(r)))),
        ("message", message.as_deref().map_or(Json::Null, text)),
        ("last_update", text(&entry.result)),
        ("checked", Json::from_u64(entry.checked)),
        (
            "versions",
            Json::Object(versions.iter().map(|(k, v)| (k.to_string(), Json::from_u64(*v))).collect()),
        ),
        ("packages", Json::from_u64(packages as u64)),
        ("expires", expires.map_or(Json::Null, Json::from_u64)),
    ]);
    let human = crate::display::line(&format!(
        "{} {}{} {}{} (targets version {}, {} package entries)",
        entry.name,
        entry.url,
        mirrors_text(entry),
        status,
        message.map(|m| format!(": {}", m)).unwrap_or_default(),
        versions[3].1,
        packages
    ));
    (value, human)
}

/// `repo list` row of a repository whose state cannot be used: status
/// `damaged`, reason `state`, the message naming the file.
fn damaged_row(entry: &Entry, message: &str) -> (Json, String) {
    let versions = ["root", "timestamp", "snapshot", "targets"];
    let value = database::object(&[
        ("name", text(&entry.name)),
        ("url", text(&entry.url)),
        ("mirrors", mirrors(entry)),
        ("ca_sha256", ca_sha256(entry)),
        ("root_sha256", text(&crate::repo_metadata::hex(&entry.root_sha256))),
        ("status", text("damaged")),
        ("reason", text(&repo_config::code(MetaError::State))),
        ("message", text(message)),
        ("last_update", text(&entry.result)),
        ("checked", Json::from_u64(entry.checked)),
        (
            "versions",
            Json::Object(versions.iter().map(|k| (k.to_string(), Json::from_u64(0))).collect()),
        ),
        ("packages", Json::from_u64(0)),
        ("expires", Json::Null),
    ]);
    (value, crate::display::line(&format!("{} {}{} damaged: {}", entry.name, entry.url, mirrors_text(entry), message)))
}

fn mirrors(entry: &Entry) -> Json {
    Json::Array(entry.mirrors.iter().map(|m| text(m)).collect())
}

/// The SHA-256 of an `https://` repository's stored CA file (null otherwise):
/// which CA certificates its servers are verified against, read from the list
/// alone, so `repo list` needs no CA file to be loadable (D-120).
fn ca_sha256(entry: &Entry) -> Json {
    entry.ca.as_ref().map_or(Json::Null, |ca| text(&crate::repo_metadata::hex(&ca.sha256)))
}

/// ` (mirrors: A, B)` when the repository has mirrors, and ` (CA file sha256
/// HEX)` for an `https://` repository.
fn mirrors_text(entry: &Entry) -> String {
    let mut out = String::new();
    if !entry.mirrors.is_empty() {
        out = format!(" (mirrors: {})", entry.mirrors.join(", "));
    }
    if let Some(ca) = &entry.ca {
        out.push_str(&format!(" (CA file sha256 {})", crate::repo_metadata::hex(&ca.sha256)));
    }
    out
}

/// `repo list` row of a disabled catalog channel (issue #28).
fn disabled_row(ch: &Channel) -> (Json, String) {
    let value = database::object(&[
        ("name", text(&ch.name)),
        ("url", text(&ch.url)),
        ("mirrors", Json::Array(ch.mirrors.iter().map(|m| text(m)).collect())),
        ("ca_sha256", Json::Null),
        ("root_sha256", text(&crate::repo_metadata::hex(&ch.root_sha256))),
        ("status", text("disabled")),
        ("reason", Json::Null),
        ("message", Json::Null),
        ("last_update", Json::Null),
        ("checked", Json::Null),
        ("versions", Json::Null),
        ("packages", Json::from_u64(0)),
        ("expires", Json::Null),
        ("inherited", Json::Bool(false)),
        ("description", text(&ch.description)),
        ("warning", ch.warning.as_deref().map_or(Json::Null, text)),
    ]);
    let desc = if ch.description.is_empty() {
        String::new()
    } else {
        format!(" - {}", ch.description)
    };
    let human = crate::display::line(&format!(
        "{} {} disabled{} (enable with spam repo enable {})",
        ch.name, ch.url, desc, ch.name
    ));
    (value, human)
}

/// That the scope has no own repository. For `spam update` as an ordinary user
/// whose scope inherits system repositories, explains that those are read-only
/// and updated by root (#11).
pub fn none_configured(target: &Target) -> String {
    let mut line = "no repositories configured".to_string();
    if target.inherits_system {
        let names: Vec<String> = open_system()
            .ok()
            .flatten()
            .map_or(Vec::new(), |r| r.list.entries.iter().map(|e| e.name.clone()).collect());
        if !names.is_empty() {
            line = format!(
                "{} for your own packages; inherited system repositories ({}) are read-only and updated by root",
                line,
                names.join(", ")
            );
        }
    }
    crate::display::line(&line)
}

/// `spam repo list`. Shows own repositories first, then non-duplicate inherited
/// system repositories (`(from system)`, issue #11), then any disabled channels
/// from `/etc/spam/channels.toml` (issue #28).
pub fn list(target: &Target) -> Result<Answer> {
    let now = fs::now()?;
    let view = snapshot(target, now)?;
    let catalog = Catalog::load(target)?;
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    for (i, (entry, state)) in view.loaded.entries.iter().zip(&view.loaded.states).enumerate() {
        let inherited = view.is_inherited(i);
        let (mut value, mut human) = match state {
            Ok(state) => row(entry, state, now),
            Err(why) => damaged_row(entry, &view.damaged(i, why)),
        };
        if let Json::Object(fields) = &mut value {
            fields.insert("inherited".to_string(), Json::Bool(inherited));
        }
        if inherited {
            human.push_str(" (from system)");
        }
        rows.push(value);
        lines.push(human);
    }
    if let Some(cat) = &catalog {
        for ch in &cat.channels {
            if view.loaded.entries.iter().any(|e| e.name == ch.name) {
                continue;
            }
            let (value, human) = disabled_row(ch);
            rows.push(value);
            lines.push(human);
        }
    }
    if lines.is_empty() {
        lines.push(format!(
            "{} (add one with spam repo add NAME DIRECTORY --root-sha256 HEX)",
            none_configured(target)
        ));
    }
    Ok((Json::Array(rows), lines.join("\n")))
}

/// `spam repo add NAME URL --root-sha256 HEX [--mirror URL …] [--ca FILE]`:
/// bootstrap trust from the root metadata file with that SHA-256 (D-091
/// decision 3), run a complete first update and only then record the
/// repository (open question 1 of D-114: a failure adds nothing and creates
/// nothing). A removed repository of the same name and root fingerprint resumes
/// from its retained trusted state instead of the root file (owners' answer of
/// 2026-12-07). Checkpoints: `locked`, `repo-state-written`, `repo-ca-written`
/// (`https://` only), `repo-list-written`, `before-commit`, `committed`,
/// `commit-synced`.
///
/// `url` and `mirrors` are in their stored form (repo_config::location and
/// mirrors). Over HTTP every metadata file is fetched from the URL, then each
/// mirror in order (D-118); nothing is written before the first update passed.
/// `ca` is given exactly for an `https://` URL (owners' answer of 2026-12-07:
/// there is no default): its certificates verify every connection of the first
/// update, and its bytes are stored for the repository, named by the list with
/// their SHA-256, for every later command (D-120). Nothing is taken from a
/// retained entry but its trusted state.
pub fn add(
    target: &Target,
    name: &str,
    url: &str,
    mirrors: &[String],
    ca: Option<&CaFile>,
    root_sha256: &[u8; 32],
    hook: Hook,
) -> Result<Answer> {
    let catalog = Catalog::load(target)?;
    add_inner(target, name, url, mirrors, ca, root_sha256, catalog.as_ref(), false, None, hook)
}

/// `spam repo enable NAME` (issue #28): enable a channel from the channel
/// catalog (`/etc/spam/channels.toml`), inserting it into the scope's
/// repository list at its fixed catalog priority position so catalog channels
/// always take priority in catalog order regardless of enable order.
pub fn enable(target: &Target, name: &str, hook: Hook) -> Result<Answer> {
    if store::reader(target.policy()) {
        return Err(Error::Permission(
            "the system scope's repositories can only be changed by root".to_string(),
        ));
    }
    let catalog = match Catalog::load(target)? {
        Some(cat) => cat,
        None if target.explicit_root => {
            return Err(repos::error(
                "not-found",
                "--root does not read /etc/spam/channels.toml; add repositories explicitly with spam repo add"
                    .to_string(),
            ))
        }
        None => {
            return Err(repos::error(
                "not-found",
                "no channel catalog is configured (missing /etc/spam/channels.toml); add repositories explicitly with spam repo add"
                    .to_string(),
            ))
        }
    };
    let ch = catalog.find(name).ok_or_else(|| {
        repos::error(
            "not-found",
            format!("unknown channel {} (available channels: {})", name, catalog.names().join(", ")),
        )
    })?;
    let ca_file = match &ch.ca {
        Some(path) => {
            let resolved = channels::Catalog::resolve_ca_path(path, target.sysroot.as_deref());
            Some(crate::cli::read_ca(&resolved)?)
        }
        None => None,
    };
    add_inner(
        target,
        &ch.name,
        &ch.url,
        &ch.mirrors,
        ca_file.as_ref(),
        &ch.root_sha256,
        Some(&catalog),
        true,
        ch.warning.as_deref(),
        hook,
    )
}

/// `spam repo disable NAME` (issue #28): disable a catalog channel in this
/// scope while keeping its trusted state as retained (preserving rollback
/// protection if it is enabled again later).
pub fn disable(target: &Target, name: &str, hook: Hook) -> Result<Answer> {
    if store::reader(target.policy()) {
        return Err(Error::Permission(
            "the system scope's repositories can only be changed by root".to_string(),
        ));
    }
    let catalog = match Catalog::load(target)? {
        Some(cat) => cat,
        None if target.explicit_root => {
            return Err(repos::error(
                "not-found",
                format!(
                    "--root does not read /etc/spam/channels.toml; use spam repo remove {} to remove a repository",
                    name
                ),
            ))
        }
        None => {
            return Err(repos::error(
                "not-found",
                format!(
                    "no channel catalog is configured (missing /etc/spam/channels.toml); use spam repo remove {} to remove a repository",
                    name
                ),
            ))
        }
    };
    let ch = catalog.find(name).ok_or_else(|| {
        repos::error(
            "not-found",
            format!(
                "{} is not a catalog channel (available channels: {}; use spam repo remove {} for manually added repositories)",
                name,
                catalog.names().join(", "),
                name
            ),
        )
    })?;
    remove_inner(target, name, Some(&ch.root_sha256), hook)
}

#[allow(clippy::too_many_arguments)]
fn add_inner(
    target: &Target,
    name: &str,
    url: &str,
    mirrors: &[String],
    ca: Option<&CaFile>,
    root_sha256: &[u8; 32],
    catalog: Option<&Catalog>,
    from_enable: bool,
    channel_warning: Option<&str>,
    hook: Hook,
) -> Result<Answer> {
    if store::reader(target.policy()) {
        return Err(Error::Permission(
            "the system scope's repositories can only be changed by root".to_string(),
        ));
    }
    let already = |existing: &Entry| {
        if from_enable {
            if existing.root_sha256 == *root_sha256 {
                repos::error("exists", format!("channel {} is already enabled", name))
            } else {
                repos::error(
                    "exists",
                    format!(
                        "repository {} is already configured with a different root fingerprint (not catalog channel {}); remove it explicitly with spam repo remove {} first",
                        name, name, name
                    ),
                )
            }
        } else {
            exists(name)
        }
    };
    // A name already configured is refused before the repository is read
    // (checked again under the lock below).
    let before = reader(target)?;
    if let Some(i) = before.list.find(name) {
        return Err(already(&before.list.entries[i]));
    }
    // A removed repository of this name and root fingerprint resumes from its
    // retained trusted state, so its rollback protection is kept (owners'
    // answer of 2026-12-07). A retained state that cannot be used never blocks
    // the add: it starts fresh, says why, and the retained entry is dropped.
    let kept = before
        .list
        .retained_for(name, root_sha256)
        .map(|i| before.list.retained[i].clone());
    let (resume, warning) = match &kept {
        None => (None, None),
        Some(k) => match before.load_retained(k) {
            Ok(state) => (Some(state), None),
            Err(why) => (
                None,
                Some(format!(
                    "the retained trusted metadata state of {} ({}) cannot be used: {}; it starts fresh, so its rollback protection is forgotten",
                    name,
                    before.shown(&k.state),
                    why
                )),
            ),
        },
    };
    // The repository is verified before anything is created or locked, so a
    // refused `repo add` leaves no trace (not even a new state directory).
    let now = fs::now()?;
    let refused = |e: MetaError, t: Option<&RepoTransport>| {
        repos::error(
            "repository",
            format!("repository {} was not added: {}", name, reason(e, t)),
        )
    };
    if repo_config::is_https(url) != ca.is_some() {
        return Err(Error::Invalid("--ca is given exactly for an https:// repository"));
    }
    let mut transport = transport(url, mirrors, ca.map(|c| c.anchors.clone())).map_err(|e| refused(e, None))?;
    let start = match &resume {
        Some(state) => state.clone(),
        None => {
            // Every server is asked for a root file until one has the pinned
            // SHA-256 (review of PR #129).
            if let RepoTransport::Http(h) = &mut transport {
                h.pin_root(Some(*root_sha256));
            }
            let mut real = String::new();
            let anchored = repo_trust::bootstrap_named(name, root_sha256, &mut transport, now, &mut real);
            if let RepoTransport::Http(h) = &mut transport {
                h.pin_root(None);
            }
            match anchored {
                Ok(anchored) => anchored,
                // At `repo add` this means no root file among the versions read had
                // the given SHA-256 (D-091 bootstrap reads at most 1,024 versions).
                Err(MetaError::TooManyRoots) => {
                    return Err(repos::error(
                        "repository",
                        format!(
                            "repository {} was not added: none of root metadata versions 1 to {} has the given SHA-256 (check --root-sha256 and the repository)",
                            name,
                            repo_trust::MAX_ROOT_STEPS
                        ),
                    ))
                }
                Err(MetaError::RepositoryName) => {
                    return Err(repos::error(
                        "repository",
                        format!("repository {name} was not added: its own name is {real}; add it with that name: spam repo add {real} …"),
                    ))
                }
                Err(e) => return Err(refused(e, Some(&transport))),
            }
        }
    };
    let (state, result, why) = update_over(&start, &mut transport, now);
    let refused: Vec<String> = transport.warnings().to_vec();
    if result.is_err() {
        return Err(repos::error(
            "repository",
            format!(
                "repository {} was not added: its first update failed{}: {}",
                name,
                if resume.is_some() { " (resumed from its retained trusted state)" } else { "" },
                why
            ),
        ));
    }
    let (root, _lock) = writer(target, true)?.ok_or(Error::Invalid("state directory"))?;
    hook("locked")?;
    let mut repos = Repos::open(&root, &target.shown_state(), target.policy(), true)?;
    if let Some(i) = repos.list.find(name) {
        return Err(already(&repos.list.entries[i]));
    }
    let at = repos.list.retained_for(name, root_sha256);
    if at.map(|i| &repos.list.retained[i]) != kept.as_ref() {
        return Err(repos::error(
            "changed",
            format!("the repository list changed while repository {} was added; run spam repo add again", name),
        ));
    }
    if repos.list.entries.len() >= repo_config::MAX_REPOSITORIES {
        return Err(repos::error(
            "invalid",
            format!("at most {} repositories can be configured per scope", repo_config::MAX_REPOSITORIES),
        ));
    }
    let mut entry = Entry {
        name: name.to_string(),
        url: url.to_string(),
        mirrors: mirrors.to_vec(),
        // A placeholder no other entry names, until the CA file is written.
        ca: ca.map(|c| repo_config::Ca {
            file: ["c-", "c-0"]
                .iter()
                .map(|p| format!("{}{}", p, "f".repeat(34 - p.len())))
                .find(|f| repos.list.entries.iter().all(|e| e.ca.as_ref().is_none_or(|x| &x.file != f)))
                .unwrap_or_default(),
            sha256: crate::package::sha256(&c.bytes),
        }),
        root_sha256: *root_sha256,
        // A placeholder no other entry names, until the state is written.
        state: ["s-", "s-0"]
            .iter()
            .map(|p| format!("{}{}", p, "f".repeat(34 - p.len())))
            .find(|s| repos.list.entries.iter().all(|e| &e.state != s))
            .unwrap_or_default(),
        state_sha256: [0; 32],
        checked: now,
        result: repo_config::OK.to_string(),
    };
    // The list must fit its bound (64 KiB) with this repository's URLs; checked
    // before the state is written, so a refusal leaves nothing behind.
    // Matching official catalog entries (name + root_sha256) are normalized to
    // fixed catalog priority order while preserving custom relative order.
    let list = |entry: &Entry| {
        let mut next = repos.list.clone();
        let pos = catalog
            .map(|cat| cat.insert_index(&next.entries, entry))
            .unwrap_or(next.entries.len());
        next.entries.insert(pos, entry.clone());
        if let Some(cat) = catalog {
            cat.normalize(&mut next.entries);
        }
        if let Some(i) = at {
            next.retained.remove(i);
        }
        next
    };
    list(&entry).encode().map_err(|m| {
        repos::error("invalid", format!("repository {} was not added: {}", name, m))
    })?;
    (entry.state, entry.state_sha256) = repos.write_state(&state, hook)?;
    if let Some(ca) = ca {
        entry.ca = Some(repos.write_ca(&ca.bytes, hook)?);
    }
    let next = list(&entry);
    repos.commit(next, hook)?;
    repos.remove_unnamed(hook).map_err(repos::cleanup_failed)?;
    let (value, human) = row(&entry, &state, now);
    let resumed = resume.is_some();
    let mut lines = Vec::new();
    if let Some(w) = &warning {
        lines.push(crate::display::line(&format!("note: {}", w)));
    }
    let skipped: Vec<String> = ca.map(|c| c.skipped.clone()).unwrap_or_default();
    for w in skipped.iter().chain(&refused) {
        lines.push(crate::display::line(&format!("warning: {}", w)));
    }
    if let Some(cw) = channel_warning {
        lines.push(crate::display::line(&format!("warning: {}", cw)));
    }
    lines.push(crate::display::line(&format!(
        "{}{}: {}",
        if from_enable { "channel enabled" } else { "repository added" },
        if resumed { " (resumed from its retained trusted state; its rollback protection is kept)" } else { "" },
        human
    )));
    let mut fields = alloc::vec![
        ("ok", Json::Bool(true)),
        ("changed", Json::Bool(true)),
        ("repository", value),
        ("resumed", Json::Bool(resumed)),
        ("warning", warning.as_deref().map_or(Json::Null, text)),
        ("ca_skipped", Json::Array(skipped.iter().map(|s| text(s)).collect())),
        ("tls_warnings", Json::Array(refused.iter().map(|s| text(s)).collect())),
        ("scope", text(target.kind.text())),
    ];
    if from_enable {
        fields.push(("channel_warning", channel_warning.map_or(Json::Null, text)));
    }
    Ok((database::object(&fields), lines.join("\n")))
}

/// `spam repo remove NAME`: drop it from the list and keep its trusted state as
/// retained, so `repo add` of the same name and root fingerprint resumes from
/// it (owners' answer of 2026-12-07); when 16 states are already retained, the
/// oldest is dropped and said so. Installed packages stay installed (owner
/// decision 10 of D-114). An `https://` repository's stored CA file is deleted
/// after the commit (D-120: a later `repo add` uses only the CA file it is
/// given; a kill in between leaves a CA file no list names, which `spam check`
/// and the next successful update remove). Checkpoints: `locked`,
/// `repo-list-written`, `before-commit`, `committed`, `commit-synced`,
/// `repo-ca-removed` (`https://` only).
pub fn remove(target: &Target, name: &str, forget: bool, hook: Hook) -> Result<Answer> {
    if forget {
        return forget_repository(target, name, hook);
    }
    remove_inner(target, name, None, hook)
}

fn remove_inner(target: &Target, name: &str, channel_root: Option<&[u8; 32]>, hook: Hook) -> Result<Answer> {
    let channel = channel_root.is_some();
    let not_found = || -> Result<Error> {
        if inherited_has(target, name)? {
            return Ok(inherited_refused(name, if channel { "disabled" } else { "removed" }));
        }
        Ok(if channel {
            repos::error("not-found", format!("channel {} is not enabled", name))
        } else {
            missing(name)
        })
    };
    let Some((root, _lock)) = writer(target, false)? else {
        return Err(not_found()?);
    };
    hook("locked")?;
    let mut repos = Repos::open(&root, &target.shown_state(), target.policy(), false)?;
    let Some(at) = repos.list.find(name) else {
        return Err(not_found()?);
    };
    if let Some(expected_root) = channel_root {
        if repos.list.entries[at].root_sha256 != *expected_root {
            return Err(repos::error(
                "invalid",
                format!(
                    "repository {} has a different root fingerprint than catalog channel {} (it is a custom repository, not the official channel); remove it explicitly with spam repo remove {}",
                    name, name, name
                ),
            ));
        }
    }
    let mut next = repos.list.clone();
    let gone = next.entries.remove(at);
    // Only a state that can be used is kept: a damaged one protects nothing,
    // and keeping it would leave `check` failing after the documented recovery
    // (remove and add again).
    let unusable = repos.load_state_only(&gone).err();
    let mut dropped = None;
    if unusable.is_none() {
        if next.retained.len() >= repo_config::MAX_RETAINED {
            dropped = Some(next.retained.remove(0));
        }
        next.retained.push(Retained {
            name: gone.name.clone(),
            root_sha256: gone.root_sha256,
            state: gone.state.clone(),
            state_sha256: gone.state_sha256,
        });
    }
    repos.commit(next, hook)?;
    if let Some(ca) = &gone.ca {
        // The removal is committed; a failure here leaves only the file behind.
        repos.remove_ca(ca, hook).map_err(repos::cleanup_failed)?;
    }
    let mut human = match (&unusable, channel) {
        (None, true) => format!(
            "channel {} disabled; packages installed from it stay installed. Its trusted metadata state is kept: spam repo enable {} resumes from it, so its rollback protection is not forgotten",
            name, name
        ),
        (None, false) => format!(
            "repository {} removed; packages installed from it stay installed. Its trusted metadata state is kept: repo add of {} with the same root fingerprint (--root-sha256) resumes from it, so its rollback protection is not forgotten",
            name, name
        ),
        (Some(why), true) => format!(
            "channel {} disabled; packages installed from it stay installed. Its trusted metadata state ({}) cannot be used ({}), so nothing is kept: enabling it again starts fresh and trusts any unexpired release its directory then serves, even an older one",
            name,
            repos.shown(&gone.state),
            why
        ),
        (Some(why), false) => format!(
            "repository {} removed; packages installed from it stay installed. Its trusted metadata state ({}) cannot be used ({}), so nothing is kept: adding it again starts fresh and trusts any unexpired release its directory then serves, even an older one",
            name,
            repos.shown(&gone.state),
            why
        ),
    };
    if gone.ca.is_some() && !channel {
        human.push_str("; its stored CA file is deleted: repo add of it needs --ca FILE again");
    }
    if let Some(d) = &dropped {
        human.push_str(&format!(
            "; at most {} removed repositories are kept, so the retained state of {} (the oldest) was dropped and its rollback protection forgotten",
            repo_config::MAX_RETAINED,
            d.name
        ));
    }
    Ok((
        database::object(&[
            ("ok", Json::Bool(true)),
            ("changed", Json::Bool(true)),
            ("repository", text(name)),
            ("retained", Json::Bool(unusable.is_none())),
            ("dropped", dropped.as_ref().map_or(Json::Null, |d| text(&d.name))),
            ("scope", text(target.kind.text())),
        ]),
        crate::display::line(&human),
    ))
}

/// `spam repo set-mirrors NAME [--mirror URL …]` (owners' answer of 2026-12-07,
/// D-118): replaces the stored mirrors of a configured repository (none clears
/// them) and nothing else: its URL, root fingerprint, trusted state and version
/// floors stay, so rollback protection is kept. The mirrors follow `repo add`'s
/// rules. Checkpoints: `locked`, `repo-list-written`, `before-commit`,
/// `committed`, `commit-synced`.
pub fn set_mirrors(target: &Target, name: &str, given: &[String], hook: Hook) -> Result<Answer> {
    let not_found = || -> Result<Error> {
        Ok(if inherited_has(target, name)? {
            inherited_refused(name, "changed")
        } else {
            missing(name)
        })
    };
    let Some((root, _lock)) = writer(target, false)? else {
        return Err(not_found()?);
    };
    hook("locked")?;
    let mut repos = Repos::open(&root, &target.shown_state(), target.policy(), false)?;
    let Some(at) = repos.list.find(name) else {
        return Err(not_found()?);
    };
    let mirrors = repo_config::mirrors(&repos.list.entries[at].url, given).map_err(|r| {
        repos::error("invalid", format!("the mirrors of repository {} were not changed: {}", name, r.message()))
    })?;
    let mut next = repos.list.clone();
    next.entries[at].mirrors = mirrors;
    next.encode().map_err(|m| {
        repos::error("invalid", format!("the mirrors of repository {} were not changed: {}", name, m))
    })?;
    let entry = next.entries[at].clone();
    repos.commit(next, hook)?;
    let (value, human) = match repos.load_state(&entry) {
        Ok(state) => row(&entry, &state, fs::now()?),
        Err(why) => damaged_row(&entry, &repos.damaged(&entry, &why)),
    };
    Ok((
        database::object(&[
            ("ok", Json::Bool(true)),
            ("changed", Json::Bool(true)),
            ("repository", value),
            ("scope", text(target.kind.text())),
        ]),
        crate::display::line(&format!("mirrors changed: {}", human)),
    ))
}

/// `spam repo set-ca NAME FILE` (owners' answer 178.b, relayed 2026-12-11;
/// D-120): replaces the CA file of the configured `https://` repository NAME.
/// `ca` was read as `repo add --ca` reads it (cli.rs: the `--key` path rules,
/// at most 4 MiB, refused without a usable certificate); its bytes become the
/// repository's new stored copy (exclusive create, the scope's file mode,
/// synced), named with their SHA-256 by the list in one commit, and the old
/// copy is deleted after the commit, then any CA or state file the list no
/// longer names (an interrupted earlier run), as after `repo add`. A kill in
/// between leaves at most one copy no list names, which `spam check`, the
/// next successful update or this command again remove.
///
/// The agent's readings, awaiting the owners (the most conservative ones, like
/// `set-mirrors`): nothing else changes (URL, mirrors, root fingerprint,
/// trusted state, the last update's time and result), nothing is fetched (the
/// next update uses the new file), the copy is replaced even when its bytes
/// are the same or the old copy is damaged (that is how a damaged copy is
/// repaired), and a repository that is not `https://` is refused (`invalid`):
/// it has no CA file. Skipped certificates are warnings of this command (as at
/// `repo add`, owners' answer 181.a). Checkpoints: `locked`, `repo-ca-written`,
/// `repo-list-written`, `before-commit`, `committed`, `commit-synced`,
/// `repo-ca-removed`.
pub fn set_ca(target: &Target, name: &str, ca: &CaFile, hook: Hook) -> Result<Answer> {
    let not_found = || -> Result<Error> {
        Ok(if inherited_has(target, name)? {
            inherited_refused(name, "changed")
        } else {
            missing(name)
        })
    };
    let Some((root, _lock)) = writer(target, false)? else {
        return Err(not_found()?);
    };
    hook("locked")?;
    let mut repos = Repos::open(&root, &target.shown_state(), target.policy(), false)?;
    let Some(at) = repos.list.find(name) else {
        return Err(not_found()?);
    };
    let old = repos.list.entries[at].clone();
    if !repo_config::is_https(&old.url) {
        return Err(repos::error(
            "invalid",
            format!(
                "the CA file of repository {} was not changed: it is not an https:// repository, so it is not verified against a CA file",
                name
            ),
        ));
    }
    let mut next = repos.list.clone();
    next.entries[at].ca = Some(repos.write_ca(&ca.bytes, hook)?);
    let entry = next.entries[at].clone();
    repos.commit(next, hook)?;
    // The replacement is committed; a failure here leaves only files behind.
    if let Some(old_ca) = &old.ca {
        repos.remove_ca(old_ca, hook).map_err(repos::cleanup_failed)?;
    }
    repos.remove_unnamed(hook).map_err(repos::cleanup_failed)?;
    let (value, human) = match repos.load_state(&entry) {
        Ok(state) => row(&entry, &state, fs::now()?),
        Err(why) => damaged_row(&entry, &repos.damaged(&entry, &why)),
    };
    let mut lines: Vec<String> =
        ca.skipped.iter().map(|w| crate::display::line(&format!("warning: {}", w))).collect();
    lines.push(crate::display::line(&format!(
        "CA file of repository {} replaced: {}; its trusted state and last update result are unchanged, the next update uses the new CA file",
        name, human
    )));
    Ok((
        database::object(&[
            ("ok", Json::Bool(true)),
            ("changed", Json::Bool(true)),
            ("repository", value),
            ("ca_skipped", Json::Array(ca.skipped.iter().map(|s| text(s)).collect())),
            ("scope", text(target.kind.text())),
        ]),
        lines.join("\n"),
    ))
}

/// `spam repo remove --forget NAME` (owners' answer 166.b, relayed 2026-12-11):
/// the client forgets the repository NAME entirely. A configured NAME is
/// removed without keeping its trusted state, every retained state of that name
/// (any root fingerprint) is dropped, and after the list commit every state
/// file the list no longer names is deleted, as after `repo add`. So a later
/// `repo add NAME` starts fresh from the root file. An `https://` repository's
/// stored CA copy is one of the files the list no longer names, so it goes too
/// (D-120), and the text says so as `repo remove` does. A name that is neither
/// configured nor retained is `not-found`. Checkpoints: `locked`,
/// `repo-list-written`, `before-commit`, `committed`, `commit-synced`, then one
/// `repo-state-removed` per deleted state.
fn forget_repository(target: &Target, name: &str, hook: Hook) -> Result<Answer> {
    let unknown = || -> Result<Error> {
        if inherited_has(target, name)? {
            return Ok(inherited_refused(name, "removed"));
        }
        Ok(repos::error(
            "not-found",
            format!("no repository named {} is configured or remembered", name),
        ))
    };
    let Some((root, _lock)) = writer(target, false)? else {
        return Err(unknown()?);
    };
    hook("locked")?;
    let mut repos = Repos::open(&root, &target.shown_state(), target.policy(), false)?;
    let mut next = repos.list.clone();
    let mut had_ca = false;
    let removed = match next.find(name) {
        Some(at) => {
            had_ca = next.entries.remove(at).ca.is_some();
            true
        }
        None => false,
    };
    let kept = next.retained.len();
    next.retained.retain(|r| r.name != name);
    let forgotten = kept - next.retained.len();
    if !removed && forgotten == 0 {
        return Err(unknown()?);
    }
    repos.commit(next, hook)?;
    repos.remove_unnamed(hook).map_err(repos::cleanup_failed)?;
    let what = match (removed, forgotten) {
        (true, 0) => format!(
            "repository {} removed and forgotten; packages installed from it stay installed",
            name
        ),
        (true, n) => format!(
            "repository {} removed and forgotten, with {} remembered trusted metadata state(s) of an earlier repository of that name; packages installed from it stay installed",
            name, n
        ),
        (false, n) => format!(
            "{} remembered trusted metadata state(s) of the removed repository {} forgotten",
            n, name
        ),
    };
    let mut human = format!(
        "{}. Nothing of its rollback protection is kept: repo add of {} starts fresh from the root file and trusts any unexpired release its directory then serves, even an older one",
        what, name
    );
    if had_ca {
        // As `repo remove` says it (D-120): the copy went with the other files
        // the list no longer names.
        human.push_str("; its stored CA file is deleted: repo add of it needs --ca FILE again");
    }
    Ok((
        database::object(&[
            ("ok", Json::Bool(true)),
            ("changed", Json::Bool(true)),
            ("repository", text(name)),
            ("removed", Json::Bool(removed)),
            ("forgotten", Json::from_u64(forgotten as u64)),
            ("retained", Json::Bool(false)),
            ("dropped", Json::Null),
            ("scope", text(target.kind.text())),
        ]),
        crate::display::line(&human),
    ))
}

/// `spam repo update [NAME]` and `spam update [NAME]`: run the TUF update of
/// each (or the named) repository and persist every resulting state, also
/// after a failure (D-091 "Persisting"), together with each result, in one
/// list commit; when at least one update succeeded, every state file the
/// committed list no longer names is then deleted. Returns the report and, when
/// an update failed, the error the command ends with (exit 1) after the report
/// is printed. Checkpoints: `locked`, one `repo-state-written` per changed
/// state, `repo-list-written`, `before-commit`, `committed`, `commit-synced`,
/// one `repo-state-removed` per deleted state.
pub fn update(target: &Target, name: Option<&str>, hook: Hook) -> Result<(Answer, Option<Error>)> {
    let not_found = |n: &str| -> Result<Error> {
        Ok(if inherited_has(target, n)? {
            inherited_refused(n, "updated")
        } else {
            missing(n)
        })
    };
    let Some((root, _lock)) = writer(target, false)? else {
        return match name {
            Some(n) => Err(not_found(n)?),
            None => Ok(((Json::Array(Vec::new()), none_configured(target)), None)),
        };
    };
    hook("locked")?;
    let mut repos = Repos::open(&root, &target.shown_state(), target.policy(), false)?;
    if let Some(n) = name {
        if repos.list.find(n).is_none() {
            return Err(not_found(n)?);
        }
    }
    if repos.list.entries.is_empty() {
        // A failed post-commit CA deletion can outlive the last repository.
        repos.remove_unnamed(hook)?;
        return Ok(((Json::Array(Vec::new()), none_configured(target)), None));
    }
    let now = fs::now()?;
    let mut next = repos.list.clone();
    // A repository whose state cannot be used is not updated (its entry stays
    // as it is) and is reported; the others are updated.
    let states: Vec<_> = repos.list.entries.iter().map(|e| repos.load_state(e)).collect();
    // Owners' answer 158.b of D-130: installed packages (every profile) that a
    // successful update makes disappear from their repository are reported.
    let (packages, unread) = installed(&root, &target.shown_state(), target.policy())?;
    let mut disappeared: Vec<Vec<Gone>> = Vec::new();
    let mut failed = Vec::new();
    let mut report = Vec::new();
    let mut damaged = Vec::new();
    for (i, old) in states.into_iter().enumerate() {
        let entry = &mut next.entries[i];
        if name.is_some_and(|n| n != entry.name) {
            continue;
        }
        let old = match old {
            Ok(state) => state,
            Err(why) => {
                let message = repos.damaged(entry, &why);
                failed.push(format!("{} ({})", entry.name, message));
                damaged.push(damaged_row(entry, &message));
                continue;
            }
        };
        // The CA certificates are parsed once per repository and command and
        // shared by its connections; ones that cannot be used make it damaged
        // (not updated), never fetched without them (D-120).
        let anchors = match repos.anchors(entry) {
            Ok(anchors) => anchors,
            Err(why) => {
                let message = repos.damaged(entry, &why);
                failed.push(format!("{} ({})", entry.name, message));
                damaged.push(damaged_row(entry, &message));
                continue;
            }
        };
        let (state, result, detail, refused) = match transport(&entry.url, &entry.mirrors, anchors) {
            Err(e) => (old.clone(), Err(e), String::new(), Vec::new()),
            Ok(mut t) => {
                let (state, result, detail) = update_over(&old, &mut t, now);
                (state, result, detail, t.warnings().to_vec())
            }
        };
        if state != old {
            (entry.state, entry.state_sha256) = repos.write_state(&state, hook)?;
        }
        entry.checked = now;
        let mut lost = Vec::new();
        if result.is_ok() {
            if let (Some(before), Some(after)) = (old.last_targets(), state.last_targets()) {
                for (profile, record) in packages.iter().filter(|(_, r)| r.repository.as_deref() == Some(entry.name.as_str())) {
                    if offers(before, &record.name, &record.version) && !offers(after, &record.name, &record.version) {
                        lost.push(gone_from(after, record, &entry.name, Some(profile)));
                    }
                }
            }
        }
        disappeared.push(lost);
        entry.result = match result {
            Ok(()) => repo_config::OK.to_string(),
            Err(e) => {
                let why = if detail.is_empty() { repo_config::describe(e) } else { detail };
                failed.push(format!("{} ({})", entry.name, why));
                repo_config::code(e)
            }
        };
        report.push((entry.clone(), state, refused));
    }
    repos.commit(next, hook)?;
    // Owners' answer of 2026-12-07: superseded states go after a successful update.
    if report.iter().any(|(e, _, _)| e.result == repo_config::OK) {
        repos.remove_unnamed(hook).map_err(repos::cleanup_failed)?;
    }
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    for (value, human) in damaged {
        rows.push(value);
        lines.push(crate::display::line(&format!("not updated: {}", human)));
    }
    for ((entry, state, refused), lost) in report.iter().zip(&disappeared) {
        let (mut value, human) = row(entry, state, now);
        if let Json::Object(fields) = &mut value {
            // D-120: servers whose certificate was refused while another served.
            fields.insert("tls_warnings".to_string(), Json::Array(refused.iter().map(|w| text(w)).collect()));
            fields.insert("disappeared".to_string(), Json::Array(lost.iter().map(Gone::json).collect()));
        }
        rows.push(value);
        for w in refused {
            lines.push(crate::display::line(&format!("warning: {}: {}", entry.name, w)));
        }
        lines.push(crate::display::line(&if entry.result == repo_config::OK {
            format!("updated: {}", human)
        } else {
            format!(
                "update failed: {} (what was verified before the failure is saved)",
                human
            )
        }));
        lines.extend(lost.iter().map(|g| crate::display::line(&format!("warning: {}", g.text()))));
    }
    if !unread.is_empty() {
        lines.push(crate::display::line(&format!(
            "warning: the installed packages of profile(s) {} could not be read, so they were not compared with the update",
            unread.join(", ")
        )));
    }
    let error = (!failed.is_empty()).then(|| {
        repos::error(
            "repository",
            format!("repository update failed: {}", failed.join("; ")),
        )
    });
    Ok(((Json::Array(rows), lines.join("\n")), error))
}

/// Case-insensitive containment (owner decision 8 of D-114).
fn matches(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(needle)
}

/// `spam search TEXT`: every package entry usable here whose name or
/// description contains TEXT, ignoring case, across all repositories of the
/// scope in list order. A repository that is unavailable now (failed update,
/// expired, incomplete) is skipped and reported (open question 8 of D-114).
pub fn search(target: &Target, query: &str) -> Result<Answer> {
    let view = snapshot(target, fs::now()?)?;
    let loaded = &view.loaded;
    let needle = query.to_lowercase();
    let mut results = Vec::new();
    let mut lines = Vec::new();
    let mut skipped = Vec::new();
    let mut removed = Vec::new();
    for (i, entry) in loaded.entries.iter().enumerate() {
        let Some(targets) = loaded.verified(i) else {
            let reason = loaded.reason(i).unwrap_or(MetaError::NoMetadata);
            let message = match &loaded.states[i] {
                Err(why) => view.damaged(i, why),
                Ok(_) => repo_config::describe(reason),
            };
            skipped.push(database::object(&[
                ("repository", text(&entry.name)),
                ("reason", text(&repo_config::code(reason))),
                ("message", text(&message)),
            ]));
            lines.push(crate::display::line(&format!("skipped repository {}: {}", entry.name, message)));
            continue;
        };
        let mut names: BTreeMap<&str, Vec<&Offer>> = BTreeMap::new();
        for t in &targets.packages {
            if t.usable_on(repos::ARCHITECTURE) && (matches(&t.name, &needle) || matches(&t.description, &needle)) {
                names.entry(t.name.as_str()).or_default();
            }
        }
        // D-130 (review finding P2-2): removal records whose name matches, with
        // their reasons (records carry no description).
        for r in targets.removed.iter().filter(|r| matches(&r.name, &needle)) {
            removed.push(database::object(&[
                ("name", text(&r.name)),
                ("version", text(&r.version)),
                ("repository", text(&entry.name)),
                ("reason", text(&r.reason)),
            ]));
            lines.push(crate::display::line(&format!(
                "removed: {} {} from repository {}: {}",
                r.name, r.version, entry.name, r.reason
            )));
        }
        for name in names.keys() {
            let offers = targets.versions_for(name, repos::ARCHITECTURE);
            let Some(newest) = newest(&offers) else {
                continue;
            };
            results.push(database::object(&[
                ("name", text(name)),
                ("version", text(&newest.version)),
                ("versions", Json::Array(offers.iter().map(|t| text(&t.version)).collect())),
                ("repository", text(&entry.name)),
                ("description", text(&newest.description)),
            ]));
            lines.push(crate::display::line(&format!(
                "{} {} ({}): {}",
                name, newest.version, entry.name, newest.description
            )));
        }
    }
    if results.is_empty() {
        lines.push(match loaded.entries.is_empty() {
            true => none_configured(target),
            false => crate::display::line(&format!("no package matches {}", query)),
        });
    }
    Ok((
        database::object(&[
            ("results", Json::Array(results)),
            ("skipped", Json::Array(skipped)),
            ("removed", Json::Array(removed)),
        ]),
        lines.join("\n"),
    ))
}

/// The newest offer, a release preferred (the bare-NAME install rule).
fn newest<'a>(offers: &[&'a Offer]) -> Option<&'a Offer> {
    let parsed: Vec<Version> = offers.iter().filter_map(|t| Version::parse(&t.version).ok()).collect();
    if parsed.len() != offers.len() {
        return None;
    }
    versions::newest(&parsed, 0..parsed.len()).map(|i| offers[i])
}

/// Repository info and recipe fetching must agree on both the winning
/// repository and version, even if only an older version has a recipe.
fn offer<'a>(loaded: &'a Loaded, spec: &Spec) -> Result<(usize, Vec<&'a Offer>, usize)> {
    let sources = loaded.sources();
    let not_found = |gone: &[String]| {
        let removed = if gone.is_empty() { String::new() } else { format!("; {}", gone.join("; ")) };
        Error::NoPackage(format!(
            "no package matches {}: neither an installed version nor a configured repository{}",
            spec.text(),
            removed
        ))
    };
    let (i, offers) = match repository::select(&sources, &spec.name, repos::ARCHITECTURE) {
        Selection::Found(i, offers) => (i, offers),
        Selection::Absent => return Err(not_found(&[])),
        Selection::Unavailable(i, reason) => {
            return Err(repos::blocked_for(
                &loaded.entries[i],
                reason,
                &spec.name,
                loaded.is_inherited(i),
            ))
        }
        Selection::Unsupported(i) => return Err(repos::unsupported(loaded, i, &spec.name)),
        // D-130 (review finding P2-2): the first repository that has the name
        // removed it entirely; no later repository supplies it.
        Selection::Removed(i, records) => {
            return Err(repos::removed(&loaded.entries[i], &spec.name, &repos::removal_list(&records)))
        }
    };
    // D-130: removed versions of the name, with their reasons, from the
    // repository that holds the name only (review finding P3-9).
    let gone = removals_in(loaded, i, &spec.name);
    let parsed: Vec<Version> = offers
        .iter()
        .map(|t| Version::parse(&t.version).map_err(|_| Error::Invalid("entry version")))
        .collect::<Result<_>>()?;
    let pick = match &spec.version {
        Some(v) => versions::select(&parsed, v),
        None => versions::newest(&parsed, 0..parsed.len()),
    }
    .ok_or_else(|| not_found(&gone))?;
    Ok((i, offers, pick))
}

/// The verified archive borrows the downloaded bytes only for this call.
pub(crate) fn with_recipe<T>(
    target: &Target, spec: &Spec,
    use_recipe: impl FnOnce(&str, &crate::repo_metadata::RecipeTarget, &[u8], crate::recipe_archive::Verified<'_>, &[String]) -> Result<T>,
) -> Result<T> {
    let view = snapshot(target, fs::now()?)?;
    let loaded = &view.loaded;
    let (i, offers, pick) = offer(loaded, spec)?;
    let t = offers[pick];
    let entry = &loaded.entries[i];
    let recipe = loaded.verified(i)
        .and_then(|targets| targets.recipe_for(&t.name, &t.version, repos::ARCHITECTURE))
        .ok_or_else(|| repos::error("not-found", format!("repository {} has no recipe for {} {}", entry.name, t.name, t.version)))?;
    let anchors = view.anchors(i).map_err(|why| repos::error("invalid", view.damaged(i, &why)))?;
    let mut repo = RepoTransport::open(&entry.url, &entry.mirrors, anchors)
        .map_err(|e| repos::error("unavailable", format!("cannot open repository {}: {:?}", entry.name, e)))?;
    let path = recipe.path();
    let bytes = repo.fetch_listed(&path, recipe.length, &recipe.sha256).map_err(|e| {
        let why = repo.failure().map(String::from).unwrap_or_else(|| format!("{:?}", e));
        repos::error("unavailable", format!("repository {}: fetching {} failed: {}", entry.name, path, why))
    })?;
    let verified = crate::recipe_archive::verify_target(&bytes, recipe)
        .map_err(|why| repos::error("untrusted", format!("repository {}: {} failed recipe verification: {:?}", entry.name, path, why)))?;
    use_recipe(&entry.name, recipe, &bytes, verified, repo.warnings())
}

/// Read from the repository only. No source requests or script execution.
pub fn fetch_recipe(target: &Target, spec: &Spec, output: &str) -> Result<Answer> {
    let dir = Fd(ffi::AT_FDCWD).dir(output)?;
    with_recipe(target, spec, |repository, recipe, bytes, _, warnings| {
        save_recipe(&dir, output, repository, recipe, bytes, warnings)
    })
}

fn save_recipe(dir: &Fd, output: &str, repository: &str, recipe: &crate::repo_metadata::RecipeTarget,
               bytes: &[u8], warnings: &[String]) -> Result<Answer> {
    let file = format!("{}.slrecipe", crate::repo_metadata::hex(&recipe.sha256));
    let destination = format!("{}/{}", output.trim_end_matches('/'), file);
    dir.publish_private(&file, bytes).map_err(|e| match e {
        Error::Io(ffi::EEXIST) => repos::error("exists", format!("{} already exists", destination)),
        other => other,
    })?;
    let mut human = format!("saved verified recipe for {} {} from {}: {}", recipe.name, recipe.version, repository, destination);
    for warning in warnings {
        human.push_str(&format!("\nwarning: {}", crate::display::line(warning)));
    }
    let value = database::object(&[
        ("repository", text(repository)),
        ("path", text(&destination)),
        ("recipe", recipe.to_json()),
        ("warnings", Json::Array(warnings.iter().map(|w| text(w)).collect())),
    ]);
    Ok((value, human))
}

/// Repository info for a package that is not installed.
pub fn info(target: &Target, spec: &Spec) -> Result<Answer> {
    let view = snapshot(target, fs::now()?)?;
    let loaded = &view.loaded;
    let (i, offers, pick) = offer(loaded, spec)?;
    let t = offers[pick];
    let entry = &loaded.entries[i];
    let recipe = loaded.verified(i).and_then(|targets| targets.recipe_for(&t.name, &t.version, repos::ARCHITECTURE));
    let strings = |items: &[String]| Json::Array(items.iter().map(|s| text(s)).collect());
    let mut value = database::object(&[
        ("name", text(&t.name)),
        ("version", text(&t.version)),
        ("installed", Json::Bool(false)),
        ("repository", text(&entry.name)),
        ("description", text(&t.description)),
        ("architecture", strings(&t.architecture)),
        ("url", text(&t.url)),
        ("length", Json::from_u64(t.length)),
        ("sha256", text(&crate::repo_metadata::hex(&t.sha256))),
        (
            "keys",
            Json::Array(t.keys.iter().map(|k| text(&crate::repo_metadata::hex(k))).collect()),
        ),
        ("runtime", strings(&t.runtime)),
        ("build", strings(&t.build)),
        ("optional", strings(&t.optional)),
        ("provides", strings(&t.provides)),
        ("conflicts", strings(&t.conflicts)),
        ("versions", Json::Array(offers.iter().map(|o| text(&o.version)).collect())),
        (
            "removed",
            Json::Array(
                loaded
                    .verified(i)
                    .map(|targets| targets.removed_of(&t.name))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|r| {
                        database::object(&[
                            ("version", text(&r.version)),
                            ("architecture", strings(&r.architecture)),
                            ("reason", text(&r.reason)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    if let (Some(r), Json::Object(fields)) = (recipe, &mut value) {
        fields.insert("recipe".to_string(), r.to_json());
    }
    let removed_lines: Vec<String> = loaded
        .verified(i)
        .map(|targets| targets.removed_of(&t.name))
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            format!(
                "\nremoved: {} ({})",
                crate::display::line(&r.version),
                crate::display::line(&r.reason)
            )
        })
        .collect();
    let human = format!(
        "{} {}\ninstalled: false\nrepository: {}\ndescription: {}\nversions: {}\nruntime: {}\nprovides: {}\nconflicts: {}",
        crate::display::line(&t.name),
        crate::display::line(&t.version),
        crate::display::line(&entry.name),
        crate::display::line(&t.description),
        crate::display::line(&offers.iter().map(|o| o.version.as_str()).collect::<Vec<_>>().join(", ")),
        crate::display::line(&t.runtime.join(", ")),
        crate::display::line(&t.provides.join(", ")),
        crate::display::line(&t.conflicts.join(", "))
    ) + &removed_lines.concat();
    let human = match recipe {
        Some(r) => format!("{}\nrecipe: {} ({} bytes)", human, r.path(), r.length),
        None => human,
    };
    Ok((value, human))
}

/// Whether `targets` offers exactly this installed name and version here.
fn offers(targets: &Targets, name: &str, version: &str) -> bool {
    targets.packages.iter().any(|t| t.name == name && t.version == version && t.usable_on(repos::ARCHITECTURE))
}

/// An installed package its repository no longer offers (D-130).
pub struct Gone {
    /// The profile, for `spam update` (every profile of the scope); None for
    /// `spam check` (the profile checked).
    pub profile: Option<String>,
    pub name: String,
    pub version: String,
    pub repository: String,
    /// The reason of the signed removal record that covers the version, if any.
    pub reason: Option<String>,
}

impl Gone {
    pub fn json(&self) -> Json {
        database::object(&[
            ("profile", self.profile.as_deref().map_or(Json::Null, text)),
            ("name", text(&self.name)),
            ("version", text(&self.version)),
            ("repository", text(&self.repository)),
            ("reason", self.reason.as_deref().map_or(Json::Null, text)),
        ])
    }

    /// The warning text (printed through the terminal-safe output).
    pub fn text(&self) -> String {
        let profile = self.profile.as_deref().map(|p| format!(" (profile {})", p)).unwrap_or_default();
        let why = match &self.reason {
            Some(r) => format!("it was removed from the repository: {}", r),
            None => "no removal record names it".to_string(),
        };
        format!(
            "{} {}{} is installed from repository {}, which no longer offers it ({}); it stays installed",
            self.name, self.version, profile, self.repository, why
        )
    }
}

fn gone_from(targets: &Targets, record: &database::Record, repository: &str, profile: Option<&str>) -> Gone {
    Gone {
        profile: profile.map(ToString::to_string),
        name: record.name.clone(),
        version: record.version.clone(),
        repository: repository.to_string(),
        reason: targets.removal(&record.name, &record.version).map(|r| r.reason.clone()),
    }
}

/// `spam check` (owners' answer 155.b of D-130): the packages of `db` that were
/// installed from a configured repository that is usable now and no longer
/// offers that name and version. A repository that is not configured any more,
/// unavailable or damaged is not judged (nothing is known about it).
///
/// Only origin repository lookup by name is needed here (priority order and
/// `/etc/spam/channels.toml` do not apply), and an unreadable or damaged system
/// repository list is skipped so `spam check` of a user's own intact packages
/// does not fail on system-level configuration mistakes.
pub fn gone(target: &Target, db: &Database) -> Result<Vec<Gone>> {
    let now = fs::now()?;
    let (own, _) = own_snapshot(target, now)?;
    let system = if target.inherits_system {
        open_system().ok().flatten()
    } else {
        None
    };
    let view = View::new(own, system, now);
    let loaded = &view.loaded;
    let mut out = Vec::new();
    for record in &db.packages {
        let Some(repository) = &record.repository else {
            continue;
        };
        let Some(i) = loaded.entries.iter().position(|e| &e.name == repository) else {
            continue;
        };
        if let Some(targets) = loaded.verified(i) {
            if !offers(targets, &record.name, &record.version) {
                out.push(gone_from(targets, record, repository, None));
            }
        }
    }
    Ok(out)
}

type InstalledProfiles = (Vec<(String, database::Record)>, Vec<String>);

/// The installed packages of every profile of the scope, read under the scope
/// lock the caller holds (`repo update`). A profile that cannot be read is
/// reported by name in the second list.
fn installed(root: &Fd, state: &str, policy: fs::Policy) -> Result<InstalledProfiles> {
    let mut out = Vec::new();
    let mut unread = Vec::new();
    let shown = format!("{}/profiles", state);
    let profiles = match root.managed_dir("profiles", false, policy) {
        Ok(profiles) => profiles,
        Err(Error::Io(ffi::ENOENT)) => return Ok((out, unread)),
        Err(e) => return Err(repos::error("invalid", format!("cannot open {}: {}", shown, crate::cli::message(&e)))),
    };
    for name in profiles.children(&shown)? {
        if name.starts_with('.') || !crate::scope::valid_profile(&name) {
            continue;
        }
        let db = profiles
            .managed_dir(&name, false, policy)
            .and_then(|home| home.managed_dir("generations", false, policy).and_then(|g| store::load(&home, &g, policy)));
        match db {
            Ok(db) => out.extend(db.packages.into_iter().map(|r| (name.clone(), r))),
            Err(_) => unread.push(name),
        }
    }
    Ok((out, unread))
}

/// `spam info` of an installed package (owners' answer 161.b of D-130): when
/// its repository is usable and no longer offers it, what `check` reports.
pub fn installed_gone(target: &Target, name: &str, version: &str, repository: &str) -> Result<Option<Gone>> {
    let Ok(now) = fs::now() else {
        return Ok(None);
    };
    let Ok((own, _)) = own_snapshot(target, now) else {
        return Ok(None);
    };
    let system = if target.inherits_system {
        open_system().ok().flatten()
    } else {
        None
    };
    let view = View::new(own, system, now);
    let loaded = &view.loaded;
    let Some(i) = loaded.entries.iter().position(|e| e.name == repository) else {
        return Ok(None);
    };
    Ok(loaded.verified(i).filter(|t| !offers(t, name, version)).map(|t| Gone {
        profile: None,
        name: name.to_string(),
        version: version.to_string(),
        repository: repository.to_string(),
        reason: t.removal(name, version).map(|r| r.reason.clone()),
    }))
}

/// `spam info` of an installed package (answer 161.b of D-130): the answer
/// gains `removal` (null, or the repository and the removal reason, null when
/// no record names the version) and, when the repository no longer offers it,
/// a `removal:` line.
pub fn annotate(target: &Target, (mut value, mut human): Answer) -> Result<Answer> {
    let field = |k: &str| value.get(k).and_then(Json::as_str).map(ToString::to_string);
    let gone = match (field("name"), field("version"), field("repository")) {
        (Some(n), Some(v), Some(r)) => installed_gone(target, &n, &v, &r)?,
        _ => None,
    };
    if let Some(g) = &gone {
        let line = crate::display::line(&format!(
            "removal: repository {} no longer offers this version ({})",
            g.repository,
            g.reason.as_deref().map_or_else(|| "no removal record names it".to_string(), |r| format!("removed: {}", r))
        ));
        human.push_str(&format!("\n{}", line));
    }
    if let Json::Object(members) = &mut value {
        let removal = gone.map_or(Json::Null, |g| {
            database::object(&[("repository", text(&g.repository)), ("reason", g.reason.as_deref().map_or(Json::Null, text))])
        });
        members.insert("removal".to_string(), removal);
    }
    Ok((value, human))
}

/// The removal records of `name` in every usable repository, for messages.
fn removals_in(loaded: &Loaded, i: usize, name: &str) -> Vec<String> {
    let (Some(entry), Some(t)) = (loaded.entries.get(i), loaded.verified(i)) else {
        return Vec::new();
    };
    t.removed_of(name)
        .into_iter()
        .map(|r| format!("{} {} was removed from repository {}: {}", r.name, r.version, entry.name, r.reason))
        .collect()
}

/// `spam check` for the scope's repositories and cache: every configured
/// repository's state must load, the cache must hold only archives named by
/// their own SHA-256, and a writer removes `.tmp-` files of interrupted writes.
/// Returns the interrupted writes found (removed when `repair`).
pub fn check(target: &Target, repair: bool, hook: Hook) -> Result<Vec<String>> {
    let mut found = check_repositories(target, repair, hook)?;
    found.extend(check_cache(target, repair, hook)?);
    Ok(found)
}

/// The repository half of `check` (doctor reports it separately from the cache).
pub fn check_repositories(target: &Target, repair: bool, hook: Hook) -> Result<Vec<String>> {
    let policy = target.policy();
    let Some(root) = store::open_target(target, false)? else {
        return Ok(Vec::new());
    };
    Repos::open(&root, &target.shown_state(), policy, false)?.check(repair, hook)
}

/// The cache half of `check`.
pub fn check_cache(target: &Target, repair: bool, hook: Hook) -> Result<Vec<String>> {
    let policy = target.policy();
    let Some(root) = store::open_target(target, false)? else {
        return Ok(Vec::new());
    };
    crate::cache::Cache::open(&root, &target.shown_state(), policy, false)?.check(repair, hook)
}

/// One configured repository as `spam doctor` sees it.
pub struct Health {
    pub name: String,
    pub https: bool,
    /// None when it is usable now, else the reason code (as `repo list` gives
    /// it) and its message (a damaged state names the file and the remedy).
    pub problem: Option<(String, String)>,
    /// True when `problem` is the stored CA certificates, not the trusted state.
    pub ca_damage: bool,
}

/// Every configured repository of this scope in list order, from the stored
/// state only: nothing is fetched.
pub fn health(target: &Target) -> Result<Vec<Health>> {
    let now = fs::now()?;
    let (repos, loaded) = own_snapshot(target, now)?;
    let mut out = Vec::new();
    for (i, (entry, state)) in repos.list.entries.iter().zip(&loaded.states).enumerate() {
        let (problem, ca_damage) = match state {
            Err(why) => {
                let ca_damage = why.ca;
                (Some((repo_config::code(MetaError::State), repos.damaged(entry, why))), ca_damage)
            }
            Ok(_) => (
                loaded
                    .reason(i)
                    .map(|r| (repo_config::code(r), repo_config::describe(r))),
                false,
            ),
        };
        out.push(Health { name: entry.name.clone(), https: repo_config::is_https(&entry.url), problem, ca_damage });
    }
    Ok(out)
}
