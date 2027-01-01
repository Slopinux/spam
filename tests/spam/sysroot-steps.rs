//! `--sysroot DIR` (spam-001) with real root and real mounts, a part of
//! spam-repo-selftest: a new system on a filesystem of its own, filled from the
//! running one, then mounted elsewhere and used as `/`. The running system
//! already has SPAM state, which must not change, however the target reaches it.
use super::*;

const MS_BIND: u64 = 4096;
const NEW: &str = "/new";

fn directory(path: &str) -> Result<Fd> {
    let fd = fs::absolute(path, true)?;
    fd.mode(0o755)?;
    Ok(fd)
}

/// Mount a new tmpfs (without `from`) or the directory `from` at `path`.
fn mount(from: Option<&str>, path: &str) -> Result<()> {
    directory(path)?;
    let (source, kind, target) = (fs::cstr(from.unwrap_or("new"))?, fs::cstr("tmpfs")?, fs::cstr(path)?);
    let flags = if from.is_some() { MS_BIND } else { 0 };
    // SAFETY: terminated strings; only in the disposable test VM, as PID 1.
    fs::cvt(unsafe { ffi::mount(source.as_ptr(), target.as_ptr(), kind.as_ptr(), flags, core::ptr::null()) })?;
    Ok(())
}

fn unmount(path: &str) -> Result<()> {
    let target = fs::cstr(path)?;
    // SAFETY: a terminated path that this test mounted.
    fs::cvt(unsafe { ffi::umount2(target.as_ptr(), 0) }).map(|_| ())
}

fn copy(from: &str, root: &str, to: &str, mode: u32) -> Result<()> {
    let bytes = fs::read_external(from, 16 * 1024 * 1024, false)?;
    fs::absolute(root, false)?.write_new_mode(to, &bytes, mode)
}

/// A refused target: exit 1 for a change, a dry run and a query.
fn refused(c: &mut Checks, path: &str, what: &str) -> Result<()> {
    let before = snapshot_var()?;
    for command in [&["install", "hello@1"][..], &["install", "hello@1", "--dry-run"], &["check"], &["list"]] {
        let mut args = alloc::vec!["--sysroot", path];
        args.extend(command);
        spam(c, None, &args, 1, &format!("sysroot: {} is refused for {}", what, command[0]));
    }
    c.check(snapshot_var()? == before, &format!("sysroot: {}: the running system is unchanged", what));
    Ok(())
}

pub fn run(c: &mut Checks, digest: &str) -> Result<()> {
    let live = snapshot_var()?;
    c.check(!live.is_empty(), "sysroot: the running system has SPAM state");
    mount(None, NEW)?;
    fs::absolute(NEW, false)?.mode(0o755)?;
    spam(c, None, &["--sysroot", NEW, "install", "hello@1"], 1, "sysroot: the running system's packages and repositories are not used");
    c.check(names(NEW)?.is_empty(), "sysroot: a refused install creates nothing");
    spam(c, None, &["--sysroot", NEW, "repo", "add", NAME, REPO, "--root-sha256", digest], 0, "sysroot: repo add");
    // Issue #28: `--sysroot` repo disable / enable via /etc/spam/channels.toml.
    let etc_spam = fs::absolute("/etc/spam", true)?;
    etc_spam.mode(0o755)?;
    let catalog = format!(
        "order = [\"{}\"]\n\n[{}]\nurl = \"{}\"\nroot_sha256 = \"{}\"\n",
        NAME, NAME, REPO, digest
    );
    etc_spam.write_new_mode("channels.toml", catalog.as_bytes(), 0o644)?;
    spam(c, None, &["--sysroot", NEW, "repo", "disable", NAME], 0, "sysroot: repo disable");
    spam(c, None, &["--sysroot", NEW, "repo", "enable", NAME], 0, "sysroot: repo enable (fallback to live catalog)");
    // Regression: --sysroot pointing at a non-directory or missing path must fail
    // with error code `sysroot` before inspecting `<sysroot>/etc/spam/channels.toml`.
    let file_target = spam::scope::Target::beneath("/bin/slophello", spam::scope::DEFAULT)?;
    c.check(
        matches!(spam::channels::Catalog::load(&file_target), Err(Error::Repo("sysroot", ref m)) if m.contains("symbolic link or not a directory")),
        "sysroot: Catalog::load refuses a non-directory --sysroot with code sysroot",
    );
    let missing_target = spam::scope::Target::beneath("/no-such-sysroot", spam::scope::DEFAULT)?;
    c.check(
        matches!(spam::channels::Catalog::load(&missing_target), Err(Error::Repo("sysroot", ref m)) if m.contains("does not exist")),
        "sysroot: Catalog::load refuses a missing --sysroot with code sysroot",
    );
    spam(c, None, &["--sysroot", "/bin/slophello", "repo", "add", NAME, REPO, "--root-sha256", digest], 1, "sysroot: repo add refuses a file as --sysroot");
    spam(c, None, &["--sysroot", "/bin/slophello", "repo", "list"], 1, "sysroot: repo list refuses a file as --sysroot");
    spam(c, None, &["--sysroot", "/bin/slophello", "repo", "enable", NAME], 1, "sysroot: repo enable refuses a file as --sysroot");
    spam(c, None, &["--sysroot", "/bin/slophello", "repo", "disable", NAME], 1, "sysroot: repo disable refuses a file as --sysroot");
    etc_spam.unlink("channels.toml")?;
    drop(etc_spam);
    spam(c, None, &["install", "hello@1", "--sysroot", NEW, "--dry-run"], 0, "sysroot: a dry run");
    c.check(kind("/new/var/lib/spam/profiles").is_none(), "sysroot: the dry run made no profile");
    spam(c, None, &["install", "--system", "--sysroot", NEW, "hello@1"], 0, "sysroot: install with a dependency");
    spam(c, None, &["bootstrap", NEW, "hello@1"], 0, "sysroot: the same install again, as bootstrap");
    spam(c, None, &["--sysroot", NEW, "verify", "hello"], 0, "sysroot: verify");
    spam(c, None, &["--sysroot", NEW, "check"], 0, "sysroot: check");
    spam(c, None, &["--sysroot", NEW, "lock", "--dry-run"], 0, "sysroot: lock --dry-run");
    let guest = Some(GUEST);
    for command in [&["list"][..], &["install", "hello@2", "--dry-run"], &["check"]] {
        let mut args = alloc::vec!["--sysroot", NEW];
        args.extend(command);
        spam(c, guest, &args, 1, &format!("sysroot: an ordinary user is refused {}", command[0]));
    }
    let tree = fs::absolute("/new/var/lib/spam/profiles/default", false)?;
    let link = tree.readlink("current").and_then(|g| tree.dir("generations")?.dir(g.rsplit('/').next().unwrap_or(""))?.dir("tree")?.dir("bin")?.readlink("hello"));
    c.check(
        link.as_ref().is_ok_and(|l| l.starts_with("/var/lib/spam/store/") && l.ends_with("/root/bin/hello")),
        "sysroot: links name the store as the new system has it",
    );
    drop(tree); // it would keep the filesystem busy
    c.check(snapshot_var()? == live, "sysroot: the running system is unchanged");

    // Other names of the running system, which only mounts can make.
    mount(Some("/"), "/alias")?;
    refused(c, "/alias", "the running root at another place")?;
    refused(c, "/alias/new", "a directory below it")?;
    unmount("/alias")?;
    mount(Some("/var/lib/spam"), "/state")?;
    refused(c, "/state", "the running state at another place")?;
    unmount("/state")?;
    for (from, part) in [("/var", "var"), ("/var/lib", "var/lib"), ("/var/lib/spam", "var/lib/spam"), ("/var/lib/spam/store", "var/lib/spam/store"), ("/var/lib/spam/cache", "var/lib/spam/cache")] {
        directory("/bad")?;
        let at = format!("/bad/{}", part);
        mount(Some(from), &at)?;
        refused(c, "/bad", &format!("a target whose {} is the running one", part))?;
        unmount(&at)?;
    }
    // The same while the running system has no SPAM state yet, as on an install
    // medium: only /var and /var/lib tell then that a target is not another system.
    let lib = fs::absolute("/var/lib", false)?;
    lib.rename("spam", &lib, "aside")?;
    for (from, part) in [("/var", "var"), ("/var/lib", "var/lib")] {
        let at = format!("/bad/{}", part);
        mount(Some(from), &at)?;
        let add = ["--sysroot", "/bad", "repo", "add", NAME, REPO, "--root-sha256", digest];
        spam(c, None, &add, 1, &format!("sysroot: repo add is refused when {} is the running one", part));
        c.check(kind("/var/lib/spam").is_none(), "sysroot: it made no state in the running system");
        unmount(&at)?;
    }
    lib.rename("aside", &lib, "spam")?;
    drop(lib);
    let other = directory("/owned")?;
    // SAFETY: root changes the owner of its own test directory.
    fs::cvt(unsafe { ffi::fchown(other.0, GUEST, GUEST) })?;
    refused(c, "/owned", "a root of an ordinary user")?;

    // The same filesystem somewhere else, as the running system.
    copy("/bin/spam", NEW, "spam", 0o755)?;
    mount(Some(NEW), "/moved")?;
    unmount(NEW)?;
    c.check(names(NEW)?.is_empty(), "sysroot: nothing is left at the first place");
    directory("/moved/srv")?;
    mount(Some("/srv"), "/moved/srv")?;
    let program = "/var/lib/spam/profiles/default/current/tree/bin/hello";
    let mut inside = |uid: Option<u32>, program: &str, args: &[&str], label: &str| {
        let got = spawn_in(Some("/moved"), uid, program, args, &ROOT_ENV, None);
        c.check(exited(&got, 0), label);
    };
    inside(None, "/spam", &["check"], "new system: check");
    inside(None, "/spam", &["verify", "hello"], "new system: verify");
    inside(guest, program, &[], "new system: an ordinary user runs the program");
    inside(None, "/spam", &["upgrade", "hello"], "new system: upgrade");
    inside(None, "/spam", &["verify", "hello@2.0.0"], "new system: the new version is installed");
    inside(guest, program, &[], "new system: the upgraded program runs");
    inside(None, "/spam", &["rollback"], "new system: rollback");
    inside(None, "/spam", &["verify", "hello@1.0.0"], "new system: the old version is back");
    inside(guest, program, &[], "new system: the old program runs");
    inside(None, "/spam", &["check"], "new system: check after the rollback");
    // Why a root is refused if only its group lacks a right: the guest is in the group here, so
    // the rights of all others do not count for them.
    let root = fs::absolute("/moved", false)?;
    // SAFETY: root changes the group of its own test directory.
    fs::cvt(unsafe { ffi::fchown(root.0, 0, GUEST) })?;
    for (mode, runs) in [(0o705, false), (0o755, true)] {
        root.mode(mode)?;
        let got = spawn_in(Some("/moved"), guest, program, &[], &ROOT_ENV, None);
        c.check(exited(&got, 0) == runs, &format!("new system: with the root's mode {:o} the guest runs a program: {}", mode, runs));
        if !runs {
            refused(c, "/moved", "a root whose group may not enter it")?;
        }
    }
    drop(root);
    c.check(snapshot_var()? == live, "sysroot: the running system never changed");
    unmount("/moved/srv")?;
    unmount("/moved")
}
