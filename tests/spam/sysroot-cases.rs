//! `--sysroot DIR` (spam-001) without a filesystem: the path rule, the target it
//! selects and the command lines that may have it. What it does to files is in
//! scripts/tests/spam-sysroot-test.py and tests/spam/spam-sysroot-selftest.rs.
use super::Checks;
use alloc::{format, string::String, vec::Vec};
use spam::{cli, fs::Policy, scope::{Kind, Target}, sysroot};

const HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn validate(line: &str) -> Result<(), String> {
    let mut args: Vec<&[u8]> = alloc::vec![b"spam"];
    args.extend(line.split(' ').map(str::as_bytes));
    cli::validate_arguments(&args)
}

pub fn run(c: &mut Checks) {
    for (given, path) in [("/mnt", "/mnt"), ("/mnt/", "/mnt"), ("//a///b//", "/a/b"), ("/.hidden/..x", "/.hidden/..x")] {
        c.check(sysroot::path(given).as_deref() == Ok(path), &format!("sysroot: {} is {}", given, path));
    }
    for given in ["", "mnt", "./mnt", "/mnt/..", "/../mnt", "/mnt/./x", "/.", "/", "///"] {
        c.check(sysroot::path(given).is_err(), &format!("sysroot: {:?} is refused", given));
    }

    // Files are opened below the root; links name the path they will have.
    let t = Target::beneath("/mnt", "work").unwrap();
    c.check(t.kind == Kind::System && t.policy() == Policy::Shared && t.bin.is_none(), "sysroot: the system scope, no links in a home");
    c.check(t.shown_profile() == "/mnt/var/lib/spam/profiles/work", "sysroot: the shown path is below the root");
    c.check(t.link_state() == "/var/lib/spam", "sysroot: links are built without the root");
    c.check(Target::beneath("/mnt", "../x").is_err(), "sysroot: an invalid profile name is refused");
    let t = Target::new(Kind::User, Some("//s/"), "default", None).unwrap();
    c.check(t.link_state() == "/s" && t.sysroot.is_none(), "sysroot: other targets build links from their state");

    for line in [
        "--sysroot /mnt install x",
        "install x --sysroot /mnt",
        "install --system --sysroot /mnt x@1.2 --profile work --dry-run --json --verbose --yes",
        "install --sysroot /mnt --binary x --with-optional",
        "install --sysroot /mnt ./x.slpkg --with ./y.slpkg --key ./k",
        "--sysroot /mnt import ./list",
        "--sysroot /mnt list x",
        "--sysroot /mnt verify x",
        "--sysroot /mnt check",
        "--sysroot /mnt history",
        "--sysroot /mnt transaction list",
        "--sysroot /mnt rollback",
        "rollback g-0123456789abcdef0123456789abcdef --dry-run --profile work --sysroot /mnt",
        "--sysroot /mnt lock --dry-run",
        "--sysroot /mnt update",
        "--sysroot /mnt repo update core",
        "--sysroot /mnt repo list",
        "--sysroot /mnt repo remove core",
        "--sysroot /mnt repo enable extra",
        "--sysroot /mnt repo disable extra",
        &format!("--sysroot /mnt repo add core /media/core --root-sha256 {}", HEX),
    ] {
        c.check(validate(line) == Ok(()), &format!("sysroot: accepted: {}: {:?}", line, validate(line)));
    }
    // The other spelling (spam-002).
    for line in [
        "bootstrap /mnt x",
        "bootstrap /mnt/ x@1 --system --profile work --dry-run --json",
        "--json bootstrap --verbose /mnt --binary x --with-optional --yes",
        "bootstrap /mnt ./x.slpkg --with ./y.slpkg --key ./k",
        "bootstrap -- /mnt x",
        "bootstrap /mnt x --locked-from /media/base.lock.json --dry-run",
        "--sysroot /mnt install x --locked-from ./l",
    ] {
        c.check(validate(line) == Ok(()), &format!("sysroot: accepted: {}: {:?}", line, validate(line)));
    }
    for (line, why) in [
        ("bootstrap", "bootstrap needs DIR REQUEST"),
        ("bootstrap --json", "bootstrap needs DIR REQUEST"),
        ("bootstrap /mnt", "wrong number of arguments"),
        ("bootstrap /mnt x y", "too many arguments"),
        ("bootstrap x /mnt", "absolute path"),
        ("bootstrap / x", "running system"),
        ("bootstrap /mnt x --sysroot /mnt", "--sysroot does not apply"),
        ("--sysroot /mnt bootstrap /mnt x", "--sysroot does not apply"),
        ("bootstrap /mnt x --root /s", "cannot be combined"),
        ("bootstrap /mnt x --user", "--user does not apply"),
        ("bootstrap /mnt --build x --sign-key k", "never builds a recipe as root"),
        ("bootstrap /mnt x --key k", "--key needs a local archive"),
        ("bootstrap /mnt ./x.slpkg", "local install requires --key"),
        ("bootstrap /mnt x --forget", "--forget is only valid"),
    ] {
        let got = validate(line);
        c.check(got.as_ref().is_err_and(|m| m.contains(why)), &format!("sysroot: refused: {}: {:?}", line, got));
    }
    for (line, why) in [
        ("--sysroot", "requires a value"),
        ("--sysroot --json list", "requires a value"),
        ("--sysroot /a --sysroot /b list", "duplicate --sysroot"),
        ("--sysroot /a --sysroot /a list", "duplicate --sysroot"),
        ("--sysroot mnt list", "absolute path"),
        ("--sysroot /mnt/../x list", "absolute path"),
        ("--sysroot / list", "running system"),
        ("--sysroot // install x", "running system"),
        ("--sysroot /mnt --user list", "--user does not apply"),
        ("--sysroot /mnt --root /s list", "cannot be combined"),
        ("--sysroot /mnt install --build x --sign-key k", "never builds a recipe as root"),
        ("--sysroot /mnt install", "wrong number of arguments"),
        ("--sysroot /mnt install x y", "too many arguments"),
        ("--sysroot /mnt list --dry-run", "--dry-run requires a mutation"),
        ("--sysroot /mnt lock", "--sysroot works with"),
        ("--sysroot /mnt clean", "--sysroot works with"),
        ("--sysroot /mnt rollback x", "takes a state ID"),
        ("--sysroot /mnt repo", "repo needs"),
        ("--sysroot /mnt frobnicate", "unknown command"),
        ("repo create /d --sysroot /mnt", "--sysroot"),
    ] {
        let got = validate(line);
        c.check(got.as_ref().is_err_and(|m| m.contains(why)), &format!("sysroot: refused: {}: {:?}", line, got));
    }
}

/// Every command of the completion table either is offered `--sysroot` and
/// accepts it, or refuses it: none may silently use the running system.
pub fn every_command(c: &mut Checks, words: &str, sample: &[&str], offered: bool) {
    let mut args: Vec<&[u8]> = alloc::vec![b"spam"];
    args.extend(sample.iter().map(|w| w.as_bytes()));
    args.extend([&b"--sysroot"[..], b"/mnt"]);
    let got = cli::validate_arguments(&args);
    c.check(got.is_ok() == offered, &format!("sysroot: `{}` offers --sysroot ({}) as the parser does: {:?}", words, offered, got));
}
