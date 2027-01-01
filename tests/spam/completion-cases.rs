//! Stage 8 #12 part 6 (D-137): `spam completion`. The completion table must
//! agree with the command-line parser (a command the parser knows is in the
//! table; every command and option in the table is accepted by the parser),
//! and the candidates for each position, with hostile names filtered out.
use super::Checks;
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use spam::{
    cli,
    completion::{self, Names, Scope, COMMANDS},
};

const HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Words that may become commands (spec §14 and §15), probed besides the help text.
const PROBES: &[&str] = &[
    "build", "rollback", "history", "outdated", "upgrade", "clean", "cache", "export", "import", "lock",
    "unlock", "doctor", "config", "env", "completion", "help", "version",
];

/// A command line the parser accepts, per command of the table. A new
/// command needs a line here (the check below says which one is missing).
fn sample(words: &str) -> Option<Vec<&'static str>> {
    let date_root = "root=2030-01-01T00:00:00Z";
    let date_targets = "targets=2030-01-01T00:00:00Z";
    Some(match words {
        "install" => vec!["install", "./a.slpkg", "--key", "/k"],
        "bootstrap" => vec!["bootstrap", "/mnt", "./a.slpkg", "--key", "/k"],
        "remove" | "info" | "fetch-recipe" | "files" | "verify" | "mark-explicit" | "mark-dependency" | "protect"
        | "unprotect" | "deps" | "rdeps" | "graph" | "versions" | "current" | "pin" | "unpin" => {
            vec![static_word(words), "pkg"]
        }
        "use" => vec!["use", "pkg@1"],
        "help" | "list" | "autoremove" | "check" | "update" => vec![static_word(words)],
        "owns" => vec!["owns", "bin/x"],
        "search" => vec!["search", "text"],
        "profile list" => vec!["profile", "list"],
        "profile create" => vec!["profile", "create", "p"],
        "profile remove" => vec!["profile", "remove", "p"],
        "repo list" => vec!["repo", "list"],
        // https:// with its CA file, so `--ca` (D-120) is accepted with it.
        "repo add" => vec!["repo", "add", "name", "https://example.test/r", "--root-sha256", HEX, "--ca", "/c.pem"],
        "repo set-ca" => vec!["repo", "set-ca", "name", "/c.pem"],
        // Stage 8 #12 parts 1–5 and 7, and main's D-130 publisher commands.
        "lock" => vec!["lock", "--dry-run"],
        "history" | "outdated" | "unlock" | "clean" | "doctor" | "config" => vec![static_word(words)],
        "transaction list" => vec!["transaction", "list"],
        "rollback" => vec!["rollback", "g-0123456789abcdef0123456789abcdef"],
        "upgrade" => vec!["upgrade", "pkg"],
        "export" => vec!["export", "/e"],
        "import" => vec!["import", "/e"],
        "cache clean" => vec!["cache", "clean"],
        "config set" => vec!["config", "set", "download.connect_timeout_ms", "1000"],
        // `--json` needs `--dry-run` here (D-136).
        "env shell" => vec!["env", "shell", "work", "--dry-run"],
        "repo unpublish" => vec![
            "repo", "unpublish", "/d", "pkg", "--all-versions", "--root-sha256", HEX, "--reason", "r", "--expires",
            date_targets, "--signing-key", "/k",
        ],
        "repo clean" => vec!["repo", "clean", "/d", "--root-sha256", HEX],
        // Stage 8 #11 (D-133): `--profile` with build needs `--install`.
        "build" => vec!["build", "/r", "--sign-key", "/k", "--install"],
        "package" => vec!["package", "/r", "--sign-key", "/k"],
        "repo remove" => vec!["repo", "remove", "name"],
        "repo enable" => vec!["repo", "enable", "extra"],
        "repo disable" => vec!["repo", "disable", "extra"],
        "repo set-mirrors" => vec!["repo", "set-mirrors", "name"],
        "repo update" => vec!["repo", "update"],
        "key generate" => vec!["key", "generate", "/k"],
        "repo create" => vec![
            "repo", "create", "/d", "--name", "n", "--role-key", "root=/r.pub", "--role-key", "timestamp=/t.pub",
            "--role-key", "snapshot=/s.pub", "--role-key", "targets=/g.pub", "--expires", date_root,
            "--expires", date_targets, "--signing-key", "/k",
        ],
        "repo publish" => vec![
            "repo", "publish", "/d", "/a.slpkg", "--root-sha256", HEX, "--publisher-key", "/p.pub",
            "--expires", date_targets, "--signing-key", "/k",
        ],
        "repo sign" => vec!["repo", "sign", "/d", "--root-sha256", HEX],
        "repo rotate-key" => vec![
            "repo", "rotate-key", "/d", "--root-sha256", HEX, "--role", "root", "--old", "/o.pub", "--new",
            "/n.pub", "--expires", date_root, "--signing-key", "/k",
        ],
        _ => return None,
    })
}

fn static_word(word: &str) -> &'static str {
    COMMANDS.iter().map(|c| c.words).find(|w| *w == word).unwrap_or("")
}

/// A value the parser accepts for a value option.
fn value(option: &str) -> &'static str {
    match option {
        "--root-sha256" => HEX,
        "--mirror" => "https://mirror.test/r",
        "--profile" | "--name" => "p",
        "--with" => "/w.slpkg",
        "--role-key" => "root=/x.pub",
        "--threshold" => "root=1",
        "--expires" => "snapshot=2030-01-01T00:00:00Z",
        "--role" => "root",
        "--reason" => "r",
        "--option" => "OPT=1",
        "--time-limit" => "60",
        _ => "/v",
    }
}

fn validate(words: &[&str]) -> Result<(), String> {
    let mut args: Vec<&[u8]> = vec![b"spam"];
    args.extend(words.iter().map(|w| w.as_bytes()));
    cli::validate_arguments(&args)
}

/// Words that take a subcommand. `config` is also a command of its own.
const GROUPS: &[&str] = &["repo", "profile", "key", "transaction", "cache", "env", "config"];

/// Whether the parser knows `words` as a command (any error but "unknown" or
/// a group word's "needs SUBCOMMAND").
fn known(words: &[&str]) -> bool {
    match validate(words) {
        Ok(()) => true,
        Err(m) => {
            !m.starts_with("unknown command ") && m != "there is no command"
                && !GROUPS.iter().any(|g| m.starts_with(&format!("{} needs", g)))
                && !m.starts_with("config takes no argument")
        }
    }
}

fn tokens() -> Vec<String> {
    let mut out: Vec<String> = PROBES.iter().map(|s| s.to_string()).collect();
    for t in cli::HELP.split(|c: char| !(c.is_ascii_lowercase() || c == '-')) {
        if t.len() >= 2 && !t.starts_with('-') && !t.ends_with('-') && !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    out
}

fn table(c: &mut Checks) {
    let in_table = |words: &str| COMMANDS.iter().any(|e| e.words == words);
    let words = tokens();
    for t in &words {
        if known(&[t]) && !matches!(t.as_str(), "repo" | "profile" | "key") {
            c.check(in_table(t), &format!("completion: the parser knows `{}` but COMMANDS lacks it", t));
        }
        for &group in GROUPS {
            if known(&[group, t]) {
                c.check(
                    in_table(&format!("{} {}", group, t)),
                    &format!("completion: the parser knows `{} {}` but COMMANDS lacks it", group, t),
                );
            }
        }
    }
    for entry in COMMANDS {
        if entry.words == "completion" {
            // Only directly after `spam`; the parser names it in its refusal.
            c.check(
                validate(&["completion"]).is_err_and(|m| m.contains("completion must come directly after spam")),
                "completion: the parser knows completion",
            );
            continue;
        }
        let Some(base) = sample(entry.words) else {
            c.check(false, &format!("completion: no sample command line for `{}`", entry.words));
            continue;
        };
        let parsed = validate(&base);
        c.check(parsed.is_ok(), &format!("completion: sample `{}` is valid: {:?}", base.join(" "), parsed));
        super::sysroot_cases::every_command(c, entry.words, &base, entry.common.contains(&"--sysroot"));
        for option in entry.common.iter().chain(entry.options) {
            if base.contains(option) {
                continue;
            }
            let mut line = base.clone();
            line.push(option);
            let takes_value = completion::VALUE_OPTIONS.contains(option);
            if takes_value {
                line.push(value(option));
            }
            let parsed = validate(&line);
            c.check(
                parsed.is_ok(),
                &format!("completion: `{}` accepts {}: {:?}", entry.words, option, parsed),
            );
            // A value option without its value is refused for that reason.
            if takes_value {
                let mut bare = base.clone();
                bare.push(option);
                c.check(
                    validate(&bare).is_err_and(|m| m.contains("requires a value")),
                    &format!("completion: {} takes a value", option),
                );
            }
        }
    }
    for option in completion::FIRST {
        let mut line = vec![*option];
        if completion::VALUE_OPTIONS.contains(option) {
            line.push(value(option));
        }
        line.push("list");
        let parsed = validate(&line);
        c.check(parsed.is_ok(), &format!("completion: {} before the command: {:?}", option, parsed));
    }
}

/// Fake local names: what each kind would read, and the scope it was asked for.
fn fake(kind: Names, scope: &Scope) -> Vec<String> {
    let tag = format!(
        "scope-{}-{}-{}",
        if scope.user { "u" } else if scope.system { "s" } else { "d" },
        match (scope.root.as_deref(), scope.sysroot.as_deref()) {
            (None, None) => "none",
            (Some("/state"), None) => "state",
            (None, Some("/mnt")) => "mnt",
            _ => "other",
        },
        scope.profile.as_deref().unwrap_or("none"),
    );
    let names: &[&str] = match kind {
        Names::Nothing => &[],
        Names::Installed => &["alpha", "alpine", "beta", "beta"],
        Names::Profiles => &["default", "work"],
        Names::Repositories => &["main", "mirror"],
        Names::Channels => &["community", "dev", "extra"],
    };
    let mut out: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    if kind != Names::Nothing {
        out.push(tag);
    }
    out
}

fn hostile(_kind: Names, _scope: &Scope) -> Vec<String> {
    ["ok", "bad\nname", "has space", "", "tab\there", "del\u{7f}", "\u{e9}t\u{e9}", "nul\0x", "esc\u{1b}[2J"]
        .iter()
        .map(|s| s.to_string())
        .chain(core::iter::once("x".repeat(256)))
        .collect()
}

fn offered(before: &[&str], current: &str) -> Vec<String> {
    completion::candidates(before, current, &fake)
}

fn list(words: &[&str]) -> Vec<String> {
    words.iter().map(|s| s.to_string()).collect()
}

fn positions(c: &mut Checks) {
    let first = offered(&[], "");
    c.check(
        ["install", "repo", "profile", "key", "completion", "update"].iter().all(|w| first.iter().any(|f| f == w))
            && !first.iter().any(|f| f.contains(' ') || f.starts_with("scope")),
        "completion: the first word offers the commands",
    );
    c.check(offered(&[], "in") == list(&["info", "install"]), "completion: a command prefix");
    c.check(
        offered(&["repo"], "")
            == list(&[
                "add", "clean", "create", "disable", "enable", "list", "publish", "remove", "rotate-key", "set-ca",
                "set-mirrors", "sign", "unpublish", "update",
            ]),
        "completion: repo subcommands",
    );
    c.check(offered(&["key"], "") == list(&["generate"]), "completion: key subcommand");
    c.check(offered(&["profile"], "c") == list(&["create"]), "completion: profile subcommand");
    c.check(
        offered(&["remove"], "al") == list(&["alpha", "alpine"]),
        "completion: installed names for remove",
    );
    c.check(
        offered(&["remove"], "") == list(&["alpha", "alpine", "beta", "scope-d-none-none"]),
        "completion: installed names once each, sorted",
    );
    c.check(offered(&["remove", "alpha"], "") == list(&[]), "completion: no second operand");
    c.check(offered(&["install"], "") == list(&[]), "completion: install names files (nothing from SPAM)");
    c.check(offered(&["owns"], "") == list(&[]), "completion: owns names a path");
    c.check(offered(&["--profile"], "") == list(&["default", "scope-d-none-none", "work"]), "completion: --profile value");
    c.check(offered(&["list", "--profile"], "w") == list(&["work"]), "completion: --profile value after the command");
    c.check(offered(&["install", "--key"], "") == list(&[]), "completion: --key names a file");
    c.check(offered(&["install", "--key", "/k"], "") == list(&[]), "completion: after an option value");
    c.check(offered(&["repo", "remove"], "") == list(&["main", "mirror", "scope-d-none-none"]), "completion: repository names");
    c.check(offered(&["repo", "enable"], "") == list(&["community", "dev", "extra", "scope-d-none-none"]), "completion: channel names for enable");
    c.check(offered(&["repo", "disable"], "m") == list(&["main", "mirror"]), "completion: repository names for disable");
    c.check(offered(&["update"], "m") == list(&["main", "mirror"]), "completion: update NAME");
    c.check(offered(&["repo", "update"], "ma") == list(&["main"]), "completion: repo update NAME");
    c.check(offered(&["repo", "add"], "") == list(&[]), "completion: repo add names a new repository");
    // `default` cannot be removed, so `profile remove` never offers it.
    c.check(offered(&["profile", "remove"], "") == list(&["scope-d-none-none", "work"]), "completion: profile remove");
    c.check(offered(&["profile", "remove"], "d") == list(&[]), "completion: profile remove never offers default");
    c.check(offered(&["completion"], "") == list(&[]), "completion: nothing after completion");
    c.check(offered(&["frobnicate"], "") == list(&[]), "completion: unknown command");
    c.check(offered(&["repo", "frobnicate"], "") == list(&[]), "completion: unknown subcommand");
    // The scope options before the cursor select where names are read.
    c.check(
        offered(&["--root", "/state", "remove"], "scope") == list(&["scope-d-state-none"]),
        "completion: --root before the command",
    );
    c.check(
        offered(&["remove", "--system", "--profile", "work"], "scope") == list(&["scope-s-none-work"]),
        "completion: --system and --profile",
    );
    c.check(offered(&["--user", "info"], "scope") == list(&["scope-u-none-none"]), "completion: --user");
    // Options.
    c.check(offered(&[], "--h") == list(&["--help"]), "completion: options before the command");
    c.check(offered(&["install"], "--w") == list(&["--with", "--with-optional"]), "completion: install options");
    c.check(offered(&["install"], "--b") == list(&["--binary", "--build"]), "completion: install modes");
    c.check(offered(&["install", "--binary"], "--l") == list(&["--locked-from"]), "completion: --locked-from");
    c.check(offered(&["install", "--build"], "--l") == list(&[]), "completion: no --locked-from for --build");
    c.check(offered(&["install", "--locked-from"], "") == list(&[]), "completion: --locked-from takes a file");
    c.check(offered(&["install", "--build"], "--s") == list(&["--sign-key"]), "completion: sign local build");
    c.check(offered(&["install", "--binary"], "--b").is_empty(), "completion: one install mode");
    c.check(offered(&["list"], "--e") == list(&["--explicit"]), "completion: list options");
    c.check(
        offered(&["repo", "remove"], "--") == list(&["--forget", "--json", "--root", "--sysroot", "--system", "--user", "--verbose"]),
        "completion: repo remove options",
    );
    // `--sysroot` leaves the commands and options that work with it (spam-001).
    let first = offered(&["--sysroot", "/mnt"], "");
    c.check(
        first == list(&["check", "history", "import", "install", "list", "lock", "repo", "rollback", "transaction", "update", "verify"]),
        "completion: the commands for --sysroot",
    );
    c.check(offered(&["--sysroot", "/mnt", "repo"], "") == list(&["add", "disable", "enable", "list", "remove", "update"]), "completion: repo for --sysroot");
    c.check(offered(&["--sysroot"], "") == list(&[]), "completion: --sysroot names a directory");
    c.check(offered(&["--sysroot", "/mnt", "verify"], "scope") == list(&["scope-d-mnt-none"]), "completion: names of that system");
    c.check(offered(&["--sysroot", "/mnt", "remove"], "") == list(&[]), "completion: nothing for a refused command");
    c.check(
        offered(&["--sysroot", "/mnt", "install"], "--") == list(&[
            "--allow-remove-system", "--binary", "--dry-run", "--json", "--key", "--locked-from", "--profile", "--system", "--verbose", "--with", "--with-optional",
        ]),
        "completion: install options for --sysroot",
    );
    // The parser refuses it with another target, so neither order offers both.
    for before in [&["--sysroot", "/mnt"][..], &["--sysroot", "/mnt", "install"], &["install", "--sysroot", "/mnt"]] {
        c.check(offered(before, "--s") == list(&["--system"]), &format!("completion: a second target after {:?}", before));
        c.check(offered(before, "--u").is_empty(), &format!("completion: --user after {:?}", before));
        c.check(!offered(before, "--r").contains(&"--root".to_string()), &format!("completion: --root after {:?}", before));
    }
    for target in [&["--user"][..], &["--root", "/tmp"]] {
        for before in [target.to_vec(), [&["install"], target].concat(), [target, &["install"]].concat()] {
            c.check(
                !offered(&before, "--s").contains(&"--sysroot".to_string()),
                &format!("completion: --sysroot after {:?}", before),
            );
        }
    }
    c.check(offered(&["install", "--system"], "--sy") == list(&["--sysroot", "--system"]), "completion: --sysroot with --system");
    // `bootstrap DIR REQUEST` (spam-002) offers the same, without a second target.
    c.check(offered(&["bootstrap"], "") == list(&[]), "completion: bootstrap DIR is a directory");
    c.check(offered(&["bootstrap", "/mnt"], "") == list(&[]), "completion: bootstrap REQUEST as install's");
    c.check(
        offered(&["bootstrap", "/mnt"], "--") == list(&[
            "--allow-remove-system", "--binary", "--dry-run", "--json", "--key", "--locked-from", "--profile", "--system", "--verbose", "--with",
            "--with-optional",
        ]),
        "completion: bootstrap options",
    );
    c.check(offered(&["bootstrap", "/mnt", "./x"], "--b") == list(&[]), "completion: bootstrap of an archive has no --binary");
    c.check(offered(&["bootstrap", "/mnt", "--binary"], "--w") == list(&["--with-optional"]), "completion: bootstrap --binary");
    // The profiles are those of the system at DIR, never of the running one.
    for before in [
        &["bootstrap", "/mnt", "--profile"][..],
        &["bootstrap", "/mnt", "hello", "--profile"],
        &["bootstrap", "--dry-run", "--", "/mnt"],
        &["--sysroot", "/mnt", "install", "--profile"],
    ] {
        let want: &[&str] = if before.contains(&"--") { &[] } else { &["default", "scope-d-mnt-none", "work"] };
        c.check(offered(before, "") == list(want), &format!("completion: profiles of the system at DIR: {:?}", before));
    }
    c.check(offered(&["bootstrap", "--system", "/mnt", "--profile"], "scope") == list(&["scope-s-mnt-none"]), "completion: bootstrap --system");
    for before in [
        &["bootstrap", "--profile"][..],
        &["--sysroot", "/mnt", "bootstrap", "--profile"],
        &["--sysroot", "/mnt", "bootstrap", "/mnt", "--profile"],
        &["bootstrap", "/mnt", "--sysroot", "/srv", "--profile"],
    ] {
        c.check(offered(before, "").is_empty(), &format!("completion: no profiles without one DIR: {:?}", before));
    }
    // --locked-from does not work with --build, and only once (spam-003), in either order.
    for before in [&["install", "--locked-from", "/l"][..], &["install", "hello", "--locked-from", "/l"], &["install", "--locked-from", "/l", "--binary"]] {
        c.check(offered(before, "--bu").is_empty(), &format!("completion: --build after {:?}", before));
        c.check(offered(before, "--l").is_empty(), &format!("completion: a second --locked-from after {:?}", before));
    }
    c.check(offered(&["install", "--locked-from", "/l"], "--b") == list(&["--binary"]), "completion: --binary after --locked-from");
    c.check(offered(&["bootstrap", "/mnt", "--locked-from", "/l"], "--l").is_empty(), "completion: a second --locked-from for bootstrap");
    c.check(offered(&["repo", "sign", "/d"], "--r") == list(&["--root-sha256"]), "completion: publisher options");
    c.check(offered(&["repo", "sign"], "--u") == list(&[]), "completion: no scope options for publishers");
    c.check(offered(&["repo"], "--") == list(&[]), "completion: no options before the subcommand");
    // After `--` every word is an operand.
    c.check(offered(&["remove", "--"], "-") == list(&[]), "completion: `--` ends the options");
    c.check(offered(&["--", "remove"], "al") == list(&["alpha", "alpine"]), "completion: the command after `--`");
    combined(c);
    building(c);
    // Hostile names from the state are never offered.
    c.check(
        completion::candidates(&["remove"], "", &hostile) == list(&["ok"]),
        "completion: names with controls, spaces, non-ASCII, NUL or over 255 bytes are dropped",
    );
}

/// The commands of Stage 8 #12 parts 1–5 and 7 and of main's HTTPS (D-120) and
/// removal (D-130) commands, completed by the rules above: package operands offer
/// installed names, repository operands repository names, a profile operand the
/// profile names (never `default` where the command refuses it), and files, new
/// names, state IDs and settings nothing.
fn combined(c: &mut Checks) {
    let first = offered(&[], "");
    for word in [
        "history", "transaction", "rollback", "clean", "upgrade", "outdated", "lock", "unlock", "export", "import",
        "config", "doctor", "env", "cache",
    ] {
        c.check(first.iter().any(|f| f == word), &format!("completion: the first word offers {}", word));
    }
    c.check(offered(&["transaction"], "") == list(&["list"]), "completion: transaction subcommand");
    c.check(offered(&["cache"], "") == list(&["clean"]), "completion: cache subcommand");
    c.check(offered(&["env"], "") == list(&["shell"]), "completion: env subcommand");
    c.check(offered(&["config"], "") == list(&["set"]), "completion: config subcommand");
    c.check(offered(&["upgrade"], "al") == list(&["alpha", "alpine"]), "completion: installed names for upgrade");
    c.check(offered(&["upgrade", "alpha"], "") == list(&[]), "completion: upgrade takes one NAME");
    c.check(offered(&["rollback"], "") == list(&[]), "completion: rollback offers no state IDs");
    c.check(offered(&["export"], "") == list(&[]), "completion: export names a file");
    c.check(offered(&["import"], "") == list(&[]), "completion: import names a file");
    c.check(offered(&["history"], "") == list(&[]), "completion: history takes no operand");
    c.check(offered(&["config", "set"], "") == list(&[]), "completion: config set offers no keys");
    // `env shell default` is refused (D-136), so `default` is not offered.
    c.check(offered(&["env", "shell"], "") == list(&["scope-d-none-none", "work"]), "completion: env shell profiles");
    c.check(offered(&["env", "shell"], "d") == list(&[]), "completion: env shell never offers default");
    c.check(offered(&["repo", "set-ca"], "m") == list(&["main", "mirror"]), "completion: repo set-ca NAME");
    c.check(offered(&["repo", "set-ca", "main"], "") == list(&[]), "completion: repo set-ca FILE is a file");
    c.check(
        offered(&["clean"], "--") == list(&["--dry-run", "--json", "--profile", "--root", "--system", "--user", "--verbose", "--yes"]),
        "completion: clean options",
    );
    c.check(
        offered(&["cache", "clean"], "--") == list(&["--dry-run", "--json", "--root", "--system", "--user", "--verbose", "--yes"]),
        "completion: cache clean options (no --profile)",
    );
    c.check(
        offered(&["upgrade"], "--") == list(&["--allow-remove-system", "--dry-run", "--json", "--profile", "--root", "--system", "--user", "--verbose"]),
        "completion: upgrade options",
    );
    c.check(
        offered(&["doctor"], "--") == list(&["--fix", "--json", "--root", "--system", "--user", "--verbose", "--yes"]),
        "completion: doctor options (no --profile or --dry-run)",
    );
    c.check(
        offered(&["config"], "--") == list(&["--json", "--root", "--system", "--user", "--verbose"]),
        "completion: config options",
    );
    c.check(
        offered(&["config", "set"], "--") == list(&["--json", "--system", "--user", "--verbose"]),
        "completion: config set options (no --root)",
    );
    c.check(
        offered(&["env", "shell"], "--") == list(&["--dry-run", "--json", "--root", "--system", "--user", "--verbose"]),
        "completion: env shell options (no --profile)",
    );
    c.check(offered(&["repo", "add"], "--c") == list(&["--ca"]), "completion: repo add --ca");
    c.check(offered(&["repo", "add", "--ca"], "") == list(&[]), "completion: --ca names a file");
    c.check(
        offered(&["repo", "unpublish", "/d"], "--")
            == list(&[
                "--all-versions", "--expires", "--ignore-dependents", "--json", "--reason", "--root-sha256",
                "--signing-key", "--verbose",
            ]),
        "completion: repo unpublish options",
    );
    c.check(offered(&["repo", "unpublish", "/d", "--reason"], "") == list(&[]), "completion: --reason takes text");
    c.check(offered(&["repo", "clean", "/d"], "--") == list(&["--json", "--root-sha256", "--verbose"]), "completion: repo clean options");
}

/// Stage 8 #11 meets #12 part 6: `spam build` and `spam package` (D-133).
fn building(c: &mut Checks) {
    let first = offered(&[], "");
    for word in ["build", "package"] {
        c.check(first.iter().any(|f| f == word), &format!("completion: the first word offers {}", word));
    }
    c.check(offered(&["build"], "") == list(&[]), "completion: build DIR is a directory");
    c.check(offered(&["package"], "") == list(&[]), "completion: package DIR is a directory");
    c.check(
        offered(&["build", "/r"], "--")
            == list(&[
                "--ca", "--install", "--json", "--no-cache", "--option", "--output", "--root", "--sign-key", "--time-limit",
                "--user", "--verbose",
            ]),
        "completion: build options (no --system or --dry-run; --profile only with --install, which the parser requires)",
    );
    c.check(
        !offered(&["build", "/r"], "--").iter().any(|o| o == "--system"),
        "completion: build never offers --system, which it always refuses",
    );
    c.check(
        offered(&["build", "/r", "--install"], "--p") == list(&["--profile"]),
        "completion: build --install offers --profile",
    );
    c.check(
        offered(&["build", "/r", "--install"], "--a") == list(&[]) && offered(&["import", "/list"], "--a") == list(&[]),
        "completion: no --allow-remove-system where no program of the system can go away",
    );
    c.check(
        offered(&["build", "/r", "--output", "--install"], "--p") == list(&[]),
        "completion: --install as --output's value does not offer --profile",
    );
    c.check(
        offered(&["package", "/r"], "--") == list(&["--json", "--output", "--recipe", "--sign-key", "--verbose"]),
        "completion: package options (no scope, root or profile)",
    );
    for option in ["--sign-key", "--ca", "--output", "--option", "--time-limit"] {
        c.check(
            offered(&["build", "/r", option], "") == list(&[]),
            &format!("completion: build {} takes a value", option),
        );
    }
    c.check(offered(&["build", "/r", "--install", "--profile"], "w") == list(&["work"]), "completion: build --profile NAME");
}

fn usage(c: &mut Checks) {
    c.check(completion::run(&[]) == 2, "completion: no word is a usage error");
    c.check(completion::run(&[b"\xff"]) == 2, "completion: a word that is not UTF-8");
    let long = "x".repeat(4096);
    c.check(completion::run(&[long.as_bytes()]) == 2, "completion: a word over 4095 bytes");
    let many: Vec<&[u8]> = (0..127).map(|_| &b"x"[..]).collect();
    c.check(completion::run(&many) == 2, "completion: more than 126 words");
    c.check(completion::run(&[b"zzz-no-such-command"]) == 0, "completion: no candidates is success");
}

pub fn run(c: &mut Checks) {
    table(c);
    positions(c);
    usage(c);
}
