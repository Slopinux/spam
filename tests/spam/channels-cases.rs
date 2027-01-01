//! Unit tests for the channel catalog (`channels.rs`; issue #28) and merged
//! repository views (`repos::View`; issue #11).
use super::Checks;
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use spam::{
    channels::{Catalog, MAX_BYTES},
    fs::Policy,
    repo_config::{self, Entry},
    repos::{Repos, View},
};

const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const H3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const H4: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn entry_with(name: &str, root_sha256: [u8; 32]) -> Entry {
    Entry {
        name: name.to_string(),
        url: format!("/srv/{}", name),
        mirrors: Vec::new(),
        ca: None,
        root_sha256,
        state: format!("s-{}", "0".repeat(32)),
        state_sha256: [2; 32],
        checked: 100,
        result: repo_config::OK.to_string(),
    }
}

fn entry(name: &str) -> Entry {
    let byte = match name {
        "core" => 0x11,
        "extra" => 0x22,
        "community" => 0x33,
        "dev" => 0x44,
        _ => 0xaa,
    };
    entry_with(name, [byte; 32])
}

pub(super) fn run(c: &mut Checks) {
    let valid = format!(
        r#"# Official Slopinux channels
order = ["core", "extra", "community", "dev"]

[core]
url = "https://spam.piwo.ovh/core/"
root_sha256 = "{H1}"
ca = "/etc/slop//gts-root-r4.pem"
description = "Core Slopinux base packages"

[extra]
url = "https://spam.piwo.ovh/extra"
root_sha256 = "{H2}"
ca = "/etc/slop/gts-root-r4.pem"
mirrors = ["https://mirror.example.org/extra/"]
description = "Extra officially maintained packages"

[community]
url = "http://repo.example.org/community"
root_sha256 = "{H3}"
description = "Community packages"
warning = "community packages receive less review"

[dev]
url = "/srv/dev/"
root_sha256 = "{H4}"
warning = "dev is unstable"
"#
    );
    let cat = Catalog::parse(valid.as_bytes()).expect("valid catalog");
    c.check(cat.names() == vec!["core", "extra", "community", "dev"], "channels: order preserved");
    let core = cat.find("core").unwrap();
    c.check(core.url == "https://spam.piwo.ovh/core", "channels: https url normalised");
    c.check(core.ca.as_deref() == Some("/etc/slop/gts-root-r4.pem"), "channels: ca path normalised");
    c.check(core.warning.is_none(), "channels: core has no warning");
    let extra = cat.find("extra").unwrap();
    c.check(extra.mirrors == vec!["https://mirror.example.org/extra"], "channels: mirror normalised");
    let community = cat.find("community").unwrap();
    c.check(community.ca.is_none() && community.warning.as_deref() == Some("community packages receive less review"), "channels: community fields");
    let dev = cat.find("dev").unwrap();
    c.check(dev.url == "/srv/dev" && dev.description.is_empty() && dev.warning.as_deref() == Some("dev is unstable"), "channels: local dev fields");
    c.check(cat.find("missing").is_none(), "channels: missing channel is None");

    // Fixed priority order insertion + normalization (core -> extra -> community -> dev).
    let insert_seq = |seq: &[&str]| -> Vec<String> {
        let mut list: Vec<Entry> = Vec::new();
        for &name in seq {
            let e = entry(name);
            let at = cat.insert_index(&list, &e);
            list.insert(at, e);
            cat.normalize(&mut list);
        }
        list.into_iter().map(|e| e.name).collect()
    };
    c.check(
        insert_seq(&["dev", "community", "extra", "core"]) == vec!["core", "extra", "community", "dev"],
        "channels: reverse enable order yields core->extra->community->dev",
    );
    c.check(
        insert_seq(&["dev", "extra"]) == vec!["extra", "dev"],
        "channels: dev then extra puts extra first",
    );
    c.check(
        insert_seq(&["community", "core", "dev", "extra"]) == vec!["core", "extra", "community", "dev"],
        "channels: scrambled enable order yields core->extra->community->dev",
    );
    c.check(
        insert_seq(&["custom-a", "dev", "custom-b", "extra", "core"])
            == vec!["custom-a", "core", "extra", "dev", "custom-b"],
        "channels: custom repos keep their relative order around catalog channels",
    );
    c.check(
        insert_seq(&["custom-a", "core"]) == vec!["custom-a", "core"],
        "channels: custom repo before first catalog channel stays first",
    );
    // Pre-existing out-of-order official list + custom repos + trust-identity check.
    let mut pre = vec![entry("custom-a"), entry("dev"), entry("custom-b"), entry("core")];
    cat.normalize(&mut pre);
    let pre_names: Vec<&str> = pre.iter().map(|e| e.name.as_str()).collect();
    c.check(
        pre_names == vec!["custom-a", "core", "custom-b", "dev"],
        "channels: normalize fixes out-of-order official entries while keeping custom slots",
    );
    // Inserting extra into pre-existing [dev, core] yields [core, extra, dev].
    let mut legacy = vec![entry("dev"), entry("core")];
    let ex = entry("extra");
    let at = cat.insert_index(&legacy, &ex);
    legacy.insert(at, ex);
    cat.normalize(&mut legacy);
    let legacy_names: Vec<&str> = legacy.iter().map(|e| e.name.as_str()).collect();
    c.check(
        legacy_names == vec!["core", "extra", "dev"],
        "channels: enable extra on pre-existing [dev, core] yields [core, extra, dev]",
    );
    // Unrelated custom repo reusing name "core" with a different root_sha256 is NOT promoted.
    let fake_core = entry_with("core", [0x99; 32]);
    c.check(cat.entry_rank(&fake_core).is_none(), "channels: mismatched root_sha256 is not an official channel");
    let mut mixed = vec![entry("dev"), fake_core.clone()];
    cat.normalize(&mut mixed);
    c.check(
        mixed[0].name == "dev" && mixed[1].name == "core" && mixed[1].root_sha256 == [0x99; 32],
        "channels: custom repo named core with different root_sha256 is not promoted",
    );
    let at_fake = cat.insert_index(&[entry("dev")], &fake_core);
    c.check(at_fake == 1, "channels: custom repo named core appends after dev");

    // Rejections on malformed/hostile channel catalogs.
    let bad: &[(&str, &str)] = &[
        ("", "missing required top-level key order"),
        ("order = 'core'\n", "order must be an array"),
        ("order = []\n", "at least one channel"),
        ("order = [1]\n", "must be a string"),
        ("order = ['order']\n", "cannot be \"order\""),
        ("order = ['bad/name']\n", "invalid channel name"),
        ("order = ['-bad']\n", "invalid channel name"),
        ("order = ['core', 'core']\n", "duplicate channel name"),
        ("order = ['core']\nextra_key = 1\n[core]\nurl = '/srv/c'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\n", "not listed in order"),
        ("order = ['core']\ncore = 'not-table'\n", "must be a table"),
        ("order = ['core']\n", "has no [core] table"),
        ("order = ['core']\n[core]\nurl = '/srv/c'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nbogus = 1\n", "unknown key core.bogus"),
        ("order = ['core']\n[core]\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\n", "missing required key url"),
        ("order = ['core']\n[core]\nurl = 'relative/dir'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\n", "core.url:"),
        ("order = ['core']\n[core]\nurl = '/srv/c'\n", "missing required key root_sha256"),
        ("order = ['core']\n[core]\nurl = '/srv/c'\nroot_sha256 = 'ABCD'\n", "64 lowercase hex"),
        ("order = ['core']\n[core]\nurl = 'https://spam.piwo.ovh/core'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\n", "requires a ca file"),
        ("order = ['core']\n[core]\nurl = 'http://spam.piwo.ovh/core'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nca = '/etc/ca.pem'\n", "must not set ca"),
        ("order = ['core']\n[core]\nurl = 'https://spam.piwo.ovh/core'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nca = 'etc/ca.pem'\n", "absolute file path"),
        ("order = ['core']\n[core]\nurl = 'https://spam.piwo.ovh/core'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nca = '/etc/../ca.pem'\n", ". or .."),
        ("order = ['core']\n[core]\nurl = 'https://spam.piwo.ovh/core'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nca = '/'\n", "not /"),
        ("order = ['core']\n[core]\nurl = 'https://spam.piwo.ovh/core'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nca = '/etc/ca.pem'\nmirrors = ['http://m.example/c']\n", "core.mirrors:"),
        ("order = ['core']\n[core]\nurl = '/srv/c'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\ndescription = 123\n", "description must be a string"),
        ("order = ['core']\n[core]\nurl = '/srv/c'\nroot_sha256 = '1111111111111111111111111111111111111111111111111111111111111111'\nwarning = 123\n", "warning must be a string"),
    ];
    for &(input, want) in bad {
        let got = Catalog::parse(input.as_bytes());
        c.check(
            got.as_ref().is_err_and(|p| p.message.contains(want)),
            &format!("channels: refused ({}): got {:?}", want, got),
        );
    }
    // Size bound and >16 channels.
    let huge = vec![b' '; MAX_BYTES + 1];
    c.check(Catalog::parse(&huge).is_err(), "channels: >64 KiB refused");
    let seventeen: Vec<String> = (0..17).map(|i| format!("'c{}'", i)).collect();
    let too_many = format!("order = [{}]\n", seventeen.join(", "));
    c.check(
        Catalog::parse(too_many.as_bytes()).is_err_and(|p| p.message.contains("more than 16")),
        "channels: >16 channels in order refused",
    );

    // repos::View merging (issue #11): user repos first, then non-duplicate system repos.
    let mut own = Repos::none("/home/u/.local/share/spam", Policy::Private);
    own.list.entries = vec![entry("user-custom"), entry("core")];
    let mut sys = Repos::none("/var/lib/spam", Policy::Shared);
    sys.list.entries = vec![entry("core"), entry("extra")];
    let view = View::new(own, Some(sys), 1000);
    let names: Vec<&str> = view.loaded.entries.iter().map(|e| e.name.as_str()).collect();
    c.check(names == vec!["user-custom", "core", "extra"], "view: own first, duplicate shadowed, system appended");
    c.check(view.inherited == vec![false, false, true], "view: inherited flags match");
    c.check(!view.is_inherited(0) && !view.is_inherited(1) && view.is_inherited(2), "view: is_inherited");
    c.check(!view.is_empty(), "view: non-empty");

    // View with empty own and non-empty system.
    let own_empty = Repos::none("/home/u/.local/share/spam", Policy::Private);
    let mut sys2 = Repos::none("/var/lib/spam", Policy::Shared);
    sys2.list.entries = vec![entry("core")];
    let view2 = View::new(own_empty, Some(sys2), 1000);
    c.check(
        view2.loaded.entries.len() == 1 && view2.loaded.entries[0].name == "core" && view2.is_inherited(0),
        "view: empty own inherits system",
    );
    let empty_view = View::new(Repos::none("/u", Policy::Private), None, 1000);
    c.check(empty_view.is_empty(), "view: empty when both empty");

    // View::new_with_catalog normalizes within own and within system separately,
    // keeping all own repos before inherited system repos.
    let mut own_ooo = Repos::none("/home/u/.local/share/spam", Policy::Private);
    own_ooo.list.entries = vec![entry("dev"), entry("extra")];
    let mut sys_ooo = Repos::none("/var/lib/spam", Policy::Shared);
    sys_ooo.list.entries = vec![entry("community"), entry("core")];
    let view_norm = View::new_with_catalog(own_ooo, Some(sys_ooo), Some(&cat), 1000);
    let norm_names: Vec<&str> = view_norm.loaded.entries.iter().map(|e| e.name.as_str()).collect();
    c.check(
        norm_names == vec!["extra", "dev", "core", "community"],
        "view: own normalized first, then system normalized",
    );
    c.check(view_norm.inherited == vec![false, false, true, true], "view: inherited flags after normalize");
}
