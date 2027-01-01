#!/usr/bin/env python3
"""Integration tests for issue #11 (user scope inherits system repositories
read-only) and issue #28 (`spam repo enable` / `spam repo disable` from
`/etc/spam/channels.toml` with fixed catalog priority order).

Uses `spam-fault` with `SPAM_TEST_CHANNELS`, `SPAM_TEST_SYSTEM_STATE`, and
`HOME` inside `BUILD/test/spam-channels` so the host's `/etc` and `/var` are
never touched; also tests real `spam` with `--root` to verify `--root` stays
independent of both `/etc/spam/channels.toml` and `/var/lib/spam`.
"""
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import sys
import time

root = Path(__file__).resolve().parents[2]
build = Path(os.environ.get("BUILD", root / "build")).resolve()
cli = build / "bin/spam"
fault = build / "bin/spam-fault"
fixture = build / "bin/spam-core-fixture"
scratch = build / "test/spam-channels"
if scratch.exists():
    shutil.rmtree(scratch)
scratch.mkdir(parents=True, mode=0o700)

helpers = run_path(str(root / "scripts/tests/spam-repo-test.py"))
key = scratch / "publisher.pub"
key.write_bytes(subprocess.run([fixture, "key"], capture_output=True, timeout=30, check=True).stdout)
suite = helpers["Suite"]({"scratch": scratch, "build": build, "fixture": fixture, "key": key})

checks = 0
# Match spam-fault's SPAM_TEST_SYSTEM_STATE policy: Shared (0755/0644) as uid 0,
# Private (0700/0600) as a non-root user.
SYS_SCOPE = ["--system"] if os.geteuid() == 0 else ["--user"]


def snapshot(path):
    if not path.exists():
        return None
    out = []
    for p in sorted([path, *path.rglob("*")]):
        st = p.lstat()
        h = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else ""
        out.append((str(p.relative_to(path)), st.st_mode, st.st_uid, st.st_size, h))
    return out


def run(args, *, env, status=0, executable=fault):
    global checks
    cmd = [str(executable), *map(str, args)]
    r = subprocess.run(cmd, cwd=scratch, env=env, capture_output=True, timeout=60)
    checks += 1
    assert status is None or r.returncode == status, (cmd, r.returncode, r.stdout, r.stderr)
    return r


def value(args, *, env, status=0, executable=fault):
    r = run([*args, "--json"], env=env, status=status, executable=executable)
    return json.loads(r.stdout)


def error(args, *, env, status=1, executable=fault):
    r = run([*args, "--json"], env=env, status=status, executable=executable)
    assert r.stdout == b"", (args, r.stdout, r.stderr)
    return json.loads(r.stderr.decode().strip().splitlines()[-1])["error"]


# Build four signed local repositories: core, extra, community, dev, plus custom.
pkg_core_only = suite.archive("coreonly", "1.0.0")
pkg_core_v2 = suite.archive("coreonly", "2.0.0")
pkg_shared_core = suite.archive("shared", "1.0.0")
pkg_shared_extra = suite.archive("shared", "2.0.0")
pkg_shared_comm = suite.archive("shared", "3.0.0")
pkg_shared_dev = suite.archive("shared", "4.0.0")
pkg_shared_user = suite.archive("shared", "9.0.0")
pkg_extra_only = suite.archive("extraonly", "1.0.0")
pkg_dev_only = suite.archive("devonly", "1.0.0")
pkg_user_only = suite.archive("useronly", "1.0.0")

repos_dir = scratch / "repos"
repos_dir.mkdir(mode=0o755)
d_core = suite.publish(
    repos_dir / "core", "core", roots=[suite.root()], version=1,
    packages=[(pkg_core_only, "p/coreonly-1.0.0.slpkg"), (pkg_shared_core, "p/shared-1.0.0.slpkg")],
)["1"]
d_extra = suite.publish(
    repos_dir / "extra", "extra", roots=[suite.root()], version=1,
    packages=[(pkg_extra_only, "p/extraonly-1.0.0.slpkg"), (pkg_shared_extra, "p/shared-2.0.0.slpkg")],
)["1"]
d_comm = suite.publish(
    repos_dir / "community", "community", roots=[suite.root()], version=1,
    packages=[(pkg_shared_comm, "p/shared-3.0.0.slpkg")],
)["1"]
d_dev = suite.publish(
    repos_dir / "dev", "dev", roots=[suite.root()], version=1,
    packages=[(pkg_dev_only, "p/devonly-1.0.0.slpkg"), (pkg_shared_dev, "p/shared-4.0.0.slpkg")],
)["1"]
d_custom = suite.publish(
    repos_dir / "custom", "custom", roots=[suite.root()], version=1,
    packages=[(pkg_user_only, "p/useronly-1.0.0.slpkg"), (pkg_shared_user, "p/shared-9.0.0.slpkg")],
)["1"]

etc_dir = scratch / "etc/spam"
etc_dir.mkdir(parents=True, mode=0o755)
catalog_path = etc_dir / "channels.toml"
CATALOG_TEXT = f'''order = ["core", "extra", "community", "dev"]

[core]
url = "{repos_dir / "core"}"
root_sha256 = "{d_core}"
description = "Core base packages"

[extra]
url = "{repos_dir / "extra"}"
root_sha256 = "{d_extra}"
description = "Extra official packages"

[community]
url = "{repos_dir / "community"}"
root_sha256 = "{d_comm}"
description = "Community packages"
warning = "community packages receive less review than core and extra"

[dev]
url = "{repos_dir / "dev"}"
root_sha256 = "{d_dev}"
description = "Development channel"
warning = "dev is a testing channel; packages may be unstable"
'''
catalog_path.write_text(CATALOG_TEXT)
catalog_path.chmod(0o644)


def make_env(home, sys_state, channels=catalog_path):
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}
    if channels is not None:
        e["SPAM_TEST_CHANNELS"] = str(channels)
    if sys_state is not None:
        e["SPAM_TEST_SYSTEM_STATE"] = str(sys_state)
    return e


def test_channels_priority_and_lifecycle():
    """Issue #28: repo enable/disable, fixed priority order, warnings, retained state."""
    home = scratch / "home-ch"
    home.mkdir(mode=0o700)
    empty_sys = scratch / "sys-empty"  # does not exist
    env = make_env(home, empty_sys)

    # Before enabling anything, repo list shows all four catalog channels disabled.
    listed = value(["--user", "repo", "list"], env=env)
    assert [(r["name"], r["status"], r["inherited"]) for r in listed] == [
        ("core", "disabled", False),
        ("extra", "disabled", False),
        ("community", "disabled", False),
        ("dev", "disabled", False),
    ], listed
    human = run(["--user", "repo", "list"], env=env).stdout.decode()
    assert "disabled" in human and "spam repo enable extra" in human, human

    # Completion offers all four disabled channels for `repo enable`.
    comp = run(["completion", "--user", "repo", "enable", ""], env=env).stdout.decode().splitlines()
    assert comp == ["community", "core", "dev", "extra"], comp

    # Enable dev FIRST -> emits dev warning.
    en_dev = value(["--user", "repo", "enable", "dev"], env=env)
    assert en_dev["ok"] and en_dev["changed"] and not en_dev["resumed"], en_dev
    assert "testing channel" in (en_dev["channel_warning"] or ""), en_dev
    # Human output also prints the warning.
    home_h = scratch / "home-ch-human"
    home_h.mkdir(mode=0o700)
    out_h = run(["--user", "repo", "enable", "dev"], env=make_env(home_h, empty_sys)).stdout.decode()
    assert "warning: dev is a testing channel" in out_h and "channel enabled:" in out_h, out_h

    # Now enable extra AFTER dev -> extra MUST appear BEFORE dev in priority order!
    en_extra = value(["--user", "repo", "enable", "extra"], env=env)
    assert en_extra["ok"] and en_extra["channel_warning"] is None, en_extra
    listed = value(["--user", "repo", "list"], env=env)
    enabled_names = [r["name"] for r in listed if r["status"] == "ok"]
    assert enabled_names == ["extra", "dev"], listed
    disabled_names = [r["name"] for r in listed if r["status"] == "disabled"]
    assert disabled_names == ["core", "community"], listed

    # Installing `shared` MUST pick extra's 2.0.0, NOT dev's 4.0.0 (fixed priority order).
    inst = value(["--user", "install", "shared"], env=env)
    assert inst["ok"] and inst["changed"], inst
    info = value(["--user", "info", "shared"], env=env)
    assert info["version"] == "2.0.0" and info["repository"] == "extra", info

    # Enable community (emits warning) and core -> order becomes [core, extra, community, dev].
    en_comm = value(["--user", "repo", "enable", "community"], env=env)
    assert "less review" in (en_comm["channel_warning"] or ""), en_comm
    en_core = value(["--user", "repo", "enable", "core"], env=env)
    assert en_core["channel_warning"] is None, en_core
    listed = value(["--user", "repo", "list"], env=env)
    assert [r["name"] for r in listed] == ["core", "extra", "community", "dev"], listed
    assert all(r["status"] == "ok" for r in listed), listed

    # Already enabled -> exists error.
    e = error(["--user", "repo", "enable", "extra"], env=env)
    assert e["code"] == "exists" and "already enabled" in e["message"], e

    # Unknown channel -> not-found listing available channels.
    e = error(["--user", "repo", "enable", "bogus"], env=env)
    assert e["code"] == "not-found" and "core, extra, community, dev" in e["message"], e

    # Disable dev -> retains trusted state; re-enabling resumes from retained state!
    dis = value(["--user", "repo", "disable", "dev"], env=env)
    assert dis["ok"] and dis["changed"] and dis["retained"], dis
    listed = value(["--user", "repo", "list"], env=env)
    assert [(r["name"], r["status"]) for r in listed] == [
        ("core", "ok"), ("extra", "ok"), ("community", "ok"), ("dev", "disabled"),
    ], listed
    comp = run(["completion", "--user", "repo", "enable", ""], env=env).stdout.decode().splitlines()
    assert comp == ["dev"], comp
    en_dev2 = value(["--user", "repo", "enable", "dev"], env=env)
    assert en_dev2["ok"] and en_dev2["resumed"], en_dev2

    # Disabling a non-catalog repo refuses and points to `repo remove`.
    value(["--user", "repo", "add", "custom", str(repos_dir / "custom"), "--root-sha256", d_custom], env=env)
    e = error(["--user", "repo", "disable", "custom"], env=env)
    assert e["code"] == "not-found" and "spam repo remove custom" in e["message"], e

    # Disable twice -> not-found.
    value(["--user", "repo", "disable", "dev"], env=env)
    e = error(["--user", "repo", "disable", "dev"], env=env)
    assert e["code"] == "not-found" and "not enabled" in e["message"], e

    # --root ignores channels.toml completely (real `spam` binary too).
    isolated = scratch / "isolated-root"
    e = error(["--root", str(isolated), "repo", "enable", "core"], env=env, executable=cli)
    assert e["code"] == "not-found" and "--root" in e["message"], e
    e = error(["--root", str(isolated), "repo", "disable", "core"], env=env, executable=cli)
    assert e["code"] == "not-found" and "--root" in e["message"], e
    assert value(["--root", str(isolated), "repo", "list"], env=env, executable=cli) == []


def test_channels_security():
    """Refuse untrusted/malformed channels.toml files."""
    home = scratch / "home-sec"
    home.mkdir(mode=0o700)
    sec_dir = scratch / "sec-etc"
    sec_dir.mkdir(mode=0o755)
    empty_sys = scratch / "sys-empty"

    # Symlink refused.
    link = sec_dir / "link.toml"
    link.symlink_to(catalog_path)
    e = error(["--user", "repo", "list"], env=make_env(home, empty_sys, link))
    assert e["code"] == "invalid" and "symbolic link" in e["message"], e

    # World-writable file refused.
    ww = sec_dir / "ww.toml"
    ww.write_text(CATALOG_TEXT)
    ww.chmod(0o666)
    e = error(["--user", "repo", "enable", "core"], env=make_env(home, empty_sys, ww))
    assert e["code"] == "invalid" and "not writable by group or others" in e["message"], e

    # Hard-linked file refused.
    hl1 = sec_dir / "hl1.toml"
    hl2 = sec_dir / "hl2.toml"
    hl1.write_text(CATALOG_TEXT)
    hl1.chmod(0o644)
    os.link(hl1, hl2)
    e = error(["--user", "repo", "list"], env=make_env(home, empty_sys, hl1))
    assert e["code"] == "invalid" and "hard link" in e["message"], e

    # Malformed TOML refused with line number.
    bad = sec_dir / "bad.toml"
    bad.write_text("order = ['core']\n[core]\nurl = '/srv/x'\nroot_sha256 = 'bad'\n")
    bad.chmod(0o644)
    e = error(["--user", "repo", "list"], env=make_env(home, empty_sys, bad))
    assert e["code"] == "invalid" and ":4:" in e["message"], e


def test_user_inherits_system_repos():
    """Issue #11: user scope sees system repositories read-only after its own."""
    sys_state = scratch / "sys-state"
    # Populate the simulated system scope with `core`.
    value(
        [*SYS_SCOPE, "--root", str(sys_state), "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch)},
    )
    sys_before = snapshot(sys_state)

    # Brand-new user with NO ~/.local/share/spam directory at all!
    home = scratch / "home-user"
    home.mkdir(mode=0o700)
    env = make_env(home, sys_state)

    # 1. `repo list` shows inherited `core` plus disabled catalog channels (`extra`, `community`, `dev`).
    listed = value(["--user", "repo", "list"], env=env)
    assert [(r["name"], r["status"], r["inherited"]) for r in listed] == [
        ("core", "ok", True),
        ("extra", "disabled", False),
        ("community", "disabled", False),
        ("dev", "disabled", False),
    ], listed
    human = run(["--user", "repo", "list"], env=env).stdout.decode()
    assert "(from system)" in human, human

    # 2. `search` and `info` find packages in inherited `core`.
    found = value(["--user", "search", "coreonly"], env=env)
    assert len(found["results"]) == 1 and found["results"][0]["repository"] == "core", found
    info = value(["--user", "info", "coreonly"], env=env)
    assert info["version"] == "1.0.0" and info["repository"] == "core" and not info["installed"], info

    # 3. `install` works for a brand-new user (no ~/.local/share/spam yet!), installing into user scope.
    inst = value(["--user", "install", "coreonly"], env=env)
    assert inst["ok"] and inst["changed"] and inst["scope"] == "user", inst
    assert (home / ".local/bin/coreonly").is_symlink()
    assert snapshot(sys_state) == sys_before, "user install modified system state!"

    # 4. Mutating an inherited system repo is refused with a clear permission error.
    for cmd in (
        ["--user", "update", "core"],
        ["--user", "repo", "update", "core"],
        ["--user", "repo", "remove", "core"],
        ["--user", "repo", "remove", "--forget", "core"],
        ["--user", "repo", "disable", "core"],
        ["--user", "repo", "set-mirrors", "core"],
    ):
        e = error(cmd, env=env)
        assert e["code"] == "permission" and "inherited from the system scope" in e["message"], (cmd, e)

    # `spam update` (no args) with no own repos succeeds with a clear message and touches nothing.
    up_text = run(["--user", "update"], env=env).stdout.decode()
    assert "inherited system repositories (core) are read-only" in up_text, up_text
    assert snapshot(sys_state) == sys_before

    # 5. `spam import` works for a second brand-new user inheriting system `core`.
    home_imp = scratch / "home-import"
    home_imp.mkdir(mode=0o700)
    exp = scratch / "export.txt"
    exp.write_text("# spam export 1\ncoreonly@1.0.0\n")
    imp = value(["--user", "import", str(exp)], env=make_env(home_imp, sys_state))
    assert imp["ok"] and imp["changed"], imp
    assert (home_imp / ".local/bin/coreonly").is_symlink()

    # 6. User adds own repo `custom` -> checked BEFORE inherited `core`.
    value(["--user", "repo", "add", "custom", str(repos_dir / "custom"), "--root-sha256", d_custom], env=env)
    listed = value(["--user", "repo", "list"], env=env)
    assert [(r["name"], r["inherited"]) for r in listed[:2]] == [("custom", False), ("core", True)], listed
    # `shared` exists in both `custom` (9.0.0) and system `core` (1.0.0) -> user's `custom` wins!
    value(["--user", "install", "shared"], env=env)
    info = value(["--user", "info", "shared"], env=env)
    assert info["version"] == "9.0.0" and info["repository"] == "custom", info

    # 7. User enables `extra` in user scope -> can disable own `extra`, still cannot disable system `core`.
    value(["--user", "repo", "enable", "extra"], env=env)
    value(["--user", "install", "extraonly"], env=env)
    value(["--user", "repo", "disable", "extra"], env=env)
    e = error(["--user", "repo", "disable", "core"], env=env)
    assert e["code"] == "permission", e

    # 8. User adds own repo also named `core` -> shadows system `core` (no duplicate!).
    value(["--user", "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core], env=env)
    listed = value(["--user", "repo", "list"], env=env)
    core_rows = [r for r in listed if r["name"] == "core"]
    assert len(core_rows) == 1 and not core_rows[0]["inherited"], core_rows
    # Removing user's own `core` reveals inherited system `core` again!
    value(["--user", "repo", "remove", "core"], env=env)
    listed = value(["--user", "repo", "list"], env=env)
    core_rows = [r for r in listed if r["name"] == "core"]
    assert len(core_rows) == 1 and core_rows[0]["inherited"], core_rows

    # 9. `outdated` and `upgrade` see updates made by root to the system `core` repository!
    suite.publish(
        repos_dir / "core", "core", version=2,
        packages=[
            (pkg_core_only, "p/coreonly-1.0.0.slpkg"),
            (pkg_core_v2, "p/coreonly-2.0.0.slpkg"),
            (pkg_shared_core, "p/shared-1.0.0.slpkg"),
        ],
    )
    value(
        [*SYS_SCOPE, "--root", str(sys_state), "update"],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch)},
    )
    sys_after_root_update = snapshot(sys_state)
    out = value(["--user", "outdated"], env=env)
    row = next(r for r in out["packages"] if r["name"] == "coreonly")
    assert row["status"] == "outdated" and row["available"] == "2.0.0", row
    up = value(["--user", "upgrade", "coreonly"], env=env)
    assert up["ok"] and up["changed"], up
    assert value(["--user", "info", "coreonly"], env=env)["version"] == "2.0.0"
    assert snapshot(sys_state) == sys_after_root_update

    # 10. `spam check` and `spam doctor` pass for user scope.
    assert value(["--user", "check"], env=env)["ok"]
    assert value(["--user", "doctor"], env=env)["ok"]


def test_mixed_add_enable_and_legacy_normalization():
    """Review regressions (spam#30):
    1. Pre-existing out-of-order official entries ([dev, core] added before channels.toml)
       must normalize on read AND when enabling extra -> [core, extra, dev], installing core 1.0.0.
    2. Recovery flow: add core -> remove core (retained) -> enable dev -> add core (same pin)
       must resume retained trust, normalize to [core, dev], and install core 1.0.0.
    3. Trust identity: a custom repo named 'core' with a DIFFERENT root_sha256 must NOT be
       promoted above official 'dev', and custom repos must preserve relative order.
    """
    empty_sys = scratch / "sys-empty"
    no_cat = scratch / "missing-channels.toml"

    # --- Sequence 1: pre-existing [dev, core] without channels.toml, then enable extra ---
    home1 = scratch / "home-legacy"
    home1.mkdir(mode=0o700)
    env_no_cat = make_env(home1, empty_sys, channels=no_cat)
    env_cat = make_env(home1, empty_sys, channels=catalog_path)
    value(["--user", "repo", "add", "dev", str(repos_dir / "dev"), "--root-sha256", d_dev], env=env_no_cat)
    value(["--user", "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core], env=env_no_cat)
    # Without channels.toml, manual order [dev, core] is kept.
    assert [r["name"] for r in value(["--user", "repo", "list"], env=env_no_cat)] == ["dev", "core"]
    # Once channels.toml is present, reads normalize [dev, core] -> [core, dev] immediately.
    listed = value(["--user", "repo", "list"], env=env_cat)
    assert [r["name"] for r in listed if r["status"] == "ok"] == ["core", "dev"], listed
    assert value(["--user", "info", "shared"], env=env_cat)["repository"] == "core"
    # Enabling extra produces [core, extra, dev] on disk and installs core 1.0.0 (NOT extra 2.0.0).
    value(["--user", "repo", "enable", "extra"], env=env_cat)
    listed = value(["--user", "repo", "list"], env=env_cat)
    assert [r["name"] for r in listed if r["status"] == "ok"] == ["core", "extra", "dev"], listed
    value(["--user", "install", "shared"], env=env_cat)
    info = value(["--user", "info", "shared"], env=env_cat)
    assert info["installed"] and info["version"] == "1.0.0" and info["repository"] == "core", info

    # --- Sequence 2: add core -> remove core (retained) -> enable dev -> add core (same pin) ---
    home2 = scratch / "home-recover"
    home2.mkdir(mode=0o700)
    env2 = make_env(home2, empty_sys, channels=catalog_path)
    value(["--user", "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core], env=env2)
    rem = value(["--user", "repo", "remove", "core"], env=env2)
    assert rem["retained"], rem
    value(["--user", "repo", "enable", "dev"], env=env2)
    restored = value(["--user", "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core], env=env2)
    assert restored["ok"] and restored["resumed"], restored
    listed2 = value(["--user", "repo", "list"], env=env2)
    assert [r["name"] for r in listed2 if r["status"] == "ok"] == ["core", "dev"], listed2
    value(["--user", "install", "shared"], env=env2)
    info2 = value(["--user", "info", "shared"], env=env2)
    assert info2["installed"] and info2["version"] == "1.0.0" and info2["repository"] == "core", info2

    # --- Sequence 3: custom repo reusing name 'core' with different root_sha256 + custom order ---
    pkg_fake_core = suite.archive("shared", "8.0.0")
    # Distinct root signers so its root_sha256 differs from official `core`.
    d_fake_core = suite.publish(
        repos_dir / "fake-core", "core", roots=[suite.root(signers=(1, 2))], version=1,
        packages=[(pkg_fake_core, "p/shared-8.0.0.slpkg")],
    )["1"]
    assert d_fake_core != d_core
    home3 = scratch / "home-custom-trust"
    home3.mkdir(mode=0o700)
    env3 = make_env(home3, empty_sys, channels=catalog_path)
    value(["--user", "repo", "enable", "dev"], env=env3)
    value(["--user", "repo", "add", "core", str(repos_dir / "fake-core"), "--root-sha256", d_fake_core], env=env3)
    listed3 = value(["--user", "repo", "list"], env=env3)
    assert [r["name"] for r in listed3 if r["status"] == "ok"] == ["dev", "core"], listed3
    # Official dev (4.0.0) MUST win over custom fake-core (8.0.0); fake-core was NOT promoted.
    value(["--user", "install", "shared"], env=env3)
    info3 = value(["--user", "info", "shared"], env=env3)
    assert info3["installed"] and info3["version"] == "4.0.0" and info3["repository"] == "dev", info3

    # Trust-identity guard on `repo enable` and `repo disable`: a custom repo
    # named `core` with a different root_sha256 must neither be reported as
    # "already enabled" nor be removed by `repo disable core`.
    state3 = home3 / ".local/share/spam"
    snap3 = snapshot(state3)
    e = error(["--user", "repo", "enable", "core"], env=env3)
    assert e["code"] == "exists" and "different root fingerprint" in e["message"], e
    assert "already enabled" not in e["message"] and "spam repo remove core" in e["message"], e
    e = error(["--user", "repo", "disable", "core"], env=env3)
    assert e["code"] == "invalid" and "different root fingerprint" in e["message"], e
    assert "spam repo remove core" in e["message"], e
    assert snapshot(state3) == snap3, "refused enable/disable mutated user state!"
    rows3 = {r["name"]: r for r in value(["--user", "repo", "list"], env=env3)}
    assert rows3["core"]["url"] == str(repos_dir / "fake-core") and rows3["core"]["root_sha256"] == d_fake_core, rows3

    # Removing the custom repo explicitly allows enabling and disabling official `core`
    # (and re-enabling resumes from its retained trusted state).
    value(["--user", "repo", "remove", "core"], env=env3)
    en_real = value(["--user", "repo", "enable", "core"], env=env3)
    assert en_real["ok"] and en_real["changed"] and not en_real["resumed"], en_real
    dis_real = value(["--user", "repo", "disable", "core"], env=env3)
    assert dis_real["ok"] and dis_real["changed"] and dis_real["retained"], dis_real
    en_real2 = value(["--user", "repo", "enable", "core"], env=env3)
    assert en_real2["ok"] and en_real2["resumed"], en_real2

    # Custom repos keep their relative order around normalized official entries.
    pkg_custom2 = suite.archive("customtwo", "1.0.0")
    d_custom2 = suite.publish(
        repos_dir / "custom2", "custom2", roots=[suite.root()], version=1,
        packages=[(pkg_custom2, "p/customtwo-1.0.0.slpkg")],
    )["1"]
    home4 = scratch / "home-custom-order"
    home4.mkdir(mode=0o700)
    env4_nocat = make_env(home4, empty_sys, channels=no_cat)
    env4_cat = make_env(home4, empty_sys, channels=catalog_path)
    value(["--user", "repo", "add", "custom", str(repos_dir / "custom"), "--root-sha256", d_custom], env=env4_nocat)
    value(["--user", "repo", "add", "dev", str(repos_dir / "dev"), "--root-sha256", d_dev], env=env4_nocat)
    value(["--user", "repo", "add", "custom2", str(repos_dir / "custom2"), "--root-sha256", d_custom2], env=env4_nocat)
    value(["--user", "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core], env=env4_nocat)
    value(["--user", "repo", "enable", "extra"], env=env4_cat)
    listed4 = value(["--user", "repo", "list"], env=env4_cat)
    assert [r["name"] for r in listed4 if r["status"] == "ok"] == [
        "custom", "core", "extra", "custom2", "dev"
    ], listed4

    # Explicit --root isolation: never normalizes or reads channels.toml.
    iso = scratch / "isolated-order"
    value(["--root", str(iso), "repo", "add", "dev", str(repos_dir / "dev"), "--root-sha256", d_dev], env=env_cat, executable=cli)
    value(["--root", str(iso), "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core], env=env_cat, executable=cli)
    assert [r["name"] for r in value(["--root", str(iso), "repo", "list"], env=env_cat, executable=cli)] == ["dev", "core"]


def test_inherited_system_repo_unavailable_messages():
    """Review regression (spam#30): when an inherited system repository is
    expired or damaged, install/info/outdated/upgrade/repo list must tell the
    user it is inherited from the system scope and root must run
    `spam --system update` (or repair it in the system scope), never `(run spam update)`."""
    sys_exp = scratch / "sys-exp"
    repo_exp = repos_dir / "core-exp"
    now = int(time.time())
    d_exp = suite.publish(
        repo_exp, "core", roots=[suite.root()], version=1,
        issued=now - 10,
        expires=[now + 2, now + 86400, now + 86400 * 30],
        packages=[
            (pkg_core_only, "p/coreonly-1.0.0.slpkg"),
            (pkg_shared_core, "p/shared-1.0.0.slpkg"),
        ],
    )["1"]
    sys_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch)}
    value([*SYS_SCOPE, "--root", str(sys_exp), "repo", "add", "core", str(repo_exp), "--root-sha256", d_exp], env=sys_env)

    home = scratch / "home-exp"
    home.mkdir(mode=0o700)
    env = make_env(home, sys_exp, channels=scratch / "missing-channels.toml")
    # Install coreonly while the system repo's timestamp is still valid (leave shared uninstalled).
    value(["--user", "install", "coreonly"], env=env)

    # Wait until the timestamp expires.
    time.sleep(3)

    # 1. `install` blocked by expired inherited system repo.
    e_inst = error(["--user", "install", "shared"], env=env)
    assert e_inst["code"] == "unavailable", e_inst
    assert "inherited from the system scope" in e_inst["message"], e_inst
    assert "root must run spam --system update" in e_inst["message"], e_inst
    assert "(run spam update)" not in e_inst["message"], e_inst

    # 2. `info` of an uninstalled package blocked by expired inherited system repo.
    e_info = error(["--user", "info", "shared"], env=env)
    assert e_info["code"] == "unavailable", e_info
    assert "inherited from the system scope" in e_info["message"], e_info
    assert "root must run spam --system update" in e_info["message"], e_info
    assert "(run spam update)" not in e_info["message"], e_info

    # 3. `outdated` (JSON and human output).
    out_j = value(["--user", "outdated"], env=env)
    row = next(r for r in out_j["packages"] if r["name"] == "coreonly")
    assert row["status"] == "unavailable", row
    assert "inherited from the system scope" in row["message"] and "root must run spam --system update" in row["message"], row
    assert "(run spam update)" not in row["message"], row
    out_h = run(["--user", "outdated"], env=env).stdout.decode()
    assert "(from system)" in out_h and "root must run spam --system update" in out_h, out_h
    assert "(run spam update)" not in out_h, out_h

    # 4. `upgrade` blocked by expired inherited system repo.
    e_up = error(["--user", "upgrade"], env=env)
    assert e_up["code"] == "unavailable", e_up
    assert "inherited from the system scope" in e_up["message"], e_up
    assert "root must run spam --system update" in e_up["message"], e_up
    assert "(run spam update)" not in e_up["message"], e_up

    # 5. Damaged inherited system repo state file -> root must repair in system scope.
    state_files = list((sys_exp / "repositories").glob("s-*.json"))
    assert len(state_files) == 1, state_files
    state_files[0].write_text("{corrupt")
    rl_h = run(["--user", "repo", "list"], env=env).stdout.decode()
    assert "system repository core" in rl_h and "root must remove and add it again in the system scope" in rl_h, rl_h
    out_dmg_h = run(["--user", "outdated"], env=env).stdout.decode()
    assert "(from system)" in out_dmg_h and "root must repair it in the system scope" in out_dmg_h, out_dmg_h


def test_check_resilience_and_system_path_errors():
    """Review regression (spam#30): `spam check` (and `info` of installed packages)
    must not fail because of broken channels.toml, damaged system list.json, or
    an unreadable system state directory; and commands that do inspect an
    unreadable system state directory must name its path."""
    sys_res = scratch / "sys-res"
    sys_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(scratch)}
    value(
        [*SYS_SCOPE, "--root", str(sys_res), "repo", "add", "core", str(repos_dir / "core"), "--root-sha256", d_core],
        env=sys_env,
    )
    home = scratch / "home-res"
    home.mkdir(mode=0o700)
    env_ok = make_env(home, sys_res)
    value(["--user", "install", "coreonly"], env=env_ok)

    # (a) Broken channels.toml (unknown key) -> check and installed info still succeed.
    bad_cat = scratch / "bad-check-channels.toml"
    bad_cat.write_text("bogus = 1\n")
    bad_cat.chmod(0o644)
    env_bad_cat = make_env(home, sys_res, channels=bad_cat)
    assert value(["--user", "check"], env=env_bad_cat)["ok"]
    assert value(["--user", "info", "coreonly"], env=env_bad_cat)["installed"]

    # (b) Damaged system list.json -> check and installed info still succeed.
    list_path = sys_res / "repositories/list.json"
    saved_list = list_path.read_bytes()
    try:
        list_path.write_text("{damaged")
        assert value(["--user", "check"], env=env_ok)["ok"]
        assert value(["--user", "info", "coreonly"], env=env_ok)["installed"]
    finally:
        list_path.write_bytes(saved_list)

    # (c) Unreadable system state directory (skip permission check when uid 0).
    if os.geteuid() != 0:
        try:
            sys_res.chmod(0o000)
            assert value(["--user", "check"], env=env_ok)["ok"]
            assert value(["--user", "info", "coreonly"], env=env_ok)["installed"]
            e_rl = error(["--user", "repo", "list"], env=env_ok)
            assert e_rl["code"] == "io" and str(sys_res) in e_rl["message"], e_rl
            e_s = error(["--user", "search", "coreonly"], env=env_ok)
            assert e_s["code"] == "io" and str(sys_res) in e_s["message"], e_s
        finally:
            sys_res.chmod(0o755)


def main():
    test_channels_priority_and_lifecycle()
    test_channels_security()
    test_user_inherits_system_repos()
    test_mixed_add_enable_and_legacy_normalization()
    test_inherited_system_repo_unavailable_messages()
    test_check_resilience_and_system_path_errors()
    print(f"spam-channels: PASS ({checks} commands)")


if __name__ == "__main__":
    sys.exit(main())
