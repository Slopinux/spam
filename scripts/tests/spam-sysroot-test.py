#!/usr/bin/env python3
"""`--sysroot DIR` (spam-001): the system scope of another, mounted system.

spam runs as root in a small root directory of its own, the live system, which
the suite makes under BUILD/test/spam-sysroot and enters with chroot. The targets
are directories in it. Nothing outside BUILD is written. An ordinary user becomes
root in a private user namespace; where that is not allowed the suite is a named
SKIP, and run-test-spam-repo covers the same command in QEMU, with real mounts.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
from runpy import run_path
import shutil
import signal
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
build = Path(os.environ.get("BUILD", root / "build")).resolve()
scratch = build / "test/spam-sysroot"
live = scratch / "live"
ENV = {"HOME": "/home", "PATH": "/bin"}
# What two equal states may differ in: random names and the time of an update.
RANDOM = re.compile(rb'(?<=[gs]-)[0-9a-f]{32}|(?<="checked":)[0-9]+')
commands = 0


def become_root():
    """Root of a new user namespace that maps only this user; None on success."""
    if os.geteuid() == 0:
        return None
    uid, gid = os.getuid(), os.getgid()
    try:
        os.unshare(os.CLONE_NEWUSER)
        Path("/proc/self/setgroups").write_text("deny")
        Path("/proc/self/uid_map").write_text(f"0 {uid} 1")
        Path("/proc/self/gid_map").write_text(f"0 {gid} 1")
    except OSError as e:
        return str(e)
    assert os.geteuid() == 0
    return None


def spam(*args, status=0, inside=None, program="spam", env=None, file_size=None):
    """spam ARGS in the root directory `inside` (the live system). With `file_size` a
    file cannot be longer, so a write fails in the middle as on a full disk."""
    global commands
    commands += 1
    where = inside or live

    def enter():
        os.chroot(where)
        os.chdir("/")
        if file_size is not None:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_size, file_size))
    r = subprocess.run([f"/bin/{program}", *map(str, args)], executable=f"/bin/{program}", preexec_fn=enter,
                       env=dict(ENV, **(env or {})), stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    assert status is None or r.returncode == status, (args, r)
    return r


def value(*args, **kw):
    return json.loads(spam(*args, "--json", **kw).stdout)


def error(*args, status=1, **kw):
    r = spam(*args, "--json", status=status, **kw)
    assert r.stdout == b"", r
    return json.loads(r.stderr)["error"]


def snapshot(path, exact=True):
    """Every entry below `path` with its type, mode, owner and content or link
    text; `exact` also has the times and inode, so any rewrite shows."""
    out = {}
    for p in sorted(path.rglob("*")):
        st = p.lstat()
        content = os.readlink(p).encode() if p.is_symlink() else p.read_bytes() if p.is_file() else b""
        name = str(p.relative_to(path))
        entry = [oct(st.st_mode), st.st_uid, st.st_gid]
        if exact:
            entry += [st.st_ino, st.st_mtime_ns, st.st_ctime_ns]
        else:
            entry.append(RANDOM.sub(b"R", name.encode()).decode())
            content = RANDOM.sub(b"R", content)
        out[name] = (*entry, hashlib.sha256(content).hexdigest())
    return out


def shown(path):
    """A path of the suite as the live system has it."""
    return "/" + str(path.relative_to(live))


class Target:
    """A new system's root, empty, at /targets/NAME of the live system."""
    count = 0

    def __init__(self, name=""):
        Target.count += 1
        self.path = live / "targets" / (name or f"t{Target.count}")
        self.path.mkdir(mode=0o755)
        self.at = shown(self.path)
        self.state = self.path / "var/lib/spam"

    def link(self, path):
        return os.readlink(self.state / "profiles/default/current" / path)

    def names(self):
        return {(p["name"], p["version"], p["reason"]) for p in value("--sysroot", self.at, "list")}

    def become_live(self):
        """What a disk image has beside SPAM's state, so spam can run inside."""
        (self.path / "bin").mkdir(exist_ok=True)
        for name in ("spam", "spam-fault"):
            shutil.copy2(build / "bin" / name, self.path / "bin" / name)

    def normal(self):
        """The state's entries; several generations have the same name here."""
        return sorted(snapshot(self.path / "var", exact=False).values())


# The spellings of one request (the issue's acceptance list).
FORMS = [lambda t, *a: ["--sysroot", t.at, "install", *a],
         lambda t, *a: ["install", "--system", "--sysroot", t.at, *a],
         lambda t, *a: ["install", *a, "--sysroot", t.at + "/", "--profile", "default"],
         lambda t, *a: ["bootstrap", t.at, *a]]


class World:
    """The live system's files. Made before the suite becomes root: the programs
    that make them check the directories above BUILD, which are not its own then."""
    def __init__(self):
        c = {"scratch": live, "build": build, "fixture": build / "bin/spam-core-fixture"}
        for d in ("bin", "targets", "home", "etc/spam", "keys"):
            (live / d).mkdir(parents=True, mode=0o755)
        (live / "home").chmod(0o700)
        for name in ("spam", "spam-fault"):
            shutil.copy2(build / "bin" / name, live / "bin" / name)
        key = subprocess.run([c["fixture"], "key"], capture_output=True, timeout=30, check=True).stdout
        self.key = live / "keys/publisher.pub"
        self.key.write_bytes(key)
        c["key"] = self.key
        helpers = run_path(str(root / "scripts/tests/spam-repo-test.py"))
        self.s = helpers["Suite"](c)
        self.greet = self.s.archive("libgreet", path="lib/greet")
        self.one = self.s.archive("hello", dependency="libgreet@>=1.0.0")
        self.two = self.s.archive("hello", "2.0.0", dependency="libgreet@>=1.0.0")
        self.extra = self.s.archive("extra")
        r = subprocess.run([c["fixture"], "build", "wants", "1.0.0", "bin/wants", "", "libgreet", "x86_64", "755",
                            "extra", "", "", "Wants"], input=self.s.payload, capture_output=True, timeout=30, check=True)
        self.wants = live / "repo/wants.slpkg"
        self.wants.write_bytes(r.stdout)
        self.packages = [self.greet, self.one, self.extra, self.wants]
        self.repo = live / "repo/core"
        self.digest = self.publish(self.repo, self.packages, 1, roots=[self.s.root()])["1"]
        self.second = live / "repo/second"
        self.second_digest = self.s.publish(self.second, "second", roots=[self.s.root()], version=1,
                                            packages=[(self.extra, f"p/{self.extra.name}")])["1"]
        # A later release of the same repository, for the installed system.
        self.next = live / "repo/next"
        shutil.copytree(self.repo, self.next)
        newer = self.s.archive("hello", "2.1.0", dependency="libgreet@>=1.0.0")
        # For own_programs: a version of extra without the program bin/extra.
        self.other = self.s.archive("extra", "2.0.0", path="bin/other")
        self.publish(self.next, [*self.packages, self.two, newer, self.other], 2)

    def publish(self, directory, packages, version, roots=()):
        return self.s.publish(directory, "core", roots=roots, packages=[(p, f"p/{p.name}") for p in packages],
                              version=version)

    def add(self, *options, **kw):
        return value(*options, "repo", "add", "core", shown(self.repo), "--root-sha256", self.digest, **kw)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def needs_root():
    """As an ordinary user: every use is refused, before any file is looked at."""
    for args in (["list"], ["install", "x", "--dry-run"], ["install", "x"], ["check"], ["repo", "list"], ["update"]):
        for extra in ([], ["--system"]):
            r = subprocess.run([build / "bin/spam", "--sysroot", "/nowhere", *args, *extra, "--json"], env=ENV,
                               capture_output=True, timeout=30)
            e = json.loads(r.stderr)["error"]
            assert r.returncode == 1 and e["code"] == "permission" and "requires root" in e["message"], r


def same_as_inside(w):
    """Every spelling gives the same answer and the same files, and they are
    those of an install that spam did inside the target."""
    targets = [Target() for _ in FORMS]
    inner = Target()
    inner.become_live()
    pins = live / "keys/base.lock.json"
    pins.write_text(json.dumps({"format": 1, "packages": [
        {"archive": digest(a), "name": n, "version": "1.0.0"} for n, a in (("hello", w.one), ("libgreet", w.greet))]},
        separators=(",", ":")) + "\n")
    shutil.copytree(live / "repo", inner.path / "repo", symlinks=True)
    shutil.copytree(live / "keys", inner.path / "keys")
    for t in targets:
        w.add("--sysroot", t.at)
    w.add(inside=inner.path)
    local = [shown(w.two), "--with", shown(w.greet), "--key", shown(w.key)]
    pinned = ["--locked-from", shown(pins)]
    steps = [(1, ["extra", *pinned]), (0, ["hello", *pinned, "--dry-run"]), (0, ["hello", *pinned]),
             (0, ["hello@1.0.0", "--dry-run"]), (0, ["hello@1.0.0"]), (0, ["hello@1.0.0"]), (0, ["hello@1"]),
             (0, ["--binary", "hello"]), (0, ["wants"]), (0, ["wants", "--with-optional"]), (0, local), (0, local),
             (1, ["absent"]), (1, ["hello@3"]), (1, [shown(w.two), "--key", shown(w.repo / "timestamp.json")]),
             (1, ["hello", *pinned]),
             (2, ["hello", "--user"]), (2, [shown(w.two)]), (2, ["hello", "--key", shown(w.key)]), (2, ["hello", "x"]), (2, [])]

    def answer(t, r):
        text = r.stdout + b"\n" + r.stderr
        return r.returncode, RANDOM.sub(b"R", text.replace(t.at.encode() + b"/var/", b"/var/"))
    for status, step in steps:
        for tail in (["--json"], []):
            got = [answer(t, spam(*form(t, *step, *tail), status=status)) for t, form in zip(targets, FORMS)]
            # Each target has another name, and the JSON names it.
            plain = [(code, text.replace(b',"sysroot":"' + t.at.encode() + b'"', b"").replace(
                b"; system root: " + t.at.encode(), b"")) for t, (code, text) in zip(targets, got)]
            assert all(p == plain[0] for p in plain), (step, plain)
            if status == 0:
                assert all((t.at.encode() in text) for t, (_, text) in zip(targets, got)), (step, got)
            if status != 2:
                assert answer(inner, spam("install", *step, *tail, status=status, inside=inner.path)) == plain[0], step
        states = [t.normal() for t in (*targets, inner)]
        assert all(s == states[0] for s in states), step
    assert targets[0].names() == {("hello", "1.0.0", "explicit"), ("hello", "2.0.0", "explicit"), ("wants", "1.0.0", "explicit"),
                                  ("extra", "1.0.0", "dependency"), ("libgreet", "1.0.0", "dependency")}
    assert targets[0].link("tree/bin/hello") == f"/var/lib/spam/store/{digest(w.two)}/root/bin/hello"
    assert targets[0].link("aliases/hello@1.0.0/bin/hello") == f"/var/lib/spam/store/{digest(w.one)}/root/bin/hello"
    assert targets[0].link("aliases/hello@1") == "hello@1.0.0"
    # No file and no link of the target knows where it was mounted.
    for p in targets[0].state.rglob("*"):
        content = os.readlink(p).encode() if p.is_symlink() else p.read_bytes() if p.is_file() else b""
        assert b"/targets/" not in content, p


def first_boot(w):
    """The filled target as the running system: spam and its programs work there
    without the installing system, and upgrade and rollback change what runs."""
    t = Target()
    w.add("--sysroot", t.at)
    for name in ("extra", "hello@1.0.0"):
        value("--sysroot", t.at, "install", name)
    moved = scratch / "moved"
    t.path.rename(moved)
    t.path = moved
    t.become_live()
    tree = "/var/lib/spam/profiles/default/current/tree/bin/hello"

    def runs(path=tree):
        r = subprocess.run([path], executable=path, preexec_fn=lambda: os.chroot(moved), capture_output=True, timeout=30)
        assert r.returncode == 0 and b"Slopinux" in r.stdout, r
    assert value("check", inside=moved)["ok"] and value("verify", "hello", inside=moved)["ok"]
    runs()
    runs("/var/lib/spam/profiles/default/current/aliases/hello@1.0.0/bin/hello")
    # The medium goes; the same name and fingerprint resume the trusted state.
    value("repo", "remove", "core", inside=moved)
    shutil.copytree(w.next, moved / "repo/core")
    assert w.add(inside=moved)["repository"]["versions"]["targets"] == 2
    value("upgrade", "hello", inside=moved)
    assert value("current", "hello", inside=moved)["version"] == "2.1.0"
    runs()
    value("rollback", inside=moved)
    assert value("current", "hello", inside=moved)["version"] == "1.0.0"
    runs()
    assert value("check", inside=moved)["ok"]


def other_commands(w):
    """The commands beside install, each on the target only."""
    t = Target()
    at = ["--sysroot", t.at]
    # Nothing is created by a query, and nothing of the live system is seen.
    assert value(*at, "list") == [] and value(*at, "repo", "list") == [] and value(*at, "update") == []
    assert value(*at, "check")["sysroot"] == t.at
    assert error(*at, "install", "hello")["code"] == "not-found"
    assert error(*at, "verify", "libgreet")["code"] == "not-found"
    assert error(*at, "lock", "--dry-run")["code"] == "not-found"
    assert list(t.path.iterdir()) == []
    added = w.add(*at)
    assert added["sysroot"] == t.at and added["changed"], added
    assert (t.state / "repositories/list.json").stat().st_mode & 0o777 == 0o644
    assert [r["name"] for r in value(*at, "repo", "list")] == ["core"]
    assert [r["status"] for r in value(*at, "update")] == ["ok"] == [r["status"] for r in value(*at, "repo", "update", "core")]
    wanted = live / "wanted"
    wanted.write_text("# spam export 1\nhello@1.0.0\n")
    assert value(*at, "import", "/wanted", "--dry-run")["sysroot"] == t.at and t.names() == set()
    done = value(*at, "import", "/wanted")
    assert done["imported"] == ["hello@1.0.0"] and done["sysroot"] == t.at, done
    assert t.names() == {("hello", "1.0.0", "explicit"), ("libgreet", "1.0.0", "dependency")}
    assert value(*at, "verify", "hello")["ok"]
    human = spam(*at, "install", "extra").stdout.decode()
    assert f"active files: {t.at}/var/lib/spam/profiles/default/current/tree; system root: {t.at}\n" in human, human
    locked = value(*at, "lock", "--dry-run")
    assert {p["archive"] for p in locked["packages"]} == {digest(w.greet), digest(w.one), digest(w.extra)}
    assert not (t.state / "profiles/default/lock.json").exists()
    gone = value(*at, "repo", "remove", "core")
    assert gone["sysroot"] == t.at and value(*at, "repo", "list") == [] and value(*at, "check")["ok"]
    # A profile the target has, and one it does not have.
    assert error(*at, "install", "extra", "--profile", "work")["code"] == "not-found"
    t.become_live()
    value("profile", "create", "work", inside=t.path)
    w.add(*at)
    assert value(*at, "install", "extra", "--profile", "work")["profile"] == "work"
    assert value(*at, "check", "--profile", "work")["ok"]
    # A damaged package of the target is found.
    victim = t.state / "store" / digest(w.extra) / "root/bin/extra"
    victim.write_bytes(victim.read_bytes()[:-1] + b"x")
    for command in (["check"], ["verify", "extra"]):
        e = error(*at, *command)
        assert e["code"] == "modified", e


def completion(w):
    """Both spellings offer the profiles of the target, never the live system's."""
    t = Target()
    w.add("--sysroot", t.at)
    value("--sysroot", t.at, "install", "extra")
    t.become_live()
    value("profile", "create", "targetonly", inside=t.path)

    def offered(*words):
        r = spam("completion", *words, "")
        assert r.stderr == b"", (words, r)
        return r.stdout.decode().split()
    assert offered("install", "--profile") == ["default", "liveonly"]
    for place, want in [(t.at, ["default", "targetonly"]), ("/absent", []), ("relative", []), ("/", []), ("/targets/../targets", [])]:
        for words in (["--sysroot", place, "install"], ["bootstrap", place], ["bootstrap", place, "extra"]):
            assert offered(*words, "--profile") == want, (words, want)
    for words in (["bootstrap"], ["--sysroot", t.at, "bootstrap"], ["bootstrap", t.at, "--sysroot", t.at],
                  ["bootstrap", t.at, "--root", "/var/lib/spam"], ["bootstrap", t.at, "--user"]):
        assert offered(*words, "--profile") == [], words


def lock_and_configuration(w):
    """The target has its own lock, and the live system's configuration file is
    not used for it (with --root neither)."""
    t = Target()
    w.add("--sysroot", t.at)
    with open(live / "var/lib/spam/.lock", "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert error("list")["code"] == "busy"
        value("--sysroot", t.at, "install", "extra")
    with open(t.state / ".lock", "r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        assert error("--sysroot", t.at, "install", "hello@1")["code"] == "busy"
        value("list")
    broken = live / "etc/spam/config.toml"
    broken.write_text("nonsense")
    try:
        assert "configuration file" in error("update")["message"]
        value("--sysroot", t.at, "update")
    finally:
        broken.unlink()


def repair(w):
    """spam-007: a system that has lost its packages gets them back from outside, and
    --root, which would write links to the place where it is mounted, refuses it."""
    t = Target()
    at = ["--sysroot", t.at]
    w.add(*at)
    for name in ("extra", "hello@1.0.0"):
        value(*at, "install", name)
    t.become_live()
    good = value(*at, "history")
    assert [r["packages"] for r in good] == [3, 1] and value(*at, "transaction", "list") == good, good
    packages = t.names()
    for name in ("extra", "hello"):
        value("mark-dependency", name, inside=t.path)
    value("autoremove", inside=t.path)
    assert t.names() == set() and not (t.state / "profiles/default/current/tree/bin").exists()
    # The same state directory by its path in this system: every change is refused.
    root = ["--root", shown(t.state)]
    value("profile", "create", "other", inside=t.path)
    local = ["install", shown(w.extra), "--key", shown(w.key)]
    # What an interrupted operation leaves, which the next change removes: not from here.
    pending, unfinished = t.state / "profiles/default/current.next", t.state / f"repositories/s-{'0' * 32}.json"
    os.symlink(os.readlink(t.state / "profiles/default/current"), pending)
    unfinished.touch(0o600)
    before = snapshot(t.state)
    other = ["--profile", "other"]
    for command in (["rollback"], ["rollback", "--dry-run"], ["check"], [*other, "check"], local, [*local, *other],
                    [*local, *other, "--dry-run"], ["install", "extra", *other], ["autoremove"], ["clean", "--yes"],
                    [*other, "clean", "--yes"], ["cache", "clean", "--yes"], ["profile", "create", "unused"],
                    ["profile", "create", "unused", "--dry-run"], ["profile", "remove", "other", "--yes"],
                    ["update"], ["upgrade"], [*other, "upgrade"], ["lock"], ["unlock"], [*other, "unlock"],
                    ["repo", "remove", "core"], ["repo", "add", "second", shown(w.second), "--root-sha256", w.second_digest]):
        e = error(*root, *command)
        assert e["code"] == "other-place" and f"use --sysroot {t.at} instead of --root" in e["message"], (command, e)
        assert snapshot(t.state) == before, command
    for command in (["doctor"], ["doctor", "--fix", "--yes"]):
        found = json.loads(spam(*root, *command, "--json", status=1).stdout)["problems"]
        assert [f["code"] for f in found] == ["other-place"], found
        assert snapshot(t.state) == before, command
    assert value(*root, "list") == [] and value(*root, *other, "list") == []
    # The right way removes both.
    assert value(*at, "check")["ok"] and not pending.is_symlink() and not unfinished.exists()
    # With --sysroot it works, and the system runs its programs again.
    dry = value(*at, "rollback", good[0]["generation"], "--dry-run")
    assert dry["would_change"] and not dry["changed"] and t.names() == set()
    done = value(*at, "rollback", good[0]["generation"])
    assert done["changed"] and done["sysroot"] == t.at and t.names() == packages, done
    assert t.link("tree/bin/hello") == f"/var/lib/spam/store/{digest(w.one)}/root/bin/hello"
    assert value(*at, "check")["ok"] and value("check", inside=t.path)["ok"]
    program = "/var/lib/spam/profiles/default/current/tree/bin/hello"
    r = subprocess.run([program], executable=program, preexec_fn=lambda: os.chroot(t.path), capture_output=True, timeout=30)
    assert r.returncode == 0 and b"Slopinux" in r.stdout, r
    # Also when packages are there, and for a state directory that somebody moved.
    for command in (["remove", "extra"], ["rollback"], ["check"]):
        assert error(*root, *command)["code"] == "other-place", command
    shutil.copytree(t.state, live / "elsewhere", symlinks=True)
    e = error("--root", "/elsewhere", "remove", "extra")
    assert e["code"] == "other-place" and "they work only at /var/lib/spam" in e["message"], e
    shutil.rmtree(live / "elsewhere")


def full_disk(w):
    """#15: a failed write leaves no file of its own, and what an older spam left of one goes."""
    t = Target()
    t.become_live()
    shutil.copytree(live / "repo", t.path / "repo", symlinks=True)
    here = {"inside": t.path}
    add = ["repo", "add", "core", shown(w.repo), "--root-sha256", w.digest]
    directory = t.state / "repositories"
    for size in (0, 100, 400):
        assert error(*add, file_size=size, **here)["code"] == "io", size
        assert list(directory.iterdir()) == [], (size, list(directory.iterdir()))
        assert value("check", **here)["removed"] == [] and value("doctor", **here)["ok"]
    w.add(**here)
    named, = directory.glob("s-*.json")
    left = directory / f"s-{'0' * 32}.json"

    def leave():
        left.write_bytes(b"")
        left.chmod(0o600)
    leave()
    problem, = json.loads(spam("doctor", "--json", status=1, **here).stdout)["problems"]
    assert problem["code"] == "interrupted" and left.name in problem["message"] and problem["fix"], problem
    assert value("doctor", "--fix", "--yes", **here)["problems"][0]["fixed"] and not left.exists()
    leave()
    assert value("check", **here)["removed"] == [f"repositories/{left.name}"] and not left.exists()
    leave()
    value("update", **here)
    assert not left.exists() and sorted(p.name for p in directory.iterdir())[0] == "list.json"
    # Any other mode, and a file that the list names, is not such a leftover.
    leave()
    left.chmod(0o640)
    e = error("check", **here)
    assert e["code"] == "modified" and "unexpected owner, mode or type" in e["message"], e
    answer = json.loads(spam("doctor", "--fix", "--yes", "--json", status=1, **here).stdout)["problems"][0]
    assert left.exists() and "spam does not change" not in answer["remedy"], answer
    value("install", "extra", **here)  # which is why doctor must not say that
    left.unlink()
    named, = directory.glob("s-*.json")
    named.chmod(0o600)
    assert error("check", **here)["code"] == "invalid" and named.exists()
    named.chmod(0o644)
    assert value("check", **here)["ok"]


def own_programs(w):
    """spam-009: what the links of a system lead to stays, whatever the packages are called. No change takes it
    away, except with --allow-remove-system, and rollback warns. The same with --sysroot."""
    t = Target()
    t.become_live()
    shutil.copytree(live / "repo", t.path / "repo", symlinks=True)
    shutil.copytree(live / "keys", t.path / "keys")
    here = {"inside": t.path}
    at = ["--sysroot", t.at]
    value("repo", "add", "core", shown(w.next), "--root-sha256", w.digest, **here)
    for name in ("hello@2.1.0", "extra@1.0.0"):
        value("install", name, **here)
    tree = "/var/lib/spam/profiles/default/current/tree"
    (t.path / "libexec").mkdir()
    for path, program in [("init", "bin/extra"), ("libexec/greet", "lib/greet"), ("bin/hello", "bin/hello"),
                          ("bin/gone", "bin/gone"), ("bin/directory", "bin")]:
        (t.path / path).symlink_to(f"{tree}/{program}")
    (t.path / "bin/again").symlink_to("hello")

    def state():
        return {k: v for k, v in snapshot(t.path).items() if k != "var/lib/spam/.lock"}

    def refused(*args, text="the running system", **kw):
        before = state()
        for tail in ([], ["--dry-run"]):
            e = error(*args, *tail, **({} if args[0] == "--sysroot" else here), **kw)
            assert e["code"] == "confirm" and "--allow-remove-system" in e["message"], (args, e)
            assert e["message"].startswith(f"{text} needs programs that this change takes away: bin/extra of extra@1.0.0; "), e
        assert state() == before, args
    archive = [shown(w.other), "--key", shown(w.key)]
    refused("install", "extra@2.0.0")
    refused("install", *archive)
    refused("upgrade")
    refused("upgrade", "extra")
    refused(*at, "install", *archive, text=f"the system at {t.at}")
    # Another version of a program may take its place, and what was missing before does not count.
    value("install", "hello@1.0.0", **here)
    value("remove", "hello@2.1.0", **here)
    assert value("current", "hello", **here)["version"] == "1.0.0"
    # Deliberately, and back: the other version stays installed, and `use` and `pin` cannot switch to it.
    assert value("install", "extra@2.0.0", "--allow-remove-system", **here)["changed"]
    assert not os.path.lexists(t.path / tree[1:] / "bin/extra")
    value("use", "extra@1.0.0", **here)
    refused("use", "extra@2.0.0")
    refused("pin", "extra@2.0.0")
    value("use", "extra@2.0.0", "--allow-remove-system", **here)
    value("use", "extra@1.0.0", **here)
    # A rollback is also the way out of a bad change, so it only warns, before and after it.
    empty = value("history", **here)[-1]["generation"]
    for where in ([], at):
        kw = {} if where else here
        now = next(row["generation"] for row in value("history", **here) if row["current"])
        name, place = (f"the system at {t.at}", f"--sysroot {t.at} ") if where else ("the running system", "")
        for tail in (["--dry-run"], []):
            warning = value(*where, "rollback", empty, *tail, **kw)["warning"]
            assert warning.startswith(f"{name} needs programs that this state does not have: bin/"), warning
            assert "bin/extra of extra@1.0.0" in warning and f"spam {place}rollback {now} before" in warning, warning
        assert "warning" not in value(*where, "rollback", now, **kw)
    text = spam("rollback", empty, "--dry-run", **here).stdout.decode()
    assert "\nwarning: the running system needs programs" in text, text
    # Not for a user's packages, another profile or a state directory of somebody's own.
    (t.path / "home").mkdir(mode=0o700)
    (t.path / "tmp").mkdir()
    value("profile", "create", "work", **here)
    for place in (["--user"], ["--root", "/tmp/state"], ["--profile", "work"]):
        value("install", shown(w.extra), "--key", shown(w.key), *place, **here)
        assert value("install", *archive, *place, **here)["changed"], place
    # `import` fills only an empty profile, and `build` refuses root: neither can take a program away.
    for command in (["autoremove"], ["rollback"], ["list"], ["import", "/list"],
                    ["build", "/recipe", "--sign-key", "/key", "--install"]):
        assert error(*command, "--allow-remove-system", status=2, **here)["code"] == "usage", command
    # Another system may have a link in the place of /bin. SPAM does not look behind it.
    (t.path / "bin").rename(t.path / "programs")
    (t.path / "bin").symlink_to("programs")
    refused(*at, "install", *archive, text=f"the system at {t.at}")
    refused("install", *archive)
    (t.path / "init").unlink()
    assert value(*at, "install", *archive, "--dry-run")["dry_run"]
    assert value("install", *archive, **here)["changed"]


def refusals(w):
    """Unsafe roots and roots that reach the live system change nothing."""
    good = Target("good")
    w.add("--sysroot", good.at)
    base = live / "unsafe"
    base.mkdir(mode=0o755)

    def made(name, mode=0o755):
        path = base / name
        path.mkdir(mode=0o755)
        path.chmod(mode)
        return path
    cases = [("/missing", "does not exist"), ("/targets/missing/deeper", "does not exist"),
             ("/keys/publisher.pub", "symbolic link or not a directory"),
             ("/var/lib/spam", "running system"), ("/var/lib/spam/store", "running system"),
             ("/var/lib/spam/profiles/default", "running system")]
    (base / "link").symlink_to("/targets/good")
    cases += [("/unsafe/link", "symbolic link"), ("/unsafe/link/var", "symbolic link")]
    # Somebody in the directory's group has the rights of the group, also if all others have more.
    for mode in (0o777, 0o775, 0o757, 0o1777, 0o700, 0o750, 0o711, 0o705, 0o715, 0o745):
        path = made(f"m{mode:o}", mode)
        cases.append((shown(path), "root"))
    # Links in the target that lead into the live system, by its own names.
    for name, place, text in [("var", "var", "/var"), ("lib", "var/lib", "../../../var/lib"),
                              ("state", "var/lib/spam", "/var/lib/spam")]:
        path = made(name) / place
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(text)
        cases.append((f"/unsafe/{name}", "symbolic link"))
    for place in ("var", "var/lib", "var/lib/spam"):
        for mode in (0o700, 0o705, 0o701, 0o710, 0o745):
            path = made(f"{place.replace('/', '-')}-{mode:o}")
            (path / place).mkdir(parents=True, mode=0o755)
            (path / place).chmod(mode)
            cases.append((shown(path), "searchable"))
    before = snapshot(live)
    for path, why in cases:
        for command in (["install", "extra"], ["install", shown(w.extra), "--key", shown(w.key)], ["list"], ["check"],
                        ["repo", "list"], ["repo", "enable", "core"], ["repo", "disable", "core"],
                        ["repo", "add", "core", shown(w.repo), "--root-sha256", w.digest], ["install", "extra", "--dry-run"]):
            e = error("--sysroot", path, *command)
            assert e["code"] == "sysroot" and why in e["message"], (path, command, e)
    assert snapshot(live) == before
    # Parts of a target's state that lead into the live one.
    value("--sysroot", good.at, "install", "extra")
    home = good.state / "profiles/default"
    generation = os.readlink(home / "current")
    active = os.readlink(live / "var/lib/spam/profiles/default/current")
    for path, text in [(good.state / "store", "/var/lib/spam/store"), (good.state / "profiles", "/var/lib/spam/profiles"),
                       (good.state / "cache", "/var/lib/spam/cache"), (home / "current", f"/var/lib/spam/profiles/default/{active}"),
                       (home / generation, f"/var/lib/spam/profiles/default/{active}"),
                       (home / generation / "tree", f"/var/lib/spam/profiles/default/{active}/tree"),
                       (home / generation / "tree/bin", "/bin"), (home / generation / "database.json", "/keys/publisher.pub")]:
        aside = path.with_name(path.name + ".aside")
        path.rename(aside)
        path.symlink_to(text)
        before = snapshot(live)
        for command in (["install", "hello@1"], ["check"]):
            e = error("--sysroot", good.at, *command)
            assert e["code"] in ("invalid", "modified", "io"), (path, command, e)
        after = snapshot(live)
        for changed in (before, after):  # a lock may be opened; nothing else is touched
            assert changed
        assert before == after, (path, {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)})
        path.unlink()
        aside.rename(path)
    assert value("--sysroot", good.at, "check")["ok"]


def interrupted(w):
    """An error and a kill at every checkpoint of an install into a clean and a
    filled target: the active generation is the old or the new one, the target
    stays sound and the same command then completes."""
    counts = []
    for filled in (False, True):
        base = Target()
        w.add("--sysroot", base.at)
        if filled:
            value("--sysroot", base.at, "install", "extra")
        old = base.names()
        new = old | {("hello", "1.0.0", "explicit"), ("libgreet", "1.0.0", "dependency")}
        kept = scratch / "kept"
        shutil.rmtree(kept, ignore_errors=True)
        shutil.copytree(base.path, kept, symlinks=True)
        labels = [line.split()[2].decode() for line in spam("--sysroot", base.at, "install", "hello@1", program="spam-fault")
                  .stderr.splitlines() if line.startswith(b"fault-step:")]
        assert labels.count("committed") == 1 and base.names() == new, labels
        commit = labels.index("committed") + 1
        for step in range(1, len(labels) + 1):
            for kill in ("", "1"):
                shutil.rmtree(base.path)
                shutil.copytree(kept, base.path, symlinks=True)
                r = spam("--sysroot", base.at, "install", "hello@1", "--json", program="spam-fault", status=None,
                         env={"SPAM_TEST_STEP": str(step), "SPAM_TEST_KILL": kill})
                assert r.returncode == (-9 if kill else 1) and r.stdout == b"", (step, r)
                assert base.names() == (new if step >= commit else old), (step, labels[step - 1])
                assert value("--sysroot", base.at, "check")["ok"]
                assert value("--sysroot", base.at, "install", "hello@1")["changed"] == (step < commit)
                assert base.names() == new and value("--sysroot", base.at, "check")["ok"]
        counts.append(len(labels))
    return counts


def channels_sysroot(w):
    """`--sysroot DIR repo enable|disable` reads `DIR/etc/spam/channels.toml` or
    falls back to the live system's `/etc/spam/channels.toml`."""
    t = Target()
    at = ["--sysroot", t.at]
    live_cat = live / "etc/spam/channels.toml"
    live_cat.write_text(
        f'order = ["core", "second"]\n\n'
        f'[core]\nurl = "{shown(w.repo)}"\nroot_sha256 = "{w.digest}"\n\n'
        f'[second]\nurl = "{shown(w.second)}"\nroot_sha256 = "{w.second_digest}"\nwarning = "second warning"\n'
    )
    live_cat.chmod(0o644)
    try:
        # Falls back to live `/etc/spam/channels.toml` when target has none yet.
        en2 = value(*at, "repo", "enable", "second")
        assert en2["ok"] and en2["sysroot"] == t.at and en2["channel_warning"] == "second warning", en2
        en1 = value(*at, "repo", "enable", "core")
        assert en1["ok"] and en1["sysroot"] == t.at, en1
        # Fixed priority order: core before second even though second was enabled first.
        assert [r["name"] for r in value(*at, "repo", "list")] == ["core", "second"]
        dis = value(*at, "repo", "disable", "second")
        assert dis["ok"] and dis["sysroot"] == t.at and dis["retained"], dis
        assert [(r["name"], r["status"]) for r in value(*at, "repo", "list")] == [("core", "ok"), ("second", "disabled")]
        assert value(*at, "check")["ok"]
    finally:
        live_cat.unlink()


def main():
    if os.geteuid() != 0:
        needs_root()
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True, mode=0o755)
    w = World()
    why = become_root()
    if why:
        print(f"spam-sysroot: SKIP: root in a user namespace: {why} (run-test-spam-repo covers this in QEMU)")
        return
    # The live system has a repository of its own and one of the packages that
    # the targets need. Neither may be used for them, and nothing there changes.
    w.add()
    value("install", "libgreet")
    value("profile", "create", "liveonly")
    before = snapshot(live / "var")
    same_as_inside(w)
    other_commands(w)
    channels_sysroot(w)
    completion(w)
    lock_and_configuration(w)
    repair(w)
    full_disk(w)
    own_programs(w)
    refusals(w)
    counts = interrupted(w)
    first_boot(w)
    after = snapshot(live / "var")
    assert before == after, {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
    print(f"spam-sysroot: PASS ({commands} commands; checkpoints {counts[0]} and {counts[1]}, each with an error and a kill)")


if __name__ == "__main__":
    sys.exit(main())
