# Boot test of spam: the SDK's test image runs it as root in a booted Slopinux (D-240). It has
# what the package needs of the base system: keys, a repository, and the system scope in
# /var/lib/spam. spam's own images install and build packages.
set -eu
umask 022

fail() {
    echo "boot.sl: $*"
    exit 1
}

contains() {
    case "$2" in
        *"$3"*) ;;
        *) fail "$1 does not say '$3': $2" ;;
    esac
}

mkdir -p /tmp/keys
chmod 700 /tmp/keys
for role in root timestamp snapshot targets; do
    spam key generate /tmp/keys/$role
    set -- "$@" --role-key "$role=/tmp/keys/$role.pub" --signing-key "/tmp/keys/$role" \
        --expires "$role=2099-01-01T00:00:00Z"
done
contains stat "$(stat /tmp/keys/root)" 0600
created="$(spam repo create /tmp/repo --name test "$@" --json)"
digest="${created#*root_sha256\":\"}"
digest="${digest%%\"*}"
[ "${#digest}" = 64 ] || fail "repo create does not give the root's SHA-256: $created"

if spam repo add test /tmp/repo --root-sha256 "${digest#?}0"; then
    fail "a repository with another root was added"
fi
spam repo add test /tmp/repo --root-sha256 "$digest"
contains "repo list" "$(spam repo list)" /tmp/repo
spam update
if spam install nothing 2>/tmp/said; then
    fail "a package that is in no repository was installed"
fi
contains "spam install nothing" "$(cat /tmp/said)" "no package matches nothing: "

# An ordinary user has repositories of their own, and hears that the system has one (#11).
echo 'tester:x:1000:1000::/tmp/tester:/bin/slopsh' >>/etc/passwd
echo 'tester:x:1000:' >>/etc/group
mkdir /tmp/tester
chown 1000:1000 /tmp/tester
cat >/etc/slop/services/available/tester.conf <<'END'
description = spam as an ordinary user
exec = /bin/slopsh
arg = /tmp/tester.sl
type = oneshot
user = tester
group = tester
END
cat >/tmp/tester.sl <<'END'
exec >/tmp/tester/said 2>&1
export HOME=/tmp/tester
id -u
spam repo list
spam search text
spam update
spam --system repo list
HOME=/ spam list || echo "status $?"
echo end
END
slopctl reload
slopctl start tester
said=$(cat /tmp/tester/said)
hint="no repositories configured for your own packages; the system has test: spam --system search TEXT"
[ "$said" = "1000
$hint (add one with spam repo add NAME DIRECTORY --root-sha256 HEX)
$hint
$hint
$(spam repo list)
spam: HOME names no home directory, so there is no place for your own packages; use --system for those of the system, or --root DIR
status 1
end" ] || fail "an ordinary user sees: $said"
spam profile create work
contains "profile list" "$(spam profile list)" work
[ -d /var/lib/spam/profiles ] || fail "root's state is not in /var/lib/spam"
contains check "$(spam check)" PASS

mkdir -p /tmp/tree/payload
if spam package /tmp/tree --sign-key /tmp/keys/targets --output /tmp; then
    fail "spam package ran as root"
fi
