#!/bin/sh
# L0 test for packaging/linux/debian/tunnelkeeper.{postinst,prerm,postrm} (T35). No root, no systemd:
# stub commands (systemctl, systemd-tmpfiles, addgroup, groupadd, getent, deb-systemd-*, rm) log their arguments into a temp dir
# and are put first on PATH, so nothing real is touched. Runs on macOS and Linux with /bin/sh.
# Unit state is modelled in flag files, as deb-systemd-helper keeps it: 'enabled' (enable links, drives
# both 'is-enabled' and 'was-enabled'), 'state' (deb-systemd-helper state file; without it 'was-enabled'
# is true), 'masked', 'active', 'result' (the unit's Result after a stop), 'stop-refused' (a stop does
# nothing, as when policy-rc.d forbids it: the unit stays active). TK_DEB_DIR: scripts to test
# (default packaging/linux/debian); they run from a temp copy whose teardown marker path points into the
# temp dir.
# shellcheck disable=SC2015,SC2016 # "A && ok || fail": ok never fails; stub bodies expand in the stub
set -eu
here=$(cd "$(dirname "$0")" && pwd)
deb=${TK_DEB_DIR:-$here/../packaging/linux/debian}
tmp=$(mktemp -d)
trap '/bin/rm -rf "$tmp"' EXIT
bin=$tmp/bin
log=$tmp/log
st=$tmp/st
marker=$tmp/teardown-incomplete
mkdir -p "$bin" "$tmp/systemd" "$st" "$tmp/deb"
for s in tunnelkeeper.postinst tunnelkeeper.prerm tunnelkeeper.postrm; do
    sed "s|/var/lib/tunnelkeeper/teardown-incomplete|$marker|" "$deb/$s" >"$tmp/deb/$s"
done
fails=0

fail() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }
ok() { echo "ok: $1"; }

stub() { # <name> <body>: logs "<name> <args>", then runs body
    printf '#!/bin/sh\necho "%s $*" >>"%s"\nst=%s\n%s\n' "$1" "$log" "$st" "$2" >"$bin/$1"
    chmod +x "$bin/$1"
}
# Stateful: the group exists once addgroup/groupadd ran.
stub getent '[ -f "$st/group" ]'
stub addgroup ': >"$st/group"'
stub groupadd ': >"$st/group"'
stub systemd-tmpfiles ''
# rm: only paths inside the temp dir are really removed.
stub rm "case \"\$*\" in *\"$tmp\"*) /bin/rm \"\$@\" ;; esac"
units='
start) : >"$st/active" ;;
stop) [ ! -f "$st/stop-refused" ] && [ -f "$st/active" ] && { /bin/rm -f "$st/active"; cat "$st/stop-result" >"$st/result" 2>/dev/null || echo success >"$st/result"; } ;;'
stub deb-systemd-invoke "case \$1 in $units esac"
stub systemctl "a=\$1; [ \"\$a\" = --quiet ] || [ \"\$a\" = --system ] && a=\$2
case \$a in $units
is-enabled) [ -f \"\$st/enabled\" ] && [ ! -f \"\$st/masked\" ] ;;
is-active) [ -f \"\$st/active\" ] ;;
show) cat \"\$st/result\" 2>/dev/null || echo success ;;
enable) : >\"\$st/enabled\" ;;
disable) /bin/rm -f \"\$st/enabled\" ;;
esac"
stub deb-systemd-helper 'a=$1; [ "$a" = --quiet ] && a=$2
case $a in
enable) : >"$st/enabled"; : >"$st/state" ;;
disable) /bin/rm -f "$st/enabled" ;;
update-state) : >"$st/state" ;;
was-enabled) [ ! -f "$st/state" ] || [ -f "$st/enabled" ] ;;
debian-installed) [ -f "$st/state" ] ;;
mask) [ -f "$st/masked" ] || : >"$st/masked" ;;
unmask) /bin/rm -f "$st/masked" ;;
purge) /bin/rm -f "$st/enabled" "$st/state" ;;
esac'

# run <script> <args...>: fresh log, TK_SYSTEMD_DIR = a dir that exists (systemd "running").
run() {
    : >"$log"
    s=$1
    shift
    PATH="$bin:$PATH" TK_SYSTEMD_DIR="${SD:-$tmp/systemd}" sh "$tmp/deb/$s" "$@"
}
count() { grep -c -- "$1" "$log" || true; }
# state <flag>...: exactly these flags set (others cleared); group kept.
state() {
    /bin/rm -f "$st/enabled" "$st/state" "$st/masked" "$st/active" "$st/result" "$st/stop-result" "$st/stop-refused" "$marker"
    for f in "$@"; do : >"$st/$f"; done
}
is() { [ -f "$st/$1" ]; }
started() { grep -Eq '^(deb-systemd-invoke|systemctl) (--quiet )?(start|restart|try-restart) ' "$log"; }
# A full apt remove / install-again cycle as dpkg runs it (reinstall after remove: configure <old version>).
remove_pkg() { run tunnelkeeper.prerm remove 2>/dev/null; run tunnelkeeper.postrm remove; }

for s in tunnelkeeper.postinst tunnelkeeper.prerm tunnelkeeper.postrm; do
    if sh -n "$deb/$s"; then ok "sh -n $s"; else fail "sh -n $s"; fi
    if command -v shellcheck >/dev/null 2>&1; then
        if shellcheck -s sh "$deb/$s"; then ok "shellcheck $s"; else fail "shellcheck $s"; fi
    fi
done

# postinst: group created once, no user added.
state
run tunnelkeeper.postinst configure
[ "$(count '^addgroup --system tunnelkeeper$')" = 1 ] && ok "postinst creates the group" || fail "postinst creates the group"
run tunnelkeeper.postinst configure
[ "$(count '^addgroup')" = 0 ] && ok "postinst second run creates nothing" || fail "postinst second run creates nothing"
grep -Eq 'adduser|usermod|gpasswd|useradd' "$log" && fail "postinst adds a user" || ok "postinst adds no user"

# Fresh install: no state file → enable + start.
state
run tunnelkeeper.postinst configure
is enabled && grep -q '^deb-systemd-helper enable tunnelkeeper.service' "$log" && grep -q '^deb-systemd-invoke start tunnelkeeper.service' "$log" && is active \
    && ok "postinst fresh install enables + starts" || fail "postinst fresh install enables + starts"
# /run/resolvconf (tmpfiles.d) exists before the start: the unit binds it writable only if it exists then.
tmpf=$(grep -nx 'systemd-tmpfiles --create tunnelkeeper.conf' "$log" | cut -d: -f1)
start=$(grep -n '^deb-systemd-invoke start tunnelkeeper.service' "$log" | cut -d: -f1)
[ -n "$tmpf" ] && [ -n "$start" ] && [ "$tmpf" -lt "$start" ] \
    && ok "postinst applies tmpfiles.d/tunnelkeeper.conf before the start" || fail "postinst applies tmpfiles.d/tunnelkeeper.conf before the start"
# Upgrade: prerm upgrade stopped the unit, so try-restart would leave it down.
state enabled state active
run tunnelkeeper.prerm upgrade
run tunnelkeeper.postinst configure 1.0.0
grep -q '^deb-systemd-invoke start tunnelkeeper.service' "$log" && ! grep -q 'try-restart' "$log" && is active \
    && ok "postinst upgrade starts an enabled unit" || fail "postinst upgrade starts an enabled unit"
# Upgrade of a unit the admin disabled: stays disabled and stopped.
state state
run tunnelkeeper.postinst configure 1.0.0
grep -q '^deb-systemd-helper update-state tunnelkeeper.service' "$log" && ! grep -q '^deb-systemd-helper enable' "$log" && ! is enabled \
    && ok "postinst upgrade keeps a disabled unit disabled" || fail "postinst upgrade keeps a disabled unit disabled"
! started && ! is active && ok "postinst upgrade starts no disabled unit" || fail "postinst upgrade starts no disabled unit"
(SD=$tmp/no-systemd; state; run tunnelkeeper.postinst configure)
grep -Eq '^(systemctl|deb-systemd-invoke|systemd-tmpfiles)' "$log" && fail "postinst touches systemd without /run/systemd/system" || ok "postinst skips systemd in a container"
run tunnelkeeper.postinst nonsense 2>/dev/null && fail "postinst accepts an unknown action" || ok "postinst rejects an unknown action"

# M1: apt remove, then install again → enabled + started (remove must not disable).
state enabled state active
remove_pkg
! is active && ok "remove stops the unit" || fail "remove stops the unit"
run tunnelkeeper.postinst configure 1.0.0
is enabled && ! is masked && is active && started \
    && ok "remove → install again: enabled + started" || fail "remove → install again: enabled + started"
# ... unless the admin had disabled it before the remove.
state state active
remove_pkg
run tunnelkeeper.postinst configure 1.0.0
! is enabled && ! started && ! is active \
    && ok "remove → install again: admin-disabled unit stays disabled + stopped" || fail "remove → install again: admin-disabled unit stays disabled + stopped"

# M2: abort-* after prerm stopped the unit → enabled unit started again, disabled one left stopped.
for p in "upgrade abort-upgrade" "remove abort-remove" "deconfigure abort-deconfigure"; do
    pre=${p% *} ab=${p#* }
    state enabled state active
    run tunnelkeeper.prerm "$pre" 2>/dev/null
    run tunnelkeeper.postinst "$ab" 1.0.0
    grep -q '^deb-systemd-helper unmask' "$log" && started && is active && ok "postinst $ab starts an enabled unit" || fail "postinst $ab starts an enabled unit"
    state state active
    run tunnelkeeper.prerm "$pre" 2>/dev/null
    run tunnelkeeper.postinst "$ab" 1.0.0
    ! started && ! is active && ok "postinst $ab starts no disabled unit" || fail "postinst $ab starts no disabled unit"
done

# prerm: stop on remove/upgrade/deconfigure, never disable.
for a in remove upgrade deconfigure; do
    state enabled state active
    run tunnelkeeper.prerm $a
    grep -q '^deb-systemd-invoke stop tunnelkeeper.service' "$log" && ok "prerm $a stops" || fail "prerm $a stops"
    grep -q 'disable' "$log" && fail "prerm $a disables" || ok "prerm $a keeps the unit enabled"
done
(SD=$tmp/no-systemd; state enabled state active; run tunnelkeeper.prerm remove)
grep -q 'invoke' "$log" && fail "prerm stops without systemd" || ok "prerm skips stop in a container"

# m3: a stop whose Result is not success → loud warning + teardown-incomplete marker; purge then keeps
# the state dir; a later clean stop clears the marker.
state enabled state active stop-result
echo exit-code >"$st/stop-result"
run tunnelkeeper.prerm remove 2>"$tmp/err"
[ -f "$marker" ] && ok "prerm: unclean stop writes the marker" || fail "prerm: unclean stop writes the marker"
grep -q 'WARNING: .*did not stop cleanly (unit result: exit-code)' "$tmp/err" && grep -q 'routes or DNS' "$tmp/err" \
    && ok "prerm: unclean stop warns" || fail "prerm: unclean stop warns"
run tunnelkeeper.postrm purge 2>"$tmp/err"
grep -qx 'rm -rf /etc/tunnelkeeper' "$log" && ! grep -q '/var/lib/tunnelkeeper' "$log" \
    && ok "postrm purge with marker keeps /var/lib/tunnelkeeper" || fail "postrm purge with marker keeps /var/lib/tunnelkeeper"
grep -q 'start the Daemon' "$tmp/err" && ok "postrm purge with marker says what to do" || fail "postrm purge with marker says what to do"
: >"$st/active"
/bin/rm -f "$st/stop-result"
run tunnelkeeper.prerm upgrade 2>"$tmp/err"
[ ! -f "$marker" ] && [ ! -s "$tmp/err" ] && ok "prerm: clean stop clears the marker" || fail "prerm: clean stop clears the marker"
: >"$marker"
run tunnelkeeper.prerm remove 2>/dev/null
[ -f "$marker" ] && ok "prerm: no-op stop of a stopped unit keeps the marker" || fail "prerm: no-op stop of a stopped unit keeps the marker"
/bin/rm -f "$marker"
# A stop that never ran (policy-rc.d → deb-systemd-invoke does nothing): unit still active, Result still
# success. Not clean: warn that the Daemon still runs, write the marker.
state enabled state active stop-refused
run tunnelkeeper.prerm remove 2>"$tmp/err"
is active && [ -f "$marker" ] && ok "prerm: refused stop (unit still active) writes the marker" || fail "prerm: refused stop (unit still active) writes the marker"
grep -q 'WARNING: the Daemon is still running' "$tmp/err" && grep -q 'routes and DNS' "$tmp/err" \
    && ok "prerm: refused stop warns the Daemon still runs" || fail "prerm: refused stop warns the Daemon still runs"
# Not active before the stop, last run failed: say so, not "did not stop cleanly".
state enabled state result
echo exit-code >"$st/result"
run tunnelkeeper.prerm remove 2>"$tmp/err"
grep -q 'WARNING: .*last run ended with result exit-code' "$tmp/err" && ! grep -q 'did not stop cleanly' "$tmp/err" \
    && ok "prerm: stopped unit with a failed last run: says 'last run ended with result'" || fail "prerm: stopped unit with a failed last run: says 'last run ended with result'"
/bin/rm -f "$marker"

# postrm: purge removes exactly the Profile store + state dir (rm is a stub); remove deletes nothing.
state
run tunnelkeeper.postrm purge
[ "$(count '^rm ')" = 1 ] && grep -qx 'rm -rf /etc/tunnelkeeper /var/lib/tunnelkeeper' "$log" \
    && ok "postrm purge targets exactly the two dirs" || fail "postrm purge targets exactly the two dirs"
for a in remove upgrade failed-upgrade abort-install abort-upgrade disappear; do
    run tunnelkeeper.postrm $a
    [ "$(count '^rm ')" = 0 ] && ok "postrm $a deletes nothing" || fail "postrm $a deletes nothing"
done
run tunnelkeeper.postrm purge
grep -Eq 'groupdel|delgroup' "$log" && fail "postrm removes the group" || ok "postrm keeps the group"

[ "$fails" = 0 ] && echo "all ok" || { echo "$fails failed" >&2; exit 1; }
