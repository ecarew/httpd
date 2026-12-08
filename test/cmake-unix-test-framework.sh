#!/usr/bin/env bash
#
# apxs and the perl test framework (apache/httpd-tests) against an httpd
# installed by the Unix CMake build (build/cmake/HttpdUnix.cmake).
#
# 1. apxs: queries the installed build variables, generates a module
#    with -g, builds and installs it with -c -i, and checks that httpd
#    loads it.
# 2. The perl framework: configured with the installed apxs, httpd and a
#    copy of the installed httpd.conf with every built module enabled
#    (except the prefork and worker MPMs), then t/TEST.  The framework
#    builds its own test modules (c-modules) with apxs.  The ab tests are
#    left out while the build installs no ab.  Failing tests are run
#    again with -v.
#
# Usage: test/cmake-unix-test-framework.sh <install-prefix> <framework-dir>
#            [t/TEST arguments and tests...]

set -euo pipefail

PREFIX="$(cd "$1" && pwd)"
FRAMEWORK="$(cd "$2" && pwd)"
shift 2
APXS="$PREFIX/bin/apxs"
HTTPD="$PREFIX/bin/httpd"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- apxs -------------------------------------------------------------

for var in PREFIX SBINDIR LIBEXECDIR INCLUDEDIR SYSCONFDIR CC CFLAGS \
           LIBTOOL HTTPD_VERSION; do
    printf '%-14s %s\n' "$var" "$("$APXS" -q "$var")"
done
test "$("$APXS" -q LIBEXECDIR)" = "$PREFIX/modules"
test "$("$APXS" -q INCLUDEDIR)" = "$PREFIX/include"

(cd "$WORK" && "$APXS" -g -n cmakeapxs >/dev/null)
(cd "$WORK/cmakeapxs" && "$APXS" -c -i mod_cmakeapxs.c)
test -f "$PREFIX/modules/mod_cmakeapxs.so"
sed -e "s/^Listen .*/Listen 127.0.0.1:8099/" -e '/^User /d' -e '/^Group /d' \
    "$PREFIX/conf/httpd.conf" > "$WORK/apxs.conf"
cat >> "$WORK/apxs.conf" <<EOF
ServerName localhost
LoadModule cmakeapxs_module modules/mod_cmakeapxs.so
EOF
"$HTTPD" -t -f "$WORK/apxs.conf"
"$HTTPD" -M -f "$WORK/apxs.conf" | grep -q cmakeapxs_module
echo "PASS: apxs -g, -c -i, and httpd loads the module"

# --- perl test framework ---------------------------------------------

# Every built module enabled, by absolute path so that they load from
# this install whatever the framework was configured with before.
CONF="$WORK/httpd-test.conf"
sed -e "s|^#\(LoadModule .*\)|\1|" \
    -e "/^LoadModule mpm_worker_module /d" \
    -e "/^LoadModule mpm_prefork_module /d" \
    -e "s|^\(LoadModule [^ ]* \)modules/|\1$PREFIX/modules/|" \
    "$PREFIX/conf/httpd.conf" > "$CONF"
echo "$(grep -c '^LoadModule' "$CONF") modules enabled"

cd "$FRAMEWORK"
# The CMake build does not build the support programs yet: leave out the
# ab tests (t/SKIP is Apache::Test's list of tests not to run).
if [ ! -x "$PREFIX/bin/ab" ] && ! grep -qx 't/ab/' t/SKIP 2>/dev/null; then
    echo 't/ab/' >> t/SKIP
fi
perl Makefile.PL -apxs "$APXS" -httpd "$HTTPD" -httpd_conf "$CONF"
rv=0
t/TEST "$@" | tee "$WORK/test.log" || rv=$?
if [ "$rv" -ne 0 ]; then
    failers="$(awk '/Failed:/ { print $1 }' "$WORK/test.log" | tr '\n' ' ')"
    if [ -n "$failers" ]; then
        # shellcheck disable=SC2086
        t/TEST -v $failers || true
    fi
    exit "$rv"
fi
