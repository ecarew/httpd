#!/usr/bin/env bash
#
# The pytest suites (test/modules/*, test/pytest_suite) against an httpd
# installed by the Unix CMake build (build/cmake/HttpdUnix.cmake), with the
# config.ini and test clients that build generated (HttpdTests.cmake).
# test/runtests.sh does the rest: it needs uv, and pytest's options and
# test paths can follow the build directory.
#
# Usage: test/cmake-unix-pytest.sh <build-dir> [pytest arguments and tests...]
#
# The install prefix is the one the build was configured with.

set -euo pipefail

BUILD="$(cd "$1" && pwd)"
shift
CONFIG="$BUILD/test/config.ini"
if [ ! -f "$CONFIG" ]; then
    echo "cmake-unix-pytest.sh: no $CONFIG; configure with CMake first" >&2
    exit 1
fi
PREFIX="$(sed -n 's/^prefix = //p' "$CONFIG")"
if [ ! -x "$PREFIX/bin/apxs" ]; then
    echo "cmake-unix-pytest.sh: no $PREFIX/bin/apxs; run cmake --install" >&2
    exit 1
fi

# pytest_suite loads the modules that the installed httpd.conf loads, and
# its C test modules expect all of them (mod_test_session calls into
# mod_session), so it gets a copy of that httpd.conf with every built module
# enabled, as the httpd.conf of autotools' check tree (check-conf).  Only
# the event MPM is loaded, and with it mod_cgid and not mod_cgi.  Relative
# paths in it are still resolved against the install prefix.
ALLCONF="$BUILD/test/httpd-all-modules.conf"
drop_cgi=""
if grep -q '^#*LoadModule cgid_module ' "$PREFIX/conf/httpd.conf"; then
    drop_cgi='/^LoadModule cgi_module /d'
fi
sed -e 's|^#\(LoadModule .*\)|\1|' \
    -e '/^LoadModule mpm_worker_module /d' \
    -e '/^LoadModule mpm_prefork_module /d' \
    -e "${drop_cgi:-p;d}" \
    "$PREFIX/conf/httpd.conf" > "$ALLCONF"

here="$(cd "$(dirname "$0")" && pwd)"
PYHTTPD_CONFIG="$CONFIG" exec bash "$here/runtests.sh" \
    --apxs="$PREFIX/bin/apxs" --conf="$ALLCONF" "$@"
