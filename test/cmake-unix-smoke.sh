#!/usr/bin/env bash
#
# Smoke test for an httpd installed by the Unix CMake build
# (build/cmake/HttpdUnix.cmake): starts it on unprivileged ports with the
# installed httpd.conf plus mod_ssl, fetches a page over HTTP and HTTPS,
# checks every built module loads, and stops it.
#
# Usage: test/cmake-unix-smoke.sh <install-prefix> [http-port] [https-port]

set -euo pipefail

PREFIX="$1"
PORT="${2:-8080}"
SSLPORT="${3:-8443}"
HTTPD="$PREFIX/bin/httpd"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

"$HTTPD" -V

# A self-signed ECDSA certificate for localhost.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$WORK/server.key" -out "$WORK/server.crt" -days 1 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null

# The installed config, on our ports, with a TLS virtual host.
sed -e "s/^Listen .*/Listen 127.0.0.1:$PORT/" \
    -e "s|^#\(LoadModule ssl_module .*\)|\1|" \
    -e "s|^#\(LoadModule socache_shmcb_module .*\)|\1|" \
    "$PREFIX/conf/httpd.conf" > "$WORK/httpd.conf"
cat >> "$WORK/httpd.conf" <<EOF
ServerName localhost
PidFile "$WORK/httpd.pid"
ErrorLog "$WORK/error_log"
DefaultRuntimeDir "$WORK"
Listen 127.0.0.1:$SSLPORT
SSLSessionCache "shmcb:$WORK/ssl_scache(512000)"
<VirtualHost 127.0.0.1:$SSLPORT>
    SSLEngine on
    SSLCertificateFile "$WORK/server.crt"
    SSLCertificateKeyFile "$WORK/server.key"
</VirtualHost>
EOF
# Run as the invoking user when not root.
if [ "$(id -u)" != 0 ]; then
    sed -i.bak -e '/^User /d' -e '/^Group /d' "$WORK/httpd.conf"
fi

"$HTTPD" -t -f "$WORK/httpd.conf"

# Every module that was built must be listed in httpd.conf and load.
# Modules find each other's symbols at load time, so keep httpd.conf's
# order (providers such as mod_cache and mod_proxy come first).
for so in "$PREFIX"/modules/mod_*.so; do
    grep -q "^#*LoadModule .*/$(basename "$so")\"*\$" "$WORK/httpd.conf" \
        || { echo "FAIL: $(basename "$so") missing from httpd.conf"; exit 1; }
done
sed -e "s|^#\(LoadModule .*\)|\1|" \
    -e "/^LoadModule mpm_worker_module /d" \
    -e "/^LoadModule mpm_prefork_module /d" \
    "$WORK/httpd.conf" > "$WORK/all.conf"
"$HTTPD" -t -f "$WORK/all.conf"
echo "all $(grep -c "^LoadModule" "$WORK/all.conf") modules load"

"$HTTPD" -k start -f "$WORK/httpd.conf"
fail=0
for i in $(seq 50); do
    curl -sf -o /dev/null "http://localhost:$PORT/" && break
    sleep 0.2
done
check() {
    label="$1"; shift
    if "$@"; then echo "PASS: $label"; else echo "FAIL: $label"; fail=1; fi
}
check "HTTP fetch" curl -sf "http://localhost:$PORT/" -o "$WORK/http.html"
check "HTTP body" grep -q "It works" "$WORK/http.html"
check "HTTPS fetch" curl -sf --cacert "$WORK/server.crt" "https://localhost:$SSLPORT/" -o "$WORK/https.html"
check "HTTPS body" grep -q "It works" "$WORK/https.html"
"$HTTPD" -k stop -f "$WORK/httpd.conf"
sleep 1
if [ $fail != 0 ]; then
    cat "$WORK/error_log"
fi
exit $fail
