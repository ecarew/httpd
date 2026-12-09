# AWS-LC support and a Unix CMake build for httpd 2.4: summary of a fork

**Last updated:** 2026-12-08
**Fork:** <https://github.com/ecarew/httpd>, branches based on `2.4.x` at
`076db7ee40` (2.4.71 development)
**Status:** nothing has been proposed upstream yet. This summary is to ask
whether any of it is wanted, and in what form.

## Why the fork exists

It started as a benchmark: the same httpd 2.4 build, same config, with
mod_ssl linked against OpenSSL 3.5 and then against AWS-LC, to see where
TLS time goes and whether the library swap pays. That needed AWS-LC support
in mod_ssl and, for the longer-term work, a CMake build on Unix. Both are
described below, with what has been tested and what has not.

## 1. AWS-LC support in mod_ssl (branch `tls/aws-lc`)

Three source changes, small and guarded by `OPENSSL_IS_AWSLC`, so OpenSSL
and LibreSSL builds compile as before:

| Commit | Change |
|---|---|
| `618efbf402` "Support AWS-LC" | Written by Justin W Smith (Amazon), carried as is; not found among apache/httpd's pull requests. Three fixes: the private-key error check in `ssl_engine_init.c` uses the OpenSSL 3 form (AWS-LC has no function codes); the OpenSSL 1.1.1 workaround that turns on client certificates for proxy connections is skipped; and `ssl_callback_ServerNameIndication` takes `void *` as its last argument. AWS-LC declares the registration function with a typed callback where OpenSSL uses a casting macro, so the `modssl_ctx_t *` form does not compile against AWS-LC |
| `e51c32df4c` "SSLOpenSSLConfCmd Groups/Curves with AWS-LC" | AWS-LC has no `SSL_CONF` API, so mod_ssl drops `SSLOpenSSLConfCmd` and a config that sets the key-exchange groups fails to load. This offers the directive with AWS-LC for the `Groups` and `Curves` commands only, applied with `SSL_CTX_set1_groups_list()`; any other command is a config error |
| `94ae9902f3` (source part) | `support/ab.c` includes `openssl/applink.c` under MSVC; AWS-LC and BoringSSL do not ship it. Skipped for them, as it already is for LibreSSL |

**Known limits with AWS-LC.** AWS-LC has no server-side TLS renegotiation
and no TLS 1.3 post-handshake authentication. Per-directory
`SSLVerifyClient` and `SSLCipherSuite` therefore cannot work; with these
patches they fail closed (access is refused, never granted). The perl
framework tests that need them are left out of the AWS-LC CI job:
`t/ssl/pha.t`, and the renegotiation cases in `t/ssl/require.t`,
`env.t`, `proxy.t`, `basicauth.t`, `fakeauth.t`, `extlookup.t`,
`pr12355.t`, `pr43738.t`, `t/security/CVE-2009-3555.t` and
`CVE-2019-0215.t`.

**Remaining warnings with AWS-LC** (no errors): `const X509 *` passed to
non-const parameters in `ssl_engine_io.c`, and deprecation warnings for
`BIO_set_callback`, `SSL_verify_client_post_handshake`,
`SSL_CTX_set_dh_auto` and `RAND_egd`. Because of them, the AWS-LC CI jobs
build without `--enable-maintainer-mode`, whose `-std=c89 -Werror` AWS-LC's
headers do not build under in any case (they use `//` comments).

**CI on the fork** (GitHub Actions, added to the existing workflows):

- Linux: AWS-LC v5.15.0 built from source; httpd built with
  `--enable-mods-shared=most`; the perl test framework (`t/apache`,
  `t/modules`, `t/http11`, `t/protocol`, `t/filter`, the `t/ssl` and
  `t/security` tests that do not need renegotiation) passes.
- Windows: an AWS-LC job next to the default one; builds and passes.

**Measurements** (the benchmark that started this; macOS on an Apple M3
Pro, client and server on one machine over loopback, so relative figures
only; 5 runs per case). Server CPU per request, AWS-LC against OpenSSL
3.5.9, same httpd binary and config:

| Case | Change with AWS-LC |
|---|---|
| New TLS 1.3 handshake, ECDSA certificate | -32% to -36% |
| New TLS 1.3 handshake, RSA certificate | -21% to -23% |
| Resumed handshake | -29% |
| Keep-alive, small requests | -12% to -16% |
| Large file, per GiB | -11% |

The saving does not grow with concurrency (-36% at 8 connections, -33% at
128), so OpenSSL 3 lock contention does not seem to explain it. Most of it
is in the work around the cryptography (handshake state machine, key
derivation, memory) rather than in the cryptography itself, which is only
about 10% faster.

## 2. CMake build for Linux and macOS (branch `cmake/unix`)

httpd's `CMakeLists.txt` builds on Windows only. On other systems it now
includes `build/cmake/HttpdUnix.cmake` and returns, so the Windows build is
unchanged.

- **Modules come from the existing `config*.m4` files** (`APACHE_MODULE`
  and the `*_objs` variables), read in `build/config-stubs` order, so a new
  upstream module needs no CMake edit. `HTTPD_MODULES` selects
  few/most/all or a list; `HTTPD_MPMS` and `HTTPD_MPM` select the MPMs.
- **`include/ap_config_auto.h` is generated** from check tests, using the
  same macro names as configure. On macOS it matches configure's output.
  `ap_config_layout.h`, `test_char.h`, `modules.c` and `exports.c` are
  generated as the autotools build does.
- **Modules are shared objects loaded at run time,** and `httpd.conf`
  lists them in m4 order, because on Unix a module finds its provider's
  symbols (mod_cache, mod_proxy, mod_dav) at load time, as with autotools.
- **Install** lays out `bin`, `modules`, `include`, `conf` (with a
  generated `httpd.conf`), `htdocs`, `error`, `icons` and `logs` under
  `CMAKE_INSTALL_PREFIX`. Installed binaries keep an RPATH to libraries
  outside the system directories, so a TLS library in its own prefix is
  found at run time.
- **TLS library:** `OPENSSL_ROOT_DIR` selects OpenSSL or AWS-LC; the
  configure output names which one was found.
- **apxs** (`build/cmake/HttpdApxs.cmake`): install puts in place what
  `make install` does for building modules outside the tree. `bin/apxs`
  is generated from `support/apxs.in` unchanged and builds with APR's
  libtool, as with autotools. `build/config_vars.mk` is in its installed
  form, generated from `build/cmake/config_vars.mk.in`, alongside
  `rules.mk`, the other `build/*.mk` files and the helper scripts. The
  public headers include `os.h`, `unixd.h` and the module headers other
  modules use. The installed headers match an autotools install, and
  `config_vars.mk` differs only in variables the in-tree build uses.
- **Tested:** on macOS, 89 modules and 3 MPMs build with no warnings, and
  static-file latency matches the autotools build. `apxs -q`, `-g` and
  `-c -i -a` build, install and enable a module that serves requests.
  The perl test framework, configured with the CMake-installed apxs (which
  builds its test modules), gives these results with OpenSSL 3:
  - `HTTPD_MODULES=most`: 145 files and 5954 tests, all passing.
  - `HTTPD_MODULES=all`: 146 files and 7207 tests. This matches the
    autotools baseline, except that `brotli.t` and `lua.t` skip because
    those modules are not built yet.

  In both runs the `ab` tests are left out, since no `ab` is installed.
- **CI on Linux (Ubuntu) and macOS** configures, builds and installs, then
  runs two scripts:
  - `test/cmake-unix-smoke.sh` checks that every built module loads
    together, then starts httpd and fetches a page over HTTP and HTTPS.
  - `test/cmake-unix-test-framework.sh` builds and loads a module with
    the installed `apxs`, then runs the perl test framework against the
    install. These steps were added on 2026-12-08, and their first CI run
    was still in progress when this was written.
- **Not done yet:** the support programs (`ab`, `htpasswd`, `apachectl`,
  ...); modules with extra dependencies (mod_http2, mod_md, mod_lua,
  mod_brotli, mod_proxy_html, the LDAP modules); BSD; the pytest suites
  against a CMake build.

**With AWS-LC (branch `cmake/aws-lc`,** which is `tls/aws-lc` with
`cmake/unix` merged). CI adds a Linux job that builds AWS-LC v5.15.0
into its own prefix and checks that mod_ssl links it (not the system
OpenSSL, which has the same library names) before the smoke test; it
passes. A macOS job using Homebrew's `aws-lc` is defined, but GitHub has
not yet assigned it a runner (its macOS arm64 runners are short of
capacity), so it has not run in CI. The same steps run by hand on macOS
(Apple silicon, Homebrew `aws-lc` 5.15.0) pass: configure finds AWS-LC,
mod_ssl links Homebrew's AWS-LC libraries, all 90 modules load together,
and the HTTP and HTTPS fetches succeed. The compiler warnings are the ones
listed in section 1. In the AWS-LC jobs the perl framework step runs the
same tests as the autotools AWS-LC job, leaving out the ones that need
renegotiation (section 1). With `HTTPD_MODULES=most` on macOS, a local
run of the whole framework against the CMake AWS-LC build had no
failures outside the tests that need renegotiation and a few known to be
timing-sensitive.

## 3. An observation from CI

The Windows "Default" job fails one pytest test,
`modules/cache/test_003_socache.py::TestCacheSocache::test_cache_003_02_socache_retrieve`
(the second request returns a fresh body instead of the cached one). It
fails the same way on the fork's branches and in apache/httpd's own
Windows run on `076db7ee40`, so it is not caused by these changes.

## 4. Experimental, not proposed

`tls/uniqueptr` builds `modules/ssl/ssl_util_ssl.c` as C++17, using
AWS-LC's `bssl::UniquePtr` for ownership of `X509`, `EVP_PKEY` and the
like. It is an experiment toward modernizing mod_ssl in the fork, needs
AWS-LC or BoringSSL headers, and is listed only so the branches are all
accounted for.

## 5. Questions

1. Is AWS-LC support in mod_ssl of interest, and if so, on `trunk` first
   with a backport proposal for 2.4.x?
2. Is a Unix CMake build of interest alongside autotools, or only once it
   covers the support programs, the remaining modules and the pytest
   suites?
3. Which form do you prefer for proposals: GitHub pull requests against
   apache/httpd, patches on dev@, or Bugzilla?
4. Would AWS-LC jobs in the project's own CI be welcome, given the tests
   it has to leave out?
