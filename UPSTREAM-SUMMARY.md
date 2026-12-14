# AWS-LC support and a Unix CMake build for httpd 2.4: summary of a fork

**Last Modified:** 2026-12-14
**Expires:** 2027-03-14
**Fork:** <https://github.com/ecarew/httpd>, branches based on `2.4.x`,
last merged at `701c1fa992` (2026-12-08, 2.4.72 development)
**Status:** nothing has been proposed upstream yet. This summary is to ask
whether any of it is wanted, and in what form.

## Why the fork exists

It started as a benchmark: the same httpd 2.4 build, same config, with
mod_ssl linked against OpenSSL 3.5 and then against AWS-LC, to see where
TLS time goes and whether the library swap pays. That needed AWS-LC support
in mod_ssl and, for the longer-term work, a CMake build on Unix. Both are
described below, with what has been tested and what has not.

## 1. AWS-LC support in mod_ssl (branch `tls/aws-lc`)

Six source changes, small and, except `bbf0e052f7`, guarded by
`OPENSSL_IS_AWSLC` or feature macros, so OpenSSL and LibreSSL builds
compile as before:

| Commit | Change |
|---|---|
| `618efbf402` "Support AWS-LC" | Written by Justin W Smith (Amazon), carried as is; not found among apache/httpd's pull requests. Three fixes: the private-key error check in `ssl_engine_init.c` uses the OpenSSL 3 form (AWS-LC has no function codes); the OpenSSL 1.1.1 workaround that turns on client certificates for proxy connections is skipped; and `ssl_callback_ServerNameIndication` takes `void *` as its last argument. AWS-LC declares the registration function with a typed callback where OpenSSL uses a casting macro, so the `modssl_ctx_t *` form does not compile against AWS-LC |
| `e51c32df4c` "SSLOpenSSLConfCmd Groups/Curves with AWS-LC" | AWS-LC has no `SSL_CONF` API, so mod_ssl drops `SSLOpenSSLConfCmd` and a config that sets the key-exchange groups fails to load. This offers the directive with AWS-LC for the `Groups` and `Curves` commands only, applied with `SSL_CTX_set1_groups_list()`; any other command is a config error |
| `94ae9902f3` (source part) | `support/ab.c` includes `openssl/applink.c` under MSVC; AWS-LC and BoringSSL do not ship it. Skipped for them, as it already is for LibreSSL |
| `4e33e70536` "mod_ssl, ab: build without warnings against AWS-LC" | AWS-LC reports `OPENSSL_VERSION_NUMBER` 0x1010107f (1.1.1), so the version checks chose 1.1.1 paths and left seven warnings. The extended BIO callback (`BIO_set_callback_ex`, which AWS-LC has with the OpenSSL 3 meaning of its arguments) is chosen by a feature macro in mod_ssl and `ab`; `cert_time_invalid()` uses `X509_get0_notBefore`/`notAfter`; the stubs `SSL_CTX_set_dh_auto` and `SSL_verify_client_post_handshake` are no longer called (the post-handshake check fails through the same path as before: 403, connection closed). **One behaviour change:** `RAND_egd` is a stub in AWS-LC, so `SSLRandomSeed ... egd:` is now a config error, as with OpenSSL 1.1 and later; before, it was accepted and seeded nothing. Also fixes `ab -v 4` with the extended callback, which printed and dumped the return value (1) as the byte count; that was already wrong with OpenSSL 3 |
| `bbf0e052f7` "mod_ssl: SSL_*_V_REMAIN crashes the child with AWS-LC" | `ASN1_TIME_diff` is given a variable for the seconds instead of NULL, which AWS-LC does not accept; see below. Not guarded: the call is valid with OpenSSL too |
| `b9ee5a2a7e` "mod_ssl: share session ticket keys across children with AWS-LC" | With no `SSLSessionTicketKeyFile`, random ticket keys are set in the parent so every child shares them, as with OpenSSL; see below |

**What AWS-LC leaves out by design.** AWS-LC supports TLS 1.0 to 1.3,
but, like BoringSSL, it does not renegotiate as a server in any version,
and its TLS 1.3 post-handshake authentication functions are no-op stubs
(`SSL_verify_client_post_handshake` always returns 0). httpd needs one or
the other for per-directory `SSLVerifyClient` (a client certificate asked
for only under some paths) and per-directory `SSLCipherSuite`, so with
AWS-LC those settings cannot take effect; with these patches they fail
closed (access is refused, never granted). In practice this affects few
sites: TLS 1.3 removed renegotiation, Chrome does not implement
post-handshake authentication and Firefox has it off by default, and
HTTP/2 forbids renegotiation (RFC 7540, section 9.2.1), so these
configurations already fail for most clients with OpenSSL too. Asking
for the client certificate in the initial handshake, on a host of its
own, works with AWS-LC. The perl framework tests that need
renegotiation or post-handshake authentication are left out of the
AWS-LC CI job:
`t/ssl/pha.t`, and the renegotiation cases in `t/ssl/require.t`,
`env.t`, `proxy.t`, `basicauth.t`, `fakeauth.t`, `extlookup.t`,
`pr12355.t`, `pr43738.t`, `t/security/CVE-2009-3555.t` and
`CVE-2019-0215.t`.

**OCSP stapling is not built with AWS-LC.** mod_ssl defines
`HAVE_OCSP_STAPLING` only if `SSL_CTX_set_tlsext_status_cb` is a macro,
and AWS-LC declares it as a function. So with AWS-LC the stapling code
is compiled out: the `SSLUseStapling` and `SSLStapling*` directives do
not exist (a config using them fails to start), and mod_md's
`MDStapling` has no effect, because mod_ssl installs the hook it uses
only in that code. The fork leaves it this way and treats stapling as
legacy (decided 2026-12-14): the CA/Browser Forum made OCSP optional for
CAs and CRLs mandatory (ballot SC-063, 2023), Let's Encrypt shut its
OCSP service down on 2025-08-06, and AWS-LC's header calls the
server-side status callback a compatibility interface. Checking client
certificates against an OCSP responder (`SSLOCSPEnable`) is separate and
works with AWS-LC, which, unlike BoringSSL, has the OCSP API;
`t/ssl/ocsp.t` passes.

**Session tickets with AWS-LC need keys from the parent.** Without
`SSLSessionTicketKeyFile`, OpenSSL makes the ticket keys when the
`SSL_CTX` is created, in the parent process, so every child can decrypt
every ticket. AWS-LC's default ticket key is not shared: in a local test
with the event MPM, a session resumed whenever the second connection
reached the same child and never when it reached another one (0 of 36),
while with a key file all 38 cross-child resumptions worked. So with
AWS-LC, resumption across a prefork or event server depends on which
child accepts the connection; this showed up as intermittent failures of
`test_011_verify_depth_resumed` in CI. The fork's fix (`tls/aws-lc`
`b9ee5a2a7e`): when no key file is configured, mod_ssl built with
AWS-LC or BoringSSL sets 48 random bytes with
`SSL_CTX_set_tlsext_ticket_keys` at startup. Every child then shares
them, as with OpenSSL. This turns off AWS-LC's 48-hour rotation of its
default key; mod_ssl's keys are not rotated with OpenSSL either. With the
fix, 60 of 60 cross-child resumptions worked.

**`SSL_CLIENT_V_REMAIN` crashes the child with AWS-LC** (found
2026-12-14; an upstream 2.4.x bug). `ssl_var_lookup_ssl_cert_remain()`
calls `ASN1_TIME_diff(&diff, NULL, NULL, tm)`. OpenSSL accepts NULL for
the seconds, but AWS-LC, like BoringSSL, writes them unconditionally,
so the child dies with SIGSEGV. `ssl_hook_Fixup` exports
`SSL_CLIENT_V_REMAIN`, so every request that presents a client
certificate under `SSLOptions +StdEnvVars` crashes its child. CI did
not catch it because the tests that cover the variables (`t/ssl/env.t`,
`varlookup.t`) need renegotiation and are left out of the AWS-LC job.
The fork's fix (`tls/aws-lc` `bbf0e052f7`) passes a variable
for the seconds, which is valid with OpenSSL too.

**Warnings with AWS-LC:** none since `4e33e70536` (checked on macOS with
Homebrew `aws-lc` 5.16.0 and OpenSSL 3.5.10; the perl framework passes
with both). The AWS-LC CI jobs still build without
`--enable-maintainer-mode`, because its `-std=c89` does not compile
AWS-LC's headers (they use `//` comments).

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
- **Modules with extra libraries** (`build/cmake/HttpdModuleDeps.cmake`)
  follow each module's configure check and are skipped, as with
  configure, when the library is missing: mod_http2 and mod_proxy_http2
  (nghttp2, with the same `H2_NG2_*` feature macros), mod_md (jansson,
  libcurl), mod_lua, mod_brotli, mod_xml2enc and mod_proxy_html
  (libxml2), the LDAP modules (APR-util with LDAP), mod_session_crypto
  (APR-util with `apr_crypto`), mod_socache_dc and mod_privileges.
  `HTTPD_MODULES_DISABLE` leaves modules out of a selection.
  As configure does, httpd itself is linked with APR-util's libraries
  from `apu-1-config --avoid-ldap` (`a853bc247e`); only the LDAP modules
  get `--ldap-libs`. Before that fix, with an APR-util built
  `--with-ldap`, httpd linked libldap and through it, on Ubuntu, the
  system OpenSSL, whose symbols then won over AWS-LC's in mod_ssl. ASan
  found this as a double free in `SSL_CTX_free` on `tls/ssl-cxx`.
- **Support programs** (`build/cmake/HttpdSupport.cmake`) build and
  install as `support/Makefile.in` does: `htpasswd`, `htdigest`, `htdbm`,
  `ab` (with the TLS library), `logresolve`, `httxt2dbm`, `htcacheclean`,
  `rotatelogs`, `checkgid`, `fcgistarter`, `suexec` when mod_suexec is
  built, and the scripts `apachectl`, `envvars` and `dbmmanage`. As with
  `make install`, `httpd.conf` and `extra/*.conf` go to `conf/original/`,
  and to `conf/` only where a file is missing.
- **Sanitizers:** `HTTPD_SANITIZE=address|undefined|thread|...` builds
  the server, modules and support programs with `-fsanitize=`, and puts
  the same flags in the installed `config_vars.mk`, so that modules built
  later with apxs (the test frameworks' C modules among them) are
  sanitized too. An ASan or UBSan finding is fatal unless
  `HTTPD_SANITIZE_RECOVER=ON`; TSan has no such compile option (GCC
  refuses it), and whether it stops is set at run time in `TSAN_OPTIONS`.
  Section 3 lists what this found.
- **apxs** (`build/cmake/HttpdApxs.cmake`): install puts in place what
  `make install` does for building modules outside the tree. `bin/apxs`
  is generated from `support/apxs.in` unchanged and builds with APR's
  libtool, as with autotools. `build/config_vars.mk` is in its installed
  form, generated from `build/cmake/config_vars.mk.in`, alongside
  `rules.mk`, the other `build/*.mk` files and the helper scripts. The
  public headers include `os.h`, `unixd.h` and the module headers other
  modules use. The installed headers match an autotools install, and
  `config_vars.mk` differs only in variables the in-tree build uses.
- **The pytest suites** (`test/modules/*` and `test/pytest_suite`) run
  against a CMake install as `make check-all-pytest` runs them against
  the check tree. `build/cmake/HttpdTests.cmake` writes the suites'
  `config.ini` and builds the `h2ws` test client; `test/pyhttpd/env.py`
  takes the client directory from `config.ini` (a new, optional
  `clients_dir`), since `test/clients` has only an autotools Makefile;
  and `test/cmake-unix-pytest.sh` runs `test/runtests.sh`, giving
  `pytest_suite` a copy of the installed `httpd.conf` with every built
  module enabled, as `check-conf` does.
- **Tested:** with `HTTPD_MODULES=all`, 124 modules and 3 MPMs build on
  macOS with no warnings with OpenSSL 3; with `most`, static-file latency
  matched the autotools build. `apxs -q`, `-g` and `-c -i -a` build, install and
  enable a module that serves requests. The perl test framework,
  configured with the CMake-installed apxs (which builds its test
  modules), passes:

  | Build | Files | Tests |
  |---|---|---|
  | Linux CI (Ubuntu), OpenSSL 3; also under UBSan, ASan and TSan | 146 | 7520 |
  | macOS (by hand, Apple silicon), OpenSSL 3, `heartbeat.t` skipped | 145 | 7496 |
  | Linux CI, AWS-LC v5.15.0, the AWS-LC test list | 130 | 7063 |
  | macOS (by hand), Homebrew AWS-LC, the AWS-LC test list | 129 | 7043 |

  The `ab`, `brotli`, `lua` and `proxy_html` tests are included. On macOS
  the pytest suites pass too, apart from failures caused by the machine:
  the session suite (Homebrew's apr-util, section 4) and nine PHP tests
  (a deprecation notice from php-fpm 8.6 in their output).
  `modules/http2` alone has 316 passed and no failures.
- **CI on Linux (Ubuntu) and macOS** configures, builds and installs, then:
  - `test/cmake-unix-smoke.sh` checks that every built module loads
    together, then starts httpd and fetches a page over HTTP and HTTPS.
  - `test/cmake-unix-test-framework.sh` builds and loads a module with
    the installed `apxs`, then runs the perl test framework against the
    install. `t/modules/heartbeat.t` is skipped on GitHub's macOS
    runners, where none of mod_heartbeat's multicast packets arrive; it
    passes on Linux runners and on a Mac.
  - Two Linux jobs repeat this under UBSan and under ASan, the ASan job
    against APR and APR-util 1.7 built with `--enable-pool-debug`, so
    that each pool allocation is a malloc ASan can see. Both pass.
  - A Linux job repeats it under ThreadSanitizer. TSan carries on after
    a report; the job fails if any report remains that
    `test/tsan-suppressions.txt` does not name. That file lists the races
    2.4.x has by design (the time caches in `util_time.c` and
    mod_log_config, `queues_next_expiry`, the scoreboard), the event
    MPM's read of `mpm_state` (a field in a struct every Unix MPM
    shares), and the recycled-pool list, whose `apr_atomic_casptr()` TSan
    cannot see unless APR is built with it; each with its reason. Thread
    leaks at exit are not reported. The job sets `vm.mmap_rnd_bits=28`,
    since TSan's memory layout does not fit the address randomisation of
    the runners' kernels. The races that were bugs are fixed on
    `fix/tsan` (section 3). With them, the job passes with no reports.
  - A Linux job runs the pytest suites in place of the perl framework,
    as linux.yml's "Python pytest test suites" job does. In its first
    runs (2026-12-11), it passed on `cmake/aws-lc` (3380 passed, 677
    skipped), and on `cmake/unix` failed one test that depends on timing,
    `modules/http2/test_600_h2proxy.py::test_h2_600_32[0]`: the test's
    proxied response ended with 200 before the backend's error arrived,
    and the test allows 502 or 503 only. Run again, `cmake/unix` passed
    too (3380 passed).

  GitHub's macOS arm64 runners have been short of capacity, so the macOS
  jobs were often cancelled before starting; the results above for macOS
  are from runs by hand of the same steps.
- **Not done yet:** BSD.

**With AWS-LC (branch `cmake/aws-lc`,** which is `tls/aws-lc` with
`cmake/unix` merged). CI adds a Linux job that builds AWS-LC v5.15.0
into its own prefix and checks that mod_ssl links it (not the system
OpenSSL, which has the same library names) before the smoke test. As
linux.yml's AWS-LC job does (`--disable-md --disable-crypto
--disable-ldap`), it leaves out the modules that would bring the system
OpenSSL into the process next to AWS-LC, whose symbols have the same
names: mod_md (through libcurl), mod_session_crypto (APR-util's OpenSSL
driver) and the LDAP modules; built with them, httpd died at startup.
macOS keeps each library's symbols apart, so the macOS job, using
Homebrew's `aws-lc`, keeps them. In both, the perl framework runs the
same tests as the autotools AWS-LC job, leaving out the ones that need
renegotiation (section 1), and passes (the table above; on macOS by
hand, Homebrew `aws-lc` 5.16.0). With `tls/aws-lc`'s `4e33e70536` merged in, there are no compiler
warnings, and this branch adds an option to keep it that way:
`HTTPD_WERROR=ON` (`7bd00ebce3`) adds `-Werror` for the server, modules
and support programs, but not for the configure checks or for modules
built later with apxs. Both AWS-LC jobs turn it on. Maintainer mode
can't be used for this, because its `-std=c89` does not compile
AWS-LC's headers.

## 3. What the sanitizers found (branches `fix/ubsan` and `fix/tsan`)

**UBSan.** Under UBSan, the perl test framework against the CMake build stopped on
three cases of undefined behaviour in 2.4.x. Trunk has fixed all three,
but two of its fixes were not backported and the third changed the API.
`fix/ubsan` has a 2.4.x fix for each, and `cmake/unix` includes it:

| Commit | Finding and fix |
|---|---|
| `e30693f6c3` | `http_filters.c:270`, `parse_chunk_size()`: a 16-hex-digit chunk size from a client shifts a signed value into overflow, before the overflow check. A cherry-pick of trunk's r1874102 (2020), which allows four bits fewer (32 MiB maximum chunk size on 32-bit). |
| `25285d1ab3` | `mod_access_compat.c:112` and `:135`, `mod_authz_core.c:517`: `AP_METHOD_BIT << 63` shifts into the sign bit of `apr_int64_t`, so UBSan stops httpd at startup on any config with `<Limit>` or `Order`. Trunk introduced the unsigned `ap_method_mask_t` (an API and ABI change); for 2.4.x only `AP_METHOD_BIT` becomes unsigned, so the masks and existing modules are unchanged. |
| `2621b3a9e9` | `mod_proxy_http.c:928`: a backend header with an empty value forms `&value[-1]`. The trailing-whitespace strip is skipped for an empty value; trunk replaced the loop with `ap_cstr_stripws()`, which is not in 2.4.x. |

**ASan,** with APR's pool debugging, found nothing.

**TSan.** Under ThreadSanitizer the perl framework passes, but TSan
reported data races, and on Linux one misuse of a mutex. Most are
designs the code describes (listed in section 2). The rest, none fixed
in trunk, are fixed on `fix/tsan`, which `cmake/unix` includes:

| Commit | Finding and fix |
|---|---|
| `71bbfac946` | **mod_dav_fs, a bug:** `dav_fs_close_lockdb()` calls `apr_pool_cleanup_run()`, which runs the cleanup that releases the lock database's global mutex even when no cleanup was registered. The database is opened lazily, so a request that closes a lock database it never opened (a PUT, in the test framework) unlocks a mutex it does not hold. For a pthread mutex that is undefined behaviour; for a SysV semaphore it raises the count, so two processes can hold the lock at once. Present since the `DAVLockDBType` backport (`61955567cb`, 2026-12-04), and in trunk. The fix runs the cleanup only when the database was opened, and the cleanup clears `opened`, so the database can be opened again. |
| `87de62df6e` | `event.c`: `dying`, `listener_may_exit` and `start_thread_may_exit` are `volatile int`s that one thread sets and others poll. They become `apr_uint32_t` accessed with `apr_atomic_read32/set32`, as `workers_may_exit` already is. |
| `dc267973ed` | `mpm_fdqueue.c`: `queue_info->terminated` is set under `idlers_mutex` but read after it is released, or without it. It becomes an APR atomic; the struct is private to the file. |
| `17433597cb`, `2f0cf4baaa` | `mpm_fdqueue.c`: `queue->terminated` was read after unlocking in `ap_queue_pop_something()`, and before locking in `queue_interrupt()`. Both now read it with the mutex held; the struct in `mpm_fdqueue.h` is unchanged. |
| `58f05cf418` | `h2_workers.c`, `workers_pool_cleanup()`: the debug message at child exit read the worker counts before taking `workers->lock`; it is now logged under the lock. |

The atomics use APR's rather than C11's, because the maintainer-mode
build compiles 2.4.x as C89.

## 4. Observations from CI and testing

**APR's `alloc_size` attribute on `apr_pstrmemdup()`.** GCC's UBSan
(`-fsanitize=object-size`) reported reading the terminating NUL of a
string from `apr_pstrmemdup()` (in `server/util_regex.c`) as out of
bounds. APR declares `apr_pstrmemdup()` and `apr_pmemdup()` with
`__attribute__((alloc_size(3)))`, but `apr_pstrmemdup()` allocates n + 1
bytes. The declaration is the same in APR 1.7, 1.8 and trunk, so this
is an APR bug; the CMake build turns `object-size` off for GCC.

**Homebrew's apr-util and OpenSSL 4.** Homebrew now builds apr-util 1.6.6
against OpenSSL 4, which no longer has the ENGINE API that apr-util's
OpenSSL crypto driver calls. mod_session_crypto loads that driver at
startup, so httpd fails to start, unless mod_ssl has already loaded
OpenSSL 3 into the process. This affects any httpd build on macOS using
Homebrew's apr-util, not only the CMake one.

**The Windows pytest failure.** The Windows "Default" job fails one
pytest test,
`modules/cache/test_003_socache.py::TestCacheSocache::test_cache_003_02_socache_retrieve`
(the second request returns a fresh body instead of the cached one). It
fails the same way on the fork's branches and in apache/httpd's own
Windows run on `076db7ee40`, so it is not caused by these changes.

## 5. Experimental, not proposed

`tls/uniqueptr` builds `modules/ssl/ssl_util_ssl.c` as C++17, using
AWS-LC's `bssl::UniquePtr` for ownership of `X509`, `EVP_PKEY` and the
like. It is an experiment toward modernizing mod_ssl in the fork, needs
AWS-LC or BoringSSL headers, and is listed only so the branches are all
accounted for.

## 6. Questions

1. Is AWS-LC support in mod_ssl of interest, and if so, on `trunk` first
   with a backport proposal for 2.4.x?
2. Is a Unix CMake build of interest alongside autotools? It now covers
   every module, the support programs, apxs and both test suites.
3. Are the three UBSan fixes for 2.4.x (section 3) wanted as backport
   proposals, and is the `AP_METHOD_BIT` change acceptable for 2.4.x in
   place of `ap_method_mask_t`?
4. The mod_dav_fs lock database fix (section 3) applies to trunk too.
   Should it go to trunk first, and are the TSan race fixes for the
   event MPM, the fd queue and mod_http2 wanted? (mod_http2's would go
   to its own repository first.)
5. Which form do you prefer for proposals: GitHub pull requests against
   apache/httpd, patches on dev@, or Bugzilla?
6. Would AWS-LC jobs in the project's own CI be welcome, given the tests
   it has to leave out?
