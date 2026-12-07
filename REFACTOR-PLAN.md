# Plan: refactoring Apache httpd

**Created:** 2026-12-07 · **Last Modified:** 2026-12-07 · **Expires:** 2027-03-07
**Owner:** the architect · **Status:** draft for review, nothing started
**Code:** the fork `ecarew/httpd`, cloned in `Apache-refactor/httpd/`
**Findings it builds on:**
[httpd-tls-bench PLAN.md](../httpd-tls-bench/PLAN.md) ·
[research/hybrid-scheduler.md](../httpd-tls-bench/research/hybrid-scheduler.md) ·
[CPP_GUIDELINES.md](../httpd-tls-bench/CPP_GUIDELINES.md)
**For the httpd maintainers:** [UPSTREAM-SUMMARY.md](UPSTREAM-SUMMARY.md),
written to be sent as is. Update it with every change to a fork branch
(new commits, CI results, tests left out, warnings), and its Last updated
date with it.

## 1. Goal

Make httpd cheaper per request on reused connections (HTTP/1.1 keep-alive
and HTTP/2), where the benchmark found it 1.9-2.9× dearer than nginx, and
move the code base to C++ in a way that keeps third-party modules working.
Every step is checked by memory and undefined-behaviour sanitizers, and every
performance claim is measured with the bench harness.

Five workstreams, in the order they can start:

| # | Workstream | Why |
|---|---|---|
| W1 | Build and correctness tooling | CMake on every platform, sanitizers and static analysis in CI, before any code is rewritten |
| W2 | C++ modernization | The conversion order from INN++'s playbook, with the module API kept in C |
| W3 | mod_ssl redesign on AWS-LC | `bssl::UniquePtr` throughout, one TLS library interface, kernel TLS on Linux and FreeBSD |
| W4 | HTTP/2 stream handling | The largest single measured cost after config: 42 µs per request |
| W5 | Hybrid scheduler | Core-local connections and stealable requests, from the research note |

W6, measurement, runs alongside all of them (section 4).

## 2. What the findings say, and what they do not

From the bench notes (single runs where marked there; µs of server CPU per
request, macOS, M3 Pro):

- **New connection per request: TLS is 67-92% of the cost.** httpd's own
  work is 75-105 µs, the same as nginx's; kernel TCP setup dominates it.
  AWS-LC cuts the TLS part by 21-36%, almost all in the overhead around the
  crypto math, not the math. Here the library matters and the architecture
  does not.
- **Keep-alive: TLS is small, httpd's own work is the bill.** With the two
  config costs removed (`.htaccess` lookups, `ExtendedStatus`), httpd costs
  48 µs per HTTP/1.1 request against nginx's 26 µs: 1.9×. TLS (OpenSSL and
  mod_ssl together) was about 4-5% of busy time in the profile.
- **With open files cached on both sides, the gap widens** (re-profile,
  2026-12-06, single runs, not yet in the research note): httpd with
  `CacheFile` 43 µs, nginx with `open_file_cache` 13 µs, 3.3×. Opening the
  served file was a large share of nginx's 26 µs; httpd's remaining cost is
  its own request path.
- **HTTP/2 adds 42 µs per request in httpd, 8 µs in nginx** (one stream per
  connection; about 30% of the gap with ten streams). This fits mod_http2
  handing each stream to a worker thread apart from the connection's thread.
- **The rest of the keep-alive gap** is httpd's ordinary per-request path:
  hook and filter dispatch, pool set-up, the listener-to-worker hand-off.
  How it splits among those is not measured yet.

**`.htaccess` is not a performance goal (decided 2026-12-07).** Per-directory
`.htaccess` files serve shared hosting and personal sites, where users have
no access to the main config. Production servers running applications set
`AllowOverride None`. This plan measures and optimizes with `.htaccess`
lookups off, so the figures above without them are the ones that count.
One exception, small and worth offering upstream: the profile found that a
config which never sets `AllowOverride` still pays for the lookups (about
20% of keep-alive busy time), although the documented default is `None`.
Check that against the code and fix it or the documentation.

Three consequences for the ideas in this plan:

1. **Loading modules is not the cost.** Modules are loaded once at start-up.
   What costs time per request is what runs between them: hand-offs between
   threads (listener to worker, connection to stream worker), blocking
   system calls such as opening the served file on every request, and
   filter and hook dispatch. A module's call through a hook is an indirect function call;
   being in the core instead saves very little by itself.
2. **Moving mod_ssl into the core is worth doing for the scheduler, not for
   speed on its own.** With TLS at 4-5% of keep-alive busy time, even a
   much faster mod_ssl gains little there. The case for it is W5: a
   core-local connection layer has to own each connection's TLS state, so
   it can move an idle connection, TLS session included, to another core.
   That is a TLS layer in the connection core, with mod_ssl's configuration
   directives kept as they are.
3. **mod_ssl's handshake overhead is still worth a look.** AWS-LC brought
   httpd's "other TLS" cost for a full ECDSA handshake from 202 to 80 µs,
   level with nginx's 76 µs on OpenSSL 4.1. Whether mod_ssl itself adds cost
   there cannot be told until nginx is measured on the same library (the
   2×2 grid in section 4).

## 3. Workstreams

### W1. Build and correctness tooling

Starts now; parts are done.

**CMake** (task A of the bench plan):

| Item | State |
|---|---|
| Linux and macOS CMake build, Ninja, smoke test in CI | Done, `cmake/unix` |
| AWS-LC with CMake, Linux and macOS CI | Done, `cmake/aws-lc`; Linux CI passes, the macOS jobs of the first run were cancelled (cause not checked yet) |
| `apxs` and module builds outside the tree | Not started; third-party modules need it |
| Support programs (`ab`, `htpasswd`, `apachectl`, ...) | Not started |
| Modules with extra dependencies (mod_http2, mod_md, mod_lua, mod_brotli, mod_proxy_html, LDAP) | Disabled; mod_http2 is needed by W4 |
| FreeBSD | Not started; CI in a VM action |
| Proof against autotools: config headers symbol by symbol, installed layout | Done by hand on macOS; to be a CI check |
| The perl test framework and pytest suites under CMake builds | Not started; W1's sanitizer jobs need it |

**Diagrams** (task B of the bench plan): CMake graphviz target graph,
Doxygen call and include graphs, and a hand-drawn map of the core, MPMs,
filters, modules and APR pools. Tests left out, as in INN++.

**Sanitizers and analysis.** Added as CMake options (for example
`HTTPD_SANITIZE=address,undefined`) and as CI jobs that run the perl test
framework and the pytest suites, not only the smoke test:

| Check | Finds | Notes |
|---|---|---|
| AddressSanitizer + LeakSanitizer | Out-of-bounds, use after free, leaks | **APR pools hide most of this**: memory comes from large pool blocks, so ASan sees one block, not each object. APR's pool-debug build (`--enable-pool-debug`) makes each allocation its own `malloc`, so ASan works; CI needs that APR build, cached like AWS-LC |
| UndefinedBehaviorSanitizer | Signed overflow, misaligned access, bad shifts, null passed to `memcpy` | Cheap; can run on every job. Start with `-fno-sanitize-recover` so a finding fails the run |
| ThreadSanitizer | Data races | The event MPM and mod_http2 are threaded, and W4 and W5 change threading. Expect noise from APR atomics at first; keep a reviewed suppressions file |
| MemorySanitizer | Reads of uninitialized memory | Clang on Linux only, and every library (APR, PCRE2, AWS-LC, zlib) must be built instrumented. Later, once the others are clean |
| `clang-tidy`, Clang static analyzer, `-Wall -Wextra` | Bugs found without running | Warnings as errors in the AWS-LC jobs once the `const X509 *` and deprecation warnings are fixed |
| Hardening flags | `_FORTIFY_SOURCE=3`, stack protector, `-fstack-clash-protection` | Checked, not just set |

Each existing finding is fixed or recorded before W2 starts, so the C++
conversion starts from a clean base and new findings point at new changes.

### W2. C++ modernization

Follows INN++'s [CONVERSION_PLAYBOOK.md](../inn++/CONVERSION_PLAYBOOK.md): build
system first (W1), then compile each target as C++ one at a time, then
modernize inside it.

- **The module API stays C.** `module`, hooks, filters, buckets and pools
  keep C linkage, so existing third-party modules (mod_php, mod_wsgi,
  mod_security and so on) load unchanged. As in INN++, `extern "C"` stays
  until there is a migration guide or C-compatible wrappers.
- **Order:** small, well-tested leaves first (`server/util*.c`, then
  `modules/ssl/`, which W3 rewrites anyway), the core request path later,
  MPMs last because W5 replaces one.
- **Pools and RAII.** Pools stay the allocator for request and connection
  memory. C++ types that hold non-pool resources (TLS objects, file
  descriptors) register a pool cleanup or use `std::unique_ptr` with a
  deleter; no raw `new`/`delete`.
- **Buckets and brigades as move-only C++ types.** Passing a brigade
  between filters already moves data by reference: a bucket is a handle,
  and passing it relinks handles without copying bytes. C++ wrappers make
  that ownership explicit: a brigade handed on is moved and cannot be
  touched again, and a transient bucket (memory borrowed for one call)
  becomes a type the compiler stops a filter from keeping, where today a
  comment asks the filter to copy it first. This is for correctness, not
  speed: the copies on the data path are at the TLS library and socket
  boundaries (W3 step 3), not between filters. The C bucket API stays for
  modules (decision 4); the wrappers are for converted code.
- **Rules:** the guidelines in CPP_GUIDELINES.md (Meyers, the canonical
  class), adapted for httpd: no exceptions across the C API (built with
  `-fno-exceptions` where the code allows it, as the uniqueptr trial was),
  `std::string_view` for header and URL parsing, `enum class`, `constexpr`
  instead of `#define` where the C API does not need the macro.
- **C++ standard:** C++17 now (the uniqueptr trial); C++20 needed for W5's
  opt-in stackless coroutines.
- **Each converted target passes the same tests and sanitizer jobs as
  before, and its performance is checked** (W6), because a conversion should
  change no behaviour.

### W3. mod_ssl redesign on AWS-LC

16 C files, about 16,800 lines, with 84 version `#if`s for OpenSSL, LibreSSL
and now AWS-LC.

1. **Finish the `bssl::UniquePtr` conversion.** `tls/uniqueptr` converts
   `ssl_util_ssl.c`, builds as C++17 and passes CI with AWS-LC on Linux and
   Windows. Extend it to every file, so that each `X509`, `EVP_PKEY`,
   `SSL_CTX` and `BIO` has one owner and the free calls disappear. The
   bench plan's phase 6 (measuring it as a third build) is still open; it
   answers whether the wrappers cost anything, expected to be nothing.
2. **One TLS library interface.** Put the library differences behind one
   internal interface instead of `#if`s through every file. Two libraries
   stay supported (decided 2026-12-07, section 5): AWS-LC and OpenSSL 3.
   LibreSSL's `#if`s and code paths go, and so do those for OpenSSL
   releases before 3.0. OpenSSL stays because it is the upstream default
   and what most distributions ship. CI keeps one OpenSSL 3 job and one
   AWS-LC job for every TLS change.
3. **A leaner I/O path: kernel TLS where available.** mod_ssl joins the
   filter chain's bucket brigades to the library's `BIO`s. Tracing
   `ssl_engine_io.c` (2026-12-07), a response is copied or rewritten five
   times: small buckets coalesced into an 8 KB buffer; file buckets read
   into memory, because TLS loses `sendfile`; encryption into the library's
   record buffer; a copy in the core output filter when the socket is busy;
   and the write into the kernel. A request is copied three times: socket
   into a heap bucket, brigade into the library's buffer, and decryption
   into mod_ssl's buffer. Between filters nothing is copied. AWS-LC offers
   no in-place record sealing and no gather write (headers of v5.15.0
   checked), so a better `BIO` cannot remove these.

   **Kernel TLS (kTLS)** can. AWS-LC does the handshake as now. Then httpd
   hands the traffic secrets and record sequence numbers to the kernel
   (`SSL_get_read_traffic_secret`, `SSL_get_write_traffic_secret`,
   `SSL_get_read_sequence`, `SSL_get_write_sequence`) and lets the kernel
   encrypt and decrypt. `sendfile` works again, so a static file goes from
   disk to the network without entering httpd's memory, removing three of
   the five response copies.
   - **Platforms:** Linux (send since 4.13, receive since 4.17) and
     FreeBSD (13.0 and later); both can push the encryption to some network
     cards. Not macOS, which has no kernel TLS, nor Windows.
   - **Optional, with fallback:** used only when the kernel, the cipher
     (AES-GCM; ChaCha20-Poly1305 on newer kernels) and the TLS version
     allow it; otherwise the user-space path runs as now and stays tested
     in CI.
   - **Hard parts:** TLS 1.3 KeyUpdate messages and alerts arrive as
     control records the kernel passes back; session tickets after the
     handshake; and keeping mod_ssl's per-request variables working when
     the library no longer sees the records.
   - **Expected gain:** large for big files (the record layer was most of
     L1 and L2's TLS cost, and nginx and HAProxy use kTLS for this); small
     for small keep-alive responses, where TLS was 4-5% of busy time.
4. **Move connection-level TLS into the core,** as described in 2: when W5's
   connection layer exists, it owns the TLS state; mod_ssl keeps the
   configuration, certificate handling and the per-request variables
   (`SSL_*` environment, client certificate checks).
5. **Fix the AWS-LC warnings** (`const X509 *`, deprecated `BIO_set_callback`,
   `SSL_CTX_set_dh_auto`, `RAND_egd`), so the AWS-LC jobs can build with
   maintainer mode and `-Werror` again.

Not supported with AWS-LC, accepted on 2026-12-04: server-side
renegotiation and TLS 1.3 post-handshake authentication, so per-directory
`SSLVerifyClient` and `SSLCipherSuite` fail closed.

### W4. HTTP/2 stream handling

mod_http2 hands each stream to a worker thread and back. That costs 42 µs per
request with one stream per connection, about as much as all of httpd's
other per-request work (48 µs).

- **Profile it first** with mod_http2 built by CMake (W1), to split the 42
  µs between the hand-off, nghttp2 and mod_http2's own buffering.
- **Chosen: option B, with W5 (decided 2026-12-07).** Each stream is a
  coroutine on its connection's core and is stolen by another core only
  when heavy, as the research note proposes. HTTP/2 framing stays on the
  owner core. This is built together with W5, so the HTTP/2 gain arrives
  with the new MPM, not before it.
- **Not planned: option A,** running light streams on the connection's
  own thread inside today's event MPM. It is a smaller change but stays
  inside the MPM that W5 replaces. Kept only as a fallback if W5 stops at
  its stop point (section 7).
- **Measured on HTTP/2 from the start of W5,** with the HTTP/2 scenario
  (W6), alongside the HTTP/1.1 keep-alive target: the 42 µs per request
  that mod_http2 adds is the larger of the two gaps W5 addresses.
- mod_http2 and nghttp2 have their own upstream maintainers; changes there
  are best discussed with them early if any of this is to go upstream.
- "mod_https2" in the request is read as mod_http2; mod_proxy_http2 shares
  its code and would follow.

### W5. Hybrid scheduler

The design is in the research note (core-local connections, stackful
coroutines per request, stealing only heavy requests, an offload pool for
blocking calls, the handler as the decision point).

**Decided 2026-12-07: go.** The architect accepts the risks below and in
section 7, and W5 is planned work, not an idea. The stop point stays: if
the first measurements show the hand-offs are a small share of the
keep-alive and HTTP/2 gaps, the architect decides whether to continue.

In this plan:

- **Built as a new MPM**, so the event MPM stays available and the two can
  be measured side by side under the same config.
- **Needs W3 step 4** (TLS state owned by the connection layer), and
  includes W4 option B: HTTP/2 streams as coroutines.
- **First target: the HTTP/1.1 keep-alive gap** (48 vs 26 µs, or 43 vs
  13 µs with open files cached): how much of it the hand-off removal
  closes shows how much was hand-offs rather than hooks and filters.
- Thread-local state is the main risk: OpenSSL and AWS-LC keep their error
  queue per thread, so a request may move only at defined yield points.
  ThreadSanitizer (W1) is a precondition.
- **Moving a live TLS connection.** Within one process, moving a
  connection between cores only hands over pointers. Between processes
  (a graceful restart that keeps connections open, or a process per core)
  AWS-LC's `SSL_to_bytes` and `SSL_from_bytes` serialize an established
  server connection, keys included, so another process can carry on with
  it. They are marked experimental with an unstable format, so a candidate
  to try, not to depend on. With kTLS the kernel holds the keys and the
  socket can be passed to another process as is.

## 4. W6: measurement

Every change that claims a speed-up is measured with the httpd-tls-bench
harness, before and after, same method as the TLS benchmark. Additions it
needs, each a SPEC.md change for the architect:

- **Baselines with `AllowOverride None`** (decided 2026-12-07, section 2),
  **and `ExtendedStatus Off`** where the status page is not needed;
  otherwise config costs swamp the results. Both break comparability with
  the phase 3 and 5 runs, so the SPEC.md change starts a new series of
  baselines rather than editing the old ones.
- **File-handle caching on in both servers** (`CacheFile` or mod_cache for
  httpd, `open_file_cache` for nginx) as a second baseline, since
  production static serving usually caches, and it is where the gap is
  largest.
- **An HTTP/2 scenario** (S3 over HTTP/2, 1 and 10 streams).
- **A mixed workload**: mostly static files, a few CPU-heavy requests, some
  long-lived connections; reports 99th-percentile latency (W5's real test).
- **A reverse-proxy scenario** with a backend, for mod_proxy_http.
- **The nginx 2×2 grid**: nginx on OpenSSL 3 and on AWS-LC, to separate
  mod_ssl's share of handshake cost from the library's.
- **Linux runs**: all results so far are macOS; `epoll`, the event MPM's
  usual platform, and the Linux TLS paths need their own numbers. kTLS
  can only be measured there (or on FreeBSD), on a real machine or a VM:
  a container uses the host's kernel and its kTLS support.

## 5. Decisions for the architect

Decisions 1 and 2 are **deferred (2026-12-07)** until the architect has
joined the httpd developers' mailing list and discussed this project and
its patches with the maintainers. Until then all work stays in the fork,
on branches cut from `2.4.x` as now, and nothing is offered upstream.

1. **Base branch.** The bench plan says work offered upstream is cut from
   `trunk`. The fork's branches so far are on `2.4.x`. Recommendation: keep
   2.4.x for this project's own measured builds; cut any upstream offer
   (CMake, diagrams, warning fixes) from `trunk` when it is ready.
2. **Upstream or private.** CMake (W1), sanitizer fixes and the AWS-LC
   warning fixes could be offered upstream. C++ conversion and the new MPM
   are unlikely to be accepted upstream soon. Recommendation: upstream the
   first group, keep W2-W5 in the fork.
3. **TLS libraries kept** after W3 step 2: AWS-LC only, AWS-LC and OpenSSL 3,
   or all three with LibreSSL. **Decided 2026-12-07: AWS-LC and OpenSSL 3.**
4. **Module API compatibility:** keep the 2.4 binary module API (third-party
   modules load unchanged) at least until W5. **Decided 2026-12-07: yes.**
   Whether W5 may change it is decided when W5's design reaches the module
   interface.
5. **C++ standard and compilers:** C++17 now, C++20 for W5; GCC and Clang on
   Linux, Apple Clang, MSVC for the Windows build. **Decided 2026-12-07.**
6. **MemorySanitizer:** include it (needs instrumented builds of every
   dependency) or stop at ASan, UBSan and TSan. **Decided 2026-12-07:
   later, once the others are clean.** ASan, UBSan and TSan come first.

## 6. Order

| Step | Work | Needs |
|---|---|---|
| 1 | W1: sanitizer CMake options and CI jobs; APR pool-debug build; fix or record findings | — |
| 2 | W1: mod_http2 and the test suites under CMake; apxs | — |
| 3 | W6: SPEC additions (baselines, HTTP/2, Linux) and new baselines | Architect's approval |
| 4 | W3 steps 1 and 5: UniquePtr across mod_ssl, warnings fixed; bench phase 6 measurement | 1 |
| 5 | W4: profile mod_http2, to split the 42 µs before W5 is designed | 2, 3 |
| 6 | W2: C++ per target, leaves first | 1 |
| 7 | W3 steps 2 and 3: TLS interface; kTLS on Linux with user-space fallback | 4, Linux runs (3) |
| 8 | W5: hybrid MPM prototype, with W4 option B (HTTP/2 streams) and W3 step 4 | 3, 5, 6, 7 |

Steps 1-3 can run in parallel; nothing in step 4 or later starts before
step 1's sanitizer jobs are green.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Upstream moves while the fork diverges | Merge `2.4.x` regularly; keep each workstream on its own branch, as now |
| C++ conversion breaks third-party modules | C module API unchanged (decision 4); test loading a few well-known external modules in CI |
| Sanitizer noise from APR pools and atomics hides real findings | Pool-debug APR; reviewed suppressions, each with a reason |
| Performance claims from single runs on a laptop | SPEC §7 rules (5 runs, mains power, variance limits); Linux runs |
| W5 is a large redesign that may not pay | Built as a separate MPM; the HTTP/1.1 keep-alive and HTTP/2 gaps measured first, with a stop point if the hand-off share is small; W4 option A is the fallback for HTTP/2 |
| kTLS and user-space TLS behave differently (alerts, KeyUpdate, `SSL_*` variables) | Run the TLS test suites in both modes in Linux CI; the fallback stays the default until they match |
| mod_http2 changes conflict with its upstream | Talk to its maintainers before option A goes beyond a prototype |

## 8. Not in this plan

- HTTP/3 and QUIC.
- mod_md (ACME), left out of both bench builds.
- Replacing APR.
- Apple Network.framework on macOS (decided 2026-12-07). It would replace
  both the socket layer and AWS-LC with a macOS-only path outside the
  design, for little gain on a platform rarely used in production.
