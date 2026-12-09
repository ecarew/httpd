# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# The libraries that modules and support programs need beyond APR,
# APR-util and PCRE, for the Unix CMake build (included from
# HttpdUnix.cmake before ap_config_auto.h is generated).  Each check
# follows the configure check of the same module (its config*.m4) or of
# configure.in; a module whose library is missing is skipped, as
# configure skips it.
#
# Sets, for HttpdUnix.cmake:
#   HTTPD_HAVE_<module>        whether the module's requirements are met
#   HTTPD_MOD_<module>_LIBS    libraries to link the module with
#   HTTPD_MOD_<module>_DEFS    preprocessor definitions for the module
#   HTTPD_CRYPT_LIBS, HTTPD_MATH_LIBS  as configure's CRYPT_LIBS, MATH_LIBS
# and the HAVE_* / AP_* values for ap_config_auto.h.

include(CheckCSourceCompiles)
include(CheckCSourceRuns)
include(CheckLibraryExists)

# Compile tests against APR's headers, with APR's flags.
function(httpd_apr_check_compiles source var)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_INCLUDES ${APR_INCLUDE_DIRS})
  list(JOIN APR_COMPILE_OPTIONS " " CMAKE_REQUIRED_FLAGS)
  check_c_source_compiles("${source}" ${var})
  cmake_pop_check_state()
endfunction()

# ---------------------------------------------------------------- crypt, sqrt

# configure.in: crypt() from libc or libcrypt, for htpasswd, htdbm and
# mod_lua; whether it does SHA-2 hashes; sqrt() for ab.
check_function_exists(crypt HTTPD_CRYPT_IN_LIBC)
set(HTTPD_CRYPT_LIBS "")
if(NOT HTTPD_CRYPT_IN_LIBC)
  check_library_exists(crypt crypt "" HTTPD_HAVE_LIBCRYPT)
  if(HTTPD_HAVE_LIBCRYPT)
    set(HTTPD_CRYPT_LIBS crypt)
  endif()
endif()
if(HTTPD_CRYPT_IN_LIBC OR HTTPD_HAVE_LIBCRYPT)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_LIBRARIES ${HTTPD_CRYPT_LIBS})
  # The SHA-512 test vector from https://akkadia.org/drepper/SHA-crypt.txt
  check_c_source_runs("
#include <crypt.h>
#include <stdlib.h>
#include <string.h>
#define PASSWD_0 \"Hello world!\"
#define SALT_0 \"\$6\$saltstring\"
#define EXPECT_0 \"\$6\$saltstring\$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1\"
int main(void) {
  char *result = crypt(PASSWD_0, SALT_0);
  if (!result) return 1;
  if (strcmp(result, EXPECT_0)) return 2;
  return 0;
}" HAVE_CRYPT_SHA2)
  cmake_pop_check_state()
endif()

check_function_exists(sqrt HTTPD_SQRT_IN_LIBC)
set(HTTPD_MATH_LIBS "")
if(NOT HTTPD_SQRT_IN_LIBC)
  check_library_exists(m sqrt "" HTTPD_HAVE_LIBM)
  if(HTTPD_HAVE_LIBM)
    set(HTTPD_MATH_LIBS m)
  endif()
endif()

# ---------------------------------------------------------------- module libraries

# mod_http2, mod_proxy_http2: nghttp2 >= 1.2.1 with the functions of 1.3.0
# (modules/http2/config2.m4); newer functions turn on H2_NG2_* features.
pkg_check_modules(NGHTTP2 IMPORTED_TARGET libnghttp2>=1.2.1)
set(HTTPD_HAVE_http2 FALSE)
if(NGHTTP2_FOUND)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_LIBRARIES ${NGHTTP2_LINK_LIBRARIES})
  check_function_exists(nghttp2_session_server_new2 HTTPD_NG2_SERVER_NEW2)
  check_function_exists(nghttp2_stream_get_weight HTTPD_NG2_STREAM_GET_WEIGHT)
  set(HTTPD_MOD_http2_DEFS "")
  foreach(pair
      "nghttp2_session_change_stream_priority:H2_NG2_CHANGE_PRIO"
      "nghttp2_session_callbacks_set_on_invalid_header_callback:H2_NG2_INVALID_HEADER_CB"
      "nghttp2_session_get_stream_local_window_size:H2_NG2_LOCAL_WIN_SIZE"
      "nghttp2_option_set_no_closed_streams:H2_NG2_NO_CLOSED_STREAMS"
      "nghttp2_option_set_no_rfc9113_leading_and_trailing_ws_validation:H2_NG2_RFC9113_STRICTNESS")
    string(REPLACE ":" ";" pair "${pair}")
    list(GET pair 0 fn)
    list(GET pair 1 def)
    check_function_exists(${fn} HTTPD_HAVE_${fn})
    if(HTTPD_HAVE_${fn})
      list(APPEND HTTPD_MOD_http2_DEFS ${def})
    endif()
  endforeach()
  cmake_pop_check_state()
  if(HTTPD_NG2_SERVER_NEW2 AND HTTPD_NG2_STREAM_GET_WEIGHT)
    set(HTTPD_HAVE_http2 TRUE)
  else()
    message(STATUS "nghttp2 ${NGHTTP2_VERSION} is too old: 1.3.0 or later is required")
  endif()
endif()
set(HTTPD_HAVE_proxy_http2 ${HTTPD_HAVE_http2})
set(HTTPD_MOD_http2_LIBS PkgConfig::NGHTTP2)
set(HTTPD_MOD_proxy_http2_LIBS PkgConfig::NGHTTP2)
set(HTTPD_MOD_proxy_http2_DEFS ${HTTPD_MOD_http2_DEFS})
if(OPENSSL_FOUND)
  list(APPEND HTTPD_MOD_http2_DEFS H2_OPENSSL)
  list(APPEND HTTPD_MOD_http2_LIBS OpenSSL::SSL OpenSSL::Crypto)
endif()

# mod_md: OpenSSL, jansson and libcurl >= 7.29 (modules/md/config2.m4).
pkg_check_modules(JANSSON IMPORTED_TARGET jansson)
find_package(CURL 7.29)
set(HTTPD_HAVE_md FALSE)
if(OPENSSL_FOUND AND JANSSON_FOUND AND CURL_FOUND)
  set(HTTPD_HAVE_md TRUE)
endif()
set(HTTPD_MOD_md_LIBS OpenSSL::SSL OpenSSL::Crypto PkgConfig::JANSSON CURL::libcurl)
check_function_exists(arc4random_buf HTTPD_HAVE_ARC4RANDOM_BUF)
if(HTTPD_HAVE_ARC4RANDOM_BUF)
  set(HTTPD_MOD_md_DEFS MD_HAVE_ARC4RANDOM)
endif()

# mod_lua: Lua 5.1 or later, found by pkg-config as configure prefers
# (modules/lua/config.m4), and crypt() for lua_passwd.c.
pkg_search_module(LUA IMPORTED_TARGET lua>=5.1 lua5.4 lua5.3 lua5.2 lua5.1)
set(HTTPD_HAVE_lua ${LUA_FOUND})
set(HTTPD_MOD_lua_LIBS PkgConfig::LUA ${HTTPD_CRYPT_LIBS})

# mod_brotli: libbrotlienc >= 0.6.0 (modules/filters/config.m4).
pkg_check_modules(BROTLI IMPORTED_TARGET libbrotlienc>=0.6.0)
set(HTTPD_HAVE_brotli ${BROTLI_FOUND})
set(HTTPD_MOD_brotli_LIBS PkgConfig::BROTLI)

# mod_xml2enc, mod_proxy_html: libxml2 (modules/filters/config.m4).
find_package(LibXml2)
set(HTTPD_HAVE_xml2enc ${LibXml2_FOUND})
set(HTTPD_HAVE_proxy_html ${LibXml2_FOUND})
set(HTTPD_MOD_xml2enc_LIBS LibXml2::LibXml2)
set(HTTPD_MOD_proxy_html_LIBS LibXml2::LibXml2)

# mod_ldap, mod_authnz_ldap: APR-util built with LDAP, linked with the
# libraries apu-1-config gives (modules/ldap/config.m4).
httpd_apr_check_compiles("
#include <apr_ldap.h>
#if !APR_HAS_LDAP
#error no LDAP
#endif
int main(void) { return 0; }" HTTPD_APR_HAS_LDAP)
set(HTTPD_HAVE_ldap ${HTTPD_APR_HAS_LDAP})
set(HTTPD_HAVE_authnz_ldap ${HTTPD_APR_HAS_LDAP})
if(HTTPD_APR_HAS_LDAP)
  execute_process(COMMAND ${APU_CONFIG} --ldap-libs OUTPUT_VARIABLE ldap_libs
                  OUTPUT_STRIP_TRAILING_WHITESPACE)
  separate_arguments(ldap_libs UNIX_COMMAND "${ldap_libs}")
  set(HTTPD_MOD_ldap_LIBS ${ldap_libs})
  set(HTTPD_MOD_authnz_ldap_LIBS ${ldap_libs})
endif()

# mod_session_crypto: APR-util with apr_crypto (modules/session/config.m4).
httpd_apr_check_compiles("
#include <apr_crypto.h>
#if APU_HAVE_CRYPTO == 0
#error no crypto support
#endif
int main(void) { return 0; }" HTTPD_APU_HAVE_CRYPTO)
set(HTTPD_HAVE_session_crypto ${HTTPD_APU_HAVE_CRYPTO})

# mod_socache_dc: distcache (modules/cache/config.m4).
find_path(DISTCACHE_INCLUDE_DIR distcache/dc_client.h)
find_library(DISTCACHE_LIBRARY distcache)
find_library(DISTCACHE_NAL_LIBRARY nal)
set(HTTPD_HAVE_socache_dc FALSE)
if(DISTCACHE_INCLUDE_DIR AND DISTCACHE_LIBRARY AND DISTCACHE_NAL_LIBRARY)
  set(HTTPD_HAVE_socache_dc TRUE)
  set(HTTPD_MOD_socache_dc_LIBS ${DISTCACHE_LIBRARY} ${DISTCACHE_NAL_LIBRARY})
  set(HTTPD_MOD_socache_dc_INCLUDES ${DISTCACHE_INCLUDE_DIR})
endif()

# mod_privileges: Solaris privileges, <priv.h> (modules/arch/unix/config5.m4).
set(HTTPD_HAVE_privileges ${HAVE_PRIV_H})

# ---------------------------------------------------------------- suexec

# configure's --with-suexec-* options, for support/suexec (built with
# mod_suexec).  Unset values keep the defaults of support/suexec.h.
set(HTTPD_SUEXEC_CALLER "" CACHE STRING "suexec: user allowed to call suexec")
set(HTTPD_SUEXEC_USERDIR "" CACHE STRING "suexec: user subdirectory")
set(HTTPD_SUEXEC_DOCROOT "" CACHE STRING "suexec: root directory")
set(HTTPD_SUEXEC_UIDMIN "" CACHE STRING "suexec: minimum allowed UID")
set(HTTPD_SUEXEC_GIDMIN "" CACHE STRING "suexec: minimum allowed GID")
set(HTTPD_SUEXEC_LOGFILE "" CACHE STRING "suexec: log file")
option(HTTPD_SUEXEC_SYSLOG "suexec: log to syslog instead of a file" OFF)
set(HTTPD_SUEXEC_SAFEPATH "" CACHE STRING "suexec: safe PATH for the programs it runs")
set(HTTPD_SUEXEC_UMASK "" CACHE STRING "suexec: umask (octal) for the programs it runs")
set(HTTPD_SUEXEC_BIN "" CACHE STRING "Path of the suexec binary httpd runs")
foreach(pair CALLER:AP_HTTPD_USER USERDIR:AP_USERDIR_SUFFIX DOCROOT:AP_DOC_ROOT
             UIDMIN:AP_UID_MIN GIDMIN:AP_GID_MIN LOGFILE:AP_LOG_EXEC
             SAFEPATH:AP_SAFE_PATH BIN:SUEXEC_BIN)
  string(REPLACE ":" ";" pair "${pair}")
  list(GET pair 0 opt)
  list(GET pair 1 def)
  if(NOT HTTPD_SUEXEC_${opt} STREQUAL "")
    set(${def} "${HTTPD_SUEXEC_${opt}}")
  endif()
endforeach()
if(NOT HTTPD_SUEXEC_UMASK STREQUAL "")
  set(AP_SUEXEC_UMASK "0${HTTPD_SUEXEC_UMASK}")
endif()
if(HTTPD_SUEXEC_SYSLOG)
  if(NOT HTTPD_SUEXEC_LOGFILE STREQUAL "")
    message(FATAL_ERROR "suexec does not support both logging to file and syslog")
  endif()
  check_function_exists(vsyslog HAVE_VSYSLOG)
  if(NOT HAVE_VSYSLOG)
    message(FATAL_ERROR "cannot support syslog from suexec without vsyslog()")
  endif()
  set(AP_LOG_SYSLOG 1)
endif()
