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
# Experimental CMake build for Unix (Linux, macOS).  CMakeLists.txt includes
# this file and returns before its Windows-only part when WIN32 is false.
# The autotools build (buildconf, configure) is unchanged and remains the
# reference; this produces the same layout (the "Apache" layout of
# config.layout) under CMAKE_INSTALL_PREFIX.
#
# Module lists, sources and default sets are read from the modules'
# config*.m4 files, so new upstream modules appear without edits here.
# Modules whose configure checks are not modelled below are skipped
# with a message; see HTTPD_UNIX_MODULE_REQUIRES.
#
# Options (cmake -D...):
#   HTTPD_MODULES   few | most | all | a list of module names   [most]
#   HTTPD_MODULES_DISABLE  modules left out of that selection    []
#   HTTPD_MPMS      MPMs to build as shared modules  [event;worker;prefork]
#   HTTPD_MPM       MPM loaded by the installed httpd.conf      [event]
#   APR_CONFIG, APU_CONFIG   apr-1-config / apu-1-config to use
#   OPENSSL_ROOT_DIR         OpenSSL or AWS-LC for mod_ssl (FindOpenSSL)
#   HTTPD_PORT, HTTPD_SSLPORT   ports in the installed httpd.conf  [80, 443]

include(CheckIncludeFile)
include(CheckFunctionExists)
include(CheckSymbolExists)
include(CheckStructHasMember)
include(CheckCSourceCompiles)
include(CMakePushCheckState)

set(HTTPD_MODULES "most" CACHE STRING "few, most, all, or a list of module names")
set(HTTPD_MPMS "event;worker;prefork" CACHE STRING "MPMs to build as shared modules")
set(HTTPD_MPM "event" CACHE STRING "MPM loaded by the installed httpd.conf")
set(HTTPD_PORT "80" CACHE STRING "Listen port in the installed httpd.conf")
set(HTTPD_SSLPORT "443" CACHE STRING "SSL port in the installed httpd-ssl.conf")
option(HTTPD_ENABLE_V4_MAPPED "Allow IPv6 sockets to handle IPv4 connections" ON)
option(HTTPD_CGID_FDPASSING "mod_cgid: pass the client socket to the CGI daemon" OFF)
set(HTTPD_MODULES_DISABLE "" CACHE STRING
    "Modules not to build, even if HTTPD_MODULES selects them")
set(HTTPD_SANITIZE "" CACHE STRING
    "Sanitizers to build with, as for -fsanitize= (address, undefined, thread, ...)")

option(HTTPD_SANITIZE_RECOVER
  "Let sanitized processes carry on after a finding, to list them all" OFF)

# Sanitizers, for the server, modules and support programs alike, and for
# modules built later with apxs (HttpdApxs.cmake).  A finding is fatal
# (-fno-sanitize-recover) unless HTTPD_SANITIZE_RECOVER is on, so that a
# test run fails on it.  APR's pools hide most memory errors from
# AddressSanitizer unless APR itself is built with --enable-pool-debug.
# ThreadSanitizer has no such compile option (GCC refuses it): whether a
# process stops at a report is TSAN_OPTIONS=halt_on_error at run time.
if(NOT HTTPD_SANITIZE STREQUAL "")
  string(REPLACE "," ";" sanitizers "${HTTPD_SANITIZE}")
  list(REMOVE_ITEM sanitizers thread)
  list(JOIN sanitizers "," sanitizers)
  set(recover "")
  if(sanitizers STREQUAL "")
  elseif(HTTPD_SANITIZE_RECOVER)
    set(recover -fsanitize-recover=${sanitizers})
  else()
    set(recover -fno-sanitize-recover=${sanitizers})
  endif()
  set(HTTPD_SANITIZE_FLAGS -fsanitize=${HTTPD_SANITIZE} ${recover}
      -fno-omit-frame-pointer)
  # GCC checks object sizes against alloc_size attributes, and APR declares
  # apr_pstrmemdup() and apr_pmemdup() with alloc_size(3) although
  # apr_pstrmemdup() allocates and writes one byte more for the NUL, so
  # reading that NUL (util_regex.c, for one) is reported as out of bounds.
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND HTTPD_SANITIZE MATCHES "undefined")
    list(APPEND HTTPD_SANITIZE_FLAGS -fno-sanitize=object-size)
  endif()
  add_compile_options(${HTTPD_SANITIZE_FLAGS})
  add_link_options(-fsanitize=${HTTPD_SANITIZE})
  message(STATUS "Sanitizers: ${HTTPD_SANITIZE}")
endif()

# -Werror for the server, modules and support programs; not for the
# configure checks (try_compile does not see add_compile_options) nor for
# modules built later with apxs.  It adds no -W options of its own, so it
# turns the compiler's default warnings into errors.  Maintainer mode's
# -std=c89 -Werror can't do this with AWS-LC, whose headers need C99.
option(HTTPD_WERROR "Treat compiler warnings as errors" OFF)
if(HTTPD_WERROR)
  add_compile_options(-Werror)
  message(STATUS "Warnings are errors (HTTPD_WERROR)")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "/usr/local/apache2" CACHE PATH "Install prefix" FORCE)
endif()

# ---------------------------------------------------------------- APR

find_program(APR_CONFIG NAMES apr-1-config apr-config
             HINTS ${APR_ROOT}/bin /opt/homebrew/opt/apr/bin /usr/local/opt/apr/bin)
find_program(APU_CONFIG NAMES apu-1-config apu-config
             HINTS ${APU_ROOT}/bin /opt/homebrew/opt/apr-util/bin /usr/local/opt/apr-util/bin)
if(NOT APR_CONFIG OR NOT APU_CONFIG)
  message(FATAL_ERROR "apr-1-config and apu-1-config are required; set APR_CONFIG and APU_CONFIG")
endif()
# Debian's apr-1-config and apu-1-config find their install location from
# the path they are run by.  On merged-/usr systems find_program can return
# /bin/apr-1-config, which they take for a relocated copy, and they then
# report paths such as -I/bin/apr-1-config/usr/include/apr-1.0.  Run them
# by their real path.
get_filename_component(APR_CONFIG "${APR_CONFIG}" REALPATH)
get_filename_component(APU_CONFIG "${APU_CONFIG}" REALPATH)

function(httpd_config_query out tool)
  execute_process(COMMAND ${tool} ${ARGN} OUTPUT_VARIABLE v
                  OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE rc)
  if(NOT rc EQUAL 0)
    message(FATAL_ERROR "${tool} ${ARGN} failed")
  endif()
  separate_arguments(v UNIX_COMMAND "${v}")
  set(${out} "${v}" PARENT_SCOPE)
endfunction()

httpd_config_query(APR_VERSION ${APR_CONFIG} --version)
httpd_config_query(APR_CPPFLAGS ${APR_CONFIG} --cppflags)
httpd_config_query(APR_CFLAGS ${APR_CONFIG} --cflags)
httpd_config_query(APR_INCLUDES ${APR_CONFIG} --includes)
httpd_config_query(APR_LIBS ${APR_CONFIG} --link-ld --libs)
httpd_config_query(APU_INCLUDES ${APU_CONFIG} --includes)
# --avoid-ldap, as configure.in does: the LDAP libraries go only to
# mod_ldap and mod_authnz_ldap (--ldap-libs, HttpdModuleDeps.cmake).
# Linked into httpd itself, libldap brings its TLS library into every
# process; on Ubuntu that is the system OpenSSL, whose symbols then win
# over the TLS library mod_ssl was built with.
httpd_config_query(APU_LIBS ${APU_CONFIG} --avoid-ldap --link-ld --libs)

# Some apr-util builds (Homebrew's) report the -I/-L paths of the OpenSSL
# they were built with.  httpd needs none of them, and they would come
# before the TLS library chosen for mod_ssl, so drop them.
list(FILTER APU_INCLUDES EXCLUDE REGEX "openssl")
list(FILTER APU_LIBS EXCLUDE REGEX "openssl")

set(APR_INCLUDE_DIRS "")
foreach(flag ${APR_INCLUDES} ${APU_INCLUDES})
  string(REGEX REPLACE "^-I" "" dir "${flag}")
  list(APPEND APR_INCLUDE_DIRS "${dir}")
endforeach()
list(REMOVE_DUPLICATES APR_INCLUDE_DIRS)
# -R (Solaris-style rpath) is not understood by every linker.  An APR
# outside the linker's default directories also gets an rpath for each -L,
# so that httpd loads that APR at run time and not the system's.
set(APR_LINK "")
foreach(flag ${APU_LIBS} ${APR_LIBS})
  if(flag MATCHES "^-R(.*)")
    list(APPEND APR_LINK "-Wl,-rpath,${CMAKE_MATCH_1}")
  elseif(flag MATCHES "^-L(.+)"
         AND NOT CMAKE_MATCH_1 IN_LIST CMAKE_C_IMPLICIT_LINK_DIRECTORIES)
    list(APPEND APR_LINK "${flag}" "-Wl,-rpath,${CMAKE_MATCH_1}")
  else()
    list(APPEND APR_LINK "${flag}")
  endif()
endforeach()
# Flags APR was built with that its headers rely on (-DLINUX, -D_REENTRANT,
# -DDARWIN, -DSIGPROCMASK_SETS_THREAD_MASK, -pthread ...).
set(APR_COMPILE_OPTIONS ${APR_CPPFLAGS} ${APR_CFLAGS})
list(FILTER APR_COMPILE_OPTIONS EXCLUDE REGEX "^-(O[0-9s]?|g[0-9]?|Wall|W.*)$")

message(STATUS "APR ${APR_VERSION}: ${APR_CONFIG}, ${APU_CONFIG}")

# ---------------------------------------------------------------- PCRE2 and others

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCRE2 REQUIRED IMPORTED_TARGET libpcre2-8)
find_package(Threads REQUIRED)
find_package(OpenSSL)
find_package(ZLIB)
pkg_check_modules(SYSTEMD IMPORTED_TARGET libsystemd)

# Installed httpd and modules keep an RPATH to libraries outside the
# system directories, such as an AWS-LC or OpenSSL given by
# OPENSSL_ROOT_DIR, so they run without LD_LIBRARY_PATH.
set(CMAKE_INSTALL_RPATH_USE_LINK_PATH ON)

# ---------------------------------------------------------------- checks

cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)

foreach(h bstring.h grp.h inttypes.h limits.h priv.h pwd.h stdint.h stdio.h
          stdlib.h strings.h string.h sys/ipc.h sys/loadavg.h sys/prctl.h
          sys/procctl.h sys/processor.h sys/resource.h sys/sdt.h sys/sem.h
          sys/socket.h sys/stat.h sys/times.h sys/time.h sys/types.h
          sys/wait.h unistd.h wchar.h)
  string(TOUPPER "HAVE_${h}" var)
  string(REGEX REPLACE "[/.]" "_" var "${var}")
  check_include_file(${h} ${var})
endforeach()

# configure checks arc4random_buf only for mod_md and vsyslog only for
# suexec's syslog option, so neither is checked here.
foreach(f bindprocessor epoll_create fopen64 getgrnam
          getloadavg getpgid getpwnam gettid initgroups killpg kqueue
          port_create prctl procctl setsid syslog timegm times)
  string(TOUPPER "HAVE_${f}" var)
  check_function_exists(${f} ${var})
endforeach()

set(CMAKE_REQUIRED_LIBRARIES Threads::Threads)
check_function_exists(pthread_kill HAVE_PTHREAD_KILL)
set(CMAKE_REQUIRED_LIBRARIES "")
check_struct_has_member("struct tm" tm_gmtoff time.h HAVE_GMTOFF)
# As configure.in: gettid() via syscall() only where gettid() is missing
# (Linux before glibc 2.30), and only if it works (macOS returns -1).
if(NOT HAVE_GETTID)
  include(CheckCSourceRuns)
  check_c_source_runs("
#define _GNU_SOURCE
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/types.h>
int main(void) { pid_t t = syscall(SYS_gettid); return t == -1 ? 1 : 0; }"
    HAVE_SYS_GETTID)
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND (HAVE_GETTID OR HAVE_SYS_GETTID))
  set(DEFAULT_LOG_TID TRUE)
endif()
cmake_pop_check_state()

set(HAVE_PCRE2 1)
set(AP_ENABLE_V4_MAPPED ${HTTPD_ENABLE_V4_MAPPED})
set(HAVE_CGID_FDPASSING ${HTTPD_CGID_FDPASSING})
# configure.in sets this for Linux >= 2.2, the BSDs, macOS, Solaris >= 8 ...
if(CMAKE_SYSTEM_NAME MATCHES "Linux|Darwin|BSD|DragonFly|SunOS|CYGWIN")
  set(SINGLE_LISTEN_UNSERIALIZED_ACCEPT 1)
endif()

if(OPENSSL_FOUND)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_INCLUDES ${OPENSSL_INCLUDE_DIR})
  set(CMAKE_REQUIRED_LIBRARIES ${OPENSSL_LIBRARIES} Threads::Threads)
  set(HAVE_OPENSSL 1)
  check_symbol_exists(SSL_CTX_new openssl/ssl.h HAVE_SSL_CTX_NEW)
  check_symbol_exists(OPENSSL_init_ssl openssl/ssl.h HAVE_OPENSSL_INIT_SSL)
  check_include_file(openssl/engine.h HAVE_OPENSSL_ENGINE_H)
  if(HAVE_OPENSSL_ENGINE_H)
    check_symbol_exists(ENGINE_init openssl/engine.h HAVE_ENGINE_INIT)
    check_symbol_exists(ENGINE_load_builtin_engines openssl/engine.h
                        HAVE_ENGINE_LOAD_BUILTIN_ENGINES)
  endif()
  check_symbol_exists(RAND_egd openssl/rand.h HAVE_RAND_EGD)
  # AWS-LC reports an OpenSSL 1.1.1 version number, so name it.
  check_symbol_exists(OPENSSL_IS_AWSLC openssl/ssl.h HTTPD_TLS_IS_AWSLC)
  cmake_pop_check_state()
  if(HTTPD_TLS_IS_AWSLC)
    set(HTTPD_TLS_NAME "AWS-LC")
  else()
    set(HTTPD_TLS_NAME "OpenSSL ${OPENSSL_VERSION}")
  endif()
  message(STATUS "TLS library for mod_ssl: ${HTTPD_TLS_NAME} in ${OPENSSL_INCLUDE_DIR}")
endif()
if(SYSTEMD_FOUND)
  set(HAVE_SYSTEMD 1)
  set(HAVE_SYSTEMD_SD_DAEMON_H 1)
  # sd_watchdog_enabled() is new in systemd 209 (as in acinclude.m4).
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_LIBRARIES ${SYSTEMD_LINK_LIBRARIES})
  check_function_exists(sd_watchdog_enabled HAVE_SD_WATCHDOG_ENABLED)
  cmake_pop_check_state()
endif()

include(${CMAKE_CURRENT_LIST_DIR}/HttpdModuleDeps.cmake)

# ---------------------------------------------------------------- generated headers

set(HTTPD_GEN ${PROJECT_BINARY_DIR}/generated)
file(MAKE_DIRECTORY ${HTTPD_GEN}/include ${HTTPD_GEN}/server)

set(HTTPD_ROOT "${CMAKE_INSTALL_PREFIX}")
set(SERVER_CONFIG_FILE "conf/httpd.conf")
set(AP_TYPES_CONFIG_FILE "conf/mime.types")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/build/cmake/ap_config_auto.h.cmake
               ${HTTPD_GEN}/include/ap_config_auto.h)

# The "Apache" layout of config.layout.
set(prefix "${CMAKE_INSTALL_PREFIX}")
set(HTTPD_LAYOUT
  "exec_prefix:" "bindir:bin" "sbindir:bin" "libexecdir:modules" "mandir:man"
  "sysconfdir:conf" "datadir:" "installbuilddir:build" "errordir:error"
  "iconsdir:icons" "htdocsdir:htdocs" "manualdir:manual" "cgidir:cgi-bin"
  "includedir:include" "localstatedir:" "runtimedir:logs" "logfiledir:logs"
  "proxycachedir:proxy")
foreach(entry ${HTTPD_LAYOUT})
  string(REPLACE ":" ";" pair "${entry}")
  list(GET pair 0 name)
  list(LENGTH pair n)
  if(n GREATER 1)
    list(GET pair 1 rel)
  else()
    set(rel "")
  endif()
  set(rel_${name} "${rel}")
  if(rel STREQUAL "")
    set(exp_${name} "${prefix}")
  else()
    set(exp_${name} "${prefix}/${rel}")
  endif()
endforeach()
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/include/ap_config_layout.h.in
               ${HTTPD_GEN}/include/ap_config_layout.h @ONLY)

# Common compile settings for the server, MPMs and modules.
set(HTTPD_INCLUDE_DIRS
  ${HTTPD_GEN}/include ${HTTPD_GEN}/server
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/os/unix
  ${CMAKE_CURRENT_SOURCE_DIR}/server
  ${APR_INCLUDE_DIRS})
# Modules include each other's headers (mod_proxy.h, mod_ssl.h, mod_dav.h,
# mod_cache.h, ...); configure adds these directories for every build.
foreach(d aaa cache core database filters ldap loggers lua proxy http2
          session ssl test md arch/unix dav/main generators mappers http)
  list(APPEND HTTPD_INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/modules/${d})
endforeach()

add_library(httpd_common INTERFACE)
target_include_directories(httpd_common INTERFACE ${HTTPD_INCLUDE_DIRS})
target_compile_options(httpd_common INTERFACE ${APR_COMPILE_OPTIONS})
target_link_libraries(httpd_common INTERFACE PkgConfig::PCRE2)

# server/test_char.h, from a host program.
add_executable(gen_test_char server/gen_test_char.c)
target_link_libraries(gen_test_char PRIVATE httpd_common ${APR_LINK})
add_custom_command(
  OUTPUT ${HTTPD_GEN}/server/test_char.h
  COMMAND gen_test_char > ${HTTPD_GEN}/server/test_char.h
  DEPENDS gen_test_char
  COMMENT "Generating test_char.h")
add_custom_target(test_char_header DEPENDS ${HTTPD_GEN}/server/test_char.h)

# ---------------------------------------------------------------- modules from config*.m4

# Splits the argument list of an m4 macro call starting at offset `start'
# in `text' (just after the opening parenthesis), honouring [quotes] and
# nested parentheses.  Returns the arguments, trimmed, as a list.
function(httpd_m4_args text start out)
  string(LENGTH "${text}" len)
  set(i ${start})
  set(depth 0)
  set(paren 1)
  set(cur "")
  set(args "")
  while(i LESS len)
    string(SUBSTRING "${text}" ${i} 1 c)
    if(c STREQUAL "[")
      math(EXPR depth "${depth} + 1")
    elseif(c STREQUAL "]")
      math(EXPR depth "${depth} - 1")
    elseif(c STREQUAL "(" AND depth EQUAL 0)
      math(EXPR paren "${paren} + 1")
    elseif(c STREQUAL ")" AND depth EQUAL 0)
      math(EXPR paren "${paren} - 1")
      if(paren EQUAL 0)
        string(STRIP "${cur}" cur)
        string(REPLACE ";" "," cur "${cur}")
        list(APPEND args "${cur}")
        break()
      endif()
    endif()
    if(c STREQUAL "," AND depth EQUAL 0 AND paren EQUAL 1)
      string(STRIP "${cur}" cur)
      string(REPLACE ";" "," cur "${cur}")
      list(APPEND args "${cur}")
      set(cur "")
    else()
      string(APPEND cur "${c}")
    endif()
    math(EXPR i "${i} + 1")
  endwhile()
  set(${out} "${args}" PARENT_SCOPE)
endfunction()

set(HTTPD_ALL_MODULES "")
file(GLOB HTTPD_M4_FILES ${CMAKE_CURRENT_SOURCE_DIR}/modules/*/config*.m4
                         ${CMAKE_CURRENT_SOURCE_DIR}/modules/*/*/config*.m4)
# The order of build/config-stubs: by the number after "config" (none
# first), then by path.  Modules resolve each other's symbols when loaded,
# so this order (mod_dav before mod_dav_fs) also goes into httpd.conf.
set(keyed "")
foreach(m4 ${HTTPD_M4_FILES})
  string(REGEX REPLACE ".*/config([0-9]*)\\.m4$" "\\1" num "${m4}")
  list(APPEND keyed "${num}0 ${m4}")
endforeach()
list(SORT keyed)
list(TRANSFORM keyed REPLACE "^[0-9]+ " "")
set(HTTPD_M4_FILES ${keyed})
foreach(m4 ${HTTPD_M4_FILES})
  file(READ ${m4} text)
  string(REGEX MATCH "APACHE_MODPATH_INIT\\(([^)]*)\\)" _ "${text}")
  set(modpath "${CMAKE_MATCH_1}")
  if(modpath STREQUAL "" OR modpath MATCHES "^arch/(win32|netware|os2)")
    continue()
  endif()
  # name_objs="a.lo dnl
  # b.lo"  -- the first definition of each, with dnl line joins removed.
  # Double or single quotes (session/config.m4 uses '...').
  string(REGEX MATCHALL "[a-z0-9_]+_obj[a-z]*=(\"[^\"]*\"|'[^']*')" defs "${text}")
  foreach(def ${defs})
    string(REGEX MATCH "^([a-z0-9_]+)=[\"']([^\"']*)[\"']" _ "${def}")
    set(var "${CMAKE_MATCH_1}")
    string(REGEX REPLACE "dnl[ \t]*\n" " " val "${CMAKE_MATCH_2}")
    if(NOT DEFINED m4var_${var} AND NOT val MATCHES "\\$")
      set(m4var_${var} "${val}")
    endif()
  endforeach()
  # Each APACHE_MODULE(name, help, objects, struct, default, config) call.
  set(offset 0)
  while(TRUE)
    string(SUBSTRING "${text}" ${offset} -1 rest)
    string(REGEX MATCH "(^|\n)[ \t]*APACHE_MODULE\\(" found "${rest}")
    if(found STREQUAL "")
      break()
    endif()
    string(FIND "${rest}" "${found}" rel)
    string(LENGTH "${found}" flen)
    math(EXPR start "${offset} + ${rel} + ${flen}")
    httpd_m4_args("${text}" ${start} args)
    math(EXPR offset "${start} + 1")
    list(GET args 0 name)
    # A module declared twice sits in the two arms of an if/else (cgi and
    # cgid in generators/config5.m4): the first, threaded-MPM arm wins.
    if(name IN_LIST HTTPD_ALL_MODULES)
      continue()
    endif()
    list(LENGTH args nargs)
    set(objs "")
    set(default "no")
    if(nargs GREATER 2)
      list(GET args 2 objs)
    endif()
    if(nargs GREATER 4)
      list(GET args 4 default)
    endif()
    string(REGEX REPLACE "^\\[(.*)\\]$" "\\1" default "${default}")
    if(default STREQUAL "$enable_so")
      set(default "static")
    elseif(default STREQUAL "$unixd_mods_enable")
      set(default "yes")
    elseif(default MATCHES "^\\$")
      set(default "most")
    endif()
    # Sources: the default single file, or the objects list.
    set(srcs "")
    if(objs STREQUAL "")
      set(srcs "mod_${name}.c")
    else()
      string(REGEX REPLACE "dnl[ \t]*\n" " " objs "${objs}")
      separate_arguments(objs UNIX_COMMAND "${objs}")
      foreach(o ${objs})
        if(o MATCHES "^\\$([a-z0-9_]+)$")
          separate_arguments(o UNIX_COMMAND "${m4var_${CMAKE_MATCH_1}}")
        endif()
        foreach(oo ${o})
          if(oo MATCHES "\\.lo$")
            # A module converted to C++ has the .cpp file in place of the
            # .c file; config.m4 still names the object (ssl_util_ssl.lo).
            string(REGEX REPLACE "\\.lo$" "" stem "${oo}")
            if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/modules/${modpath}/${stem}.cpp")
              set(oo "${stem}.cpp")
            else()
              set(oo "${stem}.c")
            endif()
            list(APPEND srcs "${oo}")
          endif()
        endforeach()
      endforeach()
    endif()
    set(full "")
    foreach(s ${srcs})
      list(APPEND full "${CMAKE_CURRENT_SOURCE_DIR}/modules/${modpath}/${s}")
    endforeach()
    list(APPEND HTTPD_ALL_MODULES ${name})
    set(HTTPD_MOD_${name}_SOURCES "${full}")
    set(HTTPD_MOD_${name}_DEFAULT "${default}")
  endwhile()
endforeach()

# C++ sources (the C++ mod_ssl) build as C++17, without exceptions or
# RTTI.  The C++ compiler is needed only when a module has a .cpp source.
set(HTTPD_HAVE_CXX_SOURCES FALSE)
foreach(name ${HTTPD_ALL_MODULES})
  if(HTTPD_MOD_${name}_SOURCES MATCHES "\\.cpp(;|$)")
    set(HTTPD_HAVE_CXX_SOURCES TRUE)
  endif()
endforeach()
if(HTTPD_HAVE_CXX_SOURCES)
  enable_language(CXX)
endif()

# Requirements of modules whose configure checks look for a library.  A
# module that maps to a variable which is false is skipped.  Modules not
# listed need only APR, APR-util and PCRE.  HTTPD_HAVE_* are set in
# HttpdModuleDeps.cmake.
set(HTTPD_UNIX_MODULE_REQUIRES
  ssl:OPENSSL_FOUND  deflate:ZLIB_FOUND  systemd:SYSTEMD_FOUND)
foreach(m md http2 proxy_http2 brotli lua proxy_html xml2enc ldap
          authnz_ldap session_crypto socache_dc privileges)
  list(APPEND HTTPD_UNIX_MODULE_REQUIRES ${m}:HTTPD_HAVE_${m})
endforeach()
list(APPEND HTTPD_UNIX_MODULE_REQUIRES
  # Windows only, or not part of 2.4.x's Unix build.
  firehose:FALSE  tls:FALSE  isapi:FALSE
  # Built into the httpd binary, below.
  http:FALSE  so:FALSE)

function(httpd_module_wanted name out)
  set(${out} FALSE PARENT_SCOPE)
  set(d "${HTTPD_MOD_${name}_DEFAULT}")
  if(HTTPD_MODULES STREQUAL "few")
    if(NOT d STREQUAL "yes")
      return()
    endif()
  elseif(HTTPD_MODULES STREQUAL "most")
    if(NOT d MATCHES "^(yes|most)$")
      return()
    endif()
  elseif(HTTPD_MODULES STREQUAL "all")
    if(d STREQUAL "static")
      return()
    endif()
  elseif(NOT name IN_LIST HTTPD_MODULES)
    return()
  endif()
  if(name IN_LIST HTTPD_MODULES_DISABLE)
    message(STATUS "Module ${name}: skipped (HTTPD_MODULES_DISABLE)")
    return()
  endif()
  foreach(req ${HTTPD_UNIX_MODULE_REQUIRES})
    if(req MATCHES "^${name}:(.*)$")
      set(v "${CMAKE_MATCH_1}")
      if(NOT ${v})
        message(STATUS "Module ${name}: skipped (needs ${v})")
        return()
      endif()
    endif()
  endforeach()
  set(${out} TRUE PARENT_SCOPE)
endfunction()

# Extra settings for the modules which need them.
set(HTTPD_MOD_ssl_LIBS OpenSSL::SSL OpenSSL::Crypto)
set(HTTPD_MOD_deflate_LIBS ZLIB::ZLIB)
set(HTTPD_MOD_systemd_LIBS PkgConfig::SYSTEMD)

set(HTTPD_BUILT_MODULES "")
function(httpd_add_module name)
  set(target mod_${name})
  add_library(${target} MODULE ${ARGN})
  set_target_properties(${target} PROPERTIES PREFIX "" SUFFIX ".so")
  target_link_libraries(${target} PRIVATE httpd_common ${HTTPD_MOD_${name}_LIBS})
  target_compile_definitions(${target} PRIVATE ${HTTPD_MOD_${name}_DEFS})
  target_include_directories(${target} PRIVATE ${HTTPD_MOD_${name}_INCLUDES})
  add_dependencies(${target} test_char_header)
  if(HTTPD_MOD_${name}_SOURCES MATCHES "\\.cpp(;|$)")
    set_target_properties(${target} PROPERTIES
      CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    target_compile_options(${target} PRIVATE
      $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
      $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>)
  endif()
  if(APPLE)
    # Resolve server symbols when httpd loads the module, as libtool does.
    target_link_options(${target} PRIVATE -undefined dynamic_lookup)
  endif()
  install(TARGETS ${target} LIBRARY DESTINATION ${rel_libexecdir})
endfunction()

foreach(name ${HTTPD_ALL_MODULES})
  httpd_module_wanted(${name} wanted)
  if(NOT wanted)
    continue()
  endif()
  httpd_add_module(${name} ${HTTPD_MOD_${name}_SOURCES})
  list(APPEND HTTPD_BUILT_MODULES ${name})
endforeach()

foreach(mpm ${HTTPD_MPMS})
  httpd_add_module(mpm_${mpm} ${CMAKE_CURRENT_SOURCE_DIR}/server/mpm/${mpm}/${mpm}.c)
endforeach()
if(NOT HTTPD_MPM IN_LIST HTTPD_MPMS)
  message(FATAL_ERROR "HTTPD_MPM (${HTTPD_MPM}) must be one of HTTPD_MPMS (${HTTPD_MPMS})")
endif()

# ---------------------------------------------------------------- httpd

set(HTTPD_STATIC_MODULES so http)
generate_builtin_modules_c(${HTTPD_GEN}/modules.c "${HTTPD_STATIC_MODULES}")

set(HTTPD_SERVER_SOURCES
  config.c log.c main.c vhost.c util.c util_fcgi.c
  util_script.c util_md5.c util_cfgtree.c util_ebcdic.c util_time.c
  connection.c listen.c util_mutex.c
  mpm_common.c mpm_unix.c mpm_fdqueue.c
  util_charset.c util_cookies.c util_debug.c util_xml.c
  util_filter.c util_pcre.c util_regex.c
  scoreboard.c error_bucket.c protocol.c core.c request.c ssl.c provider.c
  eoc_bucket.c eor_bucket.c core_filters.c
  util_expr_parse.c util_expr_scan.c util_expr_eval.c buildmark.c)
list(TRANSFORM HTTPD_SERVER_SOURCES PREPEND ${CMAKE_CURRENT_SOURCE_DIR}/server/)
set(HTTPD_HTTP_SOURCES
  http_core.c http_protocol.c http_request.c http_filters.c
  chunk_filter.c byterange_filter.c http_etag.c)
list(TRANSFORM HTTPD_HTTP_SOURCES PREPEND ${CMAKE_CURRENT_SOURCE_DIR}/modules/http/)

# server/exports.c references every function the server and APR export,
# so that all of them are linked in for modules; built as in
# server/Makefile.in.
find_program(AWK NAMES gawk mawk nawk awk REQUIRED)
file(GLOB HTTPD_EXPORT_HEADERS ${CMAKE_CURRENT_SOURCE_DIR}/include/*.h
                               ${CMAKE_CURRENT_SOURCE_DIR}/os/unix/*.h)
list(APPEND HTTPD_EXPORT_HEADERS ${CMAKE_CURRENT_SOURCE_DIR}/server/mpm_fdqueue.h)
foreach(d ${APR_INCLUDE_DIRS})
  file(GLOB h ${d}/apr.h ${d}/apu.h ${d}/apr_*.h ${d}/apu_*.h)
  list(APPEND HTTPD_EXPORT_HEADERS ${h})
endforeach()
list(REMOVE_DUPLICATES HTTPD_EXPORT_HEADERS)
list(SORT HTTPD_EXPORT_HEADERS)
add_custom_command(
  OUTPUT ${HTTPD_GEN}/server/exports.c
  COMMAND ${AWK} -f ${CMAKE_CURRENT_SOURCE_DIR}/build/make_exports.awk
          ${HTTPD_EXPORT_HEADERS} > ${HTTPD_GEN}/server/exports.c
  DEPENDS ${HTTPD_EXPORT_HEADERS} ${CMAKE_CURRENT_SOURCE_DIR}/build/make_exports.awk
  COMMENT "Generating exports.c")

add_executable(httpd
  ${HTTPD_SERVER_SOURCES} ${HTTPD_HTTP_SOURCES} ${HTTPD_GEN}/server/exports.c
  ${CMAKE_CURRENT_SOURCE_DIR}/os/unix/unixd.c
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/core/mod_so.c
  ${HTTPD_GEN}/modules.c)
add_dependencies(httpd test_char_header)
# Modules resolve the server's symbols from the executable.
set_target_properties(httpd PROPERTIES ENABLE_EXPORTS ON)
target_link_libraries(httpd PRIVATE httpd_common ${APR_LINK} Threads::Threads ${CMAKE_DL_LIBS})
install(TARGETS httpd RUNTIME DESTINATION ${rel_sbindir})

# ---------------------------------------------------------------- install

install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/docs/conf/mime.types
        ${CMAKE_CURRENT_SOURCE_DIR}/docs/conf/magic
        DESTINATION ${rel_sysconfdir})
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/include/
        ${HTTPD_GEN}/include/
        DESTINATION ${rel_includedir} FILES_MATCHING PATTERN "*.h")
install(DIRECTORY DESTINATION ${rel_logfiledir})
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/docs/docroot/ DESTINATION ${rel_htdocsdir})
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/docs/error/ DESTINATION ${rel_errordir})
install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/docs/icons/ DESTINATION ${rel_iconsdir})

# conf/httpd.conf: LoadModule lines for every module built, uncommented for
# the MPM and the "few" set (configure's default for a shared build).
set(load "")
foreach(name ${HTTPD_BUILT_MODULES})
  if(HTTPD_MOD_${name}_DEFAULT STREQUAL "yes")
    string(APPEND load "LoadModule ${name}_module ${rel_libexecdir}/mod_${name}.so\n")
  else()
    string(APPEND load "#LoadModule ${name}_module ${rel_libexecdir}/mod_${name}.so\n")
  endif()
endforeach()
foreach(mpm ${HTTPD_MPMS})
  if(mpm STREQUAL HTTPD_MPM)
    string(PREPEND load "LoadModule mpm_${mpm}_module ${rel_libexecdir}/mod_mpm_${mpm}.so\n")
  else()
    string(PREPEND load "#LoadModule mpm_${mpm}_module ${rel_libexecdir}/mod_mpm_${mpm}.so\n")
  endif()
endforeach()
# httpd.conf and extra/*.conf from docs/conf/*.in, with configure's
# substitutions (@exp_*@, @rel_*@) and those of "make install"
# (@@ServerRoot@@, @@Port@@, @@SSLPort@@, @@LoadModule@@).  As "make
# install" does, each goes to conf/original/ and, only if not there yet,
# to conf/, so local changes survive a reinstall.
file(GLOB HTTPD_CONF_IN RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}/docs/conf
     ${CMAKE_CURRENT_SOURCE_DIR}/docs/conf/httpd.conf.in
     ${CMAKE_CURRENT_SOURCE_DIR}/docs/conf/extra/*.conf.in)
set(HTTPD_CONF_FILES "")
foreach(in ${HTTPD_CONF_IN})
  string(REGEX REPLACE "\\.in$" "" out "${in}")
  file(READ ${CMAKE_CURRENT_SOURCE_DIR}/docs/conf/${in} conf)
  string(REPLACE "@@LoadModule@@" "${load}" conf "${conf}")
  string(REPLACE "@@ServerRoot@@" "${prefix}" conf "${conf}")
  string(REPLACE "@@Port@@" "${HTTPD_PORT}" conf "${conf}")
  string(REPLACE "@@SSLPort@@" "${HTTPD_SSLPORT}" conf "${conf}")
  foreach(v exp_cgidir exp_errordir exp_htdocsdir exp_iconsdir exp_logfiledir
            exp_manualdir exp_runtimedir exp_sysconfdir
            rel_logfiledir rel_runtimedir rel_sysconfdir)
    string(REPLACE "@${v}@" "${${v}}" conf "${conf}")
  endforeach()
  file(WRITE ${HTTPD_GEN}/conf/${out} "${conf}")
  get_filename_component(sub "${out}" DIRECTORY)
  install(FILES ${HTTPD_GEN}/conf/${out}
          DESTINATION ${rel_sysconfdir}/original/${sub})
  list(APPEND HTTPD_CONF_FILES ${out})
endforeach()
install(CODE "
  foreach(f ${HTTPD_CONF_FILES})
    set(dest \"\$ENV{DESTDIR}${exp_sysconfdir}/\${f}\")
    if(NOT EXISTS \"\${dest}\")
      message(STATUS \"Installing: \${dest}\")
      configure_file(\"${HTTPD_GEN}/conf/\${f}\" \"\${dest}\" COPYONLY)
    endif()
  endforeach()")

include(${CMAKE_CURRENT_LIST_DIR}/HttpdApxs.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/HttpdSupport.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/HttpdTests.cmake)

list(LENGTH HTTPD_BUILT_MODULES nmods)
message(STATUS "")
message(STATUS "httpd Unix CMake build: ${nmods} modules (${HTTPD_MODULES}), MPMs ${HTTPD_MPMS}")
message(STATUS "  install prefix ........ : ${CMAKE_INSTALL_PREFIX}")
if(OPENSSL_FOUND)
  message(STATUS "  mod_ssl ............... : ${HTTPD_TLS_NAME}")
else()
  message(STATUS "  mod_ssl ............... : no TLS library found")
endif()
if(PERL_EXECUTABLE)
  message(STATUS "  apxs .................. : ${exp_bindir}/apxs")
else()
  message(STATUS "  apxs .................. : not installed (perl not found)")
endif()
message(STATUS "  modules ............... : ${HTTPD_BUILT_MODULES}")
