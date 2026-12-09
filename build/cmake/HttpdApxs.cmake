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
# apxs and the files it needs, for the Unix CMake build (included from
# HttpdUnix.cmake).  Installs what "make install" installs for building
# modules outside the tree: bin/apxs, build/config_vars.mk (in its
# installed, sanitized form), build/rules.mk and the other build/*.mk,
# build/instdso.sh, build/mkdir.sh, build/install.sh, and the public
# headers.  apxs itself is support/apxs.in, unchanged; it compiles and
# links with APR's libtool, as with autotools.

find_program(PERL_EXECUTABLE perl)
if(NOT PERL_EXECUTABLE)
  message(WARNING "perl not found: apxs will not be installed")
endif()

# Version and module magic number, for HTTPD_VERSION and HTTPD_MMN.
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/include/ap_release.h rel
     REGEX "^#define AP_SERVER_(MAJORVERSION|MINORVERSION|PATCHLEVEL)_NUMBER")
foreach(part MAJORVERSION MINORVERSION PATCHLEVEL)
  string(REGEX MATCH "AP_SERVER_${part}_NUMBER +([0-9]+)" m "${rel}")
  set(v_${part} "${CMAKE_MATCH_1}")
endforeach()
set(HTTPD_VERSION "${v_MAJORVERSION}.${v_MINORVERSION}.${v_PATCHLEVEL}")
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/include/ap_mmn.h mmn
     REGEX "^#define MODULE_MAGIC_NUMBER_MAJOR")
string(REGEX MATCH "([0-9]+)" HTTPD_MMN "${mmn}")

# The layout variables in configure's form: each relative to the variable
# it is relative to in config.layout's "Apache" layout.
set(rel_libdir "lib")
set(exp_libdir "${prefix}/lib")
foreach(entry
    "datadir:prefix" "localstatedir:prefix" "mandir:prefix"
    "includedir:prefix" "sysconfdir:prefix"
    "bindir:exec_prefix" "sbindir:exec_prefix" "libdir:exec_prefix"
    "libexecdir:exec_prefix"
    "cgidir:datadir" "htdocsdir:datadir" "manualdir:datadir"
    "errordir:datadir" "iconsdir:datadir" "installbuilddir:datadir"
    "logfiledir:localstatedir" "runtimedir:localstatedir"
    "proxycachedir:localstatedir")
  string(REPLACE ":" ";" pair "${entry}")
  list(GET pair 0 name)
  list(GET pair 1 base)
  # The path below the base: rel_<name> less the base's own rel_ path.
  set(sub "${rel_${name}}")
  if(DEFINED rel_${base} AND NOT rel_${base} STREQUAL "")
    string(REGEX REPLACE "^${rel_${base}}/?" "" sub "${sub}")
  endif()
  if(sub STREQUAL "")
    set(HTTPD_APXS_${name} "\${${base}}")
  else()
    set(HTTPD_APXS_${name} "\${${base}}/${sub}")
  endif()
endforeach()

# Compiler and flags.  The build type's flags stand in for configure's
# CFLAGS; APR's own flags (-DLINUX, -D_REENTRANT, -DDARWIN ...) are
# EXTRA_CPPFLAGS, as configure sets them.
string(TOUPPER "${CMAKE_BUILD_TYPE}" bt)
string(STRIP "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${bt}}" HTTPD_APXS_CFLAGS)
# Modules built with apxs get the server's sanitizers too (HTTPD_SANITIZE).
if(HTTPD_SANITIZE_FLAGS)
  list(JOIN HTTPD_SANITIZE_FLAGS " " san)
  string(STRIP "${HTTPD_APXS_CFLAGS} ${san}" HTTPD_APXS_CFLAGS)
  set(HTTPD_APXS_LDFLAGS "-fsanitize=${HTTPD_SANITIZE}")
else()
  set(HTTPD_APXS_LDFLAGS "")
endif()
list(JOIN APR_COMPILE_OPTIONS " " HTTPD_APXS_EXTRA_CPPFLAGS)
set(inc ${APR_INCLUDES} ${APU_INCLUDES})
foreach(dir ${PCRE2_INCLUDE_DIRS})
  list(APPEND inc "-I${dir}")
endforeach()
list(REMOVE_DUPLICATES inc)
list(JOIN inc " " HTTPD_APXS_EXTRA_INCLUDES)
list(JOIN PCRE2_LDFLAGS " " HTTPD_APXS_PCRE_LIBS)
if(CMAKE_CXX_COMPILER)
  set(HTTPD_APXS_CXX "${CMAKE_CXX_COMPILER}")
else()
  set(HTTPD_APXS_CXX "")
endif()
if(APPLE)
  set(HTTPD_APXS_SHLIBPATH_VAR DYLD_LIBRARY_PATH)
else()
  set(HTTPD_APXS_SHLIBPATH_VAR LD_LIBRARY_PATH)
endif()

# What config_vars.sh asks the installed ap?-config scripts for.
function(httpd_apxs_query out tool)
  execute_process(COMMAND ${tool} ${ARGN} OUTPUT_VARIABLE v
                  OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE rc)
  if(NOT rc EQUAL 0)
    message(FATAL_ERROR "${tool} ${ARGN} failed")
  endif()
  set(${out} "${v}" PARENT_SCOPE)
endfunction()
httpd_apxs_query(HTTPD_APXS_LIBTOOL ${APR_CONFIG} --apr-libtool)
httpd_apxs_query(HTTPD_APXS_APR_BINDIR ${APR_CONFIG} --bindir)
httpd_apxs_query(HTTPD_APXS_APR_INCLUDEDIR ${APR_CONFIG} --includedir)
httpd_apxs_query(HTTPD_APXS_APU_BINDIR ${APU_CONFIG} --bindir)
httpd_apxs_query(HTTPD_APXS_APU_INCLUDEDIR ${APU_CONFIG} --includedir)
httpd_apxs_query(HTTPD_APXS_APU_VERSION ${APU_CONFIG} --version)

configure_file(${CMAKE_CURRENT_SOURCE_DIR}/build/cmake/config_vars.mk.in
               ${HTTPD_GEN}/build/config_vars.mk @ONLY)

# build/rules.mk, as configure writes it for GNU make and BSD make alike.
set(ap_make_include "include")
set(ap_make_delimiter "")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/build/rules.mk.in
               ${HTTPD_GEN}/build/rules.mk @ONLY)

install(FILES ${HTTPD_GEN}/build/config_vars.mk ${HTTPD_GEN}/build/rules.mk
        ${CMAKE_CURRENT_SOURCE_DIR}/build/library.mk
        ${CMAKE_CURRENT_SOURCE_DIR}/build/ltlib.mk
        ${CMAKE_CURRENT_SOURCE_DIR}/build/program.mk
        ${CMAKE_CURRENT_SOURCE_DIR}/build/special.mk
        DESTINATION ${rel_installbuilddir})
install(PROGRAMS ${CMAKE_CURRENT_SOURCE_DIR}/build/instdso.sh
        ${CMAKE_CURRENT_SOURCE_DIR}/build/mkdir.sh
        ${CMAKE_CURRENT_SOURCE_DIR}/build/install.sh
        DESTINATION ${rel_installbuilddir})

if(PERL_EXECUTABLE)
  set(perlbin "${PERL_EXECUTABLE}")
  set(MOD_SO_ENABLED "yes")
  configure_file(${CMAKE_CURRENT_SOURCE_DIR}/support/apxs.in
                 ${HTTPD_GEN}/apxs @ONLY)
  install(PROGRAMS ${HTTPD_GEN}/apxs DESTINATION ${rel_bindir})
endif()

# The headers "make install" installs besides include/*.h (Makefile.in's
# INSTALL_HEADERS): os.h, which ap_config.h includes, and the headers of
# modules that other modules use.
install(FILES
  ${CMAKE_CURRENT_SOURCE_DIR}/os/unix/os.h
  ${CMAKE_CURRENT_SOURCE_DIR}/os/unix/unixd.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/arch/unix/mod_unixd.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/core/mod_so.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/core/mod_watchdog.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/cache/mod_cache.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/cache/cache_common.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/database/mod_dbd.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/dav/main/mod_dav.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/http2/mod_http2.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/filters/mod_include.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/filters/mod_xml2enc.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/generators/mod_cgi.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/generators/mod_status.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/loggers/mod_log_config.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/mappers/mod_rewrite.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/proxy/mod_proxy.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/session/mod_session.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/ssl/mod_ssl.h
  ${CMAKE_CURRENT_SOURCE_DIR}/modules/ssl/mod_ssl_openssl.h
  DESTINATION ${rel_includedir})
