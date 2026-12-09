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
# The support programs and scripts, for the Unix CMake build (included
# from HttpdUnix.cmake after HttpdApxs.cmake), as support/Makefile.in and
# support/config.m4 build and install them:
#
#   bindir:  htpasswd htdigest htdbm ab logresolve httxt2dbm dbmmanage
#   sbindir: htcacheclean rotatelogs checkgid fcgistarter apachectl
#            envvars-std envvars, and suexec when mod_suexec is built
#
# All link with APR and APR-util only, plus crypt() for htpasswd and htdbm
# and, for ab, sqrt() and the TLS library when there is one.

function(httpd_add_support name dest)
  add_executable(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE httpd_common ${APR_LINK} Threads::Threads)
  install(TARGETS ${name} RUNTIME DESTINATION ${dest})
endfunction()

set(sup ${CMAKE_CURRENT_SOURCE_DIR}/support)
httpd_add_support(htpasswd ${rel_bindir} ${sup}/htpasswd.c ${sup}/passwd_common.c)
httpd_add_support(htdigest ${rel_bindir} ${sup}/htdigest.c)
httpd_add_support(htdbm ${rel_bindir} ${sup}/htdbm.c ${sup}/passwd_common.c)
httpd_add_support(ab ${rel_bindir} ${sup}/ab.c)
httpd_add_support(logresolve ${rel_bindir} ${sup}/logresolve.c)
httpd_add_support(httxt2dbm ${rel_bindir} ${sup}/httxt2dbm.c)
httpd_add_support(htcacheclean ${rel_sbindir} ${sup}/htcacheclean.c)
httpd_add_support(rotatelogs ${rel_sbindir} ${sup}/rotatelogs.c)
# configure's NONPORTABLE_SUPPORT, built everywhere but MinGW.
httpd_add_support(checkgid ${rel_sbindir} ${sup}/checkgid.c)
httpd_add_support(fcgistarter ${rel_sbindir} ${sup}/fcgistarter.c)

target_link_libraries(htpasswd PRIVATE ${HTTPD_CRYPT_LIBS})
target_link_libraries(htdbm PRIVATE ${HTTPD_CRYPT_LIBS})
target_link_libraries(ab PRIVATE ${HTTPD_MATH_LIBS})
if(OPENSSL_FOUND)
  target_link_libraries(ab PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

# suexec, built when mod_suexec is (other_targets in
# modules/generators/config5.m4), and installed setuid as "make install"
# does with the default INSTALL_SUEXEC=setuid; it takes effect only when
# installed by root.  Its settings are the HTTPD_SUEXEC_* options.
if("suexec" IN_LIST HTTPD_BUILT_MODULES)
  add_executable(suexec ${sup}/suexec.c)
  target_include_directories(suexec PRIVATE ${HTTPD_INCLUDE_DIRS})
  target_compile_options(suexec PRIVATE ${APR_COMPILE_OPTIONS})
  install(TARGETS suexec RUNTIME DESTINATION ${rel_sbindir}
          PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE SETUID
                      GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()

# Scripts, from support/*.in with configure's substitutions.
execute_process(COMMAND ${APR_CONFIG} --shlib-path-var
                OUTPUT_VARIABLE SHLIBPATH_VAR OUTPUT_STRIP_TRAILING_WHITESPACE)
find_program(LYNX_PROGRAM NAMES lynx links elinks)
if(LYNX_PROGRAM)
  get_filename_component(LYNX_PATH "${LYNX_PROGRAM}" NAME)
else()
  set(LYNX_PATH lynx)
endif()
set(PORT "${HTTPD_PORT}")
set(APACHECTL_ULIMIT "ulimit -S -n `ulimit -H -n`")
set(OS_SPECIFIC_VARS "")
set(progname httpd)
configure_file(${sup}/apachectl.in ${HTTPD_GEN}/support/apachectl @ONLY)
configure_file(${sup}/envvars-std.in ${HTTPD_GEN}/support/envvars-std @ONLY)
install(PROGRAMS ${HTTPD_GEN}/support/apachectl DESTINATION ${rel_sbindir})
install(FILES ${HTTPD_GEN}/support/envvars-std DESTINATION ${rel_sbindir})
# envvars is the local copy of envvars-std: installed only if missing.
install(CODE "
  set(envvars \"\$ENV{DESTDIR}${exp_sbindir}/envvars\")
  if(NOT EXISTS \"\${envvars}\")
    message(STATUS \"Installing: \${envvars}\")
    configure_file(\"${HTTPD_GEN}/support/envvars-std\" \"\${envvars}\" COPYONLY)
  endif()")
if(PERL_EXECUTABLE)
  configure_file(${sup}/dbmmanage.in ${HTTPD_GEN}/support/dbmmanage @ONLY)
  install(PROGRAMS ${HTTPD_GEN}/support/dbmmanage DESTINATION ${rel_bindir})
endif()
