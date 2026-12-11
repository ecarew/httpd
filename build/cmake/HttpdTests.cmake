# The pytest suites (test/modules/*, test/pytest_suite) for the Unix CMake
# build: included from HttpdUnix.cmake after HttpdApxs.cmake.
#
# - ${PROJECT_BINARY_DIR}/test/config.ini, from test/pyhttpd/config.ini.in
#   as configure fills it in, but for the installed httpd (pyhttpd tests an
#   install, through its apxs).  The suites write their servers and data to
#   ${PROJECT_BINARY_DIR}/test/gen, not into the source tree.
# - The test clients (test/clients/h2ws, for mod_http2's WebSocket tests),
#   built here into ${PROJECT_BINARY_DIR}/test/clients; config.ini's
#   clients_dir tells pyhttpd to use them and not run make in test/clients,
#   which needs the autoconf build.
#
# test/cmake-unix-pytest.sh runs the suites against the install.

set(HTTPD_TEST_DIR ${PROJECT_BINARY_DIR}/test)

function(httpd_write_pytest_config)
  set(prefix "${CMAKE_INSTALL_PREFIX}")
  set(exec_prefix "${exp_exec_prefix}")
  set(bindir "${exp_bindir}")
  set(sbindir "${exp_sbindir}")
  set(libdir "${exp_libdir}")
  set(libexecdir "${exp_libexecdir}")
  set(APR_BINDIR "${HTTPD_APXS_APR_BINDIR}")
  set(progname "httpd")
  list(JOIN HTTPD_BUILT_MODULES " " DSO_MODULES)
  set(mpms "")
  foreach(mpm ${HTTPD_MPMS})
    list(APPEND mpms mpm_${mpm})
  endforeach()
  list(JOIN mpms " " MPM_MODULES)
  set(abs_srcdir "${CMAKE_CURRENT_SOURCE_DIR}/test/pyhttpd")

  file(READ ${CMAKE_CURRENT_SOURCE_DIR}/test/pyhttpd/config.ini.in ini)
  string(CONFIGURE "${ini}" ini @ONLY)
  string(REGEX REPLACE "\ngen_dir = [^\n]*" "\ngen_dir = ${HTTPD_TEST_DIR}/gen"
         ini "${ini}")
  string(APPEND ini "clients_dir = ${HTTPD_TEST_DIR}/clients\n")
  file(WRITE ${HTTPD_TEST_DIR}/config.ini.tmp "${ini}")
  configure_file(${HTTPD_TEST_DIR}/config.ini.tmp ${HTTPD_TEST_DIR}/config.ini
                 COPYONLY)
endfunction()
httpd_write_pytest_config()

file(MAKE_DIRECTORY ${HTTPD_TEST_DIR}/clients)
if(TARGET mod_http2 AND NGHTTP2_FOUND)
  add_executable(h2ws ${CMAKE_CURRENT_SOURCE_DIR}/test/clients/h2ws.c)
  target_link_libraries(h2ws PRIVATE httpd_common ${APR_LINK}
                        PkgConfig::NGHTTP2)
  set_target_properties(h2ws PROPERTIES
                        RUNTIME_OUTPUT_DIRECTORY ${HTTPD_TEST_DIR}/clients)
endif()
