include_guard(GLOBAL)
if(CMAKE_VERSION VERSION_LESS 3.25)
  message(FATAL_ERROR "The optional pinned emp libraries require CMake 3.25")
endif()
enable_language(CXX)
enable_language(ASM)
include(FetchContent)
foreach(opt EMP_TOOL_BUILD_TESTS EMP_TOOL_BUILD_TOOLS EMP_TOOL_BUILD_BENCHMARKS
            EMP_TOOL_INSTALL EMP_OT_BUILD_TESTS EMP_OT_INSTALL EMP_OT_AUTO_TUNE
            EMP_AG_BUILD_TESTS EMP_AG_BUILD_EXAMPLES EMP_AG_BUILD_BENCHES EMP_AG_INSTALL
            EMP_AG_TEST_HOOKS)
  set(${opt} OFF CACHE BOOL "" FORCE)
endforeach()
set(_emp_tool_patches
  "${CMAKE_CURRENT_LIST_DIR}/patches/emp-tool-transcript.patch")
set(_emp_ot_patches
  "${CMAKE_CURRENT_LIST_DIR}/patches/emp-ot-per-tree-check.patch,${CMAKE_CURRENT_LIST_DIR}/patches/emp-ot-silent-ferret-cache.patch")
set(_emp_ag_patches
  "${CMAKE_CURRENT_LIST_DIR}/patches/emp-ag-silent-ferret-cache.patch,${CMAKE_CURRENT_LIST_DIR}/patches/emp-ag-star-triples.patch")
set(_emp_tool_pin a86af26cce26081565f66f76508a75358c6d54ba)
set(_emp_ot_pin 5215f259f9fddac0f05f98b858ec056fa5d8d6e9)
set(_emp_ag_pin 2f7c1e903e1cc86149a89e20d3ac0e5df378d616)
FetchContent_Declare(emp-tool GIT_REPOSITORY https://github.com/emp-toolkit/emp-tool.git
  GIT_TAG ${_emp_tool_pin} OVERRIDE_FIND_PACKAGE
  PATCH_COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR>
    -DPINNED_COMMIT=${_emp_tool_pin}
    "-DPATCH_FILES=${_emp_tool_patches}"
    -P ${CMAKE_CURRENT_LIST_DIR}/apply_emp_patch.cmake)
FetchContent_Declare(emp-ot GIT_REPOSITORY https://github.com/emp-toolkit/emp-ot.git
  GIT_TAG ${_emp_ot_pin} OVERRIDE_FIND_PACKAGE
  PATCH_COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR>
    -DPINNED_COMMIT=${_emp_ot_pin}
    "-DPATCH_FILES=${_emp_ot_patches}"
    -P ${CMAKE_CURRENT_LIST_DIR}/apply_emp_patch.cmake)
FetchContent_Declare(emp-ag GIT_REPOSITORY https://github.com/emp-toolkit/emp-ag.git
  GIT_TAG ${_emp_ag_pin} OVERRIDE_FIND_PACKAGE
  PATCH_COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=<SOURCE_DIR>
    -DPINNED_COMMIT=${_emp_ag_pin}
    "-DPATCH_FILES=${_emp_ag_patches}"
    -P ${CMAKE_CURRENT_LIST_DIR}/apply_emp_patch.cmake)
# FetchContent source overrides skip PATCH_COMMAND. Apply the same patches
# to these caller-provided working trees before any dependency is configured.
function(_verify_emp_stack dep source)
  string(REPLACE "-" "_" _key "${dep}")
  execute_process(COMMAND ${CMAKE_COMMAND}
    "-DSOURCE_DIR=${source}"
    "-DPINNED_COMMIT=${_${_key}_pin}"
    "-DPATCH_FILES=${_${_key}_patches}"
    -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/apply_emp_patch.cmake"
    COMMAND_ERROR_IS_FATAL ANY)
endfunction()
foreach(dep emp-tool emp-ot emp-ag)
  string(TOUPPER "${dep}" dep_upper)
  if(FETCHCONTENT_SOURCE_DIR_${dep_upper})
    _verify_emp_stack("${dep}" "${FETCHCONTENT_SOURCE_DIR_${dep_upper}}")
  endif()
endforeach()
FetchContent_MakeAvailable(emp-tool emp-ot emp-ag)
# Cached FetchContent populations can skip PATCH_COMMAND on reconfiguration.
# Recheck their content too, rather than trusting only the pinned HEAD.
foreach(dep emp-tool emp-ot emp-ag)
  _verify_emp_stack("${dep}" "${${dep}_SOURCE_DIR}")
endforeach()
