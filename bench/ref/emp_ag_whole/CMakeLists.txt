cmake_minimum_required(VERSION 3.25)
project(emp_ag_whole LANGUAGES C CXX ASM)
include(FetchContent)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
foreach(opt EMP_TOOL_BUILD_TESTS EMP_TOOL_BUILD_TOOLS EMP_TOOL_BUILD_BENCHMARKS
            EMP_TOOL_INSTALL EMP_OT_BUILD_TESTS EMP_OT_INSTALL EMP_OT_AUTO_TUNE
            EMP_AG_BUILD_TESTS EMP_AG_BUILD_EXAMPLES EMP_AG_BUILD_BENCHES EMP_AG_INSTALL)
  set(${opt} OFF CACHE BOOL "" FORCE)
endforeach()
set(EMP_AG_OT_BACKEND SilentFerret CACHE STRING "COT backend (SilentFerret or SoftSpoken)")
# Full commits are part of the benchmark definition; never replace with branches.
FetchContent_Declare(emp-tool GIT_REPOSITORY https://github.com/emp-toolkit/emp-tool.git
  GIT_TAG a86af26cce26081565f66f76508a75358c6d54ba OVERRIDE_FIND_PACKAGE)
FetchContent_Declare(emp-ot GIT_REPOSITORY https://github.com/emp-toolkit/emp-ot.git
  GIT_TAG 5215f259f9fddac0f05f98b858ec056fa5d8d6e9 OVERRIDE_FIND_PACKAGE)
FetchContent_Declare(emp-ag GIT_REPOSITORY https://github.com/emp-toolkit/emp-ag.git
  GIT_TAG 2f7c1e903e1cc86149a89e20d3ac0e5df378d616 OVERRIDE_FIND_PACKAGE)
FetchContent_MakeAvailable(emp-tool emp-ot emp-ag)
# Add only timing and phase-mark hooks to three upstream headers, in a build-local overlay.
execute_process(COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/instrument.py
  ${emp-ag_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/overlay COMMAND_ERROR_IS_FATAL ANY)
add_executable(emp_ag_whole main.cpp)
target_include_directories(emp_ag_whole BEFORE PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/overlay)
target_link_libraries(emp_ag_whole PRIVATE emp-ag::emp-ag)
target_compile_options(emp_ag_whole PRIVATE -O3 -DNDEBUG)
