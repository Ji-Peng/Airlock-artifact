add_library(tdec_online STATIC
  src/online/layout.c
  src/online/dealer.c
  src/online/rejection.c
  src/online/protocol.c
  src/online/witness.c
  src/online/wrkcirc.c)
target_include_directories(tdec_online PUBLIC src/online src/zk src/prep)
# The folded witness uses the carry-less multiplication of the conversion
# proof's GF(2^128) header.
target_include_directories(tdec_online PRIVATE src/conv)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  set_source_files_properties(src/online/witness.c PROPERTIES COMPILE_OPTIONS "-O3;-mpclmul;-msse2")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  set_source_files_properties(src/online/witness.c PROPERTIES COMPILE_OPTIONS "-O3;-march=armv8-a+crypto")
endif()
target_compile_features(tdec_online PUBLIC c_std_11)
target_compile_options(tdec_online PRIVATE -Wall -Wextra -Wpedantic)
find_package(Threads REQUIRED)
target_link_libraries(tdec_online PUBLIC gc tdec_lattice tdec_net tdec_store Threads::Threads PRIVATE mlkem512 mlkem768 mlkem1024)

if(GC_SANITIZE)
  target_compile_options(tdec_online PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(tdec_online PUBLIC -fsanitize=address,undefined)
endif()

add_executable(tdec_online_app apps/tdec_online.c)
set_target_properties(tdec_online_app PROPERTIES OUTPUT_NAME tdec_online)
target_compile_options(tdec_online_app PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(tdec_online_app PRIVATE tdec_online mlkem512 mlkem768 mlkem1024)

if(BUILD_TESTING AND Python3_FOUND)
  add_test(
    NAME online_dealer
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
            ${CMAKE_CROSSCOMPILING_EMULATOR}
            $<TARGET_FILE:tdec_online_app>
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_CURRENT_BINARY_DIR}/online_circuits
  )

  add_executable(store_test_crash tests/store/test_crash.c)
  target_link_libraries(store_test_crash PRIVATE tdec_online mlkem512)
  target_compile_options(store_test_crash PRIVATE -Wall -Wextra -Wpedantic)
  add_test(
    NAME store_crash
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/store/run_crash.py
            ${CMAKE_CROSSCOMPILING_EMULATOR}
            $<TARGET_FILE:store_test_crash>
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_CURRENT_BINARY_DIR}/online_circuits
  )
endif()
