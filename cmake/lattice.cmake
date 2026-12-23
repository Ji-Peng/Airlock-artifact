add_library(tdec_lattice STATIC
  src/lattice/lattice.c
  src/lattice/mlkem_wrap.c)
target_include_directories(tdec_lattice PUBLIC src/lattice)
target_compile_features(tdec_lattice PUBLIC c_std_11)
target_compile_options(tdec_lattice PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(tdec_lattice PRIVATE mlkem512 mlkem768 mlkem1024)

if(GC_SANITIZE)
  target_compile_options(tdec_lattice PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(tdec_lattice PUBLIC -fsanitize=address,undefined)
endif()

if(BUILD_TESTING)
  add_executable(tdec_test_lattice tests/lattice/test_lattice.c)
  target_link_libraries(tdec_test_lattice PRIVATE tdec_lattice mlkem512 mlkem768 mlkem1024)
  target_compile_options(tdec_test_lattice PRIVATE -Wall -Wextra -Wpedantic)
  if(Python3_FOUND)
    add_test(
      NAME lattice
      COMMAND ${Python3_EXECUTABLE}
              ${CMAKE_CURRENT_SOURCE_DIR}/tests/lattice/run_lattice_tests.py
              ${CMAKE_CROSSCOMPILING_EMULATOR}
              $<TARGET_FILE:tdec_test_lattice>
              ${CMAKE_CURRENT_SOURCE_DIR}
    )
  else()
    add_test(NAME lattice COMMAND tdec_test_lattice)
  endif()
endif()

add_executable(lattice_bench bench/lattice/bench_lattice.c)
target_link_libraries(lattice_bench PRIVATE tdec_lattice mlkem512 mlkem768 mlkem1024)
target_compile_options(lattice_bench PRIVATE -Wall -Wextra -Wpedantic)
