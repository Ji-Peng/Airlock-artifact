add_library(tdec_store STATIC
  src/store/store.c
  src/store/counter_file.c
  src/store/counter_peer.c)
target_include_directories(tdec_store PUBLIC src/store)
target_compile_features(tdec_store PUBLIC c_std_11)
target_compile_options(tdec_store PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(tdec_store PUBLIC Threads::Threads)
if(GC_SANITIZE)
  target_compile_options(tdec_store PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(tdec_store PUBLIC -fsanitize=address,undefined)
endif()

if(BUILD_TESTING)
  add_executable(store_test_unit tests/store/test_store.c)
  target_link_libraries(store_test_unit PRIVATE tdec_store)
  target_compile_options(store_test_unit PRIVATE -Wall -Wextra -Wpedantic)
  add_test(NAME store_unit COMMAND store_test_unit)

  add_executable(store_test_throughput tests/store/test_throughput.c)
  target_link_libraries(store_test_throughput PRIVATE tdec_store)
  target_compile_options(store_test_throughput PRIVATE -Wall -Wextra -Wpedantic)
  add_test(NAME store_throughput COMMAND store_test_throughput)
endif()
