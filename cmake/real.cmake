# Requester and deployment helper library (pure C11, no C++/emp dependency).
if(OpenSSL_FOUND)
  add_library(tdec_requester STATIC
    src/real/deploy.c
    src/real/requester.c)
  target_include_directories(tdec_requester PUBLIC src/real)
  target_compile_features(tdec_requester PUBLIC c_std_11)
  target_compile_options(tdec_requester PRIVATE -Wall -Wextra -O3)
  target_link_libraries(tdec_requester PUBLIC tdec_online OpenSSL::Crypto mlkem512 mlkem768 mlkem1024)
  set_target_properties(tdec_requester PROPERTIES POSITION_INDEPENDENT_CODE ON)

  add_executable(airlock_client apps/airlock_client.c)
  target_compile_options(airlock_client PRIVATE -Wall -Wextra)
  target_link_libraries(airlock_client PRIVATE tdec_requester)
  if(TDEC_NET_MATH_LIB)
    target_link_libraries(airlock_client PRIVATE ${TDEC_NET_MATH_LIB})
  endif()
endif()

# Two-party preprocessing of the online protocol (requires the
# preprocessing, arithmetic MAC and conversion-proof layers).
if(GC_PREP AND TARGET conv AND TARGET prep AND TARGET arith)
  add_library(tdec_real STATIC src/real/real.c src/real/kpke.c)
  target_include_directories(tdec_real PUBLIC src/real)
  target_link_libraries(tdec_real PUBLIC tdec_requester tdec_online conv prep arith OpenSSL::Crypto)
  target_compile_options(tdec_real PRIVATE -Wall -Wextra -O3)

  add_executable(tdec_real_app apps/tdec_real.c)
  set_target_properties(tdec_real_app PROPERTIES OUTPUT_NAME tdec_real)
  target_compile_options(tdec_real_app PRIVATE -Wall -Wextra)
  target_link_libraries(tdec_real_app PRIVATE tdec_real mlkem512 mlkem768 mlkem1024)

  add_executable(airlockd apps/airlockd.c)
  target_compile_options(airlockd PRIVATE -Wall -Wextra -Wpedantic)
  target_link_libraries(airlockd PRIVATE tdec_real)

  if(BUILD_TESTING AND Python3_FOUND)
    add_executable(store_test_real_hwm tests/store/test_real_hwm.c)
    target_link_libraries(store_test_real_hwm PRIVATE tdec_real mlkem512)
    target_compile_options(store_test_real_hwm PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME store_real_hwm
      COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/store/run_crash.py
        ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:store_test_real_hwm>
        ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)

    add_test(NAME keygen_circuit
      COMMAND ${Python3_EXECUTABLE} -m unittest tools.circuits.tests.test_keygen -v)
    set_tests_properties(keygen_circuit PROPERTIES
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} TIMEOUT 120 RUN_SERIAL TRUE)
    foreach(ps 512 768)
      foreach(mode keygen server-requester)
        string(REPLACE "-" "_" test_mode ${mode})
        add_test(NAME real_${test_mode}_${ps}
          COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
            "--test-args=--test --${mode} --paramset ${ps}"
            ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
            ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
        set_tests_properties(real_${test_mode}_${ps} PROPERTIES TIMEOUT 3600 RUN_SERIAL TRUE)
      endforeach()
    endforeach()
    foreach(ps 512 768)
      add_test(NAME real_mode_a_${ps}
        COMMAND ${Python3_EXECUTABLE}
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
          "--test-args=--test --mode A --paramset ${ps}"
          ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
      set_tests_properties(real_mode_a_${ps} PROPERTIES TIMEOUT 180 RUN_SERIAL TRUE)
      add_test(NAME real_mode_a_keygen_${ps}
        COMMAND ${Python3_EXECUTABLE}
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
          "--test-args=--test --mode A --keygen --quick --paramset ${ps}"
          ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
      set_tests_properties(real_mode_a_keygen_${ps} PROPERTIES TIMEOUT 180 RUN_SERIAL TRUE)
      add_test(NAME real_mode_a_server_requester_${ps}
        COMMAND ${Python3_EXECUTABLE}
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
          "--test-args=--test --mode A --server-requester --paramset ${ps}"
          ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
          ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
      set_tests_properties(real_mode_a_server_requester_${ps} PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
    endforeach()
    add_test(NAME real_abort_profile_512
      COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
        "--test-args=--abort-profile --quick --paramset 512"
        ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
        ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(real_abort_profile_512 PROPERTIES
      TIMEOUT 240 RUN_SERIAL TRUE)
    add_test(NAME online_real
      COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
        "--test-args=--test --paramset 512"
        ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
        ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(online_real PROPERTIES TIMEOUT 3600 RUN_SERIAL TRUE)
    add_test(NAME online_real_768
      COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/online/run_online_tests.py
        "--test-args=--test --quick --paramset 768"
        ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:tdec_real_app>
        ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(online_real_768 PROPERTIES TIMEOUT 3600 RUN_SERIAL TRUE)
    add_test(NAME deploy_local_512
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/repro/deploy_local.sh
        --paramset 512 --slots 1 --queries 2 --workers 4
        --interval-ms 8000
        --build-dir ${CMAKE_BINARY_DIR}
        --circuit-dir ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(deploy_local_512 PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
    add_test(NAME deploy_local_512_mode_a
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/repro/deploy_local.sh
        --mode A --paramset 512 --slots 1 --queries 2 --workers 4
        --invalid-fraction 0.5 --interval-ms 8000
        --build-dir ${CMAKE_BINARY_DIR}
        --circuit-dir ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(deploy_local_512_mode_a PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
  endif()
endif()
