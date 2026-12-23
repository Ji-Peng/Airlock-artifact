include(cmake/emp.cmake)
add_library(prep STATIC src/prep/prep.cpp src/prep/rows.c)
target_compile_features(prep PRIVATE cxx_std_20)
target_include_directories(prep PUBLIC src/prep)
target_link_libraries(prep PUBLIC gc PRIVATE emp-ag::emp-ag)
if(BUILD_TESTING)
  add_executable(prep_plan tests/prep/plan.c)
  target_link_libraries(prep_plan PRIVATE prep)
  add_test(NAME prep_plan COMMAND prep_plan)
  add_executable(prep_rows tests/prep/rows.c)
  target_link_libraries(prep_rows PRIVATE prep)
  add_test(NAME prep_rows COMMAND prep_rows)
  add_executable(prep_integration tests/prep/integration.cpp)
  target_link_libraries(prep_integration PRIVATE prep tdec_net)
  add_library(prep_hooks STATIC src/prep/prep.cpp src/prep/rows.c)
  target_compile_definitions(prep_hooks PRIVATE EMP_AG_TEST_HOOKS)
  target_include_directories(prep_hooks PUBLIC src/prep)
  target_link_libraries(prep_hooks PUBLIC gc PRIVATE emp-ag::emp-ag)
  add_executable(prep_pins tests/prep/pins.cpp)
  target_link_libraries(prep_pins PRIVATE prep_hooks)
  add_test(NAME prep_pins COMMAND prep_pins)
  add_executable(prep_adversarial tests/prep/integration.cpp)
  target_link_libraries(prep_adversarial PRIVATE prep_hooks tdec_net)
  add_executable(prep_star tests/prep/star.cpp)
  target_link_libraries(prep_star PRIVATE prep)
  add_executable(prep_star_hooks tests/prep/star.cpp)
  target_link_libraries(prep_star_hooks PRIVATE prep_hooks)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME prep_patch_stack
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/patch_stack.py
      --cmake ${CMAKE_COMMAND} --repo ${CMAKE_CURRENT_SOURCE_DIR}
      --source ${emp-ot_SOURCE_DIR} --tool-source ${emp-tool_SOURCE_DIR}
      --ag-source ${emp-ag_SOURCE_DIR})
  set_tests_properties(prep_patch_stack PROPERTIES TIMEOUT 60)
  add_test(NAME prep_star_supervisor
    COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/test_star_supervisor.py)
  foreach(case correct mismatch_star mismatch_fallback no_test_channel)
    add_test(NAME prep_star_${case}
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/run_star.py
        --exe $<TARGET_FILE:prep_star> --case ${case})
    set_tests_properties(prep_star_${case} PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
  endforeach()
  foreach(case prod0 prod1 prod_both recv0 recv1 recv_both zr0 zr1 zr_both
               all_zr0 all_zr1 all_zr_both sac_group0 sac_rho sac_s0 sac_s1 sac_both
               bucket0 bucket1 bucket_both selective_leak)
    add_test(NAME prep_star_hook_${case}
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/run_star.py
        --exe $<TARGET_FILE:prep_star_hooks> --case ${case})
    set_tests_properties(prep_star_hook_${case} PROPERTIES TIMEOUT 180 RUN_SERIAL TRUE)
  endforeach()
  foreach(bit RANGE 0 3)
    add_test(NAME prep_leaky_aux${bit}
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/run.py
        --exe $<TARGET_FILE:prep_integration> --mode aux${bit} --prep leaky)
    set_tests_properties(prep_leaky_aux${bit} PROPERTIES TIMEOUT 240 RUN_SERIAL TRUE)
  endforeach()
  add_test(NAME prep_packed_padding
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/run.py
      --exe $<TARGET_FILE:prep_adversarial> --mode padding --prep bank)
  set_tests_properties(prep_packed_padding PROPERTIES TIMEOUT 240 RUN_SERIAL TRUE)
  foreach(mode krrw wrk mac row row_reverse triple)
    add_test(NAME prep_${mode}
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/run.py
        --exe $<IF:$<STREQUAL:${mode},triple>,$<TARGET_FILE:prep_adversarial>,$<TARGET_FILE:prep_integration>>
        --mode ${mode} --fixture ${CMAKE_CURRENT_BINARY_DIR}/prep-fixture
        --generator ${CMAKE_CURRENT_SOURCE_DIR}/bench/ref/emp_ag_keccak/generate.py)
    set_tests_properties(prep_${mode} PROPERTIES TIMEOUT 240 RUN_SERIAL TRUE)
  endforeach()
  foreach(mode krrw wrk mac row row_reverse leaky_row leaky_window)
    if(mode MATCHES "^leaky_")
      set(leaky_exe prep_adversarial)
    else()
      set(leaky_exe prep_integration)
    endif()
    set(leaky_test prep_leaky_${mode})
    if(mode STREQUAL "leaky_row")
      set(leaky_test prep_leaky_window_low)
    elseif(mode STREQUAL "leaky_window")
      set(leaky_test prep_leaky_window_high)
    endif()
    add_test(NAME ${leaky_test}
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/run.py
        --exe $<TARGET_FILE:${leaky_exe}> --mode ${mode} --prep leaky
        --fixture ${CMAKE_CURRENT_BINARY_DIR}/prep-fixture
        --generator ${CMAKE_CURRENT_SOURCE_DIR}/bench/ref/emp_ag_keccak/generate.py)
    set_tests_properties(${leaky_test} PROPERTIES TIMEOUT 240 RUN_SERIAL TRUE)
  endforeach()
endif()

if(BUILD_TESTING)
  add_executable(prep_ferret_check tests/prep/ferret_check.cpp)
  target_link_libraries(prep_ferret_check PRIVATE emp-ot::emp-ot)
  add_test(NAME ferret_no_tree_cancellation COMMAND prep_ferret_check cancel values)
  set_tests_properties(ferret_no_tree_cancellation PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
  foreach(kind silent silent_b13 plain seeded nested semi silent_semi one_shot one_shot_silent exhaust_plain exhaust_silent)
    add_test(NAME ferret_${kind} COMMAND prep_ferret_check ${kind})
    set_tests_properties(ferret_${kind} PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
  endforeach()
  add_test(NAME ferret_silent_b13_correction_1
    COMMAND prep_ferret_check silent_b13 correction 1)
  set_tests_properties(ferret_silent_b13_correction_1 PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
  foreach(fault correction xprime0 xprime1)
    foreach(kind plain nested one_shot one_shot_silent)
      if(kind STREQUAL "nested")
        set(late_round 3)
      else()
        set(late_round 2)
      endif()
      add_test(NAME ferret_${kind}_${fault}_late
        COMMAND prep_ferret_check ${kind} ${fault} ${late_round})
      set_tests_properties(ferret_${kind}_${fault}_late PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endforeach()
    foreach(round 0 1 2)
      add_test(NAME ferret_${fault}_${round}
        COMMAND prep_ferret_check silent ${fault} ${round})
      set_tests_properties(ferret_${fault}_${round} PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endforeach()
    foreach(kind plain nested)
      add_test(NAME ferret_${kind}_${fault}
        COMMAND prep_ferret_check ${kind} ${fault})
      set_tests_properties(ferret_${kind}_${fault} PROPERTIES TIMEOUT 60 RUN_SERIAL TRUE)
    endforeach()
  endforeach()
endif()

if(BUILD_TESTING)
  foreach(backend native portable)
    add_executable(prep_aes256_${backend} tests/prep/aes256.cpp)
    target_link_libraries(prep_aes256_${backend} PRIVATE emp-tool::emp-tool)
    if(backend STREQUAL "portable")
      target_compile_definitions(prep_aes256_${backend} PRIVATE EMP_AES256_PORTABLE)
    endif()
    add_test(NAME aes256_${backend} COMMAND prep_aes256_${backend})
  endforeach()
endif()

if(BUILD_TESTING)
  add_executable(prep_ferret_plan tests/prep/ferret_plan.cpp)
  target_link_libraries(prep_ferret_plan PRIVATE prep conv tdec_online emp-ag::emp-ag)
  if(Python3_FOUND)
    add_test(NAME prep_ferret_plan_test
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/prep/test_ferret_plan.py
        ${CMAKE_CROSSCOMPILING_EMULATOR}
        $<TARGET_FILE:prep_ferret_plan>
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(prep_ferret_plan_test PROPERTIES TIMEOUT 180)
  endif()
endif()
