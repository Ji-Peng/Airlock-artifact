# OpenSSL 3 provider module ("airlock") for two-party threshold ML-KEM.
if(OpenSSL_FOUND AND TARGET tdec_requester)
  # Ensure static libraries linked into the provider module are PIC.
  set_target_properties(
    gc tdec_net tdec_store tdec_lattice tdec_online
    mlkem512 mlkem768 mlkem1024 tdec_requester
    PROPERTIES POSITION_INDEPENDENT_CODE ON)

  add_library(airlock_provider MODULE
    provider/airlock_prov.c
    provider/airlock_conf.c
    provider/airlock_keymgmt.c
    provider/airlock_kem.c
    provider/airlock_store.c)
  set_target_properties(airlock_provider PROPERTIES
    PREFIX ""
    OUTPUT_NAME "airlock")
  target_include_directories(airlock_provider PRIVATE provider)
  target_compile_features(airlock_provider PRIVATE c_std_11)
  target_compile_options(airlock_provider PRIVATE -Wall -Wextra -Wpedantic)
  target_link_libraries(airlock_provider PRIVATE tdec_requester OpenSSL::Crypto)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(airlock_provider PRIVATE
      "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/provider/airlock.lds")
  endif()

  add_executable(airlock_provider_demo provider/demo.c)
  target_compile_features(airlock_provider_demo PRIVATE c_std_11)
  target_compile_options(airlock_provider_demo PRIVATE -Wall -Wextra -Wpedantic)
  target_link_libraries(airlock_provider_demo PRIVATE tdec_requester OpenSSL::Crypto)

  if(BUILD_TESTING AND Python3_FOUND AND TARGET airlockd)
    add_test(NAME provider_demo_512
      COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/repro/provider_demo.sh
        --paramset 512 --slots 2 --workers 4
        --build-dir ${CMAKE_BINARY_DIR}
        --circuit-dir ${CMAKE_BINARY_DIR}/online_circuits)
    set_tests_properties(provider_demo_512 PROPERTIES TIMEOUT 120 RUN_SERIAL TRUE)
  endif()
endif()
