include(CheckCCompilerFlag)
include(CheckCSourceCompiles)

option(TDEC_MLKEM_NATIVE "Enable native SIMD/assembly backends for ML-KEM" ON)

set(_tdec_mlkem_dir "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mlkem-native/mlkem")
set(_tdec_mlkem_use_native OFF)
set(_tdec_mlkem_backend "portable-c")
set(_tdec_mlkem_common_flags "")
set(_tdec_mlkem_c_flags "")
set(_tdec_mlkem_asm_flags "")

if(TDEC_MLKEM_NATIVE)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    set(_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_FLAGS "${_saved_req_flags} -mavx2")
    check_c_source_compiles(
      "int main(void) { __asm__(\"vpxor %%ymm0, %%ymm1, %%ymm2\" ::: \"ymm0\", \"ymm1\", \"ymm2\"); return 0; }"
      TDEC_MLKEM_COMPILER_SUPPORTS_AVX2)
    set(CMAKE_REQUIRED_FLAGS "${_saved_req_flags}")

    if(TDEC_MLKEM_COMPILER_SUPPORTS_AVX2)
      set(_tdec_mlkem_use_native ON)
      list(APPEND _tdec_mlkem_common_flags -mavx2)

      check_c_source_compiles(
        "#if !(defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512DQ__))
         #error no avx512
         #endif
         int main(void) { return 0; }"
        TDEC_MLKEM_C_HAS_AVX512)

      if(TDEC_MLKEM_C_HAS_AVX512)
        list(APPEND _tdec_mlkem_common_flags -mavx512f -mavx512vl -mavx512dq)
        check_c_compiler_flag("-mprefer-vector-width=256" TDEC_MLKEM_HAS_PREFER_256)
        if(TDEC_MLKEM_HAS_PREFER_256)
          list(APPEND _tdec_mlkem_c_flags -mprefer-vector-width=256)
        endif()
        check_c_compiler_flag("-mmove-max=256" TDEC_MLKEM_HAS_MOVE_MAX_256)
        if(TDEC_MLKEM_HAS_MOVE_MAX_256)
          list(APPEND _tdec_mlkem_c_flags -mmove-max=256 -mstore-max=256)
        endif()
        set(_tdec_mlkem_backend "x86_64-avx2+avx512-fips202")
      else()
        set(_tdec_mlkem_backend "x86_64-avx2")
      endif()
    endif()
  elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|AARCH64|ARM64)$")
    check_c_source_compiles(
      "#if !(defined(__AARCH64EL__) && defined(__ARM_NEON))
       #error no aarch64 neon
       #endif
       int main(void) { return 0; }"
      TDEC_MLKEM_C_HAS_AARCH64_NEON)

    if(TDEC_MLKEM_C_HAS_AARCH64_NEON)
      set(_tdec_mlkem_use_native ON)

      check_c_source_compiles(
        "#if !defined(__ARM_FEATURE_SHA3)
         #error no aarch64 sha3
         #endif
         int main(void) { return 0; }"
        TDEC_MLKEM_C_HAS_AARCH64_SHA3)

      if(TDEC_MLKEM_C_HAS_AARCH64_SHA3)
        list(APPEND _tdec_mlkem_asm_flags -march=armv8.4-a+sha3)
        set(_tdec_mlkem_backend "aarch64-neon+sha3")
      else()
        set(_tdec_mlkem_backend "aarch64-neon")
      endif()
    endif()
  endif()
endif()

if(_tdec_mlkem_use_native)
  enable_language(ASM)
endif()

message(STATUS "ML-KEM backend: ${_tdec_mlkem_backend} (TDEC_MLKEM_NATIVE=${TDEC_MLKEM_NATIVE})")

set(_tdec_mlkem512_sources "${_tdec_mlkem_dir}/mlkem_native.c")
if(_tdec_mlkem_use_native)
  list(APPEND _tdec_mlkem512_sources "${_tdec_mlkem_dir}/mlkem_native_asm.S")
endif()

add_library(mlkem512 STATIC ${_tdec_mlkem512_sources})
target_compile_definitions(mlkem512 PRIVATE
  MLK_CONFIG_PARAMETER_SET=512
  MLK_CONFIG_MULTILEVEL_WITH_SHARED)

add_library(mlkem768 STATIC "${_tdec_mlkem_dir}/mlkem_native.c")
target_compile_definitions(mlkem768 PRIVATE
  MLK_CONFIG_PARAMETER_SET=768
  MLK_CONFIG_MULTILEVEL_NO_SHARED)
target_link_libraries(mlkem768 PRIVATE mlkem512)

add_library(mlkem1024 STATIC "${_tdec_mlkem_dir}/mlkem_native.c")
target_compile_definitions(mlkem1024 PRIVATE
  MLK_CONFIG_PARAMETER_SET=1024
  MLK_CONFIG_MULTILEVEL_NO_SHARED)
target_link_libraries(mlkem1024 PRIVATE mlkem512)

foreach(_tdec_tgt IN ITEMS mlkem512 mlkem768 mlkem1024)
  target_include_directories(${_tdec_tgt} PUBLIC "${_tdec_mlkem_dir}")
  target_compile_definitions(${_tdec_tgt} PUBLIC
    MLK_CONFIG_MULTILEVEL_BUILD
    MLK_CONFIG_NAMESPACE_PREFIX=mlkem
    TDEC_MLKEM_BACKEND_NAME="${_tdec_mlkem_backend}")
  target_compile_options(${_tdec_tgt} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Wpedantic;-Wno-unknown-pragmas>)

  if(_tdec_mlkem_use_native)
    target_compile_definitions(${_tdec_tgt} PRIVATE
      MLK_CONFIG_USE_NATIVE_BACKEND_ARITH
      MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202)
    if(_tdec_mlkem_common_flags)
      target_compile_options(${_tdec_tgt} PRIVATE ${_tdec_mlkem_common_flags})
    endif()
    if(_tdec_mlkem_c_flags)
      target_compile_options(${_tdec_tgt} PRIVATE $<$<COMPILE_LANGUAGE:C>:${_tdec_mlkem_c_flags}>)
    endif()
    if(_tdec_mlkem_asm_flags)
      target_compile_options(${_tdec_tgt} PRIVATE $<$<COMPILE_LANGUAGE:ASM>:${_tdec_mlkem_asm_flags}>)
    endif()
  endif()
endforeach()

if(BUILD_TESTING)
  add_executable(mlkem_test_roundtrip tests/mlkem/roundtrip.c)
  target_link_libraries(mlkem_test_roundtrip PRIVATE mlkem512 mlkem768 mlkem1024)
  target_compile_options(mlkem_test_roundtrip PRIVATE -Wall -Wextra -Wpedantic)
  add_test(NAME mlkem_roundtrip COMMAND mlkem_test_roundtrip)
endif()

add_executable(mlkem_bench bench/mlkem/bench_mlkem.c)
target_link_libraries(mlkem_bench PRIVATE mlkem512 mlkem768 mlkem1024)
target_compile_options(mlkem_bench PRIVATE -Wall -Wextra -Wpedantic)
