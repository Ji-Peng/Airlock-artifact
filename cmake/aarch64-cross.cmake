set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(CMAKE_C_COMPILER aarch64-linux-gnu-gcc)
set(CMAKE_ASM_COMPILER aarch64-linux-gnu-gcc)

set(CMAKE_C_FLAGS_INIT "-march=armv8-a+crypto")
set(CMAKE_ASM_FLAGS_INIT "-march=armv8-a+crypto")

set(CMAKE_FIND_ROOT_PATH /usr/aarch64-linux-gnu)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

if(NOT DEFINED CMAKE_CROSSCOMPILING_EMULATOR)
  find_program(_AARCH64_QEMU NAMES qemu-aarch64-static qemu-aarch64)
  if(_AARCH64_QEMU)
    set(CMAKE_CROSSCOMPILING_EMULATOR
        "${_AARCH64_QEMU};-L;/usr/aarch64-linux-gnu"
        CACHE STRING "Emulator for running AArch64 binaries on the host")
  endif()
endif()
