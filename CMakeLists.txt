# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.22)
project(idroid LANGUAGES CXX ASM)

# Android arm64 only: configure with the NDK toolchain (scripts/build.sh).
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra -Wno-unused-parameter -fno-exceptions -fno-rtti
                    -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)

# Armv8.0 build (Cortex-A73/A53, e.g. Snapdragon 685): tuned for the big cores, still runnable on
# any arm64. Atomics are inline exclusive-access loops: the NDK's outlined ones test for LSE at
# each call, which a processor without it never has. Only Armv8.0 instructions are emitted.
option(IDROID_ARMV80 "tune ikernel for Armv8.0 processors without LSE" ON)
if(IDROID_ARMV80)
  add_compile_options(-march=armv8-a+crc -mtune=cortex-a73 -mno-outline-atomics)
endif()

add_executable(ikernel
  kernel/main.cpp
  kernel/log.cpp
  kernel/darwin.cpp
  kernel/vm.cpp
  kernel/loader.cpp
  kernel/commpage.cpp
  kernel/path.cpp
  kernel/identity.cpp
  kernel/signals.cpp
  kernel/isa_compat.cpp
  kernel/lse.cpp
  kernel/lse_asm.S
  kernel/entry.S
  kernel/trap.cpp
  kernel/bsd.cpp
  kernel/bsd_lock.cpp
  kernel/bsd_fd.cpp
  kernel/bsd_sysctl.cpp
  kernel/bsd_proc.cpp
  kernel/bsd_fs.cpp
  kernel/bsd_net.cpp
  kernel/bsd_if.cpp
  kernel/bsd_misc.cpp
  kernel/fileport.cpp
  kernel/codesign.cpp
  kernel/mach.cpp
  kernel/mig.cpp
  kernel/ipc.cpp
  kernel/iosurface.cpp
  kernel/gpu.cpp
  kernel/shm.cpp
  kernel/proc.cpp
  kernel/memobj.cpp
  kernel/iokit.cpp
  kernel/battery.cpp
  kernel/torch.cpp
  kernel/hostlink.cpp
  kernel/threads.cpp
  kernel/kevent.cpp
)
target_include_directories(ikernel PRIVATE kernel)
target_link_options(ikernel PRIVATE -static)
