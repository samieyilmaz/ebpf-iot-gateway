# SPDX-License-Identifier: GPL-2.0
cmake_minimum_required(VERSION 3.18)
project(iot_ebpf_gateway VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf>=1.0)
find_package(yaml-cpp REQUIRED)
find_program(CLANG_EXE NAMES clang REQUIRED)
find_program(BPFTOOL_EXE NAMES bpftool PATHS /usr/sbin /usr/local/sbin REQUIRED)

# ---- target architecture for BPF CO-RE (PT_REGS etc.) ----
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  set(BPF_TARGET_ARCH arm64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  set(BPF_TARGET_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "arm")
  set(BPF_TARGET_ARCH arm)
else()
  message(FATAL_ERROR "Unsupported architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

# ---- vmlinux.h generated from the running kernel's BTF ----
set(VMLINUX_BTF "/sys/kernel/btf/vmlinux" CACHE FILEPATH "Kernel BTF used to generate vmlinux.h")
set(GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/generated)
file(MAKE_DIRECTORY ${GEN_DIR})

add_custom_command(
  OUTPUT ${GEN_DIR}/vmlinux.h
  COMMAND sh -c "${BPFTOOL_EXE} btf dump file ${VMLINUX_BTF} format c > ${GEN_DIR}/vmlinux.h"
  COMMENT "Generating vmlinux.h from ${VMLINUX_BTF}"
  VERBATIM)

set(BPF_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf)
set(DAEMON_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src/daemon)
set(BPF_INCLUDE_FLAGS -I${GEN_DIR} -I${BPF_DIR})
foreach(dir ${LIBBPF_INCLUDE_DIRS})
  list(APPEND BPF_INCLUDE_FLAGS -I${dir})
endforeach()

set(BPF_SKELETONS "")
function(bpf_skeleton NAME)
  set(SRC ${BPF_DIR}/${NAME}.bpf.c)
  set(OBJ ${GEN_DIR}/${NAME}.bpf.o)
  set(SKEL ${GEN_DIR}/${NAME}.skel.h)
  add_custom_command(
    OUTPUT ${OBJ}
    COMMAND ${CLANG_EXE} -g -O2 -Wall -Wno-missing-declarations -target bpf -mcpu=v3
            -D__TARGET_ARCH_${BPF_TARGET_ARCH} ${BPF_INCLUDE_FLAGS}
            -c ${SRC} -o ${OBJ}
    DEPENDS ${SRC} ${BPF_DIR}/common.h ${GEN_DIR}/vmlinux.h
    COMMENT "Compiling BPF object ${NAME}.bpf.o"
    VERBATIM)
  add_custom_command(
    OUTPUT ${SKEL}
    COMMAND sh -c "${BPFTOOL_EXE} gen skeleton ${OBJ} name ${NAME} > ${SKEL}"
    DEPENDS ${OBJ}
    COMMENT "Generating skeleton ${NAME}.skel.h"
    VERBATIM)
  set(BPF_SKELETONS ${BPF_SKELETONS} ${SKEL} PARENT_SCOPE)
endfunction()

bpf_skeleton(xdp_filter)
bpf_skeleton(sys_monitor)
add_custom_target(bpf_skeletons DEPENDS ${BPF_SKELETONS})

# ---- user-space daemon ----
add_executable(iotgwd
  src/daemon/main.cpp
  src/daemon/config.cpp
  src/daemon/engine.cpp
  src/daemon/logger.cpp
  src/daemon/net_filter.cpp
  src/daemon/sys_monitor.cpp
  src/daemon/util.cpp)
add_dependencies(iotgwd bpf_skeletons)
target_include_directories(iotgwd PRIVATE ${GEN_DIR} ${BPF_DIR} ${DAEMON_DIR})
target_compile_options(iotgwd PRIVATE -Wall -Wextra -Wno-missing-field-initializers)

if(TARGET yaml-cpp::yaml-cpp)
  target_link_libraries(iotgwd PRIVATE PkgConfig::LIBBPF yaml-cpp::yaml-cpp)
else()
  target_link_libraries(iotgwd PRIVATE PkgConfig::LIBBPF yaml-cpp)
endif()

install(TARGETS iotgwd RUNTIME DESTINATION sbin)
install(FILES deploy/gateway.yaml DESTINATION /etc/iotgw)
