cmake_minimum_required(VERSION 3.20)
project(verivm VERSION 0.3.1 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(VERIVM_SANITIZERS "Enable ASan and UBSan" OFF)
option(VERIVM_BUILD_TESTS "Build C++ unit tests" ON)
option(VERIVM_STATIC "Statically link host verivm CLI for portable releases" OFF)

find_package(nlohmann_json CONFIG REQUIRED)
find_package(Threads REQUIRED)

set(VERIVM_WARN_FLAGS -Wall -Wextra -Wpedantic)
set(VERIVM_SAN_FLAGS)
if(VERIVM_SANITIZERS)
  set(VERIVM_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_library(verivm_core STATIC
  src/assets.cpp
  src/kvm_slice.cpp
  src/wire_protocol.cpp
  src/workspace.cpp
  src/qemu_backend.cpp
  src/report.cpp
)
target_include_directories(verivm_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(verivm_core PUBLIC nlohmann_json::nlohmann_json Threads::Threads)
target_compile_options(verivm_core PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
target_link_options(verivm_core PUBLIC ${VERIVM_SAN_FLAGS})

add_executable(verivm src/main.cpp)
target_link_libraries(verivm PRIVATE verivm_core)
target_compile_options(verivm PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
if(VERIVM_STATIC AND NOT VERIVM_SANITIZERS)
  target_link_options(verivm PRIVATE -static)
else()
  target_link_options(verivm PRIVATE ${VERIVM_SAN_FLAGS})
endif()

# Ultra-minimal zero-stdlib KVM hardware slice runner (<25 KiB binary, <350 KiB MaxRSS, 128 KiB guest floor).
add_executable(verivm-nano src/nano_slice.c)
target_include_directories(verivm-nano PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(verivm-nano PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
if(VERIVM_SANITIZERS)
  target_link_options(verivm-nano PRIVATE ${VERIVM_SAN_FLAGS})
else()
  target_compile_definitions(verivm-nano PRIVATE VERIVM_NANO_NOSTDLIB)
  target_compile_options(verivm-nano PRIVATE -Os -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-tree-loop-distribute-patterns -fno-pie)
  target_link_options(verivm-nano PRIVATE -nostdlib -static -no-pie -Wl,--build-id=none -s)
endif()

# Persistent warm-slot KVM slice pool daemon for sub-100us cold-request execution.
add_executable(verivm-sliced src/slice_daemon.cpp)
target_link_libraries(verivm-sliced PRIVATE verivm_core)
target_compile_options(verivm-sliced PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
if(VERIVM_STATIC AND NOT VERIVM_SANITIZERS)
  target_link_options(verivm-sliced PRIVATE -static)
else()
  target_link_options(verivm-sliced PRIVATE ${VERIVM_SAN_FLAGS})
endif()

# Persistent pre-warmed disposable QEMU microVM pool daemon (CoW snapshot-backed).
add_executable(verivm-pool src/pool_daemon.cpp)
target_link_libraries(verivm-pool PRIVATE verivm_core)
target_compile_options(verivm-pool PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
if(VERIVM_STATIC AND NOT VERIVM_SANITIZERS)
  target_link_options(verivm-pool PRIVATE -static)
else()
  target_link_options(verivm-pool PRIVATE ${VERIVM_SAN_FLAGS})
endif()

# Linked statically without sanitizers so it can boot as PID 1 inside initrd.img.
add_executable(verivm-guest-agent src/guest/guest_init.cpp src/wire_protocol.cpp)
target_include_directories(verivm-guest-agent PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(verivm-guest-agent PRIVATE VERIVM_GUEST_AGENT)
target_link_libraries(verivm-guest-agent PRIVATE nlohmann_json::nlohmann_json)
target_compile_options(verivm-guest-agent PRIVATE ${VERIVM_WARN_FLAGS} -Os -ffunction-sections -fdata-sections)
target_link_options(verivm-guest-agent PRIVATE -static -Wl,--gc-sections -s)

if(VERIVM_BUILD_TESTS)
  enable_testing()
  find_package(GTest REQUIRED)
  add_executable(verivm_tests
    tests/cpp/test_assets.cpp
    tests/cpp/test_kvm_slice.cpp
    tests/cpp/test_wire_protocol.cpp
    tests/cpp/test_workspace.cpp
    tests/cpp/test_qemu_backend.cpp
    tests/cpp/test_report.cpp
  )
  target_link_libraries(verivm_tests PRIVATE verivm_core GTest::gtest_main)
  target_compile_options(verivm_tests PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
  target_link_options(verivm_tests PRIVATE ${VERIVM_SAN_FLAGS})
  include(GoogleTest)
  gtest_discover_tests(verivm_tests)
endif()

include(GNUInstallDirs)
install(TARGETS verivm verivm-guest-agent verivm-nano verivm-sliced verivm-pool RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
foreach(_spec "verivm-ctl:ctl:main" "verivm-tui:ctl:main_tui" "verivm-gui:gui:main" "verivm-mcp:mcp_server:main")
  string(REPLACE ":" ";" _parts "${_spec}")
  list(GET _parts 0 _bin)
  list(GET _parts 1 _mod)
  list(GET _parts 2 _fn)
  file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/launchers/${_bin}" CONTENT
"#!/usr/bin/env python3
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / \"share\" / \"verivm\" / \"python\"))
from verivm.${_mod} import ${_fn}
raise SystemExit(${_fn}())
")
  install(PROGRAMS "${CMAKE_CURRENT_BINARY_DIR}/launchers/${_bin}" DESTINATION ${CMAKE_INSTALL_BINDIR})
endforeach()
install(PROGRAMS scripts/build_guest_assets.py DESTINATION ${CMAKE_INSTALL_DATADIR}/verivm/scripts)
install(DIRECTORY python/verivm DESTINATION ${CMAKE_INSTALL_DATADIR}/verivm/python
  PATTERN "__pycache__" EXCLUDE
  PATTERN "*.pyc" EXCLUDE
)
install(FILES include/verivm/slice_guest.h DESTINATION ${CMAKE_INSTALL_DATADIR}/verivm/include/verivm)
install(FILES README.md LICENSE ARCHITECTURE.md CHANGELOG.md DESTINATION ${CMAKE_INSTALL_DATADIR}/verivm)
