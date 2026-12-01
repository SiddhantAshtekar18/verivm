cmake_minimum_required(VERSION 3.20)
project(verivm VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VERIVM_SANITIZERS "Enable ASan and UBSan" OFF)

set(VERIVM_WARN_FLAGS -Wall -Wextra -Wpedantic)
set(VERIVM_SAN_FLAGS)
if(VERIVM_SANITIZERS)
  set(VERIVM_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_executable(verivm src/main.cpp)
target_compile_options(verivm PRIVATE ${VERIVM_WARN_FLAGS} ${VERIVM_SAN_FLAGS})
target_link_options(verivm PRIVATE ${VERIVM_SAN_FLAGS})
