cmake_minimum_required(VERSION 3.20)
project(cpp_sample LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

enable_testing()

add_executable(sample_test main.cpp)
add_test(NAME sample_math_pass COMMAND sample_test pass)
add_test(NAME sample_math_sum COMMAND sample_test sum)
