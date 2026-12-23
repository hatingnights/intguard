cmake_minimum_required(VERSION 3.16)
project(intguard VERSION 1.0.0 LANGUAGES CXX)

option(INTGUARD_BUILD_TESTS "Build intguard unit tests" ON)
option(INTGUARD_BUILD_EXAMPLES "Build intguard examples" ON)

add_library(intguard INTERFACE)
target_include_directories(intguard INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(intguard INTERFACE cxx_std_17)

if(INTGUARD_BUILD_TESTS)
    enable_testing()
    add_executable(test_intguard tests/test_intguard.cpp)
    target_link_libraries(test_intguard PRIVATE intguard)
    add_test(NAME test_intguard COMMAND test_intguard)
endif()

if(INTGUARD_BUILD_EXAMPLES)
    add_executable(intguard_example examples/example.cpp)
    target_link_libraries(intguard_example PRIVATE intguard)
endif()
