cmake_minimum_required(VERSION 3.15)
project(Rrcp LANGUAGES C CXX VERSION 0.1.0)

# -----------------------------------------------------------------------------
# Defaults
# -----------------------------------------------------------------------------
if(NOT CMAKE_CXX_STANDARD)
    set(CMAKE_CXX_STANDARD 17)
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# -----------------------------------------------------------------------------
# Options
# -----------------------------------------------------------------------------
option(RRCP_BUILD_TESTS "Build Unity test suites under test/" ON)

# -----------------------------------------------------------------------------
# Toolchain compatibility
# -----------------------------------------------------------------------------
# GCC 15 / libstdc++ 15 dropped transitive <cstdint> includes (the Dacar
# C++ port carries the same workaround for its pinned dependencies).
add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-include;cstdint>")

# -----------------------------------------------------------------------------
# RRCP library
# -----------------------------------------------------------------------------
# The Arduino sketch shell (src/main.cpp) belongs to the PlatformIO
# embedded link check only — exclude it from the native library.
file(GLOB_RECURSE RRCP_SOURCES CONFIGURE_DEPENDS src/*.cpp src/*.c)
list(FILTER RRCP_SOURCES EXCLUDE REGEX "src/main\\.cpp$")

add_library(Rrcp ${RRCP_SOURCES})
set_target_properties(Rrcp PROPERTIES POSITION_INDEPENDENT_CODE ON)

target_include_directories(Rrcp PUBLIC
    "${PROJECT_SOURCE_DIR}/src"
)

target_compile_options(Rrcp PRIVATE
    -Wall
    -Wno-missing-field-initializers
    -Wno-unused-parameter
)

# -----------------------------------------------------------------------------
# Tests
# -----------------------------------------------------------------------------
if(RRCP_BUILD_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()
