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

# Dacar (§3.1/§5 capability enforcement) resolves through the sibling
# checkout by default; override RRCP_DACAR_SOURCE_DIR to fetch from GitHub.
set(RRCP_DACAR_SOURCE_DIR "" CACHE PATH "Local Dacar C++ checkout (default: sibling ../dacar/cpp)")
set(RRCP_MICRORETICULUM_SOURCE_DIR "" CACHE PATH "Local microReticulum checkout (default: sibling ../microReticulum)")

# microReticulum revision: track the bergie/microreticulum
# integration/volvelle branch instead of dacar's frozen pin. The branch
# head adds RNS::Transport::set_stamp_values (the RNS 1.6.2 announce
# stamp policy API the loopback tests need to lower the ~60 s default
# announce proof-of-work to a test-cheap value) plus stamp-mining fixes;
# skipped when a local microReticulum checkout is supplied, which wins
# either way.
if(NOT RRCP_MICRORETICULUM_SOURCE_DIR)
	set(DACAR_MICRORETICULUM_GIT_TAG "integration/volvelle" CACHE STRING "microReticulum revision to build against" FORCE)
endif()

# -----------------------------------------------------------------------------
# Toolchain compatibility
# -----------------------------------------------------------------------------
# GCC 15 / libstdc++ 15 dropped transitive <cstdint> includes (the Dacar
# C++ port carries the same workaround for its pinned dependencies).
add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-include;cstdint>")

# -----------------------------------------------------------------------------
# Dacar dependency
# -----------------------------------------------------------------------------
# The cap token is a signed Dacar operation (SPEC.md §3.1); authorization
# resolves through the sibling Dacar C++ library rather than re-porting
# the verifier/engine stack (work doc #3). Dacar in turn pins
# microReticulum; prefer a local checkout when one is available so the
# build works offline.
if(RRCP_MICRORETICULUM_SOURCE_DIR)
    set(DACAR_MICRORETICULUM_SOURCE_DIR "${RRCP_MICRORETICULUM_SOURCE_DIR}" CACHE PATH "" FORCE)
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../microReticulum/CMakeLists.txt")
    set(DACAR_MICRORETICULUM_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../microReticulum" CACHE PATH "" FORCE)
endif()
set(DACAR_BUILD_TESTS OFF CACHE BOOL "" FORCE)

include(FetchContent)
if(RRCP_DACAR_SOURCE_DIR)
    add_subdirectory("${RRCP_DACAR_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/dacar-build")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../dacar/cpp/CMakeLists.txt")
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../dacar/cpp" "${CMAKE_BINARY_DIR}/dacar-build")
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../dacar/cpp/CMakeLists.txt")
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../dacar/cpp" "${CMAKE_BINARY_DIR}/dacar-build")
else()
    FetchContent_Declare(dacar
        GIT_REPOSITORY https://github.com/bergie/dacar.git
        GIT_TAG main
        SOURCE_SUBDIR cpp
    )
    FetchContent_MakeAvailable(dacar)
endif()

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

target_link_libraries(Rrcp PUBLIC Dacar)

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
