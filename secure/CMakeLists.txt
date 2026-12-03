# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
#
# Secure channel (Noise NX, X25519, ChaCha20-Poly1305): C++ library, C API as a shared library, tests.
#   cmake -S secure -B build/secure && cmake --build build/secure && ctest --test-dir build/secure
# libsodium: an existing target m2mp::sodium is used (a project that includes this folder may define it); else
# M2PLAY_SODIUM_DIR (a folder with a CMakeLists.txt that defines it); else the system libsodium found by pkg-config,
# and the configuration stops with a clear message when there is none.
cmake_minimum_required(VERSION 3.20)
if(NOT PROJECT_NAME)
  project(m2play_secure LANGUAGES C CXX)
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

if(NOT TARGET m2mp::sodium)
  set(M2PLAY_SODIUM_DIR "" CACHE PATH "folder whose CMakeLists.txt defines the target m2mp::sodium")
  if(M2PLAY_SODIUM_DIR)
    add_subdirectory(${M2PLAY_SODIUM_DIR} ${CMAKE_CURRENT_BINARY_DIR}/libsodium)
  else()
    find_package(PkgConfig)
    if(PkgConfig_FOUND)
      pkg_check_modules(SODIUM IMPORTED_TARGET libsodium)
    endif()
    if(NOT SODIUM_FOUND)
      message(FATAL_ERROR "libsodium not found: install it (pkg-config libsodium), or set M2PLAY_SODIUM_DIR to a folder "
                          "whose CMakeLists.txt defines the target m2mp::sodium")
    endif()
    add_library(m2mp::sodium ALIAS PkgConfig::SODIUM)
  endif()
endif()

add_library(m2play_secure STATIC src/m2mp_secure_channel.cpp include/m2mp_secure_channel.h)
add_library(m2mp::secure ALIAS m2play_secure)
target_include_directories(m2play_secure PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(m2play_secure PUBLIC m2mp::sodium)
set_target_properties(m2play_secure PROPERTIES POSITION_INDEPENDENT_CODE ON)

# C API for other languages (Python ctypes): libm2play_secure_c.{so,dylib} / m2play_secure_c.dll
add_library(m2play_secure_c SHARED src/m2play_secure_c.cpp include/m2play_secure_c.h)
target_include_directories(m2play_secure_c PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(m2play_secure_c PRIVATE m2play_secure)
target_compile_definitions(m2play_secure_c PRIVATE M2PS_BUILDING)
set_target_properties(m2play_secure_c PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)

option(M2PLAY_SECURE_TESTS "build and register the secure channel tests" ON)
if(M2PLAY_SECURE_TESTS)
  enable_testing()
  add_executable(m2play_secure_tests tests/secure_channel_tests.cpp)
  target_link_libraries(m2play_secure_tests PRIVATE m2mp::secure)
  add_test(NAME secure.channel COMMAND m2play_secure_tests ${CMAKE_CURRENT_BINARY_DIR})
  add_executable(m2play_secure_interop_peer tests/interop_peer.cpp)
  target_link_libraries(m2play_secure_interop_peer PRIVATE m2mp::secure)
  add_dependencies(m2play_secure_tests m2play_secure_c m2play_secure_interop_peer)
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    add_test(NAME secure.python
      COMMAND ${CMAKE_COMMAND} -E env M2PLAY_SECURE_LIB=$<TARGET_FILE:m2play_secure_c>
        M2PLAY_SECURE_PEER=$<TARGET_FILE:m2play_secure_interop_peer>
        ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/python/test_m2play_secure.py)
  endif()
endif()

foreach(t m2play_secure m2play_secure_c m2play_secure_tests m2play_secure_interop_peer)
  if(TARGET ${t})
    if(MSVC)
      target_compile_options(${t} PRIVATE /utf-8 /W4 /permissive-)
      target_compile_definitions(${t} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
      target_compile_options(${t} PRIVATE -Wall -Wextra)
    endif()
  endif()
endforeach()
if(MSVC AND TARGET m2mp_sodium)
  foreach(t m2play_secure m2play_secure_c m2play_secure_tests m2play_secure_interop_peer m2mp_sodium)
    if(TARGET ${t})
      set_property(TARGET ${t} PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
  endforeach()
endif()
