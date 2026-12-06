cmake_minimum_required(VERSION 3.21)
project(whisper_probe C CXX)

# WHISPER_SOURCE_DIR: the whisper.cpp tree vendored in the pinned whisper-rs-sys crate.
if(NOT DEFINED WHISPER_SOURCE_DIR OR NOT EXISTS "${WHISPER_SOURCE_DIR}/include/whisper.h")
    message(FATAL_ERROR "WHISPER_SOURCE_DIR must point to a whisper.cpp source tree")
endif()

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(WHISPER_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(WHISPER_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(WHISPER_BUILD_SERVER OFF CACHE BOOL "" FORCE)
add_subdirectory("${WHISPER_SOURCE_DIR}" whisper EXCLUDE_FROM_ALL)

add_executable(whisper-probe probe.cpp)
target_compile_features(whisper-probe PRIVATE cxx_std_17)
target_link_libraries(whisper-probe PRIVATE whisper)
