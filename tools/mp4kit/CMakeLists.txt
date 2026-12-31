# Builds mp4kit. From the root of the repository:
#   cmake -S tools/mp4kit -B build
#   cmake --build build --parallel
#   sudo cmake --install build
#
# Needs git, a C++17 compiler, pkg-config, nlohmann-json, and the libraries of FFmpeg. On Ubuntu:
#   apt install cmake g++ git pkg-config nlohmann-json3-dev \
#       libavformat-dev libavfilter-dev libavcodec-dev libavutil-dev

cmake_minimum_required(VERSION 3.28)
project(mp4kit LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "How to build: Release or Debug" FORCE)
endif()

find_package(Git REQUIRED)
find_package(Threads REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(FFMPEG REQUIRED IMPORTED_TARGET libavformat libavfilter libavcodec libavutil)

# ---- mp4v2

# This is Subler's fork. The project it comes from does not know HEVC, Dolby Vision and E-AC-3.
# mp4v2.patch holds our own changes. mp4v2 is downloaded, patched, and becomes a part of mp4kit.
set(MP4V2_REPOSITORY https://github.com/SublerApp/mp4v2.git)
set(MP4V2_COMMIT 92ce3aa13048c35f70ce815163abf6425fa1b17d)

set(BUILD_SHARED OFF CACHE INTERNAL "mp4v2: build a shared library")
set(BUILD_UTILS OFF CACHE INTERNAL "mp4v2: build its own tools")
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)   # mp4v2 asks for a version that CMake 4 no longer supports

# CMake patches again when this command changes. The checksum makes that happen for a changed patch.
set(patch ${CMAKE_CURRENT_SOURCE_DIR}/mp4v2.patch)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${patch})
file(SHA256 ${patch} patch_checksum)

include(FetchContent)
FetchContent_Declare(mp4v2
    GIT_REPOSITORY ${MP4V2_REPOSITORY}
    GIT_TAG ${MP4V2_COMMIT}
    PATCH_COMMAND ${CMAKE_COMMAND} -E echo "Applying mp4v2.patch ${patch_checksum}"
          COMMAND ${GIT_EXECUTABLE} checkout --quiet -- .
          COMMAND ${GIT_EXECUTABLE} apply ${patch}
    UPDATE_DISCONNECTED ON
    EXCLUDE_FROM_ALL
    SYSTEM)
FetchContent_MakeAvailable(mp4v2)
target_compile_options(mp4v2 PRIVATE -w)    # its warnings are not ours to fix

# ---- mp4kit

add_executable(mp4kit
    chapters.cpp
    common.cpp
    compare.cpp
    converted_audio_track.cpp
    copied_audio_track.cpp
    describe.cpp
    document.cpp
    dolby_header.cpp
    ffmpeg.cpp
    file_layout.cpp
    hevc_header.cpp
    itunes_items.cpp
    language.cpp
    main.cpp
    mp4file.cpp
    open_file.cpp
    output_track.cpp
    repackage.cpp
    safe_edit.cpp
    source_captions.cpp
    subtitle_track.cpp
    subtitles.cpp
    tags.cpp
    values.cpp
    video_track.cpp)

target_compile_features(mp4kit PRIVATE cxx_std_17)
set_target_properties(mp4kit PROPERTIES CXX_EXTENSIONS OFF)
target_compile_options(mp4kit PRIVATE -Wall -Wextra)
target_link_libraries(mp4kit PRIVATE
    mp4v2 PkgConfig::FFMPEG nlohmann_json::nlohmann_json Threads::Threads)

install(TARGETS mp4kit)
