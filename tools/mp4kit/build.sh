#!/bin/sh
# Builds mp4kit from every .cpp file next to this script.
# usage: build.sh MP4V2_SOURCE MP4V2_BUILD OUTPUT
set -e
mp4v2_source=$1
mp4v2_build=$2
output=$3
cd "$(dirname "$0")"

ffmpeg="libavformat libavfilter libavcodec libavutil"
${CXX:-g++} -std=c++17 -O2 -Wall -Wextra ${CXXFLAGS} \
    -DMP4V2_USE_STATIC_LIB -I"$mp4v2_source/include" -I"$mp4v2_build/include" \
    $(pkg-config --cflags $ffmpeg) \
    *.cpp -o "$output" \
    "$mp4v2_build/libmp4v2.a" $(pkg-config --libs $ffmpeg) -pthread
