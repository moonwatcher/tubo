#!/bin/sh
# usage: build.sh MP4V2_SOURCE MP4V2_BUILD OUTPUT
set -e
cd "$(dirname "$0")"
LIBS="libavformat libavfilter libavcodec libavutil"
exec ${CXX:-g++} -std=c++17 -O2 -Wall -Wextra -DMP4V2_USE_STATIC_LIB -I"$1/include" -I"$2/include" $(pkg-config --cflags $LIBS) \
    mp4kit.cpp mux.cpp probe.cpp -o "$3" "$2/libmp4v2.a" $(pkg-config --libs $LIBS)
