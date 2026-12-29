// Small helpers that every part of mp4kit uses.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

// Stops with a message. main() catches it, prints it and exits with 1.
[[noreturn]] void fail(const std::string& message);

// Stops with "failed to <action>" when something did not succeed.
void require(bool succeeded, const std::string& action);

std::string lowercase(std::string text);
std::string trim(const std::string& text);
std::string readWholeFile(const std::string& path);

// Numbers in mp4 files, and in most of what they carry, have their most significant byte first.
uint64_t readBigEndian(const uint8_t* bytes, size_t count);
