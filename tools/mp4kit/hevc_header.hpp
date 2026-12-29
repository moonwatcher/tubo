// The header of HEVC video, "hvcC" in an mp4 file. A decoder needs three kinds of parameter sets
// (VPS, SPS and PPS) before it can start, and they can be in the header or between the pictures.
// Apple only plays video that has all of them in the header.
#pragma once

#include "ffmpeg.hpp"

#include <cstdint>
#include <string>
#include <vector>

// Marks the header as complete, which it has to be: false when a kind of parameter set is missing.
bool markHevcHeaderComplete(std::vector<uint8_t>& header);

// Looks for the parameter sets in the first pictures of the stream when its header lacks them, and
// puts them there. When they cannot be found, the header stays as it was.
void fillHevcHeader(const std::string& path, const AVStream* stream);
