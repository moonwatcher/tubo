// Describes a media file in the vocabulary of tubo's ns/medium/resource namespaces.
#pragma once

#include <nlohmann/json.hpp>

#include <string>

// {"meta": {...}, "stream": [...]} for any file FFmpeg can read. FFmpeg does not know all the tags
// of an mp4 file, describeFile in document.hpp adds those.
nlohmann::json describeMedia(const std::string& path);

// The bytes of the cover that is the stream with this number.
std::string readCover(const std::string& path, int streamOrder);
