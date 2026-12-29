// The tags of an mp4 file, under the names tubo has for them.
#pragma once

#include <mp4v2/mp4v2.h>
#include <nlohmann/json.hpp>

#include <optional>
#include <string>

nlohmann::json readTags(MP4FileHandle file);

// Tags that `meta` does not mention stay as they are, null removes one. Nothing is stored unless all
// of them are good. `cover` holds the bytes of a JPEG or PNG image, an empty one removes the cover.
void writeTags(MP4FileHandle file, const nlohmann::json& meta, const std::optional<std::string>& cover);
