// The JSON documents that mp4kit reads and writes. They have the words of tubo's ns/medium/resource
// namespaces, and USAGE in main.cpp shows what is in them.
#pragma once

#include <nlohmann/json.hpp>

#include <string>

// Everything there is to know about a media file.
nlohmann::json describeFile(const std::string& path);

// Creates or changes an mp4 file, so that it matches the document.
void writeDocument(const std::string& path, const nlohmann::json& document);

// Puts the index of an mp4 file first and its media in order.
void optimizeFile(const std::string& path);
