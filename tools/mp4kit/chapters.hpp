// The chapters of a movie.
#pragma once

#include <mp4v2/mp4v2.h>

#include <cstdint>
#include <string>
#include <vector>

struct Chapter {
    uint64_t start;     // milliseconds
    std::string name;

    bool operator==(const Chapter& other) const { return start == other.start && name == other.name; }
};
typedef std::vector<Chapter> Chapters;

// Takes the place of the chapters the file has. An empty list only removes those.
void writeChapters(MP4FileHandle file, const Chapters& chapters);
