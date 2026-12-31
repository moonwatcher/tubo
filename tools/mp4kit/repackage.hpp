// Moves the video and audio of a Matroska file, or anything else FFmpeg can read, into a new mp4
// file, without encoding the video again.
#pragma once

#include "chapters.hpp"
#include "subtitles.hpp"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

// A sound track to make: from a stream of the source, or from a file of its own.
struct SoundChoice {
    int sourceOrder = -1;       // only without a path
    std::string path;
    std::string language;       // the rest is only for a file, which does not say these itself
    std::string name;
    int64_t delay = 0;          // milliseconds after the picture, less than 0 is before it
};

// Streams go by the number they have in the source, their "stream order".
struct StreamChoice {
    std::set<int> leftOut;      // video and audio that is not wanted
    std::vector<SoundChoice> sounds;    // in this order. Sound that is not mentioned comes after it.
    std::set<int> captions;     // subtitles that are
};

// What the source has that does not go into the new file by itself.
struct SourceExtras {
    Chapters chapters;
    std::map<int, std::vector<Cue>> captions;   // by stream order
};

SourceExtras repackage(const std::string& source, const std::string& target,
                       const StreamChoice& choice);
