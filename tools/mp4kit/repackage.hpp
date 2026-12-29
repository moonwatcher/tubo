// Moves the video and audio of a Matroska file, or anything else FFmpeg can read, into a new mp4
// file, without encoding the video again.
#pragma once

#include "chapters.hpp"
#include "subtitles.hpp"

#include <map>
#include <set>
#include <string>
#include <vector>

// Streams go by the number they have in the source, their "stream order".
struct StreamChoice {
    std::set<int> leftOut;      // video and audio that is not wanted
    std::set<int> captions;     // subtitles that are
};

// What the source has that does not go into the new file by itself.
struct SourceExtras {
    Chapters chapters;
    std::map<int, std::vector<Cue>> captions;   // by stream order
};

SourceExtras repackage(const std::string& source, const std::string& target,
                       const StreamChoice& choice);
