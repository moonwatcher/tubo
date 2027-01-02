// Writes subtitles into an mp4 file, as the "tx3g" timed text that Apple devices show.
#pragma once

#include "subtitles.hpp"

#include <mp4v2/mp4v2.h>

#include <string>
#include <vector>

struct SubtitleTrack {
    std::vector<Cue> cues;
    std::string language;
    std::string name;
    bool forced = false;    // shown even when the viewer did not ask for subtitles
};

// Whether the track is what addSubtitleTrack() would make.
bool isSameTrack(MP4FileHandle file, MP4TrackId track, const SubtitleTrack& subtitles);

void addSubtitleTrack(MP4FileHandle file, const SubtitleTrack& subtitles);
