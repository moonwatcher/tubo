// Subtitles as text and times: reading .srt files, understanding markup, and cleaning up.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Looks of a letter, the way a tx3g track in an mp4 file writes them. They add up.
const uint8_t BOLD = 1;
const uint8_t ITALIC = 2;
const uint8_t UNDERLINED = 4;

// A piece of the text with a look of its own. Places count UTF-16 units, see utf16Length.
struct Style {
    uint16_t start;
    uint16_t end;
    uint8_t face;
};

// One subtitle on the screen. Times are in milliseconds.
struct Cue {
    uint64_t begin = 0;
    uint64_t end = 0;
    std::string text;
    std::vector<Style> styles;
};

std::vector<Cue> readSrt(const std::string& path);

// Turns <b>, <i> and <u> in the text into styles, and drops every other tag and override.
Cue withMarkupAsStyles(const Cue& cue);

// Leaves only the words: no italics, no colours, no positions, no stray spaces.
void removeFormatting(std::vector<Cue>& cues);

// Puts the cues in order, and makes sure that none is empty or overlaps the next.
void putInOrder(std::vector<Cue>& cues);
