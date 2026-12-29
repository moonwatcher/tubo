// Checks that a changed mp4 file still holds the media it had. Both functions fail when it does not.
#pragma once

#include <string>

// For a file that was written again: reads every sample of every track, and shows how far it is.
void requireSameSamples(const std::string& before, const std::string& after);

// For a file with other tags, subtitles or chapters: looks at the picture and the sound only, and
// reads just the samples that moved, because the others cannot have changed.
void requireSamePictureAndSound(const std::string& before, const std::string& after);
