// The order of the parts of an mp4 file. The parts are called atoms. The ones that matter here:
//   moov  the index: tracks, tags, and where every sample is
//   mdat  the media
//   free  nothing, room to grow ("skip" is the same)
#pragma once

#include <cstdint>
#include <string>

struct FileLayout {
    bool optimized;         // the index comes before the media, so a player can start right away
    uint64_t freeSpace;     // bytes
};

FileLayout readLayout(const std::string& path);

// mp4v2 writes a changed index at the end of the file. This moves it back to the front, when it fits
// in the free space there. Otherwise the file stays as it is.
void moveIndexToFront(const std::string& path);
