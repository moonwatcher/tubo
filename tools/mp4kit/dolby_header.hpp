// The headers that Dolby sound needs in an mp4 file. Other containers leave them out, because the
// sound itself repeats what is in them.
#pragma once

#include "ffmpeg.hpp"

#include <mp4v2/mp4v2.h>

#include <vector>

// AC-3, which is Dolby Digital. Takes the first packet of the track.
void writeAc3Header(MP4FileHandle file, MP4TrackId track, const AVPacket* packet);

// E-AC-3, which is Dolby Digital Plus. Takes several of the first packets, because Atmos does not
// show in each of them.
void writeEac3Header(MP4FileHandle file, MP4TrackId track, AVStream* stream,
                     const std::vector<Packet>& packets);
