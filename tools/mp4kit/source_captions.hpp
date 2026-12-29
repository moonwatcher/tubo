// Takes subtitles out of the packets of a source.
#pragma once

#include "ffmpeg.hpp"
#include "subtitles.hpp"

// Fills the text of the cue. It still has its markup, except from an mp4 file, which has styles.
// False when there is no text in the packet.
bool decodeCaption(AVCodecID codec, const AVPacket* packet, Cue& cue);
