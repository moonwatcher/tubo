// Sound that Apple devices play, copied as it is: AAC, Apple Lossless, AC-3 and E-AC-3.
#pragma once

#include "output_track.hpp"

#include <vector>

class CopiedAudioTrack : public OutputTrack {
public:
    CopiedAudioTrack(MP4FileHandle file, AVStream* stream, int64_t sourceStart);
    void addPacket(const AVPacket* packet) override;
    void finish() override;

private:
    void addTrack(const AVCodecParameters* codec);
    void keepForHeader(const AVPacket* packet);
    void startAt(const AVPacket* packet);
    int64_t durationUntil(const AVPacket* packet) const;
    void writePreviousFrame(int64_t duration);

    const AVCodecID codec;
    std::vector<Packet> headerPackets;      // of E-AC-3, until there are enough to write its header

    // How long a frame lasts only shows when the next one comes, so each is held back until then.
    std::vector<uint8_t> previousFrame;
    int64_t previousStart = 0;              // in track units, the lead-in included
    int64_t usualDuration = 0;
    int64_t lastFrameDuration = 0;          // as the source has it, 0 when it does not
};
