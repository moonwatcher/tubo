// Sound that has to be encoded again, because Apple devices do not play it, or only some of them do.
#pragma once

#include "output_track.hpp"

// A packet goes through a decoder, a filter that mixes the channels and changes the sample rate, and
// an encoder.
class ConvertedAudioTrack : public OutputTrack {
public:
    enum class Target {
        StereoAac,          // what every device plays. Mono stays mono.
        SurroundAc3,        // 5.1 channels
    };

    ConvertedAudioTrack(MP4FileHandle file, AVStream* stream, int64_t sourceStart, Target target);
    void addPacket(const AVPacket* packet) override;
    void finish() override;

private:
    void openDecoder();
    void openEncoder();
    void addTrack();
    void openFilter(const AVFrame* firstFrame);

    void takeDecodedFrames();
    void takeFilteredFrames();
    void takeEncodedPackets();

    const Target target;
    Codec decoder;
    Codec encoder;
    FilterGraph filter;                     // made when the first frame shows what comes in
    AVFilterContext* filterInput = nullptr;
    AVFilterContext* filterOutput = nullptr;
    int64_t encodedSamples = 0;
    int damagedPackets = 0;
};
