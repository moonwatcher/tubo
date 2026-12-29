// The picture, copied without encoding it again.
#pragma once

#include "output_track.hpp"

#include <deque>
#include <set>
#include <vector>

// A frame can need a later one before it can be decoded, so frames are stored in another order than
// they are shown in. The source only has the times they are shown at. An mp4 file wants to know how
// long each frame lasts in the order they are decoded, and how much later than that it is shown.
//
// Frames are decoded at the same moments as they are shown, only in another order: the third one is
// decoded at the third smallest time. To know that time, some frames have to be held back.
class VideoTrack : public OutputTrack {
public:
    VideoTrack(MP4FileHandle file, AVStream* stream, AVRational pixelAspect, int64_t sourceStart);
    void addPacket(const AVPacket* packet) override;
    void finish() override;

protected:
    uint64_t playedDuration() const override;

private:
    struct FrameData {
        std::vector<uint8_t> bytes;
        int64_t shownAt;
        bool isSyncSample;
    };
    // A frame that is shown before the moment it is decoded, which only finish() can put right.
    struct EarlyFrame {
        uint32_t sample;
        int64_t offset;
    };

    void addH264Track(const AVCodecParameters* codec);
    void addHevcTrack(const AVCodecParameters* codec);
    void writeSize(const AVCodecParameters* codec, AVRational pixelAspect);
    void writeColour(const AVCodecParameters* codec);
    void writeBrightness(const AVCodecParameters* codec);

    void measureDelay();
    void writeOldestFrame();
    void correctEarlyFrames();

    std::deque<FrameData> waiting;              // in the order they are decoded
    std::multiset<int64_t> waitingTimes;        // the same frames, in the order they are shown
    bool delayIsKnown = false;
    int64_t delay = 0;                          // how much later everything is shown
    int64_t firstShownAt = 0;
    int64_t decodedAt = 0;                      // of the next frame, after the first one
    int64_t lastDuration = 0;
    std::vector<EarlyFrame> earlyFrames;
};
