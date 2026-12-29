// One track of a new mp4 file, filled from one stream of the source.
#pragma once

#include "ffmpeg.hpp"

#include <mp4v2/mp4v2.h>

#include <cstdint>
#include <string>

const AVRational MICROSECONDS = {1, 1000000};

// Every kind of track gets the packets of its stream one by one, and then finish().
class OutputTrack {
public:
    // `sourceStart` is the time the source starts at, in microseconds.
    OutputTrack(MP4FileHandle file, AVStream* stream, int64_t sourceStart);
    virtual ~OutputTrack() {}
    OutputTrack(const OutputTrack&) = delete;
    OutputTrack& operator=(const OutputTrack&) = delete;

    virtual void addPacket(const AVPacket* packet) = 0;
    virtual void finish() = 0;

    // To call after finish(): when the track starts, its language, its name, and its group. A player
    // shows one track of a group at a time, and group 0 is no group.
    void writeSettings(int group, bool enabled);

    AVStream* const stream;
    MP4TrackId id = MP4_INVALID_TRACK_ID;

protected:
    // A time of the stream, in microseconds after the start of the source.
    int64_t sinceSourceStart(int64_t streamTime) const;

    void writeSample(const uint8_t* data, size_t size, uint64_t duration, uint64_t renderingOffset,
                     bool isSyncSample);
    void setNumber(const std::string& field, int64_t value);

    // From microseconds to units of the track, and from the stream's units to the track's.
    int64_t toTrackUnits(int64_t microseconds) const;
    int64_t durationInTrackUnits(int64_t streamDuration) const;

    // How long the track plays, in track units, once `leadIn` is left out.
    virtual uint64_t playedDuration() const;

    const MP4FileHandle file;
    const int64_t sourceStart;
    uint32_t timeScale = 0;     // units of the track per second
    int64_t start = 0;          // when the track starts, in microseconds after the source
    int64_t leadIn = 0;         // media at the front that is not played, in track units
    uint32_t sampleCount = 0;
};
