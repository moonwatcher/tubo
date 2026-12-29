#include "output_track.hpp"

#include "common.hpp"
#include "language.hpp"
#include "mp4file.hpp"

#include <algorithm>

using std::string;

OutputTrack::OutputTrack(MP4FileHandle file, AVStream* stream, int64_t sourceStart)
    : stream(stream), file(file), sourceStart(sourceStart) {}

int64_t OutputTrack::sinceSourceStart(int64_t streamTime) const {
    return av_rescale_q(streamTime, stream->time_base, MICROSECONDS) - sourceStart;
}

int64_t OutputTrack::toTrackUnits(int64_t microseconds) const {
    return av_rescale(microseconds, timeScale, MICROSECONDS.den);
}

int64_t OutputTrack::durationInTrackUnits(int64_t streamDuration) const {
    return av_rescale_q(streamDuration, stream->time_base, {1, static_cast<int>(timeScale)});
}

void OutputTrack::writeSample(const uint8_t* data, size_t size, uint64_t duration,
                              uint64_t renderingOffset, bool isSyncSample) {
    const uint32_t byteCount = static_cast<uint32_t>(size);
    require(MP4WriteSample(file, id, data, byteCount, duration, renderingOffset, isSyncSample),
            "write a sample, is the disk full?");
    sampleCount++;
}

void OutputTrack::setNumber(const string& field, int64_t value) {
    setTrackNumber(file, id, field, value);
}

uint64_t OutputTrack::playedDuration() const {
    const uint64_t duration = MP4GetTrackDuration(file, id);
    return duration - std::min<uint64_t>(duration, leadIn);
}

void OutputTrack::writeSettings(int group, bool enabled) {
    // The edit list says what is played when. An edit without media delays the track, and the one
    // after it plays the media from the end of the lead-in.
    const int64_t shortestDelay = 500;      // half a millisecond, less than that is rounding
    const uint32_t movieScale = MP4GetTimeScale(file);
    if (start > shortestDelay) {
        const MP4Timestamp noMedia = static_cast<MP4Timestamp>(-1);
        const int64_t delay = av_rescale(start, movieScale, MICROSECONDS.den);
        MP4AddTrackEdit(file, id, MP4_INVALID_EDIT_ID, noMedia, delay, false);
    }
    const int64_t length = av_rescale(playedDuration(), movieScale, timeScale);
    MP4AddTrackEdit(file, id, MP4_INVALID_EDIT_ID, leadIn, length, false);

    const string language = metadataEntry(stream->metadata, "language");
    setTrackLanguage(file, id, languageCodeOrUndetermined(language));
    MP4SetTrackName(file, id, metadataEntry(stream->metadata, "title").c_str());

    const int inMovie = 2;
    const int enabledFlag = 1;
    setNumber("tkhd.alternate_group", group);
    setNumber("tkhd.flags", enabled ? inMovie | enabledFlag : inMovie);
}
