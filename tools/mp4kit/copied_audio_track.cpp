#include "copied_audio_track.hpp"

#include "common.hpp"
#include "dolby_header.hpp"

#include <algorithm>
#include <cstdlib>

using std::string;
using std::vector;

namespace {

const size_t PACKETS_FOR_EAC3_HEADER = 32;
const int AC3_FRAME = 1536;
const int CLOSE_ENOUGH = 100;       // samples, about two milliseconds

// Matroska rounds times to a millisecond, but a frame always has one of these numbers of samples.
// Equal durations also keep the index small.
int64_t roundToWholeFrame(int64_t duration) {
    int64_t nearest = 512;
    for (int64_t frame : {960, 1024, 1536, 2048, 4096}) {
        if (std::llabs(duration - frame) < std::llabs(duration - nearest)) {
            nearest = frame;
        }
    }
    return std::llabs(duration - nearest) < CLOSE_ENOUGH ? nearest : duration;
}

}  // namespace

CopiedAudioTrack::CopiedAudioTrack(MP4FileHandle file, AVStream* stream, int64_t sourceStart)
    : OutputTrack(file, stream, sourceStart), codec(stream->codecpar->codec_id) {
    const int sampleRate = stream->codecpar->sample_rate;
    timeScale = sampleRate ? sampleRate : 48000;
    addTrack(stream->codecpar);
    require(id != MP4_INVALID_TRACK_ID, "add an audio track");
    MP4SetTrackDurationPerChunk(file, id, timeScale / 8);
}

// Tracks are in the file in the order they are added, so all of them are added before any packet is
// read. AC-3 and E-AC-3 get an empty header here, and the real one when their packets come.
void CopiedAudioTrack::addTrack(const AVCodecParameters* parameters) {
    const uint8_t* header = parameters->extradata;
    const int headerSize = parameters->extradata_size;
    switch (codec) {
        case AV_CODEC_ID_AAC:
            if (headerSize == 0) {
                fail("the AAC stream has no header");
            }
            id = MP4AddAudioTrack(file, timeScale, 1024, MP4_MPEG4_AUDIO_TYPE);
            MP4SetTrackESConfiguration(file, id, header, headerSize);
            break;
        case AV_CODEC_ID_AC3:
            usualDuration = AC3_FRAME;
            id = MP4AddAC3AudioTrack(file, timeScale, 0, 0, 0, 0, 0, 0);
            break;
        case AV_CODEC_ID_EAC3: {
            const uint8_t emptyHeader[5] = {0};
            usualDuration = AC3_FRAME;
            id = MP4AddEAC3AudioTrack(file, timeScale, emptyHeader, sizeof(emptyHeader));
            break;
        }
        case AV_CODEC_ID_ALAC: {
            id = MP4AddALACAudioTrack(file, timeScale);
            // Some files have the header with its atom around it: a size, a type and a version.
            const int wrapped = 36;
            const int wrapping = headerSize == wrapped ? 12 : 0;
            if (headerSize > 0) {
                MP4SetTrackBytesProperty(file, id,
                                         "mdia.minf.stbl.stsd.alac.alac.AppleLosslessMagicCookie",
                                         header + wrapping, headerSize - wrapping);
            }
            break;
        }
        default:
            fail(string("cannot copy ") + avcodec_get_name(codec) + " audio");
    }
}

void CopiedAudioTrack::keepForHeader(const AVPacket* packet) {
    if (headerPackets.size() == PACKETS_FOR_EAC3_HEADER) {
        return;
    }
    headerPackets.emplace_back(av_packet_clone(packet));
    if (headerPackets.size() == PACKETS_FOR_EAC3_HEADER) {
        writeEac3Header(file, id, stream, headerPackets);
    }
}

// Sound from before the start of the source is what the encoder needed to get going.
void CopiedAudioTrack::startAt(const AVPacket* packet) {
    const int64_t time = packet->pts == AV_NOPTS_VALUE ? 0 : sinceSourceStart(packet->pts);
    if (time < 0) {
        leadIn = toTrackUnits(-time);
    } else {
        start = time;
    }
}

int64_t CopiedAudioTrack::durationUntil(const AVPacket* packet) const {
    const int64_t time = packet->pts == AV_NOPTS_VALUE ? -1 : sinceSourceStart(packet->pts);
    if (time < 0) {
        return roundToWholeFrame(usualDuration);
    }
    return roundToWholeFrame(toTrackUnits(time - start) + leadIn - previousStart);
}

void CopiedAudioTrack::addPacket(const AVPacket* packet) {
    if (packet->size == 0) {
        return;
    }
    if (codec == AV_CODEC_ID_EAC3) {
        keepForHeader(packet);
    }
    const bool isFirst = previousFrame.empty();
    if (isFirst) {
        if (codec == AV_CODEC_ID_AC3) {
            writeAc3Header(file, id, packet);
        }
        startAt(packet);
    } else {
        writePreviousFrame(durationUntil(packet));
    }
    previousFrame.assign(packet->data, packet->data + packet->size);
    lastFrameDuration = packet->duration > 0 ? durationInTrackUnits(packet->duration) : 0;
}

void CopiedAudioTrack::writePreviousFrame(int64_t duration) {
    if (duration < 1) {
        duration = std::max<int64_t>(usualDuration, 1);
    }
    writeSample(previousFrame.data(), previousFrame.size(), duration, 0, true);
    previousStart += duration;
    const int64_t longestUsual = 1 << 16;       // anything longer is a gap
    usualDuration = std::min(duration, longestUsual);
}

void CopiedAudioTrack::finish() {
    if (previousFrame.empty()) {
        fail("an audio track is empty");
    }
    const bool lastIsShort = lastFrameDuration > 0 && lastFrameDuration < usualDuration - CLOSE_ENOUGH;
    writePreviousFrame(lastIsShort ? lastFrameDuration : usualDuration);

    const bool headerIsMissing = headerPackets.size() < PACKETS_FOR_EAC3_HEADER;
    if (codec == AV_CODEC_ID_EAC3 && headerIsMissing) {
        writeEac3Header(file, id, stream, headerPackets);
    }
}
