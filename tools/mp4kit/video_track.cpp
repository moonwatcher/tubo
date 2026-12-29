// How a frame gets its times, and what is written about the track, follows MP42MkvImporter and
// MP42Muxer from MP42Foundation, see main.cpp.

#include "video_track.hpp"

#include "common.hpp"
#include "hevc_header.hpp"

extern "C" {
#include <libavutil/dovi_meta.h>
#include <libavutil/mastering_display_metadata.h>
}

#include <algorithm>
#include <cmath>

using std::string;
using std::vector;

namespace {

const uint32_t TIME_SCALE = 100000;     // Subler's choice, a hundred units per millisecond
const size_t FRAMES_TO_REORDER = 32;    // H.264 and HEVC may hold back 16 at most
const size_t FRAMES_TO_MEASURE = 300;   // enough to see how far frames are moved

uint16_t shortFrom(int number) {
    return static_cast<uint16_t>(number);
}

// Reads one kind of parameter sets from an H.264 header, and returns where the next part starts.
template <typename AddSet>
size_t readParameterSets(const vector<uint8_t>& header, size_t at, uint8_t countBits, AddSet add) {
    if (at >= header.size()) {
        fail("the H.264 header is cut short");
    }
    const int count = header[at] & countBits;
    if (count == 0) {
        fail("the H.264 header has no parameter sets");
    }
    at++;
    for (int i = 0; i < count; i++) {
        if (at + 2 > header.size()) {
            fail("the H.264 header is cut short");
        }
        const uint16_t size = static_cast<uint16_t>(readBigEndian(&header[at], 2));
        at += 2;
        if (at + size > header.size()) {
            fail("the H.264 header is cut short");
        }
        add(header.data() + at, size);
        at += size;
    }
    return at;
}

}  // namespace

VideoTrack::VideoTrack(MP4FileHandle file, AVStream* stream, AVRational pixelAspect,
                       int64_t sourceStart)
    : OutputTrack(file, stream, sourceStart) {
    timeScale = TIME_SCALE;
    const AVCodecParameters* codec = stream->codecpar;
    if (codec->codec_id == AV_CODEC_ID_H264) {
        addH264Track(codec);
    } else if (codec->codec_id == AV_CODEC_ID_HEVC) {
        addHevcTrack(codec);
    } else {
        fail(string("cannot repackage ") + avcodec_get_name(codec->codec_id) +
             " video, it has to be encoded");
    }
    writeSize(codec, pixelAspect);
    writeColour(codec);
    writeBrightness(codec);
    MP4SetTrackDurationPerChunk(file, id, timeScale / 8);
}

// The header is a version, a profile, its compatibility, a level, the size of the length in front of
// every unit, and then the parameter sets of two kinds.
void VideoTrack::addH264Track(const AVCodecParameters* codec) {
    const vector<uint8_t> header(codec->extradata, codec->extradata + codec->extradata_size);
    if (header.size() < 7 || header[0] != 1) {
        fail("the H.264 stream has no usable header");
    }
    const uint8_t profile = header[1];
    const uint8_t compatibility = header[2];
    const uint8_t level = header[3];
    const uint8_t lengthSizeLessOne = header[4] & 3;
    id = MP4AddH264VideoTrack(file, timeScale, MP4_INVALID_DURATION, shortFrom(codec->width),
                              shortFrom(codec->height), profile, compatibility, level,
                              lengthSizeLessOne);
    require(id != MP4_INVALID_TRACK_ID, "add the video track");

    const size_t sequenceSets = 5;
    const size_t pictureSets = readParameterSets(
        header, sequenceSets, 0x1f, [&](const uint8_t* bytes, uint16_t size) {
            MP4AddH264SequenceParameterSet(file, id, bytes, size);
        });
    readParameterSets(header, pictureSets, 0xff, [&](const uint8_t* bytes, uint16_t size) {
        MP4AddH264PictureParameterSet(file, id, bytes, size);
    });
    MP4SetVideoProfileLevel(file, 0x15);    // "H.264", for players that only read this
}

void VideoTrack::addHevcTrack(const AVCodecParameters* codec) {
    vector<uint8_t> header(codec->extradata, codec->extradata + codec->extradata_size);
    if (!markHevcHeaderComplete(header)) {
        fail("the HEVC stream has no complete header");
    }
    const uint16_t width = shortFrom(codec->width);
    const uint16_t height = shortFrom(codec->height);
    const uint32_t headerSize = static_cast<uint32_t>(header.size());
    const bool completeHeader = true;       // the track is then called hvc1 or dvh1, not hev1 or dvhe
    const auto* dolby = findSideData<AVDOVIDecoderConfigurationRecord>(codec, AV_PKT_DATA_DOVI_CONF);

    // Profile 5 is only Dolby Vision, and says so in the name of the track. The other profiles are
    // HEVC that every player can show, with Dolby Vision on top of it.
    const bool onlyDolbyVision = dolby && dolby->dv_profile == 5;
    if (onlyDolbyVision) {
        id = MP4AddDolbyVisionH265VideoTrack(
            file, timeScale, MP4_INVALID_DURATION, width, height, header.data(), headerSize,
            dolby->dv_version_major, dolby->dv_version_minor, dolby->dv_profile, dolby->dv_level,
            dolby->rpu_present_flag, dolby->el_present_flag, dolby->bl_present_flag,
            dolby->dv_bl_signal_compatibility_id, completeHeader);
    } else {
        id = MP4AddH265VideoTrack(file, timeScale, MP4_INVALID_DURATION, width, height,
                                  header.data(), headerSize, completeHeader);
    }
    require(id != MP4_INVALID_TRACK_ID, "add the video track");
    if (dolby && !onlyDolbyVision) {
        MP4SetDolbyVisionMetadata(
            file, id, dolby->dv_version_major, dolby->dv_version_minor, dolby->dv_profile,
            dolby->dv_level, dolby->rpu_present_flag, dolby->el_present_flag,
            dolby->bl_present_flag, dolby->dv_bl_signal_compatibility_id);
    }
}

// The track has the size on the screen, which differs from the picture when pixels are not square.
void VideoTrack::writeSize(const AVCodecParameters* codec, AVRational pixelAspect) {
    if (pixelAspect.num < 1 || pixelAspect.den < 1) {
        pixelAspect = {1, 1};
    }
    const double pictureWidth = shortFrom(codec->width);
    const double width = std::floor(pictureWidth * pixelAspect.num / pixelAspect.den);
    MP4SetTrackFloatProperty(file, id, "tkhd.width", static_cast<float>(width));
    MP4SetTrackFloatProperty(file, id, "tkhd.height", shortFrom(codec->height));
    MP4AddPixelAspectRatio(file, id, pixelAspect.num, pixelAspect.den);
}

void VideoTrack::writeColour(const AVCodecParameters* codec) {
    const auto isKnown = [](int value) { return value != 0 && value != 2; };    // 2: unspecified
    if (!isKnown(codec->color_primaries) || !isKnown(codec->color_trc) ||
        !isKnown(codec->color_space)) {
        return;
    }
    MP4AddColr(file, id, codec->color_primaries, codec->color_trc, codec->color_space);
    setNumber("mdia.minf.stbl.stsd.*.colr.full_range_flag", codec->color_range == AVCOL_RANGE_JPEG);
}

// HDR video says how bright it gets, and what screen it was made on.
void VideoTrack::writeBrightness(const AVCodecParameters* codec) {
    const auto* light =
        findSideData<AVContentLightMetadata>(codec, AV_PKT_DATA_CONTENT_LIGHT_LEVEL);
    if (light && light->MaxCLL && light->MaxFALL) {
        MP4SetContentLightMetadata(file, id, light->MaxCLL, light->MaxFALL);
    }

    const auto* screen =
        findSideData<AVMasteringDisplayMetadata>(codec, AV_PKT_DATA_MASTERING_DISPLAY_METADATA);
    if (!screen || !screen->has_primaries || !screen->has_luminance) {
        return;
    }
    // Colours are counted in steps of 1/50000, and brightness in steps of 1/10000.
    const auto colour = [](AVRational value) {
        return static_cast<uint16_t>(std::lround(av_q2d(value) * 50000));
    };
    const auto brightness = [](AVRational value) {
        return static_cast<uint32_t>(std::lround(av_q2d(value) * 10000));
    };
    const AVRational* red = screen->display_primaries[0];
    const AVRational* green = screen->display_primaries[1];
    const AVRational* blue = screen->display_primaries[2];
    const AVRational* white = screen->white_point;
    MP4SetMasteringDisplayMetadata(
        file, id, colour(green[0]), colour(green[1]), colour(blue[0]), colour(blue[1]),
        colour(red[0]), colour(red[1]), colour(white[0]), colour(white[1]),
        brightness(screen->max_luminance), brightness(screen->min_luminance));
}

void VideoTrack::addPacket(const AVPacket* packet) {
    if (packet->size == 0) {
        return;
    }
    if (packet->pts == AV_NOPTS_VALUE) {
        fail("the video has no timestamps, it has to be encoded");
    }
    if (packet->duration > 0) {
        lastDuration = durationInTrackUnits(packet->duration);
    }
    FrameData frame;
    frame.bytes.assign(packet->data, packet->data + packet->size);
    frame.shownAt = toTrackUnits(sinceSourceStart(packet->pts));
    frame.isSyncSample = packet->flags & AV_PKT_FLAG_KEY;
    waitingTimes.insert(frame.shownAt);
    waiting.push_back(std::move(frame));

    if (delayIsKnown) {
        while (waiting.size() > FRAMES_TO_REORDER) {
            writeOldestFrame();
        }
    } else if (waiting.size() >= FRAMES_TO_MEASURE) {
        measureDelay();
    }
}

// No frame may be shown before it is decoded. So everything is shown later, by as much as the frame
// that is furthest ahead needs.
void VideoTrack::measureDelay() {
    if (waiting.empty()) {
        fail("the video track is empty");
    }
    firstShownAt = *waitingTimes.begin();
    start = std::max<int64_t>(0, av_rescale(firstShownAt, MICROSECONDS.den, timeScale));
    auto decodeTime = waitingTimes.begin();
    for (const FrameData& frame : waiting) {
        delay = std::max(delay, *decodeTime - frame.shownAt);
        ++decodeTime;
    }
    delayIsKnown = true;
}

void VideoTrack::writeOldestFrame() {
    const FrameData frame = std::move(waiting.front());
    waiting.pop_front();
    waitingTimes.erase(waitingTimes.begin());       // this frame is decoded at that time

    int64_t duration = lastDuration;
    if (!waitingTimes.empty()) {
        const int64_t nextDecodedAt = *waitingTimes.begin() - firstShownAt;
        duration = nextDecodedAt - decodedAt;
    }
    duration = std::max<int64_t>(duration, 1);

    const int64_t offset = frame.shownAt - firstShownAt - decodedAt;
    if (offset + delay < 0) {
        earlyFrames.push_back({sampleCount + 1, offset});
    }
    const int64_t delayedOffset = std::max<int64_t>(offset + delay, 0);
    writeSample(frame.bytes.data(), frame.bytes.size(), duration, delayedOffset, frame.isSyncSample);
    decodedAt += duration;
}

// Rare: later frames were moved further than any of the first ones, so the delay was too short.
void VideoTrack::correctEarlyFrames() {
    int64_t neededDelay = delay;
    for (const EarlyFrame& frame : earlyFrames) {
        neededDelay = std::max(neededDelay, -frame.offset);
    }
    const int64_t extra = neededDelay - delay;
    for (uint32_t sample = 1; sample <= sampleCount; sample++) {
        const int64_t offset = MP4GetSampleRenderingOffset(file, id, sample);
        MP4SetSampleRenderingOffset(file, id, sample, offset + extra);
    }
    for (const EarlyFrame& frame : earlyFrames) {
        MP4SetSampleRenderingOffset(file, id, frame.sample, frame.offset + neededDelay);
    }
    delay = neededDelay;
}

void VideoTrack::finish() {
    if (!delayIsKnown) {
        measureDelay();
    }
    while (!waiting.empty()) {
        writeOldestFrame();
    }
    if (!earlyFrames.empty()) {
        correctEarlyFrames();
    }
    leadIn = delay;
}

// The delay moves the picture, it does not take anything away from it.
uint64_t VideoTrack::playedDuration() const {
    return MP4GetTrackDuration(file, id);
}
