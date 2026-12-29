#include "describe.hpp"

#include "common.hpp"
#include "ffmpeg.hpp"
#include "language.hpp"

extern "C" {
#include <libavutil/dovi_meta.h>
#include <libavutil/pixdesc.h>
}

#include <map>

using nlohmann::json;
using std::string;

namespace {

const AVRational MILLISECONDS = {1, 1000};

// The short names that tubo's presets match on. Everything else keeps the name FFmpeg has for it.
string kindOf(AVCodecID codec) {
    static const std::map<AVCodecID, string> SHORT_NAMES = {
        {AV_CODEC_ID_VORBIS, "ogg"},
        {AV_CODEC_ID_OPUS, "ogg"},
        {AV_CODEC_ID_MOV_TEXT, "tx3g"},
        {AV_CODEC_ID_SUBRIP, "srt"},
        {AV_CODEC_ID_SSA, "ass"},
        {AV_CODEC_ID_WEBVTT, "vtt"},
        {AV_CODEC_ID_TEXT, "txt"},
        {AV_CODEC_ID_HDMV_PGS_SUBTITLE, "pgs"},
        {AV_CODEC_ID_DVD_SUBTITLE, "vobsub"},
        {AV_CODEC_ID_MJPEG, "jpg"},
    };
    const auto known = SHORT_NAMES.find(codec);
    if (known != SHORT_NAMES.end()) {
        return known->second;
    }
    const string name = avcodec_get_name(codec);
    const bool isPcm = name.compare(0, 4, "pcm_") == 0;     // there are dozens, like pcm_s24le
    return isPcm ? "pcm" : name;
}

// Empty for what tubo has no name for, like attached fonts.
string streamKindOf(const AVStream* stream) {
    switch (stream->codecpar->codec_type) {
        case AVMEDIA_TYPE_VIDEO: return isCover(stream) ? "image" : "video";
        case AVMEDIA_TYPE_AUDIO: return "audio";
        case AVMEDIA_TYPE_SUBTITLE: return "caption";
        default: return "";
    }
}

// Zero when it is not known.
double ratio(AVRational fraction) {
    return fraction.num > 0 && fraction.den > 0 ? av_q2d(fraction) : 0;
}

AVPixelFormat pixelFormat(const AVStream* stream) {
    return static_cast<AVPixelFormat>(stream->codecpar->format);
}

void describeCodec(const AVStream* stream, json& description) {
    const AVCodecParameters* codec = stream->codecpar;
    description["stream order"] = stream->index;
    description["kind"] = kindOf(codec->codec_id);
    description["format"] = avcodec_get_name(codec->codec_id);
    if (const char* profile = avcodec_profile_name(codec->codec_id, codec->profile)) {
        description["format profile"] = {string(profile)};
    }
}

void describePicture(const AVStream* stream, json& description) {
    description["width"] = stream->codecpar->width;
    description["height"] = stream->codecpar->height;
    if (const char* format = av_get_pix_fmt_name(pixelFormat(stream))) {
        description["pixel format"] = format;
    }
}

void describeTrack(const AVStream* stream, bool inMp4, json& description) {
    const AVCodecParameters* codec = stream->codecpar;
    description["language"] = documentLanguage(metadataEntry(stream->metadata, "language"));
    description["default"] = (stream->disposition & AV_DISPOSITION_DEFAULT) != 0;

    string name = metadataEntry(stream->metadata, "title");
    if (name.empty()) {
        name = metadataEntry(stream->metadata, "name");
    }
    if (!name.empty()) {
        description["stream name"] = name;
    }
    if (codec->bit_rate > 0) {
        description["bit rate"] = codec->bit_rate;
    }
    if (stream->duration > 0) {
        description["duration"] = av_rescale_q(stream->duration, stream->time_base, MILLISECONDS);
    }
    if (inMp4) {
        char code[AV_FOURCC_MAX_STRING_SIZE];
        description["track id"] = stream->id;
        description["sample entry"] = av_fourcc_make_string(code, codec->codec_tag);
    }
}

void describeAudio(const AVStream* stream, json& description) {
    const AVCodecParameters* codec = stream->codecpar;
    description["channels"] = codec->ch_layout.nb_channels;
    description["sample rate"] = codec->sample_rate;
    if (codec->bits_per_raw_sample > 0) {
        description["bit depth"] = codec->bits_per_raw_sample;
    }
}

void describeVideo(AVFormatContext* file, AVStream* stream, json& description) {
    const AVCodecParameters* codec = stream->codecpar;
    const double knownAspect = ratio(av_guess_sample_aspect_ratio(file, stream, nullptr));
    const double pixelAspect = knownAspect ? knownAspect : 1;
    description["pixel aspect ratio"] = pixelAspect;
    if (codec->height) {
        description["display aspect ratio"] = pixelAspect * codec->width / codec->height;
    }
    if (const double rate = ratio(stream->avg_frame_rate)) {
        description["frame rate"] = rate;
    }
    if (stream->nb_frames > 0) {
        description["frame count"] = stream->nb_frames;
    }
    if (const AVPixFmtDescriptor* format = av_pix_fmt_desc_get(pixelFormat(stream))) {
        description["bit depth"] = format->comp[0].depth;
    }
    const auto* dolbyVision =
        findSideData<AVDOVIDecoderConfigurationRecord>(codec, AV_PKT_DATA_DOVI_CONF);
    if (dolbyVision) {
        description["dolby vision profile"] = dolbyVision->dv_profile;
    }
}

// Null for a stream that tubo has no use for.
json describeStream(AVFormatContext* file, AVStream* stream, bool inMp4) {
    const string kind = streamKindOf(stream);
    const bool isChapterPicture = stream->disposition & AV_DISPOSITION_TIMED_THUMBNAILS;
    if (kind.empty() || isChapterPicture) {
        return nullptr;
    }
    json description;
    description["stream kind"] = kind;
    describeCodec(stream, description);
    if (kind == "image" || kind == "video") {
        describePicture(stream, description);
    }
    if (kind == "image") {
        return description;
    }
    describeTrack(stream, inMp4, description);
    if (kind == "audio") {
        describeAudio(stream, description);
    } else if (kind == "video") {
        describeVideo(file, stream, description);
    } else {
        description["forced"] = (stream->disposition & AV_DISPOSITION_FORCED) != 0;
    }
    return description;
}

json describeChapters(const AVFormatContext* file) {
    json chapters = json::array();
    for (unsigned i = 0; i < file->nb_chapters; i++) {
        const AVChapter* chapter = file->chapters[i];
        chapters.push_back({
            {"time", av_rescale_q(chapter->start, chapter->time_base, MILLISECONDS)},
            {"name", metadataEntry(chapter->metadata, "title")},
        });
    }
    return {
        {"stream kind", "menu"},
        {"stream kind position", 1},
        {"kind", "chp"},
        {"chapter", chapters},
    };
}

json describeWhole(const AVFormatContext* file, bool inMp4, bool hasVideo) {
    // What the content is, whatever the file is called. FFmpeg lists every name a format has, like
    // "matroska,webm".
    const string format = file->iformat->name;
    json meta;
    meta["format"] = format;
    if (inMp4) {
        meta["kind"] = hasVideo ? "m4v" : "m4a";
    } else if (format.compare(0, 8, "matroska") == 0) {
        meta["kind"] = "mkv";
    } else {
        meta["kind"] = format.substr(0, format.find(','));
    }
    if (file->duration > 0) {
        meta["duration"] = file->duration / 1000;
    }
    if (file->bit_rate > 0) {
        meta["bit rate"] = file->bit_rate;
    }
    const int64_t size = avio_size(file->pb);
    if (size > 0) {
        meta["file size"] = size;
    }
    // Old mp4 files only have a number for the genre, and FFmpeg knows the name that goes with it.
    const string genre = metadataEntry(file->metadata, "genre");
    if (!genre.empty()) {
        meta["genre name"] = genre;
    }
    const string title = metadataEntry(file->metadata, "title");
    if (!inMp4 && !title.empty()) {
        meta["track name"] = title;
    }
    return meta;
}

}  // namespace

json describeMedia(const string& path) {
    const MediaInput file(path);
    const bool inMp4 = string(file->iformat->name).find("mp4") != string::npos;

    json streams = json::array();
    std::map<string, int> countOfKind;
    for (unsigned i = 0; i < file->nb_streams; i++) {
        json stream = describeStream(file.get(), file->streams[i], inMp4);
        if (stream.is_null()) {
            continue;
        }
        const string kind = stream["stream kind"];
        countOfKind[kind]++;
        stream["stream kind position"] = countOfKind[kind];
        streams.push_back(stream);
    }
    if (file->nb_chapters) {
        streams.push_back(describeChapters(file.get()));
    }
    const bool hasVideo = countOfKind["video"] > 0;
    return {
        {"meta", describeWhole(file.get(), inMp4, hasVideo)},
        {"stream", streams},
    };
}

string readCover(const string& path, int streamOrder) {
    const MediaInput file(path);
    const int streamCount = static_cast<int>(file->nb_streams);
    const bool exists = streamOrder >= 0 && streamOrder < streamCount;
    if (!exists || !file->streams[streamOrder]->attached_pic.size) {
        fail("stream " + std::to_string(streamOrder) + " is not a cover");
    }
    const AVPacket& picture = file->streams[streamOrder]->attached_pic;
    return string(reinterpret_cast<const char*>(picture.data), picture.size);
}
