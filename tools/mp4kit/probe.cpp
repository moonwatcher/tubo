// Describes the streams of a file, mp4 or not, in the vocabulary of tubo's ns/medium/resource namespaces.

#include "mp4kit.hpp"

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/dovi_meta.h>
#include <libavutil/pixdesc.h>
}

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <iostream>
#include <map>
#include <vector>

using std::string;
using nlohmann::json;

namespace {

struct Input {
    AVFormatContext* c = nullptr;
    ~Input() { avformat_close_input(&c); }
};

string tag(AVDictionary* d, const char* name) {
    AVDictionaryEntry* e = av_dict_get(d, name, nullptr, 0);
    return e ? e->value : "";
}

// tubo's short names, the ones its presets match on. Anything else keeps its FFmpeg name.
string kindOf(AVCodecID id) {
    static const std::map<AVCodecID, string> NAMES = {
        {AV_CODEC_ID_VORBIS, "ogg"}, {AV_CODEC_ID_OPUS, "ogg"}, {AV_CODEC_ID_MOV_TEXT, "tx3g"}, {AV_CODEC_ID_SUBRIP, "srt"},
        {AV_CODEC_ID_SSA, "ass"}, {AV_CODEC_ID_WEBVTT, "vtt"}, {AV_CODEC_ID_TEXT, "txt"}, {AV_CODEC_ID_HDMV_PGS_SUBTITLE, "pgs"},
        {AV_CODEC_ID_DVD_SUBTITLE, "vobsub"}, {AV_CODEC_ID_MJPEG, "jpg"},
    };
    auto known = NAMES.find(id);
    if (known != NAMES.end()) return known->second;
    const string name = avcodec_get_name(id);
    return name.compare(0, 4, "pcm_") == 0 ? "pcm" : name;
}

double ratio(AVRational q) { return q.num > 0 && q.den > 0 ? av_q2d(q) : 0; }

json describe(AVFormatContext* c, AVStream* s, bool mp4) {
    const AVCodecParameters* p = s->codecpar;
    const bool picture = s->disposition & AV_DISPOSITION_ATTACHED_PIC;
    if (s->disposition & AV_DISPOSITION_TIMED_THUMBNAILS) return nullptr;    // the pictures of the chapters, not covers
    json r;
    switch (p->codec_type) {
        case AVMEDIA_TYPE_VIDEO: r["stream kind"] = picture ? "image" : "video"; break;
        case AVMEDIA_TYPE_AUDIO: r["stream kind"] = "audio"; break;
        case AVMEDIA_TYPE_SUBTITLE: r["stream kind"] = "caption"; break;
        default: return nullptr;
    }
    r["stream order"] = s->index;
    r["kind"] = kindOf(p->codec_id);
    r["format"] = avcodec_get_name(p->codec_id);
    if (const char* profile = avcodec_profile_name(p->codec_id, p->profile)) r["format profile"] = {string(profile)};
    if (p->codec_type == AVMEDIA_TYPE_VIDEO) {
        r["width"] = p->width;
        r["height"] = p->height;
        if (const char* pixel = av_get_pix_fmt_name(static_cast<AVPixelFormat>(p->format))) r["pixel format"] = pixel;
    }
    if (picture) return r;

    r["language"] = languageKey(tag(s->metadata, "language"));
    r["default"] = (s->disposition & AV_DISPOSITION_DEFAULT) != 0;
    string name = tag(s->metadata, "title");
    if (name.empty()) name = tag(s->metadata, "name");
    if (!name.empty()) r["stream name"] = name;
    if (p->bit_rate > 0) r["bit rate"] = p->bit_rate;
    if (s->duration > 0) r["duration"] = av_rescale_q(s->duration, s->time_base, {1, 1000});
    if (mp4) {
        char code[AV_FOURCC_MAX_STRING_SIZE];
        r["track id"] = s->id;
        r["sample entry"] = av_fourcc_make_string(code, p->codec_tag);
    }
    if (p->codec_type == AVMEDIA_TYPE_SUBTITLE) r["forced"] = (s->disposition & AV_DISPOSITION_FORCED) != 0;
    if (p->codec_type == AVMEDIA_TYPE_AUDIO) {
        r["channels"] = p->ch_layout.nb_channels;
        r["sample rate"] = p->sample_rate;
        if (p->bits_per_raw_sample > 0) r["bit depth"] = p->bits_per_raw_sample;
    }
    if (p->codec_type == AVMEDIA_TYPE_VIDEO) {
        AVRational sar = av_guess_sample_aspect_ratio(c, s, nullptr);
        const double pixel = ratio(sar) ? ratio(sar) : 1;
        r["pixel aspect ratio"] = pixel;
        if (p->height) r["display aspect ratio"] = pixel * p->width / p->height;
        if (double rate = ratio(s->avg_frame_rate)) r["frame rate"] = rate;
        if (s->nb_frames > 0) r["frame count"] = s->nb_frames;
        if (const AVPixFmtDescriptor* d = av_pix_fmt_desc_get(static_cast<AVPixelFormat>(p->format))) r["bit depth"] = d->comp[0].depth;
        const AVPacketSideData* side = av_packet_side_data_get(p->coded_side_data, p->nb_coded_side_data, AV_PKT_DATA_DOVI_CONF);
        if (side) r["dolby vision profile"] = reinterpret_cast<const AVDOVIDecoderConfigurationRecord*>(side->data)->dv_profile;
    }
    return r;
}

void open(Input& input, const string& path, bool raw = false) {
    av_log_set_level(AV_LOG_FATAL);
    char why[AV_ERROR_MAX_STRING_SIZE] = {0};
    AVDictionary* options = nullptr;
    if (raw) av_dict_set(&options, "ignore_editlist", "1", 0);   // every sample, also the ones that are not shown
    int code = avformat_open_input(&input.c, path.c_str(), nullptr, &options);
    av_dict_free(&options);
    if (code >= 0) code = avformat_find_stream_info(input.c, nullptr);
    if (code < 0) { av_strerror(code, why, sizeof(why)); fail("cannot read " + path + ": " + why); }
}

// a cover has no samples, the pictures of the chapters do
bool isCover(const AVStream* s) { return (s->disposition & AV_DISPOSITION_ATTACHED_PIC) && !(s->disposition & AV_DISPOSITION_TIMED_THUMBNAILS); }

struct Reader {
    int fd;
    explicit Reader(const string& path) : fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC)) { if (fd < 0) fail("cannot read " + path); }
    ~Reader() { ::close(fd); }
    void read(char* to, size_t size, int64_t at) {
        while (size) {
            const ssize_t n = ::pread(fd, to, size, at);
            if (n <= 0) fail("cannot read all of the media data");
            to += n; at += n; size -= n;
        }
    }
};

}  // namespace

void compare(const string& before, const string& after, bool everything, bool moved) {
    Input a, b;
    open(a, before, true);
    open(b, after, true);
    struct Piece { int64_t from, to, size; };
    std::vector<Piece> pieces;
    const string differs = "the new file does not hold the same media as the old one";
    int kept[2] = {0, 0};
    for (int side = 0; side < 2; side++)
        for (unsigned i = 0; i < (side ? b : a).c->nb_streams; i++) {
            const AVStream* s = (side ? b : a).c->streams[i];
            const AVMediaType type = s->codecpar->codec_type;
            kept[side] += !isCover(s) && (everything || type == AVMEDIA_TYPE_VIDEO || type == AVMEDIA_TYPE_AUDIO);
        }
    if (kept[0] != kept[1]) fail(differs);
    for (unsigned i = 0; i < a.c->nb_streams; i++) {
        AVStream* x = a.c->streams[i];
        const AVCodecParameters* p = x->codecpar;
        if (isCover(x)) continue;
        if (!everything && p->codec_type != AVMEDIA_TYPE_VIDEO && p->codec_type != AVMEDIA_TYPE_AUDIO) continue;
        AVStream* y = nullptr;
        for (unsigned j = 0; j < b.c->nb_streams; j++)
            if (b.c->streams[j]->id == x->id && !isCover(b.c->streams[j])) y = b.c->streams[j];
        const int count = avformat_index_get_entries_count(x);
        if (!y || y->codecpar->codec_type != p->codec_type || y->codecpar->codec_tag != p->codec_tag || av_cmp_q(x->time_base, y->time_base) ||
            avformat_index_get_entries_count(y) != count || y->codecpar->extradata_size != p->extradata_size ||
            (p->extradata_size && memcmp(y->codecpar->extradata, p->extradata, p->extradata_size))) fail(differs);
        for (int n = 0; n < count; n++) {
            const AVIndexEntry *s = avformat_index_get_entry(x, n), *t = avformat_index_get_entry(y, n);
            if (s->size != t->size || s->timestamp != t->timestamp || s->flags != t->flags) fail(differs);
            if (!moved || s->pos != t->pos || !n || n + 1 == count) pieces.push_back({s->pos, t->pos, s->size});
        }
    }
    // in the order they are on the disk, neighbours together
    std::sort(pieces.begin(), pieces.end(), [](const Piece& l, const Piece& r) { return l.to < r.to; });
    int64_t total = 0, done = 0;
    for (const Piece& p : pieces) total += p.size;
    Reader left(before), right(after);
    const int64_t LARGEST = 8 << 20;
    std::vector<char> one, two;
    int shown = -1;
    for (size_t i = 0; i < pieces.size();) {
        Piece run = pieces[i++];
        while (i < pieces.size() && pieces[i].from == run.from + run.size && pieces[i].to == run.to + run.size && run.size + pieces[i].size <= LARGEST) run.size += pieces[i++].size;
        one.resize(run.size); two.resize(run.size);
        left.read(one.data(), run.size, run.from);
        right.read(two.data(), run.size, run.to);
        if (one != two) fail(differs);
        done += run.size;
        const int percent = total ? static_cast<int>(done * 100 / total) : 100;
        if (!moved && percent > shown) std::cout << "checking: " << (shown = percent) << "%" << std::endl;
    }
}

string picture(const string& path, int order) {
    Input input;
    open(input, path);
    if (order < 0 || order >= static_cast<int>(input.c->nb_streams) || !input.c->streams[order]->attached_pic.size) fail("stream " + std::to_string(order) + " is not a cover");
    const AVPacket& p = input.c->streams[order]->attached_pic;
    return string(reinterpret_cast<const char*>(p.data), p.size);
}

json probe(const string& path) {
    Input input;
    open(input, path);
    AVFormatContext* c = input.c;

    // what the content is, whatever the file is called
    const string container = c->iformat->name;
    const bool mp4 = container.find("mp4") != string::npos;
    json streams = json::array(), meta;
    std::map<string, int> position;
    for (unsigned i = 0; i < c->nb_streams; i++) {
        json s = describe(c, c->streams[i], mp4);
        if (s.is_null()) continue;
        s["stream kind position"] = ++position[s["stream kind"].get<string>()];
        streams.push_back(s);
    }
    if (c->nb_chapters) {
        json marks = json::array();
        for (unsigned i = 0; i < c->nb_chapters; i++)
            marks.push_back({{"time", av_rescale_q(c->chapters[i]->start, c->chapters[i]->time_base, {1, 1000})}, {"name", tag(c->chapters[i]->metadata, "title")}});
        streams.push_back({{"stream kind", "menu"}, {"stream kind position", 1}, {"kind", "chp"}, {"chapter", marks}});
    }
    meta["format"] = container;
    meta["kind"] = mp4 ? (position["video"] ? "m4v" : "m4a") : container.find("matroska") == 0 ? "mkv" : container.substr(0, container.find(','));
    if (c->duration > 0) meta["duration"] = c->duration / 1000;
    if (c->bit_rate > 0) meta["bit rate"] = c->bit_rate;
    if (int64_t size = avio_size(c->pb); size > 0) meta["file size"] = size;
    const string title = tag(c->metadata, "title"), genre = tag(c->metadata, "genre");
    if (!genre.empty()) meta["genre name"] = genre;   // old files only have a number, FFmpeg knows its name
    if (!mp4 && !title.empty()) meta["track name"] = title;
    return {{"meta", meta}, {"stream", streams}};
}
