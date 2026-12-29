// Repackages a Matroska file, or anything else FFmpeg can read, into an mp4 without encoding the video.
//
// Follows MP42Muxer, MP42MkvImporter and FileImportController from Subler and MP42Foundation,
// Copyright Damiano Galassi, https://github.com/SublerApp, GNU General Public License version 2.
// What Subler gets from CoreAudio and its own parsers comes from FFmpeg here.

#include "mp4kit.hpp"

#include <mp4v2/mp4v2.h>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavfilter/avfilter.h>
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
#include <libavformat/avformat.h>
#include <libavutil/channel_layout.h>
#include <libavutil/dovi_meta.h>
#include <libavutil/mastering_display_metadata.h>
#include <libavutil/mathematics.h>
}

#include <algorithm>
#include <cmath>
#include <cstring>
#include <deque>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <set>

using std::string;
using std::vector;

namespace {

const uint32_t VIDEO_SCALE = 100000;   // Subler's choice for Matroska, a hundred units per millisecond
const size_t REORDER = 32;             // more than the 16 frames H.264 and HEVC may reorder
const size_t SETTLE = 300;             // frames held back to learn the composition offset
const AVRational MOVIE = {1, 1000000};

void av(int code, const string& what) {
    if (code >= 0) return;
    char text[AV_ERROR_MAX_STRING_SIZE] = {0};
    av_strerror(code, text, sizeof(text));
    fail(what + ": " + text);
}
void ok(bool good, const string& what) { if (!good) fail("failed to " + what); }

template <typename T, void (*F)(T**)> struct Release { void operator()(T* p) const { F(&p); } };
typedef std::unique_ptr<AVPacket, Release<AVPacket, av_packet_free>> Packet;
typedef std::unique_ptr<AVFrame, Release<AVFrame, av_frame_free>> Frame;
typedef std::unique_ptr<AVCodecContext, Release<AVCodecContext, avcodec_free_context>> Codec;
typedef std::unique_ptr<AVFilterGraph, Release<AVFilterGraph, avfilter_graph_free>> Graph;

struct Input {
    AVFormatContext* c = nullptr;
    ~Input() { avformat_close_input(&c); }
};

string tag(AVDictionary* d, const char* name) {
    AVDictionaryEntry* e = av_dict_get(d, name, nullptr, 0);
    return e ? e->value : "";
}

// ---------------------------------------------------------------- one track of the new file

struct Track {
    MP4FileHandle h;
    AVStream* in;
    MP4TrackId id = MP4_INVALID_TRACK_ID;
    uint32_t scale = 0;
    int64_t base = 0;      // where the source starts, in microseconds
    int64_t start = -1;    // when this track starts, in microseconds after that
    int64_t skip = 0;      // media to leave out at the front, in track units
    uint32_t samples = 0;
    string name;

    Track(MP4FileHandle h, AVStream* in, int64_t base) : h(h), in(in), base(base), name(tag(in->metadata, "title")) {}
    virtual ~Track() {}
    virtual void packet(const AVPacket* p) = 0;
    virtual void finish() = 0;

    int64_t time(int64_t v) const { return av_rescale_q(v, in->time_base, MOVIE) - base; }
    void write(const uint8_t* data, size_t size, uint64_t duration, uint64_t offset, bool sync) {
        ok(MP4WriteSample(h, id, data, static_cast<uint32_t>(size), duration, offset, sync), "write a sample, is the disk full?");
        samples++;
    }
    void set(const string& property, uint64_t v) { ok(MP4SetTrackIntegerProperty(h, id, property.c_str(), v), "set " + property); }

    void close(uint64_t group, bool enabled, bool video) {
        // an empty edit delays the track, the next one leaves out the reordering or encoder delay
        const uint32_t movie = MP4GetTimeScale(h);
        uint64_t length = MP4GetTrackDuration(h, id);
        if (!video) length -= std::min<uint64_t>(length, skip);   // reordering delays the picture but does not shorten it
        if (start > 500) MP4AddTrackEdit(h, id, MP4_INVALID_EDIT_ID, static_cast<MP4Timestamp>(-1), av_rescale(start, movie, 1000000), false);
        MP4AddTrackEdit(h, id, MP4_INVALID_EDIT_ID, skip, av_rescale(length, movie, scale), false);

        const string language = languageThree(tag(in->metadata, "language"));
        MP4SetTrackLanguage(h, id, language.c_str());
        MP4SetTrackExtendedLanguage(h, id, languageTwo(language).c_str());
        MP4SetTrackName(h, id, name.c_str());
        set("tkhd.alternate_group", group);
        set("tkhd.flags", enabled ? 3 : 2);
    }
};

// ---------------------------------------------------------------- video

// Apple only plays hvc1, which promises that the parameter sets are complete in the header
bool completeHevc(vector<uint8_t>& c) {
    if (c.size() < 23) return false;
    c[0] = 1;
    size_t p = 23;
    std::set<int> found;
    for (int i = 0; i < c[22]; i++) {
        if (p + 3 > c.size()) return false;
        int type = c[p] & 0x3f, count = c[p + 1] << 8 | c[p + 2];
        if (count && type >= 32 && type <= 34) { c[p] |= 0x80; found.insert(type); }
        p += 3;
        while (count--) {
            if (p + 2 > c.size()) return false;
            p += 2 + (c[p] << 8 | c[p + 1]);
            if (p > c.size()) return false;
        }
    }
    return found.size() == 3;
}

// Some files, dvhe and hev1, keep the parameter sets only inside the pictures. This finds them there.
void fillHevcHeader(const string& path, int index, AVCodecParameters* p) {
    vector<uint8_t> x(p->extradata, p->extradata + p->extradata_size);
    if (completeHevc(x) || x.size() < 23) return;
    x.assign(p->extradata, p->extradata + 23);
    const size_t prefix = (x[21] & 3) + 1;
    Input again;
    if (avformat_open_input(&again.c, path.c_str(), nullptr, nullptr) < 0) return;
    for (unsigned i = 0; i < again.c->nb_streams; i++) again.c->streams[i]->discard = static_cast<int>(i) == index ? AVDISCARD_DEFAULT : AVDISCARD_ALL;
    std::map<int, vector<vector<uint8_t>>> sets;
    AVPacket* packet = av_packet_alloc();
    for (int seen = 0; seen < 250 && sets.size() < 3 && av_read_frame(again.c, packet) >= 0; av_packet_unref(packet)) {
        if (packet->stream_index != index) continue;
        seen++;
        const uint8_t* d = packet->data;
        for (size_t at = 0, size = packet->size; at + prefix <= size;) {
            size_t length = 0;
            for (size_t i = 0; i < prefix; i++) length = length << 8 | d[at++];
            if (length < 2 || length > size - at) break;
            const int type = d[at] >> 1 & 0x3f;
            if (type >= 32 && type <= 34 && length <= 0xffff) {
                vector<uint8_t> unit(d + at, d + at + length);
                auto& known = sets[type];
                if (std::find(known.begin(), known.end(), unit) == known.end()) known.push_back(unit);
            }
            at += length;
        }
    }
    av_packet_free(&packet);
    if (sets.size() < 3) return;
    x[22] = 3;
    for (auto& kind : sets) {
        x.push_back(static_cast<uint8_t>(0x80 | kind.first));
        x.push_back(static_cast<uint8_t>(kind.second.size() >> 8));
        x.push_back(static_cast<uint8_t>(kind.second.size()));
        for (auto& unit : kind.second) {
            x.push_back(static_cast<uint8_t>(unit.size() >> 8));
            x.push_back(static_cast<uint8_t>(unit.size()));
            x.insert(x.end(), unit.begin(), unit.end());
        }
    }
    av_freep(&p->extradata);
    p->extradata = static_cast<uint8_t*>(av_mallocz(x.size() + AV_INPUT_BUFFER_PADDING_SIZE));
    std::copy(x.begin(), x.end(), p->extradata);
    p->extradata_size = static_cast<int>(x.size());
}

struct Video : Track {
    struct Sample { vector<uint8_t> data; int64_t pts; bool sync; };
    std::deque<Sample> waiting;        // decode order
    std::multiset<int64_t> times;      // the same frames' times, in display order
    int64_t clock = 0, first = 0, shift = 0, last = 0, lowest = 0;
    bool settled = false;
    double width = 0, height = 0;

    Video(MP4FileHandle h, AVStream* in, AVRational sar, int64_t base) : Track(h, in, base) {
        const AVCodecParameters* p = in->codecpar;
        scale = VIDEO_SCALE;
        vector<uint8_t> x(p->extradata, p->extradata + p->extradata_size);
        const uint16_t w = static_cast<uint16_t>(p->width), t = static_cast<uint16_t>(p->height);
        const AVDOVIDecoderConfigurationRecord* dv = side<AVDOVIDecoderConfigurationRecord>(AV_PKT_DATA_DOVI_CONF);

        if (p->codec_id == AV_CODEC_ID_H264) {
            if (x.size() < 7 || x[0] != 1) fail("the H.264 stream has no usable header");
            id = MP4AddH264VideoTrack(h, scale, MP4_INVALID_DURATION, w, t, x[1], x[2], x[3], x[4] & 3);
            ok(id != MP4_INVALID_TRACK_ID, "add the video track");
            size_t at = 5;
            for (int set = 0; set < 2; set++) {
                if (at >= x.size()) fail("the H.264 header is cut short");
                int count = set ? x[at] : x[at] & 0x1f;
                if (!count) fail("the H.264 header has no parameter sets");
                for (at++; count--;) {
                    if (at + 2 > x.size()) fail("the H.264 header is cut short");
                    const uint16_t size = static_cast<uint16_t>(x[at] << 8 | x[at + 1]);
                    at += 2;
                    if (at + size > x.size()) fail("the H.264 header is cut short");
                    (set ? MP4AddH264PictureParameterSet : MP4AddH264SequenceParameterSet)(h, id, &x[at], size);
                    at += size;
                }
            }
            MP4SetVideoProfileLevel(h, 0x15);
        } else if (p->codec_id == AV_CODEC_ID_HEVC) {
            if (!completeHevc(x)) fail("the HEVC stream has no complete header");
            const uint32_t size = static_cast<uint32_t>(x.size());
            if (dv && dv->dv_profile == 5)
                id = MP4AddDolbyVisionH265VideoTrack(h, scale, MP4_INVALID_DURATION, w, t, x.data(), size, dv->dv_version_major,
                    dv->dv_version_minor, dv->dv_profile, dv->dv_level, dv->rpu_present_flag, dv->el_present_flag, dv->bl_present_flag,
                    dv->dv_bl_signal_compatibility_id, true);
            else id = MP4AddH265VideoTrack(h, scale, MP4_INVALID_DURATION, w, t, x.data(), size, true);
            ok(id != MP4_INVALID_TRACK_ID, "add the video track");
            if (dv && dv->dv_profile != 5)
                MP4SetDolbyVisionMetadata(h, id, dv->dv_version_major, dv->dv_version_minor, dv->dv_profile, dv->dv_level,
                    dv->rpu_present_flag, dv->el_present_flag, dv->bl_present_flag, dv->dv_bl_signal_compatibility_id);
        } else fail(string("cannot repackage ") + avcodec_get_name(p->codec_id) + " video, it has to be encoded");

        if (sar.num < 1 || sar.den < 1) sar = {1, 1};
        width = std::floor(static_cast<double>(w) * sar.num / sar.den);
        height = t;
        MP4SetTrackFloatProperty(h, id, "tkhd.width", static_cast<float>(width));
        MP4SetTrackFloatProperty(h, id, "tkhd.height", static_cast<float>(height));
        MP4AddPixelAspectRatio(h, id, sar.num, sar.den);
        colour(p);
    }

    template <typename T> const T* side(AVPacketSideDataType type) const {
        const AVPacketSideData* d = av_packet_side_data_get(in->codecpar->coded_side_data, in->codecpar->nb_coded_side_data, type);
        return d ? reinterpret_cast<const T*>(d->data) : nullptr;
    }
    void colour(const AVCodecParameters* p) {
        const int unknown = 2;
        if (p->color_primaries && p->color_primaries != unknown && p->color_trc && p->color_trc != unknown && p->color_space != unknown && p->color_space) {
            MP4AddColr(h, id, p->color_primaries, p->color_trc, p->color_space);
            set("mdia.minf.stbl.stsd.*.colr.full_range_flag", p->color_range == AVCOL_RANGE_JPEG);
        }
        if (auto light = side<AVContentLightMetadata>(AV_PKT_DATA_CONTENT_LIGHT_LEVEL))
            if (light->MaxCLL && light->MaxFALL) MP4SetContentLightMetadata(h, id, light->MaxCLL, light->MaxFALL);
        auto m = side<AVMasteringDisplayMetadata>(AV_PKT_DATA_MASTERING_DISPLAY_METADATA);
        if (m && m->has_primaries && m->has_luminance) {
            auto c = [](AVRational q) { return static_cast<uint16_t>(std::lround(av_q2d(q) * 50000)); };
            auto l = [](AVRational q) { return static_cast<uint32_t>(std::lround(av_q2d(q) * 10000)); };
            MP4SetMasteringDisplayMetadata(h, id, c(m->display_primaries[1][0]), c(m->display_primaries[1][1]),
                c(m->display_primaries[2][0]), c(m->display_primaries[2][1]), c(m->display_primaries[0][0]), c(m->display_primaries[0][1]),
                c(m->white_point[0]), c(m->white_point[1]), l(m->max_luminance), l(m->min_luminance));
        }
    }

    // Matroska has display times in decode order. The n-th frame is decoded at the n-th smallest display time.
    void packet(const AVPacket* p) override {
        if (!p->size) return;
        if (p->pts == AV_NOPTS_VALUE) fail("the video has no timestamps, it has to be encoded");
        const int64_t t = av_rescale(time(p->pts), scale, 1000000);
        if (p->duration > 0) last = av_rescale_q(p->duration, in->time_base, {1, static_cast<int>(scale)});
        waiting.push_back({vector<uint8_t>(p->data, p->data + p->size), t, (p->flags & AV_PKT_FLAG_KEY) != 0});
        times.insert(t);
        if (settled) while (waiting.size() > REORDER) emit();
        else if (waiting.size() >= SETTLE) settle();
    }
    void settle() {
        if (waiting.empty()) fail("the video track is empty");
        settled = true;
        first = *times.begin();
        start = std::max<int64_t>(0, av_rescale(first, 1000000, scale));
        // offsets may not be negative, so everything moves by the largest reordering seen
        size_t n = 0;
        for (int64_t t : times) shift = std::max(shift, t - waiting[n++].pts);
    }
    void emit() {
        Sample s = std::move(waiting.front());
        waiting.pop_front();
        times.erase(times.begin());
        int64_t duration = times.empty() ? last : *times.begin() - first - clock;
        if (duration <= 0) duration = 1;
        int64_t offset = s.pts - first - clock + shift;
        if (offset < 0) { lowest = std::min(lowest, offset); offset = 0; fixes.push_back({samples + 1, s.pts - first - clock}); }
        write(s.data.data(), s.data.size(), duration, offset, s.sync);
        clock += duration;
    }
    vector<std::pair<uint32_t, int64_t>> fixes;
    void finish() override {
        if (!settled) settle();
        while (!waiting.empty()) emit();
        if (lowest < 0) {   // rare: later frames were reordered further than the first ones
            for (uint32_t i = 1; i <= samples; i++) MP4SetSampleRenderingOffset(h, id, i, MP4GetSampleRenderingOffset(h, id, i) - lowest);
            shift -= lowest;
            for (auto& f : fixes) MP4SetSampleRenderingOffset(h, id, f.first, f.second + shift);
        }
        skip = shift;
    }
};

// ---------------------------------------------------------------- captions

bool readCue(AVCodecID codec, const AVPacket* p, Cue& cue) {
    const uint8_t* d = p->data;
    const size_t size = p->size;
    if (codec == AV_CODEC_ID_MOV_TEXT) {
        if (size < 2) return false;
        const size_t length = d[0] << 8 | d[1];
        if (!length || 2 + length > size) return false;
        cue.text.assign(reinterpret_cast<const char*>(d + 2), length);
        for (size_t at = 2 + length; at + 8 <= size;) {
            const size_t box = static_cast<size_t>(d[at]) << 24 | d[at + 1] << 16 | d[at + 2] << 8 | d[at + 3];
            if (box < 8 || at + box > size) break;
            if (box >= 10 && !memcmp(d + at + 4, "styl", 4))
                for (size_t r = at + 10; r + 12 <= at + box; r += 12)
                    if (const uint8_t face = d[r + 6] & 7) cue.styles.push_back({static_cast<uint16_t>(d[r] << 8 | d[r + 1]), static_cast<uint16_t>(d[r + 2] << 8 | d[r + 3]), face});
            at += box;
        }
        return true;
    }
    cue.text.assign(reinterpret_cast<const char*>(d), size);
    if (codec == AV_CODEC_ID_ASS || codec == AV_CODEC_ID_SSA) {   // order, layer, style, name, three margins, effect, text
        size_t at = 0;
        for (int i = 0; i < 8; i++) { at = cue.text.find(',', at); if (at == string::npos) return false; at++; }
        cue.text.erase(0, at);
        for (size_t i = 0; (i = cue.text.find('{', i)) != string::npos;) {   // {\\an8\\i1} becomes <i>
            const size_t end = cue.text.find('}', i);
            if (end == string::npos) break;
            const string code = cue.text.substr(i, end - i);
            string mark;
            for (char c : {'b', 'i', 'u'}) {
                if (code.find(string("\\") + c + "1") != string::npos) mark += string("<") + c + ">";
                else if (code.find(string("\\") + c + "0") != string::npos) mark += string("</") + c + ">";
            }
            cue.text.replace(i, end + 1 - i, mark);
            i += mark.size();
        }
        for (size_t i = 0; (i = cue.text.find('\\', i)) != string::npos && i + 1 < cue.text.size(); i++) {
            const char c = cue.text[i + 1];
            if (c == 'N' || c == 'n' || c == 'h') cue.text.replace(i, 2, c == 'h' ? " " : "\n");
        }
    }
    cue.text.erase(std::remove(cue.text.begin(), cue.text.end(), '\r'), cue.text.end());
    return !cue.text.empty();
}

// ---------------------------------------------------------------- audio headers

struct Ac3 { uint8_t fscod, bsid, bsmod, acmod, lfeon, rate; };
Ac3 readAc3(const uint8_t* d, int size) {
    if (size < 7 || d[0] != 0x0b || d[1] != 0x77) fail("the AC-3 stream is damaged");
    Ac3 a;
    a.fscod = d[4] >> 6; a.rate = (d[4] & 0x3f) >> 1;
    a.bsid = d[5] >> 3; a.bsmod = d[5] & 7; a.acmod = d[6] >> 5;
    int at = 4;
    if (a.acmod == 2) at -= 2;
    else { if ((a.acmod & 1) && a.acmod != 1) at -= 2; if (a.acmod & 4) at -= 2; }
    a.lfeon = d[6] >> at & 1;
    return a;
}

// The E-AC-3 header, with the Atmos extension, is worked out by FFmpeg's own mp4 writer from the first packets
vector<uint8_t> readEac3(AVStream* in, const vector<Packet>& packets) {
    AVFormatContext* c = nullptr;
    av(avformat_alloc_output_context2(&c, nullptr, "mp4", nullptr), "E-AC-3 header");
    std::unique_ptr<AVFormatContext, void (*)(AVFormatContext*)> guard(c, avformat_free_context);
    AVStream* s = avformat_new_stream(c, nullptr);
    av(avcodec_parameters_copy(s->codecpar, in->codecpar), "E-AC-3 header");
    s->codecpar->codec_tag = 0;
    s->time_base = in->time_base;
    av(avio_open_dyn_buf(&c->pb), "E-AC-3 header");
    AVDictionary* options = nullptr;
    av_dict_set(&options, "movflags", "empty_moov+delay_moov+default_base_moof", 0);
    int code = avformat_write_header(c, &options);
    av_dict_free(&options);
    for (size_t i = 0; code >= 0 && i < packets.size(); i++) {
        Packet p(av_packet_clone(packets[i].get()));
        p->stream_index = 0;
        p->dts = p->pts;
        av_packet_rescale_ts(p.get(), in->time_base, s->time_base);
        code = av_write_frame(c, p.get());
    }
    if (code >= 0) code = av_write_trailer(c);
    uint8_t* raw = nullptr;
    int size = avio_close_dyn_buf(c->pb, &raw);
    c->pb = nullptr;
    vector<uint8_t> all(raw, raw + size);
    av_free(raw);
    av(code, "E-AC-3 header");
    const char name[] = "dec3";
    auto at = std::search(all.begin(), all.end(), name, name + 4);
    if (at == all.end() || at - all.begin() < 4) fail("the E-AC-3 stream is damaged");
    const size_t p = at - all.begin(), box = static_cast<size_t>(all[p - 4]) << 24 | all[p - 3] << 16 | all[p - 2] << 8 | all[p - 1];
    if (box < 10 || p - 4 + box > all.size()) fail("the E-AC-3 stream is damaged");
    return vector<uint8_t>(all.begin() + p + 4, all.begin() + p - 4 + box);
}

// ---------------------------------------------------------------- audio copied as it is

struct Copied : Track {
    vector<Packet> held;    // headers are read from the first packets
    vector<uint8_t> previous;
    int64_t clock = 0;
    int usual = 0;
    int64_t final = 0;     // the last frame may be a short one

    Copied(MP4FileHandle h, AVStream* in, int64_t base) : Track(h, in, base) {
        const AVCodecParameters* p = in->codecpar;
        scale = p->sample_rate ? p->sample_rate : 48000;
        // the track has to exist now, so that tracks keep their order
        switch (p->codec_id) {
            case AV_CODEC_ID_AAC:
                id = MP4AddAudioTrack(h, scale, 1024, MP4_MPEG4_AUDIO_TYPE);
                if (!p->extradata_size) fail("the AAC stream has no header");
                MP4SetTrackESConfiguration(h, id, p->extradata, p->extradata_size);
                break;
            case AV_CODEC_ID_AC3: usual = 1536; id = MP4AddAC3AudioTrack(h, scale, 0, 0, 0, 0, 0, 0); break;
            case AV_CODEC_ID_EAC3: { usual = 1536; const uint8_t none[5] = {0}; id = MP4AddEAC3AudioTrack(h, scale, none, 5); break; }
            case AV_CODEC_ID_ALAC:
                id = MP4AddALACAudioTrack(h, scale);
                if (p->extradata_size) MP4SetTrackBytesProperty(h, id, "mdia.minf.stbl.stsd.alac.alac.AppleLosslessMagicCookie",
                    p->extradata + (p->extradata_size == 36 ? 12 : 0), p->extradata_size - (p->extradata_size == 36 ? 12 : 0));
                break;
            default: fail(string("cannot copy ") + avcodec_get_name(p->codec_id) + " audio");
        }
        ok(id != MP4_INVALID_TRACK_ID, "add an audio track");
        MP4SetTrackDurationPerChunk(h, id, scale / 8);
    }
    void packet(const AVPacket* p) override {
        if (!p->size) return;
        if (in->codecpar->codec_id == AV_CODEC_ID_AC3 && !clock && previous.empty()) {
            Ac3 a = readAc3(p->data, p->size);
            const string d = "mdia.minf.stbl.stsd.ac-3.dac3.";
            set(d + "fscod", a.fscod); set(d + "bsid", a.bsid); set(d + "bsmod", a.bsmod);
            set(d + "acmod", a.acmod); set(d + "lfeon", a.lfeon); set(d + "bit_rate_code", a.rate);
        }
        if (in->codecpar->codec_id == AV_CODEC_ID_EAC3 && held.size() < 32) {
            held.emplace_back(av_packet_clone(p));
            if (held.size() == 32) eac3();
        }
        const int64_t t = p->pts == AV_NOPTS_VALUE ? -1 : time(p->pts);
        if (previous.empty()) {
            start = std::max<int64_t>(0, t);
            skip = t < 0 && p->pts != AV_NOPTS_VALUE ? av_rescale(-t, scale, 1000000) : 0;
        } else {
            // Matroska rounds to a millisecond, whole frames keep the sample table small
            int64_t duration = t < 0 ? usual : av_rescale(t - start, scale, 1000000) + skip - clock;
            int whole = 512;
            for (int n : {960, 1024, 1536, 2048, 4096}) if (std::llabs(duration - n) < std::llabs(duration - whole)) whole = n;
            if (std::llabs(duration - whole) < 100) duration = whole;
            flush(duration);
        }
        previous.assign(p->data, p->data + p->size);
        final = p->duration > 0 ? av_rescale_q(p->duration, in->time_base, {1, static_cast<int>(scale)}) : 0;
    }
    void flush(int64_t duration) {
        if (duration < 1) duration = usual ? usual : 1;
        write(previous.data(), previous.size(), duration, 0, true);
        usual = static_cast<int>(std::min<int64_t>(duration, 1 << 16));
        clock += duration;
    }
    void eac3() {
        vector<uint8_t> d = readEac3(in, held);
        ok(MP4SetTrackBytesProperty(h, id, "mdia.minf.stbl.stsd.ec-3.dec3.content", d.data(), static_cast<uint32_t>(d.size())), "set the E-AC-3 header");
    }
    void finish() override {
        if (previous.empty()) fail("an audio track is empty");
        flush(final > 0 && final < usual - 100 ? final : usual);
        if (in->codecpar->codec_id == AV_CODEC_ID_EAC3 && held.size() < 32) eac3();
    }
};

// ---------------------------------------------------------------- audio converted to AAC or AC-3

struct Converted : Track {
    Codec decoder, encoder;
    Graph graph;
    AVFilterContext *source = nullptr, *sink = nullptr;
    AVCodecID target;
    bool stereo;
    int damaged = 0;
    vector<uint8_t> pending;

    Converted(MP4FileHandle h, AVStream* in, int64_t base, AVCodecID target, bool stereo)
        : Track(h, in, base), target(target), stereo(stereo) {
        const AVCodecParameters* p = in->codecpar;
        const AVCodec* d = avcodec_find_decoder(p->codec_id);
        if (!d) fail(string("no decoder for ") + avcodec_get_name(p->codec_id));
        decoder.reset(avcodec_alloc_context3(d));
        av(avcodec_parameters_to_context(decoder.get(), p), "audio decoder");
        decoder->pkt_timebase = in->time_base;
        av(avcodec_open2(decoder.get(), d, nullptr), "audio decoder");
        const int rate = p->sample_rate;
        scale = rate == 44100 || rate == 32000 ? rate : rate == 88200 || rate == 176400 ? 44100 : 48000;

        const AVCodec* e = avcodec_find_encoder(target);
        if (!e) fail(string("no encoder for ") + avcodec_get_name(target));
        encoder.reset(avcodec_alloc_context3(e));
        const int channels = stereo ? std::min(p->ch_layout.nb_channels, 2) : p->ch_layout.nb_channels;
        AVChannelLayout layout;
        if (stereo) av_channel_layout_default(&layout, channels);
        else av_channel_layout_from_string(&layout, "5.1(side)");
        av_channel_layout_copy(&encoder->ch_layout, &layout);
        encoder->sample_rate = scale;
        encoder->sample_fmt = AV_SAMPLE_FMT_FLTP;
        encoder->time_base = {1, static_cast<int>(scale)};
        encoder->bit_rate = target == AV_CODEC_ID_AC3 ? 640000 : 96000 * channels;   // Subler's settings
        encoder->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
        av(avcodec_open2(encoder.get(), e, nullptr), "audio encoder");

        if (target == AV_CODEC_ID_AAC) {
            id = MP4AddAudioTrack(h, scale, 1024, MP4_MPEG4_AUDIO_TYPE);
            ok(id != MP4_INVALID_TRACK_ID, "add an audio track");
            MP4SetTrackESConfiguration(h, id, encoder->extradata, encoder->extradata_size);
        } else {
            id = MP4AddAC3AudioTrack(h, scale, 0, 0, 0, 0, 0, 0);
            ok(id != MP4_INVALID_TRACK_ID, "add an audio track");
        }
        MP4SetTrackDurationPerChunk(h, id, scale / 8);
    }
    void open(const AVFrame* f) {
        graph.reset(avfilter_graph_alloc());
        char layout[128];
        AVChannelLayout in_layout = f->ch_layout;
        if (in_layout.order == AV_CHANNEL_ORDER_UNSPEC) av_channel_layout_default(&in_layout, f->ch_layout.nb_channels);
        av_channel_layout_describe(&in_layout, layout, sizeof(layout));
        const string from = "time_base=" + std::to_string(in->time_base.num) + "/" + std::to_string(in->time_base.den) +
            ":sample_rate=" + std::to_string(f->sample_rate) + ":sample_fmt=" + av_get_sample_fmt_name(static_cast<AVSampleFormat>(f->format)) +
            ":channel_layout=" + layout;
        av(avfilter_graph_create_filter(&source, avfilter_get_by_name("abuffer"), "in", from.c_str(), nullptr, graph.get()), "audio filter");
        av(avfilter_graph_create_filter(&sink, avfilter_get_by_name("abuffersink"), "out", nullptr, nullptr, graph.get()), "audio filter");
        char out[128];
        av_channel_layout_describe(&encoder->ch_layout, out, sizeof(out));
        // Dolby Pro Logic II keeps surround information in a stereo track. async=1 only fills real gaps.
        string chain = "aresample=" + std::to_string(scale) + ":async=1:rematrix_maxval=1.0:out_chlayout=" + out + ":out_sample_fmt=fltp";
        if (stereo && in_layout.nb_channels > 2) chain += ":matrix_encoding=dplii";
        chain += ",asetnsamples=n=" + std::to_string(encoder->frame_size) + ":p=0";
        AVFilterInOut *a = avfilter_inout_alloc(), *b = avfilter_inout_alloc();
        a->name = av_strdup("in"); a->filter_ctx = source; a->pad_idx = 0; a->next = nullptr;
        b->name = av_strdup("out"); b->filter_ctx = sink; b->pad_idx = 0; b->next = nullptr;
        int code = avfilter_graph_parse_ptr(graph.get(), chain.c_str(), &b, &a, nullptr);
        avfilter_inout_free(&a); avfilter_inout_free(&b);
        av(code, "audio filter");
        av(avfilter_graph_config(graph.get(), nullptr), "audio filter");
    }
    void packet(const AVPacket* p) override {
        int code = avcodec_send_packet(decoder.get(), p);
        if (code < 0 && code != AVERROR(EAGAIN)) { if (++damaged > 100) av(code, "decoding audio"); return; }   // a few bad packets are normal
        decode();
    }
    void decode() {
        Frame f(av_frame_alloc());
        while (avcodec_receive_frame(decoder.get(), f.get()) >= 0) {
            if (!graph) {
                open(f.get());
                start = std::max<int64_t>(0, f->pts == AV_NOPTS_VALUE ? 0 : time(f->pts));
            }
            av(av_buffersrc_add_frame(source, f.get()), "audio filter");
            filter();
        }
    }
    void filter() {
        Frame f(av_frame_alloc());
        while (av_buffersink_get_frame(sink, f.get()) >= 0) {
            f->pts = position;
            position += f->nb_samples;
            av(avcodec_send_frame(encoder.get(), f.get()), "encoding audio");
            av_frame_unref(f.get());
            encode();
        }
    }
    int64_t position = 0;
    void encode() {
        Packet p(av_packet_alloc());
        while (avcodec_receive_packet(encoder.get(), p.get()) >= 0) {
            if (target == AV_CODEC_ID_AC3 && !samples) {
                Ac3 a = readAc3(p->data, p->size);
                const string d = "mdia.minf.stbl.stsd.ac-3.dac3.";
                set(d + "fscod", a.fscod); set(d + "bsid", a.bsid); set(d + "bsmod", a.bsmod);
                set(d + "acmod", a.acmod); set(d + "lfeon", a.lfeon); set(d + "bit_rate_code", a.rate);
            }
            write(p->data, p->size, encoder->frame_size, 0, true);
            av_packet_unref(p.get());
        }
    }
    void finish() override {
        avcodec_send_packet(decoder.get(), nullptr);
        decode();
        if (!graph) fail("an audio track could not be decoded");
        av(av_buffersrc_add_frame(source, nullptr), "audio filter");
        filter();
        avcodec_send_frame(encoder.get(), nullptr);
        encode();
        if (!samples) fail("an audio track is empty");
        skip = encoder->initial_padding;   // the encoder's delay
        if (target == AV_CODEC_ID_AAC) MP4SetTrackWantsRoll(h, id, true);
    }
};

bool dolby(AVCodecID c) { return c == AV_CODEC_ID_AC3 || c == AV_CODEC_ID_EAC3; }
bool commentary(const AVStream* s) {
    string n = tag(s->metadata, "title");
    for (char& c : n) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    return s->disposition & AV_DISPOSITION_COMMENT || n.find("commentary") != string::npos;
}

struct Output {
    MP4FileHandle h;
    ~Output() { if (h != MP4_INVALID_FILE_HANDLE) MP4Close(h, MP4_CLOSE_DO_NOT_COMPUTE_BITRATE); }
};

}  // namespace

Muxed mux(const string& path, const string& dest, const std::set<int>& without, const std::set<int>& captions) {
    av_log_set_level(AV_LOG_FATAL);
    Input input;
    AVDictionary* options = nullptr;
    av_dict_set(&options, "fflags", "+genpts", 0);
    int code = avformat_open_input(&input.c, path.c_str(), nullptr, &options);
    av_dict_free(&options);
    av(code, "cannot open " + path);
    AVFormatContext* c = input.c;
    av(avformat_find_stream_info(c, nullptr), "cannot read " + path);
    const int64_t base = c->start_time == AV_NOPTS_VALUE ? 0 : std::max<int64_t>(0, c->start_time);   // before zero is encoder delay

    int picture = -1;
    vector<AVStream*> sound;
    for (unsigned i = 0; i < c->nb_streams; i++) {
        AVStream* s = c->streams[i];
        s->discard = captions.count(i) ? AVDISCARD_DEFAULT : AVDISCARD_ALL;
        if (without.count(i)) continue;
        if (s->codecpar->codec_type == AVMEDIA_TYPE_VIDEO && !(s->disposition & AV_DISPOSITION_ATTACHED_PIC) && picture < 0) picture = i;
        if (s->codecpar->codec_type == AVMEDIA_TYPE_AUDIO) sound.push_back(s);
    }
    if (picture < 0 && sound.empty()) fail("there is no video or audio to take from " + path);
    const int lead = picture < 0 ? sound[0]->index : picture;   // progress follows this one

    char film[] = "M4V ", b1[] = "M4A ", b2[] = "mp42", b3[] = "isom";
    char* major = picture < 0 ? b1 : film;
    char* brands[] = {major, b1, b2, b3};
    Output out{MP4CreateEx(dest.c_str(), MP4_CREATE_64BIT_DATA, 1, 1, major, 0, brands, 4)};
    if (out.h == MP4_INVALID_FILE_HANDLE) fail("cannot create " + dest);
    MP4SetTimeScale(out.h, 600);

    vector<std::unique_ptr<Track>> tracks;
    vector<vector<Track*>> readers(c->nb_streams);
    auto add = [&](Track* t) { tracks.emplace_back(t); readers[t->in->index].push_back(t); t->in->discard = AVDISCARD_DEFAULT; return t; };
    auto say = [](const string& s) { std::cout << s << "\n"; };

    AVStream* v = picture < 0 ? nullptr : c->streams[picture];
    if (v) {
        if (v->codecpar->codec_id == AV_CODEC_ID_HEVC) fillHevcHeader(path, v->index, v->codecpar);
        add(new Video(out.h, v, av_guess_sample_aspect_ratio(c, v, nullptr), base));
        MP4SetTrackDurationPerChunk(out.h, tracks.back()->id, VIDEO_SCALE / 8);
        say(string("video: ") + avcodec_get_name(v->codecpar->codec_id) + ", copied");
    }

    std::vector<std::pair<Track*, Track*>> fallbacks;   // surround, stereo
    std::vector<std::pair<string, Track*>> aac;
    auto language = [](AVStream* s) { return string(languageThree(tag(s->metadata, "language"))); };
    auto fallback = [&](AVStream* s) -> Track* {
        for (auto i = aac.rbegin(); i != aac.rend(); i++) if (i->first == language(s)) return i->second;
        return nullptr;
    };
    for (AVStream* s : sound) {
        const AVCodecID codec = s->codecpar->codec_id;
        const int channels = s->codecpar->ch_layout.nb_channels;
        const string what = "audio: " + language(s) + " " + avcodec_get_name(codec) + " " + std::to_string(channels) + " ch, ";
        if (codec == AV_CODEC_ID_AAC || codec == AV_CODEC_ID_ALAC) {
            Track* t = add(new Copied(out.h, s, base));
            if (codec == AV_CODEC_ID_AAC && !commentary(s)) aac.push_back({language(s), t});
            say(what + "copied");
        } else if (dolby(codec)) {
            // Subler's "AAC + Passthru"
            Track* t = commentary(s) ? nullptr : fallback(s);
            const bool made = !t;
            if (made) {
                t = add(new Converted(out.h, s, base, AV_CODEC_ID_AAC, true));
                if (!commentary(s)) aac.push_back({language(s), t});
            }
            fallbacks.push_back({add(new Copied(out.h, s, base)), t});
            say(what + (made ? "copied, with a stereo AAC track" : "copied"));
        } else {
            bool twin = false;   // Blu-ray carries the same sound in Dolby Digital next to TrueHD
            for (AVStream* o : sound)
                twin |= o != s && dolby(o->codecpar->codec_id) && !commentary(o) && language(o) == language(s) && o->codecpar->ch_layout.nb_channels >= std::min(channels, 6);
            if (twin && !commentary(s) && channels > 2) { say(what + "left out, the same sound is there in Dolby Digital"); continue; }
            // Subler's "AAC + AC3", Apple devices do not play DTS or TrueHD
            Track* t = add(new Converted(out.h, s, base, AV_CODEC_ID_AAC, true));
            if (!commentary(s)) aac.push_back({language(s), t});
            const bool surround = channels > 5 && !commentary(s);
            if (surround) fallbacks.push_back({add(new Converted(out.h, s, base, AV_CODEC_ID_AC3, false)), t});
            say(what + (surround ? "converted to stereo AAC and AC-3" : "converted to AAC"));
        }
    }

    Muxed result;
    Packet p(av_packet_alloc());
    int shown = -1;
    while ((code = av_read_frame(c, p.get())) >= 0) {
        for (Track* t : readers[p->stream_index]) t->packet(p.get());
        if (captions.count(p->stream_index) && p->size && p->pts != AV_NOPTS_VALUE && p->duration > 0) {
            AVStream* s = c->streams[p->stream_index];
            Cue cue;
            const int64_t begin = (av_rescale_q(p->pts, s->time_base, MOVIE) - base) / 1000, end = (av_rescale_q(p->pts + p->duration, s->time_base, MOVIE) - base) / 1000;
            if (begin >= 0 && end > begin && readCue(s->codecpar->codec_id, p.get(), cue)) {
                cue.begin = begin; cue.end = end;
                result.captions[p->stream_index].push_back(cue);
            }
        }
        if (p->stream_index == lead && p->pts != AV_NOPTS_VALUE && c->duration > 0) {
            int percent = static_cast<int>(100 * (av_rescale_q(p->pts, c->streams[lead]->time_base, MOVIE) - base) / c->duration);
            if (percent > shown) { shown = percent; std::cout << "progress: " << std::min(percent, 100) << "%" << std::endl; }
        }
        av_packet_unref(p.get());
    }
    if (code != AVERROR_EOF) av(code, "reading " + path);

    bool heard = false;
    for (auto& t : tracks) {
        t->finish();
        const bool video = v && t->in == v;
        t->close(video ? 0 : 1, video || !heard, video);
        if (!video) heard = true;
    }
    for (auto& f : fallbacks) ok(MP4AddTrackReference(out.h, "tref.fall", f.second->id, f.first->id), "link the stereo track");

    uint64_t longest = 0;
    for (auto& t : tracks) {
        uint64_t d = 0;
        if (MP4GetTrackIntegerProperty(out.h, t->id, "tkhd.duration", &d)) longest = std::max(longest, d);
    }
    MP4SetIntegerProperty(out.h, "moov.mvhd.duration", longest);

    Marks& marks = result.marks;
    for (unsigned i = 0; i < c->nb_chapters; i++) {
        const AVChapter* m = c->chapters[i];
        const int64_t at = i ? std::max<int64_t>(0, (av_rescale_q(m->start, m->time_base, MOVIE) - base) / 1000) : 0;
        if (i && !at) continue;
        marks.push_back({static_cast<uint64_t>(at), tag(m->metadata, "title")});
    }
    return result;
}
