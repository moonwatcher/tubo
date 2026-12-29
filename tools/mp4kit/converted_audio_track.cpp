// The bit rates and the mix follow Subler, see main.cpp.

#include "converted_audio_track.hpp"

#include "common.hpp"
#include "dolby_header.hpp"

extern "C" {
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
#include <libavutil/channel_layout.h>
}

#include <algorithm>

using std::string;

namespace {

const int TOLERATED_DAMAGE = 100;       // packets, a few bad ones are normal

// Players expect one of these rates. The higher ones divide into them evenly.
int outputSampleRate(int sampleRate) {
    switch (sampleRate) {
        case 32000: return 32000;
        case 44100:
        case 88200:
        case 176400: return 44100;
        default: return 48000;
    }
}

string describeLayout(const AVChannelLayout& layout) {
    char text[128];
    av_channel_layout_describe(&layout, text, sizeof(text));
    return text;
}

// Some files only have the number of channels. Then they are in the usual places.
AVChannelLayout layoutOf(const AVFrame* frame) {
    AVChannelLayout layout = frame->ch_layout;
    if (layout.order == AV_CHANNEL_ORDER_UNSPEC) {
        av_channel_layout_default(&layout, frame->ch_layout.nb_channels);
    }
    return layout;
}

AVFilterInOut* endOfChain(const char* name, AVFilterContext* filter) {
    AVFilterInOut* end = avfilter_inout_alloc();
    end->name = av_strdup(name);
    end->filter_ctx = filter;
    end->pad_idx = 0;
    end->next = nullptr;
    return end;
}

}  // namespace

ConvertedAudioTrack::ConvertedAudioTrack(MP4FileHandle file, AVStream* stream, int64_t sourceStart,
                                         Target target)
    : OutputTrack(file, stream, sourceStart), target(target) {
    timeScale = outputSampleRate(stream->codecpar->sample_rate);
    openDecoder();
    openEncoder();
    addTrack();
}

void ConvertedAudioTrack::openDecoder() {
    const AVCodecParameters* parameters = stream->codecpar;
    const AVCodec* codec = avcodec_find_decoder(parameters->codec_id);
    if (!codec) {
        fail(string("no decoder for ") + avcodec_get_name(parameters->codec_id));
    }
    decoder.reset(avcodec_alloc_context3(codec));
    requireFFmpeg(avcodec_parameters_to_context(decoder.get(), parameters), "audio decoder");
    decoder->pkt_timebase = stream->time_base;
    requireFFmpeg(avcodec_open2(decoder.get(), codec, nullptr), "audio decoder");
}

void ConvertedAudioTrack::openEncoder() {
    const AVCodecID codecId = target == Target::StereoAac ? AV_CODEC_ID_AAC : AV_CODEC_ID_AC3;
    const AVCodec* codec = avcodec_find_encoder(codecId);
    if (!codec) {
        fail(string("no encoder for ") + avcodec_get_name(codecId));
    }
    encoder.reset(avcodec_alloc_context3(codec));
    if (target == Target::StereoAac) {
        const int channels = std::min(stream->codecpar->ch_layout.nb_channels, 2);
        av_channel_layout_default(&encoder->ch_layout, channels);
        encoder->bit_rate = 96000 * channels;
    } else {
        av_channel_layout_from_string(&encoder->ch_layout, "5.1(side)");
        encoder->bit_rate = 640000;
    }
    encoder->sample_rate = timeScale;
    encoder->sample_fmt = AV_SAMPLE_FMT_FLTP;
    encoder->time_base = {1, static_cast<int>(timeScale)};
    encoder->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
    requireFFmpeg(avcodec_open2(encoder.get(), codec, nullptr), "audio encoder");
}

void ConvertedAudioTrack::addTrack() {
    if (target == Target::StereoAac) {
        id = MP4AddAudioTrack(file, timeScale, 1024, MP4_MPEG4_AUDIO_TYPE);
        require(id != MP4_INVALID_TRACK_ID, "add an audio track");
        MP4SetTrackESConfiguration(file, id, encoder->extradata, encoder->extradata_size);
    } else {
        id = MP4AddAC3AudioTrack(file, timeScale, 0, 0, 0, 0, 0, 0);    // the header comes later
        require(id != MP4_INVALID_TRACK_ID, "add an audio track");
    }
    MP4SetTrackDurationPerChunk(file, id, timeScale / 8);
}

void ConvertedAudioTrack::openFilter(const AVFrame* firstFrame) {
    const AVChannelLayout layout = layoutOf(firstFrame);
    const AVSampleFormat sampleFormat = static_cast<AVSampleFormat>(firstFrame->format);
    const string input =
        "time_base=" + std::to_string(stream->time_base.num) + "/" +
        std::to_string(stream->time_base.den) +
        ":sample_rate=" + std::to_string(firstFrame->sample_rate) +
        ":sample_fmt=" + av_get_sample_fmt_name(sampleFormat) +
        ":channel_layout=" + describeLayout(layout);

    // async=1 puts silence where the source has a gap, so that the sound stays with the picture.
    string chain = "aresample=" + std::to_string(timeScale) +
                   ":async=1:rematrix_maxval=1.0:out_chlayout=" + describeLayout(encoder->ch_layout) +
                   ":out_sample_fmt=fltp";
    if (target == Target::StereoAac && layout.nb_channels > 2) {
        chain += ":matrix_encoding=dplii";      // Dolby Pro Logic II hides the surround in stereo
    }
    chain += ",asetnsamples=n=" + std::to_string(encoder->frame_size) + ":p=0";

    filter.reset(avfilter_graph_alloc());
    AVFilterGraph* graph = filter.get();
    requireFFmpeg(avfilter_graph_create_filter(&filterInput, avfilter_get_by_name("abuffer"), "in",
                                               input.c_str(), nullptr, graph),
                  "audio filter");
    requireFFmpeg(avfilter_graph_create_filter(&filterOutput, avfilter_get_by_name("abuffersink"),
                                               "out", nullptr, nullptr, graph),
                  "audio filter");
    // FFmpeg names these from the side of the chain: what goes out of the input goes into the chain.
    AVFilterInOut* chainStart = endOfChain("in", filterInput);
    AVFilterInOut* chainEnd = endOfChain("out", filterOutput);
    const int parsed =
        avfilter_graph_parse_ptr(graph, chain.c_str(), &chainEnd, &chainStart, nullptr);
    avfilter_inout_free(&chainStart);
    avfilter_inout_free(&chainEnd);
    requireFFmpeg(parsed, "audio filter");
    requireFFmpeg(avfilter_graph_config(graph, nullptr), "audio filter");
}

void ConvertedAudioTrack::addPacket(const AVPacket* packet) {
    const int result = avcodec_send_packet(decoder.get(), packet);
    const bool damaged = result < 0 && result != AVERROR(EAGAIN);
    if (damaged) {
        damagedPackets++;
        if (damagedPackets > TOLERATED_DAMAGE) {
            requireFFmpeg(result, "decoding audio");
        }
        return;
    }
    takeDecodedFrames();
}

void ConvertedAudioTrack::takeDecodedFrames() {
    const Frame frame(av_frame_alloc());
    while (avcodec_receive_frame(decoder.get(), frame.get()) >= 0) {
        if (!filter) {
            openFilter(frame.get());
            const int64_t time = frame->pts == AV_NOPTS_VALUE ? 0 : sinceSourceStart(frame->pts);
            start = std::max<int64_t>(0, time);
        }
        requireFFmpeg(av_buffersrc_add_frame(filterInput, frame.get()), "audio filter");
        takeFilteredFrames();
    }
}

void ConvertedAudioTrack::takeFilteredFrames() {
    const Frame frame(av_frame_alloc());
    while (av_buffersink_get_frame(filterOutput, frame.get()) >= 0) {
        frame->pts = encodedSamples;
        encodedSamples += frame->nb_samples;
        requireFFmpeg(avcodec_send_frame(encoder.get(), frame.get()), "encoding audio");
        av_frame_unref(frame.get());
        takeEncodedPackets();
    }
}

void ConvertedAudioTrack::takeEncodedPackets() {
    const Packet packet(av_packet_alloc());
    while (avcodec_receive_packet(encoder.get(), packet.get()) >= 0) {
        const bool isFirst = sampleCount == 0;
        if (target == Target::SurroundAc3 && isFirst) {
            writeAc3Header(file, id, packet.get());
        }
        writeSample(packet->data, packet->size, encoder->frame_size, 0, true);
        av_packet_unref(packet.get());
    }
}

// Null tells each of the three that nothing more will come, and to hand over what it still has.
void ConvertedAudioTrack::finish() {
    avcodec_send_packet(decoder.get(), nullptr);
    takeDecodedFrames();
    if (!filter) {
        fail("an audio track could not be decoded");
    }
    requireFFmpeg(av_buffersrc_add_frame(filterInput, nullptr), "audio filter");
    takeFilteredFrames();
    avcodec_send_frame(encoder.get(), nullptr);
    takeEncodedPackets();
    if (sampleCount == 0) {
        fail("an audio track is empty");
    }
    leadIn = encoder->initial_padding;
    if (target == Target::StereoAac) {
        MP4SetTrackWantsRoll(file, id, true);   // a player has to decode a little before it can start
    }
}
