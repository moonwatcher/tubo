// What several parts need from the FFmpeg libraries.
#pragma once

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavfilter/avfilter.h>
#include <libavformat/avformat.h>
}

#include <memory>
#include <string>

// Stops with the reason FFmpeg gives when `result` is an error.
void requireFFmpeg(int result, const std::string& action);

// A media file opened for reading.
class MediaInput {
public:
    explicit MediaInput(const std::string& path, AVDictionary* options = nullptr);
    ~MediaInput();
    MediaInput(const MediaInput&) = delete;
    MediaInput& operator=(const MediaInput&) = delete;

    AVFormatContext* operator->() const { return context; }
    AVFormatContext* get() const { return context; }

private:
    AVFormatContext* context = nullptr;
};

// FFmpeg's objects, released when they go out of scope.
template <typename Object, void (*release)(Object**)>
struct Releaser {
    void operator()(Object* object) const { release(&object); }
};
typedef std::unique_ptr<AVPacket, Releaser<AVPacket, av_packet_free>> Packet;
typedef std::unique_ptr<AVFrame, Releaser<AVFrame, av_frame_free>> Frame;
typedef std::unique_ptr<AVCodecContext, Releaser<AVCodecContext, avcodec_free_context>> Codec;
typedef std::unique_ptr<AVFilterGraph, Releaser<AVFilterGraph, avfilter_graph_free>> FilterGraph;

// Empty when there is no entry with that name.
std::string metadataEntry(const AVDictionary* metadata, const char* name);

// Extra information about a stream, like its Dolby Vision settings, or null when there is none.
template <typename Record>
const Record* findSideData(const AVCodecParameters* codec, AVPacketSideDataType type) {
    const AVPacketSideData* found =
        av_packet_side_data_get(codec->coded_side_data, codec->nb_coded_side_data, type);
    return found ? reinterpret_cast<const Record*>(found->data) : nullptr;
}

// A cover is a stream with one picture. The pictures of chapters look the same, but are no covers.
bool isCover(const AVStream* stream);
