#include "dolby_header.hpp"

#include "common.hpp"
#include "mp4file.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>

using std::string;
using std::vector;

// Every packet starts with the two bytes 0b 77, two of checksum, and then these fields, whose names
// come from Dolby's specification:
//   byte 4   fscod: 2 bits, the sample rate      frmsizecod: 6 bits, the bit rate, twice
//   byte 5   bsid: 5 bits, the version           bsmod: 3 bits, the kind of sound
//   byte 6   acmod: 3 bits, the channels         then 0 to 4 bits about how to mix them,
//            and lfeon: 1 bit, whether there is a low frequency channel
void writeAc3Header(MP4FileHandle file, MP4TrackId track, const AVPacket* packet) {
    const uint8_t* data = packet->data;
    if (packet->size < 7 || data[0] != 0x0b || data[1] != 0x77) {
        fail("the AC-3 stream is damaged");
    }
    const int fscod = data[4] >> 6;
    const int frmsizecod = data[4] & 0x3f;
    const int bsid = data[5] >> 3;
    const int bsmod = data[5] & 7;
    const int acmod = data[6] >> 5;

    const bool isStereo = acmod == 2;
    const bool hasCentre = (acmod & 1) && acmod != 1;
    const bool hasSurround = acmod & 4;
    int mixingBits = 0;
    if (isStereo) {
        mixingBits += 2;
    }
    if (hasCentre) {
        mixingBits += 2;
    }
    if (hasSurround) {
        mixingBits += 2;
    }
    const int lfeon = data[6] >> (4 - mixingBits) & 1;

    const string header = "mdia.minf.stbl.stsd.ac-3.dac3.";
    setTrackNumber(file, track, header + "fscod", fscod);
    setTrackNumber(file, track, header + "bsid", bsid);
    setTrackNumber(file, track, header + "bsmod", bsmod);
    setTrackNumber(file, track, header + "acmod", acmod);
    setTrackNumber(file, track, header + "lfeon", lfeon);
    setTrackNumber(file, track, header + "bit_rate_code", frmsizecod / 2);
}

namespace {

const char* EAC3_HEADER = "E-AC-3 header";      // what went wrong, in messages

// Lets FFmpeg write a small mp4 file in memory with only these packets.
vector<uint8_t> writeSmallMp4(AVStream* stream, const vector<Packet>& packets) {
    AVFormatContext* file = nullptr;
    requireFFmpeg(avformat_alloc_output_context2(&file, nullptr, "mp4", nullptr), EAC3_HEADER);
    const std::unique_ptr<AVFormatContext, void (*)(AVFormatContext*)> guard(file,
                                                                             avformat_free_context);
    AVStream* copy = avformat_new_stream(file, nullptr);
    requireFFmpeg(avcodec_parameters_copy(copy->codecpar, stream->codecpar), EAC3_HEADER);
    copy->codecpar->codec_tag = 0;
    copy->time_base = stream->time_base;
    requireFFmpeg(avio_open_dyn_buf(&file->pb), EAC3_HEADER);

    // delay_moov: the index has to wait for the packets, the header is worked out from them
    AVDictionary* options = nullptr;
    av_dict_set(&options, "movflags", "empty_moov+delay_moov+default_base_moof", 0);
    int result = avformat_write_header(file, &options);
    av_dict_free(&options);
    for (size_t i = 0; result >= 0 && i < packets.size(); i++) {
        const Packet packet(av_packet_clone(packets[i].get()));
        packet->stream_index = 0;
        packet->dts = packet->pts;
        av_packet_rescale_ts(packet.get(), stream->time_base, copy->time_base);
        result = av_write_frame(file, packet.get());
    }
    if (result >= 0) {
        result = av_write_trailer(file);
    }

    uint8_t* buffer = nullptr;
    const int size = avio_close_dyn_buf(file->pb, &buffer);
    file->pb = nullptr;
    const vector<uint8_t> content(buffer, buffer + size);
    av_free(buffer);
    requireFFmpeg(result, EAC3_HEADER);
    return content;
}

// The content of the first atom with this type, wherever it is.
vector<uint8_t> findAtom(const vector<uint8_t>& mp4, const string& type) {
    const size_t sizeBytes = 4;
    const auto typeAt = std::search(mp4.begin(), mp4.end(), type.begin(), type.end());
    const size_t before = typeAt - mp4.begin();
    if (typeAt == mp4.end() || before < sizeBytes) {
        return {};
    }
    const size_t start = before - sizeBytes;
    const size_t headerSize = sizeBytes + type.size();
    const size_t size = readBigEndian(&mp4[start], sizeBytes);
    if (size < headerSize || start + size > mp4.size()) {
        return {};
    }
    return vector<uint8_t>(mp4.begin() + start + headerSize, mp4.begin() + start + size);
}

}  // namespace

// Working out this header is a lot of work, and FFmpeg's own mp4 writer already does it. It keeps
// the result to itself though, so it is taken from a file that FFmpeg writes.
void writeEac3Header(MP4FileHandle file, MP4TrackId track, AVStream* stream,
                     const vector<Packet>& packets) {
    const vector<uint8_t> header = findAtom(writeSmallMp4(stream, packets), "dec3");
    if (header.size() < 2) {
        fail("the E-AC-3 stream is damaged");
    }
    const uint32_t size = static_cast<uint32_t>(header.size());
    require(MP4SetTrackBytesProperty(file, track, "mdia.minf.stbl.stsd.ec-3.dec3.content",
                                     header.data(), size),
            "set the E-AC-3 header");
}
