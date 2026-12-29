#include "hevc_header.hpp"

#include "common.hpp"

#include <algorithm>
#include <map>
#include <set>

using std::string;
using std::vector;

// The header is 22 bytes of settings, the number of kinds, and then for every kind:
//   1 byte   the kind, and in its highest bit the promise that all of them are here
//   2 bytes  how many there are
//   and each of those as 2 bytes with its length, and its content

namespace {

const size_t NAL_LENGTH_AT = 21;        // the last two bits: bytes in front of every unit, less one
const size_t KIND_COUNT_AT = 22;
const size_t FIXED_SIZE = 23;

const uint8_t KIND_BITS = 0x3f;
const uint8_t ALL_ARE_HERE = 0x80;

const size_t KINDS_NEEDED = 3;
bool isParameterSet(int kind) {
    return kind >= 32 && kind <= 34;    // VPS, SPS and PPS
}

typedef vector<uint8_t> Unit;
typedef std::map<int, vector<Unit>> ParameterSets;      // by kind

// Video is a series of units, each with its length in front.
void collectParameterSets(const AVPacket* packet, size_t lengthSize, ParameterSets& found) {
    const uint8_t* data = packet->data;
    const size_t size = packet->size;
    size_t at = 0;
    while (at + lengthSize <= size) {
        const size_t length = readBigEndian(data + at, lengthSize);
        at += lengthSize;
        if (length < 2 || length > size - at) {
            break;
        }
        const int kind = data[at] >> 1 & KIND_BITS;
        if (isParameterSet(kind) && length <= UINT16_MAX) {
            const Unit unit(data + at, data + at + length);
            vector<Unit>& known = found[kind];
            if (std::find(known.begin(), known.end(), unit) == known.end()) {
                known.push_back(unit);
            }
        }
        at += length;
    }
}

ParameterSets findInPictures(const string& path, int streamIndex, size_t lengthSize) {
    const int picturesToTry = 250;
    ParameterSets found;
    AVFormatContext* file = nullptr;
    if (avformat_open_input(&file, path.c_str(), nullptr, nullptr) < 0) {
        return found;
    }
    for (unsigned i = 0; i < file->nb_streams; i++) {
        const bool wanted = static_cast<int>(i) == streamIndex;
        file->streams[i]->discard = wanted ? AVDISCARD_DEFAULT : AVDISCARD_ALL;
    }
    const Packet packet(av_packet_alloc());
    int pictures = 0;
    while (pictures < picturesToTry && found.size() < KINDS_NEEDED &&
           av_read_frame(file, packet.get()) >= 0) {
        if (packet->stream_index == streamIndex) {
            pictures++;
            collectParameterSets(packet.get(), lengthSize, found);
        }
        av_packet_unref(packet.get());
    }
    avformat_close_input(&file);
    return found;
}

void appendShort(vector<uint8_t>& bytes, size_t value) {
    bytes.push_back(static_cast<uint8_t>(value >> 8));
    bytes.push_back(static_cast<uint8_t>(value));
}

void replaceHeader(AVCodecParameters* codec, const vector<uint8_t>& header) {
    av_freep(&codec->extradata);
    codec->extradata =
        static_cast<uint8_t*>(av_mallocz(header.size() + AV_INPUT_BUFFER_PADDING_SIZE));
    std::copy(header.begin(), header.end(), codec->extradata);
    codec->extradata_size = static_cast<int>(header.size());
}

}  // namespace

bool markHevcHeaderComplete(vector<uint8_t>& header) {
    if (header.size() < FIXED_SIZE) {
        return false;
    }
    header[0] = 1;      // the version, which some tools leave at zero
    std::set<int> found;
    size_t at = FIXED_SIZE;
    for (int i = 0; i < header[KIND_COUNT_AT]; i++) {
        if (at + 3 > header.size()) {
            return false;
        }
        const int kind = header[at] & KIND_BITS;
        const uint64_t count = readBigEndian(&header[at + 1], 2);
        if (count > 0 && isParameterSet(kind)) {
            header[at] |= ALL_ARE_HERE;
            found.insert(kind);
        }
        at += 3;
        for (uint64_t unit = 0; unit < count; unit++) {
            if (at + 2 > header.size()) {
                return false;
            }
            at += 2 + readBigEndian(&header[at], 2);
            if (at > header.size()) {
                return false;
            }
        }
    }
    return found.size() == KINDS_NEEDED;
}

void fillHevcHeader(const string& path, const AVStream* stream) {
    AVCodecParameters* codec = stream->codecpar;
    const vector<uint8_t> original(codec->extradata, codec->extradata + codec->extradata_size);
    vector<uint8_t> completed = original;
    if (original.size() < FIXED_SIZE || markHevcHeaderComplete(completed)) {
        return;
    }
    const size_t lengthSize = (original[NAL_LENGTH_AT] & 3) + 1;
    const ParameterSets found = findInPictures(path, stream->index, lengthSize);
    if (found.size() < KINDS_NEEDED) {
        return;
    }
    vector<uint8_t> header(original.begin(), original.begin() + FIXED_SIZE);
    header[KIND_COUNT_AT] = KINDS_NEEDED;
    for (const auto& [kind, units] : found) {
        header.push_back(static_cast<uint8_t>(ALL_ARE_HERE | kind));
        appendShort(header, units.size());
        for (const Unit& unit : units) {
            appendShort(header, unit.size());
            header.insert(header.end(), unit.begin(), unit.end());
        }
    }
    replaceHeader(codec, header);
}
