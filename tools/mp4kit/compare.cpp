#include "compare.hpp"

#include "common.hpp"
#include "ffmpeg.hpp"
#include "open_file.hpp"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <vector>

using std::string;
using std::vector;

namespace {

enum class Scope { EveryTrack, PictureAndSound };

// Where the same bytes should be in both files.
struct Piece {
    int64_t before;
    int64_t after;
    int64_t size;
};

[[noreturn]] void failDifferent() {
    fail("the new file does not hold the same media as the old one");
}

// The edit list of a track hides some samples. Those have to be the same too.
AVDictionary* withHiddenSamples() {
    AVDictionary* options = nullptr;
    av_dict_set(&options, "ignore_editlist", "1", 0);
    return options;
}

// A cover is a stream to FFmpeg, but a tag in the file. It has no samples.
vector<AVStream*> streamsInScope(const MediaInput& file, Scope scope) {
    vector<AVStream*> streams;
    for (unsigned i = 0; i < file->nb_streams; i++) {
        AVStream* stream = file->streams[i];
        const AVMediaType type = stream->codecpar->codec_type;
        const bool pictureOrSound = type == AVMEDIA_TYPE_VIDEO || type == AVMEDIA_TYPE_AUDIO;
        if (!isCover(stream) && (scope == Scope::EveryTrack || pictureOrSound)) {
            streams.push_back(stream);
        }
    }
    return streams;
}

AVStream* findTrack(const vector<AVStream*>& streams, int trackId) {
    for (AVStream* stream : streams) {
        if (stream->id == trackId) {
            return stream;
        }
    }
    return nullptr;
}

bool sameFormat(const AVStream* a, const AVStream* b) {
    const AVCodecParameters* x = a->codecpar;
    const AVCodecParameters* y = b->codecpar;
    if (x->codec_type != y->codec_type || x->codec_tag != y->codec_tag ||
        av_cmp_q(a->time_base, b->time_base) != 0 || x->extradata_size != y->extradata_size) {
        return false;
    }
    return x->extradata_size == 0 || memcmp(x->extradata, y->extradata, x->extradata_size) == 0;
}

// Compares what the indexes say about the samples, and collects the ones that have to be read.
void compareIndexes(AVStream* before, AVStream* after, bool onlyMoved, vector<Piece>& pieces) {
    const int count = avformat_index_get_entries_count(before);
    if (avformat_index_get_entries_count(after) != count) {
        failDifferent();
    }
    for (int i = 0; i < count; i++) {
        const AVIndexEntry* a = avformat_index_get_entry(before, i);
        const AVIndexEntry* b = avformat_index_get_entry(after, i);
        if (a->size != b->size || a->timestamp != b->timestamp || a->flags != b->flags) {
            failDifferent();
        }
        const bool moved = a->pos != b->pos;
        const bool firstOrLast = i == 0 || i + 1 == count;      // read in any case, to be sure
        if (!onlyMoved || moved || firstOrLast) {
            pieces.push_back({a->pos, b->pos, a->size});
        }
    }
}

// Puts pieces in the order they have on the disk, and joins neighbours, so that reading is fast.
vector<Piece> joinNeighbours(vector<Piece> pieces) {
    const int64_t largest = 8 << 20;
    std::sort(pieces.begin(), pieces.end(),
              [](const Piece& a, const Piece& b) { return a.after < b.after; });
    vector<Piece> joined;
    for (const Piece& piece : pieces) {
        if (!joined.empty()) {
            Piece& last = joined.back();
            const bool follows = piece.before == last.before + last.size &&
                                 piece.after == last.after + last.size;
            if (follows && last.size + piece.size <= largest) {
                last.size += piece.size;
                continue;
            }
        }
        joined.push_back(piece);
    }
    return joined;
}

void compareBytes(const string& before, const string& after, const vector<Piece>& pieces,
                  bool showProgress) {
    const OpenFile oldFile(before, O_RDONLY);
    const OpenFile newFile(after, O_RDONLY);
    int64_t total = 0;
    for (const Piece& piece : pieces) {
        total += piece.size;
    }
    int64_t done = 0;
    int shown = -1;
    vector<char> oldBytes;
    vector<char> newBytes;
    for (const Piece& piece : pieces) {
        oldBytes.resize(piece.size);
        newBytes.resize(piece.size);
        oldFile.readAt(piece.before, oldBytes.data(), oldBytes.size());
        newFile.readAt(piece.after, newBytes.data(), newBytes.size());
        if (oldBytes != newBytes) {
            failDifferent();
        }
        done += piece.size;
        const int percent = total ? static_cast<int>(done * 100 / total) : 100;
        if (showProgress && percent > shown) {
            shown = percent;
            std::cout << "checking: " << percent << "%" << std::endl;
        }
    }
}

vector<Piece> compareTracks(const string& before, const string& after, Scope scope, bool onlyMoved) {
    const MediaInput oldFile(before, withHiddenSamples());
    const MediaInput newFile(after, withHiddenSamples());
    const vector<AVStream*> oldStreams = streamsInScope(oldFile, scope);
    const vector<AVStream*> newStreams = streamsInScope(newFile, scope);
    if (oldStreams.size() != newStreams.size()) {
        failDifferent();
    }
    vector<Piece> pieces;
    for (AVStream* oldStream : oldStreams) {
        AVStream* newStream = findTrack(newStreams, oldStream->id);
        if (!newStream || !sameFormat(oldStream, newStream)) {
            failDifferent();
        }
        compareIndexes(oldStream, newStream, onlyMoved, pieces);
    }
    return joinNeighbours(pieces);
}

}  // namespace

void requireSameSamples(const string& before, const string& after) {
    const bool onlyMoved = false;
    const bool showProgress = true;
    compareBytes(before, after, compareTracks(before, after, Scope::EveryTrack, onlyMoved),
                 showProgress);
}

void requireSamePictureAndSound(const string& before, const string& after) {
    const bool onlyMoved = true;
    const bool showProgress = false;
    compareBytes(before, after, compareTracks(before, after, Scope::PictureAndSound, onlyMoved),
                 showProgress);
}
