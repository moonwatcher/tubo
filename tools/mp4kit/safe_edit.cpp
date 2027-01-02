#include "safe_edit.hpp"

#include "common.hpp"
#include "compare.hpp"
#include "ffmpeg.hpp"
#include "file_layout.hpp"
#include "mp4file.hpp"

#include <mp4v2/mp4v2.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <linux/fs.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/xattr.h>
#include <thread>
#include <unistd.h>
#include <vector>

using std::string;
using std::vector;

namespace {

// "/films/dune.m4v" is worked on as "/films/.dune.m4v.mp4kit"
string hiddenNeighbour(const string& path) {
    const size_t slash = path.rfind('/');
    const size_t nameAt = slash == string::npos ? 0 : slash + 1;
    return path.substr(0, nameAt) + "." + path.substr(nameAt) + ".mp4kit";
}

// The attributes that belong to the file: what users added, and the list of who may open it.
// The others are for the system to decide.
vector<string> ownAttributes(const OpenFile& file) {
    const ssize_t size = std::max<ssize_t>(flistxattr(file.descriptor, nullptr, 0), 0);
    string list(size, 0);
    if (size > 0) {
        require(flistxattr(file.descriptor, &list[0], list.size()) == size, "read the attributes");
    }
    vector<string> names;
    size_t at = 0;
    while (at < list.size()) {
        const string name = list.c_str() + at;      // every name ends with a zero
        at += name.size() + 1;
        if (name.compare(0, 5, "user.") == 0 || name == "system.posix_acl_access") {
            names.push_back(name);
        }
    }
    return names;
}

void copyAttribute(const OpenFile& from, const OpenFile& to, const string& name) {
    const ssize_t size = std::max<ssize_t>(fgetxattr(from.descriptor, name.c_str(), nullptr, 0), 0);
    string value(size, 0);
    const bool wasRead = fgetxattr(from.descriptor, name.c_str(), &value[0], value.size()) == size;
    require(wasRead && fsetxattr(to.descriptor, name.c_str(), value.data(), value.size(), 0) == 0,
            "copy the permissions");
}

bool sameVersion(const struct stat& a, const struct stat& b) {
    return a.st_ino == b.st_ino && a.st_size == b.st_size &&
           a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

}  // namespace

Draft::Draft(const string& path)
    : originalPath(path), draftPath(hiddenNeighbour(path)), original(path, O_RDONLY) {
    require(fstat(original.descriptor, &originalStatus) == 0, "look at " + path);
    if (flock(original.descriptor, LOCK_EX | LOCK_NB) != 0) {
        fail(path + " is being changed by somebody else");
    }
    try {
        copyContent();
    } catch (...) {
        std::remove(draftPath.c_str());
        throw;
    }
}

Draft::~Draft() {
    std::remove(draftPath.c_str());     // there is nothing left to remove after finish()
}

void Draft::copyContent() const {
    const OpenFile draft(draftPath, O_RDWR | O_CREAT | O_TRUNC, 0600);
    // XFS and Btrfs can let both files share their blocks, which takes no time and no space.
    if (ioctl(draft.descriptor, FICLONE, original.descriptor) == 0) {
        return;
    }
    const size_t atOnce = 1 << 30;
    off_t done = 0;
    while (done < originalStatus.st_size) {
        const ssize_t copied = sendfile(draft.descriptor, original.descriptor, &done, atOnce);
        if (copied < 0) {
            fail("cannot copy " + originalPath + ": " + strerror(errno));
        }
        if (copied == 0) {
            fail("cannot copy " + originalPath + ": it became shorter");
        }
    }
}

// The same people can open the new file as the old one.
void Draft::copyOwnerAndPermissions(const OpenFile& draft) const {
    struct stat status;
    require(fstat(draft.descriptor, &status) == 0, "look at the new file");
    const bool sameOwner = status.st_uid == originalStatus.st_uid &&
                           status.st_gid == originalStatus.st_gid;
    if (!sameOwner &&
        fchown(draft.descriptor, originalStatus.st_uid, originalStatus.st_gid) != 0) {
        fail("cannot give the new file the owner and group of the old one, " + originalPath +
             " was not changed");
    }
    // A folder may give attributes to every new file in it. Those are not wanted here.
    for (const string& name : ownAttributes(draft)) {
        fremovexattr(draft.descriptor, name.c_str());
    }
    require(fchmod(draft.descriptor, originalStatus.st_mode & 07777) == 0, "set the permissions");
    for (const string& name : ownAttributes(original)) {
        copyAttribute(original, draft, name);
    }
}

void Draft::requireOriginalUnchanged() const {
    struct stat now;
    if (stat(originalPath.c_str(), &now) != 0 || !sameVersion(now, originalStatus)) {
        fail(originalPath + " changed in the meantime, it was left alone");
    }
}

void Draft::finish() {
    const OpenFile draft(draftPath, O_RDWR);
    copyOwnerAndPermissions(draft);
    require(fsync(draft.descriptor) == 0, "write everything to the disk");
    requireOriginalUnchanged();
    if (std::rename(draftPath.c_str(), originalPath.c_str()) != 0) {
        fail("cannot replace " + originalPath + ": " + strerror(errno));
    }
}

// ---- optimizing

namespace {

int64_t sizeOrZero(const string& path) {
    struct stat status;
    return stat(path.c_str(), &status) == 0 ? status.st_size : 0;
}

// mp4v2 does not tell how far it is. The size the new file has so far does.
void printProgress(const string& growing, int64_t finalSize, const std::atomic<bool>& running) {
    int shown = -1;
    for (int tick = 1; running; tick++) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));    // stop soon after the end
        const bool wholeSecond = tick % 10 == 0;
        if (!wholeSecond) {
            continue;
        }
        const int64_t share = sizeOrZero(growing) * 100 / std::max<int64_t>(finalSize, 1);
        const int percent = static_cast<int>(std::min<int64_t>(share, 100));
        if (percent > shown) {
            shown = percent;
            std::cout << "optimizing: " << percent << "%" << std::endl;
        }
    }
}

bool writeOptimized(const string& path, const string& target) {
    std::atomic<bool> running(true);
    std::thread progress([&] { printProgress(target, sizeOrZero(path), running); });
    const bool written = MP4Optimize(path.c_str(), target.c_str());
    running = false;
    progress.join();
    return written;
}

// The samples of a track are in chunks, and optimizing moves whole chunks.
struct Chunk {
    int64_t start;          // in the file
    int64_t end;
    double time;            // in seconds
    bool pictureOrSound;
};

uint64_t trackNumber(MP4FileHandle file, MP4TrackId track, const string& field) {
    uint64_t value = 0;
    MP4GetTrackIntegerProperty(file, track, ("mdia.minf.stbl." + field).c_str(), &value);
    return value;
}

// How many samples each chunk has. The file only writes down where that number changes.
vector<uint64_t> samplesInChunks(MP4FileHandle file, MP4TrackId track) {
    const bool isLarge = MP4HaveTrackAtom(file, track, "mdia.minf.stbl.co64");
    const uint64_t chunkCount = trackNumber(file, track, isLarge ? "co64.entryCount" : "stco.entryCount");
    const uint64_t changes = trackNumber(file, track, "stsc.entryCount");
    vector<uint64_t> sizes;
    for (uint64_t i = 0; i < changes; i++) {
        const auto entry = [&](uint64_t n) { return "stsc.entries[" + std::to_string(n) + "]."; };
        const uint64_t samples = trackNumber(file, track, entry(i) + "samplesPerChunk");
        const bool isLast = i + 1 == changes;
        const uint64_t until =
            isLast ? chunkCount : trackNumber(file, track, entry(i + 1) + "firstChunk") - 1;
        sizes.resize(std::max<uint64_t>(sizes.size(), std::min(until, chunkCount)), samples);
    }
    return sizes;
}

void addChunks(const vector<uint64_t>& sizes, AVStream* stream, vector<Chunk>& chunks) {
    const AVMediaType type = stream->codecpar->codec_type;
    const bool pictureOrSound = type == AVMEDIA_TYPE_VIDEO || type == AVMEDIA_TYPE_AUDIO;
    const uint64_t count = avformat_index_get_entries_count(stream);
    uint64_t first = 0;
    for (uint64_t size : sizes) {
        const uint64_t last = first + size - 1;
        if (size == 0 || last >= count) {
            return;
        }
        const AVIndexEntry* from = avformat_index_get_entry(stream, static_cast<int>(first));
        const AVIndexEntry* to = avformat_index_get_entry(stream, static_cast<int>(last));
        chunks.push_back({from->pos, to->pos + to->size,
                          from->timestamp * av_q2d(stream->time_base), pictureOrSound});
        first = last + 1;
    }
}

vector<Chunk> chunksInFileOrder(const string& path) {
    AVDictionary* everySample = nullptr;
    av_dict_set(&everySample, "ignore_editlist", "1", 0);
    const MediaInput media(path, everySample);
    const Mp4File file(path, Mp4File::Access::Read);
    vector<Chunk> chunks;
    for (unsigned i = 0; i < media->nb_streams; i++) {
        AVStream* stream = media->streams[i];
        if (!isCover(stream)) {
            addChunks(samplesInChunks(file.handle, stream->id), stream, chunks);
        }
    }
    std::sort(chunks.begin(), chunks.end(),
              [](const Chunk& a, const Chunk& b) { return a.start < b.start; });
    return chunks;
}

// A player reads ahead. What it needs next may not be far behind what it has read already. Changed
// subtitles are, they are added at the end. A file that was cut off is not in order either.
bool isInPlayingOrder(const string& path) {
    const double farBehind = 10;
    const int64_t fileSize = sizeOrZero(path);
    double reached = 0;
    for (const Chunk& chunk : chunksInFileOrder(path)) {
        if (chunk.end > fileSize || chunk.time < reached - farBehind) {
            return false;
        }
        if (chunk.pictureOrSound) {
            reached = std::max(reached, chunk.time);
        }
    }
    return true;
}

}  // namespace

bool isOptimized(const string& path) {
    return readLayout(path).optimized && isInPlayingOrder(path);
}

void optimize(const string& path) {
    const string optimized = path + ".optimizing";
    try {
        require(writeOptimized(path, optimized), "optimize " + path);
        requireSameSamples(path, optimized);
        require(std::rename(optimized.c_str(), path.c_str()) == 0, "replace " + path);
    } catch (...) {
        std::remove(optimized.c_str());
        throw;
    }
}
