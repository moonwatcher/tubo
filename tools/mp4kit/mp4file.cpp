#include "mp4file.hpp"

#include "common.hpp"
#include "language.hpp"

#include <cstring>
#include <fstream>

using std::string;
using std::vector;

static MP4FileHandle openMp4(const string& path, Mp4File::Access access) {
    const bool change = access == Mp4File::Access::Change;
    const MP4FileHandle handle = change ? MP4Modify(path.c_str()) : MP4Read(path.c_str());
    if (handle == MP4_INVALID_FILE_HANDLE) {
        fail("cannot open " + path + " as an mp4 file");
    }
    return handle;
}

Mp4File::Mp4File(const string& path, Access access) : handle(openMp4(path, access)) {}

Mp4File::~Mp4File() {
    MP4Close(handle);
}

bool isMp4(const string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        fail("cannot read " + path);
    }
    char start[8] = {0};
    file.read(start, sizeof(start));
    return file && memcmp(start + 4, "ftyp", 4) == 0;
}

vector<MP4TrackId> allTracks(MP4FileHandle file) {
    vector<MP4TrackId> tracks;
    for (uint32_t i = 0; i < MP4GetNumberOfTracks(file); i++) {
        tracks.push_back(MP4FindTrackId(file, i));
    }
    return tracks;
}

bool isChapterTrack(MP4FileHandle file, MP4TrackId track) {
    for (MP4TrackId other : allTracks(file)) {
        uint64_t target = 0;
        if (MP4HaveTrackAtom(file, other, "tref.chap") &&
            MP4GetTrackIntegerProperty(file, other, "tref.chap.entries.trackId", &target) &&
            target == track) {
            return true;
        }
    }
    return false;
}

static bool holdsText(MP4FileHandle file, MP4TrackId track) {
    const char* type = MP4GetTrackType(file, track);
    if (!type) {
        return false;
    }
    const string kind = type;
    return kind == MP4_SUBTITLE_TRACK_TYPE || kind == "text" || kind == "subp";
}

vector<MP4TrackId> subtitleTracks(MP4FileHandle file) {
    vector<MP4TrackId> subtitles;
    for (MP4TrackId track : allTracks(file)) {
        if (holdsText(file, track) && !isChapterTrack(file, track)) {
            subtitles.push_back(track);
        }
    }
    return subtitles;
}

void setTrackNumber(MP4FileHandle file, MP4TrackId track, const string& field, int64_t value) {
    require(MP4SetTrackIntegerProperty(file, track, field.c_str(), value), "set " + field);
}

void setTrackLanguage(MP4FileHandle file, MP4TrackId track, const string& code) {
    MP4SetTrackLanguage(file, track, code.c_str());
    MP4SetTrackExtendedLanguage(file, track, shortLanguageCode(code).c_str());
}
