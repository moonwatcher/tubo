// An open mp4 file, and the few things that every part writing to it needs from mp4v2.
#pragma once

#include <mp4v2/mp4v2.h>

#include <cstdint>
#include <string>
#include <vector>

class Mp4File {
public:
    enum class Access { Read, Change };

    Mp4File(const std::string& path, Access access);
    ~Mp4File();     // this is when mp4v2 writes the changes
    Mp4File(const Mp4File&) = delete;
    Mp4File& operator=(const Mp4File&) = delete;

    const MP4FileHandle handle;
};

// An mp4 file starts with an "ftyp" atom.
bool isMp4(const std::string& path);

std::vector<MP4TrackId> allTracks(MP4FileHandle file);
std::vector<MP4TrackId> subtitleTracks(MP4FileHandle file);

// The titles of chapters are in a text track that another track points to.
bool isChapterTrack(MP4FileHandle file, MP4TrackId track);

// mp4v2 names the fields of a track by their path, like "tkhd.flags".
void setTrackNumber(MP4FileHandle file, MP4TrackId track, const std::string& field, int64_t value);

// Takes the three letter code. The two letter one goes next to it, newer players look for that.
void setTrackLanguage(MP4FileHandle file, MP4TrackId track, const std::string& code);
