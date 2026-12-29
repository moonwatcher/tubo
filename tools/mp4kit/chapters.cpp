#include "chapters.hpp"

#include "common.hpp"
#include "mp4file.hpp"

#include <algorithm>
#include <cstring>

using std::string;
using std::vector;

// Cuts between two letters, never inside one: in UTF-8 a letter goes on while bytes are 10xxxxxx.
static string shorten(const string& text, size_t longest) {
    size_t length = std::min(text.size(), longest);
    while (length > 0 && length < text.size() && (text[length] & 0xC0) == 0x80) {
        length--;
    }
    return text.substr(0, length);
}

// tubo knows when a chapter starts, an mp4 file wants to know how long it is.
static vector<MP4Chapter_t> withDurations(const Chapters& chapters, uint64_t movieEnd) {
    vector<MP4Chapter_t> timed;
    for (size_t i = 0; i < chapters.size(); i++) {
        const Chapter& chapter = chapters[i];
        const bool isLast = i + 1 == chapters.size();
        const uint64_t end = isLast ? movieEnd : chapters[i + 1].start;
        if (end <= chapter.start) {
            continue;
        }
        const string name = chapter.name.empty() ? "Chapter " + std::to_string(i + 1) : chapter.name;
        MP4Chapter_t entry;
        memset(&entry, 0, sizeof(entry));
        entry.duration = end - chapter.start;
        const string title = shorten(name, sizeof(entry.title) - 1);
        memcpy(entry.title, title.data(), title.size());
        timed.push_back(entry);
    }
    return timed;
}

// Players only show chapters in a language they know, so they get the one of the sound, or English.
static void setChapterLanguage(MP4FileHandle file) {
    char spoken[4] = "und";
    const MP4TrackId sound = MP4FindTrackId(file, 0, MP4_AUDIO_TRACK_TYPE);
    if (sound != MP4_INVALID_TRACK_ID) {
        MP4GetTrackLanguage(file, sound, spoken);
    }
    const string language = strcmp(spoken, "und") == 0 ? "eng" : spoken;
    for (MP4TrackId track : allTracks(file)) {
        if (isChapterTrack(file, track)) {
            setTrackLanguage(file, track, language);
        }
    }
}

void writeChapters(MP4FileHandle file, const Chapters& chapters) {
    MP4DeleteChapters(file, MP4ChapterTypeAny);
    if (chapters.empty()) {
        return;
    }
    const uint64_t movieEnd =
        MP4ConvertFromMovieDuration(file, MP4GetDuration(file), MP4_MSECS_TIME_SCALE);
    vector<MP4Chapter_t> entries = withDurations(chapters, movieEnd);
    if (entries.empty()) {
        fail("no chapter falls inside the movie");
    }
    // Any means both kinds: the text track Apple uses, and the list Nero made up.
    const uint32_t count = static_cast<uint32_t>(entries.size());
    const MP4ChapterType written = MP4SetChapters(file, entries.data(), count, MP4ChapterTypeAny);
    require(written != MP4ChapterTypeNone, "write chapters");
    setChapterLanguage(file);
}
