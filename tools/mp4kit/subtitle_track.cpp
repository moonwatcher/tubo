// How the track is set up follows Subler and MP42Foundation, see main.cpp.

#include "subtitle_track.hpp"

#include "common.hpp"
#include "language.hpp"
#include "mp4file.hpp"

#include <algorithm>
#include <set>

using std::string;
using std::vector;

namespace {

const uint32_t MILLISECONDS = 1000;     // the time scale of the track
const uint32_t ALWAYS_FORCED = 0x80000000;

struct Size {
    uint16_t width;
    uint16_t height;
};

// The size on the screen, which is not the size of the picture when its pixels are not square.
Size presentationSize(MP4FileHandle file) {
    const MP4TrackId video = MP4FindTrackId(file, 0, MP4_VIDEO_TRACK_TYPE);
    if (video == MP4_INVALID_TRACK_ID) {
        fail("the file has no video track");
    }
    float width = 0;
    float height = 0;
    MP4GetTrackFloatProperty(file, video, "tkhd.width", &width);
    MP4GetTrackFloatProperty(file, video, "tkhd.height", &height);
    const Size size = {static_cast<uint16_t>(width), static_cast<uint16_t>(height)};
    if (size.width && size.height) {
        return size;
    }
    return {MP4GetTrackVideoWidth(file, video), MP4GetTrackVideoHeight(file, video)};
}

uint8_t fontSizeFor(Size picture) {
    return static_cast<uint8_t>(std::min(255.0, picture.height * 0.05));
}

uint16_t boxHeightFor(Size picture) {
    return static_cast<uint16_t>(picture.height * 0.15);
}

// A track sits in the top left corner. The last row of its matrix moves it, in 16.16 fixed point.
void moveDown(MP4FileHandle file, MP4TrackId track, uint16_t pixels) {
    const uint32_t matrixSize = 36;     // three rows of three numbers
    const uint32_t verticalMove = 28;   // the second number of the last row
    uint8_t* matrix = nullptr;
    uint32_t size = 0;
    if (MP4GetTrackBytesProperty(file, track, "tkhd.matrix", &matrix, &size) && size == matrixSize) {
        matrix[verticalMove] = pixels >> 8;
        matrix[verticalMove + 1] = pixels & 0xff;
        matrix[verticalMove + 2] = 0;
        matrix[verticalMove + 3] = 0;
        MP4SetTrackBytesProperty(file, track, "tkhd.matrix", matrix, size);
    }
    MP4Free(matrix);
}

// White text without a background, centred in a box along the bottom of the picture.
MP4TrackId createTrack(MP4FileHandle file, Size picture, uint8_t fontSize, bool forced) {
    const bool isFirst = subtitleTracks(file).empty();
    const uint16_t boxHeight = boxHeightFor(picture);
    const MP4TrackId track = MP4AddSubtitleTrack(file, MILLISECONDS, picture.width, boxHeight);
    if (track == MP4_INVALID_TRACK_ID) {
        fail("failed to add a subtitle track");
    }

    // A player shows one track of a group at a time. Only the first one starts enabled.
    const int inMovie = 2;
    const int enabled = 1;
    setTrackNumber(file, track, "tkhd.layer", -1);      // in front of the picture
    setTrackNumber(file, track, "tkhd.alternate_group", 2);
    setTrackNumber(file, track, "tkhd.flags", isFirst ? inMovie | enabled : inMovie);

    const string format = "mdia.minf.stbl.stsd.tx3g.";
    setTrackNumber(file, track, format + "horizontalJustification", 1);     // centre
    setTrackNumber(file, track, format + "verticalJustification", -1);      // bottom
    for (const char* channel : {"Red", "Green", "Blue", "Alpha"}) {
        setTrackNumber(file, track, format + "bgColor" + channel, 0);
        setTrackNumber(file, track, format + "fontColor" + channel, 255);
    }
    setTrackNumber(file, track, format + "fontSize", fontSize);
    setTrackNumber(file, track, format + "defTextBoxBottom", boxHeight);
    setTrackNumber(file, track, format + "defTextBoxRight", picture.width);
    if (forced) {
        setTrackNumber(file, track, format + "displayFlags", ALWAYS_FORCED);
    }
    moveDown(file, track, picture.height - boxHeight);
    return track;
}

// Style records may not overlap. Where bold and italic do, there has to be a record with both.
vector<Style> withoutOverlaps(const vector<Style>& styles) {
    std::set<uint16_t> edges;
    for (const Style& style : styles) {
        edges.insert(style.start);
        edges.insert(style.end);
    }
    vector<Style> separate;
    for (auto edge = edges.begin(); std::next(edge) != edges.end(); ++edge) {
        const uint16_t start = *edge;
        const uint16_t end = *std::next(edge);
        uint8_t face = 0;
        for (const Style& style : styles) {
            if (style.start <= start && style.end >= end) {
                face |= style.face;
            }
        }
        if (face) {
            separate.push_back({start, end, face});
        }
    }
    return separate;
}

class SampleWriter {
public:
    void number(uint64_t value, int byteCount) {
        for (int i = byteCount - 1; i >= 0; i--) {
            bytes.push_back(static_cast<uint8_t>(value >> (8 * i)));
        }
    }
    void text(const string& value) { bytes.insert(bytes.end(), value.begin(), value.end()); }

    vector<uint8_t> bytes;
};

// A sample is the text with its length in front, and a "styl" box when some of it has a style.
vector<uint8_t> encodeCue(const Cue& cue, uint8_t fontSize) {
    if (cue.text.size() > 0xffff) {
        fail("subtitle is too long");
    }
    SampleWriter sample;
    sample.number(cue.text.size(), 2);
    sample.text(cue.text);
    if (cue.styles.empty()) {
        return sample.bytes;
    }

    const vector<Style> styles = withoutOverlaps(cue.styles);
    const size_t headerSize = 10;
    const size_t recordSize = 12;
    sample.number(headerSize + styles.size() * recordSize, 4);
    sample.text("styl");
    sample.number(styles.size(), 2);
    for (const Style& style : styles) {
        const int font = 1;
        const uint32_t white = 0xffffffff;
        sample.number(style.start, 2);
        sample.number(style.end, 2);
        sample.number(font, 2);
        sample.number(style.face, 1);
        sample.number(fontSize, 1);
        sample.number(white, 4);
    }
    return sample.bytes;
}

struct Sample {
    vector<uint8_t> bytes;
    uint64_t duration;
};

// Samples follow each other without gaps, so there is an empty one wherever nothing is said.
vector<Sample> samplesOf(const vector<Cue>& cues, uint8_t fontSize) {
    const vector<uint8_t> silence = {0, 0};
    vector<Sample> samples;
    uint64_t now = 0;
    for (const Cue& cue : cues) {
        if (cue.begin > now) {
            samples.push_back({silence, cue.begin - now});
        }
        samples.push_back({encodeCue(cue, fontSize), cue.end - cue.begin});
        now = cue.end;
    }
    samples.push_back({silence, 10});       // takes the last cue off the screen
    return samples;
}

bool sameSample(MP4FileHandle file, MP4TrackId track, MP4SampleId id, const Sample& sample) {
    uint8_t* bytes = nullptr;       // mp4v2 allocates it
    uint32_t size = 0;
    MP4Duration duration = 0;
    if (!MP4ReadSample(file, track, id, &bytes, &size, nullptr, &duration)) {
        return false;
    }
    const bool same = duration == sample.duration &&
                      vector<uint8_t>(bytes, bytes + size) == sample.bytes;
    MP4Free(bytes);
    return same;
}

bool hasNumber(MP4FileHandle file, MP4TrackId track, const string& field, uint64_t expected) {
    uint64_t value = 0;
    return MP4GetTrackIntegerProperty(file, track, field.c_str(), &value) && value == expected;
}

string nameOf(MP4FileHandle file, MP4TrackId track) {
    char* found = nullptr;
    if (!MP4GetTrackName(file, track, &found) || !found) {
        return "";
    }
    const string name = found;
    MP4Free(found);
    return name;
}

}  // namespace

bool isSameTrack(MP4FileHandle file, MP4TrackId track, const SubtitleTrack& subtitles) {
    const Size picture = presentationSize(file);
    const uint8_t fontSize = fontSizeFor(picture);
    char language[4] = {0};
    const string format = "mdia.minf.stbl.stsd.tx3g.";
    const bool sameSetup =
        MP4HaveTrackAtom(file, track, "mdia.minf.stbl.stsd.tx3g") &&
        MP4GetTrackTimeScale(file, track) == MILLISECONDS &&
        MP4GetTrackLanguage(file, track, language) &&
        language == languageCode(subtitles.language) && nameOf(file, track) == subtitles.name &&
        hasNumber(file, track, format + "fontSize", fontSize) &&
        hasNumber(file, track, format + "defTextBoxBottom", boxHeightFor(picture)) &&
        hasNumber(file, track, format + "defTextBoxRight", picture.width) &&
        hasNumber(file, track, format + "displayFlags", subtitles.forced ? ALWAYS_FORCED : 0);
    if (!sameSetup) {
        return false;
    }
    const vector<Sample> samples = samplesOf(subtitles.cues, fontSize);
    if (MP4GetTrackNumberOfSamples(file, track) != samples.size()) {
        return false;
    }
    for (size_t i = 0; i < samples.size(); i++) {
        const MP4SampleId id = static_cast<MP4SampleId>(i + 1);     // they count from one
        if (!sameSample(file, track, id, samples[i])) {
            return false;
        }
    }
    return true;
}

void addSubtitleTrack(MP4FileHandle file, const SubtitleTrack& subtitles) {
    const Size picture = presentationSize(file);
    const uint8_t fontSize = fontSizeFor(picture);
    const MP4TrackId track = createTrack(file, picture, fontSize, subtitles.forced);
    setTrackLanguage(file, track, languageCode(subtitles.language));
    if (!subtitles.name.empty()) {
        MP4SetTrackName(file, track, subtitles.name.c_str());
    }
    for (const Sample& sample : samplesOf(subtitles.cues, fontSize)) {
        const uint32_t size = static_cast<uint32_t>(sample.bytes.size());
        require(MP4WriteSample(file, track, sample.bytes.data(), size, sample.duration),
                "write subtitles");
    }
}
