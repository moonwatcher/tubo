#include "document.hpp"

#include "chapters.hpp"
#include "common.hpp"
#include "compare.hpp"
#include "describe.hpp"
#include "file_layout.hpp"
#include "language.hpp"
#include "mp4file.hpp"
#include "repackage.hpp"
#include "safe_edit.hpp"
#include "subtitle_track.hpp"
#include "subtitles.hpp"
#include "tags.hpp"
#include "values.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <set>
#include <vector>

using nlohmann::json;
using std::string;
using std::vector;

// ---- reading

// FFmpeg does not look at this, so it calls every subtitle track optional.
static bool isForced(MP4FileHandle file, MP4TrackId track, bool otherwise) {
    const uint64_t alwaysForced = 0x80000000;
    uint64_t flags = 0;
    if (!MP4GetTrackIntegerProperty(file, track, "mdia.minf.stbl.stsd.tx3g.displayFlags", &flags)) {
        return otherwise;
    }
    return flags & alwaysForced;
}

json describeFile(const string& path) {
    json description = describeMedia(path);
    if (!isMp4(path)) {
        return description;
    }
    const Mp4File file(path, Mp4File::Access::Read);
    const FileLayout layout = readLayout(path);
    json& meta = description["meta"];
    meta.update(readTags(file.handle));
    meta["optimized"] = layout.optimized;
    meta["free space"] = layout.freeSpace;
    for (json& stream : description["stream"]) {
        if (stream["kind"] == "tx3g") {
            const MP4TrackId track = stream["track id"];
            stream["forced"] = isForced(file.handle, track, stream["forced"]);
        }
    }
    return description;
}

// ---- understanding a document

namespace {

const int NOT_IN_SOURCE = -1;

struct Caption {
    SubtitleTrack track;
    bool keepsFormatting = false;
    int sourceOrder = NOT_IN_SOURCE;    // the stream its cues still have to come from
};

// What has to be done to the file. An optional that is not there leaves that part as it is.
struct Plan {
    string source;                      // empty when an existing file is changed
    json meta;
    std::optional<string> cover;        // the bytes of the image, or empty to remove the cover
    std::optional<Chapters> chapters;   // empty to remove the chapters
    vector<Caption> captions;
    vector<MP4TrackId> removedCaptions;
    std::set<int> leftOut;              // video and audio of the source
    vector<SoundChoice> sounds;
    std::optional<bool> optimize;

    bool createsFile() const { return !source.empty(); }
    bool changesNothing() const {
        return meta.empty() && !cover && !chapters && captions.empty() && removedCaptions.empty();
    }
};

Chapters readChapters(const json& menu) {
    if (!menu.contains("chapter") || !menu["chapter"].is_array()) {
        fail("a menu needs a list called 'chapter'");
    }
    Chapters chapters;
    for (const json& entry : menu["chapter"]) {
        if (!entry.is_object() || !entry.contains("time")) {
            fail("a chapter needs a 'time' in milliseconds");
        }
        Chapter chapter;
        chapter.start = wholeNumber<uint64_t>("time", entry["time"]);
        if (entry.contains("name") && !isEmptyValue(entry["name"])) {
            chapter.name = textValue("name", entry["name"]);
        }
        chapters.push_back(chapter);
    }
    const bool inOrder =
        std::is_sorted(chapters.begin(), chapters.end(),
                       [](const Chapter& a, const Chapter& b) { return a.start < b.start; });
    if (!inOrder) {
        fail("the chapters are out of order");
    }
    return chapters;
}

// Turns a document into a plan, and fails when it asks for something that is not possible. No file
// has been touched yet at that point.
class DocumentReader {
public:
    explicit DocumentReader(const json& document) : document(document) {}

    Plan read() {
        requireKnownEntries();
        plan.source = textEntry(document, "source", "");
        if (plan.createsFile()) {
            source = describeFile(plan.source);
        }
        // What the document does not say about a new file comes from the source.
        plan.meta = document.contains("meta") ? document["meta"] : source["meta"];
        const json streams = document.contains("stream") ? document["stream"] : source["stream"];
        if (!plan.meta.is_object()) {
            fail("'meta' has to be an object");
        }
        if (!streams.is_array()) {
            fail("'stream' has to be a list");
        }
        for (const json& stream : streams) {
            readStream(stream);
        }
        if (document.contains("optimize")) {
            plan.optimize = flagEntry(document, "optimize", true);
        }
        return plan;
    }

private:
    void requireKnownEntries() const {
        static const std::set<string> KNOWN = {"source", "meta", "stream", "optimize"};
        if (!document.is_object()) {
            fail("the document has to be a JSON object");
        }
        for (const auto& [name, value] : document.items()) {
            if (!KNOWN.count(name)) {
                fail("the document has an unknown entry '" + name + "'");
            }
        }
    }

    void readStream(const json& stream) {
        if (!stream.is_object() || !stream.contains("stream kind")) {
            fail("every stream needs a 'stream kind'");
        }
        const string kind = textValue("stream kind", stream["stream kind"]);
        const string path = textEntry(stream, "path", "");
        const bool enabled = flagEntry(stream, "enabled", true);
        if (kind == "menu") {
            plan.chapters = enabled ? readChapters(stream) : Chapters();
            return;
        }
        const bool comesFromSource = plan.createsFile() && path.empty();
        const int order = comesFromSource ? findInSource(stream, kind) : NOT_IN_SOURCE;
        if (kind == "image") {
            readImage(stream, path, enabled, order);
        } else if (kind == "caption") {
            readCaption(stream, path, enabled, order);
        } else if (kind == "audio" && !path.empty()) {
            readSoundFile(stream, path, enabled);
        } else if (kind == "video" || kind == "audio") {
            readPictureOrSound(kind, path, enabled, order);
        } else {
            fail("there is no stream kind called '" + kind + "'");
        }
    }

    // The number of a stream in the source, after checking that it is there.
    int findInSource(const json& stream, const string& kind) const {
        if (!stream.contains("stream order")) {
            fail("a stream needs a 'path', or the 'stream order' it has in the source");
        }
        const int order = wholeNumber<uint16_t>("stream order", stream["stream order"]);
        for (const json& candidate : source["stream"]) {
            if (candidate["stream kind"] == kind && candidate.value("stream order", -1) == order) {
                return order;
            }
        }
        fail("the source has no " + kind + " with stream order " + std::to_string(order));
    }

    // Of the covers in a source only the first is used, an mp4 file for Apple devices has one.
    void readImage(const json& stream, const string& path, bool enabled, int order) {
        if (!enabled) {
            const bool removesCover = !plan.createsFile() && !plan.cover;
            if (removesCover) {
                plan.cover = "";
            }
            return;
        }
        if (!path.empty()) {
            plan.cover = readWholeFile(path);
            return;
        }
        const string format = stream.value("kind", "");
        const bool isUsable = format == "jpg" || format == "png";
        if (order != NOT_IN_SOURCE && isUsable && !plan.cover) {
            plan.cover = readCover(plan.source, order);
        }
    }

    void readCaption(const json& stream, const string& path, bool enabled, int order) {
        Caption caption;
        caption.track.language = textEntry(stream, "language", "und");
        languageCode(caption.track.language);       // fails when it is not known
        caption.track.name = textEntry(stream, "stream name", "");

        if (!path.empty()) {
            caption.track.cues = readSrt(path);
        } else if (order != NOT_IN_SOURCE) {
            if (!enabled || !canBeShown(caption.track.language, order)) {
                return;
            }
            caption.sourceOrder = order;
        } else {
            readExistingCaption(stream, enabled);
            return;
        }
        caption.track.forced = flagEntry(stream, "forced", false);
        caption.keepsFormatting = flagEntry(stream, "formatted", false);
        plan.captions.push_back(caption);
    }

    // A caption that the file has already can only be removed, or left as it is.
    void readExistingCaption(const json& stream, bool enabled) {
        if (!stream.contains("track id")) {
            fail("a new caption needs a 'path', an existing one its 'track id'");
        }
        if (!enabled) {
            plan.removedCaptions.push_back(wholeNumber<uint32_t>("track id", stream["track id"]));
        }
    }

    // Subtitles from a DVD or a Blu-ray are pictures, and an mp4 file has no place for those.
    bool canBeShown(const string& language, int order) const {
        static const std::set<string> TEXT_FORMATS = {"tx3g", "srt", "ass", "vtt", "txt"};
        string format;
        bool sourceHasVideo = false;
        for (const json& stream : source["stream"]) {
            if (stream.value("stream order", -1) == order) {
                format = stream["kind"];
            }
            if (stream["stream kind"] == "video") {
                sourceHasVideo = true;
            }
        }
        if (sourceHasVideo && TEXT_FORMATS.count(format)) {
            return true;
        }
        std::cout << "caption: " << language << " " << format << ", left out, "
                  << (sourceHasVideo ? "it is a picture" : "there is no video to show it on") << "\n";
        return false;
    }

    static int64_t readDelay(const json& value) {
        const int64_t day = 24 * 60 * 60 * 1000;
        const bool isPossible = value.is_number_integer() && value <= day && value >= -day;
        if (!isPossible) {
            fail("'delay' needs a whole number of milliseconds, got " + value.dump());
        }
        return value.get<int64_t>();
    }

    void readSoundFile(const json& stream, const string& path, bool enabled) {
        if (!plan.createsFile()) {
            fail("audio from another file needs a 'source', to make a new file from both");
        }
        if (!enabled) {
            return;
        }
        SoundChoice sound;
        sound.path = path;
        sound.language = textEntry(stream, "language", "und");
        languageCode(sound.language);       // fails when it is not known
        sound.name = textEntry(stream, "stream name", "");
        if (stream.contains("delay")) {
            sound.delay = readDelay(stream["delay"]);
        }
        plan.sounds.push_back(sound);
    }

    void readPictureOrSound(const string& kind, const string& path, bool enabled, int order) {
        const bool removesFromFile = !enabled && !plan.createsFile();
        if (!path.empty() || removesFromFile) {
            fail("mp4kit does not add " + kind +
                 " from another file, or remove it without a 'source'");
        }
        if (!enabled) {
            plan.leftOut.insert(order);
        } else if (kind == "audio" && order != NOT_IN_SOURCE) {
            SoundChoice sound;
            sound.sourceOrder = order;
            plan.sounds.push_back(sound);
        }
    }

    const json& document;
    json source = {{"meta", json::object()}, {"stream", json::array()}};
    Plan plan;
};

// ---- carrying out a plan

void removeEmptyCaptions(vector<Caption>& captions) {
    captions.erase(std::remove_if(captions.begin(), captions.end(),
                                  [](const Caption& caption) { return caption.track.cues.empty(); }),
                   captions.end());
}

void cleanCaptions(vector<Caption>& captions) {
    for (Caption& caption : captions) {
        if (!caption.keepsFormatting) {
            removeFormatting(caption.track.cues);
            putInOrder(caption.track.cues);
        }
    }
    removeEmptyCaptions(captions);
}

void requireSubtitleTracks(MP4FileHandle file, const vector<MP4TrackId>& tracks) {
    const vector<MP4TrackId> existing = subtitleTracks(file);
    for (MP4TrackId track : tracks) {
        if (std::find(existing.begin(), existing.end(), track) == existing.end()) {
            fail("there is no caption with track id " + std::to_string(track));
        }
    }
}

// Everything except the video and the audio.
void applyPlan(const string& path, const Plan& plan) {
    const Mp4File file(path, Mp4File::Access::Change);
    requireSubtitleTracks(file.handle, plan.removedCaptions);
    if (!plan.meta.empty() || plan.cover) {
        writeTags(file.handle, plan.meta, plan.cover);
    }
    for (MP4TrackId track : plan.removedCaptions) {
        require(MP4DeleteTrack(file.handle, track), "remove a caption");
    }
    for (const Caption& caption : plan.captions) {
        addSubtitleTrack(file.handle, caption.track);
    }
    if (plan.chapters) {
        writeChapters(file.handle, *plan.chapters);
    }
}

vector<Cue> cuesFromSource(const vector<Cue>& found, bool sourceIsMp4) {
    vector<Cue> cues;
    for (const Cue& cue : found) {
        cues.push_back(sourceIsMp4 ? cue : withMarkupAsStyles(cue));    // an mp4 has styles already
    }
    putInOrder(cues);
    return cues;
}

void fillNewFile(const string& path, Plan& plan) {
    StreamChoice choice;
    choice.leftOut = plan.leftOut;
    choice.sounds = plan.sounds;
    for (const Caption& caption : plan.captions) {
        if (caption.sourceOrder != NOT_IN_SOURCE) {
            choice.captions.insert(caption.sourceOrder);
        }
    }
    SourceExtras extras = repackage(plan.source, path, choice);

    if (!plan.chapters && !extras.chapters.empty()) {
        plan.chapters = extras.chapters;
    }
    const bool sourceIsMp4 = isMp4(plan.source);
    for (Caption& caption : plan.captions) {
        if (caption.sourceOrder != NOT_IN_SOURCE) {
            caption.track.cues = cuesFromSource(extras.captions[caption.sourceOrder], sourceIsMp4);
        }
    }
    cleanCaptions(plan.captions);
    applyPlan(path, plan);
    if (plan.optimize.value_or(true)) {
        optimize(path);
    }
}

void createFile(const string& path, Plan& plan) {
    if (std::ifstream(path)) {
        fail(path + " already exists");
    }
    try {
        fillNewFile(path, plan);
    } catch (...) {
        std::remove(path.c_str());      // half a file is of no use
        throw;
    }
}

Chapters currentChapters(const string& path) {
    const json description = describeMedia(path);
    for (const json& stream : description["stream"]) {
        if (stream["stream kind"] == "menu") {
            return readChapters(stream);
        }
    }
    return {};
}

// Empty when there is none. Of several covers none is the cover, so that one takes their place.
string currentCover(const string& path) {
    const json description = describeMedia(path);
    vector<int> covers;
    for (const json& stream : description["stream"]) {
        if (stream["stream kind"] == "image") {
            covers.push_back(stream["stream order"]);
        }
    }
    return covers.size() == 1 ? readCover(path, covers.front()) : "";
}

bool hasCovers(const string& path) {
    const json description = describeMedia(path);
    return std::any_of(description["stream"].begin(), description["stream"].end(),
                       [](const json& stream) { return stream["stream kind"] == "image"; });
}

// Whether the captions to add are the ones to remove, in the same order.
bool replacesCaptionsWithThemselves(const string& path, const Plan& plan) {
    if (plan.captions.size() != plan.removedCaptions.size()) {
        return false;
    }
    const Mp4File file(path, Mp4File::Access::Read);
    requireSubtitleTracks(file.handle, plan.removedCaptions);
    for (size_t i = 0; i < plan.captions.size(); i++) {
        if (!isSameTrack(file.handle, plan.removedCaptions[i], plan.captions[i].track)) {
            return false;
        }
    }
    return true;
}

// Nothing is written that the file has already, so that running twice changes it once.
void leaveOutWhatIsThere(const string& path, Plan& plan) {
    if (plan.chapters && *plan.chapters == currentChapters(path)) {
        plan.chapters.reset();
    }
    if (plan.cover) {
        const bool same = plan.cover->empty() ? !hasCovers(path) : *plan.cover == currentCover(path);
        if (same) {
            plan.cover.reset();
        }
    }
    if (replacesCaptionsWithThemselves(path, plan)) {
        plan.captions.clear();
        plan.removedCaptions.clear();
    }
}

void changeFile(const string& path, Plan& plan) {
    if (!isMp4(path)) {
        fail(path + " is not an mp4 file");
    }
    cleanCaptions(plan.captions);
    leaveOutWhatIsThere(path, plan);
    const bool hasToOptimize = plan.optimize.value_or(false) && !isOptimized(path);
    if (plan.changesNothing() && !hasToOptimize) {
        std::cout << "nothing to change" << std::endl;
        return;
    }
    const bool wasOptimized = readLayout(path).optimized;
    Draft draft(path);
    applyPlan(draft.path(), plan);
    moveIndexToFront(draft.path());
    requireSamePictureAndSound(path, draft.path());

    // An optimized file stays one, also when the index has outgrown the space in front.
    const bool noLongerOptimized = wasOptimized && !readLayout(draft.path()).optimized;
    if (plan.optimize.value_or(noLongerOptimized)) {
        optimize(draft.path());
    }
    draft.finish();
}

}  // namespace

void writeDocument(const string& path, const json& document) {
    Plan plan = DocumentReader(document).read();
    if (plan.createsFile()) {
        createFile(path, plan);
    } else {
        changeFile(path, plan);
    }
}

void optimizeFile(const string& path) {
    if (!isMp4(path)) {
        fail(path + " is not an mp4 file");
    }
    if (isOptimized(path)) {
        std::cout << "nothing to change" << std::endl;
        return;
    }
    Draft draft(path);
    optimize(draft.path());
    draft.finish();
}
