// The names and the order in which tags are stored follow Subler and MP42Foundation, see main.cpp.

#include "tags.hpp"

#include "common.hpp"
#include "itunes_items.hpp"
#include "values.hpp"

#include <set>

using nlohmann::json;
using std::string;

namespace {

// ---- which tag is where

// One row serves both directions: tubo's name, where mp4v2 keeps the value, and how to change it.
template <typename Value>
struct Tag {
    const char* name;
    const Value* MP4Tags::*value;
    bool (*set)(const MP4Tags*, const Value*);
};

const Tag<char> TEXT_TAGS[] = {
    {"track name", &MP4Tags::name, MP4TagsSetName},
    {"artist name", &MP4Tags::artist, MP4TagsSetArtist},
    {"album artist name", &MP4Tags::albumArtist, MP4TagsSetAlbumArtist},
    {"album name", &MP4Tags::album, MP4TagsSetAlbum},
    {"grouping", &MP4Tags::grouping, MP4TagsSetGrouping},
    {"composer name", &MP4Tags::composer, MP4TagsSetComposer},
    {"comment", &MP4Tags::comments, MP4TagsSetComments},
    {"genre name", &MP4Tags::genre, MP4TagsSetGenre},
    {"release date", &MP4Tags::releaseDate, MP4TagsSetReleaseDate},
    {"track subtitle", &MP4Tags::trackSubTitle, MP4TagsSetTrackSubTitle},
    {"song description", &MP4Tags::songDescription, MP4TagsSetSongDescription},
    {"art director", &MP4Tags::artDirector, MP4TagsSetArtDirector},
    {"arranger", &MP4Tags::arranger, MP4TagsSetArranger},
    {"lyricist", &MP4Tags::lyricist, MP4TagsSetLyricist},
    {"copyright acknowledgement", &MP4Tags::acknowledgement, MP4TagsSetAcknowledgement},
    {"conductor", &MP4Tags::conductor, MP4TagsSetConductor},
    {"liner notes", &MP4Tags::linearNotes, MP4TagsSetLinearNotes},
    {"record company", &MP4Tags::recordCompany, MP4TagsSetRecordCompany},
    {"original artist", &MP4Tags::originalArtist, MP4TagsSetOriginalArtist},
    {"phonogram rights", &MP4Tags::phonogramRights, MP4TagsSetPhonogramRights},
    {"producer", &MP4Tags::producer, MP4TagsSetProducer},
    {"performer", &MP4Tags::performer, MP4TagsSetPerformer},
    {"publisher", &MP4Tags::publisher, MP4TagsSetPublisher},
    {"sound engineer", &MP4Tags::soundEngineer, MP4TagsSetSoundEngineer},
    {"soloist", &MP4Tags::soloist, MP4TagsSetSoloist},
    {"credits", &MP4Tags::credits, MP4TagsSetCredits},
    {"thanks", &MP4Tags::thanks, MP4TagsSetThanks},
    {"online extras", &MP4Tags::onlineExtras, MP4TagsSetOnlineExtras},
    {"executive producer", &MP4Tags::executiveProducer, MP4TagsSetExecutiveProducer},
    {"tv show name", &MP4Tags::tvShow, MP4TagsSetTVShow},
    {"tv network name", &MP4Tags::tvNetwork, MP4TagsSetTVNetwork},
    {"tv episode production code", &MP4Tags::tvEpisodeID, MP4TagsSetTVEpisodeID},
    {"description", &MP4Tags::description, MP4TagsSetDescription},
    {"long description", &MP4Tags::longDescription, MP4TagsSetLongDescription},
    {"lyrics", &MP4Tags::lyrics, MP4TagsSetLyrics},
    {"sort name", &MP4Tags::sortName, MP4TagsSetSortName},
    {"sort artist", &MP4Tags::sortArtist, MP4TagsSetSortArtist},
    {"sort album artist", &MP4Tags::sortAlbumArtist, MP4TagsSetSortAlbumArtist},
    {"sort album", &MP4Tags::sortAlbum, MP4TagsSetSortAlbum},
    {"sort composer", &MP4Tags::sortComposer, MP4TagsSetSortComposer},
    {"sort tv show", &MP4Tags::sortTVShow, MP4TagsSetSortTVShow},
    {"copyright", &MP4Tags::copyright, MP4TagsSetCopyright},
    {"encoding tool", &MP4Tags::encodingTool, MP4TagsSetEncodingTool},
    {"encoded by", &MP4Tags::encodedBy, MP4TagsSetEncodedBy},
    {"purchase date", &MP4Tags::purchaseDate, MP4TagsSetPurchaseDate},
    {"itunes keywords", &MP4Tags::keywords, MP4TagsSetKeywords},
    {"itunes category", &MP4Tags::category, MP4TagsSetCategory},
    {"itunes account", &MP4Tags::iTunesAccount, MP4TagsSetITunesAccount},
    {"xid", &MP4Tags::xid, MP4TagsSetXID},
};

const Tag<uint8_t> FLAG_TAGS[] = {
    {"compilation", &MP4Tags::compilation, MP4TagsSetCompilation},
    {"gapless", &MP4Tags::gapless, MP4TagsSetGapless},
    {"podcast", &MP4Tags::podcast, MP4TagsSetPodcast},
};

const Tag<uint8_t> NUMBER_TAGS_8[] = {
    {"hd video", &MP4Tags::hdVideo, MP4TagsSetHDVideo},
    {"media kind", &MP4Tags::mediaType, MP4TagsSetMediaType},
    {"content rating", &MP4Tags::contentRating, MP4TagsSetContentRating},
    {"itunes account type", &MP4Tags::iTunesAccountType, MP4TagsSetITunesAccountType},
};

const Tag<uint16_t> NUMBER_TAGS_16[] = {
    {"tempo", &MP4Tags::tempo, MP4TagsSetTempo},
    {"genre type", &MP4Tags::genreType, MP4TagsSetGenreType},
};

const Tag<uint32_t> NUMBER_TAGS_32[] = {
    {"tv season number", &MP4Tags::tvSeason, MP4TagsSetTVSeason},
    {"tv episode number", &MP4Tags::tvEpisode, MP4TagsSetTVEpisode},
    {"itunes country id", &MP4Tags::iTunesCountry, MP4TagsSetITunesCountry},
    {"itunes content id", &MP4Tags::contentID, MP4TagsSetContentID},
    {"itunes person id", &MP4Tags::artistID, MP4TagsSetArtistID},
    {"itunes genre id", &MP4Tags::genreID, MP4TagsSetGenreID},
    {"itunes composer id", &MP4Tags::composerID, MP4TagsSetComposerID},
};

const Tag<uint64_t> NUMBER_TAGS_64[] = {
    {"itunes playlist id", &MP4Tags::playlistID, MP4TagsSetPlaylistID},
};

// tubo's name, and the key in the property list that iTunes keeps the credits in.
struct CreditTag {
    const char* name;
    const char* key;
};

const CreditTag CREDIT_TAGS[] = {
    {"actors", "cast"},
    {"directors", "directors"},
    {"codirectors", "codirectors"},
    {"producers", "producers"},
    {"screenwriters", "screenwriters"},
    {"studio", "studio"},
};

struct AdvisoryTag {
    const char* name;
    string Advisory::*part;
};

const AdvisoryTag ADVISORY_TAGS[] = {
    {"content advisory standard", &Advisory::standard},
    {"content advisory rating", &Advisory::rating},
    {"content advisory score", &Advisory::score},
    {"content advisory annotation", &Advisory::annotation},
};

// tubo's dictionaries also have entries that are no tags: they are measured from the file, or worked
// out from other entries. They are accepted, so that a whole dictionary can be written, and ignored.
const std::set<string> NOT_WRITTEN = {
    // measured from the file
    "format", "kind", "duration", "bit rate", "file size", "width", "height", "stream type",
    "language", "profile", "volume", "modified date", "tag date", "optimized", "free space",
    // worked out from other entries
    "simple name", "track position", "disc position", "music track number", "music disc number",
    "itunextc", "itunmovi",
    // kept somewhere else
    "cover", "imdb movie id", "tmdb movie id",
};

// ---- mp4v2's copy of the tags: fetched from the file, changed, and stored again

class FetchedTags {
public:
    explicit FetchedTags(MP4FileHandle file) : tags(MP4TagsAlloc()) { MP4TagsFetch(tags, file); }
    ~FetchedTags() { MP4TagsFree(tags); }
    FetchedTags(const FetchedTags&) = delete;
    FetchedTags& operator=(const FetchedTags&) = delete;

    const MP4Tags* const tags;
};

// ---- reading

template <typename Number, size_t count>
void readNumbers(const Tag<Number> (&table)[count], const MP4Tags* tags, json& meta) {
    for (const Tag<Number>& tag : table) {
        if (const Number* value = tags->*tag.value) {
            meta[tag.name] = *value;
        }
    }
}

bool isShortNumber(const string& text) {
    return text.size() < 9 && text.find_first_not_of("0123456789") == string::npos;
}

void readAdvisoryTags(MP4FileHandle file, json& meta) {
    const Advisory advisory = readAdvisory(file);
    for (const AdvisoryTag& tag : ADVISORY_TAGS) {
        const string& part = advisory.*tag.part;
        if (part.empty()) {
            continue;
        }
        if (tag.part == &Advisory::score && isShortNumber(part)) {
            meta[tag.name] = std::stoi(part);
        } else {
            meta[tag.name] = part;
        }
    }
}

}  // namespace

json readTags(MP4FileHandle file) {
    const FetchedTags fetched(file);
    const MP4Tags* tags = fetched.tags;
    json meta = json::object();

    for (const Tag<char>& tag : TEXT_TAGS) {
        const char* text = tags->*tag.value;
        if (text && *text) {
            meta[tag.name] = text;
        }
    }
    for (const Tag<uint8_t>& tag : FLAG_TAGS) {
        if (const uint8_t* flag = tags->*tag.value) {
            meta[tag.name] = *flag != 0;
        }
    }
    readNumbers(NUMBER_TAGS_8, tags, meta);
    readNumbers(NUMBER_TAGS_16, tags, meta);
    readNumbers(NUMBER_TAGS_32, tags, meta);
    readNumbers(NUMBER_TAGS_64, tags, meta);

    if (tags->track) {
        meta["track number"] = tags->track->index;
        meta["track count"] = tags->track->total;
    }
    if (tags->disk) {
        meta["disc number"] = tags->disk->index;
        meta["disc count"] = tags->disk->total;
    }

    const Credits credits = readCredits(file);
    for (const CreditTag& tag : CREDIT_TAGS) {
        const auto names = credits.find(tag.key);
        if (names != credits.end()) {
            meta[tag.name] = names->second;
        }
    }
    readAdvisoryTags(file, meta);
    return meta;
}

// ---- writing

namespace {

// Collects the changes, and stores them in the file when all of them turned out to be good.
class TagWriter {
public:
    explicit TagWriter(MP4FileHandle file)
        : file(file), fetched(file), tags(fetched.tags), credits(readCredits(file)),
          advisory(readAdvisory(file)) {
        if (tags->track) {
            track = *tags->track;
        }
        if (tags->disk) {
            disc = *tags->disk;
        }
    }

    void set(const string& name, const json& value) {
        const bool found = setText(name, value) || setFlag(name, value) ||
                           setCredits(name, value) || setAdvisory(name, value) ||
                           setPosition(name, value) ||
                           setNumber(NUMBER_TAGS_8, name, value) ||
                           setNumber(NUMBER_TAGS_16, name, value) ||
                           setNumber(NUMBER_TAGS_32, name, value) ||
                           setNumber(NUMBER_TAGS_64, name, value);
        if (!found && !NOT_WRITTEN.count(name)) {
            fail("there is no tag called '" + name + "'");
        }
    }

    // Old files have the genre as a number, and players believe that one before the text.
    void removeGenreNumber() { MP4TagsSetGenreType(tags, nullptr); }

    void setCover(string image) {
        while (tags->artworkCount) {
            require(MP4TagsRemoveArtwork(tags, tags->artworkCount - 1), "remove the old cover");
        }
        if (image.empty()) {
            return;
        }
        MP4TagArtwork artwork;
        artwork.data = &image[0];
        artwork.size = static_cast<uint32_t>(image.size());
        if (image.compare(0, 3, "\xff\xd8\xff") == 0) {
            artwork.type = MP4_ART_JPEG;
        } else if (image.compare(0, 4, "\x89PNG") == 0) {
            artwork.type = MP4_ART_PNG;
        } else {
            fail("a cover has to be a JPEG or PNG image");
        }
        require(MP4TagsAddArtwork(tags, &artwork), "add the cover");
    }

    void store() {
        if (trackChanged) {
            const bool any = track.index || track.total;
            require(MP4TagsSetTrack(tags, any ? &track : nullptr), "set the track number");
        }
        if (discChanged) {
            const bool any = disc.index || disc.total;
            require(MP4TagsSetDisk(tags, any ? &disc : nullptr), "set the disc number");
        }
        if (advisoryChanged && advisory.standard.empty() != advisory.rating.empty()) {
            fail("a content advisory needs both a standard and a rating");
        }
        require(MP4TagsStore(tags, file), "store the tags");
        if (creditsChanged) {
            writeCredits(file, credits);
        }
        if (advisoryChanged) {
            writeAdvisory(file, advisory);
        }
    }

private:
    // Each of these returns false when it has no tag with that name.

    bool setText(const string& name, const json& value) {
        for (const Tag<char>& tag : TEXT_TAGS) {
            if (name != tag.name) {
                continue;
            }
            if (isEmptyValue(value)) {
                require(tag.set(tags, nullptr), "set '" + name + "'");
            } else {
                require(tag.set(tags, textValue(name, value).c_str()), "set '" + name + "'");
            }
            return true;
        }
        return false;
    }

    bool setFlag(const string& name, const json& value) {
        for (const Tag<uint8_t>& tag : FLAG_TAGS) {
            if (name != tag.name) {
                continue;
            }
            if (isEmptyValue(value)) {
                require(tag.set(tags, nullptr), "set '" + name + "'");
                return true;
            }
            if (!value.is_boolean()) {
                fail("'" + name + "' needs true or false, got " + value.dump());
            }
            const uint8_t flag = value.get<bool>();
            require(tag.set(tags, &flag), "set '" + name + "'");
            return true;
        }
        return false;
    }

    template <typename Number, size_t count>
    bool setNumber(const Tag<Number> (&table)[count], const string& name, const json& value) {
        for (const Tag<Number>& tag : table) {
            if (name != tag.name) {
                continue;
            }
            if (isEmptyValue(value)) {
                require(tag.set(tags, nullptr), "set '" + name + "'");
            } else {
                const Number number = wholeNumber<Number>(name, value);
                require(tag.set(tags, &number), "set '" + name + "'");
            }
            return true;
        }
        return false;
    }

    bool setCredits(const string& name, const json& value) {
        for (const CreditTag& tag : CREDIT_TAGS) {
            if (name != tag.name) {
                continue;
            }
            creditsChanged = true;
            credits.erase(tag.key);
            if (isEmptyValue(value)) {
                return true;
            }
            if (!value.is_array()) {
                fail("'" + name + "' needs a list of names, got " + value.dump());
            }
            for (const json& person : value) {
                credits[tag.key].push_back(textValue(name, person));
            }
            return true;
        }
        return false;
    }

    bool setAdvisory(const string& name, const json& value) {
        for (const AdvisoryTag& tag : ADVISORY_TAGS) {
            if (name != tag.name) {
                continue;
            }
            string part;
            if (value.is_number_integer()) {
                part = value.dump();
            } else if (!isEmptyValue(value)) {
                part = textValue(name, value);
            }
            if (part.find('|') != string::npos) {
                fail("'" + name + "' cannot hold a |");
            }
            advisory.*tag.part = part;
            advisoryChanged = true;
            return true;
        }
        return false;
    }

    // "track 2 of 9" is one tag in the file and two entries in the dictionary, and so is the disc.
    bool setPosition(const string& name, const json& value) {
        uint16_t* number = nullptr;
        if (name == "track number") {
            number = &track.index;
        } else if (name == "track count") {
            number = &track.total;
        } else if (name == "disc number") {
            number = &disc.index;
        } else if (name == "disc count") {
            number = &disc.total;
        } else {
            return false;
        }
        const bool isTrack = number == &track.index || number == &track.total;
        (isTrack ? trackChanged : discChanged) = true;

        if (isEmptyValue(value)) {
            *number = 0;
            return true;
        }
        if (!value.is_number()) {
            fail("'" + name + "' needs a number, got " + value.dump());
        }
        *number = wholeNumber<uint16_t>(name, value);
        return true;
    }

    const MP4FileHandle file;
    const FetchedTags fetched;
    const MP4Tags* const tags;

    Credits credits;
    Advisory advisory;
    MP4TagTrack track = {0, 0};
    MP4TagDisk disc = {0, 0};
    bool creditsChanged = false;
    bool advisoryChanged = false;
    bool trackChanged = false;
    bool discChanged = false;
};

}  // namespace

void writeTags(MP4FileHandle file, const json& meta, const std::optional<string>& cover) {
    TagWriter writer(file);
    if (meta.contains("genre name") && !meta.contains("genre type")) {
        writer.removeGenreNumber();
    }
    for (const auto& [name, value] : meta.items()) {
        writer.set(name, value);
    }
    if (cover) {
        writer.setCover(*cover);
    }
    writer.store();
}
