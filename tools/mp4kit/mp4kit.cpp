// mp4kit: reads and writes mp4 files for Apple devices, as the JSON dictionaries tubo works with.
// mux.cpp repackages a source, probe.cpp describes streams, this file has the tags, captions and chapters.
//
// The behaviour (tag names, iTunMOVI and iTunEXTC layout, tx3g track set up) follows
// Subler and MP42Foundation, Copyright Damiano Galassi, https://github.com/SublerApp
// Licensed under the GNU General Public License version 2, see COPYING in this directory.
//
// An existing file is never edited itself. A copy next to it is changed, checked, and then takes its place.

#include "mp4kit.hpp"

#include <mp4v2/mp4v2.h>

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using nlohmann::json;
using std::string;
using std::vector;

void fail(const string& m) { throw std::runtime_error(m); }
static void check(bool ok, const string& what) { if (!ok) fail("failed to " + what); }

static string lower(string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
    return s;
}
static string trim(const string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == string::npos ? "" : s.substr(a, b - a + 1);
}
static string slurp(const string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) fail("cannot read " + path);
    std::ostringstream o; o << in.rdbuf();
    return o.str();
}
// ---------------------------------------------------------------- file handle

struct File {
    MP4FileHandle h;
    bool dirty;
    File(const string& path, bool write) : h(MP4_INVALID_FILE_HANDLE), dirty(write) {
        h = write ? MP4Modify(path.c_str()) : MP4Read(path.c_str());
        if (h == MP4_INVALID_FILE_HANDLE) fail("cannot open " + path + " as an mp4 file");
    }
    ~File() { if (h != MP4_INVALID_FILE_HANDLE) MP4Close(h); }
    File(const File&) = delete;
    File& operator=(const File&) = delete;
};

// ---------------------------------------------------------------- where things are in a file

struct Descriptor {
    int fd;
    Descriptor(const string& path, int flags, mode_t mode = 0) : fd(::open(path.c_str(), flags | O_CLOEXEC, mode)) {
        if (fd < 0) fail("cannot open " + path + ": " + strerror(errno));
    }
    ~Descriptor() { ::close(fd); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
};
struct Atom { string type; uint64_t at, size; bool spare() const { return type == "free" || type == "skip"; } };

static vector<Atom> atoms(int fd) {
    struct stat s;
    check(!fstat(fd, &s), "look at the file");
    vector<Atom> r;
    for (uint64_t at = 0, end = s.st_size; at + 8 <= end;) {
        uint8_t h[16] = {0};
        check(pread(fd, h, 16, at) >= 8, "read the file");
        uint64_t size = 0;
        for (int i = 0; i < 4; i++) size = size << 8 | h[i];
        if (size == 1) { size = 0; for (int i = 8; i < 16; i++) size = size << 8 | h[i]; }
        else if (size == 0) size = end - at;
        if (size < 8 || size > end - at) break;    // whatever follows is not mp4
        r.push_back({string(reinterpret_cast<char*>(h) + 4, 4), at, size});
        at += size;
    }
    return r;
}
static size_t firstMedia(const vector<Atom>& a) {
    size_t i = 0;
    while (i < a.size() && !(a[i].type == "mdat" && a[i].size > 16)) i++;
    return i;
}
// A player can start right away when the index comes before the media.
static bool optimized(const vector<Atom>& a) {
    const size_t media = firstMedia(a);
    return std::any_of(a.begin(), a.begin() + media, [](const Atom& x) { return x.type == "moov"; });
}

// mp4v2 always writes a changed index at the end. When it fits in the gap in front, where the old one was, it goes there.
static void indexFirst(const string& path) {
    Descriptor f(path, O_RDWR);
    const vector<Atom> a = atoms(f.fd);
    if (a.empty() || a.back().type != "moov") return;
    const Atom index = a.back();
    uint64_t gap = 0, room = 0, at = 0, size = 0;
    for (size_t i = 0; i < firstMedia(a); i++) {
        if (!a[i].spare()) { size = 0; continue; }
        if (!size) at = a[i].at;
        size += a[i].size;
        if (size > room) { gap = at; room = size; }
    }
    if (index.size != room && index.size + 8 > room) return;
    string bytes(index.size, 0);
    for (uint64_t n = 0; n < index.size;) { const ssize_t k = pread(f.fd, &bytes[n], index.size - n, index.at + n); check(k > 0, "read the index"); n += k; }
    if (const uint64_t rest = room - index.size) {
        if (rest > 0xffffffff) return;
        for (int i = 3; i >= 0; i--) bytes += static_cast<char>(rest >> (8 * i));
        bytes += "free";
    }
    for (uint64_t n = 0; n < bytes.size();) { const ssize_t k = pwrite(f.fd, &bytes[n], bytes.size() - n, gap + n); check(k > 0, "write the index"); n += k; }
    // the index was last, sometimes behind an empty mdat
    const bool hollow = a.size() > 1 && a[a.size() - 2].type == "mdat" && a[a.size() - 2].size <= 16;
    check(!ftruncate(f.fd, hollow ? a[a.size() - 2].at : index.at), "shorten the file");
}

// ---------------------------------------------------------------- changing a file without ever risking it

class Draft {
    const string path, temp;
    const Descriptor original;
    struct stat before;

    void copy() {
        Descriptor to(temp, O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (!ioctl(to.fd, FICLONE, original.fd)) return;     // XFS and Btrfs share the blocks, which takes no time and no space
        for (off_t at = 0; at < before.st_size;) {
            const ssize_t n = sendfile(to.fd, original.fd, &at, 1 << 30);
            if (n <= 0) fail("cannot copy " + path + ": " + (n ? strerror(errno) : "it became shorter"));
        }
    }
    static vector<string> attributes(int fd) {
        const ssize_t size = flistxattr(fd, nullptr, 0);
        string names(std::max<ssize_t>(size, 0), 0);
        if (size > 0) check(flistxattr(fd, &names[0], names.size()) == size, "read the attributes");
        vector<string> r;
        for (size_t p = 0; p < names.size(); p += r.back().size() + 1) r.push_back(names.c_str() + p);
        r.erase(std::remove_if(r.begin(), r.end(), [](const string& n) { return n.compare(0, 5, "user.") && n != "system.posix_acl_access"; }), r.end());
        return r;
    }
    // the same people can read it as before
    void dress(int fd) {
        struct stat now;
        check(!fstat(fd, &now), "look at the new file");
        if ((now.st_uid != before.st_uid || now.st_gid != before.st_gid) && fchown(fd, before.st_uid, before.st_gid))
            fail("cannot give the new file the owner and group of the old one, " + path + " was not changed");
        for (const string& n : attributes(fd)) fremovexattr(fd, n.c_str());      // a folder may hand some out
        check(!fchmod(fd, before.st_mode & 07777), "set the permissions");
        for (const string& n : attributes(original.fd)) {
            string value(std::max<ssize_t>(fgetxattr(original.fd, n.c_str(), nullptr, 0), 0), 0);
            check(fgetxattr(original.fd, n.c_str(), &value[0], value.size()) == static_cast<ssize_t>(value.size()) &&
                  !fsetxattr(fd, n.c_str(), value.data(), value.size(), 0), "copy the permissions");
        }
    }
    static string hidden(const string& path) {
        const size_t slash = path.rfind('/'), name = slash == string::npos ? 0 : slash + 1;
        return path.substr(0, name) + "." + path.substr(name) + ".mp4kit";
    }

public:
    explicit Draft(const string& where) : path(where), temp(hidden(where)), original(where, O_RDONLY) {
        check(!fstat(original.fd, &before), "look at " + path);
        if (flock(original.fd, LOCK_EX | LOCK_NB)) fail(path + " is being changed by somebody else");
        try { copy(); } catch (...) { std::remove(temp.c_str()); throw; }
    }
    ~Draft() { std::remove(temp.c_str()); }     // gone already when all went well
    const string& file() const { return temp; }
    void finish() {
        Descriptor made(temp, O_RDWR);
        dress(made.fd);
        check(!fsync(made.fd), "write everything to the disk");
        struct stat now;
        if (stat(path.c_str(), &now) || now.st_ino != before.st_ino || now.st_size != before.st_size || now.st_mtim.tv_sec != before.st_mtim.tv_sec || now.st_mtim.tv_nsec != before.st_mtim.tv_nsec)
            fail(path + " changed in the meantime, it was left alone");
        if (std::rename(temp.c_str(), path.c_str())) fail("cannot replace " + path + ": " + strerror(errno));
    }
};

// Index first, then the media in the order it is played, and none of the gaps that old edits left behind.
static void optimize(const string& path) {
    const string temp = path + ".optimizing";
    struct stat s;
    check(!stat(path.c_str(), &s), "look at " + path);
    std::atomic<bool> busy(true);
    std::thread progress([&] {
        int shown = -1;
        for (int tick = 1; busy; tick++) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            struct stat now;
            if (tick % 10 || stat(temp.c_str(), &now)) continue;
            const int percent = static_cast<int>(std::min<int64_t>(100, now.st_size * 100 / std::max<int64_t>(s.st_size, 1)));
            if (percent > shown) std::cout << "optimizing: " << (shown = percent) << "%" << std::endl;
        }
    });
    const bool ok = MP4Optimize(path.c_str(), temp.c_str());
    busy = false;
    progress.join();
    try {
        if (!ok) fail("failed to optimize " + path);
        compare(path, temp, true, false);
        if (std::rename(temp.c_str(), path.c_str())) fail("failed to replace " + path);
    } catch (...) { std::remove(temp.c_str()); throw; }
}

// ---------------------------------------------------------------- languages

struct Language { const char* two; const char* three; const char* name; };
static const Language LANGUAGES[] = {
    {"en","eng","English"},{"he","heb","Hebrew"},{"ar","ara","Arabic"},{"fr","fra","French"},{"fr","fre","French"},
    {"es","spa","Spanish"},{"de","deu","German"},{"de","ger","German"},{"it","ita","Italian"},{"pt","por","Portuguese"},
    {"ru","rus","Russian"},{"ja","jpn","Japanese"},{"zh","zho","Chinese"},{"zh","chi","Chinese"},{"ko","kor","Korean"},
    {"nl","nld","Dutch"},{"nl","dut","Dutch"},{"sv","swe","Swedish"},{"no","nor","Norwegian"},{"da","dan","Danish"},
    {"fi","fin","Finnish"},{"pl","pol","Polish"},{"cs","ces","Czech"},{"cs","cze","Czech"},{"hu","hun","Hungarian"},
    {"el","ell","Greek"},{"el","gre","Greek"},{"tr","tur","Turkish"},{"ro","ron","Romanian"},{"ro","rum","Romanian"},
    {"uk","ukr","Ukrainian"},{"hi","hin","Hindi"},{"fa","fas","Persian"},{"yi","yid","Yiddish"},{"th","tha","Thai"},
    {"vi","vie","Vietnamese"},{"is","isl","Icelandic"},{"bg","bul","Bulgarian"},{"hr","hrv","Croatian"},{"sr","srp","Serbian"},
};
static string languageCode(const string& v) {
    string l = lower(v);
    for (const Language& x : LANGUAGES)
        if (l == x.two || l == x.three || l == lower(x.name))
            for (const Language& y : LANGUAGES) if (!strcmp(x.two, y.two)) return y.three;   // fre and fra are both fra in an mp4
    if (l.size() == 3 && std::all_of(l.begin(), l.end(), [](char c) { return c >= 'a' && c <= 'z'; })) return l;
    fail("unknown language " + v);
}
const char* languageThree(const string& v) {
    const string l = lower(v);
    static std::map<string, string> kept;
    try { return (kept[l] = languageCode(l)).c_str(); } catch (const std::exception&) { return "und"; }
}
string languageTwo(const string& three) {
    for (const Language& x : LANGUAGES) if (three == x.three) return x.two;
    return three;
}

string languageKey(const string& v) {
    const string l = lower(v);
    if (l.empty() || l == "und" || l == "unknown") return "und";
    const string three = languageThree(l);
    return three == "und" ? l : languageTwo(three);
}

// ---------------------------------------------------------------- free form atoms

static const char* MEANING = "com.apple.iTunes";

static string readFreeForm(MP4FileHandle h, const char* name) {
    string r;
    MP4ItmfItemList* list = MP4ItmfGetItemsByMeaning(h, MEANING, name);
    if (list) {
        for (uint32_t i = 0; i < list->size; i++)
            for (uint32_t j = 0; j < list->elements[i].dataList.size; j++) {
                const MP4ItmfData& d = list->elements[i].dataList.elements[j];
                r.assign(reinterpret_cast<const char*>(d.value), d.valueSize);
            }
        MP4ItmfItemListFree(list);
    }
    return r;
}
static void writeFreeForm(MP4FileHandle h, const char* name, const string& value) {
    // indexes shift after a removal, so fetch the list again each time
    for (;;) {
        MP4ItmfItemList* list = MP4ItmfGetItemsByMeaning(h, MEANING, name);
        bool more = list && list->size && MP4ItmfRemoveItem(h, &list->elements[0]);
        if (list) MP4ItmfItemListFree(list);
        if (!more) break;
    }
    if (value.empty()) return;
    MP4ItmfItem* item = MP4ItmfItemAlloc("----", 1);
    item->mean = strdup(MEANING);
    item->name = strdup(name);
    MP4ItmfData& d = item->dataList.elements[0];
    d.typeCode = MP4_ITMF_BT_UTF8;
    d.valueSize = static_cast<uint32_t>(value.size());
    d.value = static_cast<uint8_t*>(malloc(value.size()));
    memcpy(d.value, value.data(), value.size());
    bool ok = MP4ItmfAddItem(h, item);
    MP4ItmfItemFree(item);
    check(ok, string("write ") + name);
}

// ---------------------------------------------------------------- iTunMOVI

static string escape(const string& s) {
    string r;
    for (char c : s) switch (c) {
        case '&': r += "&amp;"; break; case '<': r += "&lt;"; break; case '>': r += "&gt;"; break;
        default: r += c;
    }
    return r;
}
static string unescape(string s) {
    static const char* E[][2] = {{"&lt;","<"},{"&gt;",">"},{"&quot;","\""},{"&apos;","'"},{"&amp;","&"}};
    for (auto& e : E)
        for (size_t p = 0; (p = s.find(e[0], p)) != string::npos; p++) s.replace(p, strlen(e[0]), e[1]);
    return s;
}
static const char* MOVI_KEYS[][2] = {   // tubo name, plist key
    {"actors","cast"},{"directors","directors"},{"codirectors","codirectors"},{"producers","producers"},
    {"screenwriters","screenwriters"},{"studio","studio"},
};
typedef std::map<string, vector<string>> People;

static People parseMovi(const string& xml) {
    People r;
    for (auto& k : MOVI_KEYS) {
        string key = string("<key>") + k[1] + "</key>";
        size_t p = xml.find(key);
        if (p == string::npos) continue;
        p += key.size();
        size_t array = xml.find("<array>", p), text = xml.find("<string>", p), end;
        if (array != string::npos && array < text) end = xml.find("</array>", p);
        else end = text == string::npos ? text : xml.find("</string>", text) + 9;
        if (end == string::npos) continue;
        while ((p = xml.find("<string>", p)) != string::npos && p < end) {
            p += 8;
            size_t q = xml.find("</string>", p);
            if (q == string::npos) break;
            r[k[1]].push_back(unescape(xml.substr(p, q - p)));
            p = q;
        }
    }
    return r;
}
static string formatMovi(const People& people) {
    if (people.empty()) return "";
    std::ostringstream o;
    o << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
         "<plist version=\"1.0\">\n<dict>\n";
    for (auto& p : people) {
        o << "\t<key>" << p.first << "</key>\n";
        if (p.first == "studio") { o << "\t<string>" << escape(p.second.at(0)) << "</string>\n"; continue; }
        o << "\t<array>\n";
        for (auto& n : p.second)
            o << "\t\t<dict>\n\t\t\t<key>name</key>\n\t\t\t<string>" << escape(n) << "</string>\n\t\t</dict>\n";
        o << "\t</array>\n";
    }
    o << "</dict>\n</plist>\n";
    return o.str();
}

// ---------------------------------------------------------------- tags

struct TagSet {
    const MP4Tags* t;
    TagSet(MP4FileHandle h) : t(MP4TagsAlloc()) { MP4TagsFetch(t, h); }
    ~TagSet() { MP4TagsFree(t); }
};

// One table for both directions: tubo's name, where mp4v2 keeps the value, and how to change it.
template <typename T> struct Tag { const char* key; const T* MP4Tags::* field; bool (*set)(const MP4Tags*, const T*); };

static const Tag<char> TEXTS[] = {
    {"track name", &MP4Tags::name, MP4TagsSetName}, {"artist name", &MP4Tags::artist, MP4TagsSetArtist},
    {"album artist name", &MP4Tags::albumArtist, MP4TagsSetAlbumArtist}, {"album name", &MP4Tags::album, MP4TagsSetAlbum},
    {"grouping", &MP4Tags::grouping, MP4TagsSetGrouping}, {"composer name", &MP4Tags::composer, MP4TagsSetComposer},
    {"comment", &MP4Tags::comments, MP4TagsSetComments}, {"genre name", &MP4Tags::genre, MP4TagsSetGenre},
    {"release date", &MP4Tags::releaseDate, MP4TagsSetReleaseDate}, {"track subtitle", &MP4Tags::trackSubTitle, MP4TagsSetTrackSubTitle},
    {"song description", &MP4Tags::songDescription, MP4TagsSetSongDescription}, {"art director", &MP4Tags::artDirector, MP4TagsSetArtDirector},
    {"arranger", &MP4Tags::arranger, MP4TagsSetArranger}, {"lyricist", &MP4Tags::lyricist, MP4TagsSetLyricist},
    {"copyright acknowledgement", &MP4Tags::acknowledgement, MP4TagsSetAcknowledgement}, {"conductor", &MP4Tags::conductor, MP4TagsSetConductor},
    {"liner notes", &MP4Tags::linearNotes, MP4TagsSetLinearNotes}, {"record company", &MP4Tags::recordCompany, MP4TagsSetRecordCompany},
    {"original artist", &MP4Tags::originalArtist, MP4TagsSetOriginalArtist}, {"phonogram rights", &MP4Tags::phonogramRights, MP4TagsSetPhonogramRights},
    {"producer", &MP4Tags::producer, MP4TagsSetProducer}, {"performer", &MP4Tags::performer, MP4TagsSetPerformer},
    {"publisher", &MP4Tags::publisher, MP4TagsSetPublisher}, {"sound engineer", &MP4Tags::soundEngineer, MP4TagsSetSoundEngineer},
    {"soloist", &MP4Tags::soloist, MP4TagsSetSoloist}, {"credits", &MP4Tags::credits, MP4TagsSetCredits},
    {"thanks", &MP4Tags::thanks, MP4TagsSetThanks}, {"online extras", &MP4Tags::onlineExtras, MP4TagsSetOnlineExtras},
    {"executive producer", &MP4Tags::executiveProducer, MP4TagsSetExecutiveProducer},
    {"tv show name", &MP4Tags::tvShow, MP4TagsSetTVShow}, {"tv network name", &MP4Tags::tvNetwork, MP4TagsSetTVNetwork},
    {"tv episode production code", &MP4Tags::tvEpisodeID, MP4TagsSetTVEpisodeID}, {"description", &MP4Tags::description, MP4TagsSetDescription},
    {"long description", &MP4Tags::longDescription, MP4TagsSetLongDescription}, {"lyrics", &MP4Tags::lyrics, MP4TagsSetLyrics},
    {"sort name", &MP4Tags::sortName, MP4TagsSetSortName}, {"sort artist", &MP4Tags::sortArtist, MP4TagsSetSortArtist},
    {"sort album artist", &MP4Tags::sortAlbumArtist, MP4TagsSetSortAlbumArtist}, {"sort album", &MP4Tags::sortAlbum, MP4TagsSetSortAlbum},
    {"sort composer", &MP4Tags::sortComposer, MP4TagsSetSortComposer}, {"sort tv show", &MP4Tags::sortTVShow, MP4TagsSetSortTVShow},
    {"copyright", &MP4Tags::copyright, MP4TagsSetCopyright}, {"encoding tool", &MP4Tags::encodingTool, MP4TagsSetEncodingTool},
    {"encoded by", &MP4Tags::encodedBy, MP4TagsSetEncodedBy}, {"purchase date", &MP4Tags::purchaseDate, MP4TagsSetPurchaseDate},
    {"itunes keywords", &MP4Tags::keywords, MP4TagsSetKeywords}, {"itunes category", &MP4Tags::category, MP4TagsSetCategory},
    {"itunes account", &MP4Tags::iTunesAccount, MP4TagsSetITunesAccount}, {"xid", &MP4Tags::xid, MP4TagsSetXID},
};
static const Tag<uint8_t> FLAGS[] = {
    {"compilation", &MP4Tags::compilation, MP4TagsSetCompilation}, {"gapless", &MP4Tags::gapless, MP4TagsSetGapless},
    {"podcast", &MP4Tags::podcast, MP4TagsSetPodcast},
};
static const Tag<uint8_t> BYTES[] = {
    {"hd video", &MP4Tags::hdVideo, MP4TagsSetHDVideo}, {"media kind", &MP4Tags::mediaType, MP4TagsSetMediaType},
    {"content rating", &MP4Tags::contentRating, MP4TagsSetContentRating}, {"itunes account type", &MP4Tags::iTunesAccountType, MP4TagsSetITunesAccountType},
};
static const Tag<uint16_t> SHORTS[] = {
    {"tempo", &MP4Tags::tempo, MP4TagsSetTempo}, {"genre type", &MP4Tags::genreType, MP4TagsSetGenreType},
};
static const Tag<uint32_t> WORDS[] = {
    {"tv season number", &MP4Tags::tvSeason, MP4TagsSetTVSeason}, {"tv episode number", &MP4Tags::tvEpisode, MP4TagsSetTVEpisode},
    {"itunes country id", &MP4Tags::iTunesCountry, MP4TagsSetITunesCountry}, {"itunes content id", &MP4Tags::contentID, MP4TagsSetContentID},
    {"itunes person id", &MP4Tags::artistID, MP4TagsSetArtistID}, {"itunes genre id", &MP4Tags::genreID, MP4TagsSetGenreID},
    {"itunes composer id", &MP4Tags::composerID, MP4TagsSetComposerID},
};
static const Tag<uint64_t> LONGS[] = {{"itunes playlist id", &MP4Tags::playlistID, MP4TagsSetPlaylistID}};

static const char* ADVISORY[] = {"content advisory standard", "content advisory rating", "content advisory score", "content advisory annotation"};

// Part of tubo's dictionary, but either measured from the file or worked out from other entries, so there is nothing to write.
static const std::set<string> MEASURED = {
    "format", "kind", "duration", "bit rate", "file size", "width", "height", "stream type", "cover", "language", "modified date", "profile",
    "volume", "simple name", "track position", "disc position", "itunextc", "itunmovi", "tag date", "imdb movie id", "tmdb movie id",
    "music track number", "music disc number", "optimized", "free space",
};

static vector<string> parseAdvisory(const string& v) {   // mpaa|PG-13|300|for violence
    vector<string> r(4);
    size_t p = 0;
    for (int i = 0; i < 4 && p != string::npos; i++) {
        const size_t q = i < 3 ? v.find('|', p) : string::npos;
        r[i] = trim(v.substr(p, q == string::npos ? q : q - p));
        p = q == string::npos ? q : q + 1;
    }
    return r;
}

static json readTags(MP4FileHandle h) {
    TagSet tags(h);
    const MP4Tags* t = tags.t;
    json r = json::object();
    for (auto& x : TEXTS) if (t->*x.field && *(t->*x.field)) r[x.key] = t->*x.field;
    for (auto& x : FLAGS) if (t->*x.field) r[x.key] = *(t->*x.field) != 0;
    for (auto& x : BYTES) if (t->*x.field) r[x.key] = *(t->*x.field);
    for (auto& x : SHORTS) if (t->*x.field) r[x.key] = *(t->*x.field);
    for (auto& x : WORDS) if (t->*x.field) r[x.key] = *(t->*x.field);
    for (auto& x : LONGS) if (t->*x.field) r[x.key] = *(t->*x.field);
    if (t->track) { r["track number"] = t->track->index; r["track count"] = t->track->total; }
    if (t->disk) { r["disc number"] = t->disk->index; r["disc count"] = t->disk->total; }
    const People people = parseMovi(readFreeForm(h, "iTunMOVI"));
    for (auto& k : MOVI_KEYS) { auto p = people.find(k[1]); if (p != people.end() && !p->second.empty()) r[k[0]] = p->second; }
    const string advisory = readFreeForm(h, "iTunEXTC");
    if (!advisory.empty()) {
        const vector<string> part = parseAdvisory(advisory);
        for (int i = 0; i < 4; i++) {
            if (part[i].empty()) continue;
            if (i == 2 && part[i].size() < 9 && part[i].find_first_not_of("0123456789") == string::npos) r[ADVISORY[i]] = std::stoi(part[i]);
            else r[ADVISORY[i]] = part[i];
        }
    }
    return r;
}

static bool nothing(const json& v) { return v.is_null() || (v.is_string() && v.get<string>().empty()) || (v.is_array() && v.empty()); }

template <typename T> static T whole(const string& key, const json& v) {
    if (!v.is_number_integer() || (!v.is_number_unsigned() && v.get<int64_t>() < 0) || v.get<uint64_t>() > std::numeric_limits<T>::max())
        fail("'" + key + "' needs a whole number up to " + std::to_string(std::numeric_limits<T>::max()) + ", got " + v.dump());
    return v.get<T>();
}
static string words(const string& key, const json& v) {
    if (!v.is_string()) fail("'" + key + "' needs text, got " + v.dump());
    return v.get<string>();
}
template <typename T, size_t N> static bool setNumber(const Tag<T> (&table)[N], const MP4Tags* t, const string& key, const json& v) {
    for (auto& x : table) if (key == x.key) {
        const T n = nothing(v) ? 0 : whole<T>(key, v);
        check(x.set(t, nothing(v) ? nullptr : &n), "set '" + key + "'");
        return true;
    }
    return false;
}

static void setCover(const MP4Tags* t, string image) {
    while (t->artworkCount) check(MP4TagsRemoveArtwork(t, t->artworkCount - 1), "remove the old cover");
    if (image.empty()) return;
    MP4TagArtwork a;
    a.data = &image[0];
    a.size = static_cast<uint32_t>(image.size());
    if (image.compare(0, 3, "\xff\xd8\xff") == 0) a.type = MP4_ART_JPEG;
    else if (image.compare(0, 4, "\x89PNG") == 0) a.type = MP4_ART_PNG;
    else fail("a cover has to be a JPEG or PNG image");
    check(MP4TagsAddArtwork(t, &a), "add the cover");
}

// Entries that are not mentioned stay as they are, null removes one. Nothing is stored unless all of them are good.
static void writeTags(File& f, const json& meta, const string* cover) {
    TagSet tags(f.h);
    const MP4Tags* t = tags.t;
    People people = parseMovi(readFreeForm(f.h, "iTunMOVI"));
    vector<string> advisory = parseAdvisory(readFreeForm(f.h, "iTunEXTC"));
    MP4TagTrack track = t->track ? *t->track : MP4TagTrack{0, 0};
    MP4TagDisk disc = t->disk ? *t->disk : MP4TagDisk{0, 0};
    bool peopleChanged = false, advisoryChanged = false, trackChanged = false, discChanged = false;

    if (meta.contains("genre name") && !meta.contains("genre type")) MP4TagsSetGenreType(t, nullptr);   // a numeric genre would shadow the text
    for (auto& item : meta.items()) {
        const string key = item.key();
        const json& v = item.value();
        const bool clear = nothing(v);
        bool done = false;
        for (auto& x : TEXTS) if (key == x.key) {
            const string text = clear ? "" : words(key, v);
            check(x.set(t, clear ? nullptr : text.c_str()), "set '" + key + "'");
            done = true;
        }
        for (auto& x : FLAGS) if (key == x.key) {
            if (!clear && !v.is_boolean()) fail("'" + key + "' needs true or false, got " + v.dump());
            const uint8_t n = clear ? 0 : v.get<bool>();
            check(x.set(t, clear ? nullptr : &n), "set '" + key + "'");
            done = true;
        }
        for (auto& k : MOVI_KEYS) if (key == k[0]) {
            people.erase(k[1]);
            if (!clear) {
                if (!v.is_array()) fail("'" + key + "' needs a list of names, got " + v.dump());
                for (auto& name : v) people[k[1]].push_back(words(key, name));
            }
            done = peopleChanged = true;
        }
        for (int i = 0; i < 4; i++) if (key == ADVISORY[i]) {
            advisory[i] = clear ? "" : v.is_number_integer() ? v.dump() : words(key, v);
            if (advisory[i].find('|') != string::npos) fail("'" + key + "' cannot hold a |");
            done = advisoryChanged = true;
        }
        const uint16_t n = key.compare(0, 6, "track ") && key.compare(0, 5, "disc ") ? 0 : clear || !v.is_number() ? 0 : whole<uint16_t>(key, v);
        if (key == "track number" || key == "track count") {
            if (!clear && !v.is_number()) fail("'" + key + "' needs a number, got " + v.dump());
            (key == "track number" ? track.index : track.total) = n; done = trackChanged = true;
        }
        if (key == "disc number" || key == "disc count") {
            if (!clear && !v.is_number()) fail("'" + key + "' needs a number, got " + v.dump());
            (key == "disc number" ? disc.index : disc.total) = n; done = discChanged = true;
        }
        done = done || setNumber(BYTES, t, key, v) || setNumber(SHORTS, t, key, v) || setNumber(WORDS, t, key, v) || setNumber(LONGS, t, key, v);
        if (!done && !MEASURED.count(key)) fail("there is no tag called '" + key + "'");
    }
    if (trackChanged) check(MP4TagsSetTrack(t, track.index || track.total ? &track : nullptr), "set the track number");
    if (discChanged) check(MP4TagsSetDisk(t, disc.index || disc.total ? &disc : nullptr), "set the disc number");
    string rating;
    if (advisoryChanged && (!advisory[0].empty() || !advisory[1].empty())) {
        if (advisory[0].empty() || advisory[1].empty()) fail("a content advisory needs both a standard and a rating");
        rating = advisory[0] + "|" + advisory[1] + "|" + (advisory[2].empty() ? "0" : advisory[2]) + "|" + advisory[3];
    }
    if (cover) setCover(t, *cover);
    check(MP4TagsStore(t, f.h), "store the tags");
    if (peopleChanged) writeFreeForm(f.h, "iTunMOVI", formatMovi(people));
    if (advisoryChanged) writeFreeForm(f.h, "iTunEXTC", rating);
}

// ---------------------------------------------------------------- tracks

static bool isSubtitle(MP4FileHandle h, MP4TrackId id) {
    const char* type = MP4GetTrackType(h, id);
    return type && (!strcmp(type, MP4_SUBTITLE_TRACK_TYPE) || !strcmp(type, "text") || !strcmp(type, "subp"));
}
static bool isChapterTrack(MP4FileHandle h, MP4TrackId id) {
    for (uint32_t i = 0; i < MP4GetNumberOfTracks(h); i++) {
        MP4TrackId other = MP4FindTrackId(h, i);
        if (MP4HaveTrackAtom(h, other, "tref.chap")) {
            uint64_t ref = 0;
            if (MP4GetTrackIntegerProperty(h, other, "tref.chap.entries.trackId", &ref) && ref == id) return true;
        }
    }
    return false;
}
static vector<MP4TrackId> subtitles(MP4FileHandle h) {
    vector<MP4TrackId> r;
    for (uint32_t i = 0; i < MP4GetNumberOfTracks(h); i++) {
        MP4TrackId id = MP4FindTrackId(h, i);
        if (isSubtitle(h, id) && !isChapterTrack(h, id)) r.push_back(id);
    }
    return r;
}

static uint64_t parseTime(const string& s) {
    unsigned h, m, sec, ms = 0;
    if (sscanf(s.c_str(), "%u:%u:%u%*[,.]%u", &h, &m, &sec, &ms) < 3) fail("bad timecode '" + s + "'");
    return ((h * 60ull + m) * 60 + sec) * 1000 + ms;
}

// tx3g character offsets are counted in UTF-16 units, as Subler counts them
static size_t units(const string& s) {
    size_t n = 0;
    for (unsigned char c : s) { if ((c & 0xC0) != 0x80) n++; if (c >= 0xF0) n++; }
    return n;
}
// keep <b> <i> <u>, drop any other tag and {\an8} style ASS overrides
static void parseMarkup(const string& raw, Cue& cue) {
    int open[3] = {-1, -1, -1};
    auto close = [&](int i) {
        size_t end = units(cue.text);
        if (open[i] >= 0 && end > static_cast<size_t>(open[i]))
            cue.styles.push_back({static_cast<uint16_t>(open[i]), static_cast<uint16_t>(end), static_cast<uint8_t>(1 << i)});
        open[i] = -1;
    };
    for (size_t p = 0; p < raw.size(); p++) {
        if (raw[p] == '{' && p + 1 < raw.size() && raw[p + 1] == '\\') {
            size_t q = raw.find('}', p);
            if (q != string::npos) { p = q; continue; }
        }
        if (raw[p] == '<' && p + 1 < raw.size() && (raw[p + 1] == '/' || isalpha(static_cast<unsigned char>(raw[p + 1])))) {
            size_t q = raw.find('>', p);
            if (q != string::npos) {
                string tag = lower(raw.substr(p + 1, q - p - 1));
                for (int i = 0; i < 3; i++) {
                    if (tag == string(1, "biu"[i])) { if (open[i] < 0) open[i] = static_cast<int>(units(cue.text)); }
                    else if (tag == string("/") + "biu"[i]) close(i);
                }
                p = q; continue;
            }
        }
        cue.text += raw[p];
    }
    for (int i = 0; i < 3; i++) close(i);
}

// Only the words: no italics, no colours, no positions, no stray spaces. Every track then looks the same.
static void plain(vector<Cue>& cues) {
    for (Cue& c : cues) {
        std::istringstream in(c.text);
        string line, text;
        while (std::getline(in, line)) {
            string tidy;
            for (char x : trim(line)) if (x != ' ' && x != '\t') tidy += x; else if (tidy.back() != ' ') tidy += ' ';
            if (!tidy.empty()) text += (text.empty() ? "" : "\n") + tidy;
        }
        c.text = text;
        c.styles.clear();
    }
}
// in order, never overlapping, never empty
static void tidyCues(vector<Cue>& cues) {
    cues.erase(std::remove_if(cues.begin(), cues.end(), [](const Cue& c) { return trim(c.text).empty(); }), cues.end());
    std::stable_sort(cues.begin(), cues.end(), [](const Cue& a, const Cue& b) { return a.begin < b.begin; });
    for (size_t i = 0; i + 1 < cues.size(); i++) cues[i].end = std::min(cues[i].end, cues[i + 1].begin);
    cues.erase(std::remove_if(cues.begin(), cues.end(), [](const Cue& c) { return c.end <= c.begin; }), cues.end());
}

static vector<Cue> loadSrt(const string& path) {
    string all = slurp(path);
    if (all.compare(0, 3, "\xEF\xBB\xBF") == 0) all.erase(0, 3);
    vector<string> lines; string line; std::istringstream in(all);
    while (std::getline(in, line)) { if (!line.empty() && line.back() == '\r') line.pop_back(); lines.push_back(line); }

    vector<Cue> cues;
    for (size_t i = 0; i < lines.size(); i++) {
        size_t arrow = lines[i].find("-->");
        if (arrow == string::npos) continue;
        Cue c;
        c.begin = parseTime(trim(lines[i].substr(0, arrow)));
        c.end = parseTime(trim(lines[i].substr(arrow + 3)));
        string raw;
        for (i++; i < lines.size() && !trim(lines[i]).empty(); i++) raw += (raw.empty() ? "" : "\n") + lines[i];
        parseMarkup(raw, c);
        cues.push_back(c);
    }
    tidyCues(cues);
    if (cues.empty()) fail("no subtitles found in " + path);
    return cues;
}

static vector<uint8_t> encodeCue(const Cue& c, uint8_t fontSize) {
    vector<uint8_t> b;
    auto put16 = [&](size_t v) { b.push_back((v >> 8) & 0xff); b.push_back(v & 0xff); };
    if (c.text.size() > 0xffff) fail("subtitle is too long");
    put16(c.text.size());
    b.insert(b.end(), c.text.begin(), c.text.end());
    if (!c.styles.empty()) {
        vector<Style> flat;     // records may not overlap, so split on every boundary
        vector<uint16_t> edge;
        for (auto& s : c.styles) { edge.push_back(s.start); edge.push_back(s.end); }
        std::sort(edge.begin(), edge.end());
        edge.erase(std::unique(edge.begin(), edge.end()), edge.end());
        for (size_t i = 0; i + 1 < edge.size(); i++) {
            uint8_t face = 0;
            for (auto& s : c.styles) if (s.start <= edge[i] && s.end >= edge[i + 1]) face |= s.face;
            if (face) flat.push_back({edge[i], edge[i + 1], face});
        }
        size_t size = 10 + flat.size() * 12;
        put16(size >> 16); put16(size & 0xffff);
        for (char x : string("styl")) b.push_back(x);
        put16(flat.size());
        for (auto& s : flat) {
            put16(s.start); put16(s.end); put16(1);
            b.push_back(s.face); b.push_back(fontSize);
            for (int i = 0; i < 4; i++) b.push_back(0xff);
        }
    }
    return b;
}

static void addSubtitles(File& f, const vector<Cue>& cues, const string& language, const string& name, bool forced) {
    MP4TrackId video = MP4FindTrackId(f.h, 0, MP4_VIDEO_TRACK_TYPE);
    if (video == MP4_INVALID_TRACK_ID) fail("the file has no video track");
    // the presentation size, which differs from the coded size on anamorphic video
    float vw = 0, vh = 0;
    MP4GetTrackFloatProperty(f.h, video, "tkhd.width", &vw);
    MP4GetTrackFloatProperty(f.h, video, "tkhd.height", &vh);
    uint16_t w = static_cast<uint16_t>(vw), hgt = static_cast<uint16_t>(vh);
    if (!w || !hgt) { w = MP4GetTrackVideoWidth(f.h, video); hgt = MP4GetTrackVideoHeight(f.h, video); }
    uint16_t box = static_cast<uint16_t>(hgt * 0.15);
    const bool first = subtitles(f.h).empty();

    MP4TrackId id = MP4AddSubtitleTrack(f.h, 1000, w, box);
    if (id == MP4_INVALID_TRACK_ID) fail("failed to add a subtitle track");
    const uint8_t fontSize = static_cast<uint8_t>(std::min(255.0, hgt * 0.05));
    const string tx3g = "mdia.minf.stbl.stsd.tx3g.";
    auto set = [&](const string& p, int64_t v) { check(MP4SetTrackIntegerProperty(f.h, id, p.c_str(), v), "set " + p); };
    set("tkhd.layer", -1);
    set("tkhd.alternate_group", 2);
    set("tkhd.flags", first ? 3 : 2);   // only the first subtitle track starts enabled
    set(tx3g + "horizontalJustification", 1);
    set(tx3g + "verticalJustification", -1);
    for (const char* c : {"Red", "Green", "Blue", "Alpha"}) {
        set(tx3g + "bgColor" + c, 0);
        set(tx3g + "fontColor" + c, 255);
    }
    set(tx3g + "fontSize", fontSize);
    set(tx3g + "defTextBoxBottom", box);
    set(tx3g + "defTextBoxRight", w);
    if (forced) set(tx3g + "displayFlags", 0x80000000);

    // place the text box at the bottom of the picture
    uint8_t* matrix = NULL; uint32_t size = 0;
    if (MP4GetTrackBytesProperty(f.h, id, "tkhd.matrix", &matrix, &size) && size == 36) {
        uint32_t y = static_cast<uint32_t>(hgt - box) << 16;
        for (int i = 0; i < 4; i++) matrix[28 + i] = (y >> (24 - 8 * i)) & 0xff;
        MP4SetTrackBytesProperty(f.h, id, "tkhd.matrix", matrix, size);
    }
    MP4Free(matrix);
    const string code = languageCode(language);
    check(MP4SetTrackLanguage(f.h, id, code.c_str()), "set the language");
    MP4SetTrackExtendedLanguage(f.h, id, languageTwo(code).c_str());

    if (!name.empty()) MP4SetTrackName(f.h, id, name.c_str());

    // samples are contiguous, silence is an empty sample
    const uint8_t blank[2] = {0, 0};
    uint64_t clock = 0;
    for (const Cue& c : cues) {
        if (c.begin > clock) check(MP4WriteSample(f.h, id, blank, 2, c.begin - clock), "write subtitles");
        vector<uint8_t> b = encodeCue(c, fontSize);
        check(MP4WriteSample(f.h, id, b.data(), static_cast<uint32_t>(b.size()), c.end - c.begin), "write subtitles");
        clock = c.end;
    }
    check(MP4WriteSample(f.h, id, blank, 2, 10), "write subtitles");
}

// ---------------------------------------------------------------- chapters

static void setChapters(File& f, const Marks& marks) {
    MP4DeleteChapters(f.h, MP4ChapterTypeAny);
    if (marks.empty()) return;
    uint64_t total = MP4ConvertFromMovieDuration(f.h, MP4GetDuration(f.h), MP4_MSECS_TIME_SCALE);
    vector<MP4Chapter_t> chapters;
    for (size_t i = 0; i < marks.size(); i++) {
        uint64_t end = i + 1 < marks.size() ? marks[i + 1].first : total;
        if (end <= marks[i].first) continue;
        MP4Chapter_t c;
        memset(&c, 0, sizeof(c));
        c.duration = end - marks[i].first;
        string title = marks[i].second.empty() ? "Chapter " + std::to_string(i + 1) : marks[i].second;
        size_t n = std::min(title.size(), sizeof(c.title) - 1);
        while (n < title.size() && n && (static_cast<unsigned char>(title[n]) & 0xC0) == 0x80) n--;
        memcpy(c.title, title.data(), n);
        chapters.push_back(c);
    }
    if (chapters.empty()) fail("no chapter falls inside the movie");
    check(MP4SetChapters(f.h, chapters.data(), static_cast<uint32_t>(chapters.size()), MP4ChapterTypeAny) != MP4ChapterTypeNone,
          "write chapters");
    // players look for chapters in a language they know
    char language[4] = "und";
    const MP4TrackId sound = MP4FindTrackId(f.h, 0, MP4_AUDIO_TRACK_TYPE);
    if (sound != MP4_INVALID_TRACK_ID) MP4GetTrackLanguage(f.h, sound, language);
    const string three = !strcmp(language, "und") ? "eng" : language;
    for (uint32_t i = 0; i < MP4GetNumberOfTracks(f.h); i++) {
        const MP4TrackId id = MP4FindTrackId(f.h, i);
        if (!isChapterTrack(f.h, id)) continue;
        MP4SetTrackLanguage(f.h, id, three.c_str());
        MP4SetTrackExtendedLanguage(f.h, id, languageTwo(three).c_str());
    }
}

// ---------------------------------------------------------------- reading

static bool isMp4(const string& path) {
    char head[8] = {0};
    std::ifstream in(path, std::ios::binary);
    if (!in) fail("cannot read " + path);
    in.read(head, 8);
    return in && !memcmp(head + 4, "ftyp", 4);
}

static json readDocument(const string& path) {
    json r = probe(path);
    if (isMp4(path)) {
        File f(path, false);
        r["meta"].update(readTags(f.h));
        const Descriptor d(path, O_RDONLY);
        const vector<Atom> a = atoms(d.fd);
        uint64_t spare = 0;
        for (const Atom& x : a) if (x.spare()) spare += x.size;
        r["meta"]["optimized"] = optimized(a);
        r["meta"]["free space"] = spare;
        for (auto& s : r["stream"]) {   // FFmpeg does not look at this flag
            uint64_t flags = 0;
            if (s["kind"] == "tx3g" && MP4GetTrackIntegerProperty(f.h, s["track id"].get<uint32_t>(), "mdia.minf.stbl.stsd.tx3g.displayFlags", &flags))
                s["forced"] = (flags & 0x80000000) != 0;
        }
    }
    return r;
}

// ---------------------------------------------------------------- writing

struct Caption { vector<Cue> cues; string language, name; bool forced, formatted; int order; };   // order: where it is in the source, or -1

static bool yes(const json& entry, const char* key, bool otherwise) {
    if (!entry.contains(key)) return otherwise;
    if (!entry[key].is_boolean()) fail(string("'") + key + "' needs true or false, got " + entry[key].dump());
    return entry[key].get<bool>();
}
static Marks marksOf(const json& entry) {
    Marks r;
    if (!entry.contains("chapter") || !entry["chapter"].is_array()) fail("a menu needs a list called 'chapter'");
    for (auto& c : entry["chapter"]) {
        if (!c.is_object() || !c.contains("time")) fail("a chapter needs a 'time' in milliseconds");
        r.push_back({whole<uint64_t>("time", c["time"]), c.contains("name") && !nothing(c["name"]) ? words("name", c["name"]) : ""});
    }
    if (!std::is_sorted(r.begin(), r.end(), [](auto& a, auto& b) { return a.first < b.first; })) fail("the chapters are out of order");
    return r;
}

static void writeDocument(const string& path, const json& d) {
    static const std::set<string> KNOWN = {"source", "meta", "stream", "optimize"};
    if (!d.is_object()) fail("the document has to be a JSON object");
    for (auto& item : d.items()) if (!KNOWN.count(item.key())) fail("the document has an unknown entry '" + item.key() + "'");
    // what a new file is not told, it takes from its source
    const string source = d.contains("source") ? words("source", d["source"]) : "";
    const json from = source.empty() ? json::object() : readDocument(source);
    const json meta = d.contains("meta") ? d["meta"] : from.value("meta", json::object());
    const json streams = d.contains("stream") ? d["stream"] : from.value("stream", json::array());
    if (!meta.is_object()) fail("'meta' has to be an object");
    if (!streams.is_array()) fail("'stream' has to be a list");

    // understand everything before the file is touched
    vector<Caption> captions;
    vector<MP4TrackId> dropped;
    std::set<int> without, wanted;
    string cover;
    Marks marks;
    bool chapters = false, covered = false, film = false;
    for (auto& s : from.value("stream", json::array())) film = film || s["stream kind"] == "video";
    const bool moving = film;   // captions need a picture
    for (auto& s : streams) {
        if (!s.is_object() || !s.contains("stream kind")) fail("every stream needs a 'stream kind'");
        const string kind = words("stream kind", s["stream kind"]), file = s.contains("path") ? words("path", s["path"]) : "";
        const bool enabled = yes(s, "enabled", true);
        int order = -1;
        if (!source.empty() && file.empty() && kind != "menu") {   // one of the source's own
            if (!s.contains("stream order")) fail("a stream needs a 'path', or the 'stream order' it has in the source");
            order = whole<uint16_t>("stream order", s["stream order"]);
            bool there = false;
            for (auto& x : from["stream"]) there = there || (x["stream kind"] == kind && x.value("stream order", -1) == order);
            if (!there) fail("the source has no " + kind + " with stream order " + std::to_string(order));
        }
        if (kind == "menu") { marks = enabled ? marksOf(s) : Marks(); chapters = true; }
        else if (kind == "image") {
            if (!enabled) { if (source.empty()) covered = true; }
            else if (!file.empty()) { cover = slurp(file); covered = true; }
            else if (order >= 0 && !covered && (s.value("kind", "") == "jpg" || s.value("kind", "") == "png")) { cover = picture(source, order); covered = true; }
        } else if (kind == "caption") {
            const string language = s.contains("language") ? words("language", s["language"]) : "und";
            if (lower(language) != "und") languageCode(language);
            const string name = s.contains("stream name") ? words("stream name", s["stream name"]) : "";
            if (!file.empty()) {
                captions.push_back({loadSrt(file), language, name, yes(s, "forced", false), yes(s, "formatted", false), -1});
            }
            else if (order >= 0) {
                static const std::set<string> TEXT = {"tx3g", "srt", "ass", "vtt", "txt"};
                string codec;
                for (auto& x : from["stream"]) if (x.value("stream order", -1) == order) codec = x["kind"].get<string>();
                if (enabled && moving && TEXT.count(codec)) { captions.push_back({{}, language, name, yes(s, "forced", false), yes(s, "formatted", false), order}); wanted.insert(order); }
                else if (enabled) std::cout << "caption: " << language << " " << codec << ", left out, " << (moving ? "it is a picture" : "there is no video to show it on") << "\n";
            }
            else if (!s.contains("track id")) fail("a new caption needs a 'path', an existing one its 'track id'");
            else if (!enabled) dropped.push_back(whole<uint32_t>("track id", s["track id"]));
        } else if (kind == "video" || kind == "audio") {
            if (!file.empty() || (!enabled && source.empty())) fail("mp4kit does not add " + kind + " from another file, or remove it without a 'source'");
            if (!enabled) without.insert(order);
        } else fail("there is no stream kind called '" + kind + "'");
    }

    if (!source.empty() && std::ifstream(path)) fail(path + " already exists");
    if (source.empty() && !isMp4(path)) fail(path + " is not an mp4 file");
    const auto ready = [](const string& p) { const Descriptor f(p, O_RDONLY); return optimized(atoms(f.fd)); };
    const bool before = source.empty() && ready(path);
    std::unique_ptr<Draft> draft(source.empty() ? new Draft(path) : nullptr);
    const string target = draft ? draft->file() : path;
    try {
        if (!source.empty()) {
            Muxed found = mux(source, path, without, wanted);
            if (!chapters) { marks = found.marks; chapters = !marks.empty(); }
            for (Caption& c : captions) {
                if (c.order < 0) continue;
                for (Cue& cue : found.captions[c.order]) {
                    Cue clean{cue.begin, cue.end, cue.text, cue.styles};
                    if (isMp4(source)) c.cues.push_back(clean);
                    else { clean.text.clear(); parseMarkup(cue.text, clean); c.cues.push_back(clean); }
                }
                tidyCues(c.cues);
            }
        } else if (chapters) {   // what was read and did not change stays exactly as it is
            Marks now;
            const json before = probe(path);
            for (auto& s : before["stream"]) if (s["stream kind"] == "menu") now = marksOf(s);
            chapters = now != marks;
        }
        for (Caption& c : captions) if (!c.formatted) { plain(c.cues); tidyCues(c.cues); }
        captions.erase(std::remove_if(captions.begin(), captions.end(), [](const Caption& c) { return c.cues.empty(); }), captions.end());
        {
            File f(target, true);
            const vector<MP4TrackId> existing = subtitles(f.h);
            for (MP4TrackId id : dropped)
                if (std::find(existing.begin(), existing.end(), id) == existing.end()) fail("there is no caption with track id " + std::to_string(id));
            if (!meta.empty() || covered) writeTags(f, meta, covered ? &cover : nullptr);
            for (MP4TrackId id : dropped) check(MP4DeleteTrack(f.h, id), "remove a caption");
            for (const Caption& c : captions) addSubtitles(f, c.cues, c.language, c.name, c.forced);
            if (chapters) setChapters(f, marks);
        }
        if (draft) {
            indexFirst(target);
            compare(path, target, false, true);
        }
        // a new file is always optimized, and one that was stays so
        if (yes(d, "optimize", !source.empty() || (before && !ready(target)))) optimize(target);
        if (draft) draft->finish();
    } catch (...) {
        if (!source.empty()) std::remove(path.c_str());   // half a new file is of no use
        throw;
    }
}

static void optimizeFile(const string& path) {
    if (!isMp4(path)) fail(path + " is not an mp4 file");
    Draft draft(path);
    optimize(draft.file());
    draft.finish();
}

// ---------------------------------------------------------------- command line

static const char* USAGE =
"usage: mp4kit read FILE             describe any media file as JSON\n"
"       mp4kit write FILE [DOCUMENT]  create or change an mp4, the document comes from a file or standard input\n"
"       mp4kit optimize FILE          put the index first and the media in playing order, and drop what old edits left behind\n"
"\n"
"Both use the names of tubo's ns/medium/resource namespaces:\n"
"  {\"source\": \"in.mkv\",\n"
"   \"meta\": {\"media kind\": 9, \"track name\": \"Sintel\", \"actors\": [\"Halina Reijn\"]},\n"
"   \"stream\": [{\"stream kind\": \"image\", \"path\": \"poster.jpg\"},\n"
"              {\"stream kind\": \"caption\", \"path\": \"he.srt\", \"language\": \"he\", \"forced\": false},\n"
"              {\"stream kind\": \"menu\", \"chapter\": [{\"time\": 0, \"name\": \"Opening\"}]}],\n"
"   \"optimize\": true}\n"
"With a source, Matroska, mp4 or another container, the file is created and never replaces another. Without \"meta\" or\n"
"\"stream\" those come from the source. Without a source the file itself is changed: what the document leaves out stays, null removes a tag, \"enabled\": false removes a caption, the cover or the chapters.\n"
"A changed file is made next to the old one and compared with it, and only then takes its place.\n"
"Captions lose their formatting and all get the same look, \"formatted\": true keeps bold, italic and underline.\n";

int main(int argc, char** argv) {
    try {
        MP4LogSetLevel(MP4_LOG_ERROR);
        const string what = argc > 1 ? argv[1] : "";
        if (what == "help" || what == "-h" || what == "--help") { std::cout << USAGE; return 0; }
        if (what == "read" && argc == 3) {
            std::cout << readDocument(argv[2]).dump(4, ' ', false, json::error_handler_t::replace) << "\n";
            return 0;
        }
        if (what == "optimize" && argc == 3) {
            optimizeFile(argv[2]);
            return 0;
        }
        if (what == "write" && (argc == 3 || argc == 4)) {
            string text;
            if (argc == 4 && string(argv[3]) != "-") text = slurp(argv[3]);
            else { std::ostringstream o; o << std::cin.rdbuf(); text = o.str(); }
            writeDocument(argv[2], json::parse(text));
            return 0;
        }
        std::cerr << USAGE;
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "mp4kit: " << e.what() << "\n";
        return 1;
    }
}
