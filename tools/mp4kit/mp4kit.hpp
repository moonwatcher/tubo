#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

[[noreturn]] void fail(const std::string& m);
const char* languageThree(const std::string& v);   // ISO 639-2, "und" when it is not known
std::string languageTwo(const std::string& three); // BCP 47 for the extended language atom
std::string languageKey(const std::string& v);     // tubo's key: two letters when there are two, "und" when it is not known

typedef std::vector<std::pair<uint64_t, std::string>> Marks;   // milliseconds, title

struct Style { uint16_t start, end; uint8_t face; };   // in UTF-16 units: 1 bold, 2 italic, 4 underlined
struct Cue { uint64_t begin, end; std::string text; std::vector<Style> styles; };

struct Muxed {
    Marks marks;
    std::map<int, std::vector<Cue>> captions;   // by stream order. The text still has its markup, except from an mp4.
};
// Creates dest from the video and audio of source, without encoding the video.
// Streams in `without` are left out, the text streams in `captions` are returned.
Muxed mux(const std::string& source, const std::string& dest, const std::set<int>& without, const std::set<int>& captions);

// The bytes of a cover
std::string picture(const std::string& path, int order);

// {"meta": {...}, "stream": [...]} for any file FFmpeg can read. The tags of an mp4 are added by its caller.
nlohmann::json probe(const std::string& path);

// Fails unless both mp4 files hold exactly the same samples: of every track, or only of the picture and the sound.
// With `moved` only the ones that are in another place are read, the others cannot have changed.
void compare(const std::string& before, const std::string& after, bool everything, bool moved);
