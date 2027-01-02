// mp4kit reads and writes mp4 files for Apple devices, as the JSON dictionaries tubo works with.
//
// Where to find things, from the outside in:
//   main                    the command line
//   document                understands a JSON document, and carries it out
//   describe                what is in a media file, as JSON
//   repackage               makes an mp4 file from another kind of file. For each kind of track:
//     output_track            what all of them share
//     video_track             the picture, with hevc_header
//     copied_audio_track      sound that can stay as it is, with dolby_header
//     converted_audio_track   sound that has to be encoded again
//     source_captions         subtitles
//   tags, itunes_items      the tags and the cover
//   subtitles               reads and cleans up subtitles
//   subtitle_track          writes them
//   chapters                writes chapters
//   safe_edit               changes a copy, and lets that take the place of the file
//   compare                 checks that the media is still the same
//   file_layout             where the index is in a file
//   mp4file, ffmpeg, open_file, language, values, common      small things the others need
//
// The names of the tags, the layout of the two iTunes items, the set up of the subtitle tracks and
// the choice of audio tracks follow Subler and MP42Foundation, Copyright Damiano Galassi,
// https://github.com/SublerApp
// Licensed under the GNU General Public License version 2, see COPYING in this directory.

#include "common.hpp"
#include "document.hpp"

#include <mp4v2/mp4v2.h>

#include <iostream>
#include <sstream>

using nlohmann::json;
using std::string;

static const char* USAGE = R"(usage:
  mp4kit read FILE              describe any media file as JSON
  mp4kit write FILE [DOCUMENT]  create or change an mp4 file, to match a JSON document
                                that comes from a file or from standard input
  mp4kit optimize FILE          put the index first and the media in playing order,
                                and drop what old edits left behind, unless it is in order

A document has the names of tubo's ns/medium/resource namespaces, like what "read" prints:
  {
    "source": "in.mkv",
    "meta": {"media kind": 9, "track name": "Sintel", "actors": ["Halina Reijn"]},
    "stream": [
      {"stream kind": "image", "path": "poster.jpg"},
      {"stream kind": "caption", "path": "he.srt", "language": "he", "forced": false},
      {"stream kind": "menu", "chapter": [{"time": 0, "name": "Opening"}]}
    ],
    "optimize": true
  }

With a "source", which is Matroska, mp4 or another container, FILE is created. It never replaces
a file that exists. When "meta" or "stream" are left out, they come from the source.
Its audio tracks are in the order of the document. One can come from a file of its own:
  {"stream kind": "audio", "path": "en.ac3", "language": "en", "delay": 40}
where "delay" is how many milliseconds after the picture it starts.

Without a "source", FILE itself is changed. What the document leaves out stays as it is, null
removes a tag, and "enabled": false removes a caption, the cover or the chapters. The change is
made to a copy, which is compared with the file and only then takes its place. A file that has
all of it already is not touched. "optimize" does not touch a file that is in order already.

Captions lose their formatting, so that all of them look the same. "formatted": true keeps bold,
italic and underline.
)";

static string readStandardInput() {
    std::ostringstream text;
    text << std::cin.rdbuf();
    return text.str();
}

static void printDescription(const string& path) {
    const int indent = 4;
    const bool escapeUnicode = false;
    // Old tags are not always proper UTF-8. What cannot be read is replaced, and does not stop it.
    std::cout << describeFile(path).dump(indent, ' ', escapeUnicode, json::error_handler_t::replace)
              << "\n";
}

static int run(int argumentCount, char** arguments) {
    const string command = argumentCount > 1 ? arguments[1] : "";
    const string path = argumentCount > 2 ? arguments[2] : "";
    if (command == "help" || command == "-h" || command == "--help") {
        std::cout << USAGE;
    } else if (command == "read" && argumentCount == 3) {
        printDescription(path);
    } else if (command == "optimize" && argumentCount == 3) {
        optimizeFile(path);
    } else if (command == "write" && (argumentCount == 3 || argumentCount == 4)) {
        const string documentPath = argumentCount == 4 ? arguments[3] : "-";
        const string text = documentPath == "-" ? readStandardInput() : readWholeFile(documentPath);
        writeDocument(path, json::parse(text));
    } else {
        std::cerr << USAGE;
        return 2;
    }
    return 0;
}

int main(int argumentCount, char** arguments) {
    MP4LogSetLevel(MP4_LOG_ERROR);
    try {
        return run(argumentCount, arguments);
    } catch (const std::exception& error) {
        std::cerr << "mp4kit: " << error.what() << "\n";
        return 1;
    }
}
