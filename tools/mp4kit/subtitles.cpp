// The treatment of markup follows Subler and MP42Foundation, see main.cpp.

#include "subtitles.hpp"

#include "common.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <sstream>

using std::string;
using std::vector;

namespace {

// "01:02:03,456", or with a point
uint64_t parseTime(const string& text) {
    unsigned hours = 0;
    unsigned minutes = 0;
    unsigned seconds = 0;
    unsigned milliseconds = 0;
    const int found = sscanf(text.c_str(), "%u:%u:%u%*[,.]%u", &hours, &minutes, &seconds, &milliseconds);
    if (found < 3) {
        fail("bad timecode '" + text + "'");
    }
    return ((hours * 60ull + minutes) * 60 + seconds) * 1000 + milliseconds;
}

vector<string> readLines(const string& path) {
    string content = readWholeFile(path);
    const string byteOrderMark = "\xEF\xBB\xBF";
    if (content.compare(0, byteOrderMark.size(), byteOrderMark) == 0) {
        content.erase(0, byteOrderMark.size());
    }
    vector<string> lines;
    string line;
    std::istringstream stream(content);
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }
    return lines;
}

// The length of UTF-8 text once it is UTF-16, which is what a tx3g track counts in.
size_t utf16Length(const string& text) {
    size_t length = 0;
    for (unsigned char byte : text) {
        const bool startsLetter = (byte & 0xC0) != 0x80;
        const bool needsTwoUnits = byte >= 0xF0;
        length += startsLetter + needsTwoUnits;
    }
    return length;
}

// Copies text into a cue letter by letter, and keeps track of the tags that are open.
class MarkupParser {
public:
    explicit MarkupParser(const string& markup) : markup(markup) {}

    void parse(Cue& cue) {
        size_t at = 0;
        while (at < markup.size()) {
            const size_t next = skipOverride(at);
            if (next != at) {
                at = next;
                continue;
            }
            const size_t afterTag = readTag(at, cue);
            if (afterTag != at) {
                at = afterTag;
                continue;
            }
            cue.text += markup[at++];
        }
        for (uint8_t face : {BOLD, ITALIC, UNDERLINED}) {
            close(face, cue);
        }
    }

private:
    char letterAt(size_t at) const { return at < markup.size() ? markup[at] : '\0'; }

    // {\an8} and the like, borrowed from ASS subtitles. Returns where the text goes on.
    size_t skipOverride(size_t at) const {
        if (markup[at] != '{' || letterAt(at + 1) != '\\') {
            return at;
        }
        const size_t end = markup.find('}', at);
        return end == string::npos ? at : end + 1;
    }

    // <i>, </i>, <font color="red"> and the like. Returns where the text goes on.
    size_t readTag(size_t at, Cue& cue) {
        const unsigned char next = letterAt(at + 1);
        if (markup[at] != '<' || (next != '/' && !isalpha(next))) {
            return at;
        }
        const size_t end = markup.find('>', at);
        if (end == string::npos) {
            return at;
        }
        const string tag = lowercase(markup.substr(at + 1, end - at - 1));
        if (tag == "b") {
            open(BOLD, cue);
        } else if (tag == "i") {
            open(ITALIC, cue);
        } else if (tag == "u") {
            open(UNDERLINED, cue);
        } else if (tag == "/b") {
            close(BOLD, cue);
        } else if (tag == "/i") {
            close(ITALIC, cue);
        } else if (tag == "/u") {
            close(UNDERLINED, cue);
        }
        return end + 1;
    }

    void open(uint8_t face, const Cue& cue) {
        openedAt.emplace(face, utf16Length(cue.text));      // does nothing when it is open already
    }

    void close(uint8_t face, Cue& cue) {
        const auto opened = openedAt.find(face);
        if (opened == openedAt.end()) {
            return;
        }
        const size_t start = opened->second;
        const size_t end = utf16Length(cue.text);
        if (end > start) {
            cue.styles.push_back({static_cast<uint16_t>(start), static_cast<uint16_t>(end), face});
        }
        openedAt.erase(opened);
    }

    const string& markup;
    std::map<uint8_t, size_t> openedAt;
};

// Without blanks around it, and with single spaces inside.
string tidyLine(const string& line) {
    string tidy;
    for (char letter : trim(line)) {
        const bool blank = letter == ' ' || letter == '\t';
        if (!blank) {
            tidy += letter;
        } else if (tidy.back() != ' ') {
            tidy += ' ';
        }
    }
    return tidy;
}

template <typename Condition>
void removeCues(vector<Cue>& cues, Condition unwanted) {
    cues.erase(std::remove_if(cues.begin(), cues.end(), unwanted), cues.end());
}

}  // namespace

Cue withMarkupAsStyles(const Cue& cue) {
    Cue parsed;
    parsed.begin = cue.begin;
    parsed.end = cue.end;
    parsed.styles = cue.styles;
    MarkupParser(cue.text).parse(parsed);
    return parsed;
}

void removeFormatting(vector<Cue>& cues) {
    for (Cue& cue : cues) {
        std::istringstream lines(cue.text);
        string line;
        string text;
        while (std::getline(lines, line)) {
            const string tidy = tidyLine(line);
            if (tidy.empty()) {
                continue;
            }
            if (!text.empty()) {
                text += "\n";
            }
            text += tidy;
        }
        cue.text = text;
        cue.styles.clear();
    }
}

void putInOrder(vector<Cue>& cues) {
    removeCues(cues, [](const Cue& cue) { return trim(cue.text).empty(); });
    std::stable_sort(cues.begin(), cues.end(),
                     [](const Cue& a, const Cue& b) { return a.begin < b.begin; });
    for (size_t i = 0; i + 1 < cues.size(); i++) {
        cues[i].end = std::min(cues[i].end, cues[i + 1].begin);
    }
    removeCues(cues, [](const Cue& cue) { return cue.end <= cue.begin; });
}

// A cue in an .srt file is a number, a line with two times, and text until the next empty line:
//   12
//   00:01:02,000 --> 00:01:04,500
//   Hello there
// Only the times are looked for, because the numbers are often missing or wrong.
vector<Cue> readSrt(const string& path) {
    const string arrow = "-->";
    const vector<string> lines = readLines(path);
    vector<Cue> cues;
    size_t number = 0;
    while (number < lines.size()) {
        const string& times = lines[number++];
        const size_t arrowAt = times.find(arrow);
        if (arrowAt == string::npos) {
            continue;
        }
        Cue cue;
        cue.begin = parseTime(trim(times.substr(0, arrowAt)));
        cue.end = parseTime(trim(times.substr(arrowAt + arrow.size())));
        while (number < lines.size() && !trim(lines[number]).empty()) {
            if (!cue.text.empty()) {
                cue.text += "\n";
            }
            cue.text += lines[number++];
        }
        cues.push_back(withMarkupAsStyles(cue));
    }
    putInOrder(cues);
    if (cues.empty()) {
        fail("no subtitles found in " + path);
    }
    return cues;
}
