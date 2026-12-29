#include "source_captions.hpp"

#include "common.hpp"

#include <algorithm>
#include <cstring>

using std::string;

namespace {

// Every "styl" box holds a list of styles: a start, an end, a font, a face, a size and a colour.
void readStyles(const uint8_t* box, size_t boxSize, Cue& cue) {
    const size_t firstRecord = 10;
    const size_t recordSize = 12;
    for (size_t at = firstRecord; at + recordSize <= boxSize; at += recordSize) {
        const uint8_t* record = box + at;
        const uint8_t face = record[6] & (BOLD | ITALIC | UNDERLINED);
        if (face) {
            cue.styles.push_back({static_cast<uint16_t>(readBigEndian(record, 2)),
                                  static_cast<uint16_t>(readBigEndian(record + 2, 2)), face});
        }
    }
}

// The opposite of encodeCue in subtitle_track.cpp: text with its length in front, and then boxes.
bool decodeTx3g(const uint8_t* data, size_t size, Cue& cue) {
    const size_t lengthSize = 2;
    if (size < lengthSize) {
        return false;
    }
    const size_t length = readBigEndian(data, lengthSize);
    if (length == 0 || lengthSize + length > size) {
        return false;
    }
    cue.text.assign(reinterpret_cast<const char*>(data + lengthSize), length);

    const size_t headerSize = 8;
    size_t at = lengthSize + length;
    while (at + headerSize <= size) {
        const uint8_t* box = data + at;
        const size_t boxSize = readBigEndian(box, 4);
        if (boxSize < headerSize || at + boxSize > size) {
            break;
        }
        if (memcmp(box + 4, "styl", 4) == 0) {
            readStyles(box, boxSize, cue);
        }
        at += boxSize;
    }
    return true;
}

// {\an8\i1} becomes <i>, and {\i0} becomes </i>. Everything else in the braces is dropped.
string overrideAsMarkup(const string& override) {
    string markup;
    for (char face : {'b', 'i', 'u'}) {
        const string code = string("\\") + face;
        if (override.find(code + "1") != string::npos) {
            markup += string("<") + face + ">";
        } else if (override.find(code + "0") != string::npos) {
            markup += string("</") + face + ">";
        }
    }
    return markup;
}

void replaceOverrides(string& text) {
    size_t start = text.find('{');
    while (start != string::npos) {
        const size_t end = text.find('}', start);
        if (end == string::npos) {
            return;
        }
        const string markup = overrideAsMarkup(text.substr(start, end - start));
        text.replace(start, end + 1 - start, markup);
        start = text.find('{', start + markup.size());
    }
}

// \N and \n are line breaks, and \h is a space.
void replaceEscapes(string& text) {
    size_t at = text.find('\\');
    while (at != string::npos && at + 1 < text.size()) {
        const char letter = text[at + 1];
        if (letter == 'N' || letter == 'n') {
            text.replace(at, 2, "\n");
        } else if (letter == 'h') {
            text.replace(at, 2, " ");
        }
        at = text.find('\\', at + 1);
    }
}

// A line of ASS has eight fields in front of the text: its order, layer, style, name, three margins
// and an effect.
bool removeAssFields(string& text) {
    const int fields = 8;
    size_t textAt = 0;
    for (int i = 0; i < fields; i++) {
        const size_t comma = text.find(',', textAt);
        if (comma == string::npos) {
            return false;
        }
        textAt = comma + 1;
    }
    text.erase(0, textAt);
    return true;
}

}  // namespace

bool decodeCaption(AVCodecID codec, const AVPacket* packet, Cue& cue) {
    if (codec == AV_CODEC_ID_MOV_TEXT) {
        return decodeTx3g(packet->data, packet->size, cue);
    }
    cue.text.assign(reinterpret_cast<const char*>(packet->data), packet->size);
    if (codec == AV_CODEC_ID_ASS || codec == AV_CODEC_ID_SSA) {
        if (!removeAssFields(cue.text)) {
            return false;
        }
        replaceOverrides(cue.text);
        replaceEscapes(cue.text);
    }
    cue.text.erase(std::remove(cue.text.begin(), cue.text.end(), '\r'), cue.text.end());
    return !cue.text.empty();
}
