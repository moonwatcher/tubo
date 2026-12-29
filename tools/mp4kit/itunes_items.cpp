// The layout of both items follows Subler and MP42Foundation, see main.cpp.

#include "itunes_items.hpp"

#include "common.hpp"

#include <cstdlib>
#include <cstring>
#include <sstream>

using std::string;
using std::vector;

namespace {

// ---- items with a name of their own, "----" atoms in the file

const char* ITUNES = "com.apple.iTunes";

string readItem(MP4FileHandle file, const char* name) {
    MP4ItmfItemList* items = MP4ItmfGetItemsByMeaning(file, ITUNES, name);
    if (!items) {
        return "";
    }
    string value;
    for (uint32_t i = 0; i < items->size; i++) {
        const MP4ItmfDataList& parts = items->elements[i].dataList;
        for (uint32_t j = 0; j < parts.size; j++) {
            const MP4ItmfData& part = parts.elements[j];
            value.assign(reinterpret_cast<const char*>(part.value), part.valueSize);
        }
    }
    MP4ItmfItemListFree(items);
    return value;
}

bool removeFirstItem(MP4FileHandle file, const char* name) {
    MP4ItmfItemList* items = MP4ItmfGetItemsByMeaning(file, ITUNES, name);
    if (!items) {
        return false;
    }
    const bool removed = items->size > 0 && MP4ItmfRemoveItem(file, &items->elements[0]);
    MP4ItmfItemListFree(items);
    return removed;
}

// An empty value only removes the item.
void writeItem(MP4FileHandle file, const char* name, const string& value) {
    // Removing one item renumbers the others, so they are looked up again every time.
    while (removeFirstItem(file, name)) {
    }
    if (value.empty()) {
        return;
    }
    // mp4v2 frees all of this with free(), so it has to come from malloc().
    MP4ItmfItem* item = MP4ItmfItemAlloc("----", 1);
    item->mean = strdup(ITUNES);
    item->name = strdup(name);
    MP4ItmfData& data = item->dataList.elements[0];
    data.typeCode = MP4_ITMF_BT_UTF8;
    data.valueSize = static_cast<uint32_t>(value.size());
    data.value = static_cast<uint8_t*>(malloc(value.size()));
    memcpy(data.value, value.data(), value.size());

    const bool added = MP4ItmfAddItem(file, item);
    MP4ItmfItemFree(item);
    require(added, string("write ") + name);
}

// ---- the property list with the credits

string escapeXml(const string& text) {
    string escaped;
    for (char letter : text) {
        switch (letter) {
            case '&': escaped += "&amp;"; break;
            case '<': escaped += "&lt;"; break;
            case '>': escaped += "&gt;"; break;
            default: escaped += letter;
        }
    }
    return escaped;
}

void replaceAll(string& text, const string& from, const string& to) {
    size_t at = text.find(from);
    while (at != string::npos) {
        text.replace(at, from.size(), to);
        at = text.find(from, at + 1);
    }
}

string unescapeXml(string text) {
    replaceAll(text, "&lt;", "<");
    replaceAll(text, "&gt;", ">");
    replaceAll(text, "&quot;", "\"");
    replaceAll(text, "&apos;", "'");
    replaceAll(text, "&amp;", "&");     // last, or "&amp;lt;" would become "<"
    return text;
}

// Every <string> that starts between two places in the property list.
vector<string> stringsBetween(const string& plist, size_t from, size_t to) {
    const string opening = "<string>";
    const string closing = "</string>";
    vector<string> strings;
    size_t at = plist.find(opening, from);
    while (at < to) {
        const size_t start = at + opening.size();
        const size_t end = plist.find(closing, start);
        if (end == string::npos) {
            break;
        }
        strings.push_back(unescapeXml(plist.substr(start, end - start)));
        at = plist.find(opening, end);
    }
    return strings;
}

// People are a list of dictionaries that only hold a name, a studio is a single string:
//   <key>cast</key> <array> <dict><key>name</key><string>Halina Reijn</string></dict> ... </array>
//   <key>studio</key> <string>Blender</string>
vector<string> namesUnder(const string& plist, const string& key) {
    const string keyElement = "<key>" + key + "</key>";
    const size_t keyAt = plist.find(keyElement);
    if (keyAt == string::npos) {
        return {};
    }
    const size_t valueAt = keyAt + keyElement.size();
    const bool isList = plist.find("<array>", valueAt) < plist.find("<string>", valueAt);
    const size_t valueEnd = plist.find(isList ? "</array>" : "</string>", valueAt);
    if (valueEnd == string::npos) {
        return {};
    }
    return stringsBetween(plist, valueAt, valueEnd);
}

string formatCredits(const Credits& credits) {
    if (credits.empty()) {
        return "";
    }
    std::ostringstream plist;
    plist << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
             "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\""
             " \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
             "<plist version=\"1.0\">\n"
             "<dict>\n";
    for (const auto& [key, names] : credits) {
        plist << "\t<key>" << key << "</key>\n";
        if (key == "studio") {
            plist << "\t<string>" << escapeXml(names.at(0)) << "</string>\n";
            continue;
        }
        plist << "\t<array>\n";
        for (const string& name : names) {
            plist << "\t\t<dict>\n"
                     "\t\t\t<key>name</key>\n"
                     "\t\t\t<string>" << escapeXml(name) << "</string>\n"
                     "\t\t</dict>\n";
        }
        plist << "\t</array>\n";
    }
    plist << "</dict>\n"
             "</plist>\n";
    return plist.str();
}

}  // namespace

Credits readCredits(MP4FileHandle file) {
    const string plist = readItem(file, "iTunMOVI");
    Credits credits;
    for (const char* key : {"cast", "directors", "codirectors", "producers", "screenwriters", "studio"}) {
        const vector<string> names = namesUnder(plist, key);
        if (!names.empty()) {
            credits[key] = names;
        }
    }
    return credits;
}

void writeCredits(MP4FileHandle file, const Credits& credits) {
    writeItem(file, "iTunMOVI", formatCredits(credits));
}

Advisory readAdvisory(MP4FileHandle file) {
    std::istringstream item(readItem(file, "iTunEXTC"));
    Advisory advisory;
    std::getline(item, advisory.standard, '|');
    std::getline(item, advisory.rating, '|');
    std::getline(item, advisory.score, '|');
    std::getline(item, advisory.annotation, '\0');      // all that is left
    for (string* part : {&advisory.standard, &advisory.rating, &advisory.score, &advisory.annotation}) {
        *part = trim(*part);
    }
    return advisory;
}

void writeAdvisory(MP4FileHandle file, const Advisory& advisory) {
    if (advisory.empty()) {
        writeItem(file, "iTunEXTC", "");
        return;
    }
    const string score = advisory.score.empty() ? "0" : advisory.score;
    writeItem(file, "iTunEXTC", advisory.standard + "|" + advisory.rating + "|" + score + "|" +
                                advisory.annotation);
}
