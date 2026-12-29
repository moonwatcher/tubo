#include "language.hpp"

#include "common.hpp"

#include <algorithm>

using std::string;

namespace {

struct Language {
    string twoLetters;
    string threeLetters;
    string name;
};

// Some languages have two codes of three letters, like fra and fre. The first is the one written.
const Language LANGUAGES[] = {
    {"en", "eng", "English"},
    {"he", "heb", "Hebrew"},
    {"ar", "ara", "Arabic"},
    {"fr", "fra", "French"},
    {"fr", "fre", "French"},
    {"es", "spa", "Spanish"},
    {"de", "deu", "German"},
    {"de", "ger", "German"},
    {"it", "ita", "Italian"},
    {"pt", "por", "Portuguese"},
    {"ru", "rus", "Russian"},
    {"ja", "jpn", "Japanese"},
    {"zh", "zho", "Chinese"},
    {"zh", "chi", "Chinese"},
    {"ko", "kor", "Korean"},
    {"nl", "nld", "Dutch"},
    {"nl", "dut", "Dutch"},
    {"sv", "swe", "Swedish"},
    {"no", "nor", "Norwegian"},
    {"da", "dan", "Danish"},
    {"fi", "fin", "Finnish"},
    {"pl", "pol", "Polish"},
    {"cs", "ces", "Czech"},
    {"cs", "cze", "Czech"},
    {"hu", "hun", "Hungarian"},
    {"el", "ell", "Greek"},
    {"el", "gre", "Greek"},
    {"tr", "tur", "Turkish"},
    {"ro", "ron", "Romanian"},
    {"ro", "rum", "Romanian"},
    {"uk", "ukr", "Ukrainian"},
    {"hi", "hin", "Hindi"},
    {"fa", "fas", "Persian"},
    {"yi", "yid", "Yiddish"},
    {"th", "tha", "Thai"},
    {"vi", "vie", "Vietnamese"},
    {"is", "isl", "Icelandic"},
    {"bg", "bul", "Bulgarian"},
    {"hr", "hrv", "Croatian"},
    {"sr", "srp", "Serbian"},
};

const Language* findLanguage(const string& spelling) {
    for (const Language& language : LANGUAGES) {
        if (spelling == language.twoLetters || spelling == language.threeLetters ||
            spelling == lowercase(language.name)) {
            return &language;
        }
    }
    return nullptr;
}

bool looksLikeCode(const string& text) {
    return text.size() == 3 && std::all_of(text.begin(), text.end(),
                                           [](char letter) { return letter >= 'a' && letter <= 'z'; });
}

// Empty when the language is not known.
string findCode(const string& language) {
    const string spelling = lowercase(language);
    if (const Language* known = findLanguage(spelling)) {
        return findLanguage(known->twoLetters)->threeLetters;
    }
    return looksLikeCode(spelling) ? spelling : "";
}

}  // namespace

string languageCode(const string& language) {
    const string code = findCode(language);
    if (code.empty()) {
        fail("unknown language " + language);
    }
    return code;
}

string languageCodeOrUndetermined(const string& language) {
    const string code = findCode(language);
    return code.empty() ? "und" : code;
}

string shortLanguageCode(const string& threeLetters) {
    for (const Language& language : LANGUAGES) {
        if (threeLetters == language.threeLetters) {
            return language.twoLetters;
        }
    }
    return threeLetters;
}

string documentLanguage(const string& language) {
    const string spelling = lowercase(language);
    if (spelling.empty() || spelling == "und" || spelling == "unknown") {
        return "und";
    }
    const string code = findCode(spelling);
    return code.empty() ? spelling : shortLanguageCode(code);
}
