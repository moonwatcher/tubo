// Languages have three spellings here. tubo's documents use two letters ("he"), a track in an mp4
// file has three ("heb"), and people write names ("Hebrew"). Any of them is understood.
#pragma once

#include <string>

// The three letter code. Fails when the language is not known.
std::string languageCode(const std::string& language);

// The same, but "und" (undetermined) when the language is not known.
std::string languageCodeOrUndetermined(const std::string& language);

// Two letters from three. A language without a two letter code keeps its three.
std::string shortLanguageCode(const std::string& threeLetters);

// The way tubo's documents name a language: two letters when they exist, "und" when there is none.
std::string documentLanguage(const std::string& language);
