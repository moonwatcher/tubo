// The two tags that iTunes keeps as text of its own design, because mp4 has no place for them:
//   iTunMOVI  who made the movie, as an XML property list
//   iTunEXTC  the content advisory, as "mpaa|PG-13|300|for violence"
#pragma once

#include <mp4v2/mp4v2.h>

#include <map>
#include <string>
#include <vector>

// Names by the key they have in the property list: cast, directors, studio and so on.
typedef std::map<std::string, std::vector<std::string>> Credits;

Credits readCredits(MP4FileHandle file);
void writeCredits(MP4FileHandle file, const Credits& credits);

struct Advisory {
    std::string standard;       // mpaa
    std::string rating;         // PG-13
    std::string score;          // 300
    std::string annotation;     // for violence

    bool empty() const { return standard.empty() && rating.empty(); }
};

Advisory readAdvisory(MP4FileHandle file);
void writeAdvisory(MP4FileHandle file, const Advisory& advisory);
