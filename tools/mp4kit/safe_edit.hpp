// Changes a file without ever putting it at risk.
#pragma once

#include "open_file.hpp"

#include <sys/stat.h>

#include <string>

// A hidden copy next to a file. The changes are made to the copy, and finish() lets it take the
// place of the file in one step. When anything goes wrong before that, the copy is thrown away and
// the file is still what it was.
class Draft {
public:
    explicit Draft(const std::string& path);
    ~Draft();
    Draft(const Draft&) = delete;
    Draft& operator=(const Draft&) = delete;

    const std::string& path() const { return draftPath; }
    void finish();

private:
    void copyContent() const;
    void copyOwnerAndPermissions(const OpenFile& draft) const;
    void requireOriginalUnchanged() const;

    const std::string originalPath;
    const std::string draftPath;
    const OpenFile original;
    struct stat originalStatus;
};

// Whether optimize() has nothing to do: the index comes first, and the media is in playing order.
bool isOptimized(const std::string& path);

// Writes the file again with the index first, the media in the order it is played, and without the
// gaps that earlier changes left behind.
void optimize(const std::string& path);
