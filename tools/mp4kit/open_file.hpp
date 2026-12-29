// A file opened with the system's own calls, closed again when it goes out of scope.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>

class OpenFile {
public:
    OpenFile(const std::string& path, int flags, mode_t mode = 0);
    ~OpenFile();
    OpenFile(const OpenFile&) = delete;
    OpenFile& operator=(const OpenFile&) = delete;

    uint64_t size() const;

    // The system may do less than it is asked for. These go on until all of it is done.
    void readAt(uint64_t place, void* bytes, size_t count) const;
    void writeAt(uint64_t place, const void* bytes, size_t count) const;

    const int descriptor;
};
