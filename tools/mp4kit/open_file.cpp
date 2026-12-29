#include "open_file.hpp"

#include "common.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

using std::string;

static int openOrFail(const string& path, int flags, mode_t mode) {
    const int descriptor = open(path.c_str(), flags | O_CLOEXEC, mode);
    if (descriptor < 0) {
        fail("cannot open " + path + ": " + strerror(errno));
    }
    return descriptor;
}

OpenFile::OpenFile(const string& path, int flags, mode_t mode)
    : descriptor(openOrFail(path, flags, mode)) {}

OpenFile::~OpenFile() {
    close(descriptor);
}

uint64_t OpenFile::size() const {
    struct stat status;
    require(fstat(descriptor, &status) == 0, "look at the file");
    return status.st_size;
}

void OpenFile::readAt(uint64_t place, void* bytes, size_t count) const {
    char* to = static_cast<char*>(bytes);
    while (count > 0) {
        const ssize_t done = pread(descriptor, to, count, place);
        if (done <= 0) {
            fail("cannot read all of the file");
        }
        to += done;
        place += done;
        count -= done;
    }
}

void OpenFile::writeAt(uint64_t place, const void* bytes, size_t count) const {
    const char* from = static_cast<const char*>(bytes);
    while (count > 0) {
        const ssize_t done = pwrite(descriptor, from, count, place);
        require(done > 0, "write to the file");
        from += done;
        place += done;
        count -= done;
    }
}
