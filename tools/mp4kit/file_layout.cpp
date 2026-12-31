#include "file_layout.hpp"

#include "common.hpp"
#include "open_file.hpp"

#include <algorithm>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

using std::string;
using std::vector;

namespace {

const uint64_t HEADER = 8;          // four bytes with the size, and four with the type
const uint64_t LONG_HEADER = 16;    // followed by eight bytes with the size, for a large atom

struct Atom {
    string type;
    uint64_t start;
    uint64_t size;
    uint64_t headerSize;

    bool isFree() const { return type == "free" || type == "skip"; }
    bool isEmptyMedia() const { return type == "mdat" && size == headerSize; }
    bool isMedia() const { return type == "mdat" && !isEmptyMedia(); }
};

vector<Atom> readAtoms(const OpenFile& file) {
    vector<Atom> atoms;
    const uint64_t fileSize = file.size();
    uint64_t start = 0;
    while (start + HEADER <= fileSize) {
        const uint64_t left = fileSize - start;
        uint8_t header[LONG_HEADER] = {0};
        file.readAt(start, header, std::min(left, LONG_HEADER));

        uint64_t size = readBigEndian(header, 4);
        uint64_t headerSize = HEADER;
        if (size == 1) {
            headerSize = LONG_HEADER;
            size = readBigEndian(header + HEADER, 8);
        } else if (size == 0) {
            size = left;    // the last atom may go on until the end
        }
        if (size < headerSize || size > left) {
            break;          // whatever follows is not mp4
        }
        const string type(reinterpret_cast<const char*>(header) + 4, 4);
        atoms.push_back({type, start, size, headerSize});
        start += size;
    }
    return atoms;
}

vector<Atom> beforeMedia(const vector<Atom>& atoms) {
    const auto media = std::find_if(atoms.begin(), atoms.end(),
                                    [](const Atom& atom) { return atom.isMedia(); });
    return vector<Atom>(atoms.begin(), media);
}

struct Gap {
    uint64_t start = 0;
    uint64_t size = 0;
};

// Free atoms that follow each other make one gap.
Gap largestGap(const vector<Atom>& atoms) {
    Gap largest;
    Gap current;
    for (const Atom& atom : atoms) {
        if (!atom.isFree()) {
            current = Gap();
            continue;
        }
        if (current.size == 0) {
            current.start = atom.start;
        }
        current.size += atom.size;
        if (current.size > largest.size) {
            largest = current;
        }
    }
    return largest;
}

string freeAtomHeader(uint64_t size) {
    string header;
    for (int shift = 24; shift >= 0; shift -= 8) {
        header += static_cast<char>(size >> shift);
    }
    return header + "free";
}

}  // namespace

FileLayout readLayout(const string& path) {
    const OpenFile file(path, O_RDONLY);
    const vector<Atom> atoms = readAtoms(file);
    const vector<Atom> front = beforeMedia(atoms);

    FileLayout layout;
    layout.optimized = std::any_of(front.begin(), front.end(),
                                   [](const Atom& atom) { return atom.type == "moov"; });
    layout.freeSpace = 0;
    for (const Atom& atom : atoms) {
        if (atom.isFree()) {
            layout.freeSpace += atom.size;
        }
    }
    return layout;
}

void moveIndexToFront(const string& path) {
    const OpenFile file(path, O_RDWR);
    const vector<Atom> atoms = readAtoms(file);
    if (atoms.empty() || atoms.back().type != "moov") {
        return;
    }
    const Atom index = atoms.back();
    const Gap gap = largestGap(beforeMedia(atoms));

    // What is left of the gap has to become a free atom again, which takes a header.
    const bool fits = index.size == gap.size || index.size + HEADER <= gap.size;
    const uint64_t rest = fits ? gap.size - index.size : 0;
    const bool restTooLarge = rest > UINT32_MAX;
    if (!fits || restTooLarge) {
        return;
    }
    string bytes(index.size, 0);
    file.readAt(index.start, &bytes[0], bytes.size());
    if (rest > 0) {
        bytes += freeAtomHeader(rest);
    }
    file.writeAt(gap.start, bytes.data(), bytes.size());

    // Cut off the old index, and the empty media atom that mp4v2 sometimes leaves in front of it.
    uint64_t end = index.start;
    if (atoms.size() > 1 && atoms[atoms.size() - 2].isEmptyMedia()) {
        end = atoms[atoms.size() - 2].start;
    }
    require(ftruncate(file.descriptor, end) == 0, "shorten the file");
}
