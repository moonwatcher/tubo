// Which tracks are made from which streams follows FileImportController from Subler, see main.cpp.
// What Subler gets from CoreAudio and its own parsers comes from FFmpeg here.

#include "repackage.hpp"

#include "common.hpp"
#include "converted_audio_track.hpp"
#include "copied_audio_track.hpp"
#include "hevc_header.hpp"
#include "language.hpp"
#include "source_captions.hpp"
#include "video_track.hpp"

#include <algorithm>
#include <iostream>
#include <memory>

using std::string;
using std::vector;

namespace {

string languageOf(const AVStream* stream) {
    return languageCodeOrUndetermined(metadataEntry(stream->metadata, "language"));
}

int channelsOf(const AVStream* stream) {
    return stream->codecpar->ch_layout.nb_channels;
}

bool isDolbyDigital(const AVStream* stream) {
    const AVCodecID codec = stream->codecpar->codec_id;
    return codec == AV_CODEC_ID_AC3 || codec == AV_CODEC_ID_EAC3;
}

bool isCommentary(const AVStream* stream) {
    const string title = lowercase(metadataEntry(stream->metadata, "title"));
    return stream->disposition & AV_DISPOSITION_COMMENT || title.find("commentary") != string::npos;
}

string describeSound(const AVStream* stream) {
    return "audio: " + languageOf(stream) + " " + avcodec_get_name(stream->codecpar->codec_id) +
           " " + std::to_string(channelsOf(stream)) + " ch";
}

// The file that is being made. Closing it writes the index.
class NewMp4 {
public:
    NewMp4(const string& path, bool hasVideo) : handle(create(path, hasVideo)) {
        MP4SetTimeScale(handle, 600);
    }
    ~NewMp4() { MP4Close(handle, MP4_CLOSE_DO_NOT_COMPUTE_BITRATE); }
    NewMp4(const NewMp4&) = delete;
    NewMp4& operator=(const NewMp4&) = delete;

    const MP4FileHandle handle;

private:
    // The brands tell a player what kind of file this is. mp4v2 wants them as text it may change.
    static MP4FileHandle create(const string& path, bool hasVideo) {
        char video[] = "M4V ";
        char audio[] = "M4A ";
        char mp4[] = "mp42";
        char base[] = "isom";
        char* mainBrand = hasVideo ? video : audio;
        char* brands[] = {mainBrand, audio, mp4, base};
        const uint32_t brandCount = 4;
        const MP4FileHandle handle = MP4CreateEx(path.c_str(), MP4_CREATE_64BIT_DATA, 1, 1,
                                                 mainBrand, 0, brands, brandCount);
        if (handle == MP4_INVALID_FILE_HANDLE) {
            fail("cannot create " + path);
        }
        return handle;
    }
};

class Repackager {
public:
    Repackager(const string& sourcePath, const string& targetPath, const StreamChoice& choice)
        : sourcePath(sourcePath), choice(choice), source(sourcePath, withTimes()),
          sourceStart(startOf(source)) {
        chooseStreams();
        target = std::make_unique<NewMp4>(targetPath, video != nullptr);
        tracksOfStream.resize(source->nb_streams);
    }

    SourceExtras run() {
        if (video) {
            addVideo();
        }
        for (AVStream* stream : sounds) {
            addSound(stream);
        }
        readPackets();
        finishTracks();
        linkSurroundToStereo();
        setMovieDuration();
        readChapters();
        return extras;
    }

private:
    // ---- the source

    // AVI and some others lack a part of the times. FFmpeg can work those out.
    static AVDictionary* withTimes() {
        AVDictionary* options = nullptr;
        av_dict_set(&options, "fflags", "+genpts", 0);
        return options;
    }

    // In microseconds. A start before zero is the lead-in of the sound, not where the movie starts.
    static int64_t startOf(const MediaInput& file) {
        const bool isKnown = file->start_time != AV_NOPTS_VALUE;
        return isKnown ? std::max<int64_t>(0, file->start_time) : 0;
    }

    void chooseStreams() {
        for (unsigned i = 0; i < source->nb_streams; i++) {
            AVStream* stream = source->streams[i];
            // FFmpeg skips the packets of a stream that is discarded. addTrack takes that back.
            stream->discard = choice.captions.count(i) ? AVDISCARD_DEFAULT : AVDISCARD_ALL;
            if (choice.leftOut.count(i)) {
                continue;
            }
            const AVMediaType type = stream->codecpar->codec_type;
            const bool isPicture = stream->disposition & AV_DISPOSITION_ATTACHED_PIC;
            if (type == AVMEDIA_TYPE_VIDEO && !isPicture && !video) {
                video = stream;
            }
            if (type == AVMEDIA_TYPE_AUDIO) {
                sounds.push_back(stream);
            }
        }
        if (!video && sounds.empty()) {
            fail("there is no video or audio to take from " + sourcePath);
        }
    }

    // ---- which tracks to make

    template <typename Track>
    Track* addTrack(std::unique_ptr<Track> track) {
        Track* added = track.get();
        added->stream->discard = AVDISCARD_DEFAULT;
        tracksOfStream[added->stream->index].push_back(added);
        tracks.push_back(std::move(track));
        return added;
    }

    void addVideo() {
        if (video->codecpar->codec_id == AV_CODEC_ID_HEVC) {
            fillHevcHeader(sourcePath, video);
        }
        const AVRational pixelAspect = av_guess_sample_aspect_ratio(source.get(), video, nullptr);
        addTrack(std::make_unique<VideoTrack>(target->handle, video, pixelAspect, sourceStart));
        std::cout << "video: " << avcodec_get_name(video->codecpar->codec_id) << ", copied\n";
    }

    OutputTrack* copySound(AVStream* stream) {
        return addTrack(std::make_unique<CopiedAudioTrack>(target->handle, stream, sourceStart));
    }

    OutputTrack* convertSound(AVStream* stream, ConvertedAudioTrack::Target kind) {
        return addTrack(
            std::make_unique<ConvertedAudioTrack>(target->handle, stream, sourceStart, kind));
    }

    // Every device plays AAC. Dolby Digital only works on some, so next to it there is always a
    // stereo AAC track to fall back to.
    void addSound(AVStream* stream) {
        const AVCodecID codec = stream->codecpar->codec_id;
        if (codec == AV_CODEC_ID_AAC || codec == AV_CODEC_ID_ALAC) {
            OutputTrack* track = copySound(stream);
            if (codec == AV_CODEC_ID_AAC) {
                rememberStereo(track);
            }
            std::cout << describeSound(stream) << ", copied\n";
        } else if (isDolbyDigital(stream)) {
            addDolbyDigital(stream);
        } else if (isAlsoInDolbyDigital(stream)) {
            std::cout << describeSound(stream)
                      << ", left out, the same sound is there in Dolby Digital\n";
        } else {
            addForeignSound(stream);
        }
    }

    void addDolbyDigital(AVStream* stream) {
        OutputTrack* stereo = isCommentary(stream) ? nullptr : findStereo(languageOf(stream));
        const bool stereoIsNew = !stereo;
        if (stereoIsNew) {
            stereo = convertSound(stream, ConvertedAudioTrack::Target::StereoAac);
            rememberStereo(stereo);
        }
        OutputTrack* surround = copySound(stream);
        fallbacks.push_back({surround, stereo});
        std::cout << describeSound(stream)
                  << (stereoIsNew ? ", copied, with a stereo AAC track\n" : ", copied\n");
    }

    // Sound that Apple devices do not play, like DTS, TrueHD or FLAC.
    void addForeignSound(AVStream* stream) {
        OutputTrack* stereo = convertSound(stream, ConvertedAudioTrack::Target::StereoAac);
        rememberStereo(stereo);
        const bool worthSurround = channelsOf(stream) > 5 && !isCommentary(stream);
        if (worthSurround) {
            OutputTrack* surround = convertSound(stream, ConvertedAudioTrack::Target::SurroundAc3);
            fallbacks.push_back({surround, stereo});
        }
        std::cout << describeSound(stream)
                  << (worthSurround ? ", converted to stereo AAC and AC-3\n" : ", converted to AAC\n");
    }

    // A Blu-ray has the same sound twice: in TrueHD or DTS, and in Dolby Digital for older players.
    bool isAlsoInDolbyDigital(const AVStream* stream) const {
        const int channels = channelsOf(stream);
        if (isCommentary(stream) || channels <= 2) {
            return false;
        }
        for (const AVStream* other : sounds) {
            if (isDolbyDigital(other) && !isCommentary(other) &&
                languageOf(other) == languageOf(stream) &&
                channelsOf(other) >= std::min(channels, 6)) {
                return true;
            }
        }
        return false;
    }

    // A commentary is never what somebody wants to hear in place of the movie.
    void rememberStereo(OutputTrack* track) {
        if (!isCommentary(track->stream)) {
            newestStereo[languageOf(track->stream)] = track;
        }
    }

    OutputTrack* findStereo(const string& language) const {
        const auto found = newestStereo.find(language);
        return found == newestStereo.end() ? nullptr : found->second;
    }

    // ---- moving the media

    void readPackets() {
        const Packet packet(av_packet_alloc());
        int result = av_read_frame(source.get(), packet.get());
        while (result >= 0) {
            for (OutputTrack* track : tracksOfStream[packet->stream_index]) {
                track->addPacket(packet.get());
            }
            if (choice.captions.count(packet->stream_index)) {
                addCaption(packet.get());
            }
            printProgress(packet.get());
            av_packet_unref(packet.get());
            result = av_read_frame(source.get(), packet.get());
        }
        if (result != AVERROR_EOF) {
            requireFFmpeg(result, "reading " + sourcePath);
        }
    }

    int64_t sinceStart(int64_t time, AVRational unit) const {
        return av_rescale_q(time, unit, MICROSECONDS) - sourceStart;
    }

    void addCaption(const AVPacket* packet) {
        if (packet->size == 0 || packet->pts == AV_NOPTS_VALUE || packet->duration <= 0) {
            return;
        }
        const AVStream* stream = source->streams[packet->stream_index];
        const int64_t begin = sinceStart(packet->pts, stream->time_base) / 1000;
        const int64_t end = sinceStart(packet->pts + packet->duration, stream->time_base) / 1000;
        if (begin < 0 || end <= begin) {
            return;
        }
        Cue cue;
        cue.begin = begin;
        cue.end = end;
        if (decodeCaption(stream->codecpar->codec_id, packet, cue)) {
            extras.captions[packet->stream_index].push_back(cue);
        }
    }

    // Follows the video, or the first sound when there is none.
    void printProgress(const AVPacket* packet) {
        const AVStream* followed = video ? video : sounds.front();
        if (packet->stream_index != followed->index || packet->pts == AV_NOPTS_VALUE ||
            source->duration <= 0) {
            return;
        }
        const int64_t done = sinceStart(packet->pts, followed->time_base);
        const int percent = static_cast<int>(100 * done / source->duration);
        if (percent > shownPercent) {
            shownPercent = percent;
            std::cout << "progress: " << std::min(percent, 100) << "%" << std::endl;
        }
    }

    // ---- finishing the file

    // The sound tracks are a group, of which a player plays one. The first of them starts enabled.
    void finishTracks() {
        const int noGroup = 0;
        const int soundGroup = 1;
        bool soundIsEnabled = false;
        for (const auto& track : tracks) {
            track->finish();
            if (track->stream == video) {
                track->writeSettings(noGroup, true);
            } else {
                track->writeSettings(soundGroup, !soundIsEnabled);
                soundIsEnabled = true;
            }
        }
    }

    void linkSurroundToStereo() {
        for (const Fallback& fallback : fallbacks) {
            require(MP4AddTrackReference(target->handle, "tref.fall", fallback.stereo->id,
                                         fallback.surround->id),
                    "link the stereo track");
        }
    }

    // The movie is as long as its longest track, once delays and lead-ins are counted.
    void setMovieDuration() {
        uint64_t longest = 0;
        for (const auto& track : tracks) {
            uint64_t duration = 0;
            MP4GetTrackIntegerProperty(target->handle, track->id, "tkhd.duration", &duration);
            longest = std::max(longest, duration);
        }
        MP4SetIntegerProperty(target->handle, "moov.mvhd.duration", longest);
    }

    void readChapters() {
        for (unsigned i = 0; i < source->nb_chapters; i++) {
            const AVChapter* chapter = source->chapters[i];
            const string name = metadataEntry(chapter->metadata, "title");
            const int64_t start = sinceStart(chapter->start, chapter->time_base) / 1000;
            if (i == 0) {
                extras.chapters.push_back({0, name});       // the first one has to start the movie
            } else if (start > 0) {
                extras.chapters.push_back({static_cast<uint64_t>(start), name});
            }
        }
    }

    // A player that cannot play the surround track takes the stereo one.
    struct Fallback {
        OutputTrack* surround;
        OutputTrack* stereo;
    };

    const string sourcePath;
    const StreamChoice& choice;
    const MediaInput source;
    const int64_t sourceStart;
    AVStream* video = nullptr;
    vector<AVStream*> sounds;

    std::unique_ptr<NewMp4> target;
    vector<std::unique_ptr<OutputTrack>> tracks;
    vector<vector<OutputTrack*>> tracksOfStream;
    vector<Fallback> fallbacks;
    std::map<string, OutputTrack*> newestStereo;        // by language
    int shownPercent = -1;
    SourceExtras extras;
};

}  // namespace

SourceExtras repackage(const string& source, const string& target, const StreamChoice& choice) {
    return Repackager(source, target, choice).run();
}
