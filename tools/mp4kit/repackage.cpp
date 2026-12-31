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

AVStream* firstSound(const MediaInput& file) {
    for (unsigned i = 0; i < file->nb_streams; i++) {
        if (file->streams[i]->codecpar->codec_type == AVMEDIA_TYPE_AUDIO) {
            return file->streams[i];
        }
    }
    return nullptr;
}

// A file that is read, and the tracks its streams go to.
struct Input {
    explicit Input(const string& path)
        : path(path), media(path, withTimes()), start(startOf(media)),
          tracksOfStream(media->nb_streams), packet(av_packet_alloc()) {
        for (unsigned i = 0; i < media->nb_streams; i++) {
            // FFmpeg skips the packets of a stream that is discarded. addTrack takes that back.
            media->streams[i]->discard = AVDISCARD_ALL;
        }
    }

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

    int64_t sinceStart(int64_t time, AVRational unit) const {
        return av_rescale_q(time, unit, MICROSECONDS) - start;
    }

    void readNextPacket() {
        av_packet_unref(packet.get());
        const int result = av_read_frame(media.get(), packet.get());
        hasPacket = result >= 0;
        if (!hasPacket) {
            if (result != AVERROR_EOF) {
                requireFFmpeg(result, "reading " + path);
            }
            return;
        }
        const int64_t time = packet->dts != AV_NOPTS_VALUE ? packet->dts : packet->pts;
        if (time != AV_NOPTS_VALUE) {
            packetTime = sinceStart(time, media->streams[packet->stream_index]->time_base);
        }
    }

    const string path;
    const MediaInput media;
    int64_t start;                  // the time in this file at which the movie starts
    vector<vector<OutputTrack*>> tracksOfStream;
    const Packet packet;            // the next one
    bool hasPacket = false;
    int64_t packetTime = 0;         // in microseconds after the start of the movie
};

class Repackager {
public:
    Repackager(const string& sourcePath, const string& targetPath, const StreamChoice& choice)
        : choice(choice) {
        inputs.push_back(std::make_unique<Input>(sourcePath));
        chooseVideo();
        chooseSounds();
        if (!video && sounds.empty()) {
            fail("there is no video or audio to take from " + sourcePath);
        }
        for (int order : choice.captions) {
            source()->streams[order]->discard = AVDISCARD_DEFAULT;
        }
        target = std::make_unique<NewMp4>(targetPath, video != nullptr);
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
    // ---- what is read

    // The first input is the source. The others are files with only a sound track.
    const Input& main() const { return *inputs.front(); }
    const MediaInput& source() const { return main().media; }

    Input& inputOf(const AVStream* stream) const {
        for (const auto& input : inputs) {
            const unsigned index = stream->index;
            if (index < input->media->nb_streams && input->media->streams[index] == stream) {
                return *input;
            }
        }
        fail("a stream does not belong to any of the files");
    }

    void chooseVideo() {
        for (unsigned i = 0; i < source()->nb_streams && !video; i++) {
            AVStream* stream = source()->streams[i];
            const bool isPicture = stream->disposition & AV_DISPOSITION_ATTACHED_PIC;
            const bool isVideo = stream->codecpar->codec_type == AVMEDIA_TYPE_VIDEO && !isPicture;
            if (isVideo && !choice.leftOut.count(i)) {
                video = stream;
            }
        }
    }

    void chooseSounds() {
        std::set<int> taken = choice.leftOut;
        for (const SoundChoice& sound : choice.sounds) {
            if (!sound.path.empty()) {
                sounds.push_back(openSound(sound));
            } else if (taken.insert(sound.sourceOrder).second) {
                sounds.push_back(source()->streams[sound.sourceOrder]);
            }
        }
        for (unsigned i = 0; i < source()->nb_streams; i++) {
            AVStream* stream = source()->streams[i];
            if (stream->codecpar->codec_type == AVMEDIA_TYPE_AUDIO && !taken.count(i)) {
                sounds.push_back(stream);
            }
        }
    }

    // From here on the stream is like one of the source, with the same settings in the same place.
    AVStream* openSound(const SoundChoice& sound) {
        inputs.push_back(std::make_unique<Input>(sound.path));
        Input& input = *inputs.back();
        AVStream* stream = firstSound(input.media);
        if (!stream) {
            fail("there is no audio in " + sound.path);
        }
        input.start -= pictureStart() + sound.delay * 1000;
        if (!sound.language.empty()) {
            av_dict_set(&stream->metadata, "language", sound.language.c_str(), 0);
        }
        if (!sound.name.empty()) {
            av_dict_set(&stream->metadata, "title", sound.name.c_str(), 0);
        }
        return stream;
    }

    // In microseconds after the start of the source. Usually 0, but sound can come first.
    int64_t pictureStart() const {
        const bool isKnown = video && video->start_time != AV_NOPTS_VALUE;
        return isKnown ? std::max<int64_t>(0, main().sinceStart(video->start_time, video->time_base))
                       : 0;
    }

    // ---- which tracks to make

    template <typename Track>
    Track* addTrack(std::unique_ptr<Track> track) {
        Track* added = track.get();
        added->stream->discard = AVDISCARD_DEFAULT;
        inputOf(added->stream).tracksOfStream[added->stream->index].push_back(added);
        tracks.push_back(std::move(track));
        return added;
    }

    void addVideo() {
        if (video->codecpar->codec_id == AV_CODEC_ID_HEVC) {
            fillHevcHeader(main().path, video);
        }
        const AVRational pixelAspect = av_guess_sample_aspect_ratio(source().get(), video, nullptr);
        addTrack(std::make_unique<VideoTrack>(target->handle, video, pixelAspect, main().start));
        std::cout << "video: " << avcodec_get_name(video->codecpar->codec_id) << ", copied\n";
    }

    OutputTrack* copySound(AVStream* stream) {
        return addTrack(
            std::make_unique<CopiedAudioTrack>(target->handle, stream, inputOf(stream).start));
    }

    OutputTrack* convertSound(AVStream* stream, ConvertedAudioTrack::Target kind) {
        return addTrack(std::make_unique<ConvertedAudioTrack>(target->handle, stream,
                                                              inputOf(stream).start, kind));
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

    // Takes the packets of all files in the order they are played, so that what belongs together
    // ends up close together.
    void readPackets() {
        for (const auto& input : inputs) {
            input->readNextPacket();
        }
        while (Input* input = earliestInput()) {
            const AVPacket* packet = input->packet.get();
            for (OutputTrack* track : input->tracksOfStream[packet->stream_index]) {
                track->addPacket(packet);
            }
            if (input == inputs.front().get()) {
                if (choice.captions.count(packet->stream_index)) {
                    addCaption(packet);
                }
                printProgress(packet);
            }
            input->readNextPacket();
        }
    }

    Input* earliestInput() const {
        Input* earliest = nullptr;
        for (const auto& input : inputs) {
            if (input->hasPacket && (!earliest || input->packetTime < earliest->packetTime)) {
                earliest = input.get();
            }
        }
        return earliest;
    }

    void addCaption(const AVPacket* packet) {
        if (packet->size == 0 || packet->pts == AV_NOPTS_VALUE || packet->duration <= 0) {
            return;
        }
        const AVStream* stream = source()->streams[packet->stream_index];
        const int64_t begin = main().sinceStart(packet->pts, stream->time_base) / 1000;
        const int64_t end =
            main().sinceStart(packet->pts + packet->duration, stream->time_base) / 1000;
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
            source()->duration <= 0) {
            return;
        }
        const int64_t done = main().sinceStart(packet->pts, followed->time_base);
        const int percent = static_cast<int>(100 * done / source()->duration);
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
        for (unsigned i = 0; i < source()->nb_chapters; i++) {
            const AVChapter* chapter = source()->chapters[i];
            const string name = metadataEntry(chapter->metadata, "title");
            const int64_t start = main().sinceStart(chapter->start, chapter->time_base) / 1000;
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

    const StreamChoice& choice;
    vector<std::unique_ptr<Input>> inputs;
    AVStream* video = nullptr;
    vector<AVStream*> sounds;

    std::unique_ptr<NewMp4> target;
    vector<std::unique_ptr<OutputTrack>> tracks;
    vector<Fallback> fallbacks;
    std::map<string, OutputTrack*> newestStereo;        // by language
    int shownPercent = -1;
    SourceExtras extras;
};

}  // namespace

SourceExtras repackage(const string& source, const string& target, const StreamChoice& choice) {
    return Repackager(source, target, choice).run();
}
