#include "ffmpeg.hpp"

#include "common.hpp"

using std::string;

void requireFFmpeg(int result, const string& action) {
    if (result >= 0) {
        return;
    }
    char reason[AV_ERROR_MAX_STRING_SIZE] = {0};
    av_strerror(result, reason, sizeof(reason));
    fail(action + ": " + reason);
}

MediaInput::MediaInput(const string& path, AVDictionary* options) {
    av_log_set_level(AV_LOG_FATAL);
    const int opened = avformat_open_input(&context, path.c_str(), nullptr, &options);
    av_dict_free(&options);
    requireFFmpeg(opened, "cannot read " + path);

    const int understood = avformat_find_stream_info(context, nullptr);
    if (understood < 0) {
        avformat_close_input(&context);
    }
    requireFFmpeg(understood, "cannot read " + path);
}

MediaInput::~MediaInput() {
    avformat_close_input(&context);
}

string metadataEntry(const AVDictionary* metadata, const char* name) {
    const AVDictionaryEntry* entry = av_dict_get(metadata, name, nullptr, 0);
    return entry ? entry->value : "";
}

bool isCover(const AVStream* stream) {
    const bool isPicture = stream->disposition & AV_DISPOSITION_ATTACHED_PIC;
    const bool belongsToChapter = stream->disposition & AV_DISPOSITION_TIMED_THUMBNAILS;
    return isPicture && !belongsToChapter;
}
