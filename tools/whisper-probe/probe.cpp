// Times whisper.cpp transcriptions with the decoding parameters of the app's
// local mode, so CPU and GPU backends can be compared on one device.
//
// Usage: whisper-probe <model.bin> <cpu|gpu> <warm-runs> [--flash] [--lang <code|auto>]
//                      [--threads <1..64>] <audio.wav>...
// Defaults: automatic language and whisper's thread default (min(4, cores)).
// Audio: RIFF/WAVE, 16-bit PCM, mono, 16000 Hz.
// Output: one JSON object per line on stdout; whisper.cpp logs go to stderr.

#include "whisper.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

double ms_since(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

uint32_t le32(const unsigned char *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

uint16_t le16(const unsigned char *p) {
    return uint16_t(p[0] | (p[1] << 8));
}

bool read_wav(const char *path, std::vector<float> &samples, std::string &error) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        error = "cannot open";
        return false;
    }
    std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (bytes.size() < 12 || std::memcmp(bytes.data(), "RIFF", 4) != 0 || std::memcmp(bytes.data() + 8, "WAVE", 4) != 0) {
        error = "not RIFF/WAVE";
        return false;
    }
    bool have_format = false;
    size_t pos = 12;
    while (pos + 8 <= bytes.size()) {
        const unsigned char *chunk = bytes.data() + pos;
        const uint32_t size = le32(chunk + 4);
        const size_t body = pos + 8;
        if (body + size > bytes.size()) {
            error = "truncated chunk";
            return false;
        }
        if (std::memcmp(chunk, "fmt ", 4) == 0 && size >= 16) {
            const unsigned char *f = bytes.data() + body;
            if (le16(f) != 1 || le16(f + 2) != 1 || le32(f + 4) != WHISPER_SAMPLE_RATE || le16(f + 14) != 16) {
                error = "need 16-bit PCM mono 16 kHz";
                return false;
            }
            have_format = true;
        } else if (std::memcmp(chunk, "data", 4) == 0) {
            if (!have_format) {
                error = "data before fmt";
                return false;
            }
            const size_t count = size / 2;
            samples.resize(count);
            for (size_t i = 0; i < count; ++i) {
                const int16_t value = int16_t(le16(bytes.data() + body + 2 * i));
                samples[i] = float(value) / 32768.0f;
            }
            return count > 0;
        }
        pos = body + size + (size & 1);
    }
    error = "no data chunk";
    return false;
}

std::string json_escape(const std::string &text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += char(c);
                }
        }
    }
    return out;
}

// Mirrors the local mode: greedy, temperature fallback, no carried context,
// anti-hallucination thresholds; language and threads as given (see Usage).
whisper_full_params app_params(const char *language, int threads) {
    whisper_full_params p = whisper_full_default_params(WHISPER_SAMPLING_GREEDY);
    p.greedy.best_of = 1;
    p.print_special = false;
    p.print_progress = false;
    p.print_realtime = false;
    p.print_timestamps = false;
    p.no_context = true;
    p.temperature = 0.0f;
    p.temperature_inc = 0.2f;
    p.entropy_thold = 2.4f;
    p.logprob_thold = -1.0f;
    p.no_speech_thold = 0.6f;
    p.suppress_blank = true;
    p.suppress_nst = true;
    p.language = language;
    if (threads > 0) {
        p.n_threads = threads;
    }
    return p;
}

}  // namespace

int main(int argc, char **argv) {
    if (argc < 5) {
        std::fprintf(stderr, "usage: %s <model.bin> <cpu|gpu> <warm-runs> [--flash] [--lang <code|auto>] [--threads <n>] <audio.wav>...\n", argv[0]);
        return 2;
    }
    const char *model = argv[1];
    const std::string device = argv[2];
    if (device != "cpu" && device != "gpu") {
        std::fprintf(stderr, "device must be cpu or gpu\n");
        return 2;
    }
    const int warm_runs = std::atoi(argv[3]);
    if (warm_runs < 0 || warm_runs > 20) {
        std::fprintf(stderr, "warm-runs must be 0..20\n");
        return 2;
    }
    int first_audio = 4;
    bool flash = false;
    std::string language = "auto";
    int threads = 0;
    while (first_audio < argc && std::strncmp(argv[first_audio], "--", 2) == 0) {
        const std::string opt = argv[first_audio];
        if (opt == "--flash") {
            flash = true;
            first_audio += 1;
        } else if (opt == "--lang" && first_audio + 1 < argc) {
            language = argv[first_audio + 1];
            if (language != "auto" && whisper_lang_id(language.c_str()) < 0) {
                std::fprintf(stderr, "unknown language %s\n", language.c_str());
                return 2;
            }
            first_audio += 2;
        } else if (opt == "--threads" && first_audio + 1 < argc) {
            threads = std::atoi(argv[first_audio + 1]);
            if (threads < 1 || threads > 64) {
                std::fprintf(stderr, "threads must be 1..64\n");
                return 2;
            }
            first_audio += 2;
        } else {
            std::fprintf(stderr, "unknown option %s\n", opt.c_str());
            return 2;
        }
    }
    if (first_audio >= argc) {
        std::fprintf(stderr, "no audio files given\n");
        return 2;
    }

    whisper_context_params cparams = whisper_context_default_params();
    cparams.use_gpu = device == "gpu";
    cparams.flash_attn = flash;
    cparams.gpu_device = 0;

    const auto load_start = Clock::now();
    whisper_context *ctx = whisper_init_from_file_with_params(model, cparams);
    const double load_ms = ms_since(load_start);
    if (ctx == nullptr) {
        std::printf("{\"event\":\"load\",\"ok\":false,\"device\":\"%s\"}\n", device.c_str());
        return 1;
    }
    std::printf("{\"event\":\"load\",\"ok\":true,\"device\":\"%s\",\"flash_attn\":%s,\"language\":\"%s\",\"load_ms\":%.1f,\"hw_threads\":%u,\"system\":\"%s\"}\n",
                device.c_str(), flash ? "true" : "false", json_escape(language).c_str(), load_ms, std::thread::hardware_concurrency(),
                json_escape(whisper_print_system_info()).c_str());
    std::fflush(stdout);

    int failures = 0;
    for (int a = first_audio; a < argc; ++a) {
        std::vector<float> samples;
        std::string error;
        if (!read_wav(argv[a], samples, error)) {
            std::printf("{\"event\":\"audio\",\"ok\":false,\"file\":\"%s\",\"error\":\"%s\"}\n",
                        json_escape(argv[a]).c_str(), json_escape(error).c_str());
            ++failures;
            continue;
        }
        const double audio_s = double(samples.size()) / WHISPER_SAMPLE_RATE;
        // Run 0 is the first (cold) transcription after loading; the rest are warm.
        for (int run = 0; run <= warm_runs; ++run) {
            whisper_full_params params = app_params(language.c_str(), threads);
            const auto start = Clock::now();
            const int rc = whisper_full(ctx, params, samples.data(), int(samples.size()));
            const double ms = ms_since(start);
            std::string text;
            const char *lang = rc == 0 ? whisper_lang_str(whisper_full_lang_id(ctx)) : nullptr;
            if (lang == nullptr) {
                lang = "";
            }
            if (rc == 0) {
                const int segments = whisper_full_n_segments(ctx);
                for (int s = 0; s < segments; ++s) {
                    text += whisper_full_get_segment_text(ctx, s);
                }
            } else {
                ++failures;
            }
            std::printf("{\"event\":\"run\",\"ok\":%s,\"file\":\"%s\",\"run\":%d,\"threads\":%d,\"audio_s\":%.3f,\"ms\":%.1f,\"rtf\":%.4f,\"lang\":\"%s\",\"text\":\"%s\"}\n",
                        rc == 0 ? "true" : "false", json_escape(argv[a]).c_str(), run, params.n_threads, audio_s, ms,
                        ms / 1000.0 / audio_s, lang, json_escape(text).c_str());
            std::fflush(stdout);
        }
    }
    whisper_print_timings(ctx);
    whisper_free(ctx);
    return failures == 0 ? 0 : 1;
}
