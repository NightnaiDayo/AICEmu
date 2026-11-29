#include "main.h"

#include <android/dlext.h>
#include <dobby.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <link.h>
#include <thread>

namespace {
constexpr char kTag[] = "AICEmu-pmmtool";
constexpr char kSetConfigSymbol[] = "_Z23nfa_dm_check_set_confighPhb";
constexpr char kEnableProperty[] = "tmp.AICEmu.loadPmmtool";
constexpr uint8_t kTargetPmm[8] = {0x00, 0xF1, 0x00, 0x00, 0x00, 0x01, 0x43, 0x00};

using SetConfig = void *(*)(uint8_t, uint8_t *, int);
using AndroidDlopenExt = void *(*)(const char *, int, const android_dlextinfo *);

SetConfig originalSetConfig = nullptr;
AndroidDlopenExt originalAndroidDlopenExt = nullptr;
std::atomic<bool> hookInstalled{false};
std::atomic<bool> hookAttemptInProgress{false};
std::atomic<bool> loaderHookInstalled{false};
thread_local bool insideAndroidDlopenHook = false;
void *pinnedNfcLibraryHandle = nullptr;

bool resolveAndHook(bool verbose);

void logHex(const char *prefix, const uint8_t *data, size_t length) {
    char text[48 * 3 + 1] = {};
    const size_t count = std::min(length, static_cast<size_t>(48));
    for (size_t i = 0; i < count; ++i) {
        std::snprintf(text + i * 3, sizeof(text) - i * 3, "%02X%s", data[i],
                      i + 1 == count ? "" : " ");
    }
    __android_log_print(ANDROID_LOG_ERROR, kTag, "%s%s", prefix, text);
}

bool rewriteEnabled() {
    char value[PROP_VALUE_MAX] = {};
    const int length = __system_property_get(kEnableProperty, value);
    return length > 0 && (std::strcmp(value, "true") == 0 || std::strcmp(value, "1") == 0);
}

void logPmm(const char *label, const uint8_t value[8]) {
    char hex[17] = {};
    for (int i = 0; i < 8; ++i) {
        std::snprintf(hex + i * 2, sizeof(hex) - i * 2, "%02X", value[i]);
    }
    __android_log_print(ANDROID_LOG_ERROR, kTag, "%s%s", label, hex);
}

void *hookedSetConfig(uint8_t length, uint8_t *tlv, int appInit) {
    char prefix[80] = {};
    std::snprintf(prefix, sizeof(prefix), "set_config len=%u init=%d: ", length, appInit);
    if (tlv == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "%snull TLV", prefix);
        return originalSetConfig == nullptr ? nullptr : originalSetConfig(length, tlv, appInit);
    }
    logHex(prefix, tlv, length);

    struct Match {
        size_t offset;
        const char *kind;
    } matches[128] = {};
    size_t matchCount = 0;
    size_t offset = 0;

    while (offset + 2 <= length) {
        const uint8_t type = tlv[offset];
        const uint8_t valueLength = tlv[offset + 1];
        const size_t valueOffset = offset + 2;
        if (valueOffset + valueLength > length) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                "Malformed TLV offset=%zu type=%02X len=%u remaining=%u", offset, type,
                valueLength, static_cast<unsigned>(length - valueOffset));
            break;
        }

        if (type == 0x51 && valueLength == 8 &&
            matchCount < sizeof(matches) / sizeof(matches[0])) {
            matches[matchCount++] = {valueOffset, "TLV 51/08"};
        }

        // Vendor layout: 40 12 [system code:2][IDm:8][PMm:8] 53 02 01 00 55 01 01
        if (type == 0x40 && valueLength == 0x12) {
            const size_t pmmOffset = valueOffset + 10;
            const size_t trailerOffset = valueOffset + valueLength;
            const uint8_t expectedTrailer[7] = {0x53, 0x02, 0x01, 0x00, 0x55, 0x01, 0x01};
            if (pmmOffset + sizeof(kTargetPmm) <= trailerOffset &&
                trailerOffset + sizeof(expectedTrailer) <= length &&
                std::memcmp(tlv + trailerOffset, expectedTrailer, sizeof(expectedTrailer)) == 0 &&
                matchCount < sizeof(matches) / sizeof(matches[0])) {
                matches[matchCount++] = {pmmOffset, "fixed 40/12"};
            }
        }
        offset = valueOffset + valueLength;
    }

    uint8_t patchedTlv[256] = {};
    uint8_t *forwardedTlv = tlv;
    if (matchCount > 0 && rewriteEnabled()) {
        std::memcpy(patchedTlv, tlv, length);
        for (size_t i = 0; i < matchCount; ++i) {
            uint8_t previous[8] = {};
            std::memcpy(previous, patchedTlv + matches[i].offset, sizeof(previous));
            std::memcpy(patchedTlv + matches[i].offset, kTargetPmm, sizeof(kTargetPmm));
            __android_log_print(ANDROID_LOG_ERROR, kTag, "Set Pmm Found (%s)", matches[i].kind);
            logPmm("old PMm=", previous);
            logPmm("new PMm=", kTargetPmm);
        }
        forwardedTlv = patchedTlv;
    } else if (matchCount > 0) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
            "PMm field found, but %s is disabled", kEnableProperty);
    } else {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "No supported PMm field found");
    }

    if (originalSetConfig == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "Original set_config function is null");
        return nullptr;
    }
    return originalSetConfig(length, forwardedTlv, appInit);
}

int searchNfcModules(dl_phdr_info *info, size_t, void *opaque) {
    auto **result = static_cast<void **>(opaque);
    const char *path = info->dlpi_name;
    if (path == nullptr || path[0] == '\0' || std::strstr(path, "nfc") == nullptr) return 0;
    void *address = DobbySymbolResolver(path, kSetConfigSymbol);
    if (address != nullptr) {
        *result = address;
        return 1;
    }
    const char *baseName = std::strrchr(path, '/');
    address = DobbySymbolResolver(baseName == nullptr ? path : baseName + 1, kSetConfigSymbol);
    if (address != nullptr) {
        *result = address;
        return 1;
    }
    return 0;
}

void *resolveTargetSymbol(bool verbose) {
    void *address = DobbySymbolResolver(nullptr, kSetConfigSymbol);
    if (address != nullptr) return address;

    if (verbose) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
            "DobbySymbolResolver could not resolve %s globally", kSetConfigSymbol);
    }

    void *handle = dlopen("libnfc-nci.so", RTLD_NOW | RTLD_NOLOAD);
    if (handle != nullptr) {
        address = dlsym(handle, kSetConfigSymbol);
        if (address != nullptr) {
            pinnedNfcLibraryHandle = handle;
            if (verbose) {
                __android_log_print(ANDROID_LOG_ERROR, kTag,
                    "dlsym(libnfc-nci.so, %s) resolved at %p", kSetConfigSymbol, address);
            }
            return address;
        }
        dlclose(handle);
        if (verbose) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                "dlsym(libnfc-nci.so, %s) failed", kSetConfigSymbol);
        }
    } else if (verbose) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "dlopen(libnfc-nci.so) failed: %s", dlerror());
    }

    dl_iterate_phdr(searchNfcModules, &address);
    return address;
}

bool resolveAndHook(bool verbose) {
    if (hookInstalled.load()) return true;
    bool expected = false;
    if (!hookAttemptInProgress.compare_exchange_strong(expected, true)) return false;
    struct AttemptGuard {
        std::atomic<bool> &active;
        ~AttemptGuard() { active.store(false); }
    } guard{hookAttemptInProgress};

    void *address = resolveTargetSymbol(verbose);
    if (address == nullptr) return false;
    __android_log_print(ANDROID_LOG_ERROR, kTag, "Target %s at %p", kSetConfigSymbol, address);

    const int status = DobbyHook(address, reinterpret_cast<dobby_dummy_func_t>(hookedSetConfig),
        reinterpret_cast<dobby_dummy_func_t *>(&originalSetConfig));
    __android_log_print(ANDROID_LOG_ERROR, kTag,
        "DobbyHook status=%d original=%p", status, reinterpret_cast<void *>(originalSetConfig));
    if (status == 0 && originalSetConfig != nullptr) {
        hookInstalled.store(true);
        __android_log_print(ANDROID_LOG_ERROR, kTag, "Native set_config hook installed");
        return true;
    }
    __android_log_print(ANDROID_LOG_ERROR, kTag, "DobbyHook failed");
    return false;
}

void *hookedAndroidDlopenExt(const char *filename, int flags, const android_dlextinfo *extinfo) {
    if (originalAndroidDlopenExt == nullptr) return nullptr;
    if (insideAndroidDlopenHook) return originalAndroidDlopenExt(filename, flags, extinfo);

    insideAndroidDlopenHook = true;
    void *handle = originalAndroidDlopenExt(filename, flags, extinfo);
    if (filename != nullptr && std::strstr(filename, "nfc") != nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "NFC library loaded: %s", filename);
        resolveAndHook(true);
    }
    insideAndroidDlopenHook = false;
    return handle;
}

bool installLoaderHook() {
    if (loaderHookInstalled.load()) return true;
    void *address = DobbySymbolResolver(nullptr, "android_dlopen_ext");
    if (address == nullptr) {
        void *handle = dlopen("libdl.so", RTLD_NOW);
        if (handle != nullptr) address = dlsym(handle, "android_dlopen_ext");
    }
    if (address == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
            "Could not resolve android_dlopen_ext; retry loop remains active");
        return false;
    }

    const int status = DobbyHook(address, reinterpret_cast<dobby_dummy_func_t>(hookedAndroidDlopenExt),
        reinterpret_cast<dobby_dummy_func_t *>(&originalAndroidDlopenExt));
    __android_log_print(ANDROID_LOG_ERROR, kTag,
        "android_dlopen_ext hook status=%d original=%p", status,
        reinterpret_cast<void *>(originalAndroidDlopenExt));
    if (status == 0 && originalAndroidDlopenExt != nullptr) {
        loaderHookInstalled.store(true);
        return true;
    }
    return false;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    __android_log_print(ANDROID_LOG_ERROR, kTag, "JNI_OnLoad entered");
    JNIEnv *env = nullptr;
    if (vm == nullptr || vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "JNI_OnLoad could not get JNIEnv");
        return JNI_ERR;
    }

    if (!resolveAndHook(true)) {
        installLoaderHook();
        std::thread([] {
            for (int attempt = 0; attempt < 200 && !hookInstalled.load(); ++attempt) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                resolveAndHook(false);
            }
            if (!hookInstalled.load()) {
                __android_log_print(ANDROID_LOG_ERROR, kTag,
                    "Target symbol was not hooked within 10 seconds");
            }
        }).detach();
    }
    return JNI_VERSION_1_6;
}
