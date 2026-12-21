// Minimal companion hook dylib for macOS WeChat 4.x (arm64) rich anti-revoke tips.
// Preserves WeChat's original recall notice prefix untouched and appends the exact
// original text (full length, no truncation) or a concise media type summary.
//
// Privacy note: diagnostic log records metadata only (never chat message content).

#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <memory>
#include <pwd.h>
#include <string>
#include <unistd.h>

#ifndef WK_EXPECTED_BUILD
#define WK_EXPECTED_BUILD "270692"
#endif

#ifndef WK_OFF_PROCESS_REVOKE
#define WK_OFF_PROCESS_REVOKE 0x2d15f4cu
#endif
#ifndef WK_EXPECT_PROLOGUE
#define WK_EXPECT_PROLOGUE 0xa9ba6ffcu
#endif
#ifndef WK_OFF_DATA_SLOT
#define WK_OFF_DATA_SLOT 0x8db8200u
#endif
#ifndef WK_OFF_DYNAMIC_CAST
#define WK_OFF_DYNAMIC_CAST 0x680ae4cu
#endif
#ifndef WK_OFF_TI_SRC
#define WK_OFF_TI_SRC 0x8982bd0u
#endif
#ifndef WK_OFF_TI_DST
#define WK_OFF_TI_DST 0x8987d08u
#endif
#ifndef WK_OFF_GET_ACCT
#define WK_OFF_GET_ACCT 0x3d35cd8u
#endif
#ifndef WK_OFF_GET_SVC
#define WK_OFF_GET_SVC 0x3c4e910u
#endif
#ifndef WK_OFF_GET_MSG_MGR
#define WK_OFF_GET_MSG_MGR 0x236e330u
#endif
#ifndef WK_OFF_GET_MSG_BY_SVRID
#define WK_OFF_GET_MSG_BY_SVRID 0x2a15550u
#endif
#ifndef WK_OFF_MSG_DTOR
#define WK_OFF_MSG_DTOR 0x41feb30u
#endif

// Verified struct offsets for WeChat 4.2.1.100 (270692) arm64.
static constexpr size_t kWrapperContentPtrOff = 0x208;
static constexpr size_t kRevokeNewMsgIdOff = 0x1c8;
static constexpr size_t kRevokeReplaceMsgOff = 0x1d0;
static constexpr size_t kRevokeSessionOff = 0x1e8;

static constexpr size_t kMsgTypeOff = 0x0c;
static constexpr size_t kMsgContentOff = 0x118;
static constexpr size_t kOptMsgHasValueOff = 0x260;
static constexpr size_t kOptMsgBufSize = 0x268;

extern "C" {
void wk_process_revoke_shim(void *mgr, void *content_wrapper);
void wk_call_sret0(void *fn, void *sret);
void wk_call_sret1(void *fn, void *arg0, void *sret);
void wk_call_sret3(void *fn, void *arg0, const void *arg1, int64_t arg2, void *sret);

void *g_wk_orig_process_revoke = nullptr;
}

static uintptr_t g_wechat_slide = 0;
static std::atomic<bool> g_hook_installed{false};
#ifdef WK_TEST_HOOKS
static void *g_test_dyn_cast = nullptr;
static void *g_test_get_acct = nullptr;
static void *g_test_get_svc = nullptr;
static void *g_test_get_msg_mgr = nullptr;
static void *g_test_get_msg_by_svrid = nullptr;
static void *g_test_msg_dtor = nullptr;
#endif

struct LibcxxSharedPtr {
    void *ptr;
    void *ctrl;
};

static inline void wk_release_shared(LibcxxSharedPtr &sp) {
    if (!sp.ctrl) {
        sp.ptr = nullptr;
        return;
    }
    static_assert(sizeof(std::shared_ptr<void>) == sizeof(LibcxxSharedPtr), "Expected libc++ shared_ptr layout");
    auto *real = reinterpret_cast<std::shared_ptr<void> *>(&sp);
    real->reset();
}

static void wk_log(const char *fmt, ...) {
#ifdef WK_TEST_HOOKS
    (void)fmt;
    return;
#endif
    const char *home = std::getenv("HOME");
    if (!home || !*home) {
        struct passwd *pw = getpwuid(getuid());
        if (pw) {
            home = pw->pw_dir;
        }
    }
    if (!home || !*home) {
        return;
    }
    std::string path = std::string(home) + "/Library/Logs/wechat-keep-tip.log";
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        return;
    }
    FILE *fp = ::fdopen(fd, "a");
    if (!fp) {
        ::close(fd);
        return;
    }
    std::time_t now = std::time(nullptr);
    struct tm tbuf;
    localtime_r(&now, &tbuf);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tbuf);
    std::fprintf(fp, "[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(fp, fmt, ap);
    va_end(ap);
    std::fputc('\n', fp);
    std::fclose(fp);
}

static bool wk_ends_with(const std::string &s, const char *suffix) {
    size_t slen = std::strlen(suffix);
    return s.size() >= slen && std::memcmp(s.data() + s.size() - slen, suffix, slen) == 0;
}

static std::string wk_xml_decode_entities(const std::string &in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '&') {
            if (in.compare(i, 5, "&amp;") == 0) { out.push_back('&'); i += 4; continue; }
            if (in.compare(i, 4, "&lt;") == 0) { out.push_back('<'); i += 3; continue; }
            if (in.compare(i, 4, "&gt;") == 0) { out.push_back('>'); i += 3; continue; }
            if (in.compare(i, 6, "&quot;") == 0) { out.push_back('"'); i += 5; continue; }
            if (in.compare(i, 6, "&apos;") == 0) { out.push_back('\''); i += 5; continue; }
        }
        out.push_back(in[i]);
    }
    return out;
}

static std::string wk_xml_extract_tag(const std::string &xml, const char *tag) {
    std::string open = std::string("<") + tag + ">";
    std::string close = std::string("</") + tag + ">";
    size_t pos = xml.find(open);
    if (pos == std::string::npos) {
        return "";
    }
    pos += open.size();
    size_t end = xml.find(close, pos);
    if (end == std::string::npos) {
        return "";
    }
    std::string val = xml.substr(pos, end - pos);
    const char *cdata_open = "<![CDATA[";
    const char *cdata_close = "]]>";
    if (val.size() >= 12 &&
        std::memcmp(val.data(), cdata_open, 9) == 0 &&
        std::memcmp(val.data() + val.size() - 3, cdata_close, 3) == 0) {
        return val.substr(9, val.size() - 12);
    }
    return wk_xml_decode_entities(val);
}

static std::string wk_xml_extract_attr(const std::string &xml, const char *attr) {
    std::string key = std::string(attr) + "=\"";
    size_t search_from = 0;
    while (true) {
        size_t pos = xml.find(key, search_from);
        if (pos == std::string::npos) {
            return "";
        }
        if (pos > 0) {
            char prev = xml[pos - 1];
            if (!(prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r')) {
                search_from = pos + 1;
                continue;
            }
        }
        pos += key.size();
        size_t end = xml.find('"', pos);
        if (end == std::string::npos) {
            return "";
        }
        return wk_xml_decode_entities(xml.substr(pos, end - pos));
    }
}

static std::string wk_strip_group_sender_prefix(const std::string &session, const std::string &content) {
    if (!wk_ends_with(session, "@chatroom")) {
        return content;
    }
    size_t sep = content.find(":\n");
    if (sep == std::string::npos || sep == 0 || sep > 64) {
        return content;
    }
    for (size_t i = 0; i < sep; ++i) {
        unsigned char c = static_cast<unsigned char>(content[i]);
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '@';
        if (!ok) {
            return content;
        }
    }
    return content.substr(sep + 2);
}

// Pure formatter exposed for standalone unit testing without WeChat runtime.
std::string wk_format_recalled_summary(uint32_t msg_type, const std::string &session, const std::string &raw_content) {
    switch (msg_type) {
    case 1: {
        // User preference: exact full verbatim text (no truncation, no character modification).
        // Only strip WeChat's internal group wire header "<wxid>:\n" in @chatroom sessions.
        return wk_strip_group_sender_prefix(session, raw_content);
    }
    case 3:
        return "[图片]";
    case 34: {
        std::string ms_str = wk_xml_extract_attr(raw_content, "voicelength");
        if (!ms_str.empty()) {
            long ms = std::strtol(ms_str.c_str(), nullptr, 10);
            if (ms > 0) {
                long sec = (ms + 500) / 1000;
                if (sec < 1) {
                    sec = 1;
                }
                return "[语音 " + std::to_string(sec) + "\"]";
            }
        }
        return "[语音]";
    }
    case 42: {
        std::string nick = wk_xml_extract_attr(raw_content, "nickname");
        return nick.empty() ? "[名片]" : ("[名片: " + nick + "]");
    }
    case 43:
        return "[视频]";
    case 47:
        return "[表情]";
    case 48: {
        std::string label = wk_xml_extract_attr(raw_content, "label");
        return label.empty() ? "[位置]" : ("[位置: " + label + "]");
    }
    case 49: {
        std::string body = wk_strip_group_sender_prefix(session, raw_content);
        std::string type_str = wk_xml_extract_tag(body, "type");
        std::string title = wk_xml_extract_tag(body, "title");
        long app_type = type_str.empty() ? -1 : std::strtol(type_str.c_str(), nullptr, 10);
        switch (app_type) {
        case 5:
            return title.empty() ? "[链接]" : ("[链接: " + title + "]");
        case 6:
            return title.empty() ? "[文件]" : ("[文件: " + title + "]");
        case 19:
            return title.empty() ? "[聊天记录]" : ("[聊天记录: " + title + "]");
        case 33:
        case 36:
            return title.empty() ? "[小程序]" : ("[小程序: " + title + "]");
        case 51:
            return "[视频号]";
        case 57:
            return title.empty() ? "[引用]" : ("[引用: " + title + "]");
        default:
            return title.empty() ? "[卡片]" : ("[卡片: " + title + "]");
        }
    }
    case 50:
        return "[音视频通话]";
    case 10000:
    case 10002:
        return "[系统消息]";
    default:
        return "[消息类型 " + std::to_string(msg_type) + "]";
    }
}

struct SavedReplaceMsg {
    std::string *target;
    uint8_t orig_bytes[sizeof(std::string)];
    uint8_t temp_bytes[sizeof(std::string)];
};

static_assert(sizeof(std::string) == 24, "Expected libc++ 24-byte std::string ABI");

extern "C" void *wk_enrich_before_revoke(void * /*mgr*/, void *content_wrapper) {
    if (!g_wechat_slide || !content_wrapper) {
        return nullptr;
    }

    uint8_t *raw_ptr = *reinterpret_cast<uint8_t **>(
        reinterpret_cast<uint8_t *>(content_wrapper) + kWrapperContentPtrOff);
    if (!raw_ptr) {
        return nullptr;
    }

    using DynCastFn = void *(*)(const void *, const void *, const void *, ptrdiff_t);
#ifdef WK_TEST_HOOKS
    auto dyn_cast = reinterpret_cast<DynCastFn>(g_test_dyn_cast);
    const void *ti_src = nullptr;
    const void *ti_dst = nullptr;
#else
    auto dyn_cast = reinterpret_cast<DynCastFn>(g_wechat_slide + WK_OFF_DYNAMIC_CAST);
    const void *ti_src = reinterpret_cast<const void *>(g_wechat_slide + WK_OFF_TI_SRC);
    const void *ti_dst = reinterpret_cast<const void *>(g_wechat_slide + WK_OFF_TI_DST);
#endif
    uint8_t *rc = reinterpret_cast<uint8_t *>(dyn_cast(raw_ptr, ti_src, ti_dst, 0));
    if (!rc) {
        return nullptr;
    }

    int64_t newmsgid = *reinterpret_cast<int64_t *>(rc + kRevokeNewMsgIdOff);
    wk_log("revoke enter: newmsgid=%lld", static_cast<long long>(newmsgid));
    if (newmsgid <= 0) {
        return nullptr;
    }

    auto *session = reinterpret_cast<const std::string *>(rc + kRevokeSessionOff);
    auto *replacemsg = reinterpret_cast<std::string *>(rc + kRevokeReplaceMsgOff);

    LibcxxSharedPtr acct{nullptr, nullptr};
    LibcxxSharedPtr svc{nullptr, nullptr};
    LibcxxSharedPtr msg_mgr{nullptr, nullptr};

#ifdef WK_TEST_HOOKS
    void *fn_get_acct = g_test_get_acct;
    void *fn_get_svc = g_test_get_svc;
    void *fn_get_msg_mgr = g_test_get_msg_mgr;
    void *fn_get_msg_by_svrid = g_test_get_msg_by_svrid;
    void *fn_msg_dtor = g_test_msg_dtor;
#else
    void *fn_get_acct = reinterpret_cast<void *>(g_wechat_slide + WK_OFF_GET_ACCT);
    void *fn_get_svc = reinterpret_cast<void *>(g_wechat_slide + WK_OFF_GET_SVC);
    void *fn_get_msg_mgr = reinterpret_cast<void *>(g_wechat_slide + WK_OFF_GET_MSG_MGR);
    void *fn_get_msg_by_svrid = reinterpret_cast<void *>(g_wechat_slide + WK_OFF_GET_MSG_BY_SVRID);
    void *fn_msg_dtor = reinterpret_cast<void *>(g_wechat_slide + WK_OFF_MSG_DTOR);
#endif

    wk_call_sret0(fn_get_acct, &acct);
    if (!acct.ptr) {
        wk_release_shared(acct);
        return nullptr;
    }
    wk_call_sret1(fn_get_svc, acct.ptr, &svc);
    if (!svc.ptr) {
        wk_release_shared(svc);
        wk_release_shared(acct);
        return nullptr;
    }
    wk_call_sret1(fn_get_msg_mgr, svc.ptr, &msg_mgr);
    if (!msg_mgr.ptr) {
        wk_release_shared(msg_mgr);
        wk_release_shared(svc);
        wk_release_shared(acct);
        return nullptr;
    }

    alignas(16) uint8_t opt_msg[kOptMsgBufSize];
    std::memset(opt_msg, 0, sizeof(opt_msg));
    wk_call_sret3(fn_get_msg_by_svrid, msg_mgr.ptr, session, newmsgid, opt_msg);

    wk_release_shared(msg_mgr);
    wk_release_shared(svc);
    wk_release_shared(acct);

    bool found = opt_msg[kOptMsgHasValueOff] != 0;
    if (!found) {
        wk_log("revoke miss: newmsgid=%lld found=0", static_cast<long long>(newmsgid));
        return nullptr;
    }

    uint32_t msg_type = *reinterpret_cast<uint32_t *>(opt_msg + kMsgTypeOff);
    const auto *msg_content = reinterpret_cast<const std::string *>(opt_msg + kMsgContentOff);
    std::string summary = wk_format_recalled_summary(msg_type, *session, *msg_content);

    using MsgDtorFn = void (*)(void *);
    auto msg_dtor = reinterpret_cast<MsgDtorFn>(fn_msg_dtor);
    msg_dtor(opt_msg);

    if (summary.empty()) {
        wk_log("revoke empty summary: msg_type=%u newmsgid=%lld", msg_type, static_cast<long long>(newmsgid));
        return nullptr;
    }

    // Preserve WeChat's original replacemsg prefix verbatim and append ": " + summary.
    std::string enriched = replacemsg->empty() ? summary : (*replacemsg + ": " + summary);

    auto *saved = static_cast<SavedReplaceMsg *>(std::malloc(sizeof(SavedReplaceMsg)));
    if (!saved) {
        return nullptr;
    }
    saved->target = replacemsg;
    std::memcpy(saved->orig_bytes, static_cast<const void *>(replacemsg), sizeof(std::string));
    std::memcpy(saved->temp_bytes, static_cast<const void *>(&enriched), sizeof(std::string));
    std::memcpy(static_cast<void *>(replacemsg), saved->temp_bytes, sizeof(std::string));
    // Disarm local enriched string so its buffer stays alive until wk_restore_after_revoke.
    std::memset(static_cast<void *>(&enriched), 0, sizeof(std::string));

    wk_log(
        "revoke enriched: msg_type=%u newmsgid=%lld summary_len=%zu",
        msg_type,
        static_cast<long long>(newmsgid),
        summary.size());
    return saved;
}

extern "C" void wk_restore_after_revoke(void *saved_ptr) {
    if (!saved_ptr) {
        return;
    }
    auto *saved = static_cast<SavedReplaceMsg *>(saved_ptr);
    std::memcpy(static_cast<void *>(saved->target), saved->orig_bytes, sizeof(std::string));
    std::string to_destroy;
    std::memcpy(static_cast<void *>(&to_destroy), saved->temp_bytes, sizeof(std::string));
    std::free(saved);
    // to_destroy destructor cleanly frees the temporary buffer we allocated.
}

static uint64_t wk_read_be(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

// Bounds-checked minimal bplist00 reader extracting one top-level ASCII string key.
static bool wk_bplist_get_string(const std::string &buf, const char *target_key, std::string &out) {
    if (buf.size() < 40 || std::memcmp(buf.data(), "bplist00", 8) != 0) {
        return false;
    }
    const auto *data = reinterpret_cast<const uint8_t *>(buf.data());
    const size_t total = buf.size();
    const uint8_t *trailer = data + total - 32;
    const size_t off_int_sz = trailer[6];
    const size_t ref_sz = trailer[7];
    const uint64_t num_objs = wk_read_be(trailer + 8, 8);
    const uint64_t top_obj = wk_read_be(trailer + 16, 8);
    const uint64_t off_tbl = wk_read_be(trailer + 24, 8);
    if (off_int_sz == 0 || off_int_sz > 8 || ref_sz == 0 || ref_sz > 8 || num_objs == 0 || top_obj >= num_objs) {
        return false;
    }
    if (off_tbl >= total - 32 || num_objs > (total - 32 - off_tbl) / off_int_sz) {
        return false;
    }
    auto obj_offset = [&](uint64_t idx, size_t &off_out) -> bool {
        if (idx >= num_objs) {
            return false;
        }
        size_t pos = static_cast<size_t>(off_tbl) + static_cast<size_t>(idx) * off_int_sz;
        if (pos + off_int_sz > total - 32) {
            return false;
        }
        uint64_t o = wk_read_be(data + pos, off_int_sz);
        if (o >= off_tbl) {
            return false;
        }
        off_out = static_cast<size_t>(o);
        return true;
    };
    auto read_len = [&](size_t &pos, uint8_t low_nibble, size_t &len_out) -> bool {
        if (low_nibble < 0xF) {
            len_out = low_nibble;
            return true;
        }
        if (pos >= off_tbl) {
            return false;
        }
        uint8_t marker = data[pos++];
        if ((marker & 0xF0) != 0x10) {
            return false;
        }
        size_t int_bytes = 1u << (marker & 0x0F);
        if (int_bytes > 8 || pos + int_bytes > off_tbl) {
            return false;
        }
        uint64_t lv = wk_read_be(data + pos, int_bytes);
        pos += int_bytes;
        if (lv > total) {
            return false;
        }
        len_out = static_cast<size_t>(lv);
        return true;
    };
    auto read_ascii = [&](uint64_t idx, std::string &str_out) -> bool {
        size_t pos = 0;
        if (!obj_offset(idx, pos) || pos >= off_tbl) {
            return false;
        }
        uint8_t marker = data[pos++];
        if ((marker & 0xF0) != 0x50) {
            return false;
        }
        size_t slen = 0;
        if (!read_len(pos, marker & 0x0F, slen) || pos + slen > off_tbl) {
            return false;
        }
        str_out.assign(reinterpret_cast<const char *>(data + pos), slen);
        return true;
    };

    size_t dpos = 0;
    if (!obj_offset(top_obj, dpos) || dpos >= off_tbl) {
        return false;
    }
    uint8_t dmarker = data[dpos++];
    if ((dmarker & 0xF0) != 0xD0) {
        return false;
    }
    size_t count = 0;
    if (!read_len(dpos, dmarker & 0x0F, count)) {
        return false;
    }
    if (count > (off_tbl - dpos) / (2 * ref_sz)) {
        return false;
    }
    const size_t tlen = std::strlen(target_key);
    for (size_t i = 0; i < count; ++i) {
        uint64_t kref = wk_read_be(data + dpos + i * ref_sz, ref_sz);
        std::string key;
        if (read_ascii(kref, key) && key.size() == tlen && std::memcmp(key.data(), target_key, tlen) == 0) {
            uint64_t vref = wk_read_be(data + dpos + (count + i) * ref_sz, ref_sz);
            return read_ascii(vref, out);
        }
    }
    return false;
}

static bool wk_xml_get_string(const std::string &xml, const char *target_key, std::string &out) {
    std::string key = std::string("<key>") + target_key + "</key>";
    size_t kpos = xml.find(key);
    if (kpos == std::string::npos) {
        return false;
    }
    size_t search = kpos + key.size();
    size_t next_key = xml.find("<key>", search);
    size_t s_open = xml.find("<string>", search);
    if (s_open == std::string::npos || (next_key != std::string::npos && s_open > next_key)) {
        return false;
    }
    s_open += 8;
    size_t s_close = xml.find("</string>", s_open);
    if (s_close == std::string::npos) {
        return false;
    }
    out = xml.substr(s_open, s_close - s_open);
    return true;
}

static bool wk_check_bundle_version() {
    // Pure POSIX/dyld Info.plist read supporting both bplist00 and XML formats
    // (avoids Foundation/ObjC initialization recursion inside dyld constructors).
    uint32_t sz = 0;
    _NSGetExecutablePath(nullptr, &sz);
    if (sz == 0) {
        wk_log("build check failed: empty executable path size");
        return false;
    }
    std::string exe(sz, '\0');
    if (_NSGetExecutablePath(&exe[0], &sz) != 0) {
        wk_log("build check failed: _NSGetExecutablePath error");
        return false;
    }
    exe.resize(std::strlen(exe.c_str()));
    size_t marker = exe.rfind("/Contents/MacOS/");
    if (marker == std::string::npos) {
        wk_log("build check failed: unexpected executable layout");
        return false;
    }
    std::string plist_path = exe.substr(0, marker) + "/Contents/Info.plist";
    FILE *fp = std::fopen(plist_path.c_str(), "rb");
    if (!fp) {
        wk_log("build check failed: cannot open Info.plist");
        return false;
    }
    std::string raw;
    char chunk[4096];
    size_t n;
    while ((n = std::fread(chunk, 1, sizeof(chunk), fp)) > 0 && raw.size() < 262144) {
        raw.append(chunk, n);
    }
    std::fclose(fp);

    std::string ver;
    bool ok = (raw.size() >= 8 && std::memcmp(raw.data(), "bplist00", 8) == 0)
        ? wk_bplist_get_string(raw, "CFBundleVersion", ver)
        : wk_xml_get_string(raw, "CFBundleVersion", ver);
    if (!ok) {
        wk_log("build check failed: CFBundleVersion missing or unparseable (len=%zu)", raw.size());
        return false;
    }
    if (ver != WK_EXPECTED_BUILD) {
        wk_log("build mismatch: running=%s expected=%s (fail-closed, hook disabled)", ver.c_str(), WK_EXPECTED_BUILD);
        return false;
    }
    return true;
}

static void wk_on_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (g_hook_installed.load(std::memory_order_acquire)) {
        return;
    }
    Dl_info info{};
    if (!dladdr(mh, &info) || !info.dli_fname) {
        return;
    }
    const char *suffix = "/Contents/Resources/wechat.dylib";
    size_t nlen = std::strlen(info.dli_fname);
    size_t slen = std::strlen(suffix);
    if (nlen < slen || std::strcmp(info.dli_fname + nlen - slen, suffix) != 0) {
        return;
    }
    uintptr_t slide = static_cast<uintptr_t>(vmaddr_slide);
#if WK_EXPECT_PROLOGUE != 0
    uint32_t actual_prologue = *reinterpret_cast<const uint32_t *>(slide + WK_OFF_PROCESS_REVOKE);
    if (actual_prologue != WK_EXPECT_PROLOGUE) {
        wk_log("prologue mismatch at processRevokeContent: got=0x%08x expected=0x%08x (fail-closed)", actual_prologue, WK_EXPECT_PROLOGUE);
        return;
    }
#endif
    bool expected = false;
    if (!g_hook_installed.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }
    g_wechat_slide = slide;
    g_wk_orig_process_revoke = reinterpret_cast<void *>(slide + WK_OFF_PROCESS_REVOKE);
    auto *slot = reinterpret_cast<std::atomic<uint64_t> *>(slide + WK_OFF_DATA_SLOT);
    slot->store(static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&wk_process_revoke_shim)), std::memory_order_release);
    wk_log("hook installed: build=%s slide=0x%lx", WK_EXPECTED_BUILD, static_cast<unsigned long>(slide));
}

__attribute__((constructor))
static void wk_init() {
#ifdef WK_NO_AUTOINIT
    return;
#endif
    if (!wk_check_bundle_version()) {
        return;
    }
    // Register add-image callback so dyld notifies us both for already-loaded images
    // and when libwxld.dylib finishes dlopen()ing Contents/Resources/wechat.dylib.
    _dyld_register_func_for_add_image(wk_on_image_added);
    if (!g_hook_installed.load(std::memory_order_acquire)) {
        wk_log("waiting for wechat.dylib via dyld add-image callback (build=%s)", WK_EXPECTED_BUILD);
    }
}
