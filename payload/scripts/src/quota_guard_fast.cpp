// AntiLimity v0.1.0 (QuotaGuard) — Portable Native C++20 x64 Fast-Path Hook Dispatcher
// Compiled strictly with MSVC:
//   cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 quota_guard_fast.cpp /link winsqlite3.lib bcrypt.lib
// Exact 3-DLL PE imports: winsqlite3.dll, bcrypt.dll, KERNEL32.dll (zero VC++ Redist, zero user paths).
//
// Capabilities (AntiLimity v0.1.0 — ACE + QuotaGuard):
//   1. Fail-Closed PreToolUse Fast-Pass (mcp_ace_read, mcp_ace_grep, mcp_ace_graph, mcp_ace_vm,
//      mcp_ace_exec, mcp_ace_media, read_file, edit_file):
//      - Canonical key-sorted UTF-8 JSON SHA-256 loop-breaker (byte-identical to Python
//        separators=(",",":")), fail-closed on ANY float token, duplicate keys, invalid surrogates.
//      - Strict branch-jail parity (blocking omitted/empty branch_id on jailed mcp_ace_vm),
//        caller_is_ro DEFAULT -1 fail-closed on mcp_ace_exec, Cyrillic-safe NormalizeWinPathLowerUtf8
//        + text_reads tracking on read_file, transcript-head [ACE_BRANCH_JAIL:] check.
//   2. Velocity-Aware Predictive Pre-Cliff Telemetry (PreInvocation):
//      - Reads transcript_full.jsonl with 1 MiB tail (fallback to transcript.jsonl only if absent).
//      - Persists rolling (last_pr_step, last_pt, delta_1, delta_2, delta_3, cliff_alert_level,
//        cliff_alert_cp) in conv_state SQLite; enforces GATE 2B Guardrail #2 (pr_step <= effective_cp
//        compaction reset, zero false alerts) and same-pr_step dedup.
//      - Consumes ready pending_edit_diags errors into PreInvocation.injectSteps (0 tokens when clean).
//   3. Detached Async PostToolUse(edit_file) -> PreInvocation.injectSteps Piggyback:
//      - GetSystemTimePreciseAsFileTime + BEGIN IMMEDIATE monotonic MAX(?, COALESCE(old,0)+1) on
//        pending_edit_diags & ON CONFLICT(norm_path) DO UPDATE on ace_state.db file_mutations.
//      - Detached CreateProcessW with explicit lpApplicationName & CommandLineToArgvW quoting.
//
// Strictly fail-open via Win32 SEH + C++ catch(...): NEVER blocks or crashes Antigravity.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <winsqlite/winsqlite3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#pragma comment(lib, "winsqlite3.lib")
#pragma comment(lib, "bcrypt.lib")

namespace {

// ============================================================================
// Low-level Win32 I/O & Portable Dynamic Path Utilities (Zero Hardcoded Paths)
// ============================================================================

void WriteStdoutRaw(std::string_view s) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut && hOut != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hOut, s.data(), static_cast<DWORD>(s.size()), &written, nullptr);
    }
}

std::string ReadAllStdin(bool& truncated) {
    truncated = false;
    std::string out;
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    if (!hIn || hIn == INVALID_HANDLE_VALUE) return out;
    constexpr size_t kMaxFastStdin = 8 * 1024 * 1024;
    char buf[8192];
    DWORD nread = 0;
    while (ReadFile(hIn, buf, sizeof(buf), &nread, nullptr) && nread > 0) {
        out.append(buf, nread);
        if (out.size() > kMaxFastStdin) {
            truncated = true;
            break;
        }
    }
    return out;
}

std::wstring Utf8ToWide(std::string_view s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring w(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), needed);
    return w;
}

std::string WideToUtf8(std::wstring_view w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string s(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), needed, nullptr, nullptr);
    return s;
}

bool FileExistsW(const std::wstring& p) {
    if (p.empty()) return false;
    DWORD attrs = GetFileAttributesW(p.c_str());
    return (attrs != INVALID_FILE_ATTRIBUTES) && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring GetExeDirW() {
    std::wstring buf(512, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (n < buf.size() - 1) {
            buf.resize(n);
            break;
        }
        if (buf.size() >= 32768) return {};
        buf.resize(buf.size() * 2);
    }
    size_t slash = buf.find_last_of(L"\\/");
    return (slash == std::wstring::npos) ? L"." : buf.substr(0, slash);
}

std::wstring GetParentDirW(std::wstring path) {
    while (path.size() > 3 && (path.back() == L'\\' || path.back() == L'/')) {
        path.pop_back();
    }
    size_t slash = path.find_last_of(L"\\/");
    return (slash == std::wstring::npos) ? L"." : path.substr(0, slash);
}

std::wstring GetTempDirW() {
    DWORD needed = GetTempPathW(0, nullptr);
    if (needed == 0 || needed > 32768) return {};
    std::wstring buf(static_cast<size_t>(needed) + 1, L'\0');
    DWORD n = GetTempPathW(static_cast<DWORD>(buf.size()), buf.data());
    if (n == 0 || n >= buf.size()) return {};
    buf.resize(n);
    return buf;
}

std::wstring GetEnvVarW(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0 || needed > 32768) return {};
    std::wstring buf(needed, L'\0');
    DWORD n = GetEnvironmentVariableW(name, buf.data(), needed);
    if (n == 0 || n >= needed) return {};
    buf.resize(n);
    return buf;
}

bool ContainsAsciiCaseInsensitiveW(std::wstring_view hay, std::wstring_view needle) {
    if (needle.empty() || hay.size() < needle.size()) return false;
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            wchar_t a = hay[i + j];
            wchar_t b = needle[j];
            if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a - L'A' + L'a');
            if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b - L'A' + L'a');
            if (a != b) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

std::wstring ResolvePythonExeW() {
    std::wstring env_py = GetEnvVarW(L"ACE_PYTHON");
    if (FileExistsW(env_py)) return env_py;

    std::wstring path_hit;
    DWORD needed = SearchPathW(nullptr, L"python.exe", nullptr, 0, nullptr, nullptr);
    if (needed > 0 && needed < 32768) {
        std::wstring buf(static_cast<size_t>(needed) + 1, L'\0');
        DWORD n = SearchPathW(nullptr, L"python.exe", nullptr, static_cast<DWORD>(buf.size()), buf.data(), nullptr);
        if (n > 0 && n < buf.size()) {
            buf.resize(n);
            if (FileExistsW(buf)) {
                if (!ContainsAsciiCaseInsensitiveW(buf, L"\\windowsapps\\")) {
                    return buf;
                }
                path_hit = std::move(buf);
            }
        }
    }

    std::wstring local_app = GetEnvVarW(L"LOCALAPPDATA");
    static const wchar_t* kPyVers[] = { L"Python312", L"Python313", L"Python311", L"Python314", L"Python310" };
    if (!local_app.empty()) {
        for (const wchar_t* ver : kPyVers) {
            std::wstring cand = local_app + L"\\Programs\\Python\\" + ver + L"\\python.exe";
            if (FileExistsW(cand)) return cand;
        }
    }
    std::wstring prog_files = GetEnvVarW(L"ProgramFiles");
    if (!prog_files.empty()) {
        for (const wchar_t* ver : kPyVers) {
            std::wstring cand = prog_files + L"\\" + ver + L"\\python.exe";
            if (FileExistsW(cand)) return cand;
        }
    }
    if (!path_hit.empty()) return path_hit;
    return L"python.exe";
}

std::string NormalizeWinPathLowerUtf8(const std::string& raw_path) {
    std::wstring w = Utf8ToWide(raw_path);
    if (w.empty()) return {};
    for (wchar_t& ch : w) {
        if (ch == L'/') ch = L'\\';
    }
    DWORD needed = GetFullPathNameW(w.c_str(), 0, nullptr, nullptr);
    std::wstring full = w;
    if (needed > 0 && needed < 32768) {
        std::wstring buf(needed, L'\0');
        DWORD len = GetFullPathNameW(w.c_str(), needed, buf.data(), nullptr);
        if (len > 0 && len < needed) {
            buf.resize(len);
            full = std::move(buf);
        }
    }
    if (!full.empty()) {
        // Strip trailing backslash on non-root paths to match Python ntpath.abspath() byte-for-byte
        while (full.size() > 3 && full.back() == L'\\') {
            if (full.size() >= 2 && full[0] == L'\\' && full[1] == L'\\') {
                size_t slashes = 0;
                for (wchar_t c : full) {
                    if (c == L'\\') ++slashes;
                }
                if (slashes <= 4) break;
            }
            full.pop_back();
        }
        int lneed = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE,
                                  full.data(), static_cast<int>(full.size()),
                                  nullptr, 0, nullptr, nullptr, 0);
        if (lneed > 0) {
            std::wstring lowered(static_cast<size_t>(lneed), L'\0');
            if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE,
                              full.data(), static_cast<int>(full.size()),
                              lowered.data(), lneed, nullptr, nullptr, 0) > 0) {
                full = std::move(lowered);
            }
        }
    }
    return WideToUtf8(full);
}

// Exact Microsoft CommandLineToArgvW quoting (prevents quote/backslash injection)
std::wstring QuoteWin32ArgW(std::wstring_view arg) {
    std::wstring out;
    out.reserve(arg.size() + 8);
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(ch);
        }
    }
    if (backslashes > 0) {
        out.append(backslashes * 2, L'\\');
    }
    out.push_back(L'"');
    return out;
}

int64_t GetUnixTimeSec() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart <= kEpochDiff100ns) return 0;
    return static_cast<int64_t>((uli.QuadPart - kEpochDiff100ns) / 10000000ULL);
}

int64_t GetUnixTimeNs() {
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart <= kEpochDiff100ns) return 0;
    return static_cast<int64_t>((uli.QuadPart - kEpochDiff100ns) * 100ULL);
}

int64_t FileTimeToUnixNs(const FILETIME& ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart <= kEpochDiff100ns) return 0;
    return static_cast<int64_t>((uli.QuadPart - kEpochDiff100ns) * 100ULL);
}

// ============================================================================
// Strict RFC 8259 JSON DOM Parser + Duplicate-Key Detection +
// Exact Canonical UTF-8 Serializer matching Python:
//   json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
// ============================================================================

struct JsonValue {
    enum class Type { Null, Bool, Int, Float, String, Array, Object };

    Type type = Type::Null;
    bool bool_val = false;
    int64_t int_val = 0;
    double float_val = 0.0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::vector<std::pair<std::string, JsonValue>> obj_val;

    const JsonValue* Find(std::string_view key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& kv : obj_val) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

enum class JsonParseError {
    None,
    Syntax,
    DuplicateKey,
    DepthExceeded,
    InvalidSurrogate,
};

class StrictJsonParser {
public:
    explicit StrictJsonParser(std::string_view src) : src_(src) {}

    bool Parse(JsonValue& out, JsonParseError& err) {
        err = JsonParseError::None;
        pos_ = 0;
        SkipWs();
        if (!ParseValue(out, 0, err)) {
            if (err == JsonParseError::None) err = JsonParseError::Syntax;
            return false;
        }
        SkipWs();
        if (pos_ != src_.size()) {
            err = JsonParseError::Syntax;
            return false;
        }
        return true;
    }

private:
    static constexpr int kMaxDepth = 64;
    std::string_view src_;
    size_t pos_ = 0;

    void SkipWs() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
            else break;
        }
    }

    static bool ParseHex4(std::string_view s, size_t idx, uint32_t& out) {
        if (idx + 4 > s.size()) return false;
        uint32_t v = 0;
        for (size_t k = 0; k < 4; ++k) {
            char h = s[idx + k];
            v <<= 4;
            if (h >= '0' && h <= '9') v |= static_cast<uint32_t>(h - '0');
            else if (h >= 'a' && h <= 'f') v |= static_cast<uint32_t>(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') v |= static_cast<uint32_t>(h - 'A' + 10);
            else return false;
        }
        out = v;
        return true;
    }

    static void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    bool ParseString(std::string& out, JsonParseError& err) {
        if (pos_ >= src_.size() || src_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            unsigned char uc = static_cast<unsigned char>(src_[pos_++]);
            if (uc == '"') return true;
            if (uc < 0x20u) return false;
            if (uc == '\\') {
                if (pos_ >= src_.size()) return false;
                char e = src_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t u1 = 0;
                        if (!ParseHex4(src_, pos_, u1)) return false;
                        pos_ += 4;
                        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                            if (pos_ + 6 > src_.size() || src_[pos_] != '\\' || src_[pos_ + 1] != 'u') {
                                err = JsonParseError::InvalidSurrogate;
                                return false;
                            }
                            uint32_t u2 = 0;
                            if (!ParseHex4(src_, pos_ + 2, u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
                                err = JsonParseError::InvalidSurrogate;
                                return false;
                            }
                            pos_ += 6;
                            uint32_t cp = 0x10000u + ((u1 - 0xD800u) << 10) + (u2 - 0xDC00u);
                            AppendUtf8CodePoint(out, cp);
                        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                            err = JsonParseError::InvalidSurrogate;
                            return false;
                        } else {
                            AppendUtf8CodePoint(out, u1);
                        }
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                out.push_back(static_cast<char>(uc));
            }
        }
        return false;
    }

    bool ParseNumber(JsonValue& out) {
        size_t start = pos_;
        if (pos_ < src_.size() && src_[pos_] == '-') ++pos_;
        if (pos_ >= src_.size()) return false;
        if (src_[pos_] == '0') {
            ++pos_;
            if (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') return false;
        } else if (src_[pos_] >= '1' && src_[pos_] <= '9') {
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        } else {
            return false;
        }
        bool is_float = false;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return false;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return false;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
        }
        std::string_view slice = src_.substr(start, pos_ - start);
        if (!is_float) {
            if (slice == "-0") {
                out.type = JsonValue::Type::Int;
                out.int_val = 0;
                out.str_val = "0";
                return true;
            }
            int64_t v = 0;
            auto res = std::from_chars(slice.data(), slice.data() + slice.size(), v);
            if (res.ec == std::errc{} && res.ptr == slice.data() + slice.size()) {
                out.type = JsonValue::Type::Int;
                out.int_val = v;
                out.str_val.assign(slice.data(), slice.size());
                return true;
            }
            out.type = JsonValue::Type::Int;
            out.int_val = 0;
            out.str_val.assign(slice.data(), slice.size());
            return true;
        } else {
            std::string tmp(slice);
            char* endp = nullptr;
            double d = std::strtod(tmp.c_str(), &endp);
            if (!endp || *endp != '\0' || !std::isfinite(d)) return false;
            out.type = JsonValue::Type::Float;
            out.float_val = d;
            return true;
        }
    }

    bool ParseValue(JsonValue& out, int depth, JsonParseError& err) {
        if (depth > kMaxDepth) {
            err = JsonParseError::DepthExceeded;
            return false;
        }
        SkipWs();
        if (pos_ >= src_.size()) return false;
        char c = src_[pos_];
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return ParseString(out.str_val, err);
        }
        if (c == '{') {
            ++pos_;
            out.type = JsonValue::Type::Object;
            out.obj_val.clear();
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            for (;;) {
                SkipWs();
                std::string key;
                if (!ParseString(key, err)) return false;
                for (const auto& kv : out.obj_val) {
                    if (kv.first == key) {
                        err = JsonParseError::DuplicateKey;
                        return false;
                    }
                }
                SkipWs();
                if (pos_ >= src_.size() || src_[pos_] != ':') return false;
                ++pos_;
                JsonValue val;
                if (!ParseValue(val, depth + 1, err)) return false;
                out.obj_val.emplace_back(std::move(key), std::move(val));
                SkipWs();
                if (pos_ >= src_.size()) return false;
                if (src_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                if (src_[pos_] != ',') return false;
                ++pos_;
            }
        }
        if (c == '[') {
            ++pos_;
            out.type = JsonValue::Type::Array;
            out.arr_val.clear();
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            for (;;) {
                JsonValue elem;
                if (!ParseValue(elem, depth + 1, err)) return false;
                out.arr_val.push_back(std::move(elem));
                SkipWs();
                if (pos_ >= src_.size()) return false;
                if (src_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                if (src_[pos_] != ',') return false;
                ++pos_;
            }
        }
        if (c == 't') {
            if (src_.substr(pos_, 4) != "true") return false;
            pos_ += 4;
            out.type = JsonValue::Type::Bool;
            out.bool_val = true;
            return true;
        }
        if (c == 'f') {
            if (src_.substr(pos_, 5) != "false") return false;
            pos_ += 5;
            out.type = JsonValue::Type::Bool;
            out.bool_val = false;
            return true;
        }
        if (c == 'n') {
            if (src_.substr(pos_, 4) != "null") return false;
            pos_ += 4;
            out.type = JsonValue::Type::Null;
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return ParseNumber(out);
        }
        return false;
    }
};

void AppendJsonEscapedString(std::string& out, std::string_view s) {
    static const char* kHex = "0123456789abcdef";
    out.push_back('"');
    for (char ch : s) {
        unsigned char uc = static_cast<unsigned char>(ch);
        switch (uc) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (uc < 0x20u) {
                    out.append("\\u00");
                    out.push_back(kHex[(uc >> 4) & 0xFu]);
                    out.push_back(kHex[uc & 0xFu]);
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    out.push_back('"');
}

std::string JsonQuoteString(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    AppendJsonEscapedString(out, s);
    return out;
}

// Fail-closed canonical JSON serializer: returns false on ANY JsonValue::Type::Float
// so 100% of fast-passed calls have byte-exact cpp_hash == py_hash with separators=(',', ':').
bool SerializeCanonicalJsonNoFloat(const JsonValue& v, std::string& out) {
    switch (v.type) {
        case JsonValue::Type::Null:
            out.append("null");
            return true;
        case JsonValue::Type::Bool:
            out.append(v.bool_val ? "true" : "false");
            return true;
        case JsonValue::Type::Int:
            out.append(v.str_val);
            return true;
        case JsonValue::Type::Float:
            return false;
        case JsonValue::Type::String:
            AppendJsonEscapedString(out, v.str_val);
            return true;
        case JsonValue::Type::Array:
            out.push_back('[');
            for (size_t i = 0; i < v.arr_val.size(); ++i) {
                if (i > 0) out.push_back(',');
                if (!SerializeCanonicalJsonNoFloat(v.arr_val[i], out)) return false;
            }
            out.push_back(']');
            return true;
        case JsonValue::Type::Object: {
            out.push_back('{');
            std::vector<size_t> order(v.obj_val.size());
            for (size_t i = 0; i < order.size(); ++i) order[i] = i;
            std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                const std::string& sa = v.obj_val[a].first;
                const std::string& sb = v.obj_val[b].first;
                const size_t n = std::min(sa.size(), sb.size());
                const int cmp = n ? std::memcmp(sa.data(), sb.data(), n) : 0;
                return (cmp != 0) ? (cmp < 0) : (sa.size() < sb.size());
            });
            for (size_t i = 0; i < order.size(); ++i) {
                if (i > 0) out.push_back(',');
                const auto& kv = v.obj_val[order[i]];
                AppendJsonEscapedString(out, kv.first);
                out.push_back(':');
                if (!SerializeCanonicalJsonNoFloat(kv.second, out)) return false;
            }
            out.push_back('}');
            return true;
        }
    }
    return false;
}

// Fast top-level JSON field scanner for scanning large JSONL transcript lines without full DOM allocs
void SkipScanWs(std::string_view j, size_t& i) {
    while (i < j.size() && (j[i] == ' ' || j[i] == '\t' || j[i] == '\r' || j[i] == '\n')) ++i;
}

bool ScanQuotedString(std::string_view j, size_t& i, std::string* out) {
    if (i >= j.size() || j[i] != '"') return false;
    ++i;
    std::string res;
    while (i < j.size()) {
        char c = j[i++];
        if (c == '"') {
            if (out) *out = std::move(res);
            return true;
        }
        if (c == '\\' && i < j.size()) {
            char e = j[i++];
            if (!out) {
                if (e == 'u' && i + 4 <= j.size()) i += 4;
                continue;
            }
            switch (e) {
                case '"': res.push_back('"'); break;
                case '\\': res.push_back('\\'); break;
                case '/': res.push_back('/'); break;
                case 'b': res.push_back('\b'); break;
                case 'f': res.push_back('\f'); break;
                case 'n': res.push_back('\n'); break;
                case 'r': res.push_back('\r'); break;
                case 't': res.push_back('\t'); break;
                case 'u': {
                    if (i + 4 <= j.size()) {
                        uint32_t cp = 0;
                        bool ok = true;
                        for (int k = 0; k < 4; ++k) {
                            char h = j[i + k];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                            else { ok = false; break; }
                        }
                        if (ok) {
                            i += 4;
                            if (cp < 0x80u) {
                                res.push_back(static_cast<char>(cp));
                            } else if (cp < 0x800u) {
                                res.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                                res.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                            } else {
                                res.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                                res.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                                res.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                            }
                        }
                    }
                    break;
                }
                default: res.push_back(e); break;
            }
        } else if (out) {
            res.push_back(c);
        }
    }
    return false;
}

bool SkipScanValue(std::string_view j, size_t& i) {
    SkipScanWs(j, i);
    if (i >= j.size()) return false;
    char c = j[i];
    if (c == '"') return ScanQuotedString(j, i, nullptr);
    if (c == '{' || c == '[') {
        int depth = 0;
        while (i < j.size()) {
            char ch = j[i];
            if (ch == '"') {
                if (!ScanQuotedString(j, i, nullptr)) return false;
                continue;
            }
            if (ch == '{' || ch == '[') {
                ++depth;
            } else if (ch == '}' || ch == ']') {
                --depth;
                ++i;
                if (depth == 0) return true;
                continue;
            }
            ++i;
        }
        return false;
    }
    while (i < j.size() && j[i] != ',' && j[i] != '}' && j[i] != ']' &&
           j[i] != ' ' && j[i] != '\t' && j[i] != '\r' && j[i] != '\n') {
        ++i;
    }
    return true;
}

bool FindTopLevelField(std::string_view j, std::string_view key, size_t& val_pos) {
    size_t i = 0;
    SkipScanWs(j, i);
    if (i >= j.size() || j[i] != '{') return false;
    ++i;
    while (i < j.size()) {
        SkipScanWs(j, i);
        if (i >= j.size() || j[i] == '}') return false;
        if (j[i] == ',') { ++i; continue; }
        std::string cur_key;
        if (!ScanQuotedString(j, i, &cur_key)) return false;
        SkipScanWs(j, i);
        if (i >= j.size() || j[i] != ':') return false;
        ++i;
        SkipScanWs(j, i);
        if (cur_key == key) {
            val_pos = i;
            return true;
        }
        if (!SkipScanValue(j, i)) return false;
    }
    return false;
}

bool ScanJsonString(std::string_view j, std::string_view key, std::string& out) {
    size_t i = 0;
    if (!FindTopLevelField(j, key, i)) return false;
    return ScanQuotedString(j, i, &out);
}

bool ScanJsonInt64(std::string_view j, std::string_view key, int64_t& out) {
    size_t i = 0;
    if (!FindTopLevelField(j, key, i)) return false;
    if (i >= j.size()) return false;
    bool neg = false;
    if (j[i] == '-') { neg = true; ++i; }
    if (i >= j.size() || j[i] < '0' || j[i] > '9') return false;
    int64_t val = 0;
    while (i < j.size() && j[i] >= '0' && j[i] <= '9') {
        val = val * 10 + (j[i] - '0');
        ++i;
    }
    out = neg ? -val : val;
    return true;
}

// ============================================================================
// Crypto, File, Extension & Transcript Helpers
// ============================================================================

std::string Sha256Hex16(std::string_view data) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::array<unsigned char, 32> digest{};
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    bool ok = false;
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
        if (BCryptHashData(hHash,
                           const_cast<PUCHAR>(reinterpret_cast<const unsigned char*>(data.data())),
                           static_cast<ULONG>(data.size()), 0) == 0 &&
            BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0) {
            ok = true;
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!ok) return {};
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(16);
    for (size_t i = 0; i < 8; ++i) {
        out.push_back(kHex[(digest[i] >> 4) & 0xFu]);
        out.push_back(kHex[digest[i] & 0xFu]);
    }
    return out;
}

bool HasBranchJailTag(std::string_view s) {
    std::string_view slice = (s.size() > 65536) ? s.substr(0, 65536) : s;
    return slice.find("[ACE_BRANCH_JAIL:") != std::string_view::npos;
}

bool IsRootFromLine0(std::string_view head) {
    size_t nl = head.find('\n');
    std::string_view line0 = (nl == std::string_view::npos) ? head : head.substr(0, nl);
    std::string t;
    if (ScanJsonString(line0, "type", t)) {
        return t == "USER_INPUT";
    }
    return false;
}

bool ReadFileHead(const std::wstring& path, std::string& head, size_t max_head = 65536) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        return false;
    }
    const uint64_t total = static_cast<uint64_t>(sz.QuadPart);
    DWORD head_len = static_cast<DWORD>(std::min<uint64_t>(total, max_head));
    head.resize(head_len);
    DWORD nr = 0;
    bool ok = ReadFile(h, head.data(), head_len, &nr, nullptr) != FALSE;
    CloseHandle(h);
    if (!ok) return false;
    head.resize(nr);
    return true;
}

bool ReadFileHeadAndTail(
    const std::wstring& path,
    std::string& head,
    std::string& tail,
    bool& tail_was_truncated,
    size_t max_tail = 1048576
) {
    tail_was_truncated = false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        return false;
    }
    const uint64_t total = static_cast<uint64_t>(sz.QuadPart);
    DWORD head_len = static_cast<DWORD>(std::min<uint64_t>(total, 65536));
    head.resize(head_len);
    DWORD nr = 0;
    if (!ReadFile(h, head.data(), head_len, &nr, nullptr)) {
        CloseHandle(h);
        return false;
    }
    head.resize(nr);

    if (total <= head_len) {
        tail = head;
        CloseHandle(h);
        return true;
    }
    uint64_t tail_len = std::min<uint64_t>(total, max_tail);
    tail_was_truncated = (total > tail_len);
    LARGE_INTEGER seek_pos{};
    seek_pos.QuadPart = static_cast<LONGLONG>(total - tail_len);
    if (!SetFilePointerEx(h, seek_pos, nullptr, FILE_BEGIN)) {
        CloseHandle(h);
        return false;
    }
    tail.resize(static_cast<size_t>(tail_len));
    DWORD tr = 0;
    if (!ReadFile(h, tail.data(), static_cast<DWORD>(tail_len), &tr, nullptr)) {
        CloseHandle(h);
        return false;
    }
    tail.resize(tr);
    CloseHandle(h);
    return true;
}

std::wstring ResolveTranscriptPath(
    const std::string& cid,
    const std::string& tp_hint,
    bool prefer_full,
    bool& hint_supplied,
    bool& found_on_disk
) {
    hint_supplied = !tp_hint.empty();
    found_on_disk = false;
    if (!tp_hint.empty()) {
        std::wstring w = Utf8ToWide(tp_hint);
        if (!w.empty()) {
            if (prefer_full) {
                constexpr std::wstring_view kTruncName = L"transcript.jsonl";
                if (w.size() >= kTruncName.size() &&
                    ContainsAsciiCaseInsensitiveW(w.substr(w.size() - kTruncName.size()), kTruncName)) {
                    std::wstring full_w = w.substr(0, w.size() - kTruncName.size()) + L"transcript_full.jsonl";
                    if (FileExistsW(full_w)) {
                        found_on_disk = true;
                        return full_w;
                    }
                }
            }
            if (FileExistsW(w)) {
                found_on_disk = true;
                return w;
            }
        }
        return {};
    }
    if (cid.empty()) return {};
    std::wstring gemini_home = GetEnvVarW(L"GEMINI_HOME");
    if (gemini_home.empty()) {
        std::wstring up = GetEnvVarW(L"USERPROFILE");
        if (!up.empty()) gemini_home = up + L"\\.gemini";
    }
    if (gemini_home.empty()) return {};
    std::wstring wcid = Utf8ToWide(cid);
    static const wchar_t* kProducts[] = { L"\\antigravity\\brain\\", L"\\antigravity-ide\\brain\\", L"\\antigravity-cli\\brain\\" };
    static const wchar_t* kFilesFullFirst[] = { L"\\.system_generated\\logs\\transcript_full.jsonl", L"\\.system_generated\\logs\\transcript.jsonl" };
    static const wchar_t* kFilesTruncFirst[] = { L"\\.system_generated\\logs\\transcript.jsonl", L"\\.system_generated\\logs\\transcript_full.jsonl" };
    const wchar_t* const* files = prefer_full ? kFilesFullFirst : kFilesTruncFirst;
    for (int fi = 0; fi < 2; ++fi) {
        for (const wchar_t* prod : kProducts) {
            std::wstring cand = gemini_home + prod + wcid + files[fi];
            if (FileExistsW(cand)) {
                found_on_disk = true;
                return cand;
            }
        }
    }
    return {};
}

std::string LowerExt(const std::string& p) {
    size_t dot = p.find_last_of('.');
    size_t sep = p.find_last_of("\\/");
    if (dot == std::string::npos || (sep != std::string::npos && dot < sep)) return {};
    std::string ext = p.substr(dot);
    for (char& c : ext) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return ext;
}

bool IsMediaExt(const std::string& ext) {
    static const char* kExts[] = {
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff",
        ".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v", ".wav", ".mp3", ".ogg"
    };
    for (const char* e : kExts) {
        if (ext == e) return true;
    }
    return false;
}

bool IsReadBatchCodeExt(const std::string& ext) {
    static const char* kExts[] = {
        ".py", ".java", ".cpp", ".cc", ".c", ".h", ".hpp", ".rs",
        ".ts", ".tsx", ".js", ".cs", ".go", ".glsl", ".vsh", ".fsh", ".kt", ".lua"
    };
    for (const char* e : kExts) {
        if (ext == e) return true;
    }
    return false;
}

bool IsAsyncSyntaxCheckExt(const std::string& ext) {
    static const char* kExts[] = {
        ".py", ".pyw", ".java", ".c", ".cc", ".cpp", ".cxx", ".js", ".mjs", ".cjs"
    };
    for (const char* e : kExts) {
        if (ext == e) return true;
    }
    return false;
}

std::string FormatThousands(int64_t v) {
    bool neg = (v < 0);
    uint64_t u = neg ? static_cast<uint64_t>(-v) : static_cast<uint64_t>(v);
    std::string s = std::to_string(u);
    std::string out;
    out.reserve(s.size() + s.size() / 3 + 1);
    if (neg) out.push_back('-');
    for (size_t i = 0; i < s.size(); ++i) {
        if (i > 0 && ((s.size() - i) % 3 == 0)) out.push_back(',');
        out.push_back(s[i]);
    }
    return out;
}

std::string BaseNameUtf8(const std::string& p) {
    size_t slash = p.find_last_of("\\/");
    return (slash == std::string::npos) ? p : p.substr(slash + 1);
}

// ============================================================================
// Runtime Paths & Configuration
// ============================================================================

struct RuntimePaths {
    std::wstring script_dir_w;
    std::wstring python_exe_w;
    std::wstring runner_py_w;
    std::wstring guard_py_w;
    std::string config_path_utf8;
    std::string state_db_utf8;
    std::string ace_db_utf8;
    std::string async_exe_utf8;
    std::string async_script_utf8;
    bool custom_state_db = false;
    bool custom_config = false;
};

RuntimePaths ResolveRuntimePaths(int argc, wchar_t** argv) {
    RuntimePaths rp;
    rp.script_dir_w = GetExeDirW();
    std::wstring config_dir_w = GetParentDirW(rp.script_dir_w);
    rp.python_exe_w = ResolvePythonExeW();
    rp.runner_py_w = rp.script_dir_w + L"\\quota_guard_runner.py";
    rp.guard_py_w = rp.script_dir_w + L"\\quota_guard.py";
    rp.config_path_utf8 = WideToUtf8(config_dir_w + L"\\quota_guard_config.json");

    std::wstring env_cfg = GetEnvVarW(L"QUOTA_GUARD_CONFIG");
    if (!env_cfg.empty()) {
        rp.config_path_utf8 = WideToUtf8(env_cfg);
        rp.custom_config = true;
    }

    std::wstring env_db = GetEnvVarW(L"QUOTA_GUARD_STATE_DB");
    if (!env_db.empty()) {
        rp.state_db_utf8 = WideToUtf8(env_db);
        rp.custom_state_db = true;
    } else {
        std::wstring tmp = GetTempDirW();
        if (!tmp.empty()) {
            rp.state_db_utf8 = WideToUtf8(tmp + L"agy_quota_guard\\state.db");
        }
    }

    rp.ace_db_utf8 = WideToUtf8(rp.script_dir_w + L"\\ace_cache\\ace_state.db");

    for (int i = 2; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--state-db" && i + 1 < argc) {
            rp.state_db_utf8 = WideToUtf8(argv[++i]);
            rp.custom_state_db = true;
        } else if (arg == L"--ace-db" && i + 1 < argc) {
            rp.ace_db_utf8 = WideToUtf8(argv[++i]);
        } else if (arg == L"--config" && i + 1 < argc) {
            rp.config_path_utf8 = WideToUtf8(argv[++i]);
            rp.custom_config = true;
        } else if (arg == L"--async-exe" && i + 1 < argc) {
            rp.async_exe_utf8 = WideToUtf8(argv[++i]);
        } else if (arg == L"--async-script" && i + 1 < argc) {
            rp.async_script_utf8 = WideToUtf8(argv[++i]);
        }
    }
    return rp;
}

struct FastConfig {
    bool enabled = true;
    bool root_guard_enabled = false;
    bool auto_park_child_send_message = true;
    bool auto_park_bg_run_command = true;
    bool precliff_175k_enabled = true;
    int64_t precliff_175k_tokens = 175000;
    int64_t purgatory_advisory_turns = 25;
    int64_t subagent_soft_tokens = 340000;
    int64_t subagent_advisory_160k_tokens = 160000;
    bool has_test_overrides = false;
    bool has_skip_cids = false;
    bool has_nondefault_pretool_cfg = false;
    bool parse_error = false;
};

FastConfig LoadFastConfigFromPath(const std::string& config_path_utf8) {
    FastConfig cfg;
    if (config_path_utf8.empty()) return cfg;
    std::wstring wp = Utf8ToWide(config_path_utf8);
    HANDLE h = CreateFileW(wp.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return cfg;  // Missing optional config -> defaults
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 1024 * 1024) {
        CloseHandle(h);
        cfg.parse_error = true;
        return cfg;
    }
    std::string raw(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD nread = 0;
    BOOL ok = ReadFile(h, raw.data(), static_cast<DWORD>(raw.size()), &nread, nullptr);
    CloseHandle(h);
    if (!ok) {
        cfg.parse_error = true;
        return cfg;
    }
    raw.resize(nread);
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEFu &&
        static_cast<unsigned char>(raw[1]) == 0xBBu &&
        static_cast<unsigned char>(raw[2]) == 0xBFu) {
        raw.erase(0, 3);
    }
    JsonValue doc;
    JsonParseError perr = JsonParseError::None;
    StrictJsonParser parser(raw);
    if (!parser.Parse(doc, perr) || doc.type != JsonValue::Type::Object) {
        cfg.parse_error = true;
        return cfg;
    }

    auto read_bool = [&](std::string_view k, bool& dst) -> bool {
        const JsonValue* v = doc.Find(k);
        if (!v) return true;
        if (v->type != JsonValue::Type::Bool) return false;
        dst = v->bool_val;
        return true;
    };
    auto read_int = [&](std::string_view k, int64_t& dst) -> bool {
        const JsonValue* v = doc.Find(k);
        if (!v) return true;
        if (v->type != JsonValue::Type::Int) return false;
        dst = v->int_val;
        return true;
    };

    if (!read_bool("enabled", cfg.enabled) ||
        !read_bool("root_guard_enabled", cfg.root_guard_enabled) ||
        !read_bool("auto_park_child_send_message", cfg.auto_park_child_send_message) ||
        !read_bool("auto_park_bg_run_command", cfg.auto_park_bg_run_command) ||
        !read_bool("precliff_175k_enabled", cfg.precliff_175k_enabled) ||
        !read_int("precliff_175k_tokens", cfg.precliff_175k_tokens) ||
        !read_int("purgatory_advisory_turns", cfg.purgatory_advisory_turns) ||
        !read_int("subagent_soft_tokens", cfg.subagent_soft_tokens) ||
        !read_int("subagent_advisory_160k_tokens", cfg.subagent_advisory_160k_tokens)) {
        cfg.parse_error = true;
        return cfg;
    }

    // Fail-closed parity checks on pre_tool flags
    int64_t max_ident = 3;
    bool text_reread_on = true;
    int64_t max_unr_b = 28672;
    bool read_batch_on = true;
    int64_t read_batch_min = 4096;
    bool brake_on = true;
    bool xagent_on = false;
    if (!read_int("max_consecutive_identical_tool_calls", max_ident) ||
        !read_bool("text_reread_guard_enabled", text_reread_on) ||
        !read_int("max_unranged_text_bytes_warn", max_unr_b) ||
        !read_bool("read_batch_advisory_enabled", read_batch_on) ||
        !read_int("read_batch_min_bytes", read_batch_min) ||
        !read_bool("subagent_hard_exploration_brake", brake_on) ||
        !read_bool("cross_agent_read_advisory_enabled", xagent_on)) {
        cfg.parse_error = true;
        return cfg;
    }
    if (max_ident != 3 || !text_reread_on || max_unr_b != 28672 ||
        !read_batch_on || read_batch_min != 4096 || !brake_on || xagent_on) {
        cfg.has_nondefault_pretool_cfg = true;
    }

    if (const JsonValue* ov = doc.Find("test_overrides")) {
        if (ov->type == JsonValue::Type::Object && !ov->obj_val.empty()) {
            cfg.has_test_overrides = true;
        } else if (ov->type != JsonValue::Type::Object && ov->type != JsonValue::Type::Null) {
            cfg.parse_error = true;
            return cfg;
        }
    }
    if (const JsonValue* sc = doc.Find("skip_cids")) {
        if (sc->type == JsonValue::Type::Array && !sc->arr_val.empty()) {
            cfg.has_skip_cids = true;
        } else if (sc->type != JsonValue::Type::Array && sc->type != JsonValue::Type::Null) {
            cfg.parse_error = true;
            return cfg;
        }
    }
    return cfg;
}

// ============================================================================
// SQLite Helpers: ConvStateRow (v8.0) & Pending Edit Diagnostics
// ============================================================================

struct ConvStateRow {
    int64_t seen_cp = -1;
    int64_t cr_streak = 0;
    int64_t purgatory_streak = 0;
    int64_t purgatory_last_gen = -1;
    int64_t purgatory_warned_cp = -2;
    int64_t soft_warned = 0;
    int64_t hard_warned = 0;
    int64_t subagent_hard_brake = 0;
    int64_t is_workflow_child = -1;
    int64_t advisory_160k_warned = 0;
    int64_t has_branch_jail = 0;
    int64_t read_batch_pending = 0;
    int64_t precliff_175k_warned_cp = -2;
    int64_t caller_is_ro = -1;
    int64_t last_pr_step = -1;
    int64_t last_pt = 0;
    double delta_1 = 0.0;
    double delta_2 = 0.0;
    double delta_3 = 0.0;
    int64_t cliff_alert_level = 0;
    int64_t cliff_alert_cp = -2;
    std::string branch_jail_id;
};

bool QueryStateDbConvRowV8(const std::string& state_db_utf8, const std::string& cid, ConvStateRow& out) {
    if (state_db_utf8.empty()) return false;
    if (!FileExistsW(Utf8ToWide(state_db_utf8))) return false;

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(state_db_utf8.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK || !db) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_busy_timeout(db, 200);
    sqlite3_stmt* stmt = nullptr;
    bool found = false;
    const char* sql_v8 =
        "SELECT seen_checkpoint_step, cr_zero_streak, purgatory_streak, purgatory_last_gen, purgatory_warned_cp, "
        "soft_warned, hard_warned, subagent_hard_brake, is_workflow_child, advisory_160k_warned, has_branch_jail, "
        "read_batch_pending, precliff_175k_warned_cp, caller_is_ro, "
        "last_pr_step, last_pt, delta_1, delta_2, delta_3, cliff_alert_level, cliff_alert_cp, "
        "COALESCE(branch_jail_id,'') "
        "FROM conv_state WHERE cid = ?";
    if (sqlite3_prepare_v2(db, sql_v8, -1, &stmt, nullptr) == SQLITE_OK && stmt) {
        sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            out.seen_cp = sqlite3_column_int64(stmt, 0);
            out.cr_streak = sqlite3_column_int64(stmt, 1);
            out.purgatory_streak = sqlite3_column_int64(stmt, 2);
            out.purgatory_last_gen = sqlite3_column_int64(stmt, 3);
            out.purgatory_warned_cp = sqlite3_column_int64(stmt, 4);
            out.soft_warned = sqlite3_column_int64(stmt, 5);
            out.hard_warned = sqlite3_column_int64(stmt, 6);
            out.subagent_hard_brake = sqlite3_column_int64(stmt, 7);
            out.is_workflow_child = sqlite3_column_int64(stmt, 8);
            out.advisory_160k_warned = sqlite3_column_int64(stmt, 9);
            out.has_branch_jail = sqlite3_column_int64(stmt, 10);
            out.read_batch_pending = sqlite3_column_int64(stmt, 11);
            out.precliff_175k_warned_cp = sqlite3_column_int64(stmt, 12);
            out.caller_is_ro = sqlite3_column_int64(stmt, 13);
            out.last_pr_step = sqlite3_column_int64(stmt, 14);
            out.last_pt = sqlite3_column_int64(stmt, 15);
            out.delta_1 = sqlite3_column_double(stmt, 16);
            out.delta_2 = sqlite3_column_double(stmt, 17);
            out.delta_3 = sqlite3_column_double(stmt, 18);
            out.cliff_alert_level = sqlite3_column_int64(stmt, 19);
            out.cliff_alert_cp = sqlite3_column_int64(stmt, 20);
            const unsigned char* bid = sqlite3_column_text(stmt, 21);
            if (bid) out.branch_jail_id = reinterpret_cast<const char*>(bid);
            found = true;
        }
        sqlite3_finalize(stmt);
    }
    sqlite3_close(db);
    return found;
}

void PeekWaitPendingEditDiags(const std::string& state_db_utf8, const std::string& cid, DWORD max_wait_ms = 45) {
    if (state_db_utf8.empty() || cid.empty()) return;
    if (!FileExistsW(Utf8ToWide(state_db_utf8))) return;
    ULONGLONG deadline = GetTickCount64() + max_wait_ms;
    for (;;) {
        bool has_fresh_pending = false;
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(state_db_utf8.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK && db) {
            sqlite3_busy_timeout(db, 150);
            sqlite3_stmt* stmt = nullptr;
            if (sqlite3_prepare_v2(
                    db,
                    "SELECT mutated_at_ns FROM pending_edit_diags WHERE cid = ? AND status = 'pending'",
                    -1, &stmt, nullptr) == SQLITE_OK && stmt) {
                sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                int64_t now_ns = GetUnixTimeNs();
                while (sqlite3_step(stmt) == SQLITE_ROW) {
                    int64_t m_ns = sqlite3_column_int64(stmt, 0);
                    if ((now_ns - m_ns) < 3000000000LL) {
                        has_fresh_pending = true;
                        break;
                    }
                }
                sqlite3_finalize(stmt);
            }
            sqlite3_close(db);
        }
        if (!has_fresh_pending || GetTickCount64() >= deadline) return;
        Sleep(10);
    }
}

std::string ConsumePendingEditDiags(sqlite3* db, const std::string& cid) {
    if (!db || cid.empty()) return {};
    struct DiagRow {
        std::string norm_path;
        int64_t mutated_at_ns = 0;
        std::string status;
        std::string diag_text;
    };
    std::vector<DiagRow> rows;
    sqlite3_stmt* qstmt = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "SELECT norm_path, mutated_at_ns, status, diag_text "
            "FROM pending_edit_diags WHERE cid = ? AND status IN ('error', 'clean')",
            -1, &qstmt, nullptr) != SQLITE_OK || !qstmt) {
        if (qstmt) sqlite3_finalize(qstmt);
        return {};
    }
    sqlite3_bind_text(qstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
    while (sqlite3_step(qstmt) == SQLITE_ROW) {
        DiagRow r;
        if (const unsigned char* p = sqlite3_column_text(qstmt, 0)) r.norm_path = reinterpret_cast<const char*>(p);
        r.mutated_at_ns = sqlite3_column_int64(qstmt, 1);
        if (const unsigned char* s = sqlite3_column_text(qstmt, 2)) r.status = reinterpret_cast<const char*>(s);
        if (const unsigned char* d = sqlite3_column_text(qstmt, 3)) r.diag_text = reinterpret_cast<const char*>(d);
        rows.push_back(std::move(r));
    }
    sqlite3_finalize(qstmt);
    if (rows.empty()) return {};

    sqlite3_stmt* dstmt = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "DELETE FROM pending_edit_diags WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?",
            -1, &dstmt, nullptr) == SQLITE_OK && dstmt) {
        for (const auto& r : rows) {
            sqlite3_reset(dstmt);
            sqlite3_clear_bindings(dstmt);
            sqlite3_bind_text(dstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_text(dstmt, 2, r.norm_path.c_str(), static_cast<int>(r.norm_path.size()), SQLITE_STATIC);
            sqlite3_bind_int64(dstmt, 3, r.mutated_at_ns);
            sqlite3_step(dstmt);
        }
        sqlite3_finalize(dstmt);
    }

    std::string combined;
    for (const auto& r : rows) {
        if (r.status == "error" && !r.diag_text.empty()) {
            if (!combined.empty()) combined.append(" | ");
            combined.append(BaseNameUtf8(r.norm_path));
            combined.append(": ");
            combined.append(r.diag_text);
        }
    }
    if (combined.empty()) return {};
    std::string msg = "[ACE Async Edit Syntax Diagnostic]: " + combined;
    if (msg.size() > 1400) msg.resize(1400);
    return msg;
}

// ============================================================================
// Feature (a): Fail-Closed PreToolUse Fast-Pass (ACE + read_file + edit_file)
// ============================================================================

struct ReadFileTrackInfo {
    bool should_record = false;
    std::string norm_path;
    int64_t req_s = 1;
    int64_t eff_e = 800;
    int64_t req_bo = 0;
    std::string sig;
};

bool ParseOptionalIntField(const JsonValue& args_obj, std::string_view key, bool& has_val, int64_t& out_val) {
    has_val = false;
    out_val = 0;
    const JsonValue* v = args_obj.Find(key);
    if (!v || v->type == JsonValue::Type::Null) return true;
    if (v->type != JsonValue::Type::Int) return false;
    has_val = true;
    out_val = v->int_val;
    return true;
}

// Returns: "FAST_ALLOW" | "DELEGATE_PY:<reason>"
std::string EvaluatePreToolAceFastPass(
    const std::string& stdin_buf,
    bool stdin_truncated,
    const std::string& state_db_utf8,
    const FastConfig& cfg
) {
    if (stdin_truncated) return "DELEGATE_PY:stdin_truncated";
    if (cfg.parse_error) return "DELEGATE_PY:cfg_parse_fail";
    if (!cfg.enabled) return "DELEGATE_PY:cfg_disabled";
    if (cfg.has_test_overrides) return "DELEGATE_PY:cfg_test_overrides";
    if (cfg.has_skip_cids) return "DELEGATE_PY:cfg_skip_cids";
    if (cfg.has_nondefault_pretool_cfg) return "DELEGATE_PY:cfg_nondefault";

    JsonValue root;
    JsonParseError perr = JsonParseError::None;
    StrictJsonParser parser(stdin_buf);
    if (!parser.Parse(root, perr) || root.type != JsonValue::Type::Object) {
        if (perr == JsonParseError::DuplicateKey) return "DELEGATE_PY:duplicate_json_key";
        if (perr == JsonParseError::InvalidSurrogate) return "DELEGATE_PY:invalid_surrogate";
        return "DELEGATE_PY:json_parse_fail";
    }

    const JsonValue* cid_v = root.Find("conversationId");
    if (!cid_v || cid_v->type != JsonValue::Type::String || cid_v->str_val.empty()) {
        return "DELEGATE_PY:empty_cid";
    }
    const std::string& cid = cid_v->str_val;

    if (const JsonValue* lui_v = root.Find("lastUserInput")) {
        if (lui_v->type != JsonValue::Type::String && lui_v->type != JsonValue::Type::Null) {
            return "DELEGATE_PY:invalid_last_user_input";
        }
        if (lui_v->type == JsonValue::Type::String && HasBranchJailTag(lui_v->str_val)) {
            return "DELEGATE_PY:jail_tag_in_input";
        }
    }

    std::string tp_hint;
    if (const JsonValue* tp_v = root.Find("transcriptPath")) {
        if (tp_v->type == JsonValue::Type::String) {
            tp_hint = tp_v->str_val;
        } else if (tp_v->type != JsonValue::Type::Null) {
            return "DELEGATE_PY:invalid_transcript_path";
        }
    }

    int64_t step_idx = -1;
    if (const JsonValue* si_v = root.Find("stepIdx")) {
        if (si_v->type == JsonValue::Type::Int) step_idx = si_v->int_val;
        else if (si_v->type != JsonValue::Type::Null) return "DELEGATE_PY:invalid_step_idx";
    }

    const JsonValue* tc_v = root.Find("toolCall");
    if (!tc_v || tc_v->type != JsonValue::Type::Object) return "DELEGATE_PY:no_toolcall";

    const JsonValue* tn_v = tc_v->Find("name");
    if (!tn_v || tn_v->type != JsonValue::Type::String || tn_v->str_val.empty()) {
        return "DELEGATE_PY:no_toolname";
    }
    const std::string& tool_name = tn_v->str_val;

    JsonValue empty_args;
    empty_args.type = JsonValue::Type::Object;
    const JsonValue* args_v = tc_v->Find("args");
    if (!args_v || args_v->type == JsonValue::Type::Null) {
        args_v = &empty_args;
    } else if (args_v->type != JsonValue::Type::Object) {
        return "DELEGATE_PY:invalid_args_type";
    }

    const bool is_edit_file = (tool_name == "edit_file");
    const bool is_ro_ace = (
        tool_name == "mcp_ace_read" || tool_name == "mcp_ace_grep" ||
        tool_name == "mcp_ace_graph" || tool_name == "mcp_ace_media"
    );
    const bool is_vm = (tool_name == "mcp_ace_vm");
    const bool is_exec = (tool_name == "mcp_ace_exec");
    const bool is_read_file = (tool_name == "read_file");

    if (!is_edit_file && !is_ro_ace && !is_vm && !is_exec && !is_read_file) {
        return "DELEGATE_PY:complex_tool:" + tool_name;
    }

    if (state_db_utf8.empty() || !FileExistsW(Utf8ToWide(state_db_utf8))) {
        return "DELEGATE_PY:db_missing";
    }

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK || !db) {
        if (db) sqlite3_close(db);
        return "DELEGATE_PY:db_open_fail";
    }
    sqlite3_busy_timeout(db, 300);
    sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
    sqlite3_exec(db, "PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);

    int64_t has_branch_jail = 0;
    int64_t subagent_hard_brake = 0;
    int64_t caller_is_ro = -1;
    std::string branch_jail_id;
    bool found_row = false;
    {
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT has_branch_jail, subagent_hard_brake, caller_is_ro, COALESCE(branch_jail_id,'') "
            "FROM conv_state WHERE cid = ?";
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK && stmt) {
            sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                has_branch_jail = sqlite3_column_int64(stmt, 0);
                subagent_hard_brake = sqlite3_column_int64(stmt, 1);
                caller_is_ro = sqlite3_column_int64(stmt, 2);
                if (const unsigned char* bid = sqlite3_column_text(stmt, 3)) {
                    branch_jail_id = reinterpret_cast<const char*>(bid);
                }
                found_row = true;
            }
            sqlite3_finalize(stmt);
        }
    }
    if (!found_row) {
        sqlite3_close(db);
        return "DELEGATE_PY:first_seen_cid";
    }
    if (subagent_hard_brake != 0) {
        sqlite3_close(db);
        return "DELEGATE_PY:subagent_hard_brake";
    }

    // Transcript-head [ACE_BRANCH_JAIL:] check (Turn 2+ parity when lastUserInput no longer has tag!)
    bool tp_hint_supplied = false;
    bool tp_found = false;
    std::wstring tp_w = ResolveTranscriptPath(cid, tp_hint, true, tp_hint_supplied, tp_found);
    if (tp_found && !tp_w.empty()) {
        std::string head;
        if (ReadFileHead(tp_w, head, 65536)) {
            if (has_branch_jail == 0 && HasBranchJailTag(head)) {
                sqlite3_close(db);
                return "DELEGATE_PY:jail_tag_in_transcript_head";
            }
        }
    }

    if (is_edit_file) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:edit_branch_jail";
        }
        sqlite3_close(db);
        return "FAST_ALLOW";
    }

    ReadFileTrackInfo rf_track{};
    if (is_vm) {
        std::string vm_mode = "query";
        if (const JsonValue* mv = args_v->Find("mode")) {
            if (mv->type != JsonValue::Type::String) {
                sqlite3_close(db);
                return "DELEGATE_PY:vm_invalid_mode_type";
            }
            if (!mv->str_val.empty()) vm_mode = mv->str_val;
        }
        if (vm_mode != "query") {
            sqlite3_close(db);
            return "DELEGATE_PY:vm_non_query_mode";
        }
        std::string req_bid;
        if (const JsonValue* bv = args_v->Find("branch_id")) {
            if (bv->type != JsonValue::Type::String) {
                sqlite3_close(db);
                return "DELEGATE_PY:vm_invalid_branch_id_type";
            }
            req_bid = bv->str_val;
        }
        // GATE 2B P1-2: Strict exact match (empty/omitted branch_id on jailed cid MUST delegate!)
        if (has_branch_jail != 0) {
            if (branch_jail_id.empty() || req_bid != branch_jail_id) {
                sqlite3_close(db);
                return "DELEGATE_PY:vm_branch_jail_check";
            }
        }
    } else if (is_exec) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:exec_branch_jail";
        }
        // GATE 2A P0-4: caller_is_ro=-1 (unknown/Turn-0) OR 1 (readonly) MUST delegate!
        if (caller_is_ro != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:exec_caller_ro_or_unknown";
        }
        if (step_idx == 0 && tp_hint_supplied && !tp_found) {
            sqlite3_close(db);
            return "DELEGATE_PY:exec_turn0_unflushed_transcript";
        }
    } else if (is_read_file) {
        const JsonValue* pv = args_v->Find("Path");
        if (!pv || pv->type != JsonValue::Type::String || pv->str_val.empty()) {
            sqlite3_close(db);
            return "DELEGATE_PY:read_file_invalid_path";
        }
        const std::string& fpath = pv->str_val;
        std::string ext = LowerExt(fpath);
        if (IsMediaExt(ext)) {
            sqlite3_close(db);
            return "DELEGATE_PY:read_file_media";
        }
        if (ext != ".pdf") {
            std::wstring wf = Utf8ToWide(fpath);
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (!GetFileAttributesExW(wf.c_str(), GetFileExInfoStandard, &fad)) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_stat_miss";
            }
            if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_is_dir";
            }
            uint64_t fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;

            bool has_start = false, has_end = false, has_bo = false;
            int64_t start_v = 0, end_v = 0, bo_v = 0;
            if (!ParseOptionalIntField(*args_v, "StartLine", has_start, start_v) ||
                !ParseOptionalIntField(*args_v, "EndLine", has_end, end_v) ||
                !ParseOptionalIntField(*args_v, "ByteOffset", has_bo, bo_v)) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_invalid_range_type";
            }

            const bool is_unranged = (!has_start && !has_end && !has_bo);
            if (is_unranged && fsize > 28672ULL) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_giant_unranged";
            }
            if (is_unranged && fsize >= 4096ULL && IsReadBatchCodeExt(ext)) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_batch_tracker";
            }

            const int64_t req_bo = has_bo ? bo_v : 0;
            int64_t req_s = 1;
            int64_t req_e = 800;
            if (has_start || has_end) {
                req_s = std::max<int64_t>(1, has_start ? start_v : 1);
                req_e = has_end ? end_v : (req_s + 799);
                req_e = std::max(req_s, std::min(req_e, req_s + 799));
            }
            if (req_bo == 0 && fsize > 46080ULL) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_46k_eff_end";
            }

            std::string norm_p = NormalizeWinPathLowerUtf8(fpath);
            if (norm_p.empty()) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_norm_fail";
            }

            bool has_prior = false;
            sqlite3_stmt* tstmt = nullptr;
            if (sqlite3_prepare_v2(db, "SELECT 1 FROM text_reads WHERE cid = ? AND norm_path = ? LIMIT 1", -1, &tstmt, nullptr) == SQLITE_OK && tstmt) {
                sqlite3_bind_text(tstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                sqlite3_bind_text(tstmt, 2, norm_p.c_str(), static_cast<int>(norm_p.size()), SQLITE_STATIC);
                if (sqlite3_step(tstmt) == SQLITE_ROW) has_prior = true;
                sqlite3_finalize(tstmt);
            } else {
                if (tstmt) sqlite3_finalize(tstmt);
                sqlite3_close(db);
                return "DELEGATE_PY:text_reads_query_fail";
            }
            if (has_prior) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_overlap_check";
            }

            rf_track.should_record = true;
            rf_track.norm_path = std::move(norm_p);
            rf_track.req_s = req_s;
            rf_track.eff_e = req_e;
            rf_track.req_bo = req_bo;
            rf_track.sig = std::to_string(FileTimeToUnixNs(fad.ftLastWriteTime)) + ":" + std::to_string(fsize);
        }
    }

    // Canonical Key-Sorted UTF-8 JSON SHA-256 Loop-Breaker (byte-identical to Python!)
    std::string canon_args;
    canon_args.reserve(256);
    if (!SerializeCanonicalJsonNoFloat(*args_v, canon_args)) {
        sqlite3_close(db);
        return "DELEGATE_PY:float_arg_hash";
    }
    std::string hash_input = tool_name + ":" + canon_args;
    std::string call_hash = Sha256Hex16(hash_input);
    if (call_hash.empty()) {
        sqlite3_close(db);
        return "DELEGATE_PY:hash_fail";
    }

    std::vector<std::string> hist;
    hist.reserve(6);
    {
        sqlite3_stmt* hstmt = nullptr;
        if (sqlite3_prepare_v2(db, "SELECT call_hash FROM tool_history WHERE cid = ? ORDER BY id DESC LIMIT 6", -1, &hstmt, nullptr) == SQLITE_OK && hstmt) {
            sqlite3_bind_text(hstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            while (sqlite3_step(hstmt) == SQLITE_ROW) {
                const unsigned char* hv = sqlite3_column_text(hstmt, 0);
                hist.emplace_back(hv ? reinterpret_cast<const char*>(hv) : "");
            }
            sqlite3_finalize(hstmt);
        } else {
            if (hstmt) sqlite3_finalize(hstmt);
            sqlite3_close(db);
            return "DELEGATE_PY:hist_query_fail";
        }
    }

    int c_same = 1;
    for (const auto& hv : hist) {
        if (hv == call_hash) ++c_same;
        else break;
    }
    bool alt = false;
    if (hist.size() >= 5) {
        if (call_hash != hist[0] &&
            call_hash == hist[1] && call_hash == hist[3] &&
            hist[0] == hist[2] && hist[0] == hist[4]) {
            alt = true;
        }
    }
    if (c_same > 3 || alt) {
        sqlite3_close(db);
        return alt ? "DELEGATE_PY:loop_alternating" : "DELEGATE_PY:loop_consecutive";
    }

    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return "DELEGATE_PY:db_begin_fail";
    }

    bool tx_ok = true;
    const int64_t now_sec = GetUnixTimeSec();
    {
        sqlite3_stmt* istmt = nullptr;
        if (sqlite3_prepare_v2(db, "INSERT INTO tool_history(cid, step_idx, tool_name, call_hash, ts) VALUES(?, ?, ?, ?, ?)", -1, &istmt, nullptr) == SQLITE_OK && istmt) {
            sqlite3_bind_text(istmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_int64(istmt, 2, step_idx);
            sqlite3_bind_text(istmt, 3, tool_name.c_str(), static_cast<int>(tool_name.size()), SQLITE_STATIC);
            sqlite3_bind_text(istmt, 4, call_hash.c_str(), static_cast<int>(call_hash.size()), SQLITE_STATIC);
            sqlite3_bind_int64(istmt, 5, now_sec);
            if (sqlite3_step(istmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(istmt);
        } else {
            if (istmt) sqlite3_finalize(istmt);
            tx_ok = false;
        }
    }
    if (tx_ok) {
        sqlite3_stmt* pstmt = nullptr;
        if (sqlite3_prepare_v2(db, "DELETE FROM tool_history WHERE cid = ? AND id NOT IN (SELECT id FROM tool_history WHERE cid = ? ORDER BY id DESC LIMIT 10)", -1, &pstmt, nullptr) == SQLITE_OK && pstmt) {
            sqlite3_bind_text(pstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_text(pstmt, 2, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            if (sqlite3_step(pstmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(pstmt);
        } else {
            if (pstmt) sqlite3_finalize(pstmt);
            tx_ok = false;
        }
    }
    if (tx_ok && rf_track.should_record) {
        sqlite3_stmt* rstmt = nullptr;
        const char* sql_v7 =
            "INSERT OR REPLACE INTO text_reads(cid, norm_path, start_line, end_line, byte_offset, sig, updated_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?)";
        if (sqlite3_prepare_v2(db, sql_v7, -1, &rstmt, nullptr) == SQLITE_OK && rstmt) {
            sqlite3_bind_text(rstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_text(rstmt, 2, rf_track.norm_path.c_str(), static_cast<int>(rf_track.norm_path.size()), SQLITE_STATIC);
            sqlite3_bind_int64(rstmt, 3, rf_track.req_s);
            sqlite3_bind_int64(rstmt, 4, rf_track.eff_e);
            sqlite3_bind_int64(rstmt, 5, rf_track.req_bo);
            sqlite3_bind_text(rstmt, 6, rf_track.sig.c_str(), static_cast<int>(rf_track.sig.size()), SQLITE_STATIC);
            sqlite3_bind_int64(rstmt, 7, now_sec);
            if (sqlite3_step(rstmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(rstmt);
        } else {
            if (rstmt) sqlite3_finalize(rstmt);
            tx_ok = false;
        }
    }

    if (!tx_ok || sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return "DELEGATE_PY:db_commit_fail";
    }

    sqlite3_close(db);
    return "FAST_ALLOW";
}

// ============================================================================
// Feature (b): Velocity-Aware Predictive Pre-Cliff + Async Edit Diag Piggyback
// ============================================================================

struct PreInvResult {
    bool handled = false;
    std::string out_json;  // "{}" or "{\"injectSteps\":[...]}"
};

PreInvResult TryPreInvocationFastPassV8(
    const std::string& stdin_buf,
    bool stdin_truncated,
    const std::string& state_db_utf8,
    const FastConfig& cfg
) {
    PreInvResult res{false, "{}"};
    if (stdin_truncated || cfg.parse_error) return res;
    if (cfg.root_guard_enabled || cfg.has_test_overrides || cfg.has_skip_cids) return res;

    std::string cid, tp_hint, last_user_input;
    ScanJsonString(stdin_buf, "conversationId", cid);
    ScanJsonString(stdin_buf, "transcriptPath", tp_hint);
    ScanJsonString(stdin_buf, "lastUserInput", last_user_input);
    if (cid.empty()) {
        res.handled = true;
        return res;
    }

    // Read-only brief wait ONLY if a fresh (<3s) pending async edit diag exists (zero write lock!)
    PeekWaitPendingEditDiags(state_db_utf8, cid, 45);

    bool hint_supplied = false;
    bool tp_found = false;
    // Read transcript_full.jsonl FIRST (fallback to transcript.jsonl only if absent) with 1 MiB tail!
    std::wstring tp = ResolveTranscriptPath(cid, tp_hint, true, hint_supplied, tp_found);
    if (!tp_found || tp.empty()) return res;

    std::string head, tail;
    bool tail_truncated = false;
    if (!ReadFileHeadAndTail(tp, head, tail, tail_truncated, 1048576)) return res;
    const bool is_root = IsRootFromLine0(head);

    std::string_view tail_view(tail);
    if (tail_truncated) {
        size_t first_nl = tail_view.find('\n');
        if (first_nl != std::string_view::npos) {
            tail_view.remove_prefix(first_nl + 1);
        }
    }

    // Single pass: collect tail JSONL lines so we find latest PR, latest CP, AND pending_tool_bytes after PR
    struct LineRef {
        size_t off = 0;
        size_t len = 0;
    };
    std::vector<LineRef> line_refs;
    line_refs.reserve(256);
    {
        size_t pos = 0;
        while (pos < tail_view.size()) {
            size_t nl = tail_view.find('\n', pos);
            size_t end_p = (nl == std::string_view::npos) ? tail_view.size() : nl;
            size_t ln_len = end_p - pos;
            if (ln_len > 0 && tail_view[pos + ln_len - 1] == '\r') --ln_len;
            if (ln_len > 0 && tail_view[pos] == '{') {
                line_refs.push_back(LineRef{pos, ln_len});
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
    }

    bool found_pr = false;
    int64_t pr_in = 0, pr_cr = 0, pr_out = 0, pr_step = -1;
    int64_t last_cp = -1;
    for (size_t idx = line_refs.size(); idx > 0; --idx) {
        std::string_view line = tail_view.substr(line_refs[idx - 1].off, line_refs[idx - 1].len);
        std::string stype;
        if (!ScanJsonString(line, "type", stype)) continue;
        if (stype == "CHECKPOINT" && last_cp < 0) {
            int64_t sidx = -1;
            if (ScanJsonInt64(line, "step_index", sidx)) last_cp = sidx;
        } else if (stype == "PLANNER_RESPONSE" && !found_pr) {
            size_t tok_pos = 0;
            if (FindTopLevelField(line, "input_tokens", tok_pos)) {
                ScanJsonInt64(line, "input_tokens", pr_in);
                ScanJsonInt64(line, "cache_read_tokens", pr_cr);
                ScanJsonInt64(line, "output_tokens", pr_out);
                ScanJsonInt64(line, "step_index", pr_step);
                found_pr = true;
            }
        }
        if (found_pr && last_cp >= 0) break;
    }
    if (!found_pr) return res;

    // Sum UTF-8 pending_tool_bytes for all post-PR non-meta entries (step_index > pr_step)
    int64_t pending_tool_bytes = 0;
    for (const auto& lr : line_refs) {
        std::string_view line = tail_view.substr(lr.off, lr.len);
        int64_t sidx = -1;
        if (!ScanJsonInt64(line, "step_index", sidx) || sidx <= pr_step) continue;
        std::string stype;
        if (!ScanJsonString(line, "type", stype)) continue;
        if (stype == "PLANNER_RESPONSE" || stype == "CHECKPOINT" || stype == "EPHEMERAL_MESSAGE") continue;
        std::string content;
        if (ScanJsonString(line, "content", content)) {
            pending_tool_bytes += static_cast<int64_t>(content.size());
        } else {
            pending_tool_bytes += static_cast<int64_t>(line.size());
        }
    }

    const int64_t pt = pr_in + pr_cr;
    if (pr_cr == 0 && pt >= 30000) return res;

    ConvStateRow row;
    if (!QueryStateDbConvRowV8(state_db_utf8, cid, row)) return res;

    // Fresh unseen CHECKPOINT or <=3 steps post-CP -> delegate so Post-CP working-set index runs
    if (last_cp > row.seen_cp) return res;
    if (last_cp >= 0 && pr_step > last_cp && (pr_step - last_cp) <= 3) return res;
    if (row.cr_streak > 0) return res;
    if (row.has_branch_jail == 0 && (HasBranchJailTag(head) || HasBranchJailTag(last_user_input))) return res;
    if (row.read_batch_pending != 0) return res;
    if (row.is_workflow_child == -1) return res;

    const bool is_subagent = (!is_root || row.is_workflow_child == 1);
    if (is_subagent) {
        if (row.soft_warned != 0 || row.hard_warned != 0 || row.subagent_hard_brake != 0) return res;
        const int64_t brake_delegate_floor = std::min<int64_t>(280000, cfg.subagent_soft_tokens);
        if (pt >= brake_delegate_floor) return res;
        if (!cfg.precliff_175k_enabled && cfg.subagent_advisory_160k_tokens > 0 &&
            pt >= cfg.subagent_advisory_160k_tokens && row.advisory_160k_warned == 0) {
            return res;
        }
    }

    const int64_t effective_cp = std::max(last_cp, row.seen_cp);

    // Check if root Purgatory Radar would trigger Python Model C advisory before mutating DB
    bool update_purgatory = false;
    int64_t new_purg_streak = row.purgatory_streak;
    int64_t new_purg_gen = row.purgatory_last_gen;
    if (!is_subagent && cfg.purgatory_advisory_turns > 0) {
        if (pt < 200000) {
            if (row.purgatory_streak > 0) {
                update_purgatory = true;
                new_purg_streak = 0;
                new_purg_gen = pr_step;
            }
        } else if (row.purgatory_warned_cp != effective_cp && pr_step != row.purgatory_last_gen) {
            int64_t next_streak = row.purgatory_streak + 1;
            if (next_streak >= cfg.purgatory_advisory_turns) {
                return res;  // Delegate to Python for Model C Advisory
            }
            update_purgatory = true;
            new_purg_streak = next_streak;
            new_purg_gen = pr_step;
        }
    }

    // Evaluate Velocity-Aware Predictive Pre-Cliff Guard (in-memory, then persisted atomically)
    bool cliff_state_dirty = false;
    bool cliff_alert = false;
    int64_t cliff_level_emitted = 0;
    int64_t effective_pt = 0;
    int64_t projected_next = 0;

    int64_t c_last_pr_step = row.last_pr_step;
    int64_t c_last_pt = row.last_pt;
    double c_d1 = row.delta_1;
    double c_d2 = row.delta_2;
    double c_d3 = row.delta_3;
    int64_t c_lvl = row.cliff_alert_level;
    int64_t c_cp = row.cliff_alert_cp;

    if (cfg.precliff_175k_enabled) {
        if (c_cp == -2) {
            c_cp = effective_cp;
            cliff_state_dirty = true;
        } else if (effective_cp > c_cp) {
            c_last_pr_step = -1;
            c_last_pt = 0;
            c_d1 = c_d2 = c_d3 = 0.0;
            c_lvl = 0;
            c_cp = effective_cp;
            cliff_state_dirty = true;
        }

        // GATE 2B Guardrail #2: Post-CHECKPOINT / pre-new-PR compaction window -> reset & ZERO false alert!
        if (effective_cp >= 0 && pr_step <= effective_cp) {
            if (c_last_pr_step != -1 || c_last_pt != 0 || c_d1 != 0.0 || c_d2 != 0.0 ||
                c_d3 != 0.0 || c_lvl != 0 || c_cp != effective_cp) {
                c_last_pr_step = -1;
                c_last_pt = 0;
                c_d1 = c_d2 = c_d3 = 0.0;
                c_lvl = 0;
                c_cp = effective_cp;
                cliff_state_dirty = true;
            }
        } else {
            effective_pt = static_cast<int64_t>(std::llround(
                static_cast<double>(pt) + static_cast<double>(pr_out) + (static_cast<double>(pending_tool_bytes) / 2.8)
            ));
            // Deduplicate identical pr_step retries
            if (!(pr_step >= 0 && pr_step == c_last_pr_step)) {
                if (c_last_pt > 0 && pt > c_last_pt) {
                    c_d1 = c_d2;
                    c_d2 = c_d3;
                    c_d3 = static_cast<double>(pt - c_last_pt);
                }
                c_last_pt = pt;
                if (pr_step >= 0) c_last_pr_step = pr_step;
                cliff_state_dirty = true;

                std::vector<double> pos_deltas;
                if (c_d1 > 0.0) pos_deltas.push_back(c_d1);
                if (c_d2 > 0.0) pos_deltas.push_back(c_d2);
                if (c_d3 > 0.0) pos_deltas.push_back(c_d3);

                double cur_delta = std::max(0.0, static_cast<double>(effective_pt - pt));
                std::vector<double> recent;
                if (cur_delta > 0.0) {
                    size_t start_i = (pos_deltas.size() > 2) ? (pos_deltas.size() - 2) : 0;
                    for (size_t k = start_i; k < pos_deltas.size(); ++k) recent.push_back(pos_deltas[k]);
                    recent.push_back(cur_delta);
                } else {
                    recent = pos_deltas;
                }
                int64_t velocity = 0;
                if (!recent.empty()) {
                    double sum = 0.0;
                    for (double x : recent) sum += x;
                    double mean_d = sum / static_cast<double>(recent.size());
                    velocity = static_cast<int64_t>(std::llround(std::max(mean_d, cur_delta)));
                }
                projected_next = effective_pt + velocity + 18000;

                const int64_t direct_floor = (cfg.precliff_175k_tokens > 0) ? cfg.precliff_175k_tokens : 175000;
                if (c_lvl == 0) {
                    if (effective_pt >= direct_floor || (effective_pt >= 160000 && projected_next >= 198000)) {
                        c_lvl = 1;
                        cliff_alert = true;
                        cliff_level_emitted = 1;
                    }
                } else if (c_lvl == 1 && effective_pt >= 185000) {
                    c_lvl = 2;
                    cliff_alert = true;
                    cliff_level_emitted = 2;
                }
            }
        }
    }

    // Commit state updates + consume pending_edit_diags atomically in ONE BEGIN IMMEDIATE tx!
    std::string edit_diag_msg;
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK || !db) {
        if (db) sqlite3_close(db);
        return res;
    }
    sqlite3_busy_timeout(db, 300);
    sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
    sqlite3_exec(db, "PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);

    if (sqlite3_exec(db, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return res;
    }

    bool tx_ok = true;
    const int64_t now_sec = GetUnixTimeSec();
    if (cliff_state_dirty) {
        sqlite3_stmt* cstmt = nullptr;
        const char* csql =
            "UPDATE conv_state SET last_pr_step = ?, last_pt = ?, delta_1 = ?, delta_2 = ?, delta_3 = ?, "
            "cliff_alert_level = ?, cliff_alert_cp = ?, updated_at = ? WHERE cid = ?";
        if (sqlite3_prepare_v2(db, csql, -1, &cstmt, nullptr) == SQLITE_OK && cstmt) {
            sqlite3_bind_int64(cstmt, 1, c_last_pr_step);
            sqlite3_bind_int64(cstmt, 2, c_last_pt);
            sqlite3_bind_double(cstmt, 3, c_d1);
            sqlite3_bind_double(cstmt, 4, c_d2);
            sqlite3_bind_double(cstmt, 5, c_d3);
            sqlite3_bind_int64(cstmt, 6, c_lvl);
            sqlite3_bind_int64(cstmt, 7, c_cp);
            sqlite3_bind_int64(cstmt, 8, now_sec);
            sqlite3_bind_text(cstmt, 9, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            if (sqlite3_step(cstmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(cstmt);
        } else {
            if (cstmt) sqlite3_finalize(cstmt);
            tx_ok = false;
        }
    }
    if (tx_ok && cliff_alert && is_subagent && row.advisory_160k_warned == 0) {
        sqlite3_stmt* astmt = nullptr;
        if (sqlite3_prepare_v2(db, "UPDATE conv_state SET advisory_160k_warned = 1, updated_at = ? WHERE cid = ?", -1, &astmt, nullptr) == SQLITE_OK && astmt) {
            sqlite3_bind_int64(astmt, 1, now_sec);
            sqlite3_bind_text(astmt, 2, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            if (sqlite3_step(astmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(astmt);
        } else {
            if (astmt) sqlite3_finalize(astmt);
            tx_ok = false;
        }
    }
    if (tx_ok && cliff_alert && !is_subagent && cliff_level_emitted == 1) {
        sqlite3_stmt* wstmt = nullptr;
        if (sqlite3_prepare_v2(db, "UPDATE conv_state SET precliff_175k_warned_cp = ?, updated_at = ? WHERE cid = ?", -1, &wstmt, nullptr) == SQLITE_OK && wstmt) {
            sqlite3_bind_int64(wstmt, 1, effective_cp);
            sqlite3_bind_int64(wstmt, 2, now_sec);
            sqlite3_bind_text(wstmt, 3, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            if (sqlite3_step(wstmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(wstmt);
        } else {
            if (wstmt) sqlite3_finalize(wstmt);
            tx_ok = false;
        }
    }
    if (tx_ok && update_purgatory) {
        sqlite3_stmt* pstmt = nullptr;
        if (sqlite3_prepare_v2(db, "UPDATE conv_state SET purgatory_streak = ?, purgatory_last_gen = ?, updated_at = ? WHERE cid = ?", -1, &pstmt, nullptr) == SQLITE_OK && pstmt) {
            sqlite3_bind_int64(pstmt, 1, new_purg_streak);
            sqlite3_bind_int64(pstmt, 2, new_purg_gen);
            sqlite3_bind_int64(pstmt, 3, now_sec);
            sqlite3_bind_text(pstmt, 4, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            if (sqlite3_step(pstmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(pstmt);
        } else {
            if (pstmt) sqlite3_finalize(pstmt);
            tx_ok = false;
        }
    }
    if (tx_ok) {
        edit_diag_msg = ConsumePendingEditDiags(db, cid);
    }

    if (!tx_ok || sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return res;
    }
    sqlite3_close(db);

    std::vector<std::string> steps;
    if (!edit_diag_msg.empty()) {
        steps.push_back("{\"ephemeralMessage\":" + JsonQuoteString(edit_diag_msg) + "}");
    }
    if (cliff_alert) {
        std::string eff_s = FormatThousands(effective_pt);
        std::string proj_s = FormatThousands(projected_next);
        if (!is_subagent) {
            std::string msg = (cliff_level_emitted == 1)
                ? ("[ACE Predictive Pre-Cliff Advisory L1]: Effective context ~" + eff_s +
                   " tok (projected next ~" + proj_s +
                   " tok, approaching 200k 2x pricing tier). Full 512k remains 100% unlocked — "
                   "NEVER rush, compress reasoning, or skip verification. At your next natural completed "
                   "milestone, consider mcp_ace_memory(action='pack_handoff') (PCSC v2) + /compact to reset back to 1x (~20k) with zero amnesia.")
                : ("[ACE Predictive Pre-Cliff Advisory L2]: Effective context ~" + eff_s +
                   " tok (projected next ~" + proj_s +
                   " tok, imminent 200k 2x tier). Full 512k remains unlocked; wrap current milestone cleanly "
                   "or call mcp_ace_memory(action='pack_handoff') (PCSC v2) + /compact when ready.");
            steps.push_back("{\"ephemeralMessage\":" + JsonQuoteString(msg) + "}");
        } else {
            std::string msg =
                "[QuotaGuard Predictive Telemetry L" + std::to_string(cliff_level_emitted) +
                "]: Effective context ~" + eff_s + " tok (projected next ~" + proj_s +
                " tok, approaching 200k 2x tier). Prefer batch mcp_ace_read(root=..., items=[...], mode='contract'|'symbol'), "
                "mcp_ace_graph(action='bundle'|'manifest'), and co-batch final write_file + send_message; "
                "NEVER cut short required verification — full 512k remains unlocked.";
            steps.push_back("{\"systemMessage\":{\"systemMessage\":" + JsonQuoteString(msg) + "}}");
        }
    }

    res.handled = true;
    if (steps.empty()) {
        res.out_json = "{}";
    } else {
        std::string out = "{\"injectSteps\":[";
        for (size_t i = 0; i < steps.size(); ++i) {
            if (i > 0) out.push_back(',');
            out.append(steps[i]);
        }
        out.append("]}");
        res.out_json = std::move(out);
    }
    return res;
}

// ============================================================================
// Feature (c): Detached Async PostToolUse(edit_file) -> Piggyback & file_mutations
// ============================================================================

struct PostToolResult {
    std::string status;
    std::string norm_path;
    int64_t mutated_at_ns = 0;
};

PostToolResult HandlePostToolPiggyback(
    const std::string& stdin_buf,
    const RuntimePaths& rp,
    bool force_custom_async
) {
    PostToolResult out{"SKIP", "", 0};
    JsonValue root;
    JsonParseError perr = JsonParseError::None;
    StrictJsonParser parser(stdin_buf);
    if (!parser.Parse(root, perr) || root.type != JsonValue::Type::Object) {
        out.status = "SKIP_PARSE";
        return out;
    }

    if (const JsonValue* err_v = root.Find("error")) {
        if (err_v->type == JsonValue::Type::String && !err_v->str_val.empty()) {
            out.status = "SKIP_ERROR";
            return out;
        }
        if (err_v->type != JsonValue::Type::Null && err_v->type != JsonValue::Type::String) {
            out.status = "SKIP_ERROR";
            return out;
        }
    }

    const JsonValue* tc_v = root.Find("toolCall");
    if (!tc_v || tc_v->type != JsonValue::Type::Object) return out;
    const JsonValue* args_v = tc_v->Find("args");
    if (!args_v || args_v->type != JsonValue::Type::Object) return out;

    std::string tool_name;
    if (const JsonValue* nv = tc_v->Find("name"); nv && nv->type == JsonValue::Type::String) {
        tool_name = nv->str_val;
    }

    std::string fpath;
    if (const JsonValue* pv = args_v->Find("Path"); pv && pv->type == JsonValue::Type::String) {
        fpath = pv->str_val;
    } else if (const JsonValue* pv2 = args_v->Find("path"); pv2 && pv2->type == JsonValue::Type::String) {
        fpath = pv2->str_val;
    }
    if (fpath.empty()) return out;

    std::string cid;
    if (const JsonValue* cv = root.Find("conversationId"); cv && cv->type == JsonValue::Type::String) {
        cid = cv->str_val;
    }

    std::string norm_path = NormalizeWinPathLowerUtf8(fpath);
    if (norm_path.empty()) return out;

    const std::string ext = LowerExt(fpath);
    const bool is_edit = (tool_name.empty() || tool_name == "edit_file");
    const bool should_async_diag = !cid.empty() && !rp.state_db_utf8.empty() &&
                                   (force_custom_async || (is_edit && IsAsyncSyntaxCheckExt(ext)));

    int64_t persisted_ns = GetUnixTimeNs();
    out.norm_path = norm_path;

    // 1. Write strictly monotonic mutated_at_ns-stamped pending_edit_diags row into state.db
    bool wrote_pending_row = false;
    if (should_async_diag) {
        std::wstring state_parent = GetParentDirW(Utf8ToWide(rp.state_db_utf8));
        if (!state_parent.empty()) CreateDirectoryW(state_parent.c_str(), nullptr);

        sqlite3* db = nullptr;
        if (sqlite3_open_v2(rp.state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK && db) {
            sqlite3_busy_timeout(db, 5000);
            sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
            sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);
            sqlite3_exec(
                db,
                "CREATE TABLE IF NOT EXISTS pending_edit_diags ("
                "  cid TEXT NOT NULL,"
                "  norm_path TEXT NOT NULL,"
                "  mutated_at_ns INTEGER NOT NULL,"
                "  status TEXT NOT NULL DEFAULT 'pending',"
                "  diag_text TEXT NOT NULL DEFAULT '',"
                "  PRIMARY KEY (cid, norm_path)"
                ");",
                nullptr, nullptr, nullptr);

            for (int attempt = 0; attempt < 25; ++attempt) {
                int rc_beg = sqlite3_exec(db, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr);
                if (rc_beg == SQLITE_BUSY || rc_beg == SQLITE_LOCKED) {
                    Sleep(5);
                    continue;
                }
                if (rc_beg != SQLITE_OK) break;

                int64_t fresh_ns = GetUnixTimeNs();
                bool ok_tx = true;
                sqlite3_stmt* stmt = nullptr;
                const char* upsert_sql =
                    "INSERT OR REPLACE INTO pending_edit_diags(cid, norm_path, mutated_at_ns, status, diag_text) "
                    "VALUES(?1, ?2, MAX(?3, COALESCE((SELECT MAX(mutated_at_ns) FROM pending_edit_diags), 0) + 1), 'pending', '')";
                if (sqlite3_prepare_v2(db, upsert_sql, -1, &stmt, nullptr) == SQLITE_OK && stmt) {
                    sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_bind_text(stmt, 2, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(stmt, 3, fresh_ns);
                    if (sqlite3_step(stmt) != SQLITE_DONE) ok_tx = false;
                    sqlite3_finalize(stmt);
                } else {
                    if (stmt) sqlite3_finalize(stmt);
                    ok_tx = false;
                }

                if (ok_tx) {
                    sqlite3_stmt* qstmt = nullptr;
                    if (sqlite3_prepare_v2(
                            db,
                            "SELECT mutated_at_ns FROM pending_edit_diags WHERE cid=?1 AND norm_path=?2",
                            -1, &qstmt, nullptr) == SQLITE_OK && qstmt) {
                        sqlite3_bind_text(qstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                        sqlite3_bind_text(qstmt, 2, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                        if (sqlite3_step(qstmt) == SQLITE_ROW) {
                            persisted_ns = sqlite3_column_int64(qstmt, 0);
                        }
                        sqlite3_finalize(qstmt);
                    } else {
                        if (qstmt) sqlite3_finalize(qstmt);
                        ok_tx = false;
                    }
                }

                if (ok_tx && sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
                    wrote_pending_row = true;
                    break;
                }
                sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
                Sleep(5);
            }
            sqlite3_close(db);
        }
    }

    // 2. Record file_mutations in ace_state.db using exact monotonic ON CONFLICT(norm_path) DO UPDATE
    if (!rp.ace_db_utf8.empty()) {
        std::wstring ace_parent = GetParentDirW(Utf8ToWide(rp.ace_db_utf8));
        if (!ace_parent.empty()) CreateDirectoryW(ace_parent.c_str(), nullptr);

        sqlite3* adb = nullptr;
        if (sqlite3_open_v2(rp.ace_db_utf8.c_str(), &adb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK && adb) {
            sqlite3_busy_timeout(adb, 5000);
            sqlite3_db_config(adb, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
            sqlite3_exec(adb, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);
            sqlite3_exec(
                adb,
                "CREATE TABLE IF NOT EXISTS file_mutations ("
                "  norm_path TEXT PRIMARY KEY,"
                "  mutated_at_ns INTEGER NOT NULL,"
                "  cid TEXT NOT NULL DEFAULT ''"
                ");",
                nullptr, nullptr, nullptr);

            for (int attempt = 0; attempt < 25; ++attempt) {
                int rc_beg = sqlite3_exec(adb, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr);
                if (rc_beg == SQLITE_BUSY || rc_beg == SQLITE_LOCKED) {
                    Sleep(5);
                    continue;
                }
                if (rc_beg != SQLITE_OK) break;

                bool ok_atx = true;
                sqlite3_stmt* astmt = nullptr;
                const char* fm_sql = !wrote_pending_row
                    ? "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) "
                      "VALUES(?1, MAX(?2, COALESCE((SELECT MAX(mutated_at_ns) FROM file_mutations), 0) + 1), ?3) "
                      "ON CONFLICT(norm_path) DO UPDATE SET "
                      "mutated_at_ns = MAX(excluded.mutated_at_ns, file_mutations.mutated_at_ns + 1), "
                      "cid = excluded.cid"
                    : "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) VALUES(?1, ?2, ?3) "
                      "ON CONFLICT(norm_path) DO UPDATE SET "
                      "mutated_at_ns = MAX(excluded.mutated_at_ns, file_mutations.mutated_at_ns), "
                      "cid = CASE WHEN excluded.mutated_at_ns >= file_mutations.mutated_at_ns THEN excluded.cid ELSE file_mutations.cid END";
                if (sqlite3_prepare_v2(adb, fm_sql, -1, &astmt, nullptr) == SQLITE_OK && astmt) {
                    sqlite3_bind_text(astmt, 1, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(astmt, 2, persisted_ns);
                    sqlite3_bind_text(astmt, 3, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    if (sqlite3_step(astmt) != SQLITE_DONE) ok_atx = false;
                    sqlite3_finalize(astmt);
                } else {
                    if (astmt) sqlite3_finalize(astmt);
                    ok_atx = false;
                }
                if (ok_atx && !wrote_pending_row) {
                    sqlite3_stmt* fq = nullptr;
                    if (sqlite3_prepare_v2(adb, "SELECT mutated_at_ns FROM file_mutations WHERE norm_path=?1", -1, &fq, nullptr) == SQLITE_OK && fq) {
                        sqlite3_bind_text(fq, 1, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                        if (sqlite3_step(fq) == SQLITE_ROW) {
                            persisted_ns = sqlite3_column_int64(fq, 0);
                        }
                        sqlite3_finalize(fq);
                    }
                }
                if (ok_atx && sqlite3_exec(adb, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
                    break;
                }
                sqlite3_exec(adb, "ROLLBACK;", nullptr, nullptr, nullptr);
                Sleep(5);
            }
            sqlite3_close(adb);
        }
    }

    out.mutated_at_ns = persisted_ns;

    // 3. Detached async syntax checker via CreateProcessW with explicit lpApplicationName & Win32 argv quoting!
    if (wrote_pending_row) {
        std::wstring exe_w = !rp.async_exe_utf8.empty() ? Utf8ToWide(rp.async_exe_utf8) : rp.python_exe_w;
        std::wstring script_w = !rp.async_script_utf8.empty() ? Utf8ToWide(rp.async_script_utf8) : rp.guard_py_w;
        const bool is_builtin_worker = rp.async_script_utf8.empty();

        if (!exe_w.empty() && !script_w.empty() && FileExistsW(script_w)) {
            std::wstring db_w = Utf8ToWide(rp.state_db_utf8);
            std::wstring cid_w = Utf8ToWide(cid);
            std::wstring norm_w = Utf8ToWide(norm_path);
            std::wstring raw_w = Utf8ToWide(fpath);
            std::wstring ts_w = std::to_wstring(persisted_ns);

            std::wstring cmd_w = QuoteWin32ArgW(exe_w) + L" -S -B " + QuoteWin32ArgW(script_w);
            if (is_builtin_worker) {
                cmd_w += L" --edit-diag-worker";
            }
            cmd_w += L" " + QuoteWin32ArgW(db_w) +
                     L" " + QuoteWin32ArgW(cid_w) +
                     L" " + QuoteWin32ArgW(norm_w) +
                     L" " + QuoteWin32ArgW(raw_w) +
                     L" " + QuoteWin32ArgW(ts_w);

            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(exe_w.c_str(), cmd_w.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                out.status = "ASYNC_SPAWNED";
                return out;
            }
            out.status = "ASYNC_FAIL";
            return out;
        }
    }

    out.status = "RECORDED";
    return out;
}

// ============================================================================
// PostInvocation Fast-Pass & Python Delegation
// ============================================================================

bool TryPostInvocationFastPass(const std::string& stdin_buf, bool stdin_truncated, const FastConfig& cfg) {
    if (stdin_truncated || cfg.parse_error) return false;
    if (cfg.has_test_overrides) return false;
    if (!cfg.auto_park_child_send_message && !cfg.auto_park_bg_run_command) return true;

    std::string cid, tp_hint;
    ScanJsonString(stdin_buf, "conversationId", cid);
    ScanJsonString(stdin_buf, "transcriptPath", tp_hint);
    if (cid.empty()) return true;

    bool hint_supplied = false, tp_found = false;
    std::wstring tp = ResolveTranscriptPath(cid, tp_hint, false, hint_supplied, tp_found);
    if (!tp_found || tp.empty()) return false;

    std::string head, tail;
    bool trunc = false;
    if (!ReadFileHeadAndTail(tp, head, tail, trunc, 1048576)) return false;

    size_t end = tail.size();
    while (end > 0) {
        size_t start = tail.rfind('\n', end - 1);
        size_t line_start = (start == std::string::npos) ? 0 : start + 1;
        std::string_view line(tail.data() + line_start, end - line_start);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (!line.empty() && line.front() == '{') {
            std::string stype;
            if (ScanJsonString(line, "type", stype) && stype == "PLANNER_RESPONSE") {
                bool has_send = (line.find("\"send_message\"") != std::string_view::npos);
                bool has_cmd  = (line.find("\"run_command\"") != std::string_view::npos);
                return (!has_send && !has_cmd);
            }
        }
        if (start == std::string::npos) break;
        end = start;
    }
    return false;
}

bool DelegateToPython(
    const RuntimePaths& rp,
    const std::wstring& mode_w,
    const std::string& stdin_buf,
    bool stream_stdin_remainder = false
) {
    if (rp.python_exe_w.empty() || !FileExistsW(rp.runner_py_w)) return false;

    // Propagate isolated test overrides to Python child if explicitly supplied on CLI
    if (rp.custom_state_db && !rp.state_db_utf8.empty()) {
        std::wstring sdb = Utf8ToWide(rp.state_db_utf8);
        SetEnvironmentVariableW(L"QUOTA_GUARD_STATE_DB", sdb.c_str());
    }
    if (rp.custom_config && !rp.config_path_utf8.empty()) {
        std::wstring cfgp = Utf8ToWide(rp.config_path_utf8);
        SetEnvironmentVariableW(L"QUOTA_GUARD_CONFIG", cfgp.c_str());
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hInRead = nullptr, hInWrite = nullptr;
    HANDLE hOutRead = nullptr, hOutWrite = nullptr;
    if (!CreatePipe(&hInRead, &hInWrite, &sa, 0)) return false;
    SetHandleInformation(hInWrite, HANDLE_FLAG_INHERIT, 0);
    if (!CreatePipe(&hOutRead, &hOutWrite, &sa, 0)) {
        CloseHandle(hInRead);
        CloseHandle(hInWrite);
        return false;
    }
    SetHandleInformation(hOutRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput  = hInRead;
    si.hStdOutput = hOutWrite;
    si.hStdError  = GetStdHandle(STD_ERROR_HANDLE);

    std::wstring safe_mode;
    safe_mode.reserve(mode_w.size());
    for (wchar_t ch : mode_w) {
        if ((ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z') ||
            (ch >= L'0' && ch <= L'9') || ch == L'_' || ch == L'-') {
            safe_mode.push_back(ch);
        }
    }
    if (safe_mode.empty()) safe_mode = L"pre_invocation";

    std::wstring cmdline = QuoteWin32ArgW(rp.python_exe_w) + L" -S -B " +
                           QuoteWin32ArgW(rp.runner_py_w) + L" " +
                           QuoteWin32ArgW(safe_mode);

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        rp.python_exe_w.c_str(),
        cmdline.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi
    );
    CloseHandle(hInRead);
    CloseHandle(hOutWrite);
    if (!ok) {
        CloseHandle(hInWrite);
        CloseHandle(hOutRead);
        return false;
    }

    std::thread writer_thr([hInWrite, &stdin_buf, stream_stdin_remainder]() {
        bool write_ok = true;
        const char* p = stdin_buf.data();
        size_t rem = stdin_buf.size();
        while (rem > 0) {
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(rem, 65536));
            DWORD written = 0;
            if (!WriteFile(hInWrite, p, chunk, &written, nullptr) || written == 0) {
                write_ok = false;
                break;
            }
            p += written;
            rem -= written;
        }
        if (write_ok && stream_stdin_remainder) {
            HANDLE hParentIn = GetStdHandle(STD_INPUT_HANDLE);
            if (hParentIn && hParentIn != INVALID_HANDLE_VALUE) {
                constexpr size_t kMaxStreamTotal = 128 * 1024 * 1024;
                size_t total_forwarded = stdin_buf.size();
                char rbuf[65536];
                DWORD nr = 0;
                while (total_forwarded < kMaxStreamTotal &&
                       ReadFile(hParentIn, rbuf, sizeof(rbuf), &nr, nullptr) && nr > 0) {
                    const char* rp_ptr = rbuf;
                    size_t rrem = nr;
                    while (rrem > 0) {
                        DWORD written = 0;
                        if (!WriteFile(hInWrite, rp_ptr, static_cast<DWORD>(rrem), &written, nullptr) || written == 0) {
                            write_ok = false;
                            break;
                        }
                        rp_ptr += written;
                        rrem -= written;
                        total_forwarded += written;
                    }
                    if (!write_ok) break;
                }
            }
        }
        CloseHandle(hInWrite);
    });

    std::string child_out;
    std::thread reader_thr([hOutRead, &child_out]() {
        char buf[4096];
        DWORD nread = 0;
        while (ReadFile(hOutRead, buf, sizeof(buf), &nread, nullptr) && nread > 0) {
            if (child_out.size() < 4 * 1024 * 1024) {
                child_out.append(buf, nread);
            }
        }
        CloseHandle(hOutRead);
    });

    DWORD wait_res = WaitForSingleObject(pi.hProcess, 8800);
    DWORD exit_code = 1;
    if (wait_res == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 500);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (writer_thr.joinable()) writer_thr.join();
    if (reader_thr.joinable()) reader_thr.join();

    if (wait_res == WAIT_OBJECT_0 && exit_code == 0 && !child_out.empty()) {
        WriteStdoutRaw(child_out);
        return true;
    }
    return false;
}

// ============================================================================
// Main Dispatcher + Win32 SEH Fail-Open Envelope
// ============================================================================

int RunInner(int argc, wchar_t** argv) {
    std::wstring mode_w = (argc > 1 && argv[1]) ? std::wstring(argv[1]) : L"pre_invocation";
    RuntimePaths rp = ResolveRuntimePaths(argc, argv);

    if (mode_w == L"self_check") {
        std::string out = "{\"version\":\"0.1.0\",\"exe_dir\":" + JsonQuoteString(WideToUtf8(rp.script_dir_w)) +
                          ",\"python_exe\":" + JsonQuoteString(WideToUtf8(rp.python_exe_w)) +
                          ",\"config_path\":" + JsonQuoteString(rp.config_path_utf8) +
                          ",\"state_db\":" + JsonQuoteString(rp.state_db_utf8) +
                          ",\"temp_dir\":" + JsonQuoteString(WideToUtf8(GetTempDirW())) + "}";
        WriteStdoutRaw(out);
        return 0;
    }

    const bool is_pre_tool = (
        mode_w == L"pre_tool" || mode_w == L"pre_tool_edit" ||
        mode_w == L"pre_tool_ace" || mode_w == L"PreToolUse"
    );
    const char* fallback = is_pre_tool ? "{\"decision\":\"allow\"}" : "{}";

    bool stdin_truncated = false;
    std::string stdin_buf = ReadAllStdin(stdin_truncated);

    if (mode_w == L"canon_hash") {
        JsonValue root;
        JsonParseError perr = JsonParseError::None;
        StrictJsonParser parser(stdin_buf);
        if (!parser.Parse(root, perr) || root.type != JsonValue::Type::Object) {
            std::string err_lbl = (perr == JsonParseError::DuplicateKey) ? "duplicate_json_key"
                                : (perr == JsonParseError::InvalidSurrogate) ? "invalid_surrogate"
                                : "json_parse_fail";
            WriteStdoutRaw("{\"ok\":false,\"error\":" + JsonQuoteString(err_lbl) + "}");
            return 0;
        }
        const JsonValue* tn = root.Find("name");
        const JsonValue* av = root.Find("args");
        if (!tn || tn->type != JsonValue::Type::String || !av) {
            WriteStdoutRaw("{\"ok\":false,\"error\":\"missing_fields\"}");
            return 0;
        }
        std::string canon;
        if (!SerializeCanonicalJsonNoFloat(*av, canon)) {
            WriteStdoutRaw("{\"ok\":false,\"decision\":\"delegate\",\"reason\":\"DELEGATE_PY:float_arg_hash\",\"error\":\"DELEGATE_PY:float_arg_hash\"}");
            return 0;
        }
        std::string h = Sha256Hex16(tn->str_val + ":" + canon);
        WriteStdoutRaw("{\"ok\":true,\"canon\":" + JsonQuoteString(canon) +
                       ",\"hash\":" + JsonQuoteString(h) + "}");
        return 0;
    }

    if (mode_w == L"post_tool" || mode_w == L"post_tool_mutate" || mode_w == L"PostToolUse") {
        HandlePostToolPiggyback(stdin_buf, rp, false);
        WriteStdoutRaw("{}");
        return 0;
    }

    if (mode_w == L"post_tool_piggyback") {
        PostToolResult res = HandlePostToolPiggyback(stdin_buf, rp, true);
        WriteStdoutRaw("{\"status\":" + JsonQuoteString(res.status) +
                       ",\"norm_path\":" + JsonQuoteString(res.norm_path) +
                       ",\"mutated_at_ns\":" + std::to_string(res.mutated_at_ns) + "}");
        return 0;
    }

    FastConfig cfg = LoadFastConfigFromPath(rp.config_path_utf8);
    if (mode_w == L"pre_tool_ace") {
        std::string res = EvaluatePreToolAceFastPass(stdin_buf, stdin_truncated, rp.state_db_utf8, cfg);
        if (res == "FAST_ALLOW") {
            WriteStdoutRaw("{\"decision\":\"allow\",\"fast_pass\":true}");
        } else {
            WriteStdoutRaw("{\"decision\":\"delegate\",\"reason\":" + JsonQuoteString(res) + "}");
        }
        return 0;
    }

    if (!cfg.parse_error && !cfg.enabled) {
        WriteStdoutRaw(fallback);
        return 0;
    }

    if (mode_w == L"pre_invocation" || mode_w == L"PreInvocation") {
        PreInvResult pres = TryPreInvocationFastPassV8(stdin_buf, stdin_truncated, rp.state_db_utf8, cfg);
        if (pres.handled) {
            WriteStdoutRaw(pres.out_json);
            return 0;
        }
        if (!DelegateToPython(rp, L"pre_invocation", stdin_buf, stdin_truncated)) {
            WriteStdoutRaw("{}");
        }
        return 0;
    }

    if (mode_w == L"post_invocation" || mode_w == L"PostInvocation") {
        if (TryPostInvocationFastPass(stdin_buf, stdin_truncated, cfg)) {
            WriteStdoutRaw("{}");
            return 0;
        }
        if (!DelegateToPython(rp, L"post_invocation", stdin_buf, stdin_truncated)) {
            WriteStdoutRaw("{}");
        }
        return 0;
    }

    if (mode_w == L"pre_tool" || mode_w == L"pre_tool_edit" || mode_w == L"PreToolUse") {
        std::string res = EvaluatePreToolAceFastPass(stdin_buf, stdin_truncated, rp.state_db_utf8, cfg);
        if (res == "FAST_ALLOW") {
            WriteStdoutRaw("{\"decision\":\"allow\"}");
            return 0;
        }
        if (!DelegateToPython(rp, L"pre_tool", stdin_buf, stdin_truncated)) {
            WriteStdoutRaw(fallback);
        }
        return 0;
    }

    if (!DelegateToPython(rp, mode_w, stdin_buf, stdin_truncated)) {
        WriteStdoutRaw(fallback);
    }
    return 0;
}

int RunWithSeh(int argc, wchar_t** argv) {
    __try {
        return RunInner(argc, argv);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        bool is_pre_tool = (argc > 1 && argv[1] &&
            (wcscmp(argv[1], L"pre_tool") == 0 ||
             wcscmp(argv[1], L"pre_tool_edit") == 0 ||
             wcscmp(argv[1], L"pre_tool_ace") == 0 ||
             wcscmp(argv[1], L"PreToolUse") == 0));
        WriteStdoutRaw(is_pre_tool ? "{\"decision\":\"allow\"}" : "{}");
        return 0;
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        return RunWithSeh(argc, argv);
    } catch (...) {
        bool is_pre_tool = (argc > 1 && argv[1] &&
            (wcscmp(argv[1], L"pre_tool") == 0 ||
             wcscmp(argv[1], L"pre_tool_edit") == 0 ||
             wcscmp(argv[1], L"pre_tool_ace") == 0 ||
             wcscmp(argv[1], L"PreToolUse") == 0));
        WriteStdoutRaw(is_pre_tool ? "{\"decision\":\"allow\"}" : "{}");
        return 0;
    }
}
