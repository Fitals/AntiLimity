// AntiLimity v0.1.1 (QuotaGuard) — Portable Native C++20 x64 Fast-Path Hook Dispatcher
// Compiled strictly with MSVC:
//   cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 quota_guard_fast.cpp /link /DEBUG:NONE /OPT:REF /OPT:ICF winsqlite3.lib bcrypt.lib
// Exact 3-DLL PE imports: winsqlite3.dll, bcrypt.dll, KERNEL32.dll (zero VC++ Redist, zero user paths).
//
// Capabilities (AntiLimity v0.1.1 — ACE + QuotaGuard):
//   1. Fail-Closed PreToolUse Fast-Pass (mcp_ace_{read,grep,graph,vm,exec,media}, read_file, edit_file,
//      write_file, run_command, search_web, manage_task, send_message):
//      - Canonical key-sorted UTF-8 JSON SHA-256 loop-breaker (byte-identical to Python
//        separators=(",",":")), fail-closed on float tokens, duplicate keys, invalid UTF-8,
//        invalid surrogates, int64 overflow, >512 object keys, and run_command toolSummary strip.
//      - Full native read_file pagination (_effective_end_line_46k + interval overlap + stale-sig
//        cleanup + unranged batch counter), complete-line-0 jail_line0_checked caching,
//        16-way contention immunity (busy_timeout=3000 + jittered retry + amortized prune).
//   2. Adaptive EWMA Predictive Pre-Cliff Telemetry (PreInvocation):
//      - Single-open RO fast check with conditional RW write (zero write lock on steady turns).
//      - Progressive reverse tail scan (64 KiB -> 256 KiB -> 1 MiB) + zero-alloc UTF-8 byte counter.
//      - Calibrated bpt_ema [2.4, 4.2], EWMA velocity + acceleration, early L1, direct L2 jump,
//        tier-accurate copy, per-turn tool-bloat attribution, PreInvocation exploratory_streak,
//        and strict post-CHECKPOINT compaction reset.
//      - Consumes ready pending_edit_diags + auto-GCs orphaned pending rows >30s.
//   3. Detached Async PostToolUse(edit_file|write_file) -> PreInvocation Piggyback & file_mutations:
//      - Lazy WAL/DDL, in-process C++20 .json syntax validation (0 Python spawns <=512 KiB),
//        and detached multi-language worker spawn for 14+ code/config languages.
//   4. Automatic user_version 8->9 migration & atomic state.db/-wal/-shm triplet self-healing.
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

constexpr const char* kVersionStr = "0.1.1";
constexpr int kBusyTimeoutMs = 3000;
constexpr int kTargetSchemaVersion = 9;
constexpr size_t kMaxFastObjectKeys = 512;

// ============================================================================
// Low-level Win32 I/O, Strict UTF-8 & Portable Dynamic Path Utilities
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

bool IsValidUtf8(std::string_view s) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(s.data());
    const size_t n = s.size();
    size_t i = 0;
    while (i < n) {
        unsigned char c = p[i];
        if (c < 0x80u) {
            ++i;
        } else if (c >= 0xC2u && c <= 0xDFu) {
            if (i + 1 >= n || (p[i + 1] & 0xC0u) != 0x80u) return false;
            i += 2;
        } else if (c == 0xE0u) {
            if (i + 2 >= n || p[i + 1] < 0xA0u || p[i + 1] > 0xBFu || (p[i + 2] & 0xC0u) != 0x80u) return false;
            i += 3;
        } else if ((c >= 0xE1u && c <= 0xECu) || (c >= 0xEEu && c <= 0xEFu)) {
            if (i + 2 >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u) return false;
            i += 3;
        } else if (c == 0xEDu) {
            if (i + 2 >= n || p[i + 1] < 0x80u || p[i + 1] > 0x9Fu || (p[i + 2] & 0xC0u) != 0x80u) return false;
            i += 3;
        } else if (c == 0xF0u) {
            if (i + 3 >= n || p[i + 1] < 0x90u || p[i + 1] > 0xBFu ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) return false;
            i += 4;
        } else if (c >= 0xF1u && c <= 0xF3u) {
            if (i + 3 >= n || (p[i + 1] & 0xC0u) != 0x80u ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) return false;
            i += 4;
        } else if (c == 0xF4u) {
            if (i + 3 >= n || p[i + 1] < 0x80u || p[i + 1] > 0x8Fu ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

size_t CountUtf8CodePoints(std::string_view s) {
    size_t count = 0;
    for (char ch : s) {
        if ((static_cast<unsigned char>(ch) & 0xC0u) != 0x80u) ++count;
    }
    return count;
}

bool TryUtf8ToWide(std::string_view s, std::wstring& out) {
    out.clear();
    if (s.empty()) return true;
    int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0
    );
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    int written = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), needed
    );
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
}

bool TryWideToUtf8(std::wstring_view w, std::string& out) {
    out.clear();
    if (w.empty()) return true;
    int needed = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr
    );
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    int written = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr
    );
    if (written != needed) {
        out.clear();
        return false;
    }
    return true;
}

std::wstring Utf8ToWide(std::string_view s) {
    std::wstring w;
    if (!TryUtf8ToWide(s, w)) return {};
    return w;
}

std::string WideToUtf8(std::wstring_view w) {
    std::string s;
    if (!TryWideToUtf8(w, s)) return {};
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
    std::wstring w;
    if (!TryUtf8ToWide(raw_path, w) || w.empty()) return {};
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
// Strict RFC 8259 JSON DOM Parser + Duplicate-Key/Overflow/Key-Cap Guard +
// In-Process RFC 8259 Syntax Validator (for .json PostToolUse, 0 Python spawns)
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
    IntOverflow,
    TooManyKeys,
};

bool ParseHex4(std::string_view s, size_t idx, uint32_t& out) {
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

void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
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

    bool ParseNumber(JsonValue& out, JsonParseError& err) {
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
            // SEC-4: Fail closed on >int64_t overflow (never coerce to int_val=0!)
            err = JsonParseError::IntOverflow;
            return false;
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
                if (out.obj_val.size() >= kMaxFastObjectKeys) {
                    err = JsonParseError::TooManyKeys;
                    return false;
                }
                SkipWs();
                std::string key;
                if (!ParseString(key, err)) return false;
                if (out.obj_val.size() <= 16) {
                    for (const auto& kv : out.obj_val) {
                        if (kv.first == key) {
                            err = JsonParseError::DuplicateKey;
                            return false;
                        }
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
                    if (out.obj_val.size() > 16) {
                        std::vector<size_t> order(out.obj_val.size());
                        for (size_t k = 0; k < order.size(); ++k) order[k] = k;
                        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                            return out.obj_val[a].first < out.obj_val[b].first;
                        });
                        for (size_t k = 1; k < order.size(); ++k) {
                            if (out.obj_val[order[k]].first == out.obj_val[order[k - 1]].first) {
                                err = JsonParseError::DuplicateKey;
                                return false;
                            }
                        }
                    }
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
            return ParseNumber(out, err);
        }
        return false;
    }
};

// Lightweight zero-DOM RFC 8259 JSON syntax validator for in-process .json PostToolUse diagnostics
class JsonSyntaxValidator {
public:
    explicit JsonSyntaxValidator(std::string_view src) : src_(src) {}

    bool Validate(int& err_line, int& err_col, std::string& err_msg) {
        err_line = 1;
        err_col = 1;
        err_msg.clear();
        if (src_.size() >= 3 &&
            static_cast<unsigned char>(src_[0]) == 0xEFu &&
            static_cast<unsigned char>(src_[1]) == 0xBBu &&
            static_cast<unsigned char>(src_[2]) == 0xBFu) {
            err_msg = "Unexpected UTF-8 BOM (RFC 8259 forbids BOM in JSON)";
            return false;
        }
        if (!IsValidUtf8(src_)) {
            err_msg = "Invalid UTF-8 byte sequence";
            return false;
        }
        pos_ = 0;
        line_ = 1;
        col_ = 1;
        SkipWs();
        if (pos_ >= src_.size()) {
            return Fail("Empty JSON document", err_line, err_col, err_msg);
        }
        if (!ParseValue(0, err_line, err_col, err_msg)) return false;
        SkipWs();
        if (pos_ != src_.size()) {
            return Fail("Trailing characters after root JSON value", err_line, err_col, err_msg);
        }
        return true;
    }

private:
    static constexpr int kMaxSyntaxDepth = 256;
    std::string_view src_;
    size_t pos_ = 0;
    int line_ = 1;
    int col_ = 1;

    bool Fail(const char* msg, int& err_line, int& err_col, std::string& err_msg) {
        err_line = line_;
        err_col = col_;
        err_msg = msg;
        return false;
    }

    char Advance() {
        char c = src_[pos_++];
        if (c == '\n') {
            ++line_;
            col_ = 1;
        } else {
            ++col_;
        }
        return c;
    }

    void SkipWs() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') Advance();
            else break;
        }
    }

    bool ParseString(int& el, int& ec, std::string& em) {
        if (pos_ >= src_.size() || src_[pos_] != '"') {
            return Fail("Expected '\"' to start string", el, ec, em);
        }
        Advance();
        while (pos_ < src_.size()) {
            unsigned char uc = static_cast<unsigned char>(Advance());
            if (uc == '"') return true;
            if (uc < 0x20u) return Fail("Unescaped control character in string", el, ec, em);
            if (uc == '\\') {
                if (pos_ >= src_.size()) return Fail("Unterminated escape sequence in string", el, ec, em);
                char e = Advance();
                switch (e) {
                    case '"': case '\\': case '/': case 'b': case 'f': case 'n': case 'r': case 't':
                        break;
                    case 'u': {
                        uint32_t u1 = 0;
                        if (!ParseHex4(src_, pos_, u1)) return Fail("Invalid \\uXXXX hex escape", el, ec, em);
                        for (int k = 0; k < 4; ++k) Advance();
                        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                            if (pos_ + 6 > src_.size() || src_[pos_] != '\\' || src_[pos_ + 1] != 'u') {
                                return Fail("Lone high UTF-16 surrogate in string", el, ec, em);
                            }
                            uint32_t u2 = 0;
                            if (!ParseHex4(src_, pos_ + 2, u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
                                return Fail("Invalid low UTF-16 surrogate in string", el, ec, em);
                            }
                            for (int k = 0; k < 6; ++k) Advance();
                        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                            return Fail("Lone low UTF-16 surrogate in string", el, ec, em);
                        }
                        break;
                    }
                    default:
                        return Fail("Invalid escape character in string", el, ec, em);
                }
            }
        }
        return Fail("Unterminated string literal", el, ec, em);
    }

    bool ParseNumber(int& el, int& ec, std::string& em) {
        if (pos_ < src_.size() && src_[pos_] == '-') Advance();
        if (pos_ >= src_.size()) return Fail("Incomplete number", el, ec, em);
        if (src_[pos_] == '0') {
            Advance();
            if (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
                return Fail("Leading zeros are not allowed in JSON numbers", el, ec, em);
            }
        } else if (src_[pos_] >= '1' && src_[pos_] <= '9') {
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') Advance();
        } else {
            return Fail("Expected digit in number", el, ec, em);
        }
        if (pos_ < src_.size() && src_[pos_] == '.') {
            Advance();
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
                return Fail("Expected digit after decimal point", el, ec, em);
            }
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') Advance();
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            Advance();
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) Advance();
            if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
                return Fail("Expected digit in exponent", el, ec, em);
            }
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') Advance();
        }
        return true;
    }

    bool ParseValue(int depth, int& el, int& ec, std::string& em) {
        if (depth > kMaxSyntaxDepth) return Fail("JSON nesting depth exceeded", el, ec, em);
        SkipWs();
        if (pos_ >= src_.size()) return Fail("Unexpected end of JSON input", el, ec, em);
        char c = src_[pos_];
        if (c == '"') return ParseString(el, ec, em);
        if (c == '{') {
            Advance();
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                Advance();
                return true;
            }
            for (;;) {
                SkipWs();
                if (pos_ < src_.size() && src_[pos_] == '}') {
                    return Fail("Trailing comma before '}'", el, ec, em);
                }
                if (!ParseString(el, ec, em)) return false;
                SkipWs();
                if (pos_ >= src_.size() || src_[pos_] != ':') {
                    return Fail("Expected ':' after object key", el, ec, em);
                }
                Advance();
                if (!ParseValue(depth + 1, el, ec, em)) return false;
                SkipWs();
                if (pos_ >= src_.size()) return Fail("Unterminated JSON object (missing '}')", el, ec, em);
                if (src_[pos_] == '}') {
                    Advance();
                    return true;
                }
                if (src_[pos_] != ',') return Fail("Expected ',' or '}' in object", el, ec, em);
                Advance();
            }
        }
        if (c == '[') {
            Advance();
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                Advance();
                return true;
            }
            for (;;) {
                SkipWs();
                if (pos_ < src_.size() && src_[pos_] == ']') {
                    return Fail("Trailing comma before ']'", el, ec, em);
                }
                if (!ParseValue(depth + 1, el, ec, em)) return false;
                SkipWs();
                if (pos_ >= src_.size()) return Fail("Unterminated JSON array (missing ']')", el, ec, em);
                if (src_[pos_] == ']') {
                    Advance();
                    return true;
                }
                if (src_[pos_] != ',') return Fail("Expected ',' or ']' in array", el, ec, em);
                Advance();
            }
        }
        if (c == 't') {
            if (src_.substr(pos_, 4) != "true") return Fail("Invalid literal (expected 'true')", el, ec, em);
            for (int k = 0; k < 4; ++k) Advance();
            return true;
        }
        if (c == 'f') {
            if (src_.substr(pos_, 5) != "false") return Fail("Invalid literal (expected 'false')", el, ec, em);
            for (int k = 0; k < 5; ++k) Advance();
            return true;
        }
        if (c == 'n') {
            if (src_.substr(pos_, 4) != "null") return Fail("Invalid literal (expected 'null')", el, ec, em);
            for (int k = 0; k < 4; ++k) Advance();
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber(el, ec, em);
        return Fail("Unexpected token in JSON", el, ec, em);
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
bool SerializeCanonicalJsonNoFloat(
    const JsonValue& v,
    std::string& out,
    std::string_view skip_top_key = {}
) {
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
            std::vector<size_t> order;
            order.reserve(v.obj_val.size());
            for (size_t i = 0; i < v.obj_val.size(); ++i) {
                if (!skip_top_key.empty() && v.obj_val[i].first == skip_top_key) continue;
                order.push_back(i);
            }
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

// Fast top-level JSON field scanner with exact UTF-16 surrogate pair decoding & zero-alloc byte length counter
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
                    uint32_t u1 = 0;
                    if (ParseHex4(j, i, u1)) {
                        i += 4;
                        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                            uint32_t u2 = 0;
                            if (i + 6 <= j.size() && j[i] == '\\' && j[i + 1] == 'u' &&
                                ParseHex4(j, i + 2, u2) && u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                                i += 6;
                                uint32_t cp = 0x10000u + ((u1 - 0xD800u) << 10) + (u2 - 0xDC00u);
                                AppendUtf8CodePoint(res, cp);
                            } else {
                                AppendUtf8CodePoint(res, 0xFFFDu);
                            }
                        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                            AppendUtf8CodePoint(res, 0xFFFDu);
                        } else {
                            AppendUtf8CodePoint(res, u1);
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

// Zero-allocation UTF-8 decoded byte length scanner for JSON string values
bool ScanJsonStringUtf8Len(std::string_view j, size_t& i, int64_t& out_len) {
    out_len = 0;
    if (i >= j.size() || j[i] != '"') return false;
    ++i;
    int64_t len = 0;
    while (i < j.size()) {
        char c = j[i++];
        if (c == '"') {
            out_len = len;
            return true;
        }
        if (c == '\\' && i < j.size()) {
            char e = j[i++];
            if (e == 'u') {
                uint32_t u1 = 0;
                if (ParseHex4(j, i, u1)) {
                    i += 4;
                    if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                        uint32_t u2 = 0;
                        if (i + 6 <= j.size() && j[i] == '\\' && j[i + 1] == 'u' &&
                            ParseHex4(j, i + 2, u2) && u2 >= 0xDC00u && u2 <= 0xDFFFu) {
                            i += 6;
                            len += 4;
                        } else {
                            len += 3;
                        }
                    } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                        len += 3;
                    } else if (u1 < 0x80u) {
                        len += 1;
                    } else if (u1 < 0x800u) {
                        len += 2;
                    } else {
                        len += 3;
                    }
                } else {
                    len += 1;
                }
            } else {
                len += 1;
            }
        } else {
            len += 1;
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
    size_t start = i;
    if (j[i] == '-') ++i;
    if (i >= j.size() || j[i] < '0' || j[i] > '9') return false;
    while (i < j.size() && j[i] >= '0' && j[i] <= '9') ++i;
    int64_t val = 0;
    auto res = std::from_chars(j.data() + start, j.data() + i, val);
    if (res.ec != std::errc{}) return false;
    out = val;
    return true;
}

struct TurnToolCallInfo {
    std::string name;
    std::string action_or_mode;
};

// Extract ordered tool_calls [{name, args:{action/mode}}] from a PLANNER_RESPONSE JSONL line
std::vector<TurnToolCallInfo> ExtractPlannerToolCalls(std::string_view pr_line) {
    std::vector<TurnToolCallInfo> out;
    size_t pos = 0;
    if (!FindTopLevelField(pr_line, "tool_calls", pos) && !FindTopLevelField(pr_line, "toolCalls", pos)) return out;
    SkipScanWs(pr_line, pos);
    if (pos >= pr_line.size() || pr_line[pos] != '[') return out;
    ++pos;
    while (pos < pr_line.size()) {
        SkipScanWs(pr_line, pos);
        if (pos >= pr_line.size() || pr_line[pos] == ']') break;
        if (pr_line[pos] == ',') { ++pos; continue; }
        if (pr_line[pos] != '{') break;
        size_t obj_start = pos;
        if (!SkipScanValue(pr_line, pos)) break;
        std::string_view tc_obj = pr_line.substr(obj_start, pos - obj_start);
        TurnToolCallInfo info;
        if (ScanJsonString(tc_obj, "name", info.name) && !info.name.empty()) {
            if (info.name == "mcp_ace_exec" || info.name == "mcp_ace_vm" || info.name == "mcp_ace_memory") {
                size_t apos = 0;
                if (FindTopLevelField(tc_obj, "args", apos) && apos < tc_obj.size() && tc_obj[apos] == '{') {
                    size_t aend = apos;
                    if (SkipScanValue(tc_obj, aend)) {
                        std::string_view args_sv = tc_obj.substr(apos, aend - apos);
                        if (info.name == "mcp_ace_vm") {
                            ScanJsonString(args_sv, "mode", info.action_or_mode);
                        } else {
                            ScanJsonString(args_sv, "action", info.action_or_mode);
                        }
                    }
                }
            }
            out.push_back(std::move(info));
        }
    }
    return out;
}

// ============================================================================
// Crypto, File, Extension, Transcript & Pagination Helpers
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

// P0-4 Complete-Line-0 Guard: returns true ONLY on a complete \n-terminated JSON line 0 (len >= 20, starts with '{')
bool ParseCompleteLine0(std::string_view head, bool& is_root, std::string& line0_type) {
    is_root = false;
    line0_type.clear();
    size_t nl = head.find('\n');
    if (nl == std::string_view::npos) return false;
    std::string_view line0 = head.substr(0, nl);
    if (!line0.empty() && line0.back() == '\r') line0.remove_suffix(1);
    if (line0.size() < 20 || line0.front() != '{' || line0.back() != '}') return false;
    if (!ScanJsonString(line0, "type", line0_type) || line0_type.empty()) return false;
    is_root = (line0_type == "USER_INPUT");
    return true;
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

bool ReadFileTailFromHandle(HANDLE h, uint64_t total, std::string& tail, bool& tail_was_truncated, size_t max_tail) {
    tail_was_truncated = false;
    uint64_t tail_len = std::min<uint64_t>(total, max_tail);
    tail_was_truncated = (total > tail_len);
    LARGE_INTEGER seek_pos{};
    seek_pos.QuadPart = static_cast<LONGLONG>(total - tail_len);
    if (!SetFilePointerEx(h, seek_pos, nullptr, FILE_BEGIN)) return false;
    tail.resize(static_cast<size_t>(tail_len));
    DWORD tr = 0;
    if (!ReadFile(h, tail.data(), static_cast<DWORD>(tail_len), &tr, nullptr)) return false;
    tail.resize(tr);
    return true;
}

bool ReadWholeFileBounded(const std::wstring& path, std::string& out, uint64_t max_bytes) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || static_cast<uint64_t>(sz.QuadPart) > max_bytes) {
        CloseHandle(h);
        return false;
    }
    const size_t n = static_cast<size_t>(sz.QuadPart);
    out.resize(n);
    size_t off = 0;
    while (off < n) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(n - off, 65536));
        DWORD nr = 0;
        if (!ReadFile(h, out.data() + off, chunk, &nr, nullptr) || nr == 0) {
            CloseHandle(h);
            return false;
        }
        off += nr;
    }
    CloseHandle(h);
    return true;
}

std::wstring GetGeminiHomeW() {
    std::wstring gemini_home = GetEnvVarW(L"GEMINI_HOME");
    if (gemini_home.empty()) {
        std::wstring up = GetEnvVarW(L"USERPROFILE");
        if (!up.empty()) gemini_home = up + L"\\.gemini";
    }
    return gemini_home;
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
    std::wstring gemini_home = GetGeminiHomeW();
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

bool HasDirectChildSubagentMarker(const std::string& caller_cid, const std::string& recipient_cid, const std::string& tp_hint) {
    if (caller_cid.empty() || recipient_cid.empty()) return false;
    std::wstring wrecip = Utf8ToWide(recipient_cid);
    if (wrecip.empty()) return false;
    if (!tp_hint.empty()) {
        std::wstring tp_w = Utf8ToWide(tp_hint);
        if (!tp_w.empty()) {
            std::wstring sysgen = GetParentDirW(GetParentDirW(tp_w));
            if (!sysgen.empty() && sysgen != L".") {
                if (FileExistsW(sysgen + L"\\subagents\\" + wrecip + L".json")) return true;
                std::wstring conv_dir = GetParentDirW(sysgen);
                if (!conv_dir.empty() && conv_dir != L"." &&
                    FileExistsW(conv_dir + L"\\subagents\\" + wrecip + L".json")) return true;
            }
        }
    }
    std::wstring ghome = GetGeminiHomeW();
    if (ghome.empty()) return false;
    std::wstring wcid = Utf8ToWide(caller_cid);
    static const wchar_t* kProducts[] = { L"\\antigravity\\brain\\", L"\\antigravity-ide\\brain\\", L"\\antigravity-cli\\brain\\" };
    for (const wchar_t* prod : kProducts) {
        std::wstring cand = ghome + prod + wcid + L"\\.system_generated\\subagents\\" + wrecip + L".json";
        if (FileExistsW(cand)) return true;
    }
    return false;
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

bool IsWriteGuardCodeExt(const std::string& ext) {
    static const char* kExts[] = {
        ".py", ".pyw", ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hxx", ".inl",
        ".cs", ".java", ".kt", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go",
        ".lua", ".glsl", ".vert", ".frag", ".comp", ".hlsl", ".ps1", ".sh", ".bat",
        ".cmake", ".gradle"
    };
    for (const char* e : kExts) {
        if (ext == e) return true;
    }
    return false;
}

bool IsAsyncSyntaxCheckExt(const std::string& ext) {
    static const char* kExts[] = {
        ".json", ".py", ".pyw", ".toml", ".xml", ".ps1", ".psm1",
        ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
        ".rs", ".go", ".java", ".cs", ".kt", ".lua",
        ".glsl", ".vert", ".frag", ".comp", ".vsh", ".fsh"
    };
    for (const char* e : kExts) {
        if (ext == e) return true;
    }
    return false;
}

bool IsScratchOrBrainOrTempNorm(std::string_view norm_lower) {
    return norm_lower.find("\\scratch\\") != std::string_view::npos ||
           norm_lower.find("\\brain\\") != std::string_view::npos ||
           norm_lower.find("\\.system_generated\\") != std::string_view::npos ||
           norm_lower.find("\\temp\\") != std::string_view::npos ||
           norm_lower.find("\\tmp\\") != std::string_view::npos;
}

// Exact port of quota_guard.py:_effective_end_line_46k (16 KiB Win32 streaming)
int64_t ComputeEffectiveEndLine46k(const std::wstring& wpath, int64_t req_s, int64_t req_e, int64_t max_bytes = 46080) {
    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return req_e;

    int64_t idx = 1;
    int64_t acc = 0;
    int64_t last_loaded = req_s;
    int64_t line_len = 0;
    char buf[16384];
    DWORD nr = 0;
    bool hit_limit = false;

    while (!hit_limit && ReadFile(h, buf, sizeof(buf), &nr, nullptr) && nr > 0) {
        for (DWORD i = 0; i < nr; ++i) {
            ++line_len;
            if (buf[i] == '\n') {
                if (idx >= req_s && idx <= req_e) {
                    acc += line_len + 6;
                    if (acc > max_bytes && idx > req_s) {
                        CloseHandle(h);
                        return idx - 1;
                    }
                    last_loaded = idx;
                }
                if (idx >= req_e) {
                    hit_limit = true;
                    break;
                }
                ++idx;
                line_len = 0;
            }
        }
    }
    if (!hit_limit && line_len > 0 && idx >= req_s && idx <= req_e) {
        acc += line_len + 6;
        if (acc > max_bytes && idx > req_s) {
            CloseHandle(h);
            return idx - 1;
        }
        last_loaded = idx;
    }
    CloseHandle(h);
    return std::max(req_s, last_loaded);
}

// Exact port of quota_guard.py:_interval_overlap_ratio
double ComputeIntervalOverlapRatio(int64_t req_s, int64_t req_e, const std::vector<std::pair<int64_t, int64_t>>& covered) {
    const int64_t req_len = std::max<int64_t>(1, req_e - req_s + 1);
    std::vector<std::pair<int64_t, int64_t>> segs;
    segs.reserve(covered.size());
    for (const auto& ab : covered) {
        int64_t lo = std::max(req_s, ab.first);
        int64_t hi = std::min(req_e, ab.second);
        if (hi >= lo) segs.emplace_back(lo, hi);
    }
    if (segs.empty()) return 0.0;
    std::sort(segs.begin(), segs.end());
    int64_t merged_len = 0;
    int64_t cur_lo = segs[0].first;
    int64_t cur_hi = segs[0].second;
    for (size_t k = 1; k < segs.size(); ++k) {
        if (segs[k].first <= cur_hi + 1) {
            cur_hi = std::max(cur_hi, segs[k].second);
        } else {
            merged_len += (cur_hi - cur_lo + 1);
            cur_lo = segs[k].first;
            cur_hi = segs[k].second;
        }
    }
    merged_len += (cur_hi - cur_lo + 1);
    return static_cast<double>(merged_len) / static_cast<double>(req_len);
}

bool HasAceMcpPidFileHint(const std::string& ace_db_utf8) {
    if (ace_db_utf8.empty()) return false;
    std::wstring ace_dir = GetParentDirW(Utf8ToWide(ace_db_utf8));
    if (ace_dir.empty()) return false;
    if (FileExistsW(ace_dir + L"\\ace_mcp.pid")) return true;
    std::wstring pat = ace_dir + L"\\pids\\ace_mcp.*.pid";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        FindClose(hf);
        return true;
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
// Runtime Paths (Lazy Python Resolution + ACE_CACHE_DIR Env Support) & Config
// ============================================================================

struct RuntimePaths {
    std::wstring script_dir_w;
    std::wstring python_exe_w;  // Resolved lazily ONLY when spawning/delegating or self_check!
    std::wstring runner_py_w;
    std::wstring guard_py_w;
    std::string config_path_utf8;
    std::string state_db_utf8;
    std::string ace_db_utf8;
    std::string async_exe_utf8;
    std::string async_script_utf8;
    bool custom_state_db = false;
    bool custom_config = false;
    bool custom_ace_db = false;
};

const std::wstring& EnsurePythonExeW(RuntimePaths& rp) {
    if (rp.python_exe_w.empty()) {
        rp.python_exe_w = ResolvePythonExeW();
    }
    return rp.python_exe_w;
}

RuntimePaths ResolveRuntimePaths(int argc, wchar_t** argv) {
    RuntimePaths rp;
    rp.script_dir_w = GetExeDirW();
    std::wstring config_dir_w = GetParentDirW(rp.script_dir_w);
    rp.runner_py_w = rp.script_dir_w + L"\\quota_guard_runner.py";
    rp.guard_py_w = rp.script_dir_w + L"\\quota_guard.py";
    rp.config_path_utf8 = WideToUtf8(config_dir_w + L"\\quota_guard_config.json");

    // Repo dev/test layout fallback when running build\prebuilt\quota_guard_fast.exe directly
    if (!FileExistsW(rp.runner_py_w)) {
        std::wstring repo_root_w = GetParentDirW(config_dir_w);
        std::wstring dev_scripts_w = repo_root_w + L"\\payload\\scripts";
        if (FileExistsW(dev_scripts_w + L"\\quota_guard_runner.py")) {
            rp.runner_py_w = dev_scripts_w + L"\\quota_guard_runner.py";
            rp.guard_py_w = dev_scripts_w + L"\\quota_guard.py";
            std::wstring dev_cfg_w = repo_root_w + L"\\payload\\config\\quota_guard_config.json";
            if (FileExistsW(dev_cfg_w)) {
                rp.config_path_utf8 = WideToUtf8(dev_cfg_w);
            }
        }
    }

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

    // ACE_CACHE_DIR env override -> <ACE_CACHE_DIR>\ace_state.db (CLI --ace-db overrides this)
    std::wstring env_ace_cache = GetEnvVarW(L"ACE_CACHE_DIR");
    while (!env_ace_cache.empty() && (env_ace_cache.back() == L'\\' || env_ace_cache.back() == L'/')) {
        env_ace_cache.pop_back();
    }
    if (!env_ace_cache.empty()) {
        rp.ace_db_utf8 = WideToUtf8(env_ace_cache + L"\\ace_state.db");
    } else {
        rp.ace_db_utf8 = WideToUtf8(rp.script_dir_w + L"\\ace_cache\\ace_state.db");
    }

    for (int i = 2; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--state-db" && i + 1 < argc) {
            rp.state_db_utf8 = WideToUtf8(argv[++i]);
            rp.custom_state_db = true;
        } else if (arg == L"--ace-db" && i + 1 < argc) {
            rp.ace_db_utf8 = WideToUtf8(argv[++i]);
            rp.custom_ace_db = true;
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
    int64_t max_consecutive_identical_tool_calls = 3;
    bool text_reread_guard_enabled = true;
    double text_reread_overlap_ratio = 0.85;
    int64_t text_reread_min_bytes = 4096;
    int64_t max_unranged_text_bytes_warn = 28672;
    bool read_batch_advisory_enabled = true;
    int64_t read_batch_threshold = 6;
    int64_t read_batch_min_bytes = 4096;
    bool subagent_hard_exploration_brake = true;
    bool cross_agent_read_advisory_enabled = false;
    bool write_file_edit_guard_enabled = true;
    bool pure_sleep_guard_enabled = true;
    int64_t unbounded_dump_bytes_warn = 25600;
    bool ps_and_rewrite_enabled = true;
    int64_t manage_task_poll_window_sec = 60;
    int64_t manage_task_max_polls_in_window = 2;
    int64_t max_send_message_chars_warn = 40000;
    bool cold_wakeup_guard_enabled = true;
    int64_t exploratory_streak_advisory_turns = 12;
    int64_t exploratory_streak_min_tokens = 120000;
    int64_t tool_bloat_warn_bytes = 65536;
    bool has_test_overrides = false;
    bool has_skip_cids = false;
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
        return cfg;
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
    auto read_num = [&](std::string_view k, double& dst) -> bool {
        const JsonValue* v = doc.Find(k);
        if (!v) return true;
        if (v->type == JsonValue::Type::Float) { dst = v->float_val; return true; }
        if (v->type == JsonValue::Type::Int) { dst = static_cast<double>(v->int_val); return true; }
        return false;
    };

    if (!read_bool("enabled", cfg.enabled) ||
        !read_bool("root_guard_enabled", cfg.root_guard_enabled) ||
        !read_bool("auto_park_child_send_message", cfg.auto_park_child_send_message) ||
        !read_bool("auto_park_bg_run_command", cfg.auto_park_bg_run_command) ||
        !read_bool("precliff_175k_enabled", cfg.precliff_175k_enabled) ||
        !read_int("precliff_175k_tokens", cfg.precliff_175k_tokens) ||
        !read_int("purgatory_advisory_turns", cfg.purgatory_advisory_turns) ||
        !read_int("subagent_soft_tokens", cfg.subagent_soft_tokens) ||
        !read_int("subagent_advisory_160k_tokens", cfg.subagent_advisory_160k_tokens) ||
        !read_int("max_consecutive_identical_tool_calls", cfg.max_consecutive_identical_tool_calls) ||
        !read_bool("text_reread_guard_enabled", cfg.text_reread_guard_enabled) ||
        !read_num("text_reread_overlap_ratio", cfg.text_reread_overlap_ratio) ||
        !read_int("text_reread_min_bytes", cfg.text_reread_min_bytes) ||
        !read_int("max_unranged_text_bytes_warn", cfg.max_unranged_text_bytes_warn) ||
        !read_bool("read_batch_advisory_enabled", cfg.read_batch_advisory_enabled) ||
        !read_int("read_batch_threshold", cfg.read_batch_threshold) ||
        !read_int("read_batch_min_bytes", cfg.read_batch_min_bytes) ||
        !read_bool("subagent_hard_exploration_brake", cfg.subagent_hard_exploration_brake) ||
        !read_bool("cross_agent_read_advisory_enabled", cfg.cross_agent_read_advisory_enabled) ||
        !read_bool("write_file_edit_guard_enabled", cfg.write_file_edit_guard_enabled) ||
        !read_bool("pure_sleep_guard_enabled", cfg.pure_sleep_guard_enabled) ||
        !read_int("unbounded_dump_bytes_warn", cfg.unbounded_dump_bytes_warn) ||
        !read_bool("ps_and_rewrite_enabled", cfg.ps_and_rewrite_enabled) ||
        !read_int("manage_task_poll_window_sec", cfg.manage_task_poll_window_sec) ||
        !read_int("manage_task_max_polls_in_window", cfg.manage_task_max_polls_in_window) ||
        !read_int("max_send_message_chars_warn", cfg.max_send_message_chars_warn) ||
        !read_bool("cold_wakeup_guard_enabled", cfg.cold_wakeup_guard_enabled) ||
        !read_int("exploratory_streak_advisory_turns", cfg.exploratory_streak_advisory_turns) ||
        !read_int("exploratory_streak_min_tokens", cfg.exploratory_streak_min_tokens) ||
        !read_int("tool_bloat_warn_bytes", cfg.tool_bloat_warn_bytes)) {
        cfg.parse_error = true;
        return cfg;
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
// SQLite Contention Immunity, Schema v9 Migration & Triplet Corrupt Self-Heal
// ============================================================================

const char* kStateSchemaSqlV9 = R"SQL(
CREATE TABLE IF NOT EXISTS conv_state (
    cid TEXT PRIMARY KEY,
    seen_checkpoint_step INTEGER NOT NULL DEFAULT -1,
    soft_warned INTEGER NOT NULL DEFAULT 0,
    hard_warned INTEGER NOT NULL DEFAULT 0,
    subagent_hard_brake INTEGER NOT NULL DEFAULT 0,
    cum_video_bytes INTEGER NOT NULL DEFAULT 0,
    unique_media_count INTEGER NOT NULL DEFAULT 0,
    cr_zero_streak INTEGER NOT NULL DEFAULT 0,
    last_cr_eval_gen INTEGER NOT NULL DEFAULT -1,
    purgatory_streak INTEGER NOT NULL DEFAULT 0,
    purgatory_last_gen INTEGER NOT NULL DEFAULT -1,
    purgatory_warned_cp INTEGER NOT NULL DEFAULT -2,
    is_workflow_child INTEGER NOT NULL DEFAULT -1,
    advisory_160k_warned INTEGER NOT NULL DEFAULT 0,
    has_branch_jail INTEGER NOT NULL DEFAULT 0,
    branch_jail_root TEXT NOT NULL DEFAULT '',
    branch_jail_id TEXT NOT NULL DEFAULT '',
    branch_repo_root TEXT NOT NULL DEFAULT '',
    branch_isolation_kind TEXT NOT NULL DEFAULT '',
    full_code_reads_epoch INTEGER NOT NULL DEFAULT 0,
    full_code_reads_bytes INTEGER NOT NULL DEFAULT 0,
    full_code_reads_cp INTEGER NOT NULL DEFAULT -1,
    read_batch_pending INTEGER NOT NULL DEFAULT 0,
    read_batch_warned_cp INTEGER NOT NULL DEFAULT -2,
    precliff_175k_warned_cp INTEGER NOT NULL DEFAULT -2,
    caller_is_ro INTEGER NOT NULL DEFAULT -1,
    last_pr_step INTEGER NOT NULL DEFAULT -1,
    last_pt INTEGER NOT NULL DEFAULT 0,
    delta_1 REAL NOT NULL DEFAULT 0.0,
    delta_2 REAL NOT NULL DEFAULT 0.0,
    delta_3 REAL NOT NULL DEFAULT 0.0,
    cliff_alert_level INTEGER NOT NULL DEFAULT 0,
    cliff_alert_cp INTEGER NOT NULL DEFAULT -2,
    bpt_ema REAL NOT NULL DEFAULT 3.1,
    prev_pending_bytes INTEGER NOT NULL DEFAULT 0,
    exploratory_streak INTEGER NOT NULL DEFAULT 0,
    jail_line0_checked INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS defined_subagents (
    cid TEXT NOT NULL,
    name TEXT NOT NULL,
    enable_write_tools INTEGER NOT NULL DEFAULT 0,
    desc_text TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, name)
);
CREATE TABLE IF NOT EXISTS media_reads (
    cid TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    sig TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_path)
);
CREATE TABLE IF NOT EXISTS folder_media (
    cid TEXT NOT NULL,
    norm_dir TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_dir, norm_path)
);
CREATE TABLE IF NOT EXISTS text_reads (
    cid TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL DEFAULT 0,
    sig TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_path, start_line, end_line, byte_offset)
);
CREATE INDEX IF NOT EXISTS idx_text_reads_cid_path ON text_reads(cid, norm_path);
CREATE TABLE IF NOT EXISTS tool_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    step_idx INTEGER NOT NULL DEFAULT -1,
    tool_name TEXT NOT NULL,
    call_hash TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_history_cid_id ON tool_history(cid, id DESC);
CREATE TABLE IF NOT EXISTS task_polls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    target_key TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_polls_cid_key ON task_polls(cid, target_key, ts);
CREATE TABLE IF NOT EXISTS warned_once (
    cid TEXT NOT NULL,
    warn_key TEXT NOT NULL,
    ts INTEGER NOT NULL,
    PRIMARY KEY (cid, warn_key)
);
CREATE TABLE IF NOT EXISTS parked_steps (
    cid TEXT NOT NULL,
    pr_step INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    ts INTEGER NOT NULL,
    PRIMARY KEY (cid, pr_step)
);
CREATE TABLE IF NOT EXISTS pending_edit_diags (
    cid TEXT NOT NULL,
    norm_path TEXT NOT NULL,
    mutated_at_ns INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    diag_text TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, norm_path)
);
)SQL";

bool IsSqliteCorruptRc(int rc) {
    int base = rc & 0xFF;
    return base == SQLITE_CORRUPT || base == SQLITE_NOTADB ||
           rc == SQLITE_IOERR_SHORT_READ || rc == SQLITE_IOERR_READ;
}

int64_t GetQpcNow() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

double GetQpcFreqMs() {
    static double freq_ms = []() -> double {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return (f.QuadPart > 0) ? (static_cast<double>(f.QuadPart) / 1000.0) : 10000.0;
    }();
    return freq_ms;
}

void JitterSleep(int attempt) {
    if (attempt < 24) {
        for (int s = 0; s < (attempt % 4) + 1; ++s) {
            SwitchToThread();
        }
        return;
    }
    Sleep(1);
}

// Wall-clock QPC 35ms SwitchToThread-first busy handler:
// On Windows, Sleep(1..4) quantizes to 15.625ms ticks and synchronizes 16 waiters into a convoy.
// Using real QPC elapsed time keeps waiters in sub-ms SwitchToThread() yields for 35ms before
// falling back to Sleep(1) up to the full 3,000ms busy timeout budget!
int FastJitterBusyCallback(void*, int count) {
    thread_local int64_t tls_start_qpc = 0;
    const int64_t now_qpc = GetQpcNow();
    if (count == 0 || tls_start_qpc == 0) {
        tls_start_qpc = now_qpc;
    }
    const double elapsed_ms = static_cast<double>(now_qpc - tls_start_qpc) / GetQpcFreqMs();
    if (elapsed_ms >= static_cast<double>(kBusyTimeoutMs)) {
        tls_start_qpc = 0;
        return 0;
    }
    if (elapsed_ms < 35.0) {
        ULONGLONG mix = (static_cast<ULONGLONG>(GetCurrentProcessId()) * 2654435761ULL) ^
                        static_cast<ULONGLONG>(count + 1);
        int yields = 1 + static_cast<int>(mix & 3ULL);
        for (int k = 0; k < yields; ++k) {
            SwitchToThread();
        }
        return 1;
    }
    Sleep(1);
    return 1;
}

void ConfigureBusyHandler(sqlite3* db) {
    sqlite3_busy_handler(db, FastJitterBusyCallback, nullptr);
}

// Bounded-WAL NO_CKPT_ON_CLOSE: avoids 2x FlushFileBuffers close-checkpoint when -wal < max_wal_bytes
// while keeping walIndexRecover() tiny (<0.1ms) and checkpointing cleanly whenever -wal reaches the cap!
void ConfigureBoundedWalNoCkpt(sqlite3* db, const std::string& db_utf8, uint64_t max_wal_bytes = 65536ULL) {
    if (!db || db_utf8.empty()) return;
    std::wstring wal_w = Utf8ToWide(db_utf8 + "-wal");
    if (wal_w.empty()) return;
    WIN32_FILE_ATTRIBUTE_DATA wad{};
    uint64_t wal_sz = 0;
    if (GetFileAttributesExW(wal_w.c_str(), GetFileExInfoStandard, &wad)) {
        wal_sz = (static_cast<uint64_t>(wad.nFileSizeHigh) << 32) | wad.nFileSizeLow;
    }
    if (wal_sz < max_wal_bytes) {
        sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, nullptr);
    }
}

bool BeginImmediateWithRetry(sqlite3* db, int max_attempts = 12, int* out_rc = nullptr) {
    int last_rc = SQLITE_OK;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        last_rc = sqlite3_exec(db, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr);
        if (last_rc == SQLITE_OK) {
            if (out_rc) *out_rc = SQLITE_OK;
            return true;
        }
        if (last_rc == SQLITE_BUSY || last_rc == SQLITE_LOCKED) {
            JitterSleep(attempt);
            continue;
        }
        break;
    }
    if (out_rc) *out_rc = last_rc;
    return false;
}

bool QueryUserVersion(sqlite3* db, int& out_uv, int& out_rc) {
    out_uv = 0;
    out_rc = SQLITE_OK;
    sqlite3_stmt* stmt = nullptr;
    out_rc = sqlite3_prepare_v2(db, "PRAGMA user_version;", -1, &stmt, nullptr);
    if (out_rc != SQLITE_OK || !stmt) {
        if (stmt) sqlite3_finalize(stmt);
        return false;
    }
    int step_rc = sqlite3_step(stmt);
    if (step_rc == SQLITE_ROW) {
        out_uv = sqlite3_column_int(stmt, 0);
        out_rc = SQLITE_OK;
        sqlite3_finalize(stmt);
        return true;
    }
    out_rc = step_rc;
    sqlite3_finalize(stmt);
    return false;
}

void PruneCorruptCopiesW(const std::wstring& dir_w, const std::wstring& prefix_w, size_t max_keep = 3) {
    std::wstring pat = dir_w + L"\\" + prefix_w + L".corrupt.*";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    struct Entry {
        uint64_t wt = 0;
        std::wstring full;
    };
    std::vector<Entry> items;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        ULARGE_INTEGER uli{};
        uli.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        uli.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        items.push_back(Entry{uli.QuadPart, dir_w + L"\\" + fd.cFileName});
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    if (items.size() <= max_keep) return;
    std::sort(items.begin(), items.end(), [](const Entry& a, const Entry& b) { return a.wt > b.wt; });
    for (size_t k = max_keep; k < items.size(); ++k) {
        DeleteFileW(items[k].full.c_str());
    }
}

bool MoveWithRetryW(const std::wstring& src, const std::wstring& dst) {
    for (int i = 0; i < 6; ++i) {
        if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return true;
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED && err != ERROR_LOCK_VIOLATION) break;
        Sleep(10);
    }
    return false;
}

void DeleteWithRetryW(const std::wstring& p) {
    for (int i = 0; i < 6; ++i) {
        if (DeleteFileW(p.c_str())) return;
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return;
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED && err != ERROR_LOCK_VIOLATION) return;
        Sleep(10);
    }
}

bool InitializeFreshStateDbV9(const std::string& db_utf8) {
    std::wstring db_w = Utf8ToWide(db_utf8);
    std::wstring parent_w = GetParentDirW(db_w);
    if (!parent_w.empty()) CreateDirectoryW(parent_w.c_str(), nullptr);

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK || !db) {
        if (db) sqlite3_close(db);
        return false;
    }
    ConfigureBusyHandler(db);
    for (int j = 0; j < 8; ++j) {
        int jrc = sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
        if (jrc == SQLITE_OK) break;
        if (jrc == SQLITE_BUSY || jrc == SQLITE_LOCKED) { JitterSleep(j); continue; }
        break;
    }
    bool ok = false;
    if (BeginImmediateWithRetry(db, 16)) {
        int uv = 0, uv_rc = SQLITE_OK;
        if (QueryUserVersion(db, uv, uv_rc) && uv >= kTargetSchemaVersion) {
            if (sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) ok = true;
            else sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        } else if (sqlite3_exec(db, kStateSchemaSqlV9, nullptr, nullptr, nullptr) == SQLITE_OK &&
                   sqlite3_exec(db, "PRAGMA user_version = 9;", nullptr, nullptr, nullptr) == SQLITE_OK &&
                   sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
            ok = true;
        } else {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }
    sqlite3_close(db);
    return ok;
}

// SEC-5: Atomic state.db + state.db-wal + state.db-shm triplet quarantine + clean WAL v9 rebuild
bool QuarantineCorruptDbTriplet(const std::string& db_utf8) {
    if (db_utf8.empty()) return false;
    std::wstring db_w = Utf8ToWide(db_utf8);
    if (db_w.empty()) return false;
    std::wstring wal_w = db_w + L"-wal";
    std::wstring shm_w = db_w + L"-shm";
    std::wstring tag = std::to_wstring(GetUnixTimeSec()) + L"_" + std::to_wstring(GetCurrentProcessId());

    bool moved_main = true;
    if (FileExistsW(db_w)) {
        moved_main = MoveWithRetryW(db_w, db_w + L".corrupt." + tag);
    }
    if (!moved_main) {
        return false;
    }
    if (FileExistsW(wal_w)) {
        if (!MoveWithRetryW(wal_w, wal_w + L".corrupt." + tag)) {
            DeleteWithRetryW(wal_w);
        }
    }
    if (FileExistsW(shm_w)) {
        DeleteWithRetryW(shm_w);
    }

    std::wstring dir_w = GetParentDirW(db_w);
    size_t slash = db_w.find_last_of(L"\\/");
    std::wstring fname_w = (slash == std::wstring::npos) ? db_w : db_w.substr(slash + 1);
    PruneCorruptCopiesW(dir_w, fname_w, 3);
    PruneCorruptCopiesW(dir_w, fname_w + L"-wal", 3);

    return InitializeFreshStateDbV9(db_utf8);
}

// Proactively detect corrupt/truncated -wal header before SQLite silently drops or fails recovery
bool IsWalHeaderClearlyCorrupt(const std::string& db_utf8) {
    std::wstring wal_w = Utf8ToWide(db_utf8) + L"-wal";
    HANDLE h = CreateFileW(wal_w.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart == 0) {
        CloseHandle(h);
        return false;
    }
    if (sz.QuadPart < 32) {
        CloseHandle(h);
        return true;
    }
    unsigned char hdr[32]{};
    DWORD nr = 0;
    BOOL ok = ReadFile(h, hdr, 32, &nr, nullptr);
    CloseHandle(h);
    if (!ok || nr < 32) return true;
    bool valid_magic = (hdr[0] == 0x37 && hdr[1] == 0x7F && hdr[2] == 0x06 &&
                        (hdr[3] == 0x82 || hdr[3] == 0x83));
    if (!valid_magic) return true;
    uint32_t fmt_ver = (static_cast<uint32_t>(hdr[4]) << 24) | (static_cast<uint32_t>(hdr[5]) << 16) |
                       (static_cast<uint32_t>(hdr[6]) << 8) | static_cast<uint32_t>(hdr[7]);
    if (fmt_ver != 3007000u) return true;
    bool big_endian = (hdr[3] == 0x83);
    auto read_u32 = [&](size_t off) -> uint32_t {
        if (big_endian) {
            return (static_cast<uint32_t>(hdr[off]) << 24) |
                   (static_cast<uint32_t>(hdr[off + 1]) << 16) |
                   (static_cast<uint32_t>(hdr[off + 2]) << 8) |
                   static_cast<uint32_t>(hdr[off + 3]);
        }
        return static_cast<uint32_t>(hdr[off]) |
               (static_cast<uint32_t>(hdr[off + 1]) << 8) |
               (static_cast<uint32_t>(hdr[off + 2]) << 16) |
               (static_cast<uint32_t>(hdr[off + 3]) << 24);
    };
    uint32_t s0 = 0, s1 = 0;
    for (size_t off = 0; off < 24; off += 8) {
        s0 += read_u32(off) + s1;
        s1 += read_u32(off + 4) + s0;
    }
    uint32_t expected_s0 = (static_cast<uint32_t>(hdr[24]) << 24) | (static_cast<uint32_t>(hdr[25]) << 16) |
                           (static_cast<uint32_t>(hdr[26]) << 8) | static_cast<uint32_t>(hdr[27]);
    uint32_t expected_s1 = (static_cast<uint32_t>(hdr[28]) << 24) | (static_cast<uint32_t>(hdr[29]) << 16) |
                           (static_cast<uint32_t>(hdr[30]) << 8) | static_cast<uint32_t>(hdr[31]);
    return (s0 != expected_s0 || s1 != expected_s1);
}

// Seamless concurrent-safe user_version 8 -> 9 schema migration inside BEGIN IMMEDIATE
bool MigrateStateDbToV9(const std::string& db_utf8, bool& out_corrupt) {
    out_corrupt = false;
    sqlite3* db = nullptr;
    int rc = sqlite3_open_v2(db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    if (rc != SQLITE_OK || !db) {
        if (IsSqliteCorruptRc(rc)) out_corrupt = true;
        if (db) sqlite3_close(db);
        return false;
    }
    ConfigureBusyHandler(db);
    sqlite3_exec(db, "PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);

    int beg_rc = SQLITE_OK;
    if (!BeginImmediateWithRetry(db, 16, &beg_rc)) {
        if (IsSqliteCorruptRc(beg_rc)) out_corrupt = true;
        sqlite3_close(db);
        return false;
    }

    int uv = 0;
    int uv_rc = SQLITE_OK;
    if (!QueryUserVersion(db, uv, uv_rc)) {
        if (IsSqliteCorruptRc(uv_rc)) out_corrupt = true;
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return false;
    }
    if (uv >= kTargetSchemaVersion) {
        sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return true;
    }

    rc = sqlite3_exec(db, kStateSchemaSqlV9, nullptr, nullptr, nullptr);
    if (rc != SQLITE_OK) {
        if (IsSqliteCorruptRc(rc)) out_corrupt = true;
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return false;
    }

    std::vector<std::string> cols;
    sqlite3_stmt* tstmt = nullptr;
    rc = sqlite3_prepare_v2(db, "PRAGMA table_info(conv_state);", -1, &tstmt, nullptr);
    if (rc == SQLITE_OK && tstmt) {
        while (sqlite3_step(tstmt) == SQLITE_ROW) {
            if (const unsigned char* nm = sqlite3_column_text(tstmt, 1)) {
                cols.emplace_back(reinterpret_cast<const char*>(nm));
            }
        }
        sqlite3_finalize(tstmt);
    } else {
        if (tstmt) sqlite3_finalize(tstmt);
        if (IsSqliteCorruptRc(rc)) out_corrupt = true;
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return false;
    }

    auto has_col = [&](const char* name) {
        return std::find(cols.begin(), cols.end(), name) != cols.end();
    };
    struct ColMigration { const char* name; const char* def; };
    static const ColMigration kMigrations[] = {
        {"purgatory_streak", "INTEGER NOT NULL DEFAULT 0"},
        {"purgatory_last_gen", "INTEGER NOT NULL DEFAULT -1"},
        {"purgatory_warned_cp", "INTEGER NOT NULL DEFAULT -2"},
        {"is_workflow_child", "INTEGER NOT NULL DEFAULT -1"},
        {"advisory_160k_warned", "INTEGER NOT NULL DEFAULT 0"},
        {"has_branch_jail", "INTEGER NOT NULL DEFAULT 0"},
        {"branch_jail_root", "TEXT NOT NULL DEFAULT ''"},
        {"branch_jail_id", "TEXT NOT NULL DEFAULT ''"},
        {"branch_repo_root", "TEXT NOT NULL DEFAULT ''"},
        {"branch_isolation_kind", "TEXT NOT NULL DEFAULT ''"},
        {"full_code_reads_epoch", "INTEGER NOT NULL DEFAULT 0"},
        {"full_code_reads_bytes", "INTEGER NOT NULL DEFAULT 0"},
        {"full_code_reads_cp", "INTEGER NOT NULL DEFAULT -1"},
        {"read_batch_pending", "INTEGER NOT NULL DEFAULT 0"},
        {"read_batch_warned_cp", "INTEGER NOT NULL DEFAULT -2"},
        {"precliff_175k_warned_cp", "INTEGER NOT NULL DEFAULT -2"},
        {"caller_is_ro", "INTEGER NOT NULL DEFAULT -1"},
        {"last_pr_step", "INTEGER NOT NULL DEFAULT -1"},
        {"last_pt", "INTEGER NOT NULL DEFAULT 0"},
        {"delta_1", "REAL NOT NULL DEFAULT 0.0"},
        {"delta_2", "REAL NOT NULL DEFAULT 0.0"},
        {"delta_3", "REAL NOT NULL DEFAULT 0.0"},
        {"cliff_alert_level", "INTEGER NOT NULL DEFAULT 0"},
        {"cliff_alert_cp", "INTEGER NOT NULL DEFAULT -2"},
        {"bpt_ema", "REAL NOT NULL DEFAULT 3.1"},
        {"prev_pending_bytes", "INTEGER NOT NULL DEFAULT 0"},
        {"exploratory_streak", "INTEGER NOT NULL DEFAULT 0"},
        {"jail_line0_checked", "INTEGER NOT NULL DEFAULT 0"},
    };
    bool ok = true;
    for (const auto& m : kMigrations) {
        if (!has_col(m.name)) {
            std::string sql = std::string("ALTER TABLE conv_state ADD COLUMN ") + m.name + " " + m.def + ";";
            int arc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);
            if (arc != SQLITE_OK) {
                if (IsSqliteCorruptRc(arc)) out_corrupt = true;
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        // Ensure pending_edit_diags also has updated_at column on upgraded DBs
        bool has_ped_upd = false;
        sqlite3_stmt* pinfo = nullptr;
        if (sqlite3_prepare_v2(db, "PRAGMA table_info(pending_edit_diags);", -1, &pinfo, nullptr) == SQLITE_OK && pinfo) {
            while (sqlite3_step(pinfo) == SQLITE_ROW) {
                if (const unsigned char* nm = sqlite3_column_text(pinfo, 1)) {
                    if (std::strcmp(reinterpret_cast<const char*>(nm), "updated_at") == 0) has_ped_upd = true;
                }
            }
            sqlite3_finalize(pinfo);
        } else if (pinfo) {
            sqlite3_finalize(pinfo);
        }
        if (!has_ped_upd) {
            sqlite3_exec(db, "ALTER TABLE pending_edit_diags ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
        }
        if (uv < 5) {
            sqlite3_exec(
                db,
                "UPDATE conv_state SET purgatory_warned_cp = -2 WHERE purgatory_warned_cp = -1 AND purgatory_streak = 0;",
                nullptr, nullptr, nullptr
            );
        }
        int vrc = sqlite3_exec(db, "PRAGMA user_version = 9;", nullptr, nullptr, nullptr);
        if (vrc != SQLITE_OK) ok = false;
    }
    if (ok && sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
        sqlite3_close(db);
        return true;
    }
    sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
    sqlite3_close(db);
    return false;
}

// ============================================================================
// SQLite Helpers: ConvStateRow (schema v9) & Pending Edit Diagnostics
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
    double bpt_ema = 3.1;
    int64_t prev_pending_bytes = 0;
    int64_t exploratory_streak = 0;
    int64_t jail_line0_checked = 0;
    std::string branch_jail_id;
};

struct PendingDiagPeek {
    bool has_ready = false;
    bool has_stale_pending = false;
};

struct SqliteCloser {
    sqlite3* db = nullptr;
    ~SqliteCloser() {
        if (db) sqlite3_close(db);
    }
    void Reset(sqlite3* p = nullptr) {
        if (db) sqlite3_close(db);
        db = p;
    }
};

bool QueryPreInvStateSingleOpen(
    const std::string& state_db_utf8,
    const std::string& cid,
    ConvStateRow& out_row,
    PendingDiagPeek& out_diag,
    SqliteCloser& out_conn,
    DWORD max_wait_ms = 45
) {
    out_diag = {};
    out_conn.Reset(nullptr);
    if (state_db_utf8.empty()) return false;
    if (!FileExistsW(Utf8ToWide(state_db_utf8))) return false;

    if (IsWalHeaderClearlyCorrupt(state_db_utf8)) {
        QuarantineCorruptDbTriplet(state_db_utf8);
        return false;
    }

    for (int attempt = 0; attempt < 2; ++attempt) {
        sqlite3* db = nullptr;
        int rc = sqlite3_open_v2(state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
        if (rc != SQLITE_OK || !db) {
            if (db) sqlite3_close(db);
            if (IsSqliteCorruptRc(rc) && attempt == 0 && QuarantineCorruptDbTriplet(state_db_utf8)) {
                return false;
            }
            return false;
        }
        ConfigureBusyHandler(db);
        ConfigureBoundedWalNoCkpt(db, state_db_utf8, 262144ULL);

        // Hot-path: skip PRAGMA user_version — selecting all v9-only columns triggers SQLITE_ERROR on schema<9 DBs!
        bool found = false;
        int64_t has_any_diag = 0;
        const char* sql_v9 =
            "SELECT seen_checkpoint_step, cr_zero_streak, purgatory_streak, purgatory_last_gen, purgatory_warned_cp, "
            "soft_warned, hard_warned, subagent_hard_brake, is_workflow_child, advisory_160k_warned, has_branch_jail, "
            "read_batch_pending, precliff_175k_warned_cp, caller_is_ro, "
            "last_pr_step, last_pt, delta_1, delta_2, delta_3, cliff_alert_level, cliff_alert_cp, "
            "bpt_ema, prev_pending_bytes, exploratory_streak, jail_line0_checked, COALESCE(branch_jail_id,''), "
            "EXISTS(SELECT 1 FROM pending_edit_diags WHERE cid = ?1) "
            "FROM conv_state WHERE cid = ?1";
        sqlite3_stmt* stmt = nullptr;
        rc = sqlite3_prepare_v2(db, sql_v9, -1, &stmt, nullptr);
        if (rc == SQLITE_OK && stmt) {
            sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            int src = sqlite3_step(stmt);
            if (src == SQLITE_ROW) {
                out_row.seen_cp = sqlite3_column_int64(stmt, 0);
                out_row.cr_streak = sqlite3_column_int64(stmt, 1);
                out_row.purgatory_streak = sqlite3_column_int64(stmt, 2);
                out_row.purgatory_last_gen = sqlite3_column_int64(stmt, 3);
                out_row.purgatory_warned_cp = sqlite3_column_int64(stmt, 4);
                out_row.soft_warned = sqlite3_column_int64(stmt, 5);
                out_row.hard_warned = sqlite3_column_int64(stmt, 6);
                out_row.subagent_hard_brake = sqlite3_column_int64(stmt, 7);
                out_row.is_workflow_child = sqlite3_column_int64(stmt, 8);
                out_row.advisory_160k_warned = sqlite3_column_int64(stmt, 9);
                out_row.has_branch_jail = sqlite3_column_int64(stmt, 10);
                out_row.read_batch_pending = sqlite3_column_int64(stmt, 11);
                out_row.precliff_175k_warned_cp = sqlite3_column_int64(stmt, 12);
                out_row.caller_is_ro = sqlite3_column_int64(stmt, 13);
                out_row.last_pr_step = sqlite3_column_int64(stmt, 14);
                out_row.last_pt = sqlite3_column_int64(stmt, 15);
                out_row.delta_1 = sqlite3_column_double(stmt, 16);
                out_row.delta_2 = sqlite3_column_double(stmt, 17);
                out_row.delta_3 = sqlite3_column_double(stmt, 18);
                out_row.cliff_alert_level = sqlite3_column_int64(stmt, 19);
                out_row.cliff_alert_cp = sqlite3_column_int64(stmt, 20);
                out_row.bpt_ema = sqlite3_column_double(stmt, 21);
                out_row.prev_pending_bytes = sqlite3_column_int64(stmt, 22);
                out_row.exploratory_streak = sqlite3_column_int64(stmt, 23);
                out_row.jail_line0_checked = sqlite3_column_int64(stmt, 24);
                if (const unsigned char* bid = sqlite3_column_text(stmt, 25)) {
                    out_row.branch_jail_id = reinterpret_cast<const char*>(bid);
                }
                has_any_diag = sqlite3_column_int64(stmt, 26);
                found = true;
            } else if (IsSqliteCorruptRc(src)) {
                sqlite3_finalize(stmt);
                sqlite3_close(db);
                if (attempt == 0) QuarantineCorruptDbTriplet(state_db_utf8);
                return false;
            }
            sqlite3_finalize(stmt);
        } else {
            if (stmt) sqlite3_finalize(stmt);
            sqlite3_close(db);
            if (IsSqliteCorruptRc(rc) && attempt == 0) {
                QuarantineCorruptDbTriplet(state_db_utf8);
                return false;
            }
            if (rc == SQLITE_ERROR && attempt == 0) {
                bool mig_corrupt = false;
                if (MigrateStateDbToV9(state_db_utf8, mig_corrupt)) continue;
            }
            return false;
        }

        if (!found) {
            sqlite3_close(db);
            return false;
        }

        if (has_any_diag != 0) {
            sqlite3_stmt* dstmt = nullptr;
            if (sqlite3_prepare_v2(
                    db,
                    "SELECT status, mutated_at_ns FROM pending_edit_diags WHERE cid = ?",
                    -1, &dstmt, nullptr) == SQLITE_OK && dstmt) {
                ULONGLONG deadline = GetTickCount64() + max_wait_ms;
                for (;;) {
                    sqlite3_reset(dstmt);
                    sqlite3_clear_bindings(dstmt);
                    sqlite3_bind_text(dstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    bool has_fresh_pending = false;
                    out_diag.has_ready = false;
                    out_diag.has_stale_pending = false;
                    int64_t now_ns = GetUnixTimeNs();
                    while (sqlite3_step(dstmt) == SQLITE_ROW) {
                        const unsigned char* st_p = sqlite3_column_text(dstmt, 0);
                        std::string_view st_sv = st_p ? reinterpret_cast<const char*>(st_p) : "";
                        int64_t m_ns = sqlite3_column_int64(dstmt, 1);
                        if (st_sv == "error" || st_sv == "clean") {
                            out_diag.has_ready = true;
                        } else if (st_sv == "pending") {
                            int64_t age_ns = now_ns - m_ns;
                            if (age_ns < 3000000000LL) {
                                has_fresh_pending = true;
                            } else if (age_ns > 30000000000LL) {
                                out_diag.has_stale_pending = true;
                            }
                        }
                    }
                    if (!has_fresh_pending || GetTickCount64() >= deadline) break;
                    Sleep(10);
                }
                sqlite3_finalize(dstmt);
            }
        }

        out_conn.Reset(db);
        return true;
    }
    return false;
}

std::string ConsumePendingEditDiags(sqlite3* db, const std::string& cid) {
    if (!db || cid.empty()) return {};

    // Auto-GC orphaned 'pending' rows older than 30s so crashed workers never stall future turns
    {
        sqlite3_stmt* gc_stmt = nullptr;
        if (sqlite3_prepare_v2(
                db,
                "DELETE FROM pending_edit_diags WHERE cid = ? AND status = 'pending' AND mutated_at_ns < ?",
                -1, &gc_stmt, nullptr) == SQLITE_OK && gc_stmt) {
            int64_t stale_cutoff_ns = GetUnixTimeNs() - 30000000000LL;
            sqlite3_bind_text(gc_stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_int64(gc_stmt, 2, stale_cutoff_ns);
            sqlite3_step(gc_stmt);
            sqlite3_finalize(gc_stmt);
        } else if (gc_stmt) {
            sqlite3_finalize(gc_stmt);
        }
    }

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

bool CheckAndMarkWarnedTx(sqlite3* db, const std::string& cid, const std::string& warn_key, int64_t now_sec) {
    sqlite3_stmt* q = nullptr;
    bool already = false;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM warned_once WHERE cid = ? AND warn_key = ?", -1, &q, nullptr) == SQLITE_OK && q) {
        sqlite3_bind_text(q, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        sqlite3_bind_text(q, 2, warn_key.c_str(), static_cast<int>(warn_key.size()), SQLITE_STATIC);
        if (sqlite3_step(q) == SQLITE_ROW) already = true;
        sqlite3_finalize(q);
    } else if (q) {
        sqlite3_finalize(q);
    }
    if (already) return true;

    sqlite3_stmt* ins = nullptr;
    if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO warned_once(cid, warn_key, ts) VALUES(?, ?, ?)", -1, &ins, nullptr) == SQLITE_OK && ins) {
        sqlite3_bind_text(ins, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        sqlite3_bind_text(ins, 2, warn_key.c_str(), static_cast<int>(warn_key.size()), SQLITE_STATIC);
        sqlite3_bind_int64(ins, 3, now_sec);
        sqlite3_step(ins);
        sqlite3_finalize(ins);
    } else if (ins) {
        sqlite3_finalize(ins);
    }
    return false;
}

// ============================================================================
// Feature (a): Fail-Closed PreToolUse Fast-Pass (13 Native Tools, Exact Parity)
// ============================================================================

struct ReadFileTrackInfo {
    bool should_record = false;
    bool delete_stale = false;
    std::string norm_path;
    int64_t req_s = 1;
    int64_t eff_e = 800;
    int64_t req_bo = 0;
    std::string sig;
    bool update_batch_counter = false;
    int64_t new_batch_cnt = 0;
    int64_t new_batch_bytes = 0;
    int64_t new_batch_cp = -1;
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

bool CommandMatchesSleepOrDumpPrefix(std::string_view cmd) {
    size_t i = 0;
    while (i < cmd.size()) {
        unsigned char c = static_cast<unsigned char>(cmd[i]);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f') {
            ++i;
        } else {
            break;
        }
    }
    if (i >= cmd.size()) return false;
    if (static_cast<unsigned char>(cmd[i]) >= 0x80u) return true;
    while (i < cmd.size() && (cmd[i] == '"' || cmd[i] == '\'')) ++i;
    size_t start = i;
    while (i < cmd.size()) {
        char c = cmd[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
            ++i;
        } else {
            break;
        }
    }
    if (i == start) return false;
    std::string tok(cmd.substr(start, i - start));
    for (char& c : tok) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (tok == "start-sleep" || tok == "sleep" || tok == "timeout" ||
        tok == "get-content" || tok == "gc" || tok == "cat" || tok == "type") {
        if (i >= cmd.size()) return true;
        char next = cmd[i];
        if (next == ' ' || next == '\t' || next == '\r' || next == '\n' ||
            next == '"' || next == '\'' || next == '/' || next == '-') {
            return true;
        }
    }
    return false;
}

// Returns: "FAST_ALLOW" | "DELEGATE_PY:<reason>"
std::string EvaluatePreToolAceFastPass(
    const std::string& stdin_buf,
    bool stdin_truncated,
    const std::string& state_db_utf8,
    const std::string& ace_db_utf8,
    const FastConfig& cfg
) {
    if (stdin_truncated) return "DELEGATE_PY:stdin_truncated";
    if (!IsValidUtf8(stdin_buf)) return "DELEGATE_PY:invalid_utf8";
    if (cfg.parse_error) return "DELEGATE_PY:cfg_parse_fail";
    if (!cfg.enabled) return "DELEGATE_PY:cfg_disabled";
    if (cfg.has_test_overrides) return "DELEGATE_PY:cfg_test_overrides";
    if (cfg.has_skip_cids) return "DELEGATE_PY:cfg_skip_cids";
    if (cfg.cross_agent_read_advisory_enabled || !cfg.subagent_hard_exploration_brake) {
        return "DELEGATE_PY:cfg_nondefault";
    }

    JsonValue root;
    JsonParseError perr = JsonParseError::None;
    StrictJsonParser parser(stdin_buf);
    if (!parser.Parse(root, perr) || root.type != JsonValue::Type::Object) {
        switch (perr) {
            case JsonParseError::DuplicateKey: return "DELEGATE_PY:duplicate_json_key";
            case JsonParseError::InvalidSurrogate: return "DELEGATE_PY:invalid_surrogate";
            case JsonParseError::IntOverflow: return "DELEGATE_PY:int64_overflow";
            case JsonParseError::TooManyKeys: return "DELEGATE_PY:too_many_keys";
            case JsonParseError::DepthExceeded: return "DELEGATE_PY:depth_exceeded";
            default: return "DELEGATE_PY:json_parse_fail";
        }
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
    const bool is_write_file = (tool_name == "write_file");
    const bool is_run_command = (tool_name == "run_command");
    const bool is_search_web = (tool_name == "search_web");
    const bool is_manage_task = (tool_name == "manage_task");
    const bool is_send_message = (tool_name == "send_message");
    const bool is_ro_ace = (
        tool_name == "mcp_ace_read" || tool_name == "mcp_ace_grep" ||
        tool_name == "mcp_ace_graph" || tool_name == "mcp_ace_media"
    );
    const bool is_vm = (tool_name == "mcp_ace_vm");
    const bool is_exec = (tool_name == "mcp_ace_exec");
    const bool is_read_file = (tool_name == "read_file");

    if (!is_edit_file && !is_write_file && !is_run_command && !is_search_web &&
        !is_manage_task && !is_send_message && !is_ro_ace && !is_vm && !is_exec && !is_read_file) {
        return "DELEGATE_PY:complex_tool:" + tool_name;
    }

    if (state_db_utf8.empty()) {
        return "DELEGATE_PY:db_missing";
    }
    if (!FileExistsW(Utf8ToWide(state_db_utf8))) {
        if (!InitializeFreshStateDbV9(state_db_utf8) && !FileExistsW(Utf8ToWide(state_db_utf8))) {
            return "DELEGATE_PY:db_init_fail";
        }
    }

    if (IsWalHeaderClearlyCorrupt(state_db_utf8)) {
        QuarantineCorruptDbTriplet(state_db_utf8);
        return "DELEGATE_PY:db_corrupt_rebuilt";
    }

    sqlite3* db = nullptr;
    int64_t has_branch_jail = 0;
    int64_t subagent_hard_brake = 0;
    int64_t caller_is_ro = -1;
    int64_t is_workflow_child = -1;
    int64_t jail_line0_checked = 0;
    int64_t seen_cp = -1;
    int64_t full_code_reads_epoch = 0;
    int64_t full_code_reads_bytes = 0;
    int64_t full_code_reads_cp = -1;
    int64_t read_batch_warned_cp = -2;
    std::string branch_jail_id;
    bool found_row = false;

    for (int open_try = 0; open_try < 2; ++open_try) {
        int orc = sqlite3_open_v2(state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
        if (orc != SQLITE_OK || !db) {
            if (db) { sqlite3_close(db); db = nullptr; }
            if (IsSqliteCorruptRc(orc) && open_try == 0 && QuarantineCorruptDbTriplet(state_db_utf8)) {
                return "DELEGATE_PY:db_corrupt_rebuilt";
            }
            return "DELEGATE_PY:db_open_fail";
        }
        ConfigureBusyHandler(db);
        ConfigureBoundedWalNoCkpt(db, state_db_utf8, 262144ULL);
        sqlite3_exec(db, "PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);

        // Hot-path: skip PRAGMA user_version roundtrip — selecting v9-only column jail_line0_checked
        // guarantees SQLITE_ERROR on any schema<9/legacy DB, seamlessly triggering MigrateStateDbToV9!
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT has_branch_jail, subagent_hard_brake, caller_is_ro, COALESCE(branch_jail_id,''), "
            "is_workflow_child, jail_line0_checked, seen_checkpoint_step, "
            "full_code_reads_epoch, full_code_reads_bytes, full_code_reads_cp, read_batch_warned_cp "
            "FROM conv_state WHERE cid = ?";
        int prc = sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        if (prc == SQLITE_OK && stmt) {
            sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            int src = sqlite3_step(stmt);
            if (src == SQLITE_ROW) {
                has_branch_jail = sqlite3_column_int64(stmt, 0);
                subagent_hard_brake = sqlite3_column_int64(stmt, 1);
                caller_is_ro = sqlite3_column_int64(stmt, 2);
                if (const unsigned char* bid = sqlite3_column_text(stmt, 3)) {
                    branch_jail_id = reinterpret_cast<const char*>(bid);
                }
                is_workflow_child = sqlite3_column_int64(stmt, 4);
                jail_line0_checked = sqlite3_column_int64(stmt, 5);
                seen_cp = sqlite3_column_int64(stmt, 6);
                full_code_reads_epoch = sqlite3_column_int64(stmt, 7);
                full_code_reads_bytes = sqlite3_column_int64(stmt, 8);
                full_code_reads_cp = sqlite3_column_int64(stmt, 9);
                read_batch_warned_cp = sqlite3_column_int64(stmt, 10);
                found_row = true;
            } else if (IsSqliteCorruptRc(src)) {
                sqlite3_finalize(stmt);
                sqlite3_close(db); db = nullptr;
                if (open_try == 0) QuarantineCorruptDbTriplet(state_db_utf8);
                return "DELEGATE_PY:db_corrupt_rebuilt";
            }
            sqlite3_finalize(stmt);
            break;
        } else {
            if (stmt) sqlite3_finalize(stmt);
            sqlite3_close(db); db = nullptr;
            if (IsSqliteCorruptRc(prc) && open_try == 0) {
                QuarantineCorruptDbTriplet(state_db_utf8);
                return "DELEGATE_PY:db_corrupt_rebuilt";
            }
            if (prc == SQLITE_ERROR && open_try == 0) {
                bool mig_corrupt = false;
                if (MigrateStateDbToV9(state_db_utf8, mig_corrupt)) continue;
            }
            return "DELEGATE_PY:db_select_fail";
        }
    }

    if (!db) return "DELEGATE_PY:db_open_fail";
    // Fold first-seen conv_state row creation into the single write transaction below (avoids 2x BEGIN IMMEDIATE!)
    const bool need_insert_conv_row = !found_row;
    if (subagent_hard_brake != 0) {
        sqlite3_close(db);
        return "DELEGATE_PY:subagent_hard_brake";
    }

    // Complete-line-0 branch-jail check (skipped once jail_line0_checked == 1, except send_message/exec Turn-0)
    bool tp_hint_supplied = false;
    bool tp_found = false;
    bool mark_jail_line0_checked = false;
    bool has_valid_line0 = false;
    bool line0_is_root = false;
    std::string line0_type;
    const bool need_line0_read =
        (has_branch_jail == 0 && jail_line0_checked == 0) ||
        (is_send_message && is_workflow_child != 1) ||
        (is_exec && step_idx == 0 && !tp_hint.empty());

    if (need_line0_read) {
        std::wstring tp_w = ResolveTranscriptPath(cid, tp_hint, true, tp_hint_supplied, tp_found);
        if (tp_found && !tp_w.empty()) {
            std::string head;
            const size_t read_sz = (has_branch_jail == 0 && jail_line0_checked == 0) ? 65536 : 8192;
            if (ReadFileHead(tp_w, head, read_sz)) {
                if (has_branch_jail == 0 && HasBranchJailTag(head)) {
                    sqlite3_close(db);
                    return "DELEGATE_PY:jail_tag_in_transcript_head";
                }
                has_valid_line0 = ParseCompleteLine0(head, line0_is_root, line0_type);
                if (has_branch_jail == 0 && jail_line0_checked == 0 && has_valid_line0) {
                    mark_jail_line0_checked = true;
                }
            }
        }
    }

    auto flush_line0_flag_if_needed = [&]() {
        if (!mark_jail_line0_checked && !need_insert_conv_row) return;
        if (BeginImmediateWithRetry(db, 12)) {
            if (need_insert_conv_row) {
                sqlite3_stmt* ist = nullptr;
                if (sqlite3_prepare_v2(
                        db,
                        "INSERT OR IGNORE INTO conv_state(cid, jail_line0_checked, updated_at) VALUES(?, ?, ?)",
                        -1, &ist, nullptr) == SQLITE_OK && ist) {
                    sqlite3_bind_text(ist, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(ist, 2, mark_jail_line0_checked ? 1 : 0);
                    sqlite3_bind_int64(ist, 3, GetUnixTimeSec());
                    sqlite3_step(ist);
                    sqlite3_finalize(ist);
                } else if (ist) {
                    sqlite3_finalize(ist);
                }
            } else if (mark_jail_line0_checked) {
                sqlite3_stmt* u = nullptr;
                if (sqlite3_prepare_v2(db, "UPDATE conv_state SET jail_line0_checked = 1 WHERE cid = ?", -1, &u, nullptr) == SQLITE_OK && u) {
                    sqlite3_bind_text(u, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_step(u);
                    sqlite3_finalize(u);
                } else if (u) {
                    sqlite3_finalize(u);
                }
            }
            sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
        }
    };

    // 1. edit_file
    if (is_edit_file) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:edit_branch_jail";
        }
        flush_line0_flag_if_needed();
        sqlite3_close(db);
        return "FAST_ALLOW";
    }

    // 2. write_file (P0-4 exact parity on string "true" & Unicode codepoint length)
    if (is_write_file) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:write_branch_jail";
        }
        if (!cfg.write_file_edit_guard_enabled) {
            sqlite3_close(db);
            return "DELEGATE_PY:write_guard_disabled";
        }
        bool is_overwrite = false;
        if (const JsonValue* ov = args_v->Find("Overwrite")) {
            if (ov->type == JsonValue::Type::Bool) {
                is_overwrite = ov->bool_val;
            } else if (ov->type == JsonValue::Type::String) {
                std::string s = ov->str_val;
                for (char& c : s) {
                    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                }
                is_overwrite = (s == "true");
            } else if (ov->type != JsonValue::Type::Null) {
                sqlite3_close(db);
                return "DELEGATE_PY:write_file_nonbool_overwrite";
            }
        }
        if (is_overwrite) {
            const JsonValue* pv = args_v->Find("Path");
            const JsonValue* cv = args_v->Find("Content");
            if (pv && pv->type != JsonValue::Type::String && pv->type != JsonValue::Type::Null) {
                sqlite3_close(db);
                return "DELEGATE_PY:write_file_invalid_path";
            }
            if (cv && cv->type != JsonValue::Type::String && cv->type != JsonValue::Type::Null) {
                sqlite3_close(db);
                return "DELEGATE_PY:write_file_invalid_content";
            }
            std::string wf_path = (pv && pv->type == JsonValue::Type::String) ? pv->str_val : "";
            size_t content_cp = (cv && cv->type == JsonValue::Type::String) ? CountUtf8CodePoints(cv->str_val) : 0;
            if (!wf_path.empty() && content_cp >= 3000) {
                std::string ext = LowerExt(wf_path);
                if (IsWriteGuardCodeExt(ext)) {
                    std::string norm_wf = NormalizeWinPathLowerUtf8(wf_path);
                    if (norm_wf.empty()) {
                        sqlite3_close(db);
                        return "DELEGATE_PY:write_file_norm_fail";
                    }
                    if (!IsScratchOrBrainOrTempNorm(norm_wf)) {
                        WIN32_FILE_ATTRIBUTE_DATA fad{};
                        std::wstring wf_w = Utf8ToWide(wf_path);
                        if (!wf_w.empty() &&
                            GetFileAttributesExW(wf_w.c_str(), GetFileExInfoStandard, &fad) &&
                            !(fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                            uint64_t fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
                            if (fsize >= 3000ULL) {
                                sqlite3_close(db);
                                return "DELEGATE_PY:write_file_overwrite_guard";
                            }
                        }
                    }
                }
            }
        }
        flush_line0_flag_if_needed();
        sqlite3_close(db);
        return "FAST_ALLOW";
    }

    // 3. send_message (LOOP_EXEMPT_TOOLS; P0-4 valid-line-0 child->parent guard, NEVER fail-open on Turn 0!)
    if (is_send_message) {
        const JsonValue* mv = args_v->Find("Message");
        if (mv && mv->type != JsonValue::Type::String && mv->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return "DELEGATE_PY:send_message_invalid_msg";
        }
        size_t msg_cp = (mv && mv->type == JsonValue::Type::String) ? CountUtf8CodePoints(mv->str_val) : 0;
        if (cfg.max_send_message_chars_warn > 0 && static_cast<int64_t>(msg_cp) > cfg.max_send_message_chars_warn) {
            sqlite3_close(db);
            return "DELEGATE_PY:send_message_oversized";
        }
        const JsonValue* rv = args_v->Find("Recipient");
        if (rv && rv->type != JsonValue::Type::String && rv->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return "DELEGATE_PY:send_message_invalid_recipient";
        }
        std::string recip = (rv && rv->type == JsonValue::Type::String) ? rv->str_val : "";
        if (!recip.empty() && recip != cid && cfg.cold_wakeup_guard_enabled) {
            if (HasDirectChildSubagentMarker(cid, recip, tp_hint)) {
                sqlite3_close(db);
                return "DELEGATE_PY:send_message_direct_child";
            }
            bool confirmed_child = (is_workflow_child == 1) || (has_valid_line0 && !line0_is_root);
            if (!confirmed_child) {
                sqlite3_close(db);
                return "DELEGATE_PY:send_message_root_or_turn0";
            }
        }
        flush_line0_flag_if_needed();
        sqlite3_close(db);
        return "FAST_ALLOW";
    }

    // 4. manage_task (LOOP_EXEMPT_TOOLS)
    if (is_manage_task) {
        const JsonValue* av = args_v->Find("Action");
        if (av && av->type != JsonValue::Type::String && av->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return "DELEGATE_PY:manage_task_invalid_action";
        }
        std::string act = (av && av->type == JsonValue::Type::String) ? av->str_val : "";
        while (!act.empty() && (act.front() == ' ' || act.front() == '\t')) act.erase(act.begin());
        while (!act.empty() && (act.back() == ' ' || act.back() == '\t')) act.pop_back();
        for (char& c : act) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        if (act != "status" && act != "list") {
            flush_line0_flag_if_needed();
            sqlite3_close(db);
            return "FAST_ALLOW";
        }
        std::string tkey = "list";
        if (act == "status") {
            const JsonValue* tidv = args_v->Find("TaskId");
            if (tidv && tidv->type != JsonValue::Type::String) {
                sqlite3_close(db);
                return "DELEGATE_PY:manage_task_nonstring_tid";
            }
            tkey = "status:" + ((tidv && tidv->type == JsonValue::Type::String) ? tidv->str_val : "");
        }
        const int64_t now_sec = GetUnixTimeSec();
        const int64_t win = cfg.manage_task_poll_window_sec;
        const int64_t max_p = cfg.manage_task_max_polls_in_window;
        int beg_rc = SQLITE_OK;
        if (!BeginImmediateWithRetry(db, 12, &beg_rc)) {
            sqlite3_close(db);
            if (IsSqliteCorruptRc(beg_rc)) QuarantineCorruptDbTriplet(state_db_utf8);
            return "DELEGATE_PY:db_begin_fail";
        }
        bool tx_ok = true;
        {
            sqlite3_stmt* ds = nullptr;
            if (sqlite3_prepare_v2(db, "DELETE FROM task_polls WHERE cid = ? AND ts < ?", -1, &ds, nullptr) == SQLITE_OK && ds) {
                sqlite3_bind_text(ds, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                sqlite3_bind_int64(ds, 2, now_sec - std::max<int64_t>(win, 120));
                if (sqlite3_step(ds) != SQLITE_DONE) tx_ok = false;
                sqlite3_finalize(ds);
            } else {
                if (ds) sqlite3_finalize(ds);
                tx_ok = false;
            }
        }
        int64_t cnt = 0;
        if (tx_ok) {
            sqlite3_stmt* cs = nullptr;
            if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM task_polls WHERE cid = ? AND target_key = ? AND ts >= ?", -1, &cs, nullptr) == SQLITE_OK && cs) {
                sqlite3_bind_text(cs, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                sqlite3_bind_text(cs, 2, tkey.c_str(), static_cast<int>(tkey.size()), SQLITE_STATIC);
                sqlite3_bind_int64(cs, 3, now_sec - win);
                if (sqlite3_step(cs) == SQLITE_ROW) cnt = sqlite3_column_int64(cs, 0);
                else tx_ok = false;
                sqlite3_finalize(cs);
            } else {
                if (cs) sqlite3_finalize(cs);
                tx_ok = false;
            }
        }
        if (!tx_ok || cnt >= max_p) {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
            sqlite3_close(db);
            return (cnt >= max_p) ? "DELEGATE_PY:manage_task_poll_limit" : "DELEGATE_PY:db_poll_fail";
        }
        {
            sqlite3_stmt* ins = nullptr;
            if (sqlite3_prepare_v2(db, "INSERT INTO task_polls(cid, target_key, ts) VALUES(?, ?, ?)", -1, &ins, nullptr) == SQLITE_OK && ins) {
                sqlite3_bind_text(ins, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                sqlite3_bind_text(ins, 2, tkey.c_str(), static_cast<int>(tkey.size()), SQLITE_STATIC);
                sqlite3_bind_int64(ins, 3, now_sec);
                if (sqlite3_step(ins) != SQLITE_DONE) tx_ok = false;
                sqlite3_finalize(ins);
            } else {
                if (ins) sqlite3_finalize(ins);
                tx_ok = false;
            }
        }
        if (tx_ok && (need_insert_conv_row || mark_jail_line0_checked)) {
            if (need_insert_conv_row) {
                sqlite3_stmt* ci = nullptr;
                if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO conv_state(cid, jail_line0_checked, updated_at) VALUES(?, ?, ?)", -1, &ci, nullptr) == SQLITE_OK && ci) {
                    sqlite3_bind_text(ci, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(ci, 2, mark_jail_line0_checked ? 1 : 0);
                    sqlite3_bind_int64(ci, 3, now_sec);
                    sqlite3_step(ci);
                    sqlite3_finalize(ci);
                } else if (ci) {
                    sqlite3_finalize(ci);
                }
            } else {
                sqlite3_stmt* u = nullptr;
                if (sqlite3_prepare_v2(db, "UPDATE conv_state SET jail_line0_checked = 1 WHERE cid = ?", -1, &u, nullptr) == SQLITE_OK && u) {
                    sqlite3_bind_text(u, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_step(u);
                    sqlite3_finalize(u);
                } else if (u) {
                    sqlite3_finalize(u);
                }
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

    // 5. run_command (exact parity with PS5.1 rewriter, sleep/dump guards & toolSummary strip)
    if (is_run_command) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:cmd_branch_jail";
        }
        const JsonValue* cv = args_v->Find("CommandLine");
        if (cv && cv->type != JsonValue::Type::String && cv->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return "DELEGATE_PY:cmd_invalid_type";
        }
        std::string_view cmd_sv = (cv && cv->type == JsonValue::Type::String) ? std::string_view(cv->str_val) : std::string_view{};
        if (cfg.ps_and_rewrite_enabled && cmd_sv.find("&&") != std::string_view::npos) {
            sqlite3_close(db);
            return "DELEGATE_PY:cmd_ps51_and";
        }
        if ((cfg.pure_sleep_guard_enabled || cfg.unbounded_dump_bytes_warn > 0) &&
            CommandMatchesSleepOrDumpPrefix(cmd_sv)) {
            sqlite3_close(db);
            return "DELEGATE_PY:cmd_sleep_or_dump";
        }
    }

    // 6. mcp_ace_vm / mcp_ace_exec / read_file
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
        if (caller_is_ro != 0) {
            sqlite3_close(db);
            return "DELEGATE_PY:exec_caller_ro_or_unknown";
        }
        if (step_idx == 0 && tp_hint_supplied && !tp_found) {
            sqlite3_close(db);
            return "DELEGATE_PY:exec_turn0_unflushed_transcript";
        }
    } else if (is_read_file) {
        if (!cfg.text_reread_guard_enabled) {
            sqlite3_close(db);
            return "DELEGATE_PY:text_reread_disabled";
        }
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
            if (wf.empty() || !GetFileAttributesExW(wf.c_str(), GetFileExInfoStandard, &fad)) {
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
            if (is_unranged && cfg.max_unranged_text_bytes_warn > 0 &&
                fsize > static_cast<uint64_t>(cfg.max_unranged_text_bytes_warn)) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_giant_unranged";
            }

            if (is_unranged && cfg.read_batch_advisory_enabled &&
                fsize >= static_cast<uint64_t>(std::max<int64_t>(0, cfg.read_batch_min_bytes)) &&
                IsReadBatchCodeExt(ext) && HasAceMcpPidFileHint(ace_db_utf8)) {
                int64_t cur_cnt = full_code_reads_epoch;
                int64_t cur_bytes = full_code_reads_bytes;
                if (seen_cp != full_code_reads_cp) {
                    cur_cnt = 0;
                    cur_bytes = 0;
                }
                cur_cnt += 1;
                cur_bytes += static_cast<int64_t>(fsize);
                if (cfg.read_batch_threshold > 0 && cur_cnt >= cfg.read_batch_threshold &&
                    read_batch_warned_cp != seen_cp) {
                    sqlite3_close(db);
                    return "DELEGATE_PY:read_file_batch_threshold";
                }
                rf_track.update_batch_counter = true;
                rf_track.new_batch_cnt = cur_cnt;
                rf_track.new_batch_bytes = cur_bytes;
                rf_track.new_batch_cp = seen_cp;
            }

            const int64_t req_bo = has_bo ? bo_v : 0;
            int64_t req_s = 1;
            int64_t req_e = 800;
            if (has_start || has_end) {
                req_s = std::max<int64_t>(1, has_start ? start_v : 1);
                req_e = has_end ? end_v : (req_s + 799);
                req_e = std::max(req_s, std::min(req_e, req_s + 799));
            }
            const int64_t eff_e = (req_bo == 0 && fsize > 46080ULL)
                ? ComputeEffectiveEndLine46k(wf, req_s, req_e, 46080)
                : req_e;

            std::string norm_p = NormalizeWinPathLowerUtf8(fpath);
            if (norm_p.empty()) {
                sqlite3_close(db);
                return "DELEGATE_PY:read_file_norm_fail";
            }
            std::string sig = std::to_string(FileTimeToUnixNs(fad.ftLastWriteTime)) + ":" + std::to_string(fsize);

            std::vector<std::pair<int64_t, int64_t>> same_bo_ranges;
            bool any_stale_sig = false;
            sqlite3_stmt* tstmt = nullptr;
            if (sqlite3_prepare_v2(
                    db,
                    "SELECT start_line, end_line, byte_offset, sig FROM text_reads WHERE cid = ? AND norm_path = ?",
                    -1, &tstmt, nullptr) == SQLITE_OK && tstmt) {
                sqlite3_bind_text(tstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                sqlite3_bind_text(tstmt, 2, norm_p.c_str(), static_cast<int>(norm_p.size()), SQLITE_STATIC);
                while (sqlite3_step(tstmt) == SQLITE_ROW) {
                    int64_t s0 = sqlite3_column_int64(tstmt, 0);
                    int64_t e0 = sqlite3_column_int64(tstmt, 1);
                    int64_t bo0 = sqlite3_column_int64(tstmt, 2);
                    const unsigned char* sg = sqlite3_column_text(tstmt, 3);
                    std::string_view sig0 = sg ? reinterpret_cast<const char*>(sg) : "";
                    if (sig0 != sig) {
                        any_stale_sig = true;
                    } else if (bo0 == req_bo) {
                        same_bo_ranges.emplace_back(s0, e0);
                    }
                }
                sqlite3_finalize(tstmt);
            } else {
                if (tstmt) sqlite3_finalize(tstmt);
                sqlite3_close(db);
                return "DELEGATE_PY:text_reads_query_fail";
            }

            if (any_stale_sig) {
                rf_track.delete_stale = true;
            } else if (!same_bo_ranges.empty() &&
                       fsize >= static_cast<uint64_t>(std::max<int64_t>(0, cfg.text_reread_min_bytes))) {
                double ov_ratio = ComputeIntervalOverlapRatio(req_s, eff_e, same_bo_ranges);
                if (ov_ratio >= cfg.text_reread_overlap_ratio) {
                    sqlite3_close(db);
                    return "DELEGATE_PY:read_file_overlap_hit";
                }
            }

            rf_track.should_record = true;
            rf_track.norm_path = std::move(norm_p);
            rf_track.req_s = req_s;
            rf_track.eff_e = eff_e;
            rf_track.req_bo = req_bo;
            rf_track.sig = std::move(sig);
        }
    }

    // Canonical Key-Sorted UTF-8 JSON SHA-256 Loop-Breaker (run_command strips toolSummary!)
    std::string canon_args;
    canon_args.reserve(256);
    std::string_view skip_key = is_run_command ? std::string_view("toolSummary") : std::string_view{};
    if (!SerializeCanonicalJsonNoFloat(*args_v, canon_args, skip_key)) {
        sqlite3_close(db);
        return "DELEGATE_PY:float_arg_hash";
    }
    std::string hash_input = tool_name + ":" + canon_args;
    std::string call_hash = Sha256Hex16(hash_input);
    if (call_hash.empty()) {
        sqlite3_close(db);
        return "DELEGATE_PY:hash_fail";
    }

    // Single atomic BEGIN IMMEDIATE tx for tool_history SELECT + loop check + INSERT + amortized prune + text_reads!
    int beg_rc = SQLITE_OK;
    if (!BeginImmediateWithRetry(db, 12, &beg_rc)) {
        sqlite3_close(db);
        if (IsSqliteCorruptRc(beg_rc)) QuarantineCorruptDbTriplet(state_db_utf8);
        return "DELEGATE_PY:db_begin_fail";
    }

    bool tx_ok = true;
    std::vector<std::string> hist;
    hist.reserve(6);
    if (cfg.max_consecutive_identical_tool_calls > 0) {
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
            tx_ok = false;
        }
    }

    if (!tx_ok) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return "DELEGATE_PY:hist_query_fail";
    }

    if (cfg.max_consecutive_identical_tool_calls > 0) {
        int64_t c_same = 1;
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
        if (c_same > cfg.max_consecutive_identical_tool_calls || alt) {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
            sqlite3_close(db);
            return alt ? "DELEGATE_PY:loop_alternating" : "DELEGATE_PY:loop_consecutive";
        }
    }

    const int64_t now_sec = GetUnixTimeSec();
    if (tx_ok && need_insert_conv_row) {
        sqlite3_stmt* ci = nullptr;
        if (sqlite3_prepare_v2(
                db,
                "INSERT OR IGNORE INTO conv_state(cid, jail_line0_checked, updated_at) VALUES(?, ?, ?)",
                -1, &ci, nullptr) == SQLITE_OK && ci) {
            sqlite3_bind_text(ci, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_int64(ci, 2, mark_jail_line0_checked ? 1 : 0);
            sqlite3_bind_int64(ci, 3, now_sec);
            if (sqlite3_step(ci) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(ci);
        } else {
            if (ci) sqlite3_finalize(ci);
            tx_ok = false;
        }
    }
    if (cfg.max_consecutive_identical_tool_calls > 0) {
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
        if (tx_ok && ((sqlite3_last_insert_rowid(db) & 7LL) == 0)) {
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
    }

    if (tx_ok && rf_track.delete_stale) {
        sqlite3_stmt* ds = nullptr;
        if (sqlite3_prepare_v2(db, "DELETE FROM text_reads WHERE cid = ? AND norm_path = ?", -1, &ds, nullptr) == SQLITE_OK && ds) {
            sqlite3_bind_text(ds, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_text(ds, 2, rf_track.norm_path.c_str(), static_cast<int>(rf_track.norm_path.size()), SQLITE_STATIC);
            if (sqlite3_step(ds) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(ds);
        } else {
            if (ds) sqlite3_finalize(ds);
            tx_ok = false;
        }
    }

    if (tx_ok && rf_track.should_record) {
        sqlite3_stmt* rstmt = nullptr;
        const char* sql_tr =
            "INSERT OR REPLACE INTO text_reads(cid, norm_path, start_line, end_line, byte_offset, sig, updated_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?)";
        if (sqlite3_prepare_v2(db, sql_tr, -1, &rstmt, nullptr) == SQLITE_OK && rstmt) {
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

    if (tx_ok && (rf_track.update_batch_counter || mark_jail_line0_checked)) {
        sqlite3_stmt* ustmt = nullptr;
        if (rf_track.update_batch_counter) {
            const char* usql = mark_jail_line0_checked
                ? "UPDATE conv_state SET full_code_reads_epoch = ?, full_code_reads_bytes = ?, "
                  "full_code_reads_cp = ?, jail_line0_checked = 1, updated_at = ? WHERE cid = ?"
                : "UPDATE conv_state SET full_code_reads_epoch = ?, full_code_reads_bytes = ?, "
                  "full_code_reads_cp = ?, updated_at = ? WHERE cid = ?";
            if (sqlite3_prepare_v2(db, usql, -1, &ustmt, nullptr) == SQLITE_OK && ustmt) {
                sqlite3_bind_int64(ustmt, 1, rf_track.new_batch_cnt);
                sqlite3_bind_int64(ustmt, 2, rf_track.new_batch_bytes);
                sqlite3_bind_int64(ustmt, 3, rf_track.new_batch_cp);
                sqlite3_bind_int64(ustmt, 4, now_sec);
                sqlite3_bind_text(ustmt, 5, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                if (sqlite3_step(ustmt) != SQLITE_DONE) tx_ok = false;
                sqlite3_finalize(ustmt);
            } else {
                if (ustmt) sqlite3_finalize(ustmt);
                tx_ok = false;
            }
        } else {
            if (sqlite3_prepare_v2(db, "UPDATE conv_state SET jail_line0_checked = 1 WHERE cid = ?", -1, &ustmt, nullptr) == SQLITE_OK && ustmt) {
                sqlite3_bind_text(ustmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                if (sqlite3_step(ustmt) != SQLITE_DONE) tx_ok = false;
                sqlite3_finalize(ustmt);
            } else {
                if (ustmt) sqlite3_finalize(ustmt);
                tx_ok = false;
            }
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
// Feature (b): Single-Open Conditional-Write Adaptive PreInvocation Engine
// ============================================================================

struct PreInvResult {
    bool handled = false;
    std::string out_json;
};

bool IsProgressDeliveryTool(const TurnToolCallInfo& tc) {
    if (tc.name == "edit_file" || tc.name == "write_file" ||
        tc.name == "send_message" || tc.name == "post_message" ||
        tc.name == "finish" || tc.name == "ask_question") {
        return true;
    }
    if (tc.name == "mcp_ace_exec" && tc.action_or_mode == "patch_verify") return true;
    if (tc.name == "mcp_ace_vm" && tc.action_or_mode == "patch") return true;
    if (tc.name == "mcp_ace_memory" &&
        (tc.action_or_mode == "pack_handoff" || tc.action_or_mode == "save" || tc.action_or_mode == "write")) {
        return true;
    }
    return false;
}

bool IsExploratoryTool(const TurnToolCallInfo& tc) {
    return tc.name == "read_file" || tc.name == "run_command" || tc.name == "search_web" ||
           tc.name == "mcp_ace_read" || tc.name == "mcp_ace_grep" || tc.name == "mcp_ace_graph" ||
           tc.name == "mcp_ace_media" || tc.name == "mcp_ace_exec" || tc.name == "mcp_ace_vm" ||
           tc.name == "grep_search" || tc.name == "find_by_name" || tc.name == "list_dir" ||
           tc.name == "view_file";
}

PreInvResult TryPreInvocationFastPassV9(
    const std::string& stdin_buf,
    bool stdin_truncated,
    const std::string& state_db_utf8,
    const FastConfig& cfg
) {
    PreInvResult res{false, "{}"};
    if (stdin_truncated || cfg.parse_error || !IsValidUtf8(stdin_buf)) return res;
    if (cfg.root_guard_enabled || cfg.has_test_overrides || cfg.has_skip_cids) return res;

    std::string cid, tp_hint, last_user_input;
    ScanJsonString(stdin_buf, "conversationId", cid);
    ScanJsonString(stdin_buf, "transcriptPath", tp_hint);
    ScanJsonString(stdin_buf, "lastUserInput", last_user_input);
    if (cid.empty()) {
        res.handled = true;
        return res;
    }

    // 1. Single open of state.db (reused on active_turn; zero write lock & zero PRAGMA on steady turns!)
    ConvStateRow row;
    PendingDiagPeek diag_peek;
    SqliteCloser db_conn;
    const bool has_state = QueryPreInvStateSingleOpen(state_db_utf8, cid, row, diag_peek, db_conn, 45);

    // Resolve transcript path once; if no transcript exists on disk and no explicit hint was supplied,
    // handle purely in C++20 (consume pending_edit_diags if any, else return {} with 0 Python spawns!)
    bool hint_supplied = false;
    bool tp_found = false;
    std::wstring tp = ResolveTranscriptPath(cid, tp_hint, true, hint_supplied, tp_found);

    if (!tp_found || tp.empty()) {
        if (!hint_supplied && !HasBranchJailTag(last_user_input)) {
            if (!has_state || (!diag_peek.has_ready && !diag_peek.has_stale_pending)) {
                res.handled = true;
                res.out_json = "{}";
                return res;
            }
            // Consume ready/stale pending_edit_diags natively reusing open db_conn
            sqlite3* db = db_conn.db;
            if (db) {
                sqlite3_exec(db, "PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
                if (BeginImmediateWithRetry(db, 12)) {
                    std::string edit_diag_msg = ConsumePendingEditDiags(db, cid);
                    if (sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
                        res.handled = true;
                        res.out_json = edit_diag_msg.empty()
                            ? "{}"
                            : ("{\"injectSteps\":[{\"ephemeralMessage\":" + JsonQuoteString(edit_diag_msg) + "}]}");
                        return res;
                    }
                    sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
                }
            }
        }
        return res;
    }

    if (!has_state) return res;
    if (row.cr_streak > 0) return res;
    if (row.has_branch_jail == 0 && HasBranchJailTag(last_user_input)) return res;
    if (row.read_batch_pending != 0) return res;
    if (row.is_workflow_child == -1) return res;

    // 2. Single handle progressive reverse tail scan (64 KiB -> 256 KiB -> 1 MiB) on transcript_full.jsonl
    HANDLE h = CreateFileW(tp.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return res;
    LARGE_INTEGER fsz_li{};
    if (!GetFileSizeEx(h, &fsz_li) || fsz_li.QuadPart <= 0) {
        CloseHandle(h);
        return res;
    }
    const uint64_t total_bytes = static_cast<uint64_t>(fsz_li.QuadPart);

    bool is_root = false;
    bool mark_jail_line0_checked = false;
    if (row.jail_line0_checked != 0 && row.is_workflow_child == 1) {
        // Already confirmed workflow child & line-0 jail checked -> skip head ReadFile syscall!
        is_root = false;
    } else {
        std::string head;
        const size_t head_want = (row.has_branch_jail == 0 && row.jail_line0_checked == 0) ? 65536 : 512;
        DWORD hlen = static_cast<DWORD>(std::min<uint64_t>(total_bytes, head_want));
        head.resize(hlen);
        DWORD nr = 0;
        if (!ReadFile(h, head.data(), hlen, &nr, nullptr)) {
            CloseHandle(h);
            return res;
        }
        head.resize(nr);
        if (head_want == 512 && head.find('\n') == std::string::npos && total_bytes > 512) {
            LARGE_INTEGER z{};
            SetFilePointerEx(h, z, nullptr, FILE_BEGIN);
            DWORD hlen2 = static_cast<DWORD>(std::min<uint64_t>(total_bytes, 4096ULL));
            head.resize(hlen2);
            if (ReadFile(h, head.data(), hlen2, &nr, nullptr)) head.resize(nr);
        }
        if (row.has_branch_jail == 0 && row.jail_line0_checked == 0 && HasBranchJailTag(head)) {
            CloseHandle(h);
            return res;
        }
        bool line0_is_root = false;
        std::string line0_type;
        bool has_complete_line0 = ParseCompleteLine0(head, line0_is_root, line0_type);
        is_root = has_complete_line0 ? line0_is_root : IsRootFromLine0(head);
        mark_jail_line0_checked = (row.has_branch_jail == 0 && row.jail_line0_checked == 0 && has_complete_line0);
    }

    static const size_t kTailSizes[] = { 65536, 262144, 1048576 };
    std::string tail;
    bool tail_truncated = false;
    struct LineRef { size_t off = 0; size_t len = 0; };
    std::vector<LineRef> line_refs;
    line_refs.reserve(128);

    bool found_pr = false;
    int64_t pr_in = 0, pr_cr = 0, pr_out = 0, pr_step = -1;
    int64_t last_cp = -1;
    size_t pr_line_idx = 0;

    for (size_t k = 0; k < 3; ++k) {
        size_t want = kTailSizes[k];
        if (k > 0 && total_bytes <= kTailSizes[k - 1]) break;
        if (!ReadFileTailFromHandle(h, total_bytes, tail, tail_truncated, want)) {
            CloseHandle(h);
            return res;
        }
        std::string_view tv(tail);
        size_t base_off = 0;
        if (tail_truncated) {
            size_t first_nl = tv.find('\n');
            if (first_nl != std::string_view::npos) {
                base_off = first_nl + 1;
            }
        }
        line_refs.clear();
        size_t pos = base_off;
        while (pos < tail.size()) {
            size_t nl = tail.find('\n', pos);
            size_t end_p = (nl == std::string::npos) ? tail.size() : nl;
            size_t ln_len = end_p - pos;
            if (ln_len > 0 && tail[pos + ln_len - 1] == '\r') --ln_len;
            if (ln_len > 0 && tail[pos] == '{') {
                line_refs.push_back(LineRef{pos, ln_len});
            }
            if (nl == std::string::npos) break;
            pos = nl + 1;
        }

        found_pr = false;
        last_cp = -1;
        for (size_t idx = line_refs.size(); idx > 0; --idx) {
            std::string_view line(tail.data() + line_refs[idx - 1].off, line_refs[idx - 1].len);
            std::string stype;
            if (!ScanJsonString(line, "type", stype)) continue;
            if (stype == "CHECKPOINT" && last_cp < 0) {
                int64_t sidx = -1;
                if (ScanJsonInt64(line, "step_index", sidx) || ScanJsonInt64(line, "step", sidx)) last_cp = sidx;
            } else if (stype == "PLANNER_RESPONSE" && !found_pr) {
                size_t tok_pos = 0;
                if (FindTopLevelField(line, "input_tokens", tok_pos)) {
                    ScanJsonInt64(line, "input_tokens", pr_in);
                    ScanJsonInt64(line, "cache_read_tokens", pr_cr);
                    ScanJsonInt64(line, "output_tokens", pr_out);
                    if (!ScanJsonInt64(line, "step_index", pr_step)) ScanJsonInt64(line, "step", pr_step);
                    pr_line_idx = idx - 1;
                    found_pr = true;
                } else if (FindTopLevelField(line, "promptTokens", tok_pos)) {
                    pr_in = 0;
                    ScanJsonInt64(line, "promptTokens", pr_cr);
                    ScanJsonInt64(line, "outputTokens", pr_out);
                    if (!ScanJsonInt64(line, "step_index", pr_step)) ScanJsonInt64(line, "step", pr_step);
                    pr_line_idx = idx - 1;
                    found_pr = true;
                }
            }
            if (found_pr && last_cp >= 0) break;
        }
        if (found_pr) break;
    }
    CloseHandle(h);

    if (!found_pr) return res;

    const int64_t pt = pr_in + pr_cr;
    if (pr_cr == 0 && pt >= 30000) return res;

    if (last_cp > row.seen_cp) return res;
    if (last_cp >= 0 && pr_step > last_cp && (pr_step - last_cp) <= 3) return res;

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

    // 3. Extract tool calls from latest PR + zero-alloc pending_tool_bytes & tool-bloat attribution
    std::string_view pr_line(tail.data() + line_refs[pr_line_idx].off, line_refs[pr_line_idx].len);
    std::vector<TurnToolCallInfo> pr_tcs = ExtractPlannerToolCalls(pr_line);

    int64_t pending_tool_bytes = 0;
    int64_t largest_tool_bytes = 0;
    std::string largest_tool_name;
    size_t post_tool_idx = 0;
    for (size_t idx = pr_line_idx + 1; idx < line_refs.size(); ++idx) {
        std::string_view line(tail.data() + line_refs[idx].off, line_refs[idx].len);
        int64_t sidx = -1;
        if ((!ScanJsonInt64(line, "step_index", sidx) && !ScanJsonInt64(line, "step", sidx)) || sidx <= pr_step) continue;
        std::string stype;
        if (!ScanJsonString(line, "type", stype)) continue;
        if (stype == "PLANNER_RESPONSE" || stype == "CHECKPOINT" || stype == "EPHEMERAL_MESSAGE" ||
            stype == "SYSTEM_MESSAGE" || stype == "USER_INPUT") {
            continue;
        }
        int64_t item_bytes = 0;
        size_t cpos = 0;
        if (FindTopLevelField(line, "content", cpos) && cpos < line.size() && line[cpos] == '"') {
            if (!ScanJsonStringUtf8Len(line, cpos, item_bytes)) {
                item_bytes = static_cast<int64_t>(line.size());
            }
        } else {
            item_bytes = static_cast<int64_t>(line.size());
        }
        pending_tool_bytes += item_bytes;

        std::string tnm;
        if (!ScanJsonString(line, "tool_name", tnm) || tnm.empty()) {
            if (!ScanJsonString(line, "name", tnm) || tnm.empty()) {
                if (post_tool_idx < pr_tcs.size()) {
                    tnm = pr_tcs[post_tool_idx].name;
                } else {
                    tnm = stype;
                }
            }
        }
        ++post_tool_idx;
        if (item_bytes > largest_tool_bytes) {
            largest_tool_bytes = item_bytes;
            largest_tool_name = std::move(tnm);
        }
    }

    const int64_t effective_cp = std::max(last_cp, row.seen_cp);

    // 4. Root Purgatory Radar check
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
                return res;
            }
            update_purgatory = true;
            new_purg_streak = next_streak;
            new_purg_gen = pr_step;
        }
    }

    // 5. Adaptive EWMA Predictive Pre-Cliff + PreInvocation exploratory_streak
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
    double c_bpt = std::clamp(row.bpt_ema > 0.1 ? row.bpt_ema : 3.1, 2.4, 4.2);
    int64_t c_prev_pending = row.prev_pending_bytes;
    int64_t c_exp_streak = row.exploratory_streak;
    bool in_compaction_window = (effective_cp >= 0 && pr_step <= effective_cp);
    bool is_new_pr_step = !(pr_step >= 0 && pr_step == c_last_pr_step);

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
            c_prev_pending = 0;
            c_exp_streak = 0;
            cliff_state_dirty = true;
        }

        if (in_compaction_window) {
            if (c_last_pr_step != -1 || c_last_pt != 0 || c_d1 != 0.0 || c_d2 != 0.0 ||
                c_d3 != 0.0 || c_lvl != 0 || c_cp != effective_cp || c_prev_pending != 0 || c_exp_streak != 0) {
                c_last_pr_step = -1;
                c_last_pt = 0;
                c_d1 = c_d2 = c_d3 = 0.0;
                c_lvl = 0;
                c_cp = effective_cp;
                c_prev_pending = 0;
                c_exp_streak = 0;
                cliff_state_dirty = true;
            }
        } else {
            if (is_new_pr_step) {
                if (c_last_pt > 0 && pt > c_last_pt) {
                    int64_t actual_delta = pt - c_last_pt;
                    if (c_prev_pending >= 8192 && actual_delta > 0) {
                        double sample_bpt = std::clamp(
                            static_cast<double>(c_prev_pending) / static_cast<double>(actual_delta), 2.4, 4.2
                        );
                        c_bpt = std::clamp(0.35 * sample_bpt + 0.65 * c_bpt, 2.4, 4.2);
                    }
                    c_d1 = c_d2;
                    c_d2 = c_d3;
                    c_d3 = static_cast<double>(actual_delta);
                }

                bool any_progress = false;
                bool any_explore = false;
                for (const auto& tc : pr_tcs) {
                    if (IsProgressDeliveryTool(tc)) any_progress = true;
                    else if (IsExploratoryTool(tc)) any_explore = true;
                }
                if (any_progress) c_exp_streak = 0;
                else if (any_explore) c_exp_streak += 1;

                effective_pt = static_cast<int64_t>(std::llround(
                    static_cast<double>(pt) + static_cast<double>(pr_out) + (static_cast<double>(pending_tool_bytes) / c_bpt)
                ));
                c_last_pt = pt;
                if (pr_step >= 0) c_last_pr_step = pr_step;
                c_prev_pending = pending_tool_bytes;
                cliff_state_dirty = true;

                double cur_delta = std::max(0.0, static_cast<double>(effective_pt - pt));
                double prev_sum = 0.0;
                int prev_cnt = 0;
                if (c_d1 > 0.0) { prev_sum += c_d1; ++prev_cnt; }
                if (c_d2 > 0.0) { prev_sum += c_d2; ++prev_cnt; }
                if (c_d3 > 0.0) { prev_sum += c_d3; ++prev_cnt; }
                int64_t velocity = 0;
                if (prev_cnt > 0 || cur_delta > 0.0) {
                    double prev_mean = (prev_cnt > 0) ? (prev_sum / static_cast<double>(prev_cnt)) : cur_delta;
                    double ewma_vel = 0.6 * cur_delta + 0.4 * prev_mean;
                    double prev_d = (c_d3 > 0.0) ? c_d3 : prev_mean;
                    double accel = std::max(0.0, cur_delta - prev_d) * 0.5;
                    velocity = static_cast<int64_t>(std::llround(std::max(ewma_vel + accel, cur_delta)));
                }
                projected_next = effective_pt + velocity + 15000;

                const int64_t direct_floor = (cfg.precliff_175k_tokens > 0) ? cfg.precliff_175k_tokens : 175000;
                if (c_lvl < 2 && effective_pt >= 188000) {
                    c_lvl = 2;
                    cliff_alert = true;
                    cliff_level_emitted = 2;
                } else if (c_lvl == 0 && (effective_pt >= direct_floor ||
                           (effective_pt >= 145000 && projected_next >= 195000 && velocity >= 18000))) {
                    c_lvl = 1;
                    cliff_alert = true;
                    cliff_level_emitted = 1;
                }
            } else {
                effective_pt = static_cast<int64_t>(std::llround(
                    static_cast<double>(pt) + static_cast<double>(pr_out) + (static_cast<double>(pending_tool_bytes) / c_bpt)
                ));
            }
        }
    }

    const bool maybe_exp_streak_adv =
        (!in_compaction_window && is_subagent && is_new_pr_step &&
         cfg.exploratory_streak_advisory_turns > 0 &&
         c_exp_streak >= cfg.exploratory_streak_advisory_turns &&
         effective_pt >= cfg.exploratory_streak_min_tokens);

    const bool maybe_bloat_adv =
        (!in_compaction_window && !cliff_alert && is_new_pr_step &&
         cfg.tool_bloat_warn_bytes > 0 &&
         largest_tool_bytes >= cfg.tool_bloat_warn_bytes &&
         (largest_tool_name == "read_file" || largest_tool_name == "run_command"));

    // ZERO-WRITE FAST EXIT on steady turns (single RO open total -> <= 10 ms!)
    if (!cliff_state_dirty && !update_purgatory && !diag_peek.has_ready &&
        !diag_peek.has_stale_pending && !mark_jail_line0_checked &&
        !maybe_exp_streak_adv && !maybe_bloat_adv) {
        res.handled = true;
        res.out_json = "{}";
        return res;
    }

    // 6. Conditional RW commit + pending_edit_diags consumption in ONE BEGIN IMMEDIATE tx (reusing open db_conn!)
    std::string edit_diag_msg;
    bool emit_exp_streak_msg = false;
    bool emit_bloat_msg = false;

    sqlite3* db = db_conn.db;
    if (!db) return res;
    sqlite3_exec(db, "PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);

    if (!BeginImmediateWithRetry(db, 12)) {
        return res;
    }

    bool tx_ok = true;
    const int64_t now_sec = GetUnixTimeSec();
    if (cliff_state_dirty || mark_jail_line0_checked) {
        sqlite3_stmt* cstmt = nullptr;
        const char* csql =
            "UPDATE conv_state SET last_pr_step = ?, last_pt = ?, delta_1 = ?, delta_2 = ?, delta_3 = ?, "
            "cliff_alert_level = ?, cliff_alert_cp = ?, bpt_ema = ?, prev_pending_bytes = ?, "
            "exploratory_streak = ?, jail_line0_checked = MAX(jail_line0_checked, ?), updated_at = ? WHERE cid = ?";
        if (sqlite3_prepare_v2(db, csql, -1, &cstmt, nullptr) == SQLITE_OK && cstmt) {
            sqlite3_bind_int64(cstmt, 1, c_last_pr_step);
            sqlite3_bind_int64(cstmt, 2, c_last_pt);
            sqlite3_bind_double(cstmt, 3, c_d1);
            sqlite3_bind_double(cstmt, 4, c_d2);
            sqlite3_bind_double(cstmt, 5, c_d3);
            sqlite3_bind_int64(cstmt, 6, c_lvl);
            sqlite3_bind_int64(cstmt, 7, c_cp);
            sqlite3_bind_double(cstmt, 8, c_bpt);
            sqlite3_bind_int64(cstmt, 9, c_prev_pending);
            sqlite3_bind_int64(cstmt, 10, c_exp_streak);
            sqlite3_bind_int64(cstmt, 11, mark_jail_line0_checked ? 1 : 0);
            sqlite3_bind_int64(cstmt, 12, now_sec);
            sqlite3_bind_text(cstmt, 13, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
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
    if (tx_ok && maybe_exp_streak_adv) {
        std::string wkey = "exp_streak:" + std::to_string(effective_cp);
        if (!CheckAndMarkWarnedTx(db, cid, wkey, now_sec)) {
            emit_exp_streak_msg = true;
        }
    }
    if (tx_ok && maybe_bloat_adv) {
        std::string wkey = "tool_bloat:" + std::to_string(effective_cp);
        if (!CheckAndMarkWarnedTx(db, cid, wkey, now_sec)) {
            emit_bloat_msg = true;
        }
    }
    if (tx_ok && (diag_peek.has_ready || diag_peek.has_stale_pending)) {
        edit_diag_msg = ConsumePendingEditDiags(db, cid);
    }

    if (!tx_ok || sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        return res;
    }
    db_conn.Reset(nullptr);

    std::vector<std::string> steps;
    if (!edit_diag_msg.empty()) {
        steps.push_back("{\"ephemeralMessage\":" + JsonQuoteString(edit_diag_msg) + "}");
    }

    auto build_bloat_suffix = [&]() -> std::string {
        if (largest_tool_bytes < 16384 || largest_tool_name.empty()) return {};
        int64_t kb = std::max<int64_t>(1, (largest_tool_bytes + 512) / 1024);
        int64_t est_k = std::max<int64_t>(1, static_cast<int64_t>(std::llround(
            static_cast<double>(largest_tool_bytes) / (c_bpt * 1000.0)
        )));
        return " Turn inflow: " + largest_tool_name + " (+" + std::to_string(kb) + " KB / ~" +
               std::to_string(est_k) + "k tok) — prefer mcp_ace_read(mode='contract'|'symbol') or targeted StartLine/EndLine.";
    };

    if (cliff_alert) {
        std::string eff_s = FormatThousands(effective_pt);
        std::string proj_s = FormatThousands(projected_next);
        std::string tier_desc = (effective_pt < 200000)
            ? ("approaching 200k 2x tier (~" + FormatThousands(200000 - effective_pt) + " tok headroom)")
            : ("crossed 200k 2x tier (+" + FormatThousands(effective_pt - 200000) + " tok over cliff)");
        std::string bloat_note = build_bloat_suffix();
        if (!is_subagent) {
            std::string msg = (cliff_level_emitted == 1)
                ? ("[ACE Predictive Pre-Cliff Advisory L1]: Effective context ~" + eff_s +
                   " tok (projected next ~" + proj_s + " tok, " + tier_desc +
                   "). Full 512k remains 100% unlocked — NEVER rush, compress reasoning, or skip verification. "
                   "At your next natural completed milestone, consider mcp_ace_memory(action='pack_handoff') (PCSC v2.1) + /compact to reset back to 1x (~20k) with zero amnesia." + bloat_note)
                : ("[ACE Predictive Pre-Cliff Advisory L2]: Effective context ~" + eff_s +
                   " tok (projected next ~" + proj_s + " tok, " + tier_desc +
                   "). Full 512k remains unlocked; wrap current milestone cleanly or call mcp_ace_memory(action='pack_handoff') (PCSC v2.1) + /compact when ready." + bloat_note);
            steps.push_back("{\"ephemeralMessage\":" + JsonQuoteString(msg) + "}");
        } else {
            std::string msg =
                "[QuotaGuard Predictive Telemetry L" + std::to_string(cliff_level_emitted) +
                "]: Effective context ~" + eff_s + " tok (projected next ~" + proj_s + " tok, " + tier_desc +
                "). Prefer batch mcp_ace_read(root=..., items=[...], mode='contract'|'symbol'), "
                "mcp_ace_graph(action='bundle'|'manifest'), and co-batch final write_file + send_message; "
                "NEVER cut short required verification — full 512k remains unlocked." + bloat_note;
            steps.push_back("{\"systemMessage\":{\"systemMessage\":" + JsonQuoteString(msg) + "}}");
        }
    } else if (emit_bloat_msg) {
        int64_t kb = std::max<int64_t>(1, (largest_tool_bytes + 512) / 1024);
        int64_t est_k = std::max<int64_t>(1, static_cast<int64_t>(std::llround(
            static_cast<double>(largest_tool_bytes) / (c_bpt * 1000.0)
        )));
        std::string msg = "[ACE Context Inflow Notice]: Last turn loaded " + largest_tool_name +
                          " (+" + std::to_string(kb) + " KB / ~" + std::to_string(est_k) +
                          "k tok). Prefer mcp_ace_read(mode='contract'|'symbol') or targeted StartLine/EndLine/filters to preserve 1x KV runway.";
        if (!is_subagent) {
            steps.push_back("{\"ephemeralMessage\":" + JsonQuoteString(msg) + "}");
        } else {
            steps.push_back("{\"systemMessage\":{\"systemMessage\":" + JsonQuoteString(msg) + "}}");
        }
    }

    if (emit_exp_streak_msg) {
        std::string msg = "[QuotaGuard Exploratory Streak Advisory]: " + std::to_string(c_exp_streak) +
                          " consecutive read/search turns without edits or delivery (~" + FormatThousands(effective_pt) +
                          " tok). Batch remaining lookups via mcp_ace_vm or begin synthesizing findings; full 512k remains 100% unlocked.";
        steps.push_back("{\"systemMessage\":{\"systemMessage\":" + JsonQuoteString(msg) + "}}");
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
// Feature (c): Lazy-DDL PostToolUse(edit_file|write_file) + In-Process .json
// ============================================================================

struct PostToolResult {
    std::string status;
    std::string norm_path;
    int64_t mutated_at_ns = 0;
};

PostToolResult HandlePostToolPiggyback(
    const std::string& stdin_buf,
    RuntimePaths& rp,
    bool force_custom_async
) {
    PostToolResult out{"SKIP", "", 0};
    if (!IsValidUtf8(stdin_buf)) {
        out.status = "SKIP_UTF8";
        return out;
    }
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

    bool is_append = false;
    if (tool_name == "write_file") {
        if (const JsonValue* apv = args_v->Find("Append")) {
            if ((apv->type == JsonValue::Type::Bool && apv->bool_val) ||
                (apv->type == JsonValue::Type::String && (apv->str_val == "true" || apv->str_val == "TRUE"))) {
                is_append = true;
            }
        }
    }
    const bool is_scratch = (norm_path.find("\\scratch\\") != std::string::npos ||
                             norm_path.find("\\.system_generated\\") != std::string::npos);

    std::wstring fpath_w = Utf8ToWide(fpath);
    uint64_t fsize = 0;
    bool file_readable_small = false;
    if (!fpath_w.empty()) {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(fpath_w.c_str(), GetFileExInfoStandard, &fad) &&
            !(fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
            file_readable_small = (fsize <= 1048576ULL);
        }
    }

    const std::string ext = LowerExt(fpath);
    const bool is_edit_or_write = (tool_name.empty() || tool_name == "edit_file" || tool_name == "write_file");
    const bool eligible_diag = !cid.empty() && !rp.state_db_utf8.empty() &&
                               !is_append && !is_scratch &&
                               ((force_custom_async && !rp.async_script_utf8.empty()) ||
                                (file_readable_small && is_edit_or_write && IsAsyncSyntaxCheckExt(ext)));

    // In-process C++20 .json syntax validation (<=512 KiB) -> ZERO Python spawns!
    bool handled_json_inline = false;
    std::string inline_status = "pending";
    std::string inline_diag;
    if (eligible_diag && ext == ".json" && file_readable_small && fsize <= 524288ULL) {
        std::string raw_json;
        if (ReadWholeFileBounded(fpath_w, raw_json, 524288ULL)) {
            int el = 1, ec = 1;
            std::string em;
            JsonSyntaxValidator jsv(raw_json);
            if (jsv.Validate(el, ec, em)) {
                inline_status = "clean";
                inline_diag.clear();
            } else {
                inline_status = "error";
                inline_diag = "JSONSyntaxError L" + std::to_string(el) + ":" + std::to_string(ec) + ": " + em;
                if (inline_diag.size() > 1200) inline_diag.resize(1200);
            }
            handled_json_inline = true;
        }
    }

    int64_t persisted_ns = GetUnixTimeNs();
    out.norm_path = norm_path;

    auto write_ace_mutation = [&](int64_t in_ns, bool use_exact_ns, int64_t& out_ns) {
        out_ns = in_ns;
        if (rp.ace_db_utf8.empty()) return;
        std::wstring ace_db_w = Utf8ToWide(rp.ace_db_utf8);
        bool existed = FileExistsW(ace_db_w);
        if (!existed) {
            std::wstring ace_parent = GetParentDirW(ace_db_w);
            if (!ace_parent.empty()) CreateDirectoryW(ace_parent.c_str(), nullptr);
        }

        const char* ddl_fm =
            "CREATE TABLE IF NOT EXISTS file_mutations ("
            "  norm_path TEXT PRIMARY KEY,"
            "  mutated_at_ns INTEGER NOT NULL,"
            "  cid TEXT NOT NULL DEFAULT ''"
            ");";

        sqlite3* adb = nullptr;
        if (sqlite3_open_v2(rp.ace_db_utf8.c_str(), &adb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK && adb) {
            ConfigureBusyHandler(adb);
            ConfigureBoundedWalNoCkpt(adb, rp.ace_db_utf8, 262144ULL);
            if (!existed) {
                sqlite3_exec(adb, "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
                sqlite3_exec(adb, ddl_fm, nullptr, nullptr, nullptr);
            } else {
                sqlite3_exec(adb, "PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
            }

            const char* fm_sql = !use_exact_ns
                ? "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) "
                  "VALUES(?1, MAX(?2, COALESCE((SELECT MAX(mutated_at_ns) FROM file_mutations), 0) + 1), ?3) "
                  "ON CONFLICT(norm_path) DO UPDATE SET "
                  "mutated_at_ns = MAX(excluded.mutated_at_ns, file_mutations.mutated_at_ns + 1), "
                  "cid = excluded.cid"
                : "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) VALUES(?1, ?2, ?3) "
                  "ON CONFLICT(norm_path) DO UPDATE SET "
                  "mutated_at_ns = MAX(excluded.mutated_at_ns, file_mutations.mutated_at_ns), "
                  "cid = CASE WHEN excluded.mutated_at_ns >= file_mutations.mutated_at_ns THEN excluded.cid ELSE file_mutations.cid END";

            for (int attempt = 0; attempt < 20; ++attempt) {
                int beg_rc = SQLITE_OK;
                if (!BeginImmediateWithRetry(adb, 1, &beg_rc)) {
                    if (beg_rc == SQLITE_BUSY || beg_rc == SQLITE_LOCKED) { JitterSleep(attempt); continue; }
                    break;
                }

                sqlite3_stmt* astmt = nullptr;
                int prc = sqlite3_prepare_v2(adb, fm_sql, -1, &astmt, nullptr);
                if (prc == SQLITE_ERROR) {
                    sqlite3_exec(adb, "ROLLBACK;", nullptr, nullptr, nullptr);
                    sqlite3_exec(adb, ddl_fm, nullptr, nullptr, nullptr);
                    sqlite3_exec(adb, "ALTER TABLE file_mutations ADD COLUMN cid TEXT NOT NULL DEFAULT '';", nullptr, nullptr, nullptr);
                    continue;
                }

                bool ok_atx = false;
                if (prc == SQLITE_OK && astmt) {
                    sqlite3_bind_text(astmt, 1, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(astmt, 2, in_ns);
                    sqlite3_bind_text(astmt, 3, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    ok_atx = (sqlite3_step(astmt) == SQLITE_DONE);
                    sqlite3_finalize(astmt);
                } else if (astmt) {
                    sqlite3_finalize(astmt);
                }

                if (ok_atx && !use_exact_ns && force_custom_async) {
                    sqlite3_stmt* fq = nullptr;
                    if (sqlite3_prepare_v2(adb, "SELECT mutated_at_ns FROM file_mutations WHERE norm_path=?1", -1, &fq, nullptr) == SQLITE_OK && fq) {
                        sqlite3_bind_text(fq, 1, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                        if (sqlite3_step(fq) == SQLITE_ROW) {
                            out_ns = sqlite3_column_int64(fq, 0);
                        }
                        sqlite3_finalize(fq);
                    }
                }
                if (ok_atx && sqlite3_exec(adb, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
                    break;
                }
                sqlite3_exec(adb, "ROLLBACK;", nullptr, nullptr, nullptr);
                JitterSleep(attempt);
            }
            sqlite3_close(adb);
        }
    };

    // Overlap ace_state.db file_mutations write IN PARALLEL with state.db write (+ CreateProcessW for async workers)!
    // Also overlap ResolvePythonExeW when async_exe is not explicitly provided.
    std::wstring pre_resolved_exe_w;
    std::thread py_resolve_thr;
    int64_t ace_ns_out = persisted_ns;
    std::thread bg_ace_thr;
    if (eligible_diag && !rp.ace_db_utf8.empty()) {
        bg_ace_thr = std::thread([&]() {
            write_ace_mutation(persisted_ns, false, ace_ns_out);
        });
    }
    if (eligible_diag && !handled_json_inline && rp.async_exe_utf8.empty()) {
        py_resolve_thr = std::thread([&]() {
            pre_resolved_exe_w = ResolvePythonExeW();
        });
    }

    // 1. Lazy-DDL monotonic write to pending_edit_diags in state.db (always records inline .json 'clean'/'error' too!)
    bool wrote_pending_row = false;
    SqliteCloser pending_db_closer;
    if (eligible_diag) {
        std::wstring state_db_w = Utf8ToWide(rp.state_db_utf8);
        bool existed = FileExistsW(state_db_w);
        if (!existed) {
            std::wstring state_parent = GetParentDirW(state_db_w);
            if (!state_parent.empty()) CreateDirectoryW(state_parent.c_str(), nullptr);
        } else if (IsWalHeaderClearlyCorrupt(rp.state_db_utf8)) {
            QuarantineCorruptDbTriplet(rp.state_db_utf8);
            existed = true;
        }

        const char* ddl_pending =
            "CREATE TABLE IF NOT EXISTS pending_edit_diags ("
            "  cid TEXT NOT NULL,"
            "  norm_path TEXT NOT NULL,"
            "  mutated_at_ns INTEGER NOT NULL,"
            "  status TEXT NOT NULL DEFAULT 'pending',"
            "  diag_text TEXT NOT NULL DEFAULT '',"
            "  updated_at INTEGER NOT NULL DEFAULT 0,"
            "  PRIMARY KEY (cid, norm_path)"
            ");";

        const char* upsert_ret_sql =
            "INSERT OR REPLACE INTO pending_edit_diags(cid, norm_path, mutated_at_ns, status, diag_text) "
            "VALUES(?1, ?2, MAX(?3, COALESCE((SELECT MAX(mutated_at_ns) FROM pending_edit_diags), 0) + 1), ?4, ?5) "
            "RETURNING mutated_at_ns";
        const char* upsert_plain_sql =
            "INSERT OR REPLACE INTO pending_edit_diags(cid, norm_path, mutated_at_ns, status, diag_text) "
            "VALUES(?1, ?2, MAX(?3, COALESCE((SELECT MAX(mutated_at_ns) FROM pending_edit_diags), 0) + 1), ?4, ?5)";

        for (int db_try = 0; db_try < 2; ++db_try) {
            sqlite3* db = nullptr;
            int orc = sqlite3_open_v2(rp.state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
            if (orc != SQLITE_OK || !db) {
                if (db) sqlite3_close(db);
                if (IsSqliteCorruptRc(orc) && db_try == 0 && QuarantineCorruptDbTriplet(rp.state_db_utf8)) continue;
                break;
            }
            ConfigureBusyHandler(db);
            ConfigureBoundedWalNoCkpt(db, rp.state_db_utf8, 262144ULL);
            if (!existed) {
                sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
                sqlite3_exec(db, ddl_pending, nullptr, nullptr, nullptr);
            } else {
                sqlite3_exec(db, "PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
            }

            bool retry_after_corrupt = false;
            bool use_returning = (!handled_json_inline || force_custom_async);
            for (int attempt = 0; attempt < 20; ++attempt) {
                int beg_rc = SQLITE_OK;
                if (!BeginImmediateWithRetry(db, 1, &beg_rc)) {
                    if (IsSqliteCorruptRc(beg_rc)) { retry_after_corrupt = true; break; }
                    if (beg_rc == SQLITE_BUSY || beg_rc == SQLITE_LOCKED) { JitterSleep(attempt); continue; }
                    break;
                }

                sqlite3_stmt* stmt = nullptr;
                int prc = sqlite3_prepare_v2(db, use_returning ? upsert_ret_sql : upsert_plain_sql, -1, &stmt, nullptr);
                if (prc == SQLITE_ERROR) {
                    sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
                    sqlite3_exec(db, ddl_pending, nullptr, nullptr, nullptr);
                    if (use_returning && attempt >= 1) use_returning = false;
                    continue;
                }
                if (IsSqliteCorruptRc(prc)) {
                    if (stmt) sqlite3_finalize(stmt);
                    sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
                    retry_after_corrupt = true;
                    break;
                }

                int64_t fresh_ns = GetUnixTimeNs();
                bool ok_tx = false;
                bool got_returning_ns = false;
                if (prc == SQLITE_OK && stmt) {
                    sqlite3_bind_text(stmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_bind_text(stmt, 2, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(stmt, 3, fresh_ns);
                    sqlite3_bind_text(stmt, 4, inline_status.c_str(), static_cast<int>(inline_status.size()), SQLITE_STATIC);
                    sqlite3_bind_text(stmt, 5, inline_diag.c_str(), static_cast<int>(inline_diag.size()), SQLITE_STATIC);
                    int step_rc = sqlite3_step(stmt);
                    if (use_returning && step_rc == SQLITE_ROW) {
                        persisted_ns = sqlite3_column_int64(stmt, 0);
                        got_returning_ns = true;
                        int done_rc = sqlite3_step(stmt);
                        ok_tx = (done_rc == SQLITE_DONE);
                    } else {
                        ok_tx = (step_rc == SQLITE_DONE);
                    }
                    sqlite3_finalize(stmt);
                } else if (stmt) {
                    sqlite3_finalize(stmt);
                }

                if (ok_tx && !got_returning_ns && (!handled_json_inline || force_custom_async)) {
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
                JitterSleep(attempt);
            }
            if (wrote_pending_row && !handled_json_inline) {
                // Defer sqlite3_close(db) until AFTER CreateProcessW so detached Python starts immediately!
                pending_db_closer.Reset(db);
            } else {
                sqlite3_close(db);
            }
            if (retry_after_corrupt && db_try == 0 && QuarantineCorruptDbTriplet(rp.state_db_utf8)) {
                existed = true;
                continue;
            }
            break;
        }
    }

    if (py_resolve_thr.joinable()) py_resolve_thr.join();

    // 2 & 3. Spawn detached async worker while bg_ace_thr finishes writing ace_state.db!
    if (wrote_pending_row && !handled_json_inline) {
        std::wstring exe_w = !rp.async_exe_utf8.empty()
            ? Utf8ToWide(rp.async_exe_utf8)
            : (!pre_resolved_exe_w.empty() ? pre_resolved_exe_w : EnsurePythonExeW(rp));
        std::wstring script_w = !rp.async_script_utf8.empty() ? Utf8ToWide(rp.async_script_utf8) : rp.guard_py_w;
        const bool is_builtin_worker = rp.async_script_utf8.empty();

        std::string spawn_status = "RECORDED";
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
                spawn_status = "ASYNC_SPAWNED";
            } else {
                spawn_status = "ASYNC_FAIL";
            }
        }
        if (bg_ace_thr.joinable()) bg_ace_thr.join();
        out.mutated_at_ns = persisted_ns;
        out.status = spawn_status;
        return out;
    }

    if (bg_ace_thr.joinable()) {
        bg_ace_thr.join();
    } else {
        write_ace_mutation(persisted_ns, wrote_pending_row, ace_ns_out);
    }
    out.mutated_at_ns = wrote_pending_row ? persisted_ns : ace_ns_out;

    // If .json was checked inline in C++20, NEVER resolve or spawn Python!
    if (handled_json_inline) {
        out.status = (inline_status == "error") ? "JSON_INLINE_ERROR" : "JSON_INLINE_CLEAN";
        return out;
    }

    out.status = "RECORDED";
    return out;
}

// ============================================================================
// PostInvocation Fast-Pass (Progressive Tail-Only, Zero Head Read) & Delegation
// ============================================================================

bool TryPostInvocationFastPass(const std::string& stdin_buf, bool stdin_truncated, const FastConfig& cfg) {
    if (stdin_truncated || cfg.parse_error || !IsValidUtf8(stdin_buf)) return false;
    if (cfg.has_test_overrides) return false;
    if (!cfg.auto_park_child_send_message && !cfg.auto_park_bg_run_command) return true;

    std::string cid, tp_hint;
    ScanJsonString(stdin_buf, "conversationId", cid);
    ScanJsonString(stdin_buf, "transcriptPath", tp_hint);
    if (cid.empty()) return true;

    bool hint_supplied = false, tp_found = false;
    std::wstring tp = ResolveTranscriptPath(cid, tp_hint, false, hint_supplied, tp_found);
    if (!tp_found || tp.empty()) return false;

    HANDLE h = CreateFileW(tp.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        return false;
    }
    const uint64_t total = static_cast<uint64_t>(sz.QuadPart);

    static const size_t kTailSizes[] = { 65536, 262144, 1048576 };
    std::string tail;
    bool trunc = false;
    for (size_t k = 0; k < 3; ++k) {
        if (k > 0 && total <= kTailSizes[k - 1]) break;
        if (!ReadFileTailFromHandle(h, total, tail, trunc, kTailSizes[k])) {
            CloseHandle(h);
            return false;
        }
        size_t end = tail.size();
        while (end > 0) {
            size_t start = tail.rfind('\n', end - 1);
            size_t line_start = (start == std::string::npos) ? 0 : start + 1;
            std::string_view line(tail.data() + line_start, end - line_start);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (!line.empty() && line.front() == '{') {
                std::string stype;
                if (ScanJsonString(line, "type", stype) && stype == "PLANNER_RESPONSE") {
                    CloseHandle(h);
                    bool has_send = (line.find("\"send_message\"") != std::string_view::npos);
                    bool has_cmd  = (line.find("\"run_command\"") != std::string_view::npos);
                    return (!has_send && !has_cmd);
                }
            }
            if (start == std::string::npos) break;
            end = start;
        }
    }
    CloseHandle(h);
    return false;
}

bool DelegateToPython(
    RuntimePaths& rp,
    const std::wstring& mode_w,
    const std::string& stdin_buf,
    bool stream_stdin_remainder = false
) {
    const std::wstring& py_exe = EnsurePythonExeW(rp);
    if (py_exe.empty() || !FileExistsW(rp.runner_py_w)) return false;

    if (rp.custom_state_db && !rp.state_db_utf8.empty()) {
        std::wstring sdb = Utf8ToWide(rp.state_db_utf8);
        SetEnvironmentVariableW(L"QUOTA_GUARD_STATE_DB", sdb.c_str());
    }
    if (rp.custom_config && !rp.config_path_utf8.empty()) {
        std::wstring cfgp = Utf8ToWide(rp.config_path_utf8);
        SetEnvironmentVariableW(L"QUOTA_GUARD_CONFIG", cfgp.c_str());
    }
    if (rp.custom_ace_db && !rp.ace_db_utf8.empty()) {
        std::wstring acedir = GetParentDirW(Utf8ToWide(rp.ace_db_utf8));
        if (!acedir.empty()) SetEnvironmentVariableW(L"ACE_CACHE_DIR", acedir.c_str());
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

    std::wstring cmdline = QuoteWin32ArgW(py_exe) + L" -S -B " +
                           QuoteWin32ArgW(rp.runner_py_w) + L" " +
                           QuoteWin32ArgW(safe_mode);

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        py_exe.c_str(),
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
        std::string py_utf8 = WideToUtf8(EnsurePythonExeW(rp));
        std::string out = "{\"version\":" + JsonQuoteString(kVersionStr) +
                          ",\"exe_dir\":" + JsonQuoteString(WideToUtf8(rp.script_dir_w)) +
                          ",\"python_exe\":" + JsonQuoteString(py_utf8) +
                          ",\"config_path\":" + JsonQuoteString(rp.config_path_utf8) +
                          ",\"state_db\":" + JsonQuoteString(rp.state_db_utf8) +
                          ",\"ace_db\":" + JsonQuoteString(rp.ace_db_utf8) +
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
        if (!IsValidUtf8(stdin_buf)) {
            WriteStdoutRaw("{\"ok\":false,\"decision\":\"delegate\",\"reason\":\"DELEGATE_PY:invalid_utf8\",\"error\":\"invalid_utf8\"}");
            return 0;
        }
        JsonValue root;
        JsonParseError perr = JsonParseError::None;
        StrictJsonParser parser(stdin_buf);
        if (!parser.Parse(root, perr) || root.type != JsonValue::Type::Object) {
            std::string err_lbl = "json_parse_fail";
            if (perr == JsonParseError::DuplicateKey) err_lbl = "duplicate_json_key";
            else if (perr == JsonParseError::InvalidSurrogate) err_lbl = "invalid_surrogate";
            else if (perr == JsonParseError::IntOverflow) err_lbl = "int64_overflow";
            else if (perr == JsonParseError::TooManyKeys) err_lbl = "too_many_keys";
            else if (perr == JsonParseError::DepthExceeded) err_lbl = "depth_exceeded";
            WriteStdoutRaw("{\"ok\":false,\"decision\":\"delegate\",\"reason\":" +
                           JsonQuoteString("DELEGATE_PY:" + err_lbl) +
                           ",\"error\":" + JsonQuoteString(err_lbl) + "}");
            return 0;
        }
        const JsonValue* tn = root.Find("name");
        const JsonValue* av = root.Find("args");
        if (!tn || tn->type != JsonValue::Type::String || !av) {
            WriteStdoutRaw("{\"ok\":false,\"error\":\"missing_fields\"}");
            return 0;
        }
        std::string canon;
        std::string_view skip_key = (tn->str_val == "run_command") ? std::string_view("toolSummary") : std::string_view{};
        if (!SerializeCanonicalJsonNoFloat(*av, canon, skip_key)) {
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
        std::string res = EvaluatePreToolAceFastPass(stdin_buf, stdin_truncated, rp.state_db_utf8, rp.ace_db_utf8, cfg);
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
        PreInvResult pres = TryPreInvocationFastPassV9(stdin_buf, stdin_truncated, rp.state_db_utf8, cfg);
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
        std::string res = EvaluatePreToolAceFastPass(stdin_buf, stdin_truncated, rp.state_db_utf8, rp.ace_db_utf8, cfg);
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
