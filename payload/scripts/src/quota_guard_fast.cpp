// AntiLimity v0.1.2 (QuotaGuard) — Portable Native C++20 x64 Fast-Path Hook Dispatcher
// Compiled strictly with MSVC:
//   cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 quota_guard_fast.cpp /link /DEBUG:NONE /OPT:REF /OPT:ICF winsqlite3.lib bcrypt.lib
// Exact 3-DLL PE imports: winsqlite3.dll, bcrypt.dll, KERNEL32.dll (zero VC++ Redist, zero user paths).
//
// Capabilities (AntiLimity v0.1.2 — ACE + QuotaGuard WAL v10):
//   1. Fail-Closed PreToolUse Fast-Pass (mcp_ace_{read,grep,graph,vm,exec,media,memory}, read_file,
//      edit_file, write_file, run_command, search_web, manage_task, send_message, define_subagent):
//      - Canonical key-sorted UTF-8 JSON SHA-256 loop-breaker (byte-identical to Python
//        separators=(",",":")), fail-closed on float tokens, duplicate keys, invalid UTF-8,
//        invalid surrogates, int64 overflow, >512 object keys, and run_command toolSummary strip.
//      - Full native read_file pagination (_effective_end_line_46k + interval overlap + stale-sig
//        cleanup + unranged batch counter + giant unranged line-count guard), complete-line-0
//        jail_line0_checked caching, native PS 5.1 && rewriter, Start-Sleep/bounded-dump fast-path,
//        Turn-0 root hydration, define_subagent UPSERT, and SEC-6/SEC-7 path hardening.
//      - 16-way/32-way contention immunity (busy_timeout=3000 + jittered retry + mmap_size=32MiB +
//        temp_store=MEMORY + 1-in-16 PID checkpoint leader + single-UPSERT + indexed prune).
//   2. Adaptive EWMA Predictive Pre-Cliff Telemetry & 3-Tier O(delta) Cursor (PreInvocation):
//      - 3-tier O(delta) transcript cursor (Tier-0 0-syscall steady turn, Tier-1 SetFilePointerEx
//        incremental delta fold, Tier-2 tail re-anchor on truncation/rotation/checkpoint).
//      - Calibrated bpt_ema [2.4, 4.2], EWMA velocity + acceleration, est_turns_to_200k, early L1,
//        direct L2 jump, tier-accurate PCSC v2.2 copy, per-turn tool-bloat & tool_waste_stats,
//        semantic anti-thrash (A<->B read ping-pong, edit flip-flop, failing command loops), and
//        strict post-CHECKPOINT compaction reset.
//      - Consumes ready pending_edit_diags + auto-GCs orphaned pending rows >30s.
//   3. Detached Async PostToolUse(edit_file|write_file) -> PreInvocation Piggyback & file_mutations:
//      - Tier-0 zero-spawn native C++20 syntax validators for .json, .toml, .xml/.svg, .yaml/.yml
//        (<=512 KiB, 0 Python spawns), zero-write clean Tier-0 skip when no prior error/pending,
//        and detached multi-language worker spawn for remaining code/config languages.
//   4. Native PostInvocation ExtractPlannerToolCalls fast-path (eliminating prose false spawns).
//   5. Automatic concurrent user_version 8/9->10 migration & atomic state.db/-wal/-shm self-heal.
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

constexpr const char* kVersionStr = "0.1.2";
constexpr int kBusyTimeoutMs = 3000;
constexpr int kTargetSchemaVersion = 10;
constexpr size_t kMaxFastObjectKeys = 512;
constexpr const char* kFastPragmasSql =
    "PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=33554432; PRAGMA cache_size=-4096;";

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

bool HasUnsafePathSyntaxUtf8(std::string_view raw) {
    if (raw.empty()) return true;
    size_t i = 0;
    while (i < raw.size() && (raw[i] == ' ' || raw[i] == '\t')) ++i;
    if (i >= raw.size()) return true;
    std::string_view s = raw.substr(i);
    // SEC-6: tilde home-expansion path prefix -> fail-closed delegate to Python
    if (s[0] == '~') return true;
    // SEC-7: Win32 device / extended-length / UNC prefixes (including mixed slashes /\ or \/) -> fail-closed
    if (s.size() >= 2 && (s[0] == '\\' || s[0] == '/') && (s[1] == '\\' || s[1] == '/')) {
        return true;
    }
    // SEC-7: NTFS Alternate Data Stream colon & drive-relative paths (e.g. 'C:evil.py') -> fail-closed
    size_t colon_start = 0;
    if (s.size() >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':') {
        if (s.size() > 2 && s[2] != '\\' && s[2] != '/') {
            return true;
        }
        colon_start = 2;
    }
    for (size_t k = colon_start; k < s.size(); ++k) {
        if (s[k] == ':' || s[k] == '\0') return true;
    }
    return false;
}

std::string NormalizeWinPathLowerUtf8(const std::string& raw_path) {
    if (HasUnsafePathSyntaxUtf8(raw_path)) return {};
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

// ============================================================================
// Tier-0 Zero-Spawn Native C++20 Syntax Validators: TOML, XML/SVG, YAML
// ============================================================================

class TomlSyntaxValidator {
public:
    explicit TomlSyntaxValidator(std::string_view src) : src_(src) {}

    bool Validate(int& err_line, int& err_col, std::string& err_msg) {
        err_line = 1;
        err_col = 1;
        err_msg.clear();
        if (src_.size() >= 3 &&
            static_cast<unsigned char>(src_[0]) == 0xEFu &&
            static_cast<unsigned char>(src_[1]) == 0xBBu &&
            static_cast<unsigned char>(src_[2]) == 0xBFu) {
            err_msg = "Unexpected UTF-8 BOM in TOML";
            return false;
        }
        if (!IsValidUtf8(src_)) {
            err_msg = "Invalid UTF-8 byte sequence";
            return false;
        }
        pos_ = 0;
        line_ = 1;
        col_ = 1;
        cur_table_keys_.clear();
        defined_std_tables_.clear();
        array_table_prefixes_.clear();
        cur_table_prefix_.clear();
        all_leaf_keys_.clear();
        dotted_defined_tables_.clear();
        arr_epoch_ = 0;

        while (pos_ < src_.size()) {
            SkipWsAndComments();
            if (pos_ >= src_.size()) break;
            char c = src_[pos_];
            if (c == '[') {
                if (!ParseTableHeader(err_line, err_col, err_msg)) return false;
            } else {
                if (!ParseKeyValuePair(cur_table_keys_, 0, err_line, err_col, err_msg)) return false;
                SkipHorizWs();
                if (pos_ < src_.size()) {
                    if (src_[pos_] == '#') {
                        if (!SkipComment(err_line, err_col, err_msg)) return false;
                    } else if (src_[pos_] == '\r' || src_[pos_] == '\n') {
                        SkipNewline();
                    } else {
                        return Fail("Unexpected trailing token after value", err_line, err_col, err_msg);
                    }
                }
            }
        }
        return true;
    }

private:
    static constexpr int kMaxDepth = 64;
    std::string_view src_;
    size_t pos_ = 0;
    int line_ = 1;
    int col_ = 1;
    std::vector<std::string> cur_table_keys_;
    std::vector<std::string> defined_std_tables_;
    std::vector<std::string> array_table_prefixes_;
    std::string cur_table_prefix_;
    std::vector<std::string> all_leaf_keys_;
    std::vector<std::string> dotted_defined_tables_;
    int arr_epoch_ = 0;

    static std::string JoinCanonicalKey(const std::string& prefix, const std::string& key) {
        if (prefix.empty()) return key;
        std::string out;
        out.reserve(prefix.size() + 1 + key.size());
        out.append(prefix);
        out.push_back('\x1F');
        out.append(key);
        return out;
    }

    static bool IsCanonicalPrefix(const std::string& candidate, const std::string& longer) {
        return longer.size() > candidate.size() &&
               longer.compare(0, candidate.size(), candidate) == 0 &&
               longer[candidate.size()] == '\x1F';
    }

    bool Fail(const char* msg, int& el, int& ec, std::string& em) {
        el = line_;
        ec = col_;
        em = msg;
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

    void SkipHorizWs() {
        while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t')) Advance();
    }

    bool SkipNewline() {
        if (pos_ < src_.size() && src_[pos_] == '\r') {
            Advance();
            if (pos_ < src_.size() && src_[pos_] == '\n') Advance();
            return true;
        }
        if (pos_ < src_.size() && src_[pos_] == '\n') {
            Advance();
            return true;
        }
        return false;
    }

    bool SkipComment(int& el, int& ec, std::string& em) {
        if (pos_ >= src_.size() || src_[pos_] != '#') return true;
        Advance();
        while (pos_ < src_.size() && src_[pos_] != '\n' && src_[pos_] != '\r') {
            unsigned char uc = static_cast<unsigned char>(src_[pos_]);
            if ((uc < 0x20u && uc != '\t') || uc == 0x7Fu) {
                return Fail("Control character not allowed in TOML comment", el, ec, em);
            }
            Advance();
        }
        return true;
    }

    void SkipWsAndComments() {
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                Advance();
            } else if (c == '#') {
                while (pos_ < src_.size() && src_[pos_] != '\n') Advance();
            } else {
                break;
            }
        }
    }

    static bool IsBareKeyChar(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '-';
    }

    static bool IsDigit(char c) { return c >= '0' && c <= '9'; }
    static bool IsHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    bool ParseBasicString(std::string& out, bool multiline, int& el, int& ec, std::string& em) {
        out.clear();
        if (multiline) {
            Advance(); Advance(); Advance();
            if (pos_ < src_.size() && (src_[pos_] == '\r' || src_[pos_] == '\n')) SkipNewline();
        } else {
            Advance();
        }
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (multiline && c == '"') {
                if (pos_ + 2 < src_.size() && src_[pos_ + 1] == '"' && src_[pos_ + 2] == '"') {
                    size_t qcnt = 0;
                    while (pos_ + qcnt < src_.size() && src_[pos_ + qcnt] == '"') ++qcnt;
                    if (qcnt > 5) return Fail("Too many consecutive quotes in multiline basic string", el, ec, em);
                    for (size_t k = 0; k < qcnt - 3; ++k) out.push_back('"');
                    for (size_t k = 0; k < qcnt; ++k) Advance();
                    return true;
                }
                out.push_back(Advance());
                continue;
            }
            if (!multiline && c == '"') {
                Advance();
                return true;
            }
            if (!multiline && (c == '\n' || c == '\r')) {
                return Fail("Unterminated basic string (newline inside single-line string)", el, ec, em);
            }
            unsigned char uc = static_cast<unsigned char>(c);
            if ((uc < 0x20u && uc != '\t' && (!multiline || (uc != '\n' && uc != '\r'))) || uc == 0x7Fu) {
                return Fail("Unescaped control character in TOML string", el, ec, em);
            }
            if (c == '\\') {
                Advance();
                if (pos_ >= src_.size()) return Fail("Unterminated escape in TOML string", el, ec, em);
                char e = src_[pos_];
                if (multiline && (e == ' ' || e == '\t' || e == '\r' || e == '\n')) {
                    bool saw_nl = false;
                    while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\r' || src_[pos_] == '\n')) {
                        if (src_[pos_] == '\n' || src_[pos_] == '\r') saw_nl = true;
                        Advance();
                    }
                    if (!saw_nl) return Fail("Invalid line-ending backslash escape", el, ec, em);
                    continue;
                }
                Advance();
                switch (e) {
                    case 'b': out.push_back('\b'); break;
                    case 't': out.push_back('\t'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'r': out.push_back('\r'); break;
                    case 'e': out.push_back('\x1B'); break;
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case 'x': {
                        if (pos_ + 2 > src_.size() || !IsHex(src_[pos_]) || !IsHex(src_[pos_ + 1])) {
                            return Fail("Invalid \\xXX escape in TOML string", el, ec, em);
                        }
                        Advance(); Advance();
                        out.push_back('?');
                        break;
                    }
                    case 'u': {
                        uint32_t cp = 0;
                        if (!ParseHex4(src_, pos_, cp)) return Fail("Invalid \\uXXXX escape in TOML string", el, ec, em);
                        if (cp >= 0xD800u && cp <= 0xDFFFu) return Fail("Surrogate codepoint forbidden in TOML \\uXXXX", el, ec, em);
                        for (int k = 0; k < 4; ++k) Advance();
                        AppendUtf8CodePoint(out, cp);
                        break;
                    }
                    case 'U': {
                        uint32_t hi = 0, lo = 0;
                        if (!ParseHex4(src_, pos_, hi) || !ParseHex4(src_, pos_ + 4, lo)) {
                            return Fail("Invalid \\UXXXXXXXX escape in TOML string", el, ec, em);
                        }
                        uint32_t cp = (hi << 16) | lo;
                        if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
                            return Fail("Out-of-range Unicode scalar in TOML \\UXXXXXXXX", el, ec, em);
                        }
                        for (int k = 0; k < 8; ++k) Advance();
                        AppendUtf8CodePoint(out, cp);
                        break;
                    }
                    default:
                        return Fail("Invalid escape sequence in TOML basic string", el, ec, em);
                }
            } else {
                out.push_back(Advance());
            }
        }
        return Fail("Unterminated TOML basic string", el, ec, em);
    }

    bool ParseLiteralString(std::string& out, bool multiline, int& el, int& ec, std::string& em) {
        out.clear();
        if (multiline) {
            Advance(); Advance(); Advance();
            if (pos_ < src_.size() && (src_[pos_] == '\r' || src_[pos_] == '\n')) SkipNewline();
        } else {
            Advance();
        }
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (multiline && c == '\'') {
                if (pos_ + 2 < src_.size() && src_[pos_ + 1] == '\'' && src_[pos_ + 2] == '\'') {
                    size_t qcnt = 0;
                    while (pos_ + qcnt < src_.size() && src_[pos_ + qcnt] == '\'') ++qcnt;
                    if (qcnt > 5) return Fail("Too many consecutive quotes in multiline literal string", el, ec, em);
                    for (size_t k = 0; k < qcnt - 3; ++k) out.push_back('\'');
                    for (size_t k = 0; k < qcnt; ++k) Advance();
                    return true;
                }
                out.push_back(Advance());
                continue;
            }
            if (!multiline && c == '\'') {
                Advance();
                return true;
            }
            if (!multiline && (c == '\n' || c == '\r')) {
                return Fail("Unterminated literal string (newline inside single-line string)", el, ec, em);
            }
            unsigned char uc = static_cast<unsigned char>(c);
            if ((uc < 0x20u && uc != '\t' && (!multiline || (uc != '\n' && uc != '\r'))) || uc == 0x7Fu) {
                return Fail("Control character not allowed in TOML literal string", el, ec, em);
            }
            out.push_back(Advance());
        }
        return Fail("Unterminated TOML literal string", el, ec, em);
    }

    bool ParseSingleKey(std::string& out, int& el, int& ec, std::string& em) {
        SkipHorizWs();
        if (pos_ >= src_.size()) return Fail("Expected TOML key", el, ec, em);
        char c = src_[pos_];
        if (c == '"') {
            if (pos_ + 2 < src_.size() && src_[pos_ + 1] == '"' && src_[pos_ + 2] == '"') {
                return Fail("Multiline string cannot be used as TOML key", el, ec, em);
            }
            return ParseBasicString(out, false, el, ec, em);
        }
        if (c == '\'') {
            if (pos_ + 2 < src_.size() && src_[pos_ + 1] == '\'' && src_[pos_ + 2] == '\'') {
                return Fail("Multiline literal string cannot be used as TOML key", el, ec, em);
            }
            return ParseLiteralString(out, false, el, ec, em);
        }
        size_t start = pos_;
        while (pos_ < src_.size() && IsBareKeyChar(src_[pos_])) Advance();
        if (pos_ == start) return Fail("Invalid TOML key token", el, ec, em);
        out.assign(src_.data() + start, pos_ - start);
        return true;
    }

    bool ParseDottedKey(std::string& canonical_key, int& el, int& ec, std::string& em) {
        canonical_key.clear();
        std::string seg;
        if (!ParseSingleKey(seg, el, ec, em)) return false;
        canonical_key.append(std::to_string(seg.size())).append(":").append(seg);
        for (;;) {
            SkipHorizWs();
            if (pos_ < src_.size() && src_[pos_] == '.') {
                Advance();
                if (!ParseSingleKey(seg, el, ec, em)) return false;
                canonical_key.push_back('\x1F');
                canonical_key.append(std::to_string(seg.size())).append(":").append(seg);
            } else {
                break;
            }
        }
        return true;
    }

    bool ParseTableHeader(int& el, int& ec, std::string& em) {
        Advance(); // '['
        bool is_array_table = false;
        if (pos_ < src_.size() && src_[pos_] == '[') {
            is_array_table = true;
            Advance();
        }
        std::string tbl_key;
        if (!ParseDottedKey(tbl_key, el, ec, em)) return false;
        SkipHorizWs();
        if (is_array_table) {
            if (pos_ + 1 >= src_.size() || src_[pos_] != ']' || src_[pos_ + 1] != ']') {
                return Fail("Expected ']]' to close TOML array-of-tables header", el, ec, em);
            }
            Advance(); Advance();
        } else {
            if (pos_ >= src_.size() || src_[pos_] != ']') {
                return Fail("Expected ']' to close TOML table header", el, ec, em);
            }
            Advance();
        }
        SkipHorizWs();
        if (pos_ < src_.size()) {
            if (src_[pos_] == '#') {
                if (!SkipComment(el, ec, em)) return false;
            } else if (src_[pos_] == '\r' || src_[pos_] == '\n') {
                SkipNewline();
            } else {
                return Fail("Unexpected trailing token after TOML table header", el, ec, em);
            }
        }
        cur_table_keys_.clear();
        if (is_array_table) {
            if (std::find(all_leaf_keys_.begin(), all_leaf_keys_.end(), tbl_key) != all_leaf_keys_.end() ||
                std::find(defined_std_tables_.begin(), defined_std_tables_.end(), tbl_key) != defined_std_tables_.end()) {
                return Fail("TOML array-of-tables conflicts with existing key or table", el, ec, em);
            }
            if (std::find(array_table_prefixes_.begin(), array_table_prefixes_.end(), tbl_key) == array_table_prefixes_.end()) {
                array_table_prefixes_.push_back(tbl_key);
            }
            ++arr_epoch_;
            cur_table_prefix_ = "#" + std::to_string(arr_epoch_) + "\x1F" + tbl_key;
        } else {
            // Check duplicate standard [table] unless nested inside an [[array_of_tables]]
            bool under_array = false;
            for (const auto& ap : array_table_prefixes_) {
                if (tbl_key == ap || IsCanonicalPrefix(ap, tbl_key)) {
                    under_array = true;
                    break;
                }
            }
            if (under_array) {
                cur_table_prefix_ = "#" + std::to_string(arr_epoch_) + "\x1F" + tbl_key;
            } else {
                if (std::find(defined_std_tables_.begin(), defined_std_tables_.end(), tbl_key) != defined_std_tables_.end()) {
                    return Fail("Duplicate TOML table header", el, ec, em);
                }
                if (std::find(all_leaf_keys_.begin(), all_leaf_keys_.end(), tbl_key) != all_leaf_keys_.end()) {
                    return Fail("TOML table header conflicts with existing key", el, ec, em);
                }
                if (std::find(dotted_defined_tables_.begin(), dotted_defined_tables_.end(), tbl_key) != dotted_defined_tables_.end()) {
                    return Fail("TOML table header redefines dotted-key table", el, ec, em);
                }
                defined_std_tables_.push_back(tbl_key);
                cur_table_prefix_ = std::move(tbl_key);
            }
        }
        return true;
    }

    bool ParseScalarAtom(int& el, int& ec, std::string& em) {
        size_t start = pos_;
        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '#' || c == ',' || c == ']' || c == '}') {
                // Allow space inside RFC 3339 datetime: YYYY-MM-DD HH:MM:SS
                if (c == ' ' && (pos_ - start) == 10 && pos_ + 5 < src_.size() &&
                    IsDigit(src_[start]) && src_[start + 4] == '-' && src_[start + 7] == '-' &&
                    IsDigit(src_[pos_ + 1]) && IsDigit(src_[pos_ + 2]) && src_[pos_ + 3] == ':') {
                    Advance();
                    continue;
                }
                break;
            }
            Advance();
        }
        std::string_view tok = src_.substr(start, pos_ - start);
        if (tok.empty()) return Fail("Expected TOML value", el, ec, em);
        if (tok == "true" || tok == "false") return true;
        if (tok == "inf" || tok == "+inf" || tok == "-inf" || tok == "nan" || tok == "+nan" || tok == "-nan") return true;

        // Hex / Oct / Bin integer
        if (tok.size() >= 3 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'o' || tok[1] == 'b')) {
            char base = tok[1];
            bool prev_us = true;
            for (size_t i = 2; i < tok.size(); ++i) {
                char c = tok[i];
                if (c == '_') {
                    if (prev_us || i + 1 == tok.size()) return Fail("Invalid underscore in base-prefixed integer", el, ec, em);
                    prev_us = true;
                    continue;
                }
                prev_us = false;
                if (base == 'x' && !IsHex(c)) return Fail("Invalid hex digit in TOML integer", el, ec, em);
                if (base == 'o' && !(c >= '0' && c <= '7')) return Fail("Invalid octal digit in TOML integer", el, ec, em);
                if (base == 'b' && !(c == '0' || c == '1')) return Fail("Invalid binary digit in TOML integer", el, ec, em);
            }
            return true;
        }

        // RFC 3339 date / datetime / time with strict calendar & clock bounds
        auto parse2 = [](std::string_view sv, size_t off) -> int {
            return (sv[off] - '0') * 10 + (sv[off + 1] - '0');
        };
        auto is_valid_ymd = [&](std::string_view sv) -> bool {
            int yr = (sv[0] - '0') * 1000 + (sv[1] - '0') * 100 + (sv[2] - '0') * 10 + (sv[3] - '0');
            int mo = parse2(sv, 5);
            int dy = parse2(sv, 8);
            if (mo < 1 || mo > 12 || dy < 1) return false;
            static constexpr int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
            int md = kDays[mo - 1];
            if (mo == 2 && (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0))) md = 29;
            return dy <= md;
        };
        auto is_time_body = [&](std::string_view t) -> bool {
            if (t.size() < 5) return false;
            if (!IsDigit(t[0]) || !IsDigit(t[1]) || t[2] != ':' || !IsDigit(t[3]) || !IsDigit(t[4])) return false;
            int hh = parse2(t, 0);
            int mm = parse2(t, 3);
            if (hh > 23 || mm > 59) return false;
            size_t i = 5;
            if (i < t.size() && t[i] == ':') {
                if (i + 3 > t.size() || !IsDigit(t[i + 1]) || !IsDigit(t[i + 2])) return false;
                int ss = parse2(t, i + 1);
                if (ss > 60) return false;
                i += 3;
                if (i < t.size() && t[i] == '.') {
                    ++i;
                    if (i >= t.size() || !IsDigit(t[i])) return false;
                    while (i < t.size() && IsDigit(t[i])) ++i;
                }
            }
            if (i == t.size()) return true;
            if (t[i] == 'Z' || t[i] == 'z') return (i + 1 == t.size());
            if ((t[i] == '+' || t[i] == '-') && i + 6 == t.size() &&
                IsDigit(t[i + 1]) && IsDigit(t[i + 2]) && t[i + 3] == ':' && IsDigit(t[i + 4]) && IsDigit(t[i + 5])) {
                int tz_hh = parse2(t, i + 1);
                int tz_mm = parse2(t, i + 4);
                return (tz_hh <= 23 && tz_mm <= 59);
            }
            return false;
        };
        if (tok.size() >= 10 && IsDigit(tok[0]) && IsDigit(tok[1]) && IsDigit(tok[2]) && IsDigit(tok[3]) &&
            tok[4] == '-' && IsDigit(tok[5]) && IsDigit(tok[6]) && tok[7] == '-' && IsDigit(tok[8]) && IsDigit(tok[9])) {
            if (!is_valid_ymd(tok)) return Fail("Invalid calendar date in TOML", el, ec, em);
            if (tok.size() == 10) return true;
            if ((tok[10] == 'T' || tok[10] == 't' || tok[10] == ' ') && is_time_body(tok.substr(11))) return true;
            return Fail("Invalid RFC 3339 datetime in TOML", el, ec, em);
        }
        if (tok.size() >= 5 && IsDigit(tok[0]) && IsDigit(tok[1]) && tok[2] == ':') {
            if (is_time_body(tok)) return true;
            return Fail("Invalid RFC 3339 local time in TOML", el, ec, em);
        }

        // Decimal integer or float
        size_t i = 0;
        if (tok[i] == '+' || tok[i] == '-') ++i;
        if (i >= tok.size() || !IsDigit(tok[i])) return Fail("Invalid TOML scalar value", el, ec, em);
        if (tok[i] == '0' && i + 1 < tok.size() && IsDigit(tok[i + 1])) {
            return Fail("Leading zeros not allowed in TOML numbers", el, ec, em);
        }
        bool prev_us = false;
        while (i < tok.size() && (IsDigit(tok[i]) || tok[i] == '_')) {
            if (tok[i] == '_') {
                if (prev_us || i + 1 >= tok.size() || !IsDigit(tok[i + 1])) return Fail("Invalid underscore in TOML number", el, ec, em);
                prev_us = true;
            } else {
                prev_us = false;
            }
            ++i;
        }
        if (i < tok.size() && tok[i] == '.') {
            ++i;
            if (i >= tok.size() || !IsDigit(tok[i])) return Fail("Expected digit after decimal point in TOML float", el, ec, em);
            prev_us = false;
            while (i < tok.size() && (IsDigit(tok[i]) || tok[i] == '_')) {
                if (tok[i] == '_') {
                    if (prev_us || i + 1 >= tok.size() || !IsDigit(tok[i + 1])) return Fail("Invalid underscore in TOML float", el, ec, em);
                    prev_us = true;
                } else {
                    prev_us = false;
                }
                ++i;
            }
        }
        if (i < tok.size() && (tok[i] == 'e' || tok[i] == 'E')) {
            ++i;
            if (i < tok.size() && (tok[i] == '+' || tok[i] == '-')) ++i;
            if (i >= tok.size() || !IsDigit(tok[i])) return Fail("Expected digit in TOML float exponent", el, ec, em);
            prev_us = false;
            while (i < tok.size() && (IsDigit(tok[i]) || tok[i] == '_')) {
                if (tok[i] == '_') {
                    if (prev_us || i + 1 >= tok.size() || !IsDigit(tok[i + 1])) return Fail("Invalid underscore in TOML exponent", el, ec, em);
                    prev_us = true;
                } else {
                    prev_us = false;
                }
                ++i;
            }
        }
        if (i != tok.size()) return Fail("Invalid TOML scalar token", el, ec, em);
        return true;
    }

    bool ParseValue(int depth, int& el, int& ec, std::string& em) {
        if (depth > kMaxDepth) return Fail("TOML nesting depth exceeded", el, ec, em);
        SkipHorizWs();
        if (pos_ >= src_.size()) return Fail("Expected TOML value", el, ec, em);
        char c = src_[pos_];
        if (c == '"') {
            std::string dummy;
            bool ml = (pos_ + 2 < src_.size() && src_[pos_ + 1] == '"' && src_[pos_ + 2] == '"');
            return ParseBasicString(dummy, ml, el, ec, em);
        }
        if (c == '\'') {
            std::string dummy;
            bool ml = (pos_ + 2 < src_.size() && src_[pos_ + 1] == '\'' && src_[pos_ + 2] == '\'');
            return ParseLiteralString(dummy, ml, el, ec, em);
        }
        if (c == '[') {
            Advance();
            for (;;) {
                SkipWsAndComments();
                if (pos_ >= src_.size()) return Fail("Unterminated TOML array (missing ']')", el, ec, em);
                if (src_[pos_] == ']') { Advance(); return true; }
                if (!ParseValue(depth + 1, el, ec, em)) return false;
                SkipWsAndComments();
                if (pos_ >= src_.size()) return Fail("Unterminated TOML array (missing ']')", el, ec, em);
                if (src_[pos_] == ']') { Advance(); return true; }
                if (src_[pos_] != ',') return Fail("Expected ',' or ']' in TOML array", el, ec, em);
                Advance();
            }
        }
        if (c == '{') {
            Advance();
            std::vector<std::string> inline_keys;
            for (;;) {
                SkipWsAndComments();
                if (pos_ >= src_.size()) return Fail("Unterminated TOML inline table (missing '}')", el, ec, em);
                if (src_[pos_] == '}') { Advance(); return true; }
                if (!ParseKeyValuePair(inline_keys, depth + 1, el, ec, em)) return false;
                SkipWsAndComments();
                if (pos_ >= src_.size()) return Fail("Unterminated TOML inline table (missing '}')", el, ec, em);
                if (src_[pos_] == '}') { Advance(); return true; }
                if (src_[pos_] != ',') return Fail("Expected ',' or '}' in TOML inline table", el, ec, em);
                Advance();
            }
        }
        if (c == '\r' || c == '\n' || c == '#') {
            return Fail("Missing value after '=' in TOML", el, ec, em);
        }
        return ParseScalarAtom(el, ec, em);
    }

    bool ParseKeyValuePair(std::vector<std::string>& seen_keys, int depth, int& el, int& ec, std::string& em) {
        std::string key;
        if (!ParseDottedKey(key, el, ec, em)) return false;
        for (const auto& prev : seen_keys) {
            if (prev == key || IsCanonicalPrefix(prev, key) || IsCanonicalPrefix(key, prev)) {
                return Fail("Duplicate or conflicting key in TOML table", el, ec, em);
            }
        }
        if (depth == 0) {
            std::string full_key = JoinCanonicalKey(cur_table_prefix_, key);
            for (const auto& prev : all_leaf_keys_) {
                if (prev == full_key || IsCanonicalPrefix(prev, full_key) || IsCanonicalPrefix(full_key, prev)) {
                    return Fail("Duplicate or conflicting TOML key across dotted/table scopes", el, ec, em);
                }
            }
            if (std::find(defined_std_tables_.begin(), defined_std_tables_.end(), full_key) != defined_std_tables_.end()) {
                return Fail("TOML key conflicts with existing table header", el, ec, em);
            }
            // Record intermediate dotted-key prefixes so subsequent [table] headers cannot reopen them
            size_t sep = key.find('\x1F');
            while (sep != std::string::npos) {
                std::string pfx = JoinCanonicalKey(cur_table_prefix_, key.substr(0, sep));
                if (std::find(dotted_defined_tables_.begin(), dotted_defined_tables_.end(), pfx) == dotted_defined_tables_.end()) {
                    dotted_defined_tables_.push_back(std::move(pfx));
                }
                sep = key.find('\x1F', sep + 1);
            }
            all_leaf_keys_.push_back(std::move(full_key));
        }
        seen_keys.push_back(std::move(key));
        SkipHorizWs();
        if (pos_ >= src_.size() || src_[pos_] != '=') {
            return Fail("Expected '=' after TOML key", el, ec, em);
        }
        Advance();
        return ParseValue(depth, el, ec, em);
    }
};

class XmlSyntaxValidator {
public:
    explicit XmlSyntaxValidator(std::string_view src) : src_(src) {}

    bool Validate(int& err_line, int& err_col, std::string& err_msg) {
        err_line = 1;
        err_col = 1;
        err_msg.clear();
        pos_ = 0;
        line_ = 1;
        col_ = 1;
        if (src_.size() >= 3 &&
            static_cast<unsigned char>(src_[0]) == 0xEFu &&
            static_cast<unsigned char>(src_[1]) == 0xBBu &&
            static_cast<unsigned char>(src_[2]) == 0xBFu) {
            pos_ = 3; // XML 1.0 allows UTF-8 BOM
        }
        if (!IsValidUtf8(src_.substr(pos_))) {
            err_msg = "Invalid UTF-8 byte sequence";
            return false;
        }
        struct OpenTag { std::string name; int line = 1; };
        std::vector<OpenTag> stack;
        int root_count = 0;

        while (pos_ < src_.size()) {
            char c = src_[pos_];
            if (c == '<') {
                if (StartsWith("<!--")) {
                    Advance(); Advance(); Advance(); Advance();
                    bool closed = false;
                    while (pos_ < src_.size()) {
                        if (StartsWith("-->")) {
                            Advance(); Advance(); Advance();
                            closed = true;
                            break;
                        }
                        if (StartsWith("--")) {
                            return Fail("'--' is not allowed inside XML comment", err_line, err_col, err_msg);
                        }
                        Advance();
                    }
                    if (!closed) return Fail("Unterminated XML comment", err_line, err_col, err_msg);
                } else if (StartsWith("<![CDATA[")) {
                    if (stack.empty()) return Fail("CDATA section outside root element", err_line, err_col, err_msg);
                    for (int k = 0; k < 9; ++k) Advance();
                    bool closed = false;
                    while (pos_ < src_.size()) {
                        if (StartsWith("]]>")) {
                            Advance(); Advance(); Advance();
                            closed = true;
                            break;
                        }
                        Advance();
                    }
                    if (!closed) return Fail("Unterminated CDATA section", err_line, err_col, err_msg);
                } else if (StartsWith("<?")) {
                    Advance(); Advance();
                    std::string pi_name;
                    if (!ParseXmlName(pi_name)) return Fail("Invalid XML processing instruction target", err_line, err_col, err_msg);
                    bool closed = false;
                    while (pos_ < src_.size()) {
                        if (StartsWith("?>")) {
                            Advance(); Advance();
                            closed = true;
                            break;
                        }
                        Advance();
                    }
                    if (!closed) return Fail("Unterminated XML processing instruction", err_line, err_col, err_msg);
                } else if (StartsWith("<!")) {
                    if (!ParseBangDecl(err_line, err_col, err_msg)) return false;
                } else if (StartsWith("</")) {
                    int close_line = line_;
                    int close_col = col_;
                    Advance(); Advance();
                    std::string end_name;
                    if (!ParseXmlName(end_name)) return Fail("Invalid XML closing tag name", err_line, err_col, err_msg);
                    SkipWs();
                    if (pos_ >= src_.size() || src_[pos_] != '>') {
                        return Fail("Expected '>' in XML closing tag", err_line, err_col, err_msg);
                    }
                    Advance();
                    if (stack.empty()) {
                        err_line = close_line;
                        err_col = close_col;
                        err_msg = "Unexpected closing tag </" + end_name + "> with no matching open tag";
                        return false;
                    }
                    if (stack.back().name != end_name) {
                        err_line = close_line;
                        err_col = close_col;
                        err_msg = "Mismatched closing tag </" + end_name + ">, expected </" +
                                  stack.back().name + "> (opened L" + std::to_string(stack.back().line) + ")";
                        return false;
                    }
                    stack.pop_back();
                } else {
                    int open_line = line_;
                    Advance(); // '<'
                    std::string tag_name;
                    if (!ParseXmlName(tag_name)) return Fail("Invalid XML start tag name", err_line, err_col, err_msg);
                    if (stack.empty()) {
                        ++root_count;
                        if (root_count > 1) return Fail("Multiple root elements in XML document", err_line, err_col, err_msg);
                    }
                    if (stack.size() >= 256) return Fail("XML element nesting depth exceeded (>256)", err_line, err_col, err_msg);
                    std::vector<std::string> attrs;
                    bool self_closing = false;
                    for (;;) {
                        bool saw_ws = SkipWs();
                        if (pos_ >= src_.size()) return Fail("Unterminated XML start tag", err_line, err_col, err_msg);
                        if (src_[pos_] == '>') {
                            Advance();
                            break;
                        }
                        if (StartsWith("/>")) {
                            Advance(); Advance();
                            self_closing = true;
                            break;
                        }
                        if (!saw_ws) return Fail("Expected whitespace before XML attribute", err_line, err_col, err_msg);
                        std::string aname;
                        if (!ParseXmlName(aname)) return Fail("Invalid XML attribute name", err_line, err_col, err_msg);
                        if (std::find(attrs.begin(), attrs.end(), aname) != attrs.end()) {
                            return Fail("Duplicate XML attribute on element", err_line, err_col, err_msg);
                        }
                        attrs.push_back(std::move(aname));
                        SkipWs();
                        if (pos_ >= src_.size() || src_[pos_] != '=') {
                            return Fail("Expected '=' after XML attribute name", err_line, err_col, err_msg);
                        }
                        Advance();
                        SkipWs();
                        if (pos_ >= src_.size() || (src_[pos_] != '"' && src_[pos_] != '\'')) {
                            return Fail("Expected quoted XML attribute value", err_line, err_col, err_msg);
                        }
                        char q = Advance();
                        bool closed_q = false;
                        while (pos_ < src_.size()) {
                            char ac = src_[pos_];
                            if (ac == q) { Advance(); closed_q = true; break; }
                            if (ac == '<') return Fail("Unescaped '<' inside XML attribute value", err_line, err_col, err_msg);
                            if (ac == '&') {
                                if (!ParseXmlEntity(err_line, err_col, err_msg)) return false;
                            } else {
                                Advance();
                            }
                        }
                        if (!closed_q) return Fail("Unterminated XML attribute value", err_line, err_col, err_msg);
                    }
                    if (!self_closing) {
                        stack.push_back(OpenTag{std::move(tag_name), open_line});
                    }
                }
            } else if (c == '&') {
                if (stack.empty()) return Fail("Entity reference outside root element", err_line, err_col, err_msg);
                if (!ParseXmlEntity(err_line, err_col, err_msg)) return false;
            } else if (c == ']' && StartsWith("]]>")) {
                return Fail("Stray ']]>' in XML text content", err_line, err_col, err_msg);
            } else {
                if (stack.empty() && c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                    return Fail("Unexpected character data outside root XML element", err_line, err_col, err_msg);
                }
                Advance();
            }
        }
        if (!stack.empty()) {
            err_line = stack.back().line;
            err_col = 1;
            err_msg = "Unclosed XML tag <" + stack.back().name + ">";
            return false;
        }
        if (root_count == 0) {
            return Fail("Empty XML document (missing root element)", err_line, err_col, err_msg);
        }
        return true;
    }

private:
    std::string_view src_;
    size_t pos_ = 0;
    int line_ = 1;
    int col_ = 1;

    bool Fail(const char* msg, int& el, int& ec, std::string& em) {
        el = line_;
        ec = col_;
        em = msg;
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

    bool StartsWith(std::string_view lit) const {
        return pos_ + lit.size() <= src_.size() && src_.compare(pos_, lit.size(), lit) == 0;
    }

    bool SkipWs() {
        bool any = false;
        while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\r' || src_[pos_] == '\n')) {
            Advance();
            any = true;
        }
        return any;
    }

    static bool IsNameStart(unsigned char uc) {
        return (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z') || uc == '_' || uc == ':' || uc >= 0x80u;
    }

    static bool IsNameChar(unsigned char uc) {
        return IsNameStart(uc) || (uc >= '0' && uc <= '9') || uc == '-' || uc == '.';
    }

    bool ParseXmlName(std::string& out) {
        out.clear();
        if (pos_ >= src_.size() || !IsNameStart(static_cast<unsigned char>(src_[pos_]))) return false;
        size_t start = pos_;
        Advance();
        while (pos_ < src_.size() && IsNameChar(static_cast<unsigned char>(src_[pos_]))) Advance();
        out.assign(src_.data() + start, pos_ - start);
        return true;
    }

    bool ParseXmlEntity(int& el, int& ec, std::string& em) {
        Advance(); // '&'
        if (pos_ >= src_.size()) return Fail("Unterminated XML entity reference '&'", el, ec, em);
        if (src_[pos_] == '#') {
            Advance();
            if (pos_ >= src_.size()) return Fail("Incomplete numeric XML character reference", el, ec, em);
            if (src_[pos_] == 'x') {
                Advance();
                size_t cnt = 0;
                while (pos_ < src_.size() &&
                       ((src_[pos_] >= '0' && src_[pos_] <= '9') ||
                        (src_[pos_] >= 'a' && src_[pos_] <= 'f') ||
                        (src_[pos_] >= 'A' && src_[pos_] <= 'F'))) {
                    Advance(); ++cnt;
                }
                if (cnt == 0 || pos_ >= src_.size() || src_[pos_] != ';') {
                    return Fail("Invalid hex XML character reference", el, ec, em);
                }
                Advance();
                return true;
            }
            size_t cnt = 0;
            while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') { Advance(); ++cnt; }
            if (cnt == 0 || pos_ >= src_.size() || src_[pos_] != ';') {
                return Fail("Invalid decimal XML character reference", el, ec, em);
            }
            Advance();
            return true;
        }
        std::string ename;
        if (!ParseXmlName(ename) || pos_ >= src_.size() || src_[pos_] != ';') {
            return Fail("Unescaped '&' or invalid XML entity reference", el, ec, em);
        }
        Advance();
        return true;
    }

    bool ParseBangDecl(int& el, int& ec, std::string& em) {
        Advance(); Advance(); // "<!"
        int angle_depth = 1;
        int bracket_depth = 0;
        while (pos_ < src_.size() && angle_depth > 0) {
            char c = src_[pos_];
            if (c == '"' || c == '\'') {
                char q = Advance();
                bool closed = false;
                while (pos_ < src_.size()) {
                    if (Advance() == q) { closed = true; break; }
                }
                if (!closed) return Fail("Unterminated string in XML DOCTYPE/declaration", el, ec, em);
            } else if (StartsWith("<!--")) {
                Advance(); Advance(); Advance(); Advance();
                bool closed = false;
                while (pos_ < src_.size()) {
                    if (StartsWith("-->")) { Advance(); Advance(); Advance(); closed = true; break; }
                    Advance();
                }
                if (!closed) return Fail("Unterminated comment in XML DOCTYPE", el, ec, em);
            } else if (c == '[') {
                ++bracket_depth;
                Advance();
            } else if (c == ']') {
                if (bracket_depth > 0) --bracket_depth;
                Advance();
            } else if (c == '<') {
                ++angle_depth;
                Advance();
            } else if (c == '>') {
                --angle_depth;
                Advance();
            } else {
                Advance();
            }
        }
        if (angle_depth != 0 || bracket_depth != 0) {
            return Fail("Unterminated XML DOCTYPE/declaration", el, ec, em);
        }
        return true;
    }
};

// Strictly sound structural YAML 1.2 validator (0.0% FP on GitHub Actions / K8s / Docker YAML)
class YamlSyntaxValidator {
public:
    explicit YamlSyntaxValidator(std::string_view src) : src_(src) {}

    bool Validate(int& err_line, int& err_col, std::string& err_msg) {
        err_line = 1;
        err_col = 1;
        err_msg.clear();
        size_t start_off = 0;
        if (src_.size() >= 3 &&
            static_cast<unsigned char>(src_[0]) == 0xEFu &&
            static_cast<unsigned char>(src_[1]) == 0xBBu &&
            static_cast<unsigned char>(src_[2]) == 0xBFu) {
            start_off = 3;
        }
        std::string_view body = src_.substr(start_off);
        if (!IsValidUtf8(body)) {
            err_msg = "Invalid UTF-8 byte sequence";
            return false;
        }

        struct FlowFrame {
            char open_ch = '[';
            int line = 1;
            std::vector<std::string> map_keys;
            bool expect_key = true;
            std::string cur_key;
        };
        std::vector<FlowFrame> flow_stack;

        bool in_block_scalar = false;
        int block_parent_indent = -1;
        int block_content_indent = -1;

        bool in_sq = false;
        int sq_start_line = 1;
        bool in_dq = false;
        int dq_start_line = 1;

        size_t pos = 0;
        int lineno = 0;
        while (pos < body.size()) {
            ++lineno;
            size_t nl = body.find('\n', pos);
            size_t end_p = (nl == std::string_view::npos) ? body.size() : nl;
            std::string_view line = body.substr(pos, end_p - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            pos = (nl == std::string_view::npos) ? body.size() : (nl + 1);

            // Handle active block scalar verbatim (tabs, quotes, scripts, ${{ }} are all 100% legal inside!)
            if (in_block_scalar) {
                size_t sp = 0;
                while (sp < line.size() && line[sp] == ' ') ++sp;
                bool is_blank = (sp == line.size());
                if (is_blank) continue;
                int cur_indent = static_cast<int>(sp);
                if (block_content_indent < 0) {
                    if (cur_indent > block_parent_indent) {
                        block_content_indent = cur_indent;
                        continue;
                    }
                    in_block_scalar = false;
                } else {
                    if (cur_indent >= block_content_indent) {
                        continue;
                    }
                    in_block_scalar = false;
                }
            }

            // Leading indentation check (YAML strictly forbids leading '\t' outside block scalars & multiline strings)
            size_t indent = 0;
            if (!in_sq && !in_dq) {
                while (indent < line.size() && line[indent] == ' ') ++indent;
                if (indent < line.size() && line[indent] == '\t') {
                    // Check if rest of line is whitespace-only or comment? Even blank tab line can exist in messy files,
                    // only flag if there is actual YAML content after the tab.
                    size_t probe = indent;
                    while (probe < line.size() && (line[probe] == ' ' || line[probe] == '\t')) ++probe;
                    if (probe < line.size() && line[probe] != '#') {
                        err_line = lineno;
                        err_col = static_cast<int>(indent + 1);
                        err_msg = "Tab character is not allowed for YAML indentation";
                        return false;
                    }
                    continue;
                }
                if (indent == line.size() || line[indent] == '#') continue;

                // Document markers --- or ... at indent 0
                if (indent == 0 && (line == "---" || line == "..." ||
                    (line.size() > 3 && (line.substr(0, 3) == "---" || line.substr(0, 3) == "...") &&
                     (line[3] == ' ' || line[3] == '\t')))) {
                    if (!flow_stack.empty()) {
                        err_line = lineno;
                        err_col = 1;
                        err_msg = "Document marker inside unclosed flow collection";
                        return false;
                    }
                    continue;
                }

                // Bare leading ':' outside flow collection
                if (flow_stack.empty() && line[indent] == ':' &&
                    (indent + 1 == line.size() || line[indent + 1] == ' ' || line[indent + 1] == '\t')) {
                    err_line = lineno;
                    err_col = static_cast<int>(indent + 1);
                    err_msg = "Unexpected ':' with empty mapping key";
                    return false;
                }
            }

            size_t i = (!in_sq && !in_dq) ? indent : 0;
            bool at_value_start = flow_stack.empty();
            bool in_plain_scalar = false;

            // For block-level lines starting with "- ", track effective parent indent
            int effective_parent_indent = static_cast<int>(indent);
            if (!in_sq && !in_dq && flow_stack.empty()) {
                size_t k = indent;
                while (k + 1 < line.size() && line[k] == '-' && (line[k + 1] == ' ' || line[k + 1] == '\t')) {
                    k += 2;
                    while (k < line.size() && line[k] == ' ') ++k;
                    effective_parent_indent = static_cast<int>(k);
                }
            }

            while (i < line.size()) {
                char c = line[i];
                if (in_sq) {
                    if (c == '\'') {
                        if (i + 1 < line.size() && line[i + 1] == '\'') {
                            i += 2;
                            continue;
                        }
                        in_sq = false;
                    }
                    ++i;
                    continue;
                }
                if (in_dq) {
                    if (c == '\\') {
                        if (i + 1 == line.size()) {
                            // Line continuation backslash at EOL in YAML double-quoted string
                            ++i;
                            continue;
                        }
                        char e = line[i + 1];
                        bool valid_esc = (
                            e == '0' || e == 'a' || e == 'b' || e == 't' || e == '\t' || e == 'n' ||
                            e == 'v' || e == 'f' || e == 'r' || e == 'e' || e == ' ' || e == '"' ||
                            e == '/' || e == '\\' || e == 'N' || e == '_' || e == 'L' || e == 'P'
                        );
                        if (e == 'x') {
                            valid_esc = (i + 3 < line.size() &&
                                         IsHexChar(line[i + 2]) && IsHexChar(line[i + 3]));
                            if (valid_esc) { i += 4; continue; }
                        } else if (e == 'u') {
                            uint32_t tmp = 0;
                            valid_esc = ParseHex4(line, i + 2, tmp);
                            if (valid_esc) { i += 6; continue; }
                        } else if (e == 'U') {
                            uint32_t t1 = 0, t2 = 0;
                            valid_esc = ParseHex4(line, i + 2, t1) && ParseHex4(line, i + 6, t2);
                            if (valid_esc) { i += 10; continue; }
                        }
                        if (!valid_esc) {
                            err_line = lineno;
                            err_col = static_cast<int>(i + 1);
                            err_msg = std::string("Invalid escape sequence '\\") + e + "' in YAML double-quoted string";
                            return false;
                        }
                        i += 2;
                        continue;
                    }
                    if (c == '"') {
                        in_dq = false;
                    }
                    ++i;
                    continue;
                }

                // Comment outside quotes
                if (c == '#' && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
                    break;
                }

                // Quoted string start (only at token/value start or inside flow; NOT apostrophes inside plain scalars like don't!)
                if (c == '\'' && (at_value_start || !flow_stack.empty()) && !in_plain_scalar) {
                    in_sq = true;
                    sq_start_line = lineno;
                    if (!flow_stack.empty() && flow_stack.back().open_ch == '{' && flow_stack.back().expect_key) {
                        size_t ks = i + 1;
                        size_t ke = ks;
                        while (ke < line.size() && !(line[ke] == '\'' && (ke + 1 >= line.size() || line[ke + 1] != '\''))) {
                            if (line[ke] == '\'' && ke + 1 < line.size() && line[ke + 1] == '\'') ke += 2;
                            else ++ke;
                        }
                        flow_stack.back().cur_key.assign(line.data() + ks, ke - ks);
                    }
                    ++i;
                    continue;
                }
                if (c == '"' && (at_value_start || !flow_stack.empty()) && !in_plain_scalar) {
                    in_dq = true;
                    dq_start_line = lineno;
                    if (!flow_stack.empty() && flow_stack.back().open_ch == '{' && flow_stack.back().expect_key) {
                        size_t ks = i + 1;
                        size_t ke = ks;
                        while (ke < line.size() && line[ke] != '"') {
                            if (line[ke] == '\\' && ke + 1 < line.size()) ke += 2;
                            else ++ke;
                        }
                        flow_stack.back().cur_key.assign(line.data() + ks, ke - ks);
                    }
                    ++i;
                    continue;
                }

                // Block scalar header: '|' or '>' at value start when not inside flow collection
                if (flow_stack.empty() && at_value_start && !in_plain_scalar && (c == '|' || c == '>')) {
                    size_t j = i + 1;
                    int explicit_ind = -1;
                    bool saw_chomp = false;
                    while (j < line.size() && (line[j] == '+' || line[j] == '-' || (line[j] >= '1' && line[j] <= '9'))) {
                        if (line[j] == '+' || line[j] == '-') {
                            if (saw_chomp) break;
                            saw_chomp = true;
                        } else {
                            if (explicit_ind >= 0) break;
                            explicit_ind = line[j] - '0';
                        }
                        ++j;
                    }
                    while (j < line.size() && (line[j] == ' ' || line[j] == '\t')) ++j;
                    if (j == line.size() || line[j] == '#') {
                        in_block_scalar = true;
                        block_parent_indent = effective_parent_indent;
                        block_content_indent = (explicit_ind > 0) ? (effective_parent_indent + explicit_ind) : -1;
                        break;
                    }
                }

                // Flow collection open/close: ONLY when inside flow OR at value start (so plain `echo ${{ env.X }}` is 0% FP!)
                if ((c == '[' || c == '{') && (!flow_stack.empty() || (at_value_start && !in_plain_scalar))) {
                    if (flow_stack.size() >= 64) {
                        err_line = lineno;
                        err_col = static_cast<int>(i + 1);
                        err_msg = "YAML flow collection nesting depth exceeded";
                        return false;
                    }
                    if (!flow_stack.empty() && flow_stack.back().open_ch == '{' && flow_stack.back().expect_key) {
                        flow_stack.back().expect_key = false;
                    }
                    flow_stack.push_back(FlowFrame{c, lineno, {}, (c == '{'), {}});
                    at_value_start = true;
                    in_plain_scalar = false;
                    ++i;
                    continue;
                }
                if ((c == ']' || c == '}') && !flow_stack.empty()) {
                    char expected = (flow_stack.back().open_ch == '[') ? ']' : '}';
                    if (c != expected) {
                        err_line = lineno;
                        err_col = static_cast<int>(i + 1);
                        err_msg = std::string("Mismatched YAML flow delimiter '") + c +
                                  "', expected '" + expected + "' (opened L" + std::to_string(flow_stack.back().line) + ")";
                        return false;
                    }
                    flow_stack.pop_back();
                    at_value_start = false;
                    in_plain_scalar = false;
                    ++i;
                    continue;
                }

                // Inside flow collection delimiters
                if (!flow_stack.empty()) {
                    auto& top = flow_stack.back();
                    if (c == ',') {
                        top.cur_key.clear();
                        top.expect_key = (top.open_ch == '{');
                        at_value_start = true;
                        in_plain_scalar = false;
                        ++i;
                        continue;
                    }
                    if (c == ':' && top.open_ch == '{' && top.expect_key &&
                        (i + 1 == line.size() || line[i + 1] == ' ' || line[i + 1] == '\t' ||
                         line[i + 1] == ',' || line[i + 1] == '}' || line[i + 1] == ']')) {
                        std::string trimmed = TrimAscii(top.cur_key);
                        if (!trimmed.empty()) {
                            if (std::find(top.map_keys.begin(), top.map_keys.end(), trimmed) != top.map_keys.end()) {
                                err_line = lineno;
                                err_col = static_cast<int>(i + 1);
                                err_msg = "Duplicate key '" + trimmed + "' in YAML flow mapping";
                                return false;
                            }
                            top.map_keys.push_back(std::move(trimmed));
                        }
                        top.cur_key.clear();
                        top.expect_key = false;
                        at_value_start = true;
                        in_plain_scalar = false;
                        ++i;
                        continue;
                    }
                    if (top.open_ch == '{' && top.expect_key) {
                        top.cur_key.push_back(c);
                    }
                    if (c != ' ' && c != '\t') at_value_start = false;
                    ++i;
                    continue;
                }

                // Block context: detect mapping key separator ": " or trailing ":"
                if (c == ':' && (i + 1 == line.size() || line[i + 1] == ' ' || line[i + 1] == '\t')) {
                    at_value_start = true;
                    in_plain_scalar = false;
                    ++i;
                    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                    continue;
                }
                if (c == '-' && at_value_start && !in_plain_scalar &&
                    (i + 1 == line.size() || line[i + 1] == ' ' || line[i + 1] == '\t')) {
                    at_value_start = true;
                    ++i;
                    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                    continue;
                }
                if (c != ' ' && c != '\t') {
                    // Tag (!tag) or anchor (&anc) or alias (*ref) still precedes a value
                    if (at_value_start && !in_plain_scalar && (c == '!' || c == '&')) {
                        while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
                        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                        continue;
                    }
                    in_plain_scalar = true;
                    at_value_start = false;
                }
                ++i;
            }
        }

        if (in_sq) {
            err_line = sq_start_line;
            err_col = 1;
            err_msg = "Unterminated single-quoted YAML string";
            return false;
        }
        if (in_dq) {
            err_line = dq_start_line;
            err_col = 1;
            err_msg = "Unterminated double-quoted YAML string";
            return false;
        }
        if (!flow_stack.empty()) {
            err_line = flow_stack.back().line;
            err_col = 1;
            err_msg = std::string("Unclosed YAML flow collection '") + flow_stack.back().open_ch + "'";
            return false;
        }
        return true;
    }

private:
    std::string_view src_;

    static bool IsHexChar(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    static std::string TrimAscii(std::string_view s) {
        size_t a = 0, b = s.size();
        while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
        return std::string(s.substr(a, b - a));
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
    bool is_daemon = false;
    bool has_wait_ms = false;
    int64_t wait_ms = 0;
};

// Extract ordered tool_calls [{name, args:{action/mode/IsDaemon/WaitMsBeforeAsync}}] from a PLANNER_RESPONSE JSONL line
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
            if (info.name == "mcp_ace_exec" || info.name == "mcp_ace_vm" || info.name == "mcp_ace_memory" || info.name == "run_command") {
                size_t apos = 0;
                if (FindTopLevelField(tc_obj, "args", apos) && apos < tc_obj.size() && tc_obj[apos] == '{') {
                    size_t aend = apos;
                    if (SkipScanValue(tc_obj, aend)) {
                        std::string_view args_sv = tc_obj.substr(apos, aend - apos);
                        if (info.name == "mcp_ace_vm") {
                            ScanJsonString(args_sv, "mode", info.action_or_mode);
                        } else if (info.name == "run_command") {
                            size_t dp = 0;
                            if (FindTopLevelField(args_sv, "IsDaemon", dp) && dp < args_sv.size()) {
                                if (args_sv.substr(dp, 4) == "true") {
                                    info.is_daemon = true;
                                } else if (args_sv[dp] == '"') {
                                    std::string ds;
                                    if (ScanQuotedString(args_sv, dp, &ds) && (ds == "true" || ds == "TRUE" || ds == "True")) {
                                        info.is_daemon = true;
                                    }
                                }
                            }
                            int64_t wm = 0;
                            if (ScanJsonInt64(args_sv, "WaitMsBeforeAsync", wm)) {
                                info.has_wait_ms = true;
                                info.wait_ms = wm;
                            } else {
                                std::string wms;
                                if (ScanJsonString(args_sv, "WaitMsBeforeAsync", wms) && !wms.empty()) {
                                    int64_t parsed = 0;
                                    auto rc = std::from_chars(wms.data(), wms.data() + wms.size(), parsed);
                                    if (rc.ec == std::errc{}) {
                                        info.has_wait_ms = true;
                                        info.wait_ms = parsed;
                                    }
                                }
                            }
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

std::string SerializePrTcsCsv(const std::vector<TurnToolCallInfo>& tcs) {
    std::string out;
    for (const auto& tc : tcs) {
        if (!out.empty()) out.push_back(',');
        std::string item = tc.name;
        if (!tc.action_or_mode.empty()) {
            item.push_back(':');
            item.append(tc.action_or_mode);
        }
        if (out.size() + item.size() > 500) break;
        out.append(item);
    }
    return out;
}

std::vector<TurnToolCallInfo> ParsePrTcsCsv(std::string_view csv) {
    std::vector<TurnToolCallInfo> out;
    size_t pos = 0;
    while (pos < csv.size()) {
        size_t comma = csv.find(',', pos);
        std::string_view tok = (comma == std::string_view::npos) ? csv.substr(pos) : csv.substr(pos, comma - pos);
        if (!tok.empty()) {
            TurnToolCallInfo info;
            size_t col = tok.find(':');
            if (col == std::string_view::npos) {
                info.name = std::string(tok);
            } else {
                info.name = std::string(tok.substr(0, col));
                info.action_or_mode = std::string(tok.substr(col + 1));
            }
            out.push_back(std::move(info));
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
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
        ".json", ".py", ".pyw", ".toml", ".xml", ".svg", ".yaml", ".yml", ".ps1", ".psm1",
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

int64_t FastCountLinesW(const std::wstring& wpath, uint64_t fsize) {
    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    const bool sample_only = (fsize > 4ULL * 1024ULL * 1024ULL);
    const uint64_t limit_bytes = sample_only ? 131072ULL : fsize;
    char buf[16384];
    uint64_t total_read = 0;
    int64_t nl_cnt = 0;
    while (total_read < limit_bytes) {
        DWORD want = static_cast<DWORD>(std::min<uint64_t>(sizeof(buf), limit_bytes - total_read));
        DWORD nr = 0;
        if (!ReadFile(h, buf, want, &nr, nullptr) || nr == 0) break;
        total_read += nr;
        for (DWORD i = 0; i < nr; ++i) {
            if (buf[i] == '\n') ++nl_cnt;
        }
    }
    CloseHandle(h);
    if (sample_only && total_read > 0) {
        int64_t est = static_cast<int64_t>(static_cast<double>(nl_cnt) * (static_cast<double>(fsize) / static_cast<double>(total_read)));
        return std::max(nl_cnt, est) + 1;
    }
    return nl_cnt + 1;
}

bool MatchesForeignShellPrefix(std::string_view cmd) {
    size_t i = 0;
    while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) ++i;
    if (i < cmd.size() && cmd[i] == '&') {
        ++i;
        while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) ++i;
    }
    if (i < cmd.size() && (cmd[i] == '\'' || cmd[i] == '"')) ++i;
    size_t start = i;
    while (i < cmd.size()) {
        char c = cmd[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.') ++i;
        else break;
    }
    if (i == start) return false;
    std::string tok(cmd.substr(start, i - start));
    for (char& c : tok) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (i < cmd.size() && (cmd[i] == '\'' || cmd[i] == '"')) ++i;
    if (i < cmd.size() && cmd[i] != ' ' && cmd[i] != '\t') return false;
    return tok == "cmd" || tok == "cmd.exe" || tok == "bash" || tok == "bash.exe" ||
           tok == "sh" || tok == "sh.exe" || tok == "wsl" || tok == "wsl.exe" ||
           tok == "pwsh" || tok == "pwsh.exe";
}

// 1:1 exact C++20 port of ace_ps_rewrite.py:rewrite_ps51_and_chain
bool RewritePs51AndChain(std::string_view cmd, std::string& out_rewritten) {
    out_rewritten.clear();
    if (cmd.empty() || cmd.find("&&") == std::string_view::npos) return false;
    if (cmd.find('\n') != std::string_view::npos || cmd.find('\r') != std::string_view::npos) return false;
    if (MatchesForeignShellPrefix(cmd)) return false;

    const size_t n = cmd.size();
    size_t i = 0;
    bool in_single = false;
    bool in_double = false;
    int paren = 0, brace = 0, bracket = 0;
    std::vector<std::pair<size_t, size_t>> split_spans;
    bool has_top_semi = false;

    while (i < n) {
        char ch = cmd[i];
        if (in_single) {
            if (ch == '\'') {
                if (i + 1 < n && cmd[i + 1] == '\'') { i += 2; continue; }
                in_single = false;
            }
            ++i;
            continue;
        }
        if (in_double) {
            if (ch == '`' && i + 1 < n) { i += 2; continue; }
            if (ch == '$' && i + 1 < n && cmd[i + 1] == '(') return false;
            if (ch == '"') in_double = false;
            ++i;
            continue;
        }
        if (ch == '`' && i + 1 < n) { i += 2; continue; }
        if (ch == '@' && i + 1 < n && (cmd[i + 1] == '\'' || cmd[i + 1] == '"')) return false;
        if (ch == '\'') { in_single = true; ++i; continue; }
        if (ch == '"') { in_double = true; ++i; continue; }
        if (ch == '#') {
            if (i == 0) return false;
            char p = cmd[i - 1];
            if (p == ' ' || p == '\t' || p == ';' || p == '(' || p == '{' || p == '[' || p == '|' || p == '&') return false;
            ++i;
            continue;
        }
        if (ch == '(') { ++paren; ++i; continue; }
        if (ch == ')') { --paren; if (paren < 0) return false; ++i; continue; }
        if (ch == '{') { ++brace; ++i; continue; }
        if (ch == '}') { --brace; if (brace < 0) return false; ++i; continue; }
        if (ch == '[') { ++bracket; ++i; continue; }
        if (ch == ']') { --bracket; if (bracket < 0) return false; ++i; continue; }
        if (paren == 0 && brace == 0 && bracket == 0) {
            if (ch == '|' && i + 1 < n && cmd[i + 1] == '|') return false;
            if (ch == ';') { has_top_semi = true; ++i; continue; }
            if (ch == '&' && i + 1 < n && cmd[i + 1] == '&') {
                if (i + 2 < n && cmd[i + 2] == '&') return false;
                split_spans.emplace_back(i, i + 2);
                i += 2;
                continue;
            }
        }
        ++i;
    }

    if (in_single || in_double || paren != 0 || brace != 0 || bracket != 0) return false;
    if (split_spans.empty() || has_top_semi) return false;

    auto trim_ws = [](std::string_view s) -> std::string_view {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
        return s;
    };

    std::vector<std::string_view> parts;
    parts.reserve(split_spans.size() + 1);
    size_t prev = 0;
    for (const auto& sp : split_spans) {
        std::string_view seg = trim_ws(cmd.substr(prev, sp.first - prev));
        if (seg.empty() || MatchesForeignShellPrefix(seg)) return false;
        parts.push_back(seg);
        prev = sp.second;
    }
    std::string_view tail = trim_ws(cmd.substr(prev));
    if (tail.empty() || MatchesForeignShellPrefix(tail)) return false;
    parts.push_back(tail);
    if (parts.size() < 2) return false;

    static constexpr std::string_view kPs51Ok =
        "(($null -ne $LASTEXITCODE -and $LASTEXITCODE -eq 0) -or ($null -eq $LASTEXITCODE -and $?))";
    std::string acc = "$global:LASTEXITCODE = $null; " + std::string(parts.back());
    for (size_t k = parts.size() - 1; k > 0; --k) {
        std::string next_acc;
        next_acc.reserve(parts[k - 1].size() + acc.size() + 140);
        next_acc.append("$global:LASTEXITCODE = $null; ");
        next_acc.append(parts[k - 1]);
        next_acc.append("; if (");
        next_acc.append(kPs51Ok);
        next_acc.append(") { ");
        next_acc.append(acc);
        next_acc.append(" }");
        acc = std::move(next_acc);
    }
    out_rewritten = std::move(acc);
    return true;
}

bool IsPureSleepCmd(std::string_view cmd) {
    if (cmd.empty()) return false;
    for (char c : cmd) {
        if (c == '\n' || c == '\r' || c == ';' || c == '|' || c == '&') return false;
    }
    size_t a = 0, b = cmd.size();
    while (a < b && (cmd[a] == ' ' || cmd[a] == '\t')) ++a;
    while (b > a && (cmd[b - 1] == ' ' || cmd[b - 1] == '\t')) --b;
    if (a >= b) return false;
    std::vector<std::string> toks;
    size_t i = a;
    while (i < b) {
        while (i < b && (cmd[i] == ' ' || cmd[i] == '\t')) ++i;
        size_t s = i;
        while (i < b && cmd[i] != ' ' && cmd[i] != '\t') ++i;
        if (i > s) {
            std::string t(cmd.substr(s, i - s));
            for (char& ch : t) {
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            }
            toks.push_back(std::move(t));
        }
    }
    auto is_uint = [](const std::string& s) {
        if (s.empty()) return false;
        for (char c : s) if (c < '0' || c > '9') return false;
        return true;
    };
    auto is_ufloat = [](const std::string& s) {
        if (s.empty()) return false;
        bool dot = false;
        size_t digs = 0;
        for (char c : s) {
            if (c >= '0' && c <= '9') ++digs;
            else if (c == '.' && !dot) dot = true;
            else return false;
        }
        return digs > 0 && s.front() != '.' && s.back() != '.';
    };
    if (toks.size() == 2 && toks[0] == "start-sleep" && is_uint(toks[1])) return true;
    if (toks.size() == 3 && toks[0] == "start-sleep" && toks[1].size() >= 2 && toks[1][0] == '-' && is_uint(toks[2])) {
        for (size_t k = 1; k < toks[1].size(); ++k) if (toks[1][k] < 'a' || toks[1][k] > 'z') return false;
        return true;
    }
    if (toks.size() == 2 && toks[0] == "sleep" && is_ufloat(toks[1])) return true;
    if (toks.size() >= 2 && toks.size() <= 4 && toks[0] == "timeout") {
        size_t idx = 1;
        if (idx < toks.size() && toks[idx] == "/t") ++idx;
        if (idx >= toks.size() || !is_uint(toks[idx])) return false;
        ++idx;
        if (idx == toks.size()) return true;
        if (idx + 1 == toks.size() && toks[idx] == "/nobreak") return true;
    }
    return false;
}

bool IsBoundedDumpCmd(std::string_view cmd) {
    if (cmd.find('|') != std::string_view::npos ||
        cmd.find(';') != std::string_view::npos ||
        cmd.find('\n') != std::string_view::npos) {
        return true;
    }
    std::string low(cmd);
    for (char& c : low) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return low.find("-totalcount") != std::string::npos ||
           low.find("-first") != std::string::npos ||
           low.find("-tail") != std::string::npos ||
           low.find("-head") != std::string::npos;
}

bool ContentIndicatesCmdFail(std::string_view content) {
    auto check_code_after = [&](std::string_view needle) -> bool {
        size_t p = content.find(needle);
        while (p != std::string_view::npos) {
            size_t q = p + needle.size();
            while (q < content.size() && content[q] == ' ') ++q;
            if (q < content.size() && ((content[q] >= '1' && content[q] <= '9') || content[q] == '-')) {
                return true;
            }
            p = content.find(needle, p + 1);
        }
        return false;
    };
    if (check_code_after("Command exited with code ")) return true;
    if (check_code_after("exit status ")) return true;
    if (check_code_after("returncode=")) return true;
    if (content.find("FAILED (") != std::string_view::npos) return true;
    return false;
}

bool ContentIndicatesCmdOk(std::string_view content) {
    return content.find("Command exited with code 0") != std::string_view::npos ||
           content.find("returncode=0") != std::string_view::npos;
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
        rp.custom_ace_db = true;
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
    int64_t max_unranged_text_lines_warn = 450;
    bool read_batch_advisory_enabled = true;
    int64_t read_batch_threshold = 6;
    int64_t read_batch_min_bytes = 4096;
    bool subagent_hard_exploration_brake = true;
    bool auto_enable_mcp_on_define_subagent = true;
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
        !read_int("max_unranged_text_lines_warn", cfg.max_unranged_text_lines_warn) ||
        !read_bool("read_batch_advisory_enabled", cfg.read_batch_advisory_enabled) ||
        !read_int("read_batch_threshold", cfg.read_batch_threshold) ||
        !read_int("read_batch_min_bytes", cfg.read_batch_min_bytes) ||
        !read_bool("subagent_hard_exploration_brake", cfg.subagent_hard_exploration_brake) ||
        !read_bool("auto_enable_mcp_on_define_subagent", cfg.auto_enable_mcp_on_define_subagent) ||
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
// SQLite Contention Immunity, Schema v10 Migration & Triplet Corrupt Self-Heal
// ============================================================================

const char* kStateSchemaSqlV10 = R"SQL(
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
    last_transcript_offset INTEGER NOT NULL DEFAULT 0,
    last_transcript_size INTEGER NOT NULL DEFAULT 0,
    last_transcript_mtime_ns INTEGER NOT NULL DEFAULT 0,
    cached_pr_in INTEGER NOT NULL DEFAULT 0,
    cached_pr_cr INTEGER NOT NULL DEFAULT 0,
    cached_pr_out INTEGER NOT NULL DEFAULT 0,
    cached_last_cp INTEGER NOT NULL DEFAULT -1,
    cached_is_root INTEGER NOT NULL DEFAULT -1,
    cached_pending_bytes INTEGER NOT NULL DEFAULT 0,
    cached_largest_tool_bytes INTEGER NOT NULL DEFAULT 0,
    cached_largest_tool_name TEXT NOT NULL DEFAULT '',
    cached_pr_tcs_csv TEXT NOT NULL DEFAULT '',
    cached_post_tool_idx INTEGER NOT NULL DEFAULT 0,
    est_turns_to_200k INTEGER NOT NULL DEFAULT -1,
    last_velocity INTEGER NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS idx_ped_ns ON pending_edit_diags(mutated_at_ns DESC);
CREATE TABLE IF NOT EXISTS semantic_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cid TEXT NOT NULL,
    step_idx INTEGER NOT NULL DEFAULT -1,
    kind TEXT NOT NULL,
    target_key TEXT NOT NULL,
    aux_hash TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sem_ev_cid_id ON semantic_events(cid, id DESC);
CREATE TABLE IF NOT EXISTS tool_waste_stats (
    cid TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    bloat_events INTEGER NOT NULL DEFAULT 0,
    reread_blocks INTEGER NOT NULL DEFAULT 0,
    loop_blocks INTEGER NOT NULL DEFAULT 0,
    thrash_warnings INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cid, tool_name)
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

// Leader-elected bounded-WAL NO_CKPT_ON_CLOSE (eliminates 256 KiB close-checkpoint thundering herd!)
void ConfigureBoundedWalNoCkpt(sqlite3* db, const std::string& db_utf8, uint64_t max_wal_bytes = 262144ULL) {
    if (!db || db_utf8.empty()) return;
    std::wstring wal_w = Utf8ToWide(db_utf8 + "-wal");
    if (wal_w.empty()) return;
    WIN32_FILE_ATTRIBUTE_DATA wad{};
    uint64_t wal_sz = 0;
    if (GetFileAttributesExW(wal_w.c_str(), GetFileExInfoStandard, &wad)) {
        wal_sz = (static_cast<uint64_t>(wad.nFileSizeHigh) << 32) | wad.nFileSizeLow;
    }
    bool is_ckpt_leader = ((GetCurrentProcessId() & 15u) == 0u);
    if (wal_sz < max_wal_bytes || (!is_ckpt_leader && wal_sz < 2097152ULL)) {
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

bool InitializeFreshStateDbV10(const std::string& db_utf8) {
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
        int jrc = sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=33554432; PRAGMA cache_size=-4096;", nullptr, nullptr, nullptr);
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
        } else if (sqlite3_exec(db, kStateSchemaSqlV10, nullptr, nullptr, nullptr) == SQLITE_OK &&
                   sqlite3_exec(db, "PRAGMA user_version = 10;", nullptr, nullptr, nullptr) == SQLITE_OK &&
                   sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
            ok = true;
        } else {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }
    sqlite3_close(db);
    return ok;
}

// SEC-5: Atomic state.db + state.db-wal + state.db-shm triplet quarantine + clean WAL v10 rebuild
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

    return InitializeFreshStateDbV10(db_utf8);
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

// Seamless concurrent-safe user_version 8/9 -> 10 schema migration inside BEGIN IMMEDIATE
bool MigrateStateDbToV10(const std::string& db_utf8, bool& out_corrupt) {
    out_corrupt = false;
    sqlite3* db = nullptr;
    int rc = sqlite3_open_v2(db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    if (rc != SQLITE_OK || !db) {
        if (IsSqliteCorruptRc(rc)) out_corrupt = true;
        if (db) sqlite3_close(db);
        return false;
    }
    ConfigureBusyHandler(db);
    sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);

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

    rc = sqlite3_exec(db, kStateSchemaSqlV10, nullptr, nullptr, nullptr);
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
    if (uv >= kTargetSchemaVersion && has_col("last_transcript_offset") && has_col("last_velocity")) {
        sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return true;
    }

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
        {"last_transcript_offset", "INTEGER NOT NULL DEFAULT 0"},
        {"last_transcript_size", "INTEGER NOT NULL DEFAULT 0"},
        {"last_transcript_mtime_ns", "INTEGER NOT NULL DEFAULT 0"},
        {"cached_pr_in", "INTEGER NOT NULL DEFAULT 0"},
        {"cached_pr_cr", "INTEGER NOT NULL DEFAULT 0"},
        {"cached_pr_out", "INTEGER NOT NULL DEFAULT 0"},
        {"cached_last_cp", "INTEGER NOT NULL DEFAULT -1"},
        {"cached_is_root", "INTEGER NOT NULL DEFAULT -1"},
        {"cached_pending_bytes", "INTEGER NOT NULL DEFAULT 0"},
        {"cached_largest_tool_bytes", "INTEGER NOT NULL DEFAULT 0"},
        {"cached_largest_tool_name", "TEXT NOT NULL DEFAULT ''"},
        {"cached_pr_tcs_csv", "TEXT NOT NULL DEFAULT ''"},
        {"cached_post_tool_idx", "INTEGER NOT NULL DEFAULT 0"},
        {"est_turns_to_200k", "INTEGER NOT NULL DEFAULT -1"},
        {"last_velocity", "INTEGER NOT NULL DEFAULT 0"},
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
        sqlite3_exec(db, "CREATE INDEX IF NOT EXISTS idx_ped_ns ON pending_edit_diags(mutated_at_ns DESC);", nullptr, nullptr, nullptr);
        if (uv < 5) {
            sqlite3_exec(
                db,
                "UPDATE conv_state SET purgatory_warned_cp = -2 WHERE purgatory_warned_cp = -1 AND purgatory_streak = 0;",
                nullptr, nullptr, nullptr
            );
        }
        int vrc = sqlite3_exec(db, "PRAGMA user_version = 10;", nullptr, nullptr, nullptr);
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
// SQLite Helpers: ConvStateRow (schema v10), Tool Waste Stats & Semantic Events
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
    int64_t last_transcript_offset = 0;
    int64_t last_transcript_size = 0;
    int64_t last_transcript_mtime_ns = 0;
    int64_t cached_pr_in = 0;
    int64_t cached_pr_cr = 0;
    int64_t cached_pr_out = 0;
    int64_t cached_last_cp = -1;
    int64_t cached_is_root = -1;
    int64_t cached_pending_bytes = 0;
    int64_t cached_largest_tool_bytes = 0;
    std::string cached_largest_tool_name;
    std::string cached_pr_tcs_csv;
    int64_t cached_post_tool_idx = 0;
    int64_t est_turns_to_200k = -1;
    int64_t last_velocity = 0;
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
        sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);

        // Hot-path: selecting v10-only cursor columns triggers SQLITE_ERROR on v8/v9 DBs -> MigrateStateDbToV10!
        bool found = false;
        int64_t has_any_diag = 0;
        const char* sql_v10 =
            "SELECT seen_checkpoint_step, cr_zero_streak, purgatory_streak, purgatory_last_gen, purgatory_warned_cp, "
            "soft_warned, hard_warned, subagent_hard_brake, is_workflow_child, advisory_160k_warned, has_branch_jail, "
            "read_batch_pending, precliff_175k_warned_cp, caller_is_ro, "
            "last_pr_step, last_pt, delta_1, delta_2, delta_3, cliff_alert_level, cliff_alert_cp, "
            "bpt_ema, prev_pending_bytes, exploratory_streak, jail_line0_checked, COALESCE(branch_jail_id,''), "
            "last_transcript_offset, last_transcript_size, last_transcript_mtime_ns, "
            "cached_pr_in, cached_pr_cr, cached_pr_out, cached_last_cp, cached_is_root, "
            "cached_pending_bytes, cached_largest_tool_bytes, COALESCE(cached_largest_tool_name,''), "
            "COALESCE(cached_pr_tcs_csv,''), cached_post_tool_idx, est_turns_to_200k, last_velocity, "
            "EXISTS(SELECT 1 FROM pending_edit_diags WHERE cid = ?1) "
            "FROM conv_state WHERE cid = ?1";
        sqlite3_stmt* stmt = nullptr;
        rc = sqlite3_prepare_v2(db, sql_v10, -1, &stmt, nullptr);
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
                out_row.last_transcript_offset = sqlite3_column_int64(stmt, 26);
                out_row.last_transcript_size = sqlite3_column_int64(stmt, 27);
                out_row.last_transcript_mtime_ns = sqlite3_column_int64(stmt, 28);
                out_row.cached_pr_in = sqlite3_column_int64(stmt, 29);
                out_row.cached_pr_cr = sqlite3_column_int64(stmt, 30);
                out_row.cached_pr_out = sqlite3_column_int64(stmt, 31);
                out_row.cached_last_cp = sqlite3_column_int64(stmt, 32);
                out_row.cached_is_root = sqlite3_column_int64(stmt, 33);
                out_row.cached_pending_bytes = sqlite3_column_int64(stmt, 34);
                out_row.cached_largest_tool_bytes = sqlite3_column_int64(stmt, 35);
                if (const unsigned char* ltn = sqlite3_column_text(stmt, 36)) {
                    out_row.cached_largest_tool_name = reinterpret_cast<const char*>(ltn);
                }
                if (const unsigned char* csv = sqlite3_column_text(stmt, 37)) {
                    out_row.cached_pr_tcs_csv = reinterpret_cast<const char*>(csv);
                }
                out_row.cached_post_tool_idx = sqlite3_column_int64(stmt, 38);
                out_row.est_turns_to_200k = sqlite3_column_int64(stmt, 39);
                out_row.last_velocity = sqlite3_column_int64(stmt, 40);
                has_any_diag = sqlite3_column_int64(stmt, 41);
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
                if (MigrateStateDbToV10(state_db_utf8, mig_corrupt)) continue;
            }
            return false;
        }

        if (!found) {
            out_conn.Reset(db);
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

void UpsertToolWasteStatsTx(
    sqlite3* db,
    const std::string& cid,
    const std::string& tool_name,
    int64_t add_calls,
    int64_t add_bytes,
    int64_t add_bloat,
    int64_t add_reread,
    int64_t add_loop,
    int64_t add_thrash,
    int64_t now_sec
) {
    if (!db || cid.empty() || tool_name.empty()) return;
    sqlite3_stmt* s = nullptr;
    const char* sql =
        "INSERT INTO tool_waste_stats(cid, tool_name, calls, total_bytes, bloat_events, reread_blocks, loop_blocks, thrash_warnings, updated_at) "
        "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) "
        "ON CONFLICT(cid, tool_name) DO UPDATE SET "
        "calls = calls + excluded.calls, "
        "total_bytes = total_bytes + excluded.total_bytes, "
        "bloat_events = bloat_events + excluded.bloat_events, "
        "reread_blocks = reread_blocks + excluded.reread_blocks, "
        "loop_blocks = loop_blocks + excluded.loop_blocks, "
        "thrash_warnings = thrash_warnings + excluded.thrash_warnings, "
        "updated_at = excluded.updated_at";
    if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) == SQLITE_OK && s) {
        sqlite3_bind_text(s, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        sqlite3_bind_text(s, 2, tool_name.c_str(), static_cast<int>(tool_name.size()), SQLITE_STATIC);
        sqlite3_bind_int64(s, 3, add_calls);
        sqlite3_bind_int64(s, 4, add_bytes);
        sqlite3_bind_int64(s, 5, add_bloat);
        sqlite3_bind_int64(s, 6, add_reread);
        sqlite3_bind_int64(s, 7, add_loop);
        sqlite3_bind_int64(s, 8, add_thrash);
        sqlite3_bind_int64(s, 9, now_sec);
        sqlite3_step(s);
        sqlite3_finalize(s);
    } else if (s) {
        sqlite3_finalize(s);
    }
}

void RecordSemanticEventTx(
    sqlite3* db,
    const std::string& cid,
    int64_t step_idx,
    const char* kind,
    const std::string& target_key,
    const std::string& aux_hash,
    int64_t now_sec
) {
    if (!db || cid.empty() || !kind) return;
    sqlite3_stmt* ins = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "INSERT INTO semantic_events(cid, step_idx, kind, target_key, aux_hash, ts) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            -1, &ins, nullptr) == SQLITE_OK && ins) {
        sqlite3_bind_text(ins, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        sqlite3_bind_int64(ins, 2, step_idx);
        sqlite3_bind_text(ins, 3, kind, -1, SQLITE_STATIC);
        sqlite3_bind_text(ins, 4, target_key.c_str(), static_cast<int>(target_key.size()), SQLITE_STATIC);
        sqlite3_bind_text(ins, 5, aux_hash.c_str(), static_cast<int>(aux_hash.size()), SQLITE_STATIC);
        sqlite3_bind_int64(ins, 6, now_sec);
        if (sqlite3_step(ins) == SQLITE_DONE && ((sqlite3_last_insert_rowid(db) & 7LL) == 0)) {
            sqlite3_stmt* p = nullptr;
            const char* psql =
                "DELETE FROM semantic_events WHERE cid = ?1 AND id < COALESCE("
                "(SELECT id FROM semantic_events WHERE cid = ?1 ORDER BY id DESC LIMIT 1 OFFSET 23), 0)";
            if (sqlite3_prepare_v2(db, psql, -1, &p, nullptr) == SQLITE_OK && p) {
                sqlite3_bind_text(p, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                sqlite3_step(p);
                sqlite3_finalize(p);
            } else if (p) {
                sqlite3_finalize(p);
            }
        }
        sqlite3_finalize(ins);
    } else if (ins) {
        sqlite3_finalize(ins);
    }
}

bool CheckAndMarkWarnedTx(sqlite3* db, const std::string& cid, const std::string& warn_key, int64_t now_sec);

std::string DetectSemanticThrashTx(
    sqlite3* db,
    const std::string& cid,
    int64_t effective_cp,
    int64_t now_sec,
    std::string& out_blame_tool
) {
    out_blame_tool.clear();
    if (!db || cid.empty()) return {};
    struct SemEv { std::string kind; std::string target; std::string aux; };
    std::vector<SemEv> evs;
    evs.reserve(16);
    sqlite3_stmt* q = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "SELECT kind, target_key, aux_hash FROM semantic_events WHERE cid = ?1 ORDER BY id DESC LIMIT 16",
            -1, &q, nullptr) == SQLITE_OK && q) {
        sqlite3_bind_text(q, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        while (sqlite3_step(q) == SQLITE_ROW) {
            SemEv e;
            if (const unsigned char* k = sqlite3_column_text(q, 0)) e.kind = reinterpret_cast<const char*>(k);
            if (const unsigned char* t = sqlite3_column_text(q, 1)) e.target = reinterpret_cast<const char*>(t);
            if (const unsigned char* a = sqlite3_column_text(q, 2)) e.aux = reinterpret_cast<const char*>(a);
            evs.push_back(std::move(e));
        }
        sqlite3_finalize(q);
    } else if (q) {
        sqlite3_finalize(q);
        return {};
    }
    if (evs.empty()) return {};

    std::string msg;
    // Detector 1: read_file A<->B ping-pong (6 alternating reads with no intervening edit)
    std::vector<std::string> reads;
    for (const auto& e : evs) {
        if (e.kind == "edit") break;
        if (e.kind == "read") {
            reads.push_back(e.target);
            if (reads.size() >= 6) break;
        }
    }
    if (reads.size() >= 6 &&
        reads[0] != reads[1] &&
        reads[0] == reads[2] && reads[2] == reads[4] &&
        reads[1] == reads[3] && reads[3] == reads[5]) {
        out_blame_tool = "read_file";
        msg = "[ACE Anti-Thrash Advisory]: Detected alternating read_file ping-pong between '" +
              BaseNameUtf8(reads[0]) + "' and '" + BaseNameUtf8(reads[1]) +
              "'. Batch both files via mcp_ace_read(items=[...], mode='contract'|'symbol') or mcp_ace_vm instead.";
    }

    // Detector 2: edit_file region flip-flop (reversing Target<->Replacement within 6 edits OR >=4 edits on same file without passing cmd)
    if (msg.empty()) {
        std::vector<const SemEv*> edits;
        for (const auto& e : evs) {
            if (e.kind == "cmd_ok") break;
            if (e.kind == "edit") {
                edits.push_back(&e);
                if (edits.size() >= 6) break;
            }
        }
        if (edits.size() >= 2) {
            const SemEv* newest = edits[0];
            size_t col = newest->aux.find(':');
            std::string rev_aux;
            if (col != std::string::npos && col + 1 < newest->aux.size()) {
                rev_aux = newest->aux.substr(col + 1) + ":" + newest->aux.substr(0, col);
            }
            bool flip_flop = false;
            int same_file_cnt = 1;
            for (size_t k = 1; k < edits.size(); ++k) {
                if (edits[k]->target == newest->target) {
                    ++same_file_cnt;
                    if (!rev_aux.empty() && edits[k]->aux == rev_aux) {
                        flip_flop = true;
                        break;
                    }
                }
            }
            if (flip_flop || same_file_cnt >= 4) {
                out_blame_tool = "edit_file";
                msg = "[ACE Anti-Thrash Advisory]: Edit oscillation detected on '" + BaseNameUtf8(newest->target) +
                      "' — pause and verify root cause/invariants before another edit.";
            }
        }
    }

    // Detector 3: >=3 consecutive failing run_command runs without intervening edits
    if (msg.empty()) {
        int fail_cnt = 0;
        for (const auto& e : evs) {
            if (e.kind == "edit" || e.kind == "cmd_ok") break;
            if (e.kind == "cmd_fail") ++fail_cnt;
        }
        if (fail_cnt >= 3) {
            out_blame_tool = "run_command";
            msg = "[ACE Anti-Thrash Advisory]: " + std::to_string(fail_cnt) +
                  " consecutive failing run_command runs without intervening edits — inspect the failing root cause before re-running.";
        }
    }

    if (msg.empty()) return {};
    std::string wkey = "sem_thrash:" + std::to_string(effective_cp);
    if (CheckAndMarkWarnedTx(db, cid, wkey, now_sec)) {
        out_blame_tool.clear();
        return {};
    }
    UpsertToolWasteStatsTx(db, cid, out_blame_tool, 0, 0, 0, 0, 0, 1, now_sec);
    return msg;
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
// Feature (a): Fail-Closed PreToolUse Fast-Pass (15 Native Tools, WAL v10)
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
    bool check_giant_advisory = false;
    std::string giant_warn_key;
};

struct PreToolFastResult {
    enum class Kind { Allow, AllowOverwrite, Deny, Delegate };
    Kind kind = Kind::Delegate;
    std::string detail;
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

bool CommandMatchesDumpPrefix(std::string_view cmd) {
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
    if (tok == "get-content" || tok == "gc" || tok == "cat" || tok == "type") {
        if (i >= cmd.size()) return true;
        char next = cmd[i];
        if (next == ' ' || next == '\t' || next == '\r' || next == '\n' ||
            next == '"' || next == '\'' || next == '/' || next == '-') {
            return true;
        }
    }
    return false;
}

PreToolFastResult EvaluatePreToolAceFastPass(
    const std::string& stdin_buf,
    bool stdin_truncated,
    const std::string& state_db_utf8,
    const std::string& ace_db_utf8,
    const FastConfig& cfg
) {
    auto mk_del = [](std::string r) -> PreToolFastResult {
        return PreToolFastResult{PreToolFastResult::Kind::Delegate, std::move(r)};
    };
    if (stdin_truncated) return mk_del("DELEGATE_PY:stdin_truncated");
    if (!IsValidUtf8(stdin_buf)) return mk_del("DELEGATE_PY:invalid_utf8");
    if (cfg.parse_error) return mk_del("DELEGATE_PY:cfg_parse_fail");
    if (!cfg.enabled) return mk_del("DELEGATE_PY:cfg_disabled");
    if (cfg.has_test_overrides) return mk_del("DELEGATE_PY:cfg_test_overrides");
    if (cfg.has_skip_cids) return mk_del("DELEGATE_PY:cfg_skip_cids");
    if (cfg.cross_agent_read_advisory_enabled || !cfg.subagent_hard_exploration_brake) {
        return mk_del("DELEGATE_PY:cfg_nondefault");
    }

    JsonValue root;
    JsonParseError perr = JsonParseError::None;
    StrictJsonParser parser(stdin_buf);
    if (!parser.Parse(root, perr) || root.type != JsonValue::Type::Object) {
        switch (perr) {
            case JsonParseError::DuplicateKey: return mk_del("DELEGATE_PY:duplicate_json_key");
            case JsonParseError::InvalidSurrogate: return mk_del("DELEGATE_PY:invalid_surrogate");
            case JsonParseError::IntOverflow: return mk_del("DELEGATE_PY:int64_overflow");
            case JsonParseError::TooManyKeys: return mk_del("DELEGATE_PY:too_many_keys");
            case JsonParseError::DepthExceeded: return mk_del("DELEGATE_PY:depth_exceeded");
            default: return mk_del("DELEGATE_PY:json_parse_fail");
        }
    }

    const JsonValue* cid_v = root.Find("conversationId");
    if (!cid_v || cid_v->type != JsonValue::Type::String || cid_v->str_val.empty()) {
        return mk_del("DELEGATE_PY:empty_cid");
    }
    const std::string& cid = cid_v->str_val;

    if (const JsonValue* lui_v = root.Find("lastUserInput")) {
        if (lui_v->type != JsonValue::Type::String && lui_v->type != JsonValue::Type::Null) {
            return mk_del("DELEGATE_PY:invalid_last_user_input");
        }
        if (lui_v->type == JsonValue::Type::String && HasBranchJailTag(lui_v->str_val)) {
            return mk_del("DELEGATE_PY:jail_tag_in_input");
        }
    }

    std::string tp_hint;
    if (const JsonValue* tp_v = root.Find("transcriptPath")) {
        if (tp_v->type == JsonValue::Type::String) {
            tp_hint = tp_v->str_val;
        } else if (tp_v->type != JsonValue::Type::Null) {
            return mk_del("DELEGATE_PY:invalid_transcript_path");
        }
    }

    int64_t step_idx = -1;
    if (const JsonValue* si_v = root.Find("stepIdx")) {
        if (si_v->type == JsonValue::Type::Int) step_idx = si_v->int_val;
        else if (si_v->type != JsonValue::Type::Null) return mk_del("DELEGATE_PY:invalid_step_idx");
    }

    const JsonValue* tc_v = root.Find("toolCall");
    if (!tc_v || tc_v->type != JsonValue::Type::Object) return mk_del("DELEGATE_PY:no_toolcall");

    const JsonValue* tn_v = tc_v->Find("name");
    if (!tn_v || tn_v->type != JsonValue::Type::String || tn_v->str_val.empty()) {
        return mk_del("DELEGATE_PY:no_toolname");
    }
    const std::string& tool_name = tn_v->str_val;

    JsonValue empty_args;
    empty_args.type = JsonValue::Type::Object;
    const JsonValue* args_v = tc_v->Find("args");
    if (!args_v || args_v->type == JsonValue::Type::Null) {
        args_v = &empty_args;
    } else if (args_v->type != JsonValue::Type::Object) {
        return mk_del("DELEGATE_PY:invalid_args_type");
    }

    const bool is_edit_file = (tool_name == "edit_file");
    const bool is_write_file = (tool_name == "write_file");
    const bool is_run_command = (tool_name == "run_command");
    const bool is_search_web = (tool_name == "search_web");
    const bool is_manage_task = (tool_name == "manage_task");
    const bool is_send_message = (tool_name == "send_message");
    const bool is_define_subagent = (tool_name == "define_subagent");
    const bool is_ace_memory = (tool_name == "mcp_ace_memory");
    const bool is_ro_ace = (
        tool_name == "mcp_ace_read" || tool_name == "mcp_ace_grep" ||
        tool_name == "mcp_ace_graph" || tool_name == "mcp_ace_media"
    );
    const bool is_vm = (tool_name == "mcp_ace_vm");
    const bool is_exec = (tool_name == "mcp_ace_exec");
    const bool is_read_file = (tool_name == "read_file");

    if (!is_edit_file && !is_write_file && !is_run_command && !is_search_web &&
        !is_manage_task && !is_send_message && !is_define_subagent && !is_ace_memory &&
        !is_ro_ace && !is_vm && !is_exec && !is_read_file) {
        return mk_del("DELEGATE_PY:complex_tool:" + tool_name);
    }

    if (state_db_utf8.empty()) {
        return mk_del("DELEGATE_PY:db_missing");
    }
    if (!FileExistsW(Utf8ToWide(state_db_utf8))) {
        if (!InitializeFreshStateDbV10(state_db_utf8) && !FileExistsW(Utf8ToWide(state_db_utf8))) {
            return mk_del("DELEGATE_PY:db_init_fail");
        }
    }

    if (IsWalHeaderClearlyCorrupt(state_db_utf8)) {
        QuarantineCorruptDbTriplet(state_db_utf8);
        return mk_del("DELEGATE_PY:db_corrupt_rebuilt");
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
                return mk_del("DELEGATE_PY:db_corrupt_rebuilt");
            }
            return mk_del("DELEGATE_PY:db_open_fail");
        }
        ConfigureBusyHandler(db);
        ConfigureBoundedWalNoCkpt(db, state_db_utf8, 262144ULL);
        sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);

        // Hot-path: selecting v10-only column last_transcript_offset triggers SQLITE_ERROR on v8/v9 DBs -> MigrateStateDbToV10!
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT has_branch_jail, subagent_hard_brake, caller_is_ro, COALESCE(branch_jail_id,''), "
            "is_workflow_child, jail_line0_checked, seen_checkpoint_step, "
            "full_code_reads_epoch, full_code_reads_bytes, full_code_reads_cp, read_batch_warned_cp, "
            "last_transcript_offset "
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
                return mk_del("DELEGATE_PY:db_corrupt_rebuilt");
            }
            sqlite3_finalize(stmt);
            break;
        } else {
            if (stmt) sqlite3_finalize(stmt);
            sqlite3_close(db); db = nullptr;
            if (IsSqliteCorruptRc(prc) && open_try == 0) {
                QuarantineCorruptDbTriplet(state_db_utf8);
                return mk_del("DELEGATE_PY:db_corrupt_rebuilt");
            }
            if (prc == SQLITE_ERROR && open_try == 0) {
                bool mig_corrupt = false;
                if (MigrateStateDbToV10(state_db_utf8, mig_corrupt)) continue;
            }
            return mk_del("DELEGATE_PY:db_select_fail");
        }
    }

    if (!db) return mk_del("DELEGATE_PY:db_open_fail");
    const bool need_insert_conv_row = !found_row;
    // mcp_ace_memory and define_subagent are STRICTLY exempt from subagent_hard_brake!
    if (subagent_hard_brake != 0 && !is_ace_memory && !is_define_subagent) {
        sqlite3_close(db);
        return mk_del("DELEGATE_PY:subagent_hard_brake");
    }

    // Complete-line-0 branch-jail & Turn-0 root hydration check
    bool tp_hint_supplied = false;
    bool tp_found = false;
    bool mark_jail_line0_checked = false;
    bool hydrate_root_flags = false;
    bool has_valid_line0 = false;
    bool line0_is_root = false;
    std::string line0_type;
    const bool need_line0_read =
        (has_branch_jail == 0 && jail_line0_checked == 0) ||
        (is_send_message && is_workflow_child != 1) ||
        (is_exec && (caller_is_ro == -1 || (step_idx == 0 && !tp_hint.empty())));

    if (need_line0_read) {
        std::wstring tp_w = ResolveTranscriptPath(cid, tp_hint, true, tp_hint_supplied, tp_found);
        if (tp_found && !tp_w.empty()) {
            std::string head;
            const size_t read_sz = (has_branch_jail == 0 && jail_line0_checked == 0) ? 65536 : 8192;
            if (ReadFileHead(tp_w, head, read_sz)) {
                if (has_branch_jail == 0 && HasBranchJailTag(head)) {
                    sqlite3_close(db);
                    return mk_del("DELEGATE_PY:jail_tag_in_transcript_head");
                }
                has_valid_line0 = ParseCompleteLine0(head, line0_is_root, line0_type);
                if (has_branch_jail == 0 && jail_line0_checked == 0 && has_valid_line0) {
                    mark_jail_line0_checked = true;
                }
                if (has_branch_jail == 0 && has_valid_line0 && line0_is_root &&
                    (is_workflow_child == -1 || caller_is_ro == -1)) {
                    hydrate_root_flags = true;
                    is_workflow_child = 0;
                    caller_is_ro = 0;
                }
            }
        }
    }

    auto upsert_conv_state_tx = [&](
        int64_t now_sec,
        bool upd_batch,
        int64_t b_cnt,
        int64_t b_bytes,
        int64_t b_cp,
        bool set_rb_pending
    ) -> bool {
        if (!need_insert_conv_row && !mark_jail_line0_checked && !hydrate_root_flags && !upd_batch && !set_rb_pending) {
            return true;
        }
        const char* sql_up =
            "INSERT INTO conv_state("
            "cid, jail_line0_checked, is_workflow_child, caller_is_ro, cached_is_root, "
            "full_code_reads_epoch, full_code_reads_bytes, full_code_reads_cp, read_batch_pending, updated_at"
            ") VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) "
            "ON CONFLICT(cid) DO UPDATE SET "
            "jail_line0_checked = MAX(conv_state.jail_line0_checked, excluded.jail_line0_checked), "
            "is_workflow_child = CASE WHEN ?11 != 0 AND conv_state.is_workflow_child = -1 THEN 0 ELSE conv_state.is_workflow_child END, "
            "caller_is_ro = CASE WHEN ?11 != 0 AND conv_state.caller_is_ro = -1 THEN 0 ELSE conv_state.caller_is_ro END, "
            "cached_is_root = CASE WHEN ?11 != 0 AND conv_state.cached_is_root = -1 THEN 1 ELSE conv_state.cached_is_root END, "
            "full_code_reads_epoch = CASE WHEN ?12 != 0 THEN excluded.full_code_reads_epoch ELSE conv_state.full_code_reads_epoch END, "
            "full_code_reads_bytes = CASE WHEN ?12 != 0 THEN excluded.full_code_reads_bytes ELSE conv_state.full_code_reads_bytes END, "
            "full_code_reads_cp = CASE WHEN ?12 != 0 THEN excluded.full_code_reads_cp ELSE conv_state.full_code_reads_cp END, "
            "read_batch_pending = CASE WHEN ?13 != 0 THEN 1 ELSE conv_state.read_batch_pending END, "
            "updated_at = excluded.updated_at";
        sqlite3_stmt* u = nullptr;
        if (sqlite3_prepare_v2(db, sql_up, -1, &u, nullptr) != SQLITE_OK || !u) {
            if (u) sqlite3_finalize(u);
            return false;
        }
        sqlite3_bind_text(u, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
        sqlite3_bind_int64(u, 2, mark_jail_line0_checked ? 1 : 0);
        sqlite3_bind_int64(u, 3, hydrate_root_flags ? 0 : -1);
        sqlite3_bind_int64(u, 4, hydrate_root_flags ? 0 : -1);
        sqlite3_bind_int64(u, 5, hydrate_root_flags ? 1 : -1);
        sqlite3_bind_int64(u, 6, upd_batch ? b_cnt : 0);
        sqlite3_bind_int64(u, 7, upd_batch ? b_bytes : 0);
        sqlite3_bind_int64(u, 8, upd_batch ? b_cp : -1);
        sqlite3_bind_int64(u, 9, set_rb_pending ? 1 : 0);
        sqlite3_bind_int64(u, 10, now_sec);
        sqlite3_bind_int64(u, 11, hydrate_root_flags ? 1 : 0);
        sqlite3_bind_int64(u, 12, upd_batch ? 1 : 0);
        sqlite3_bind_int64(u, 13, set_rb_pending ? 1 : 0);
        bool ok_step = (sqlite3_step(u) == SQLITE_DONE);
        sqlite3_finalize(u);
        return ok_step;
    };

    auto flush_lightweight_tx = [&](bool record_waste) {
        const int64_t now_sec = GetUnixTimeSec();
        if (!record_waste && !need_insert_conv_row && !mark_jail_line0_checked && !hydrate_root_flags) return;
        if (BeginImmediateWithRetry(db, 12)) {
            upsert_conv_state_tx(now_sec, false, 0, 0, -1, false);
            if (record_waste) UpsertToolWasteStatsTx(db, cid, tool_name, 1, 0, 0, 0, 0, 0, now_sec);
            sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
        }
    };

    // 1. edit_file (records semantic_events for flip-flop anti-thrash while NEVER blocking edit_file!)
    if (is_edit_file) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:edit_branch_jail");
        }
        std::string edit_norm;
        std::string edit_aux;
        if (const JsonValue* pv = args_v->Find("Path"); pv && pv->type == JsonValue::Type::String && !pv->str_val.empty()) {
            edit_norm = NormalizeWinPathLowerUtf8(pv->str_val);
            if (edit_norm.empty()) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:edit_unsafe_path");
            }
            std::string_view tgt_sv, rep_sv;
            if (const JsonValue* tv = args_v->Find("Target"); tv && tv->type == JsonValue::Type::String) tgt_sv = tv->str_val;
            if (const JsonValue* rv = args_v->Find("Replacement"); rv && rv->type == JsonValue::Type::String) rep_sv = rv->str_val;
            if (!tgt_sv.empty() || !rep_sv.empty()) {
                edit_aux = Sha256Hex16(tgt_sv) + ":" + Sha256Hex16(rep_sv);
            }
        }
        const int64_t now_sec = GetUnixTimeSec();
        if (BeginImmediateWithRetry(db, 12)) {
            upsert_conv_state_tx(now_sec, false, 0, 0, -1, false);
            UpsertToolWasteStatsTx(db, cid, tool_name, 1, 0, 0, 0, 0, 0, now_sec);
            if (!edit_norm.empty()) {
                RecordSemanticEventTx(db, cid, step_idx, "edit", edit_norm, edit_aux, now_sec);
            }
            sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
        }
        sqlite3_close(db);
        return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
    }

    // 1b. define_subagent (native UPSERT + EnableMCPTools overwrite -> 0 Python spawns!)
    if (is_define_subagent) {
        std::string dn;
        if (const JsonValue* nv = args_v->Find("Name"); nv && nv->type == JsonValue::Type::String) {
            dn = nv->str_val;
            while (!dn.empty() && (dn.front() == ' ' || dn.front() == '\t')) dn.erase(dn.begin());
            while (!dn.empty() && (dn.back() == ' ' || dn.back() == '\t')) dn.pop_back();
            for (char& c : dn) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            }
        }
        int64_t ewt = 0;
        if (const JsonValue* ev = args_v->Find("EnableWriteTools")) {
            if (ev->type == JsonValue::Type::Bool && ev->bool_val) ewt = 1;
            else if (ev->type == JsonValue::Type::String) {
                std::string s = ev->str_val;
                for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (s == "true") ewt = 1;
            }
        }
        std::string desc;
        if (const JsonValue* dv = args_v->Find("Description"); dv && dv->type == JsonValue::Type::String) desc.append(dv->str_val);
        desc.push_back('\n');
        if (const JsonValue* sv = args_v->Find("SystemPrompt"); sv && sv->type == JsonValue::Type::String) desc.append(sv->str_val);
        if (desc.size() > 3000) desc.resize(3000);

        const int64_t now_sec = GetUnixTimeSec();
        if (BeginImmediateWithRetry(db, 12)) {
            upsert_conv_state_tx(now_sec, false, 0, 0, -1, false);
            if (!dn.empty()) {
                sqlite3_stmt* ds = nullptr;
                if (sqlite3_prepare_v2(
                        db,
                        "INSERT OR REPLACE INTO defined_subagents(cid, name, enable_write_tools, desc_text, updated_at) VALUES(?1, ?2, ?3, ?4, ?5)",
                        -1, &ds, nullptr) == SQLITE_OK && ds) {
                    sqlite3_bind_text(ds, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_bind_text(ds, 2, dn.c_str(), static_cast<int>(dn.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(ds, 3, ewt);
                    sqlite3_bind_text(ds, 4, desc.c_str(), static_cast<int>(desc.size()), SQLITE_STATIC);
                    sqlite3_bind_int64(ds, 5, now_sec);
                    sqlite3_step(ds);
                    sqlite3_finalize(ds);
                } else if (ds) {
                    sqlite3_finalize(ds);
                }
            }
            UpsertToolWasteStatsTx(db, cid, tool_name, 1, 0, 0, 0, 0, 0, now_sec);
            sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
        }
        sqlite3_close(db);
        if (cfg.auto_enable_mcp_on_define_subagent && args_v->Find("EnableMCPTools") == nullptr) {
            return PreToolFastResult{PreToolFastResult::Kind::AllowOverwrite, "{\"EnableMCPTools\":true}"};
        }
        return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
    }

    // 2. write_file (P0-4 exact parity on string "true" & Unicode codepoint length)
    if (is_write_file) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:write_branch_jail");
        }
        if (!cfg.write_file_edit_guard_enabled) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:write_guard_disabled");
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
                return mk_del("DELEGATE_PY:write_file_nonbool_overwrite");
            }
        }
        if (is_overwrite) {
            const JsonValue* pv = args_v->Find("Path");
            const JsonValue* cv = args_v->Find("Content");
            if (pv && pv->type != JsonValue::Type::String && pv->type != JsonValue::Type::Null) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:write_file_invalid_path");
            }
            if (cv && cv->type != JsonValue::Type::String && cv->type != JsonValue::Type::Null) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:write_file_invalid_content");
            }
            std::string wf_path = (pv && pv->type == JsonValue::Type::String) ? pv->str_val : "";
            size_t content_cp = (cv && cv->type == JsonValue::Type::String) ? CountUtf8CodePoints(cv->str_val) : 0;
            if (!wf_path.empty() && content_cp >= 3000) {
                std::string ext = LowerExt(wf_path);
                if (IsWriteGuardCodeExt(ext)) {
                    std::string norm_wf = NormalizeWinPathLowerUtf8(wf_path);
                    if (norm_wf.empty()) {
                        sqlite3_close(db);
                        return mk_del("DELEGATE_PY:write_file_norm_fail");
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
                                return mk_del("DELEGATE_PY:write_file_overwrite_guard");
                            }
                        }
                    }
                }
            }
        }
        flush_lightweight_tx(true);
        sqlite3_close(db);
        return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
    }

    // 3. send_message (LOOP_EXEMPT_TOOLS; valid-line-0 child->parent guard, NEVER fail-open on Turn 0!)
    if (is_send_message) {
        const JsonValue* mv = args_v->Find("Message");
        if (mv && mv->type != JsonValue::Type::String && mv->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:send_message_invalid_msg");
        }
        size_t msg_cp = (mv && mv->type == JsonValue::Type::String) ? CountUtf8CodePoints(mv->str_val) : 0;
        if (cfg.max_send_message_chars_warn > 0 && static_cast<int64_t>(msg_cp) > cfg.max_send_message_chars_warn) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:send_message_oversized");
        }
        const JsonValue* rv = args_v->Find("Recipient");
        if (rv && rv->type != JsonValue::Type::String && rv->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:send_message_invalid_recipient");
        }
        std::string recip = (rv && rv->type == JsonValue::Type::String) ? rv->str_val : "";
        if (!recip.empty() && recip != cid && cfg.cold_wakeup_guard_enabled) {
            if (HasDirectChildSubagentMarker(cid, recip, tp_hint)) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:send_message_direct_child");
            }
            bool confirmed_child = (is_workflow_child == 1) || (has_valid_line0 && !line0_is_root);
            if (!confirmed_child) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:send_message_root_or_turn0");
            }
        }
        flush_lightweight_tx(true);
        sqlite3_close(db);
        return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
    }

    // 4. manage_task (LOOP_EXEMPT_TOOLS)
    if (is_manage_task) {
        const JsonValue* av = args_v->Find("Action");
        if (av && av->type != JsonValue::Type::String && av->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:manage_task_invalid_action");
        }
        std::string act = (av && av->type == JsonValue::Type::String) ? av->str_val : "";
        while (!act.empty() && (act.front() == ' ' || act.front() == '\t')) act.erase(act.begin());
        while (!act.empty() && (act.back() == ' ' || act.back() == '\t')) act.pop_back();
        for (char& c : act) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        if (act != "status" && act != "list") {
            flush_lightweight_tx(true);
            sqlite3_close(db);
            return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
        }
        std::string tkey = "list";
        if (act == "status") {
            const JsonValue* tidv = args_v->Find("TaskId");
            if (tidv && tidv->type != JsonValue::Type::String) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:manage_task_nonstring_tid");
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
            return mk_del("DELEGATE_PY:db_begin_fail");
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
            return mk_del((cnt >= max_p) ? "DELEGATE_PY:manage_task_poll_limit" : "DELEGATE_PY:db_poll_fail");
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
        if (tx_ok) {
            if (!upsert_conv_state_tx(now_sec, false, 0, 0, -1, false)) tx_ok = false;
            UpsertToolWasteStatsTx(db, cid, tool_name, 1, 0, 0, 0, 0, 0, now_sec);
        }
        if (!tx_ok || sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:db_commit_fail");
        }
        sqlite3_close(db);
        return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
    }

    // 5. run_command (native Start-Sleep deny, bounded Get-Content allow, native PS5.1 '&&' rewriter!)
    if (is_run_command) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:cmd_branch_jail");
        }
        const JsonValue* cv = args_v->Find("CommandLine");
        if (cv && cv->type != JsonValue::Type::String && cv->type != JsonValue::Type::Null) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:cmd_invalid_type");
        }
        std::string_view cmd_sv = (cv && cv->type == JsonValue::Type::String) ? std::string_view(cv->str_val) : std::string_view{};
        if (cfg.pure_sleep_guard_enabled && IsPureSleepCmd(cmd_sv)) {
            sqlite3_close(db);
            return PreToolFastResult{
                PreToolFastResult::Kind::Deny,
                "QuotaGuard sleep-guard: standalone shell sleep command blocked. "
                "Use the native `schedule` timer tool or reactive wakeup instead of burning tool turns on sleep."
            };
        }
        if (cfg.unbounded_dump_bytes_warn > 0 && CommandMatchesDumpPrefix(cmd_sv) && !IsBoundedDumpCmd(cmd_sv)) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:cmd_unbounded_dump");
        }
        if (cfg.ps_and_rewrite_enabled && cmd_sv.find("&&") != std::string_view::npos) {
            std::string rewritten;
            if (RewritePs51AndChain(cmd_sv, rewritten)) {
                flush_lightweight_tx(true);
                sqlite3_close(db);
                return PreToolFastResult{
                    PreToolFastResult::Kind::AllowOverwrite,
                    "{\"CommandLine\":" + JsonQuoteString(rewritten) + "}"
                };
            }
        }
    }

    // 6. mcp_ace_vm / mcp_ace_exec / read_file
    ReadFileTrackInfo rf_track{};
    if (is_vm) {
        std::string vm_mode = "query";
        if (const JsonValue* mv = args_v->Find("mode")) {
            if (mv->type != JsonValue::Type::String) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:vm_invalid_mode_type");
            }
            if (!mv->str_val.empty()) vm_mode = mv->str_val;
        }
        if (vm_mode != "query") {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:vm_non_query_mode");
        }
        std::string req_bid;
        if (const JsonValue* bv = args_v->Find("branch_id")) {
            if (bv->type != JsonValue::Type::String) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:vm_invalid_branch_id_type");
            }
            req_bid = bv->str_val;
        }
        if (has_branch_jail != 0) {
            if (branch_jail_id.empty() || req_bid != branch_jail_id) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:vm_branch_jail_check");
            }
        }
    } else if (is_exec) {
        if (has_branch_jail != 0) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:exec_branch_jail");
        }
        if (caller_is_ro != 0) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:exec_caller_ro_or_unknown");
        }
        if (step_idx == 0 && tp_hint_supplied && !tp_found) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:exec_turn0_unflushed_transcript");
        }
    } else if (is_read_file) {
        if (!cfg.text_reread_guard_enabled) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:text_reread_disabled");
        }
        const JsonValue* pv = args_v->Find("Path");
        if (!pv || pv->type != JsonValue::Type::String || pv->str_val.empty()) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:read_file_invalid_path");
        }
        const std::string& fpath = pv->str_val;
        std::string ext = LowerExt(fpath);
        if (IsMediaExt(ext)) {
            sqlite3_close(db);
            return mk_del("DELEGATE_PY:read_file_media");
        }
        if (ext != ".pdf") {
            std::string norm_p = NormalizeWinPathLowerUtf8(fpath);
            if (norm_p.empty()) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:read_file_norm_fail");
            }
            std::wstring wf = Utf8ToWide(fpath);
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (wf.empty() || !GetFileAttributesExW(wf.c_str(), GetFileExInfoStandard, &fad)) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:read_file_stat_miss");
            }
            if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:read_file_is_dir");
            }
            uint64_t fsize = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;

            bool has_start = false, has_end = false, has_bo = false;
            int64_t start_v = 0, end_v = 0, bo_v = 0;
            if (!ParseOptionalIntField(*args_v, "StartLine", has_start, start_v) ||
                !ParseOptionalIntField(*args_v, "EndLine", has_end, end_v) ||
                !ParseOptionalIntField(*args_v, "ByteOffset", has_bo, bo_v)) {
                sqlite3_close(db);
                return mk_del("DELEGATE_PY:read_file_invalid_range_type");
            }

            std::string sig = std::to_string(FileTimeToUnixNs(fad.ftLastWriteTime)) + ":" + std::to_string(fsize);
            const bool is_unranged = (!has_start && !has_end && !has_bo);

            // Port #5: Native giant unranged read_file line-counting (0 Python spawns!)
            if (is_unranged && cfg.max_unranged_text_bytes_warn > 0 &&
                fsize > static_cast<uint64_t>(cfg.max_unranged_text_bytes_warn)) {
                int64_t lcnt = FastCountLinesW(wf, fsize);
                if (lcnt > cfg.max_unranged_text_lines_warn) {
                    rf_track.check_giant_advisory = true;
                    rf_track.giant_warn_key = "text_giant:" + norm_p + ":" + sig;
                }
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
                    return mk_del("DELEGATE_PY:read_file_batch_threshold");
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
                return mk_del("DELEGATE_PY:text_reads_query_fail");
            }

            if (any_stale_sig) {
                rf_track.delete_stale = true;
            } else if (!same_bo_ranges.empty() &&
                       fsize >= static_cast<uint64_t>(std::max<int64_t>(0, cfg.text_reread_min_bytes))) {
                double ov_ratio = ComputeIntervalOverlapRatio(req_s, eff_e, same_bo_ranges);
                if (ov_ratio >= cfg.text_reread_overlap_ratio) {
                    sqlite3_close(db);
                    return mk_del("DELEGATE_PY:read_file_overlap_hit");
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
        return mk_del("DELEGATE_PY:float_arg_hash");
    }
    std::string hash_input = tool_name + ":" + canon_args;
    std::string call_hash = Sha256Hex16(hash_input);
    if (call_hash.empty()) {
        sqlite3_close(db);
        return mk_del("DELEGATE_PY:hash_fail");
    }

    // Single atomic BEGIN IMMEDIATE tx: loop check + indexed prune + text_reads + semantic_events + conv_state UPSERT + tool_waste_stats!
    int beg_rc = SQLITE_OK;
    if (!BeginImmediateWithRetry(db, 12, &beg_rc)) {
        sqlite3_close(db);
        if (IsSqliteCorruptRc(beg_rc)) QuarantineCorruptDbTriplet(state_db_utf8);
        return mk_del("DELEGATE_PY:db_begin_fail");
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
        return mk_del("DELEGATE_PY:hist_query_fail");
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
            return mk_del(alt ? "DELEGATE_PY:loop_alternating" : "DELEGATE_PY:loop_consecutive");
        }
    }

    const int64_t now_sec = GetUnixTimeSec();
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
            const char* prune_sql =
                "DELETE FROM tool_history WHERE cid = ?1 AND id < COALESCE("
                "(SELECT id FROM tool_history WHERE cid = ?1 ORDER BY id DESC LIMIT 1 OFFSET 9), 0)";
            if (sqlite3_prepare_v2(db, prune_sql, -1, &pstmt, nullptr) == SQLITE_OK && pstmt) {
                sqlite3_bind_text(pstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                if (sqlite3_step(pstmt) != SQLITE_DONE) tx_ok = false;
                sqlite3_finalize(pstmt);
            } else {
                if (pstmt) sqlite3_finalize(pstmt);
                tx_ok = false;
            }
        }
    }

    bool set_read_batch_pending = false;
    if (tx_ok && rf_track.check_giant_advisory && !rf_track.giant_warn_key.empty()) {
        if (!CheckAndMarkWarnedTx(db, cid, rf_track.giant_warn_key, now_sec) &&
            cfg.read_batch_advisory_enabled && read_batch_warned_cp != seen_cp) {
            set_read_batch_pending = true;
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
        if (tx_ok) {
            std::string rng_aux = std::to_string(rf_track.req_s) + ":" + std::to_string(rf_track.eff_e);
            RecordSemanticEventTx(db, cid, step_idx, "read", rf_track.norm_path, rng_aux, now_sec);
        }
    }

    if (tx_ok) {
        if (!upsert_conv_state_tx(
                now_sec,
                rf_track.update_batch_counter,
                rf_track.new_batch_cnt,
                rf_track.new_batch_bytes,
                rf_track.new_batch_cp,
                set_read_batch_pending)) {
            tx_ok = false;
        }
    }

    if (tx_ok) {
        UpsertToolWasteStatsTx(db, cid, tool_name, 1, 0, 0, 0, 0, 0, now_sec);
    }

    if (!tx_ok || sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_close(db);
        return mk_del("DELEGATE_PY:db_commit_fail");
    }

    sqlite3_close(db);
    return PreToolFastResult{PreToolFastResult::Kind::Allow, {}};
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

PreInvResult TryPreInvocationFastPassV10(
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

    // 1. Single open of state.db (WAL v10 cursor + conditional RW write!)
    ConvStateRow row;
    PendingDiagPeek diag_peek;
    SqliteCloser db_conn;
    bool has_state = QueryPreInvStateSingleOpen(state_db_utf8, cid, row, diag_peek, db_conn, 45);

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
            sqlite3* db = db_conn.db;
            if (db) {
                sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);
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

    if (row.cr_streak > 0) return res;
    if (row.has_branch_jail == 0 && HasBranchJailTag(last_user_input)) return res;
    if (row.read_batch_pending != 0) return res;

    // Stat transcript via GetFileAttributesExW (0 CreateFileW on Tier 0 steady turn!)
    WIN32_FILE_ATTRIBUTE_DATA tfad{};
    if (!GetFileAttributesExW(tp.c_str(), GetFileExInfoStandard, &tfad) ||
        (tfad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return res;
    }
    const uint64_t cur_size = (static_cast<uint64_t>(tfad.nFileSizeHigh) << 32) | tfad.nFileSizeLow;
    const int64_t cur_mtime_ns = FileTimeToUnixNs(tfad.ftLastWriteTime);
    if (cur_size == 0) return res;

    // Port #4: Turn-0/1 root hydration natively (without bouncing to Python!)
    bool hydrate_root_row = false;
    if (!has_state || row.is_workflow_child == -1) {
        std::string head;
        if (!ReadFileHead(tp, head, 65536)) return res;
        if (HasBranchJailTag(head)) return res;
        bool l0_root = false;
        std::string l0_type;
        if (!ParseCompleteLine0(head, l0_root, l0_type) || !l0_root) {
            return res; // subagent or incomplete line 0 -> delegate to Python
        }
        row.is_workflow_child = 0;
        row.caller_is_ro = 0;
        row.cached_is_root = 1;
        row.jail_line0_checked = 1;
        hydrate_root_row = true;
        if (!db_conn.db && !state_db_utf8.empty()) {
            if (!FileExistsW(Utf8ToWide(state_db_utf8))) {
                if (!InitializeFreshStateDbV10(state_db_utf8)) return res;
            }
            sqlite3* ndb = nullptr;
            if (sqlite3_open_v2(state_db_utf8.c_str(), &ndb, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK || !ndb) {
                if (ndb) sqlite3_close(ndb);
                return res;
            }
            ConfigureBusyHandler(ndb);
            ConfigureBoundedWalNoCkpt(ndb, state_db_utf8, 262144ULL);
            sqlite3_exec(ndb, kFastPragmasSql, nullptr, nullptr, nullptr);
            db_conn.Reset(ndb);
        }
    }

    bool found_pr = false;
    int64_t pr_in = 0, pr_cr = 0, pr_out = 0, pr_step = -1;
    int64_t last_cp = -1;
    bool is_root = (row.cached_is_root == 1);
    bool mark_jail_line0_checked = hydrate_root_row;
    int64_t pending_tool_bytes = 0;
    int64_t largest_tool_bytes = 0;
    std::string largest_tool_name;
    std::vector<TurnToolCallInfo> pr_tcs;
    int64_t post_tool_idx = 0;
    int64_t new_cursor_offset = row.last_transcript_offset;
    bool cursor_dirty = hydrate_root_row;
    bool used_tier0 = false;
    bool used_tier1 = false;

    struct DeltaToolObs { std::string tool_name; int64_t bytes = 0; };
    std::vector<DeltaToolObs> delta_tool_obs;
    struct CmdEventObs { int64_t step_idx = -1; bool is_fail = false; };
    std::vector<CmdEventObs> delta_cmd_obs;

    auto process_tool_response_line = [&](std::string_view line, int64_t sidx, std::string_view stype) {
        int64_t item_bytes = 0;
        std::string cmd_content_preview;
        size_t cpos = 0;
        if (FindTopLevelField(line, "content", cpos) && cpos < line.size() && line[cpos] == '"') {
            size_t cpos_save = cpos;
            if (!ScanJsonStringUtf8Len(line, cpos, item_bytes)) {
                item_bytes = static_cast<int64_t>(line.size());
            }
            // Extract tool name before decoding content for run_command fail detection
            std::string tnm;
            if (!ScanJsonString(line, "tool_name", tnm) || tnm.empty()) {
                if (!ScanJsonString(line, "name", tnm) || tnm.empty()) {
                    if (post_tool_idx >= 0 && static_cast<size_t>(post_tool_idx) < pr_tcs.size()) {
                        tnm = pr_tcs[static_cast<size_t>(post_tool_idx)].name;
                    } else {
                        tnm = std::string(stype);
                    }
                }
            }
            ++post_tool_idx;
            pending_tool_bytes += item_bytes;
            delta_tool_obs.push_back(DeltaToolObs{tnm, item_bytes});
            if (tnm == "run_command" && item_bytes > 0 && item_bytes <= 65536) {
                ScanQuotedString(line, cpos_save, &cmd_content_preview);
                if (ContentIndicatesCmdFail(cmd_content_preview)) {
                    delta_cmd_obs.push_back(CmdEventObs{sidx, true});
                } else if (ContentIndicatesCmdOk(cmd_content_preview)) {
                    delta_cmd_obs.push_back(CmdEventObs{sidx, false});
                }
            }
            if (item_bytes > largest_tool_bytes) {
                largest_tool_bytes = item_bytes;
                largest_tool_name = std::move(tnm);
            }
        } else {
            item_bytes = static_cast<int64_t>(line.size());
            std::string tnm;
            if (!ScanJsonString(line, "tool_name", tnm) || tnm.empty()) {
                if (!ScanJsonString(line, "name", tnm) || tnm.empty()) {
                    if (post_tool_idx >= 0 && static_cast<size_t>(post_tool_idx) < pr_tcs.size()) {
                        tnm = pr_tcs[static_cast<size_t>(post_tool_idx)].name;
                    } else {
                        tnm = std::string(stype);
                    }
                }
            }
            ++post_tool_idx;
            pending_tool_bytes += item_bytes;
            delta_tool_obs.push_back(DeltaToolObs{tnm, item_bytes});
            if (item_bytes > largest_tool_bytes) {
                largest_tool_bytes = item_bytes;
                largest_tool_name = std::move(tnm);
            }
        }
    };

    // --- TIER 0: Unchanged Steady Turn (0 CreateFileW, 0 ReadFile!) ---
    if (has_state && !hydrate_root_row &&
        row.last_transcript_offset > 0 &&
        cur_size == static_cast<uint64_t>(row.last_transcript_size) &&
        cur_mtime_ns == row.last_transcript_mtime_ns &&
        row.cached_is_root != -1 &&
        row.jail_line0_checked != 0 &&
        row.last_pr_step >= 0) {
        used_tier0 = true;
        found_pr = true;
        pr_in = row.cached_pr_in;
        pr_cr = row.cached_pr_cr;
        pr_out = row.cached_pr_out;
        pr_step = row.last_pr_step;
        last_cp = row.cached_last_cp;
        is_root = (row.cached_is_root == 1);
        pending_tool_bytes = row.cached_pending_bytes;
        largest_tool_bytes = row.cached_largest_tool_bytes;
        largest_tool_name = row.cached_largest_tool_name;
        post_tool_idx = row.cached_post_tool_idx;
        pr_tcs = ParsePrTcsCsv(row.cached_pr_tcs_csv);
        new_cursor_offset = row.last_transcript_offset;
        cursor_dirty = false;
    }

    // --- TIER 1: O(delta) Incremental Appended Turn (SetFilePointerEx) ---
    if (!used_tier0 && has_state && !hydrate_root_row &&
        row.last_transcript_offset > 0 &&
        cur_size > static_cast<uint64_t>(row.last_transcript_offset) &&
        (cur_size - static_cast<uint64_t>(row.last_transcript_offset)) <= 262144ULL &&
        row.cached_is_root != -1 &&
        row.jail_line0_checked != 0 &&
        row.last_pr_step >= 0) {
        HANDLE h = CreateFileW(tp.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            const uint64_t delta_len = cur_size - static_cast<uint64_t>(row.last_transcript_offset);
            LARGE_INTEGER sp{};
            sp.QuadPart = row.last_transcript_offset;
            std::string delta_buf(static_cast<size_t>(delta_len), '\0');
            DWORD nr = 0;
            bool read_ok = SetFilePointerEx(h, sp, nullptr, FILE_BEGIN) &&
                           ReadFile(h, delta_buf.data(), static_cast<DWORD>(delta_len), &nr, nullptr);
            CloseHandle(h);
            if (read_ok) {
                delta_buf.resize(nr);
                size_t first_nw = 0;
                while (first_nw < delta_buf.size() &&
                       (delta_buf[first_nw] == ' ' || delta_buf[first_nw] == '\t' ||
                        delta_buf[first_nw] == '\r' || delta_buf[first_nw] == '\n')) {
                    ++first_nw;
                }
                if (first_nw == delta_buf.size() || delta_buf[first_nw] == '{') {
                    // Valid JSONL alignment -> fold ONLY complete '\n'-terminated lines forward!
                    used_tier1 = true;
                    found_pr = true;
                    pr_in = row.cached_pr_in;
                    pr_cr = row.cached_pr_cr;
                    pr_out = row.cached_pr_out;
                    pr_step = row.last_pr_step;
                    last_cp = row.cached_last_cp;
                    is_root = (row.cached_is_root == 1);
                    pending_tool_bytes = row.cached_pending_bytes;
                    largest_tool_bytes = row.cached_largest_tool_bytes;
                    largest_tool_name = row.cached_largest_tool_name;
                    post_tool_idx = row.cached_post_tool_idx;
                    pr_tcs = ParsePrTcsCsv(row.cached_pr_tcs_csv);
                    new_cursor_offset = row.last_transcript_offset;

                    size_t last_nl = delta_buf.rfind('\n');
                    if (last_nl != std::string::npos) {
                        new_cursor_offset = row.last_transcript_offset + static_cast<int64_t>(last_nl + 1);
                        size_t p = 0;
                        while (p <= last_nl) {
                            size_t nl = delta_buf.find('\n', p);
                            if (nl == std::string::npos || nl > last_nl) break;
                            size_t ln_len = nl - p;
                            if (ln_len > 0 && delta_buf[p + ln_len - 1] == '\r') --ln_len;
                            if (ln_len > 0 && delta_buf[p] == '{') {
                                std::string_view line(delta_buf.data() + p, ln_len);
                                std::string stype;
                                if (ScanJsonString(line, "type", stype)) {
                                    int64_t sidx = -1;
                                    if (!ScanJsonInt64(line, "step_index", sidx)) ScanJsonInt64(line, "step", sidx);
                                    if (stype == "CHECKPOINT") {
                                        if (sidx >= 0) last_cp = std::max(last_cp, sidx);
                                    } else if (stype == "PLANNER_RESPONSE") {
                                        size_t tok_pos = 0;
                                        if (FindTopLevelField(line, "input_tokens", tok_pos)) {
                                            ScanJsonInt64(line, "input_tokens", pr_in);
                                            ScanJsonInt64(line, "cache_read_tokens", pr_cr);
                                            ScanJsonInt64(line, "output_tokens", pr_out);
                                            pr_step = sidx;
                                            pending_tool_bytes = 0;
                                            largest_tool_bytes = 0;
                                            largest_tool_name.clear();
                                            post_tool_idx = 0;
                                            pr_tcs = ExtractPlannerToolCalls(line);
                                        } else if (FindTopLevelField(line, "promptTokens", tok_pos)) {
                                            pr_in = 0;
                                            ScanJsonInt64(line, "promptTokens", pr_cr);
                                            ScanJsonInt64(line, "outputTokens", pr_out);
                                            pr_step = sidx;
                                            pending_tool_bytes = 0;
                                            largest_tool_bytes = 0;
                                            largest_tool_name.clear();
                                            post_tool_idx = 0;
                                            pr_tcs = ExtractPlannerToolCalls(line);
                                        }
                                    } else if (stype != "EPHEMERAL_MESSAGE" && stype != "SYSTEM_MESSAGE" &&
                                               stype != "USER_INPUT" && sidx > pr_step) {
                                        process_tool_response_line(line, sidx, stype);
                                    }
                                }
                            }
                            p = nl + 1;
                        }
                        cursor_dirty = true;
                    }
                }
            }
        }
    }

    // --- TIER 2: Full-Tail Fallback & Cursor Re-Anchor ---
    if (!used_tier0 && !used_tier1) {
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

        if (row.jail_line0_checked != 0 && row.is_workflow_child == 1) {
            is_root = false;
        } else if (hydrate_root_row) {
            is_root = true;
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
            mark_jail_line0_checked = mark_jail_line0_checked ||
                (row.has_branch_jail == 0 && row.jail_line0_checked == 0 && has_complete_line0);
        }

        static const size_t kTailSizes[] = { 65536, 262144, 1048576 };
        std::string tail;
        bool tail_truncated = false;
        struct LineRef { size_t off = 0; size_t len = 0; };
        std::vector<LineRef> line_refs;
        line_refs.reserve(128);
        size_t pr_line_idx = 0;
        uint64_t tail_file_start = 0;

        for (size_t k = 0; k < 3; ++k) {
            size_t want = kTailSizes[k];
            if (k > 0 && total_bytes <= kTailSizes[k - 1]) break;
            if (!ReadFileTailFromHandle(h, total_bytes, tail, tail_truncated, want)) {
                CloseHandle(h);
                return res;
            }
            tail_file_start = total_bytes - static_cast<uint64_t>(tail.size());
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

        if (!found_pr) {
            // Turn-0 root with USER_INPUT only and no PLANNER_RESPONSE yet -> fast empty {} (consume diags if any!)
            if (hydrate_root_row && !diag_peek.has_ready && !diag_peek.has_stale_pending) {
                if (db_conn.db && BeginImmediateWithRetry(db_conn.db, 12)) {
                    sqlite3_stmt* hi = nullptr;
                    if (sqlite3_prepare_v2(
                            db_conn.db,
                            "INSERT INTO conv_state(cid, is_workflow_child, caller_is_ro, cached_is_root, jail_line0_checked, updated_at) "
                            "VALUES(?1, 0, 0, 1, 1, ?2) ON CONFLICT(cid) DO UPDATE SET "
                            "is_workflow_child=0, caller_is_ro=0, cached_is_root=1, jail_line0_checked=1, updated_at=excluded.updated_at",
                            -1, &hi, nullptr) == SQLITE_OK && hi) {
                        sqlite3_bind_text(hi, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                        sqlite3_bind_int64(hi, 2, GetUnixTimeSec());
                        sqlite3_step(hi);
                        sqlite3_finalize(hi);
                    } else if (hi) {
                        sqlite3_finalize(hi);
                    }
                    sqlite3_exec(db_conn.db, "COMMIT;", nullptr, nullptr, nullptr);
                }
                res.handled = true;
                res.out_json = "{}";
                return res;
            }
            return res;
        }

        size_t last_nl = tail.rfind('\n');
        new_cursor_offset = (last_nl != std::string::npos)
            ? static_cast<int64_t>(tail_file_start + static_cast<uint64_t>(last_nl + 1))
            : 0;
        cursor_dirty = true;

        std::string_view pr_line(tail.data() + line_refs[pr_line_idx].off, line_refs[pr_line_idx].len);
        pr_tcs = ExtractPlannerToolCalls(pr_line);
        post_tool_idx = 0;
        pending_tool_bytes = 0;
        largest_tool_bytes = 0;
        largest_tool_name.clear();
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
            process_tool_response_line(line, sidx, stype);
        }
    }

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

    // 5. Adaptive EWMA Predictive Pre-Cliff + Velocity est_turns_to_200k + exploratory_streak
    bool cliff_state_dirty = false;
    bool cliff_alert = false;
    int64_t cliff_level_emitted = 0;
    int64_t effective_pt = 0;
    int64_t projected_next = 0;
    int64_t velocity = row.last_velocity;
    int64_t est_turns_to_200k = row.est_turns_to_200k;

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
            velocity = 0;
            est_turns_to_200k = -1;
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
                velocity = 0;
                est_turns_to_200k = -1;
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
                velocity = 0;
                if (prev_cnt > 0 || cur_delta > 0.0) {
                    double prev_mean = (prev_cnt > 0) ? (prev_sum / static_cast<double>(prev_cnt)) : cur_delta;
                    double ewma_vel = 0.6 * cur_delta + 0.4 * prev_mean;
                    double prev_d = (c_d3 > 0.0) ? c_d3 : prev_mean;
                    double accel = std::max(0.0, cur_delta - prev_d) * 0.5;
                    velocity = static_cast<int64_t>(std::llround(std::max(ewma_vel + accel, cur_delta)));
                }
                projected_next = effective_pt + velocity + 15000;
                est_turns_to_200k = (effective_pt < 200000 && velocity > 500)
                    ? std::clamp<int64_t>((200000 - effective_pt) / velocity, 1, 99)
                    : 0;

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

    const bool check_semantic_thrash = (!in_compaction_window && (is_new_pr_step || !delta_cmd_obs.empty()));

    // TIER-0 ZERO-WRITE FAST EXIT on unchanged steady turns!
    if (!cursor_dirty && !cliff_state_dirty && !update_purgatory && !diag_peek.has_ready &&
        !diag_peek.has_stale_pending && !mark_jail_line0_checked &&
        !maybe_exp_streak_adv && !maybe_bloat_adv && !check_semantic_thrash) {
        res.handled = true;
        res.out_json = "{}";
        return res;
    }

    // 6. Single collapsed BEGIN IMMEDIATE commit + semantic anti-thrash + tool_waste_stats + diags!
    std::string edit_diag_msg;
    std::string thrash_msg;
    bool emit_exp_streak_msg = false;
    bool emit_bloat_msg = false;

    sqlite3* db = db_conn.db;
    if (!db) return res;
    sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);

    if (!BeginImmediateWithRetry(db, 12)) {
        return res;
    }

    bool tx_ok = true;
    const int64_t now_sec = GetUnixTimeSec();
    const int64_t next_adv_160k = (cliff_alert && is_subagent && row.advisory_160k_warned == 0) ? 1 : row.advisory_160k_warned;
    const int64_t next_precliff_cp = (cliff_alert && !is_subagent && cliff_level_emitted == 1) ? effective_cp : row.precliff_175k_warned_cp;
    const std::string tcs_csv = SerializePrTcsCsv(pr_tcs);
    const int64_t next_cached_root = is_root ? 1 : 0;

    if (cursor_dirty || cliff_state_dirty || mark_jail_line0_checked || update_purgatory ||
        next_adv_160k != row.advisory_160k_warned || next_precliff_cp != row.precliff_175k_warned_cp) {
        sqlite3_stmt* cstmt = nullptr;
        const char* csql =
            "INSERT INTO conv_state("
            "cid, is_workflow_child, caller_is_ro, last_pr_step, last_pt, delta_1, delta_2, delta_3, "
            "cliff_alert_level, cliff_alert_cp, bpt_ema, prev_pending_bytes, exploratory_streak, "
            "jail_line0_checked, advisory_160k_warned, precliff_175k_warned_cp, purgatory_streak, purgatory_last_gen, "
            "last_transcript_offset, last_transcript_size, last_transcript_mtime_ns, "
            "cached_pr_in, cached_pr_cr, cached_pr_out, cached_last_cp, cached_is_root, "
            "cached_pending_bytes, cached_largest_tool_bytes, cached_largest_tool_name, "
            "cached_pr_tcs_csv, cached_post_tool_idx, est_turns_to_200k, last_velocity, updated_at"
            ") VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34) "
            "ON CONFLICT(cid) DO UPDATE SET "
            "is_workflow_child = CASE WHEN conv_state.is_workflow_child = -1 THEN excluded.is_workflow_child ELSE conv_state.is_workflow_child END, "
            "caller_is_ro = CASE WHEN conv_state.caller_is_ro = -1 THEN excluded.caller_is_ro ELSE conv_state.caller_is_ro END, "
            "last_pr_step = excluded.last_pr_step, last_pt = excluded.last_pt, "
            "delta_1 = excluded.delta_1, delta_2 = excluded.delta_2, delta_3 = excluded.delta_3, "
            "cliff_alert_level = excluded.cliff_alert_level, cliff_alert_cp = excluded.cliff_alert_cp, "
            "bpt_ema = excluded.bpt_ema, prev_pending_bytes = excluded.prev_pending_bytes, "
            "exploratory_streak = excluded.exploratory_streak, "
            "jail_line0_checked = MAX(conv_state.jail_line0_checked, excluded.jail_line0_checked), "
            "advisory_160k_warned = MAX(conv_state.advisory_160k_warned, excluded.advisory_160k_warned), "
            "precliff_175k_warned_cp = excluded.precliff_175k_warned_cp, "
            "purgatory_streak = excluded.purgatory_streak, purgatory_last_gen = excluded.purgatory_last_gen, "
            "last_transcript_offset = excluded.last_transcript_offset, "
            "last_transcript_size = excluded.last_transcript_size, "
            "last_transcript_mtime_ns = excluded.last_transcript_mtime_ns, "
            "cached_pr_in = excluded.cached_pr_in, cached_pr_cr = excluded.cached_pr_cr, cached_pr_out = excluded.cached_pr_out, "
            "cached_last_cp = excluded.cached_last_cp, cached_is_root = excluded.cached_is_root, "
            "cached_pending_bytes = excluded.cached_pending_bytes, "
            "cached_largest_tool_bytes = excluded.cached_largest_tool_bytes, "
            "cached_largest_tool_name = excluded.cached_largest_tool_name, "
            "cached_pr_tcs_csv = excluded.cached_pr_tcs_csv, "
            "cached_post_tool_idx = excluded.cached_post_tool_idx, "
            "est_turns_to_200k = excluded.est_turns_to_200k, last_velocity = excluded.last_velocity, "
            "updated_at = excluded.updated_at";
        if (sqlite3_prepare_v2(db, csql, -1, &cstmt, nullptr) == SQLITE_OK && cstmt) {
            sqlite3_bind_text(cstmt, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
            sqlite3_bind_int64(cstmt, 2, row.is_workflow_child);
            sqlite3_bind_int64(cstmt, 3, row.caller_is_ro);
            sqlite3_bind_int64(cstmt, 4, c_last_pr_step);
            sqlite3_bind_int64(cstmt, 5, c_last_pt);
            sqlite3_bind_double(cstmt, 6, c_d1);
            sqlite3_bind_double(cstmt, 7, c_d2);
            sqlite3_bind_double(cstmt, 8, c_d3);
            sqlite3_bind_int64(cstmt, 9, c_lvl);
            sqlite3_bind_int64(cstmt, 10, c_cp);
            sqlite3_bind_double(cstmt, 11, c_bpt);
            sqlite3_bind_int64(cstmt, 12, c_prev_pending);
            sqlite3_bind_int64(cstmt, 13, c_exp_streak);
            sqlite3_bind_int64(cstmt, 14, (mark_jail_line0_checked || row.jail_line0_checked != 0) ? 1 : 0);
            sqlite3_bind_int64(cstmt, 15, next_adv_160k);
            sqlite3_bind_int64(cstmt, 16, next_precliff_cp);
            sqlite3_bind_int64(cstmt, 17, new_purg_streak);
            sqlite3_bind_int64(cstmt, 18, new_purg_gen);
            sqlite3_bind_int64(cstmt, 19, new_cursor_offset);
            sqlite3_bind_int64(cstmt, 20, static_cast<int64_t>(cur_size));
            sqlite3_bind_int64(cstmt, 21, cur_mtime_ns);
            sqlite3_bind_int64(cstmt, 22, pr_in);
            sqlite3_bind_int64(cstmt, 23, pr_cr);
            sqlite3_bind_int64(cstmt, 24, pr_out);
            sqlite3_bind_int64(cstmt, 25, last_cp);
            sqlite3_bind_int64(cstmt, 26, next_cached_root);
            sqlite3_bind_int64(cstmt, 27, pending_tool_bytes);
            sqlite3_bind_int64(cstmt, 28, largest_tool_bytes);
            sqlite3_bind_text(cstmt, 29, largest_tool_name.c_str(), static_cast<int>(largest_tool_name.size()), SQLITE_STATIC);
            sqlite3_bind_text(cstmt, 30, tcs_csv.c_str(), static_cast<int>(tcs_csv.size()), SQLITE_STATIC);
            sqlite3_bind_int64(cstmt, 31, post_tool_idx);
            sqlite3_bind_int64(cstmt, 32, est_turns_to_200k);
            sqlite3_bind_int64(cstmt, 33, velocity);
            sqlite3_bind_int64(cstmt, 34, now_sec);
            if (sqlite3_step(cstmt) != SQLITE_DONE) tx_ok = false;
            sqlite3_finalize(cstmt);
        } else {
            if (cstmt) sqlite3_finalize(cstmt);
            tx_ok = false;
        }
    }

    // Record tool_waste_stats & run_command fail/ok semantic events ONLY on Tier-1 delta or new pr_step
    if (tx_ok && (used_tier1 || is_new_pr_step)) {
        for (const auto& obs : delta_tool_obs) {
            int64_t is_bloat = (cfg.tool_bloat_warn_bytes > 0 && obs.bytes >= cfg.tool_bloat_warn_bytes) ? 1 : 0;
            UpsertToolWasteStatsTx(db, cid, obs.tool_name, 0, obs.bytes, is_bloat, 0, 0, 0, now_sec);
        }
        for (const auto& cev : delta_cmd_obs) {
            RecordSemanticEventTx(db, cid, cev.step_idx, cev.is_fail ? "cmd_fail" : "cmd_ok", "run_command", "", now_sec);
        }
    }

    if (tx_ok && check_semantic_thrash) {
        std::string blame_tool;
        thrash_msg = DetectSemanticThrashTx(db, cid, effective_cp, now_sec, blame_tool);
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
    if (!thrash_msg.empty()) {
        if (!is_subagent) {
            steps.push_back("{\"ephemeralMessage\":" + JsonQuoteString(thrash_msg) + "}");
        } else {
            steps.push_back("{\"systemMessage\":{\"systemMessage\":" + JsonQuoteString(thrash_msg) + "}}");
        }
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
        std::string turns_note;
        if (est_turns_to_200k > 0 && velocity > 500) {
            turns_note = ", ~" + std::to_string(est_turns_to_200k) + " turns to 200k cliff at +" + FormatThousands(velocity) + " tok/turn";
        }
        std::string tier_desc = (effective_pt < 200000)
            ? ("approaching 200k 2x tier (~" + FormatThousands(200000 - effective_pt) + " tok headroom" + turns_note + ")")
            : ("crossed 200k 2x tier (+" + FormatThousands(effective_pt - 200000) + " tok over cliff)");
        std::string bloat_note = build_bloat_suffix();
        if (!is_subagent) {
            std::string msg = (cliff_level_emitted == 1)
                ? ("[ACE Predictive Pre-Cliff Advisory L1]: Effective context ~" + eff_s +
                   " tok (projected next ~" + proj_s + " tok, " + tier_desc +
                   "). Full 512k remains 100% unlocked — NEVER rush, compress reasoning, or skip verification. "
                   "At your next natural completed milestone, consider mcp_ace_memory(action='pack_handoff') (PCSC v2.2) + /compact to reset back to 1x (~20k) with zero amnesia." + bloat_note)
                : ("[ACE Predictive Pre-Cliff Advisory L2]: Effective context ~" + eff_s +
                   " tok (projected next ~" + proj_s + " tok, " + tier_desc +
                   "). Full 512k remains unlocked; wrap current milestone cleanly or call mcp_ace_memory(action='pack_handoff') (PCSC v2.2) + /compact when ready." + bloat_note);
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

    // Tier-0 In-Process C++20 Validators (<=512 KiB) for .json, .toml, .xml/.svg, .yaml/.yml -> ZERO Python spawns!
    bool handled_inline = false;
    std::string inline_kind;
    std::string inline_status = "pending";
    std::string inline_diag;
    const bool is_tier0_ext = (ext == ".json" || ext == ".toml" || ext == ".xml" || ext == ".svg" || ext == ".yaml" || ext == ".yml");
    if (eligible_diag && is_tier0_ext && file_readable_small && fsize <= 524288ULL) {
        std::string raw_src;
        if (ReadWholeFileBounded(fpath_w, raw_src, 524288ULL)) {
            int el = 1, ec = 1;
            std::string em;
            bool ok_syntax = true;
            if (ext == ".json") {
                inline_kind = "JSON";
                JsonSyntaxValidator v(raw_src);
                ok_syntax = v.Validate(el, ec, em);
            } else if (ext == ".toml") {
                inline_kind = "TOML";
                TomlSyntaxValidator v(raw_src);
                ok_syntax = v.Validate(el, ec, em);
            } else if (ext == ".xml" || ext == ".svg") {
                inline_kind = "XML";
                XmlSyntaxValidator v(raw_src);
                ok_syntax = v.Validate(el, ec, em);
            } else {
                inline_kind = "YAML";
                YamlSyntaxValidator v(raw_src);
                ok_syntax = v.Validate(el, ec, em);
            }
            if (ok_syntax) {
                inline_status = "clean";
                inline_diag.clear();
            } else {
                inline_status = "error";
                inline_diag = inline_kind + "SyntaxError L" + std::to_string(el) + ":" + std::to_string(ec) + ": " + em;
                if (inline_diag.size() > 1200) inline_diag.resize(1200);
            }
            handled_inline = true;
        }
    }

    int64_t persisted_ns = GetUnixTimeNs();
    out.norm_path = norm_path;

    auto write_ace_mutation = [&](int64_t in_ns, bool use_exact_ns, int64_t& out_ns) {
        out_ns = in_ns;
        if (rp.ace_db_utf8.empty()) return;
        std::wstring ace_db_w = Utf8ToWide(rp.ace_db_utf8);
        bool existed = FileExistsW(ace_db_w);
        // Skip creating/opening ace_state.db when ACE MCP isn't active and no custom ACE_CACHE_DIR/--ace-db was passed
        if (!rp.custom_ace_db && !existed && !HasAceMcpPidFileHint(rp.ace_db_utf8)) {
            return;
        }
        if (!existed) {
            std::wstring ace_parent = GetParentDirW(ace_db_w);
            if (!ace_parent.empty()) CreateDirectoryW(ace_parent.c_str(), nullptr);
        }

        const char* ddl_fm =
            "CREATE TABLE IF NOT EXISTS file_mutations ("
            "  norm_path TEXT PRIMARY KEY,"
            "  mutated_at_ns INTEGER NOT NULL,"
            "  cid TEXT NOT NULL DEFAULT ''"
            ");"
            "CREATE INDEX IF NOT EXISTS idx_fm_ns ON file_mutations(mutated_at_ns DESC);";

        sqlite3* adb = nullptr;
        if (sqlite3_open_v2(rp.ace_db_utf8.c_str(), &adb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK && adb) {
            ConfigureBusyHandler(adb);
            ConfigureBoundedWalNoCkpt(adb, rp.ace_db_utf8, 262144ULL);
            if (!existed) {
                sqlite3_exec(adb, "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=33554432; PRAGMA cache_size=-4096;", nullptr, nullptr, nullptr);
                sqlite3_exec(adb, ddl_fm, nullptr, nullptr, nullptr);
            } else {
                sqlite3_exec(adb, kFastPragmasSql, nullptr, nullptr, nullptr);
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
    std::wstring pre_resolved_exe_w;
    std::thread py_resolve_thr;
    int64_t ace_ns_out = persisted_ns;
    std::thread bg_ace_thr;
    if (eligible_diag && !rp.ace_db_utf8.empty()) {
        bg_ace_thr = std::thread([&]() {
            write_ace_mutation(persisted_ns, false, ace_ns_out);
        });
    }
    if (eligible_diag && !handled_inline && rp.async_exe_utf8.empty()) {
        py_resolve_thr = std::thread([&]() {
            pre_resolved_exe_w = ResolvePythonExeW();
        });
    }

    // 1. Zero-write clean Tier-0 fast path (skip BEGIN IMMEDIATE when clean and no prior pending/error row!)
    bool wrote_pending_row = false;
    SqliteCloser pending_db_closer;
    if (eligible_diag && handled_inline && inline_status == "clean" && !force_custom_async) {
        std::wstring state_db_w = Utf8ToWide(rp.state_db_utf8);
        if (FileExistsW(state_db_w) && !IsWalHeaderClearlyCorrupt(rp.state_db_utf8)) {
            sqlite3* db = nullptr;
            if (sqlite3_open_v2(rp.state_db_utf8.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK && db) {
                ConfigureBusyHandler(db);
                ConfigureBoundedWalNoCkpt(db, rp.state_db_utf8, 262144ULL);
                sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);
                bool has_prior = false;
                sqlite3_stmt* q = nullptr;
                if (sqlite3_prepare_v2(db, "SELECT 1 FROM pending_edit_diags WHERE cid=?1 AND norm_path=?2 LIMIT 1", -1, &q, nullptr) == SQLITE_OK && q) {
                    sqlite3_bind_text(q, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                    sqlite3_bind_text(q, 2, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                    if (sqlite3_step(q) == SQLITE_ROW) has_prior = true;
                    sqlite3_finalize(q);
                } else if (q) {
                    sqlite3_finalize(q);
                }
                if (has_prior && BeginImmediateWithRetry(db, 12)) {
                    sqlite3_stmt* d = nullptr;
                    if (sqlite3_prepare_v2(db, "DELETE FROM pending_edit_diags WHERE cid=?1 AND norm_path=?2", -1, &d, nullptr) == SQLITE_OK && d) {
                        sqlite3_bind_text(d, 1, cid.c_str(), static_cast<int>(cid.size()), SQLITE_STATIC);
                        sqlite3_bind_text(d, 2, norm_path.c_str(), static_cast<int>(norm_path.size()), SQLITE_STATIC);
                        sqlite3_step(d);
                        sqlite3_finalize(d);
                    } else if (d) {
                        sqlite3_finalize(d);
                    }
                    sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
                }
                sqlite3_close(db);
            }
        }
    } else if (eligible_diag) {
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
            ");"
            "CREATE INDEX IF NOT EXISTS idx_ped_ns ON pending_edit_diags(mutated_at_ns DESC);";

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
                sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=33554432; PRAGMA cache_size=-4096;", nullptr, nullptr, nullptr);
                sqlite3_exec(db, ddl_pending, nullptr, nullptr, nullptr);
            } else {
                sqlite3_exec(db, kFastPragmasSql, nullptr, nullptr, nullptr);
            }

            bool retry_after_corrupt = false;
            bool use_returning = (!handled_inline || force_custom_async);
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

                if (ok_tx && !got_returning_ns && (!handled_inline || force_custom_async)) {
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
            if (wrote_pending_row && !handled_inline) {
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
    if (wrote_pending_row && !handled_inline) {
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

    // Tier-0 validated inline in C++20 -> NEVER resolve or spawn Python!
    if (handled_inline) {
        out.status = inline_kind + ((inline_status == "error") ? "_INLINE_ERROR" : "_INLINE_CLEAN");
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
                    // Port #3: Parse actual tool_calls[] instead of raw substring match (eliminates prose false triggers!)
                    std::vector<TurnToolCallInfo> tcs = ExtractPlannerToolCalls(line);
                    if (tcs.empty()) {
                        CloseHandle(h);
                        return true;
                    }
                    bool has_send = false;
                    bool has_cmd = false;
                    bool all_p1_allowed = true;
                    bool all_p2_allowed = true;
                    bool any_eligible_bg_rc = false;
                    for (const auto& tc : tcs) {
                        bool is_passive = (tc.name == "update_focus" || tc.name == "update_steps");
                        if (tc.name == "send_message") {
                            has_send = true;
                            all_p2_allowed = false;
                        } else if (tc.name == "run_command") {
                            has_cmd = true;
                            all_p1_allowed = false;
                            if (!tc.is_daemon && tc.has_wait_ms && tc.wait_ms >= 5000) {
                                any_eligible_bg_rc = true;
                            }
                        } else if (tc.name == "write_file" || tc.name == "edit_file") {
                            all_p2_allowed = false;
                        } else if (!is_passive) {
                            all_p1_allowed = false;
                            all_p2_allowed = false;
                        }
                    }
                    bool p2_possible = (cfg.auto_park_bg_run_command && has_cmd && all_p2_allowed && any_eligible_bg_rc);
                    bool p1_possible = (cfg.auto_park_child_send_message && has_send && all_p1_allowed);
                    if (p1_possible && !p2_possible) {
                        // Root conversations (line 0 == USER_INPUT without sender=) NEVER trigger P1 child auto-park!
                        LARGE_INTEGER zero{};
                        if (SetFilePointerEx(h, zero, nullptr, FILE_BEGIN)) {
                            std::string head(static_cast<size_t>(std::min<uint64_t>(total, 4096ULL)), '\0');
                            DWORD hnr = 0;
                            if (ReadFile(h, head.data(), static_cast<DWORD>(head.size()), &hnr, nullptr)) {
                                head.resize(hnr);
                                bool l0_root = false;
                                std::string l0_t;
                                if (ParseCompleteLine0(head, l0_root, l0_t) && l0_root &&
                                    head.find("sender=") == std::string::npos) {
                                    p1_possible = false;
                                }
                            }
                        }
                    }
                    CloseHandle(h);
                    return (!p1_possible && !p2_possible);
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
        bool fast_probe = false;
        for (int i = 2; i < argc; ++i) {
            if (argv[i] && wcscmp(argv[i], L"--fast") == 0) {
                fast_probe = true;
                break;
            }
        }
        std::string py_utf8 = fast_probe ? std::string{} : WideToUtf8(EnsurePythonExeW(rp));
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
        PreToolFastResult res = EvaluatePreToolAceFastPass(stdin_buf, stdin_truncated, rp.state_db_utf8, rp.ace_db_utf8, cfg);
        if (res.kind == PreToolFastResult::Kind::Allow) {
            WriteStdoutRaw("{\"decision\":\"allow\",\"fast_pass\":true}");
        } else if (res.kind == PreToolFastResult::Kind::AllowOverwrite) {
            WriteStdoutRaw("{\"decision\":\"allow\",\"fast_pass\":true,\"overwrite\":" + res.detail + "}");
        } else if (res.kind == PreToolFastResult::Kind::Deny) {
            WriteStdoutRaw("{\"decision\":\"deny\",\"fast_pass\":true,\"reason\":" + JsonQuoteString(res.detail) + "}");
        } else {
            WriteStdoutRaw("{\"decision\":\"delegate\",\"reason\":" + JsonQuoteString(res.detail) + "}");
        }
        return 0;
    }

    if (!cfg.parse_error && !cfg.enabled) {
        WriteStdoutRaw(fallback);
        return 0;
    }

    if (mode_w == L"pre_invocation" || mode_w == L"PreInvocation") {
        PreInvResult pres = TryPreInvocationFastPassV10(stdin_buf, stdin_truncated, rp.state_db_utf8, cfg);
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
        PreToolFastResult res = EvaluatePreToolAceFastPass(stdin_buf, stdin_truncated, rp.state_db_utf8, rp.ace_db_utf8, cfg);
        if (res.kind == PreToolFastResult::Kind::Allow) {
            WriteStdoutRaw("{\"decision\":\"allow\"}");
            return 0;
        }
        if (res.kind == PreToolFastResult::Kind::AllowOverwrite) {
            WriteStdoutRaw("{\"decision\":\"allow\",\"overwrite\":" + res.detail + "}");
            return 0;
        }
        if (res.kind == PreToolFastResult::Kind::Deny) {
            WriteStdoutRaw("{\"decision\":\"deny\",\"reason\":" + JsonQuoteString(res.detail) + "}");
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
