# Optional Prebuilt Binaries (`quota_guard_fast.exe` & `vendor_py312/`)

This Git repository intentionally contains **100% pure, auditable source code** — zero `.exe`, `.pyd`, `.dll`, or compiled wheel binaries are committed to Git.

## How Prebuilt Artifacts Are Supplied

1. **GitHub Releases (`AntiLimity-v0.1.4.1-win64.zip`) — Instant Offline Install**:
   - Built automatically by GitHub Actions (`.github/workflows/ci.yml`) and `scripts/build_release.py` with reproducible `SHA256SUMS.txt`.
   - Bundles:
     - `payload/scripts/quota_guard_fast.exe` — C++20 native hook accelerator (WAL v12 with 5 `admin_*` + 6 `ultracode_*` tables, Admin Mode `SEC-11A..11E` fail-closed boundary guard, UltraCode `SEC-12A..12C` permission orthogonality & active workstream lock guard, `<1 ms` pure-integer `T0-T3` complexity classifier, zero-spawn SHA-256 `A->B->A` oscillation detector, fused `Admin+UltraCode` `PreInvocation` & unified `Stop` hook, `O(delta)` transcript cursor, inline `.json`/`.toml`/`.xml`/`.svg`/`.yaml` validators, static `/MT` CRT, `/DEBUG:NONE /OPT:REF /OPT:ICF`, imports strictly `KERNEL32.dll`, `bcrypt.dll`, `winsqlite3.dll`).
     - `payload/scripts/vendor_py312/` — offline Python 3.12 `tree-sitter` + 14 language grammars (C, C++, C#, GLSL, Go, Java, JavaScript, JSON, Kotlin, Lua, Python, Rust, TypeScript, TSX) + `MANIFEST.sha256` for atomic lock-safe upgrades.

2. **Raw `git clone` Install (Zero Binaries Needed!)**:
   - Running `installer\install.bat` directly from a fresh `git clone` works out of the box:
     - If Visual Studio / MSVC Build Tools (`vswhere.exe`) is installed locally, the installer automatically compiles `payload/scripts/src/quota_guard_fast.cpp` via `src/build_fast.bat`.
     - If MSVC is not installed, the installer seamlessly configures `hooks.json` to use the pure-Python `quota_guard_runner.py` (`python -S -B`) engine.
     - If `vendor_py312/` is absent, ACE runs cleanly on its built-in AST outliner + SQLite FTS5 trigram index (and optionally lets you install Tree-sitter into a local `.venv_ace`).

## Building Locally From Source

### Compile `quota_guard_fast.exe` (MSVC x64)
```bat
if not exist build\prebuilt mkdir build\prebuilt
payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe
python -B scripts\check_repo_hygiene.py --check-exe build\prebuilt\quota_guard_fast.exe
```

### Build Offline Tree-sitter Bundle (Python 3.12)
```bat
python -B -m pip install --only-binary=:all: --no-compile --target build\prebuilt\vendor_py312 ^
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 ^
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 ^
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 ^
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2
```

### Build Full Release ZIP & Checksums
```bat
python -B scripts\build_release.py --prebuilt-dir build\prebuilt
python -B scripts\check_repo_hygiene.py --check-zip dist\AntiLimity-v0.1.4.1-win64.zip
```
