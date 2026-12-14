# Third-Party Notices

AntiLimity (`v0.1.4.1`) itself is licensed under the MIT License (see `LICENSE`).

The Git source repository contains **only** first-party auditable source code (Python, C++20, PowerShell, Batch, HTML/CSS/JS, SVG, JSON, Markdown). The unified Admin Mode & UltraCode MCP App UI (`payload/ui/admin_panel.html`) and official Antigravity plugin (`payload/plugin/`) are 100% self-contained with zero Node.js/npm dependencies and zero external CDN assets. Prebuilt Windows release archives (`AntiLimity-v*-win64.zip`) additionally bundle offline Tree-sitter Python bindings under `payload/scripts/vendor_py312/` (accompanied by a deterministic `MANIFEST.sha256`) and link dynamically against three standard Windows system DLLs (`/DEBUG:NONE`, zero `.pdb` debug paths).

## Bundled Tree-sitter Libraries (Release Archives Only)

All Tree-sitter bindings bundled in Windows release archives are distributed under permissive open-source licenses (MIT / Apache-2.0):

| Package | Version | License | Upstream |
|---|---|---|---|
| `tree-sitter` | `0.27.0` | MIT | https://tree-sitter.github.io/tree-sitter/ |
| `tree-sitter-c` | `0.24.2` | MIT | https://github.com/tree-sitter/tree-sitter-c |
| `tree-sitter-c-sharp` | `0.24.0` | MIT | https://github.com/tree-sitter/tree-sitter-c-sharp |
| `tree-sitter-cpp` | `0.23.4` | MIT | https://github.com/tree-sitter/tree-sitter-cpp |
| `tree-sitter-glsl` | `0.2.0` | MIT | https://github.com/tree-sitter-grammars/tree-sitter-glsl |
| `tree-sitter-go` | `0.25.0` | MIT | https://github.com/tree-sitter/tree-sitter-go |
| `tree-sitter-java` | `0.23.5` | MIT | https://github.com/tree-sitter/tree-sitter-java |
| `tree-sitter-javascript` | `0.25.0` | MIT | https://github.com/tree-sitter/tree-sitter-javascript |
| `tree-sitter-json` | `0.24.8` | MIT | https://github.com/tree-sitter/tree-sitter-json |
| `tree-sitter-kotlin` | `1.1.0` | MIT | https://github.com/tree-sitter-grammars/tree-sitter-kotlin |
| `tree-sitter-lua` | `0.5.0` | MIT | https://github.com/tree-sitter-grammars/tree-sitter-lua |
| `tree-sitter-python` | `0.25.0` | MIT | https://github.com/tree-sitter/tree-sitter-python |
| `tree-sitter-rust` | `0.24.2` | MIT | https://github.com/tree-sitter/tree-sitter-rust |
| `tree-sitter-typescript` | `0.23.2` | MIT | https://github.com/tree-sitter/tree-sitter-typescript |

Each wheel's full upstream license text is preserved verbatim inside its `*.dist-info` directory within the release archive.

## Windows System Libraries (Dynamic Imports of `quota_guard_fast.exe`)

The optional native C++20 hook accelerator (`payload/scripts/src/quota_guard_fast.cpp`) compiles with `/MT` (static C/C++ runtime) and links dynamically **only** against standard Windows 10/11 OS system DLLs:

- `KERNEL32.dll` — Windows process, file, console, and `GetSystemTimePreciseAsFileTime` APIs.
- `bcrypt.dll` — Windows Cryptography API: Next Generation (CNG) SHA-256 (`BCryptHashData`).
- `winsqlite3.dll` — Built-in Windows SQLite3 engine (no bundled SQLite binary required).

No third-party networking, telemetry, or non-OS DLLs are linked or loaded.

## Optional External Tools

- **Python 3.10+** (Python Software Foundation License) — required at runtime; Python 3.12 activates the offline `vendor_py312` bundle automatically.
- **FFmpeg** (LGPL/GPL depending on distribution) — strictly optional, invoked only if installed on the user's machine for contact-sheet generation (`mcp_ace_media`). Not bundled in AntiLimity.
