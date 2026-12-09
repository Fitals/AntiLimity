# AntiLimity

Локальный семантический MCP-сервер (`ACE v8.0`) и нативный C++20 диспетчер хуков (`QuotaGuard v8.0`) для Google Antigravity.

[![CI](https://github.com/Fitals/AntiLimity/actions/workflows/ci.yml/badge.svg)](https://github.com/Fitals/AntiLimity/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Fitals/AntiLimity?display_name=tag)](https://github.com/Fitals/AntiLimity/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)

[English](README.md) | **Русский**

[Назначение](#назначение) · [Замеры](#замеры) · [Архитектура](#архитектура) · [Установка](#установка) · [Безопасность](#безопасность-и-приватность) · [Структура](#структура-репозитория) · [Сборка и тесты](#сборка-и-тестирование-из-исходников) · [Документация](#документация)

---

## Назначение

В многофайловых сессиях основная часть токен-квоты уходит на повторное перечитывание исходников от шага к шагу, квадратичный рост KV-кеша и выход за порог `200 000` токенов, где стоимость входа, кеша и вывода удваивается.

AntiLimity устраняет избыточные чтения и переходы через 200k-порог через официальные интерфейсы Google Antigravity (MCP по `stdio` и lifecycle-хуки):

- **Без ослабления модели и урезания рассуждений:** сохраняет полную модель и разблокированное окно `512k` на анализе, редактировании, отладке и ревью.
- **Строго локальная работа:** без облачных прокси, без внешней телеметрии и без патчинга бинарников или авторизации IDE.
- **Структурный анализ вместо циклов чтения:** заменяет десятки последовательных чтений пакетными Tree-sitter контрактами, SQLite FTS5 триграммным поиском, AST-графами вызовов и связей, атомарным `patch_verify`, Copy-on-Write ветками и нативными C++20 хуками.

---

## Замеры

Данные ниже получены в живых нативных MCP-прогонах на полной модели на открытом 614-файловом репозитории (Java / Forge Mixin / Vulkan / GLSL) без подсказок под задачу, с независимой слепой проверкой качества по исходникам. Полные сырые счётчики и разбор по задачам приведены в [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

### Сводный Live Native Benchmark (Task A + Task B)

| Конфигурация | Вызовы | Клифы `>200k` | Чтение KV-кеша (`cr`) | `W1` | `W2` | Время | Слепая оценка (макс. `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Дефолтный Antigravity | `40` | `15` | `6 775 826` | `2 620 096` | `4 436 223` | `883с` (`14м 43с`) | `84.00 / 90.0` (`1` серьёзная галл.) |
| Базовый профиль с тем же префиксом | `40` | `12` | `5 758 377` | `2 212 797` | `3 701 044` | `840с` (`14м 00с`) | `84.85 / 90.0` (`0` галл.) |
| Живой нативный ACE v7.0 | `37` | `8` | `4 259 844` | `1 954 286` | `3 028 624` | `841с` (`14м 01с`) | `87.20 / 90.0` (`0` галл.) |
| **Живой нативный AntiLimity `v0.1.0`** | **`18`** | **`0`** | **`1 213 437`** | **`876 618`** | **`1 151 317`** | **`682с` (`11м 22с`)** | **`84.30 / 90.0` (`0` галл.)** |

### Измеренный эффект (`AntiLimity v0.1.0` Live Native)

- **Против дефолтного Antigravity:** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` чтения KV-кеша (`5.58x`), `15 -> 0` клифов `>200k`, `-22.8%` времени (`-201с`), ноль галлюцинаций.
- **Против базового профиля с тем же префиксом:** `-60.4% W1` (`2.52x`), `-68.9% W2` (`3.21x`), `-78.9%` KV-кеша (`4.75x`), `12 -> 0` клифов, `-18.8%` времени (`-158с`).
- **Против живого ACE v7.0:** `-55.1% W1` (`2.23x`), `-62.0% W2` (`2.63x`), `-71.5%` KV-кеша (`3.51x`), `8 -> 0` клифов, `-18.9%` времени (`-159с`).
- **Длинный многоэтапный аудит (Task D, PCSC v2 handoff):** `12 -> 0` клифов `>200k`, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`) суммарно на оба этапа; найдено `13` багов в Фазе 3 против `1` в непрерывном контрольном прогоне.

> Поскольку серверная формула списания квоты закрыта, `W1` и `W2` считаются явно по точным локальным счётчикам SQLite (идентично `payload/scripts/agy_quota_audit.py`):
> `W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` и `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, где `mult = 2.0` при `prompt_tokens > 200 000` (`10x`/`12x` на вывод выше `200k`) и `1.0` иначе.

---

## Архитектура

```mermaid
flowchart LR
    IDE["Google Antigravity IDE"]
    QG["QuotaGuard v8.0 Hook Dispatcher (C++20 / ~14-30 ms)"]
    MCP["ACE v8.0 MCP Server (6 Eager Tools = 3,319 B)"]
    SQL[("Local SQLite WAL State & FTS5 Index")]
    ENG["Semantic Subsystems (Contracts, AST Graph, JVM Bytecode, CoW Branches, Sandboxed VM)"]

    IDE -->|"PreToolUse / PreInvocation / PostToolUse"| QG
    IDE -->|"stdio JSON-RPC"| MCP
    QG -->|"Telemetry, Cliff Advisories, Async Syntax Check"| SQL
    MCP --> ENG
    ENG --> SQL
```

### Компоненты

| Слой | Интерфейс | Назначение |
| :--- | :--- | :--- |
| **Eager MCP (`3 319 Б`)** | `mcp_ace_read` | Пакетное чтение `contract`, `symbol`, `outline`, `lines` и `diff` (`root + items`) с хлебными крошками enclosing-символов, метками `[CLAMPED]` и очисткой комментариев в GLSL-контрактах. |
| | `mcp_ace_grep` | Поиск без устаревания на SQLite FTS5 (триграммы и regex) с мульти-запросами и классификацией `[comment]`. |
| | `mcp_ace_graph` | Tree-sitter AST граф вызовов/связей (`dossier`, `impact`, `bundle`), кросс-экосистемный `manifest`, детерминированный `verify` отчётов и разбор байткода `.jar`/`.jmod` (`ext_type`) без `javap`. |
| | `mcp_ace_exec` | Выполнение команд с нарезкой `stdout#N`, `diagnose` со встраиванием падающего AST-символа и атомарный `patch_verify` (правка, проверка по белому списку, откат по SHA-256 при ошибке или таймауте). |
| | `mcp_ace_vm` | Песочница Python VM (`Win32 Job Object` + PEP 578 audit hook, без `import`/`os`/`dir`, изоляция ReDoS) для многошаговых запросов по графу и безопасных патчей. |
| | `mcp_ace_memory` | Постоянная память репозитория и капсулы PCSC v2 (`pack_handoff` / `verify`) для передачи контекста до 200k-клифа (`<= 9 400 Б` inline + запись на диск). |
| **Lazy MCP (`0 Б` Turn-0)** | `branch`, `media` | Copy-on-Write теневые ветки (`create`/`diff`/`merge`/`revert`, `0` мусора `.pyc`) и экономная инспекция локальных медиафайлов. |
| **Нативный движок хуков** | `quota_guard_fast.exe` | Статический C++20 (`/MT`) диспетчер Windows x64 (`~14–30 мс` end-to-end, в `>5x` быстрее запуска Python `~158 мс`), предиктивная телеметрия порога `200k` и асинхронная проверка синтаксиса после `edit_file`. |

Подробное описание архитектуры: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Установка

**Требования:** Windows 10/11 x64, Google Antigravity IDE, Python `3.10+` (`3.12` рекомендуется для встроенных офлайн-грамматик Tree-sitter).

### Вариант 1: Готовый релизный архив (рекомендуется)

1. Скачайте `AntiLimity-v0.1.0-win64.zip` и `SHA256SUMS.txt` со страницы [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Проверьте контрольную сумму в PowerShell:
   ```powershell
   Get-FileHash .\AntiLimity-v0.1.0-win64.zip -Algorithm SHA256
   ```
3. Распакуйте архив в любую папку (пробелы и кириллица в путях поддерживаются).
4. Запустите `install.bat` внутри распакованной папки `AntiLimity-v0.1.0-win64` и выберите профиль:
   - `[1] Clean Engine` — ставит MCP-сервер ACE v8.0, хуки QuotaGuard v8.0 и минимальный плейбук инструментов без навязывания стиля общения.
   - `[2] Full Engineering Profile` — дополнительно подключает инженерные правила root-cause отладки и чеклисты ревью (`rules/` и `skills/`).
5. Полностью перезапустите Antigravity IDE, чтобы подгрузились MCP-сервер `ace` (`3 319 Б` eager-схемы) и хуки QuotaGuard.

### Вариант 2: Установка из исходников (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

При установке напрямую из клона без предсобранных артефактов:
- При наличии MSVC Build Tools (`cl.exe`) установщик сам скомпилирует `quota_guard_fast.exe` из [payload/scripts/src/quota_guard_fast.cpp](payload/scripts/src/quota_guard_fast.cpp).
- Без MSVC (или с флагом `-NoCompile`) установщик автоматически переключится на чистые Python-хуки (`python -S -B`) и встроенный AST-аутлайнер.

### Тихая установка через CLI

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile engineer -NonInteractive -NoRestart
```

### Аудит квоты и откат

- **Просмотр телеметрии:** запустите `check_quota_audit.bat` (или `installer\check_quota_audit.bat`).
- **Удаление и откат:** запустите `uninstall.bat` (или `installer\uninstall.bat`). При каждой установке создаётся бэкап `%USERPROFILE%\.gemini\_config_backup_<timestamp>_before_antilimity`, из которого конфигурация чисто восстанавливается.

---

## Безопасность и приватность

- **Чистый исходный код в Git:** в репозитории нет скомпилированных `.exe`, `.pyd`, `.dll` или бинарных пакетов. Релизные архивы собираются воспроизводимо в GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) из исходников с `SHA256SUMS.txt`.
- **Минимальный импорт ОС:** `quota_guard_fast.exe` собран со статическим CRT (`/MT`) и импортирует ровно три системные DLL Windows (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`) — без сетевых библиотек (`wininet`, `winhttp`, `ws2_32`).
- **Многослойная изоляция:** `ace_vm` использует белые списки AST, Win32 Job Objects, PEP 578 audit hooks, защиту от обхода через junction и таймауты ReDoS; `patch_verify` ограничивает команды строгим белым списком (`57/57` атак заблокированы с паритетом C++/Python) и откатывает правки по SHA-256.
- **Только локальное хранение:** базы SQLite, индексы FTS5 и логи не покидают `%USERPROFILE%\.gemini\`.

Модель угроз и проверка PE32+ импортов: [docs/SECURITY_AND_PRIVACY.md](docs/SECURITY_AND_PRIVACY.md) и [payload/scripts/README_BINARIES.md](payload/scripts/README_BINARIES.md).

---

## Структура репозитория

```text
AntiLimity/
├── .github/workflows/ci.yml      # Сборка MSVC, упаковка Tree-sitter, тесты, публикация релизов
├── docs/                         # Архитектура, бенчмарки, модель безопасности, траблшутинг
├── installer/                    # Установщик, деинсталлятор, локальный аудитор квоты
├── payload/
│   ├── config/                   # Конфигурация QuotaGuard v8.0 по умолчанию
│   ├── profiles/                 # Шаблоны AGENTS.md (Clean Engine и Full Engineering)
│   ├── rules/ & skills/          # Опциональные инженерные правила и плейбук ACE
│   ├── scripts/                  # MCP-сервер ACE v8.0, семантические модули, QuotaGuard C++20/Python
│   └── workflows/ace_branch/     # Воркфлоу CoW-веток
├── scripts/                      # Сборщик релизного архива и сканер гигиены репозитория
└── tests/                        # Тесты ядра/безопасности (7 наборов) и E2E установщика (6 сценариев)
```

---

## Сборка и тестирование из исходников

```powershell
# 1. Статическая проверка гигиены, кодировок, синтаксиса и утечек
python -B scripts/check_repo_hygiene.py

# 2. Тесты ядра MCP, песочниц безопасности, PCSC v2 и QuotaGuard (7 наборов)
python -B tests/test_core_and_security.py

# 3. Подготовка gitignored build/prebuilt/ (C++20 бинарник MSVC + офлайн-колёса Tree-sitter для Python 3.12)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Воспроизводимая сборка Windows x64 Release ZIP + SHA256SUMS.txt (в gitignored dist/)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt

# 5. Сквозные E2E-тесты установщика и отката на путях с кириллицей и пробелами (6 сценариев)
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.0-win64.zip
```

Отдельная проверка импортов PE32+ описана в [payload/scripts/README_BINARIES.md](payload/scripts/README_BINARIES.md).

---

## Документация

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — топология системы, четыре эмпирических закона квоты, протокол MCP, семантические подсистемы и архитектура C++20-хуков
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — сырые счётчики токенов, формулы `W1`/`W2`, результаты слепых судей (Task A–D) и границы измерений
- [docs/SECURITY_AND_PRIVACY.md](docs/SECURITY_AND_PRIVACY.md) — модель угроз, инварианты песочниц и проверка бинарных артефактов
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — чеклист первого запуска, совместимость Python, Windows SmartScreen, пути с кириллицей и откат
- [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

---

## Лицензия

Лицензия MIT — см. [LICENSE](LICENSE). Лицензии встроенного рантайма Tree-sitter и грамматик языков приведены в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
