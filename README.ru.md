<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Локальный семантический MCP-движок и C++20 хуки для Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.0](https://img.shields.io/badge/release-v0.1.0-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <a href="README.md">English</a> · <strong>Русский</strong>
  </p>

  <p>
    <a href="#живое-сравнение">Демо</a> ·
    <a href="#замеры">Замеры</a> ·
    <a href="#архитектура">Архитектура</a> ·
    <a href="#быстрая-установка">Установка</a> ·
    <a href="#безопасность">Безопасность</a> ·
    <a href="#документация">Документация</a>
  </p>
</div>

---

## Живое сравнение

<div align="center">
  <img src="docs/assets/demo.gif" alt="Живое сравнение: Default Antigravity против AntiLimity v0.1.0" width="100%">
</div>

<br>

- **Полная мощность модели:** никакого переключения на слабые модели и урезания рассуждений; окно `512k` полностью разблокировано.
- **Строго локальная работа:** работает через официальные MCP (`stdio`) и Hooks Antigravity — без облачных прокси, без внешней телеметрии и без патчинга IDE.
- **Экономия по первопричине:** заменяет циклы перечитывания файлов пакетными Tree-sitter контрактами, SQLite FTS5 триграммным поиском, AST-графами, атомарным `patch_verify` и нативными C++20 хуками (`~14–30 мс`).

---

## Замеры

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="Сравнение замеров AntiLimity v0.1.0 и Default Antigravity" width="100%">
</div>

<details>
<summary><strong>Полная таблица сырых счётчиков, длинные сессии (PCSC) и формулы W1 / W2</strong></summary>

<br>

| Конфигурация (сумма Task A + Task B) | Вызовы | Клифы `>200k` | Чтение KV-кеша (`cr`) | `W1` | `W2` | Время | Слепая оценка (макс. `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Дефолтный Antigravity | `40` | `15` | `6 775 826` | `2 620 096` | `4 436 223` | `883с` (`14м 43с`) | `84.00 / 90.0` (`1` серьёзная галл.) |
| Базовый профиль с тем же префиксом | `40` | `12` | `5 758 377` | `2 212 797` | `3 701 044` | `840с` (`14м 00с`) | `84.85 / 90.0` (`0` галл.) |
| **AntiLimity `v0.1.0`** | **`18`** | **`0`** | **`1 213 437`** | **`876 618`** | **`1 151 317`** | **`682с` (`11м 22с`)** | **`84.30 / 90.0` (`0` галл.)** |

- **Против дефолтного Antigravity:** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-кеша (`5.58x`), `15 -> 0` клифов, `-22.8%` времени (`-201с`), `0` галлюцинаций.
- **Против базового профиля с тем же префиксом:** `-60.4% W1` (`2.52x`), `-68.9% W2` (`3.21x`), `-78.9%` KV-кеша (`4.75x`), `12 -> 0` клифов, `-18.8%` времени (`-158с`).
- **Длинный многоэтапный аудит (Task D, PCSC handoff):** `12 -> 0` клифов, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` найденных багов в Фазе 3 против `1` в контроле.

Формулы идентичны `payload/scripts/agy_quota_audit.py`:
`W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, где `mult = 2.0` выше `200 000` токенов (`10x`/`12x` на вывод) и `1.0` иначе. Подробности: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Архитектура

<div align="center">
  <img src="docs/assets/architecture.svg" alt="Локальная архитектура AntiLimity v0.1.0" width="100%">
</div>

<br>

| Интерфейс | Уровень | Назначение |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Пакетное чтение `contract`, `symbol`, `outline`, `lines` и `diff` (`root + items`) с крошками enclosing-символов и метками `[CLAMPED]`. |
| `mcp_ace_grep` | Eager | Поиск без устаревания на SQLite FTS5 (триграммы + regex) с мульти-запросами и тегом `[comment]`. |
| `mcp_ace_graph` | Eager | Tree-sitter граф вызовов/связей (`dossier`, `impact`, `bundle`), `manifest`, `verify` отчётов и разбор `.jar`/`.jmod` (`ext_type`) без `javap`. |
| `mcp_ace_exec` | Eager | Выполнение команд с нарезкой `stdout#N`, `diagnose` со встраиванием символа и атомарный `patch_verify` (автооткат по SHA-256). |
| `mcp_ace_vm` | Eager | Песочница Python VM (`Win32 Job Object` + PEP 578, изоляция ReDoS) для сложных AST-запросов и безопасных патчей. |
| `mcp_ace_memory` | Eager | Память репозитория и капсулы Proof-Carrying State (`pack_handoff` / `verify`, `<= 9 400 Б` inline). |
| `branch` · `media` | Lazy (`0 Б`) | Copy-on-Write теневые ветки (`0` мусора `.pyc`) и экономные контакт-листы локальных видео/скриншотов. |
| `quota_guard_fast.exe` | Native C++20 | Статический `/MT` диспетчер хуков (`~14–30 мс`), предиктивная телеметрия порога `200k` и асинхронная проверка синтаксиса после `edit_file`. |

---

## Быстрая установка

**Требования:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` рекомендуется для встроенных грамматик Tree-sitter).

### Готовый релизный архив (в 1 клик)

1. Скачайте **`AntiLimity-v0.1.0-win64.zip`** и **`SHA256SUMS.txt`** со страницы [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Распакуйте в любую папку (кириллица и пробелы поддерживаются) и запустите **`install.bat`**.
3. Выберите `[1] Clean Engine` (только движок) или `[2] Full Engineering Profile` (движок + инженерные правила), затем **перезапустите Antigravity IDE**.

### Из исходников (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Если установлен MSVC — `quota_guard_fast.exe` скомпилируется автоматически; без MSVC установщик переключится на чистый Python (`python -S -B`) и встроенный AST-аутлайнер.

<details>
<summary><strong>Тихая установка CLI, проверка SHA-256, аудит квоты и полный откат</strong></summary>

```powershell
# Проверка целостности архива
Get-FileHash .\AntiLimity-v0.1.0-win64.zip -Algorithm SHA256

# Неинтерактивная установка (clean | engineer)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart

# Просмотр телеметрии экономии
.\installer\check_quota_audit.bat

# Полный откат (восстанавливает %USERPROFILE%\.gemini\_config_backup_<timestamp>_before_antilimity)
.\installer\uninstall.bat
```

</details>

---

## Безопасность

- **100% чистый код в Git:** без `.exe`, `.pyd` и `.dll` в истории; релизные архивы собираются воспроизводимо с `SHA256SUMS.txt`.
- **Поверхность из 3 системных DLL:** `quota_guard_fast.exe` (`/MT`) импортирует только `winsqlite3.dll`, `bcrypt.dll` и `KERNEL32.dll` — без сетевых библиотек.
- **Изоляция песочниц:** `ace_vm` использует белые списки AST, Win32 Job Objects, PEP 578 и таймауты ReDoS; `patch_verify` блокирует `57/57` атак с паритетом C++/Python.
- **Только локальное хранение:** базы SQLite WAL, индексы FTS5 и логи не покидают `%USERPROFILE%\.gemini\`.

<details>
<summary><strong>Структура репозитория и сборка/тесты из исходников</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # Сборка MSVC, упаковка Tree-sitter, тесты, сборка релиза
├── docs/                         # Архитектура, бенчмарки, безопасность, траблшутинг, графика
├── installer/                    # Установщик, деинсталлятор, локальный аудитор квоты
├── payload/                      # MCP-сервер ACE, QuotaGuard C++20/Python, профили, правила, скиллы
├── scripts/                      # Сборщик релизного архива и сканер гигиены репозитория
└── tests/                        # Тесты ядра/безопасности (7 наборов) и E2E установщика (6 сценариев)
```

```powershell
# 1. Статическая проверка гигиены, кодировок, синтаксиса и утечек
python -B scripts/check_repo_hygiene.py

# 2. Тесты ядра MCP, песочниц безопасности, PCSC и QuotaGuard
python -B tests/test_core_and_security.py

# 3. Подготовка gitignored build/prebuilt/ (C++20 бинарник MSVC + офлайн-колёса Tree-sitter для Python 3.12)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Сборка Release ZIP + SHA256SUMS.txt и E2E-тесты установщика (6 сценариев)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.0-win64.zip
```

</details>

---

## Документация

[Архитектура](docs/ARCHITECTURE.md) · [Бенчмарки](docs/BENCHMARKS.md) · [Безопасность](docs/SECURITY_AND_PRIVACY.md) · [Решение проблем](docs/TROUBLESHOOTING.md) · [Проверка бинарников](payload/scripts/README_BINARIES.md) · [История изменений](CHANGELOG.md) · [Участие в разработке](CONTRIBUTING.md) · [Сторонние лицензии](THIRD_PARTY_NOTICES.md) · [Лицензия MIT](LICENSE)
