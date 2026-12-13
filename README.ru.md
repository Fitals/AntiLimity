<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Локальный семантический MCP-движок и C++20 хуки для Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.1](https://img.shields.io/badge/release-v0.1.1-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <a href="README.md">English</a> · <strong>Русский</strong>
  </p>

  <p>
    <a href="#живое-сравнение">Демо</a> ·
    <a href="#что-нового-в-v011">Что нового</a> ·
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
  <img src="docs/assets/demo.gif" alt="Живое сравнение: Default Antigravity против AntiLimity" width="100%">
</div>

<br>

- **Полная мощность модели:** никакого переключения на слабые модели и урезания рассуждений; окно `512k` полностью разблокировано.
- **Строго локальная работа:** работает через официальные MCP (`stdio`) и Hooks Antigravity — без облачных прокси, без внешней телеметрии и без патчинга IDE.
- **Экономия по первопричине:** заменяет циклы перечитывания файлов пакетными 15-языковыми Tree-sitter контрактами с guard-условиями, единым SQLite FTS5 поиском, AST-графами без слепых зон, атомарным `patch_verify` и нативными C++20 хуками (`~11–22 мс`).

---

## Что нового в `v0.1.1`

- **Контракты 2.0 с guard-условиями и единый FTS5:** `-89.5%` объёма при диапазонном `read(mode="contract")` (сохраняются `[guards: ...]` и константы `const_val`), ускорение тёплого `grep` в `15.4x–16.2x` с rollup пропущенных файлов, ускорение тёплого `graph(manifest)` в `20.6x` и `-33.3%` общего объёма кеша на диске (`-49.1%` FTS5, `0` дублирующих `batch_fts` БД).
- **Граф без слепых зон, Verifier 2.0 и 100% stdlib-фолбек:** полнота поиска статических FQN и `::` вызовов выросла с `0/3` до `3/3`, верификатор отчётов ловит `4/4` типовых промахов (`0%` ложных срабатываний на EN/RU), а встроенный Python-фолбек без колёс Tree-sitter даёт `8/8` (`100%` полноты и точности, `0` ложных срабатываний на приманках).
- **Расширение C++20 хуков и защита от конкуренции SQLite:** ускорение в `6.6x–13.25x` на 5 новых нативных инструментах (`write_file`, `run_command`, `search_web`, `manage_task`, `send_message`) и постраничном `read_file` (`11.2–22.3 мс` p50), ускорение в `7.8x` p50 / `4.4x` p95 под 16-поточной нагрузкой процессов (`0/320` потерь) и 16-фикстурная многоязычная асинхронная проверка синтаксиса (`0` запусков Python на `.json`).
- **Одношаговый CoW, PCSC без спиллов и безопасные обновления:** ускорение CoW `verify_and_maybe_merge` в `3.16x` + `dry_run` без записи на диск, тяжёлый 14-файловый PCSC `brief` без `@h:xx` спиллов (`3.9x` быстрее) + самопроверяемые `repo_world_snapshots`, диагностика `doctor.bat`, обновление `v0.1.0 -> v0.1.1` без потери данных и `uninstall.ps1 -KeepMemory`.

---

## Замеры

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="Подтверждённые замеры AntiLimity v0.1.1 против Default Antigravity и v0.1.0" width="100%">
</div>

<details>
<summary><strong>Полные таблицы замеров: против Default Antigravity, прогресс v0.1.1 vs v0.1.0, PCSC и формулы W1 / W2</strong></summary>

<br>

### 1. Живой многофайловый набор на полной модели (сумма Task A + Task B)

| Конфигурация | Вызовы | Клифы `>200k` | Чтение KV-кеша (`cr`) | `W1` | `W2` | Время | Слепая оценка (макс. `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Дефолтный Antigravity | `40` | `15` | `6 775 826` | `2 620 096` | `4 436 223` | `883с` (`14м 43с`) | `84.00 / 90.0` (`1` серьёзная галл.) |
| Базовый профиль с тем же префиксом | `40` | `12` | `5 758 377` | `2 212 797` | `3 701 044` | `840с` (`14м 00с`) | `84.85 / 90.0` (`0` галл.) |
| **AntiLimity `v0.1.0` (нативный, без verify)** | **`18`** | **`0`** | **`1 213 437`** | **`876 618`** | **`1 151 317`** | **`682с` (`11м 22с`)** | **`84.30 / 90.0`** (`0` галл.) |
| **AntiLimity `v0.1.1` (L2-CLI + живой `verify`)** | `30` | `4` *(0 до verify)* | `3 364 770` | `1 535 420` | `2 306 551` | `950с` (`15м 50с`) | **`84.40 / 90.0`** (`221/221` Task A + `434/435` Task B строк) |

- **`v0.1.0` (нативный) против дефолта:** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-кеша (`5.58x`), `15 -> 0` клифов, `-22.8%` времени (`-201с`), `0` галлюцинаций.
- **`v0.1.1` L2-CLI (+`verify`) против дефолта:** `-41.4% W1`, `-48.0% W2`, `-11` клифов (`0` клифов до цикла verify), `+0.40` по слепой оценке (`84.40/90` против `84.00/90`), живой `graph(verify)` перехватил `3` реальные ошибки до финала. *(Включает накладные расходы CLI-моста, рост Turn-1 хоста на `+9.5k` токенов и добровольные циклы проверки; разбор в [docs/BENCHMARKS.md](docs/BENCHMARKS.md), раздел 4.2.)*
- **Длинный многоэтапный аудит (Task D, PCSC handoff):** `12 -> 0` клифов, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` найденных багов в Фазе 3 против `1` в контроле.

### 2. Подтверждённый прогресс `v0.1.1` против `v0.1.0` (однодневный A/B и детерминированный слой 1)

| Замер | `v0.1.0` | `v0.1.1` | Подтверждённая дельта |
| :--- | :---: | :---: | :--- |
| **Контролируемый A/B в один день** *(Turn-1 = `19 639 PT`)* | `9` ходов · `554.1k` CR · `518.8k` W2 · `332с` · `29.15/30` | **`7` ходов · `417.5k` CR · `481.1k` W2 · `307с` · `29.45/30`** | **`-22.2%` ходов, `-24.7%` CR, `-7.3%` W2, `-7.5%` времени, `+0.30` победа в слепом судействе** |
| **Диапазонный `read(mode="contract")`** | `9 189 Б` (`1` срез) | **`962 Б`** (`0` срезов, guards) | **`-89.5%` байт** |
| **Тёплый `grep` (3 зап. / rollup / терм) и `manifest`** | `361–485 мс` | **`22.3–31.5 мс`** | **ускорение в `15.4x–20.6x`** |
| **Дисковый кеш `ace_cache/`** | `34.54 МБ` (`1` `batch_fts`) | **`23.04 МБ`** (`0` `batch_fts`) | **`-33.3%` всего (`-49.1%` FTS5)** |
| **5 новых нативных хуков + постраничный `read_file` (`p50`)** | `144.9–159.6 мс` | **`11.2–22.3 мс`** | **ускорение в `6.6x–13.25x`** |
| **16-процессная конкуренция SQLite (320 вызовов)** | `364.4 мс` p50 / `521.7 мс` p95 | **`46.9 мс` p50 / `119.5 мс` p95** | **`7.8x` p50, `4.4x` p95 (`0` потерь)** |
| **FQN recall / промахи Verifier / 7-яз. stdlib-фолбек** | `0/3` · `0/4` · `0/8 (0%)` | **`3/3` · `4/4 (0% FP)` · `8/8 (100%)`** | **Паритет без слепых зон** |

Формулы идентичны `payload/scripts/agy_quota_audit.py`:
`W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, где `mult = 2.0` выше `200 000` токенов (`10x`/`12x` на вывод) и `1.0` иначе. Полная методология и границы замеров: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Архитектура

<div align="center">
  <img src="docs/assets/architecture.svg" alt="Локальная архитектура AntiLimity v0.1.1" width="100%">
</div>

<br>

| Интерфейс | Уровень | Назначение |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Пакетное чтение 15-языковых контрактов (`[guards]`, `const_val`), `symbol` (тёплые callers), `outline`, `lines` (`@lines`) и `diff` с компактными заголовками и AST-даунгрейдом при нехватке бюджета. |
| `mcp_ace_grep` | Eager | Единый SQLite FTS5 поиск без устаревания (`0` дублей `batch_fts`), триграммы + regex, живые теги enclosing-символов, `[comment]` и rollup пропущенных файлов. |
| `mcp_ace_graph` | Eager | Граф вызовов без слепых зон (FQN, `::`, `OVERRIDES`), `dossier`, `impact`, `bundle`, полиглотный `manifest`, 15-языковой `verify` без ложных срабатываний и разбор `.jar`/`.jmod` (`ext_type`) без `javap`. |
| `mcp_ace_exec` | Eager | Выполнение команд с нарезкой `stdout#N`, контекстный `diagnose` со встраиванием символа и атомарный `patch_verify` (`dry_run`, офлайн AST-проверка, 9 разрешённых семейств команд, откат по SHA-256). |
| `mcp_ace_vm` | Eager | Прогретая песочница Python VM (`Win32 Job Object` + PEP 578, защита от ReDoS) с предзагруженным stdlib, `S.read_raw()`, `G.guards()` и `G.overrides()`. |
| `mcp_ace_memory` | Eager | Самопроверяемая карта репозитория (`repo_world_snapshots`), инварианты с привязкой к символам и капсулы PCSC без спиллов (`pack_handoff <= 8 400 Б`, `brief <= 9 200 Б`, `0` спиллов). |
| `branch` · `media` | Lazy (`0 Б`) | Инкрементальные CoW / `git worktree` ветки с одношаговым `verify_cmd` + `auto_merge` (`0` мусора `.pyc`) и экономные контакт-листы видео/скриншотов. |
| `quota_guard_fast.exe` | Native C++20 | Статический `/MT` `/DEBUG:NONE` диспетчер (`12` нативных инструментов, `~11–22 мс` p50), адаптивная телеметрия `user_version=9`, автолечение битой БД и 2-уровневая асинхронная диагностика (`0` спавнов на `.json` + 14 языков AST). |

---

## Быстрая установка

**Требования:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` рекомендуется для встроенных грамматик Tree-sitter).

### Готовый релизный архив (в 1 клик)

1. Скачайте **`AntiLimity-v0.1.1-win64.zip`** и **`SHA256SUMS.txt`** со страницы [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Распакуйте в любую папку (кириллица и пробелы поддерживаются) и запустите **`install.bat`**.
3. Выберите `[1] Clean Engine` (только движок) или `[2] Full Engineering Profile` (движок + инженерные правила), затем **перезапустите Antigravity IDE**.

### Обновление без потери данных (`v0.1.0 -> v0.1.1`)

Повторный запуск **`install.bat`** поверх существующей установки `v0.1.0` обновляет систему безопасно:
- Выполняет глубокое слияние ваших настроек в `quota_guard_config.json` с новыми значениями `v0.1.1`.
- Запускает самопроверку в изолированном `ACE_CACHE_DIR`, не стирая живую базу памяти `ace_state.db` и инварианты репозитория.
- Выполняет атомарную подмену `quota_guard_fast.exe` и проверенного по `MANIFEST.sha256` каталога `vendor_py312` даже при активной блокировке файла на Windows.

### Из исходников (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Если установлен MSVC — `quota_guard_fast.exe` скомпилируется автоматически; без MSVC установщик переключится на чистый Python (`python -S -B`) и встроенные stdlib AST/лексические парсеры со `100%` полнотой.

<details>
<summary><strong>Тихая установка CLI, проверка SHA-256, диагностика doctor, аудит квоты и удаление (-KeepMemory)</strong></summary>

```powershell
# Проверка целостности архива
Get-FileHash .\AntiLimity-v0.1.1-win64.zip -Algorithm SHA256

# Неинтерактивная установка или обновление (clean | engineer)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart

# 10-точечная локальная диагностика здоровья (поддерживает --fix и --json)
.\installer\doctor.bat

# Просмотр телеметрии экономии (поддерживает --compare и --tools)
.\installer\check_quota_audit.bat

# Полный откат (восстанавливает резервную копию до установки)
.\installer\uninstall.bat

# Удаление с сохранением памяти репозитория и инвариантов (ace_state.db)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -KeepMemory
```

</details>

---

## Безопасность

- **100% чистый код в Git:** без `.exe`, `.pyd` и `.dll` в истории; релизные архивы собираются воспроизводимо с `SHA256SUMS.txt` и детерминированным `vendor_py312/MANIFEST.sha256`.
- **Поверхность из 3 системных DLL (`/DEBUG:NONE`):** `quota_guard_fast.exe` (`/MT`) импортирует строго `winsqlite3.dll`, `bcrypt.dll` и `KERNEL32.dll` — без сетевых библиотек и без встроенных `.pdb` путей.
- **Изоляция песочниц и fail-closed паритет:** `ace_vm` использует белые списки AST, Win32 Job Objects, PEP 578 и таймауты ReDoS; `patch_verify` и `merge_branch` блокируют атаки через reparse/TOCTOU/ADS/подмену врапперов/CWD-hijack, очищают секреты окружения в подпроцессах проверки и держат паритет C++/Python на `65+` fuzz-векторах с лимитом 512 ключей JSON.
- **Только локальное хранение:** базы SQLite WAL, единые индексы FTS5 и логи не покидают `%USERPROFILE%\.gemini\`.

<details>
<summary><strong>Структура репозитория и сборка/тесты из исходников</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # Сборка MSVC, упаковка Tree-sitter, тесты, сборка релиза
├── docs/                         # Архитектура, бенчмарки, безопасность, траблшутинг, графика
├── installer/                    # Установщик, деинсталлятор, doctor, локальный аудитор квоты
├── payload/                      # MCP-сервер ACE, QuotaGuard C++20/Python, профили, правила, скиллы
├── scripts/                      # Сборщик релизного архива и сканер гигиены репозитория/ZIP
└── tests/                        # Тесты ядра (7), E2E установщика (7 сценариев), ворота Tier A (G1-G9)
```

```powershell
# 1. Статическая проверка гигиены, версий, кодировок, синтаксиса и утечек
python -B scripts/check_repo_hygiene.py

# 2. Тесты ядра MCP, песочниц безопасности, PCSC и QuotaGuard (7/7)
python -B tests/test_core_and_security.py

# 3. Подготовка gitignored build/prebuilt/ (C++20 бинарник MSVC + офлайн-колёса Tree-sitter для Python 3.12)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Сборка Release ZIP + SHA256SUMS.txt, E2E установщика (7/7) и стресс-ворота Tier A (G1-G9)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.1-win64.zip
python -B tests/test_v011_stress_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.1-win64.zip
```

</details>

---

## Документация

[Архитектура](docs/ARCHITECTURE.md) · [Бенчмарки](docs/BENCHMARKS.md) · [Безопасность](docs/SECURITY_AND_PRIVACY.md) · [Решение проблем](docs/TROUBLESHOOTING.md) · [Проверка бинарников](payload/scripts/README_BINARIES.md) · [История изменений](CHANGELOG.md) · [Участие в разработке](CONTRIBUTING.md) · [Сторонние лицензии](THIRD_PARTY_NOTICES.md) · [Лицензия MIT](LICENSE)
