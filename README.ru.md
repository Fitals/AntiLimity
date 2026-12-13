<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Локальный семантический MCP-движок и C++20 хуки для Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.2](https://img.shields.io/badge/release-v0.1.2-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <a href="README.md">English</a> · <strong>Русский</strong>
  </p>

  <p>
    <a href="#живое-сравнение">Демо</a> ·
    <a href="#что-нового-в-v012">Что нового</a> ·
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
- **Экономия по первопричине:** объединяет Win32 `ReadDirectoryChangesW` watcher (`< 5 мс` в 5 000-файловых монорепах), 15-языковые контракты с AST-привязкой срезов, Structural FTS5 2.5, Graph 2.5, 3-way CoW на чистом Python и нативные C++20 WAL v10 хуки (`~12–26 мс`).

---

## Что нового в `v0.1.2`

- **Win32 `ReadDirectoryChangesW` Watcher и `< 5 мс` на 5 000-файловых монорепах:** чистый stdlib Win32 watcher (`0 WinError 32` при `rmtree`) ускоряет тёплый fingerprint в **`1 073x`** (`31.12 -> 0.029 мс`), тёплый `manifest` в **`170x`** (`80.93 -> 0.476 мс`; **`84.5x`** на 614-файловом репо), тёплый `dossier` в **`20.5x`** (`95.76 -> 4.68 мс`), тёплый `grep` в **`16.0x`** (`93.77 -> 5.87 мс`) и дельта-синхронизацию после правки файла в **`3.4x–7.5x`**.
- **Нативный C++20 WAL v10, `O(delta)` курсор на 2 МБ и 6-форматные Tier-0 валидаторы без спавнов:** 3-уровневый `O(delta)` ридер транскрипта ускоряет `PreInvocation` на 2 МБ в **`19.8x`** (steady: `293.1 -> 14.8 мс`) и **`9.5x`** (2 КБ дельта: `307.9 -> 32.6 мс`); 4 новых нативных пути (`mcp_ace_memory`, `define_subagent`, PS5.1 `&&`, `PostInvocation`) ускорены в **`11.4x–24.1x`** (`0` спавнов Python); встроенные C++20 парсеры проверяют **`.json`, `.toml`, `.xml`, `.svg`, `.yaml`, `.yml`** с **`0` спавнов Python**; под 32-процессной нагрузкой WAL v10 p95 ускорен в **`8.8x`** (`1 479.9 -> 168.0 мс`, `0` потерь).
- **AST-привязка срезов, Graph 2.5, Verifier 2.5 и Oracle 2.0:** общая обрезка по границам AST сократила сырые срезы посреди методов на **`-95.1%`** (`41 -> 2`, заменено на `47` чистых AST-снэпов с хвостом `[remaining]`); Graph 2.5 добавил `path`, `READS_FIELD`/`field_access` и `dossier(depth=2)`; Structural FTS5 2.5 добавил `def:`/`call:`/`comment:` и ускорение regex `|` в **`14.2x`**; Verifier 2.5 ловит **`6/6`** классов слепых дефектов (`0%` FP EN/RU, **`5.0x`** быстрее); Oracle 2.0 разбирает аннотации/`Record` в `.jar`, `.whl`/`.pyi` и `.d.ts` с защитой от zip-бомб (`6/6`).
- **3-way CoW без `git.exe` + Gate 1.5, World Model 2.0, PCSC v2.2 и транзакционные апгрейды:** построчный 3-way CoW-мерж на чистом Python + AST-ворота Gate 1.5 до записи на диск + `conflict_mode="markers"` и точный откат; пул из 4 тёплых VM-воркеров (`BoundedSemaphore(4)`, ресайкл на `192 МиБ`); Repo World Model 2.0 (`<= 1.4 КБ` релевантный `brief`, `0` ложных `[WORLD_DRIFT]`) и PCSC v2.2 SHA-256 (`0` спиллов); `85` базовых + `105` endurance `SEC-1..10` векторов; транзакционное обновление `v0.1.0/v0.1.1 -> v0.1.2` с автооткатом, `-RollbackLastUpgrade`, 15-точечным `--doctor --deep` и `--gc-cache`.

---

## Замеры

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="Полная прогрессия замеров AntiLimity: Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2" width="100%">
</div>

<br>

### Полная прогрессия релизов (`Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2`)

| Версия | Главный шаг | Экономия квоты, скорость и качество vs. Default Antigravity и прошлых версий | Eager-схема |
| :--- | :--- | :--- | :---: |
| **Default Antigravity** | Исходная IDE без патча | 614-файловый набор Task A+B: `2.62M` W1 · `4.44M` W2 · `6.78M` CR · `15` клифов `>200k` · `883с` · `84.00/90` (`1` серьёзная галлюцинация). Только Task B: `2.12M` W1 · `3.70M` W2 · `5.43M` CR · `15` клифов. | — |
| **[`v0.1.0`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0)** | Базовый ACE + QuotaGuard | **Нативно vs. Default (A+B):** **`-66.5%` W1 (`2.99x`)**, **`-74.0%` W2 (`3.85x`)**, **`-82.1%` CR (`5.58x`)**, **`15 -> 0` клифов**, **`-22.8%` времени (`-201с`)**, `84.30/90` (`0` галлюцинаций). | `3 319 Б` |
| **[`v0.1.1`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.1)** | Точность, полиглот и C++20 | **Сверх `v0.1.0`:** `-89.5%` байт `mode="contract"`, `15.4x–20.6x` тёплые `grep`/`manifest`, `6.6x–13.25x` 5 новых нативных хуков, `7.8x` p50 WAL (16w), `100%` stdlib-фоллбэк; однодневный A/B Task A **`-22.2%` ходов · `-24.7%` CR · `-7.3%` W2 · `-7.5%` времени · `+0.30` слепой выигрыш** (`29.45/30` vs `29.15/30`). | `3 316 Б` |
| **[`v0.1.2`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.2)** *(Latest)* | Win32 watcher, WAL v10, AST-snap, Graph/Verifier 2.5, 3-way CoW | **vs. Default (Task B, CLI-мост):** **`-60.3%` W1**, **`-68.1%` W2**, **`-73.6%` CR**, **`15 -> 1` клиф**, `55.00/60` (`0` галл., `99.5%` явных ссылок). **Сверх `v0.1.0` (однодневный Task B):** **`-25.5%` W1**, **`-26.4%` W2**, **`-19.5%` пик PT (`250k -> 201k`)**, **`-14.8%` времени (`607 -> 517с`)**, **`-23.2%` inflow**. **Сверх `v0.1.1` (однодневный Task B):** **`-26.7%` W1 (`1.36x`)**, **`-31.7%` W2 (`1.46x`)**, **`-30.7%` CR**, **`-80.0%` клифов**, **`-13.1%` времени**, **`-95.1%` сырых срезов**. **Движок:** `1 073x` 5k fp, `84.5x–170x` тёплый `manifest`, `16.8x–20.5x` `dossier`, `19.8x` 2 МБ `PreInv`, `8.8x` 32w WAL p95 (`0` потерь), `0` спавнов по 6 форматам Tier-0. | **`3 294 Б`** |

<details>
<summary><strong>Детальные таблицы замеров: 4-сторонний однодневный A/B Task B (Default / v0.1.0 / v0.1.1 / v0.1.2), 5k монорепа, C++20 хуки, базы и формулы W1/W2</strong></summary>

<br>

### 1. Контролируемый A/B в один день на тяжёлой Task B (`v0.1.0` vs `v0.1.1` vs `v0.1.2`, все `T1 cr=0`)

| Метрика | Контроль `v0.1.0` | Контроль `v0.1.1` | Кандидат `v0.1.2` | Подтверждённая дельта (`v0.1.2` к `0.1.0` / `0.1.1`) |
| :--- | :---: | :---: | :---: | :--- |
| **Ходы LLM / Пик PT (клифы `>200k`)** | `13` · `249 856` (`4` клифа) | `16` · `230 197` (`5` клифов) | **`14` · `201 224` (`1` клиф)** | **`-19.5%` / `-12.6%` пик · `-75%` / `-80%` клифов** |
| **Взвешенная стоимость `W1` / `W2`** | `1 130 032` / `1 605 692` | `1 148 171` / `1 728 364` | **`842 059` / `1 181 129`** | **`-25.5%` / `-26.7%` W1 · `-26.4%` / `-31.7%` W2** |
| **Чтения KV-кеша (`cr`) / Мышление (`think`)** | `1 549 538` / `31 691` | `2 063 568` / `29 664` | **`1 431 032` / `22 694`** | **`-7.6%` / `-30.7%` CR · `-28.4%` / `-23.5%` think** |
| **Время / Вызовы моста (Inflow)** | `607.0с` / `68` (`516.6 КБ`) | `595.0с` / `63` (`463.9 КБ`) | **`517.0с` / `53` (`396.7 КБ`)** | **`-14.8%` / `-13.1%` время · `-23.2%` / `-14.5%` inflow** |
| **Сырые срезы / Двойная слепая (`60`)** | `20` сырых (`0` AST) / — | `41` сырой / **`55.75 / 60.0`** (`98.1%`) | **`2` сырых (`47` AST) / `55.00 / 60.0` (`99.5%`)** | **`-95.1%` сырых срезов к `0.1.1` · `0` галл. · `181/182`** |

### 2. Детерминированные замеры релизных ZIP (`v0.1.1` против `v0.1.2`, слой 1)

| Замер | `v0.1.1` | `v0.1.2` | Подтверждённая дельта |
| :--- | :---: | :---: | :--- |
| **Eager MCP Wire Schema (6 инструментов)** | `3 316 Б` | **`3 294 Б`** | **`-22 Б`** (в рамках лимита `3 316 Б`) |
| **5 000-файловая монорепа: fp / manifest / dossier / grep** | `31.1` / `80.9` / `95.8` / `93.8 мс` | **`0.029` / `0.48` / `4.68` / `5.87 мс`** | **`1 073x` / `170x` / `20.5x` / `16.0x`** (`0 WinError 32`) |
| **614-файловый репо: `manifest` / `dossier` / regex `a\|b\|c`** | `41.0` / `79.9` / `227.0 мс` | **`0.485` / `4.76` / `16.05 мс`** | **ускорение в `84.5x` / `16.8x` / `14.2x`** |
| **C++20 `PreInvocation` на 2 МБ (Steady / 2 КБ дельта)** | `293.1` / `307.9 мс` | **`14.84` / `32.56 мс`** | **`19.8x` / `9.5x` быстрее** (`O(delta)` точный EOF) |
| **4 новых нативных хука и 6-форматный Tier-0** | `283–294 мс` · `18` спавнов `.toml`/`.xml` | **`11.8–25.6 мс` · `0` спавнов все 6 форм.** | **`11.4x–24.1x` быстрее · 0 спавнов Tier-0** |
| **16- / 32-процессный SQLite WAL v10 (`p95`)** | `867.1` / `1 479.9 мс` (`0` потерь) | **`115.6` / `168.0 мс` (`0` потерь)** | **`7.5x` / `8.8x` быстрее p95** (`2.7x–2.9x` wall) |
| **Verifier 2.5 / Oracle 2.0 / 3-Way CoW без `git.exe`** | `1/6` · `1/6` · падает без `git.exe` | **`6/6 (0% FP)` · `6/6` · pure-Py + Gate 1.5** | **Полное покрытие дефектов, архивов и CoW** |

### 3. Исторические базы против Дефолтного Antigravity (Task A + Task B и Task D PCSC)

- **Суммарно Task A + Task B (`v0.1.0` нативный против Дефолта):** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-кеша (`5.58x`), `15 -> 0` клифов, `-22.8%` времени (`-201с`), `84.30/90` (`0` галлюцинаций против `1` серьёзной в дефолте).
- **Task B контролируемый `v0.1.2` против Дефолта:** `-60.3% W1` (`2.52x`), `-68.1% W2` (`3.13x`), `15 -> 1` клиф, `517с` против `567с` даже при росте Turn-1 на `+9.6k` токенов и через CLI-мост.
- **Длинный многоэтапный аудит (Task D, PCSC handoff):** `12 -> 0` клифов, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` найденных багов в Фазе 3 против `1` в контроле.

Формулы идентичны `payload/scripts/agy_quota_audit.py`:
`W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, где `mult = 2.0` выше `200 000` токенов (`10x`/`12x` на вывод) и `1.0` иначе. Полные таблицы, компромиссы и границы замеров: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Архитектура

<div align="center">
  <img src="docs/assets/architecture.svg" alt="Локальная архитектура AntiLimity v0.1.2" width="100%">
</div>

<br>

| Интерфейс | Уровень | Назначение |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Пакетные Контракты 2.5 на 15 языках (`[guards]`, `const_val`, `body_sha256`), AST-привязка срезов `lines` (`-95.1%` сырых срезов + хвост `[remaining]`), `symbol`, `outline`, `diff`, заголовки `<= 220 Б`. |
| `mcp_ace_grep` | Eager | Structural FTS5 2.5 (`def:`/`call:`/`code:`/`comment:`/`path:`/`ext:`), `OR`-пушдаун для regex `|` (`14.2x`), ранжирование BM25 + code-tier, `O(k)` дельта-синк от Win32 watcher, теги символов и `[comment]`. |
| `mcp_ace_graph` | Eager | Graph 2.5 (`dossier(depth=1..3)`, `impact`, кратчайший `path`, `READS_FIELD`/`field_access`, `bundle`), общий Manifest 2.5 (`S/O/I/R`, `tools/`), Verifier 2.5 (`6/6`, `0%` FP), Oracle 2.0 (`.jar`/`.whl`/`.pyi`/`.d.ts`). |
| `mcp_ace_exec` | Eager | Выполнение команд с нарезкой `stdout#N`, контекстный `diagnose` со встраиванием символа и атомарный `patch_verify` (`dry_run`, офлайн AST, 9 семейств команд, защита манифестов SEC-9, откат по SHA-256). |
| `mcp_ace_vm` | Eager | Ограниченный пул из 4 тёплых песочниц Python VM (`BoundedSemaphore(4)`, ресайкл `192 МиБ`, Win32 Job Object + PEP 578, защита от ReDoS) с `G.path()`, `G.field_access()`, `G.mixin_map()`, `S.ast_slice()`, `S.diff()`. |
| `mcp_ace_memory` | Eager | Repo World Model 2.0 (релевантный `brief` под задачу, `0` ложных `[WORLD_DRIFT]`, SHA-256 инварианты символов) и капсулы PCSC v2.2 SHA-256 (`<= 8 400 Б` / `brief <= 9 200 Б`, `0` спиллов). |
| `branch` · `media` | Lazy (`0 Б`) | Построчный 3-way CoW-мерж на чистом Python + AST-ворота Gate 1.5 + `conflict_mode="markers"` + `verify_cmd`/`auto_merge` (`0` `.pyc`) и защищённые контакт-листы медиа. |
| `quota_guard_fast.exe` | Native C++20 | Статический `/MT` `/DEBUG:NONE` диспетчер (`14` нативных инструментов, строго 3 системные DLL), WAL `user_version=10` под 32 потока, 3-уровневый `O(delta)` курсор, анти-трэш и 6-форматные Tier-0 валидаторы без спавнов + 14 языков AST. |

---

## Быстрая установка

**Требования:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` рекомендуется для встроенных грамматик Tree-sitter).

### Готовый релизный архив (в 1 клик)

1. Скачайте **`AntiLimity-v0.1.2-win64.zip`** и **`SHA256SUMS.txt`** со страницы [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Распакуйте в любую папку (кириллица и пробелы поддерживаются) и запустите **`install.bat`**.
3. Выберите `[1] Clean Engine` (только движок) или `[2] Full Engineering Profile` (движок + инженерные правила), затем **перезапустите Antigravity IDE**.

### Транзакционное обновление (`v0.1.0 / v0.1.1 -> v0.1.2`)

Повторный запуск **`install.bat`** поверх существующей установки `v0.1.0` или `v0.1.1` обновляет систему безопасно и транзакционно:
- Сохраняет исходный pre-install бэкап через цепочку обновлений и автоматически откатывает изменения при сбое копирования или самопроверки в изолированном `ACE_CACHE_DIR` (`uninstall.ps1 -RollbackLastUpgrade` откатывает только последний апгрейд).
- Выполняет глубокое слияние пользовательских правок `quota_guard_config.json` с параметрами `v0.1.2`, не трогая живую память `ace_state.db` и инварианты репозитория.
- Снимает флаг `ReadOnly` и атомарно подменяет заблокированный `quota_guard_fast.exe` и проверенный по `MANIFEST.sha256` каталог `vendor_py312`; при переходе `engineer -> clean` удаляет только неизменённые файлы профиля, сохраняя пользовательские правки.

### Из исходников (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Если установлен MSVC — `quota_guard_fast.exe` скомпилируется автоматически; без MSVC установщик переключится на чистый Python (`python -S -B`) и встроенные stdlib AST/лексические парсеры со `100%` полнотой.

<details>
<summary><strong>Тихая установка CLI, проверка SHA-256, глубокий doctor, очистка кеша, аудит квоты и удаление</strong></summary>

```powershell
# Проверка целостности архива
Get-FileHash .\AntiLimity-v0.1.2-win64.zip -Algorithm SHA256

# Неинтерактивная установка или обновление (clean | engineer)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart

# 15-точечная глубокая диагностика здоровья (поддерживает --deep, --fix, --json и --gc-cache)
.\installer\doctor.bat --deep
.\installer\doctor.bat --gc-cache

# Просмотр телеметрии экономии (поддерживает --compare и --tools)
.\installer\check_quota_audit.bat

# Полный откат (восстанавливает исходный бэкап до установки)
.\installer\uninstall.bat

# Откат только последнего апгрейда или удаление с сохранением памяти ace_state.db
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -RollbackLastUpgrade
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -KeepMemory
```

</details>

---

## Безопасность

- **100% чистый код в Git:** без `.exe`, `.pyd` и `.dll` в истории; релизные архивы собираются воспроизводимо с `SHA256SUMS.txt` и детерминированным `vendor_py312/MANIFEST.sha256`.
- **Поверхность из 3 системных DLL (`/DEBUG:NONE`):** `quota_guard_fast.exe` (`/MT`) импортирует строго `winsqlite3.dll`, `bcrypt.dll` и `KERNEL32.dll` — без сетевых библиотек и без встроенных `.pdb` путей.
- **Песочницы `SEC-1..10` и 4-слойный fail-closed паритет:** `ace_vm` применяет белые списки AST, `BoundedSemaphore(4)`, Win32 Job Objects, PEP 578 и таймауты ReDoS; `patch_verify`, `merge_branch`, `ace_ext_oracle` и `quota_media_sheets` блокируют reparse/TOCTOU/тильду/UNC/ADS/device/подмену врапперов/контрабанду билд-манифестов/zip-бомбы/ведущий `-`, проверено на **`85` базовых + `105` endurance `SEC-1..10` векторах** и паритете C++/Python.
- **Только локальное хранение:** базы SQLite WAL, индексы FTS5 и капсулы PCSC v2.2 не покидают `%USERPROFILE%\.gemini\`.

<details>
<summary><strong>Структура репозитория и сборка/тесты из исходников</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # Сборка MSVC, упаковка Tree-sitter, тесты, сборка релиза
├── docs/                         # Архитектура, бенчмарки, безопасность, траблшутинг, графика
├── installer/                    # Установщик, деинсталлятор, doctor, локальный аудитор квоты
├── payload/                      # MCP-сервер ACE, QuotaGuard C++20/Python, профили, правила, скиллы
├── scripts/                      # Сборщик релизного архива и сканер гигиены репозитория/ZIP
└── tests/                        # Тесты ядра (7), E2E установщика (8), Tier A (G1-G9), endurance (E1-E10)
```

```powershell
# 1. Статическая проверка гигиены, версий, кодировок, синтаксиса и утечек
python -B scripts/check_repo_hygiene.py

# 2. Тесты ядра MCP, песочниц безопасности (85 SEC-1..10 векторов), PCSC и QuotaGuard (7/7)
python -B tests/test_core_and_security.py

# 3. Подготовка gitignored build/prebuilt/ (C++20 бинарник MSVC + офлайн-колёса Tree-sitter для Python 3.12)
New-Item -ItemType Directory -Force -Path build/prebuilt | Out-Null
cmd /c "payload\scripts\src\build_fast.bat build\prebuilt\quota_guard_fast.exe"
python -B -m pip install --only-binary=:all: --no-compile --target build/prebuilt/vendor_py312 `
  tree-sitter==0.27.0 tree-sitter-c==0.24.2 tree-sitter-c-sharp==0.24.0 tree-sitter-cpp==0.23.4 `
  tree-sitter-glsl==0.2.0 tree-sitter-go==0.25.0 tree-sitter-java==0.23.5 `
  tree-sitter-javascript==0.25.0 tree-sitter-json==0.24.8 tree-sitter-kotlin==1.1.0 `
  tree-sitter-lua==0.5.0 tree-sitter-python==0.25.0 tree-sitter-rust==0.24.2 tree-sitter-typescript==0.23.2

# 4. Сборка Release ZIP + SHA256SUMS.txt, E2E (8/8), Tier A (G1-G9) и Endurance (E1-E10)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.2-win64.zip
python -B tests/test_v011_stress_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.2-win64.zip
python -B tests/test_v012_endurance_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.2-win64.zip
```

</details>

---

## Документация

[Архитектура](docs/ARCHITECTURE.md) · [Бенчмарки](docs/BENCHMARKS.md) · [Безопасность](docs/SECURITY_AND_PRIVACY.md) · [Решение проблем](docs/TROUBLESHOOTING.md) · [Проверка бинарников](payload/scripts/README_BINARIES.md) · [История изменений](CHANGELOG.md) · [Участие в разработке](CONTRIBUTING.md) · [Сторонние лицензии](THIRD_PARTY_NOTICES.md) · [Лицензия MIT](LICENSE)
