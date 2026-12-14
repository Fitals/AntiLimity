<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Локальный семантический MCP-движок, C++20 хуки, Admin Mode и UltraCode для Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.4.1](https://img.shields.io/badge/release-v0.1.4.1-8B5CF6.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <a href="README.md">English</a> · <strong>Русский</strong>
  </p>

  <p>
    <a href="#живое-сравнение">Демо</a> ·
    <a href="#ultracode-v014">UltraCode</a> ·
    <a href="#admin-mode-v013">Admin Mode</a> ·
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

- **Полная мощность модели:** никакого переключения на слабые модели, урезания рассуждений или фиктивных «ручек модели»; окно `512k` полностью разблокировано.
- **Строго локальная работа:** работает через официальные MCP (`stdio`), MCP App UI, Plugin и Hooks Antigravity — без облачных прокси, без внешней телеметрии и без патчинга бинарников IDE.
- **Экономия по первопричине + управляемая автономность + адаптивный интеллект:** объединяет Win32 `ReadDirectoryChangesW` watcher (`< 5 мс` в 5 000-файловых монорепах), 15-языковые контракты с AST-привязкой срезов, Structural FTS5 2.5, Graph 2.5, 3-way CoW на чистом Python, нативные C++20 WAL `v12` хуки (`3` системные DLL), **Admin Mode (`v0.1.3`)** и **UltraCode (`v0.1.4`)**.

---

## UltraCode (`v0.1.4`)

**UltraCode** — независимый ортогональный слой интеллектуального усиления и мультиагентной оркестрации, совместимый со всеми пятью режимами Local Permissions (`Request Review`, `Default`, `Auto`, `Turbo`, `Admin`) с максимальной синергией в связке с `Admin`. В единой панели управления (`ui://antilimity/admin-panel.html`, `55 920 Б < 56 КиБ`) UltraCode расположен внизу селектора режимов прямо под `Admin` за разделителем (`<hr class="uc-divider">`) со своим точным описанием:

> **UltraCode:** *"Maximum adaptive intelligence, deep reasoning, advanced agent orchestration, and optimized execution for complex tasks."* *(Максимальный адаптивный интеллект, глубокие рассуждения, продвинутая оркестрация агентов и оптимизированное выполнение сложных задач.)*

- **Серверно-подтверждённый фирменный фиолетовый стиль (`#8B5CF6` / `#A78BFA`):** после подтверждения от MCP-сервера активная строка выбранного режима Local Permissions и верхняя плашка статуса (с компактным значком искры) переходят в фирменный глубокий фиолетовый цвет во всех `5/5` режимах, сохраняют стиль при переключении режимов (`5/5`) и мгновенно возвращают исходное оформление при выключении без фейкового оптимистичного перекрашивания (`0` XSS, `node --check` PASS).
- **Адаптивная сложность (`T0–T3`) без накладных расходов, `context_pack` и оркестрация:** детерминированный целочисленный EN+RU классификатор C++20/Python (простые правки `T0` дают **`0 Б`** инструкций и `0` воркстримов), 6-ступенчатый `context_pack` (`<= 8 400 Б`, `0` спиллов), постоянный якорь миссии `msn_*`, переживающий очистку `%TEMP%` (регидрация за `25.88 мс`) и `PCSC v2.3` (`247 Б <= 450 Б`), DAG-планировщик воркстримов Кана с рантайм-блокировками записи `SEC-12C` и 3-way CoW-слиянием волн, детектор осцилляций `A -> B -> A` по SHA-256 без спавна Python (`379 Б`) и объединённый корневой `Stop` Blind-Spot Audit (потолок `<= 2` вместе с Admin).
- **Абсолютная ортогональность к Local Permissions (`SEC-12A..12C`):** неизменяемый флаг `never_elevate_permissions = true` в C++20, Python и SQLite `CHECK` гарантирует, что UltraCode никогда не меняет политику разрешений и не выдаёт `auto_approve` вне `Admin` (`100/100` проверок `5x2` ортогональности, `280/280` стресс-блокировок C++20 `SEC-12`, `0` обходов).
- **Подтверждённый эмпирический эффект (Этап 4 `v0.1.4`):**
  - **Двойной слепой аудит качества кода (`Критерии 1–4`, шкала 80 баллов):** **`+26.4%`** суммарного прироста (**`67/80`** против `53/80`: сценарий B `T2 tx_cache_engine` `25 -> 35/40`, **`+40.0%`**; сценарий C `T3 Admin dag_scheduler` `28 -> 32/40`, **`+14.3%`**), при **`41/41`** пройденных скрытых holdout-тестах по всем 6 рукавам (`8/8` T0, `15/15` T2, `18/18` T3) и **`9/9`** побайтовых откатах SHA-256 на `C0` и `C1`.
  - **Ноль раздувания Turn-0 и сжатие на 632-файловом проекте:** **`+0 Б`** роста Turn-0 eager-схемы MCP (`3 294 Б` по 6 eager-инструментам; `ultracode` строго ленивый), `0 Б` стеринга и **`-5.6%` `W1`** на `T0` (`61 942.9` против `65 602.8`), а также **`6 671 Б`** `context_pack` против `191 107 Б` исходников 9 затронутых файлов в реальном 632-файловом проекте Vulkan/Mixin Java+GLSL (**сжатие `28.65x` / `-96.51%` байт** за **`54.04 мс`** p50; `8.10x` / `-87.65%` против топ-10 FTS-файлов `54 026 Б`).
  - *Честная оговорка замеров:* Критерий 5 (качество тестов) в двойном слепом разборе честно оставлен `UNSCORED`, так как анонимизированный бандл экспортировал только метаданные тестовых файлов; изолированный CLI-стенд A/B выполнял `8–10` ручных shell-вызовов `run_uc_hook.py` на `B1`/`C1` (против `0` дополнительных ходов у нативных хуков IDE в продакшене), что объясняет дельту ходов и `W1` на этих двух рукавах.

> **Честная граница платформы:** встроенное всплывающее меню Antigravity IDE не предоставляет документированного API для плагинов, и AntiLimity не выполняет патчинга бинарников IDE или обхода разрешений хоста — UltraCode и Admin Mode реализованы нативно поверх всех пяти официальных документированных слоёв расширения (панель MCP App UI, официальный плагин `/ultracode` и `/admin`, официальные хуки жизненного цикла, нативный C++20 WAL `v12` движок и CLI `ultracode.bat` / `doctor.bat --ultracode`).

### Быстрый старт UltraCode

```powershell
# Включить UltraCode (ортогонально текущему режиму Local Permissions; вступает в силу мгновенно)
.\installer\ultracode.bat on

# Проверка статуса, закрепление уровня, миссия, context_pack и аудит
.\installer\ultracode.bat status
.\installer\ultracode.bat on --tier T2
.\installer\ultracode.bat tier auto
.\installer\ultracode.bat mission --set "Рефакторинг планировщика и проверка инвариантов" --root C:\path\to\project
.\installer\ultracode.bat pack "scheduler synchronization" --root C:\path\to\project
.\installer\ultracode.bat audit --root C:\path\to\project
.\installer\ultracode.bat off
```

Внутри Antigravity IDE откройте единую панель управления из боковой панели или вызовите **`/ultracode`** (`mcp_ace_ultracode`), чтобы переключать UltraCode, просматривать телеметрию уровня/миссии, собирать `context_pack` и планировать неконфликтные воркстримы.

---

## Admin Mode (`v0.1.3`)

**Admin Mode** остаётся вершиной Оси 1 (Local Permissions & Autonomy) и ортогонально сочетается с UltraCode:

```text
Request Review  ->  Default  ->  Auto  ->  Turbo  ->  Admin   [ + оверлей UltraCode ]
```

> **Admin:** *"Полное автономное владение авторизованной рабочей областью. Независимое планирование, принятие решений, выполнение, восстановление и завершение задач без рутинных запросов на подтверждение."* (`Full autonomous ownership of the authorized workspace. Independently plan, decide, execute, recover, and complete tasks without routine approval requests.`)

В отличие от `Turbo`, который ослабляет запросы подтверждения без изоляции границ проекта, снапшотов, проверки тестов или управляемого восстановления, **Admin Mode** обеспечивает пять инженерных опор при **`0 Б`** роста Turn-0 eager-схемы (`3 294 Б`) и **`0`** записей в БД (`9.0 мс` p50 `Stop`) в неактивных режимах:

1. **Интерактивная панель MCP App UI и официальный плагин (`/admin` и `/ultracode`):** автономная офлайн-панель SEP-1865 (`ui://antilimity/admin-panel.html`, `55 920 Б < 56 КиБ`, `aux_pane` + глобальная боковая панель, 128-битный `_UI_NONCE`, ноль DOM XSS, default-deny CSP) в связке с официальным плагином Antigravity (`plugins/antilimity/`) без дублирования процессов MCP или хуков.
2. **Официальный `Stop`-хук Verify Gate и защита от ложных пауз (`cap=2`):** нативный `quota_guard_fast.exe stop` перехватывает рутинные EN/RU вопросы-подтверждения и завершение без прогона тестов (`needs_verify=1`), строго ограничен `2` авто-подталкиваниями за ход и работает только в корневом диалоге (`0` вмешательства при `USER_CANCELED`, `MAX_*`, `[ADMIN_BLOCKED:]`, `[ULTRACODE_BLOCKED:]`, `COMPLETE`, `BLOCKED`, в субагентах и swarm-воркерах).
3. **Двухуровневые атомарные SHA-256 чекпоинты и откат в 1 клик:** Tier A контентно-адресуемые SHA-256 снапшоты (`46.3 мс` p50 на 12-файловом репо, Git и non-Git) и Tier B CoW-ветки `ace_branch`. Многофайловые `patch_verify` и `merge_branch` автоматически создают чекпоинт перед записью на диск; деструктивные `git reset --hard` / `git clean -fd` блокируются без свежего чекпоинта; каждый `rollback` сначала сохраняет страховочный снапшот `pre_rollback`.
4. **Замкнутый периметр проекта и неизменяемые границы `SEC-11A..11E`:** жёстко зашитый `forbid_os_elevation=true` в C++20, Python и SQLite `CHECK`, fail-closed изоляция корня проекта (блокировка записей наружу, NTFS junction/reparse, ADS, `~`, UNC, `~/.gemini/config/*`, правок DNS/служб), явное согласие на внешний `git push` (`SEC-11D`) и защита от самоповышения (`SEC-11E`). Подтверждено `10/10` заблокированных атак против `1/10` в `Turbo`.
5. **Журнал решений WAL `v12`, пивот после 2 ошибок и переживание очистки `%TEMP%`:** фиксирует обратимые решения в SQLite, определяет `10` тестовых экосистем (`3.7 мс` в среднем), после `2` ошибок подряд внедряет `[RECOVERY PIVOT REQUIRED]` (эскалация в `BLOCKED` после `3` попыток), сохраняет `## Admin Mode State` и `## UltraCode Mission State` внутри `PCSC v2.3` без спиллов (`<= 8 400 Б`) и полностью регидрирует сессию после удаления `%TEMP%` `state.db` (`25.9–27.5 мс`).

---

## Замеры

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="Полная прогрессия замеров AntiLimity v0.1.4: Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2 -> v0.1.3 Admin Mode -> v0.1.4 UltraCode" width="100%">
</div>

<br>

### Полная прогрессия релизов (`Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2 -> v0.1.3 -> v0.1.4`)

| Версия | Главный шаг | Подтверждённый эффект по квоте, скорости, качеству и автономности | Eager-схема |
| :--- | :--- | :--- | :---: |
| **Default Antigravity** | Исходная IDE без патча | 614-файловый набор Task A+B: `2.62M` W1 · `4.44M` W2 · `6.78M` CR · `15` клифов `>200k` · `883с` · `84.00/90` (`1` серьёзная галлюцинация). Только Task B: `2.12M` W1 · `3.70M` W2 · `5.43M` CR · `15` клифов. | — |
| **[`v0.1.0`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0)** | Базовый ACE + QuotaGuard | **Нативно vs. Default (A+B):** **`-66.5%` W1 (`2.99x`)**, **`-74.0%` W2 (`3.85x`)**, **`-82.1%` CR (`5.58x`)**, **`15 -> 0` клифов**, **`-22.8%` времени (`-201с`)**, `84.30/90` (`0` галлюцинаций). | `3 319 Б` |
| **[`v0.1.1`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.1)** | Точность, полиглот и C++20 | **Сверх `v0.1.0`:** `-89.5%` байт `mode="contract"`, `15.4x–20.6x` тёплые `grep`/`manifest`, `6.6x–13.25x` 5 новых нативных хуков, `7.8x` p50 WAL (16w), `100%` stdlib-фоллбэк; однодневный A/B Task A **`-22.2%` ходов · `-24.7%` CR · `-7.3%` W2 · `-7.5%` времени · `+0.30` слепой выигрыш** (`29.45/30` vs `29.15/30`). | `3 316 Б` |
| **[`v0.1.2`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.2)** | Win32 watcher, WAL v10, AST-snap, Graph/Verifier 2.5, 3-way CoW | **vs. Default (Task B, CLI-мост):** **`-60.3%` W1**, **`-68.1%` W2**, **`-73.6%` CR**, **`15 -> 1` клиф**, `55.00/60` (`0` галл., `99.5%` явных ссылок). **Сверх `v0.1.0` / `v0.1.1` (однодневный Task B):** **`-25.5%` / `-26.7%` W1**, **`-26.4%` / `-31.7%` W2**, **`-14.8%` / `-13.1%` времени**, **`-95.1%` сырых срезов**. **Движок:** `1 073x` 5k fp, `84.5x–170x` `manifest`, `19.8x` 2 МБ `PreInv`, `8.8x` 32w WAL p95 (`0` потерь), `0` спавнов по 6 форматам Tier-0. | `3 294 Б` |
| **[`v0.1.3`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.3)** | **Admin Mode** (MCP App UI, плагин `/admin`, `Stop`-хук, WAL v11, SHA-256 чекпоинты, `SEC-11A..11E`) | **Слой 1 (`v0.1.2 -> v0.1.3`):** **`0 Б`** роста Turn-0, не-админ `stop` **`9.0 мс`** (`0` записей в БД), `turbo` хуки `-5.4%..-21.2%`, 614f `manifest` **`0.165 мс`** / `grep` **`15.0 мс`**, `287` проверок безопасности (`97/97` `SEC-11`, `0` обходов). **Слой 2 (`Turbo` vs `Admin`):** **`6/6`** барьеров и **`10/10`** блокировок против `0/6` и `1/10`. **Слой 3 `ledger_engine` A/B (`18` тестов):** `18/18` PASS оба, **`-2.92%` W1**, **`-0.65%` W2**, **`-7.56%` вывод**, **`-5.71%` время** + проверенный откат туда-обратно. | `3 294 Б` |
| **[`v0.1.4`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.4)** *(Latest)* | **UltraCode** (фиолетовый UI, `/ultracode`, `T0–T3`, `context_pack`, якорь миссии, DAG-воркстримы, пивот `A->B->A`, WAL `v12`, `SEC-12A..12C`, `PCSC v2.3`) | **Слой 1 (`v0.1.3 -> v0.1.4`):** **`+0 Б`** роста Turn-0 (`3 294 Б`), 632f `manifest` **`0.213 мс`** / `grep` `120.9 мс`, **`context_pack` `6 671 Б` против `191 107 Б` исходников = `28.65x` (`-96.51%`) за `54.04 мс`**, миграции `v8..v11 -> v12` `265–385 мс` (`ok`), `3` DLL (`0` PDB). **Слой 2 (`S1–S8`):** **`8/8` PASS** (`T0 0 Б`, `100/100` `5x2` `SEC-12`, `280/280` C++20 `SEC-12` стресс-deny, пивот `379 Б`, регидрация `%TEMP%` `25.88 мс`, `5/5` фиолетовый UI). **Слой 3 живой 6-рукавный A/B (`41` скрытый holdout):** **`41/41`** PASS, `T0` `0 Б` стеринга и **`-5.6%` W1**, **`+26.4%` двойного слепого качества ядра (`53/80 -> 67/80`: T2 `25->35/40`, T3 `28->32/40`)**, `+20.3%` чтений / `+26.5%` снапшотов (`B1`), **`9/9`** SHA-256 откат (`C0` и `C1`). | **`3 294 Б`** |

<details>
<summary><strong>Детальные таблицы замеров: Слой 1/2/3 v0.1.4, v0.1.3 Admin Mode, 4-сторонний Task B A/B (Default / v0.1.0 / v0.1.1 / v0.1.2) и формулы W1/W2</strong></summary>

<br>

### 1. Слой 1 `v0.1.4` микробенчмарк и отсутствие регрессий (`v0.1.3` против `v0.1.4`)

| Параметр | Замер `v0.1.3` | Замер `v0.1.4` | Подтверждённый итог |
| :--- | :---: | :---: | :--- |
| **Eager MCP Wire Schema (6 инструментов)** | `3 294 Б` (`10` всего) | **`3 294 Б`** (`11` всего вкл. ленивый `ultracode`) | **`+0 Б` раздувания Turn-0** (`admin_panel.html` `55 920 Б < 56 КиБ`) |
| **Чистота бинарника `quota_guard_fast.exe`** | `679 424 Б` (`3` DLL) | **`846 848 Б` (`3` DLL)** | `winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`, `0` ошибок PE/PDB |
| **`PreInvocation` (`OFF` / `ON T0` / `ON T2 warm`, p50)** | `9.80 мс` (`0 Б`) | **`10.39` (`0 Б`) / `22.51` (`0 Б`) / `12.27 мс` (`0 Б`)** | **`0 Б` инъекции в OFF, `T0` и неизменных ходах `T2`** (`T2` cold `286 Б`, `T3` cold `312 Б`) |
| **`PreToolUse` (`OFF` / `ON allow` / `SEC-12C deny`, p50)** | `21.72 мс` (`allow`) | **`21.81` / `24.46` / `13.84 мс` (`deny`)** | Нативная C++20 защита блокировок воркстримов (`280/280` стресс-deny) |
| **`Stop` (`OFF` / `ON unified Admin+UC`, p50)** | `8.41 мс` (`{}`) | **`9.02` / `18.51 мс`** | Единый потолок `<= 2`, `0` записей в БД при OFF |
| **632-файловый проект: тёплый `manifest` / `grep` (10 запусков, p50)** | `0.295` / `118.87 мс` | **`0.213` / `120.88 мс`** (`4 486 Б` / `9 181 Б`) | Без регрессий (`75` строк совпадений, `OR`-пушдаун) |
| **632-файловый проект: синтез `v0.1.4 context_pack` (5 тёплых)** | *н/д (новый в v0.1.4)* | **`6 671 Б` (`<= 8 400 Б`, `0` спиллов) · `54.04 мс` p50** | **`28.65x` (`-96.51%`)** к `9` исходникам (`191 107 Б`); **`8.10x` (`-87.65%`)** к топ-10 FTS (`54 026 Б`) |
| **Миграции схемы WAL (`v8..v11 -> v12`)** | WAL `v11` | **`264.6–385.4 мс`** (`integrity_check = ok`) | `100%` сохранность строк + `30/30` 16-поточный TOCTOU стресс (`480` процессов, `0` потерь) |

### 2. Слой 2 `v0.1.4` детерминированная поведенческая матрица (`S1–S8`, `8/8` PASS)

| Сценарий | UltraCode OFF | UltraCode ON | Итог |
| :--- | :--- | :--- | :---: |
| **`S1` `T0` ноль накладных расходов** | `0 Б` PreInvocation | `0 Б` PreInvocation, `tier=T0`, `0` воркстримов | **PASS** |
| **`S2` `T2` `context_pack` и дельта-шлюз** | `0 Б` стеринга | `T2 (score=52)`, пак `4 400 Б <= 8 400 Б`, ход 1 `286 Б`, ход 2 hash-skip `0 Б` | **PASS** |
| **`S3` `T3` коллизия и CoW-слияние** | Пересекающаяся правка `allow` | Пересечение `deny` (`SEC-12C`, C++20 и Py), непересекающаяся `allow`, 3-way CoW `merge_wave ok=True` | **PASS** |
| **`S4` пивот анти-трэша `A->B->A`** | `0` пивотов (`0 Б`) | `oscillation_count=1`, `[ULTRACODE PIVOT]` `379 Б <= 420 Б`, повторный дедуп `0 Б` | **PASS** |
| **`S5` `PCSC v2.3` и очистка `%TEMP%`** | `0 Б` якоря миссии | `247 Б <= 450 Б`, регидрация из `ace_state.db` за **`25.88 мс`** (`< 50 мс`) | **PASS** |
| **`S6` ортогональность `5x2` (`SEC-12A/12B`)** | База 5 режимов | `100/100` проверок C++20+Py, `0` несанкционированных `auto_approve`, `0` мутаций политик, SQLite `CHECK=1` в обеих БД | **PASS** |
| **`S7` синергия Admin+UC и `Stop`** | Admin+OFF `450 Б` | Один объединённый шаг `429 Б <= 720 Б`, единый `Stop` `1` continue из 4 вызовов (`<= 2`), `[ULTRACODE_BLOCKED:]` -> `('BLOCKED', 0)` | **PASS** |
| **`S8` серверно-подтверждённый фиолетовый UI** | — | `55 920 Б`, Node DOM `5/5` режимов фиолетовые, `5/5` переживают переключение, без оптимизма, guard пустой ошибки, возврат на OFF, `0` XSS | **PASS** |

### 3. Слой 3 `v0.1.4` парный живой A/B на полной модели (`6` рукавов, `41` скрытый holdout и двойная слепая оценка)

| Рукав | Сценарий и режим | Скрытый Holdout | Видимые тесты | Время (с) | Ходы · Вызовы (Hook CLI) | `W1` / `W2` | Слепой аудит ядра (40 б.) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **A0** | T0 `paginate_util` (OFF) | `3/8 ->` **`8/8`** | `4/4` (`rc=0`) | `32.0` | `5` · `5 (0)` | `65 602.8` / `84 523.5` | *н/д (тривиальная правка)* |
| **A1** | T0 `paginate_util` (ON) | `3/8 ->` **`8/8`** | `4/4` (`rc=0`) | `54.0` | `6` · `8 (3)` | **`61 942.9` (`-5.6%`)** / `89 718.8` | `T0 (score=3)`, `0 Б` стеринг |
| **B0** | T2 `tx_cache_engine` (OFF) | `3/15 ->` **`15/15`** | `21/21` (`rc=0`) | `396.0` | `10` · `22 (0)` | `439 691.1` / `590 635.2` | `25 / 40` (`5, 6, 7, 7`) |
| **B1** | T2 `tx_cache_engine` (ON) | `3/15 ->` **`15/15`** | `19/19` (`rc=0`) | `494.0` | `13` · `25 (8)` | `566 966.7` / `782 388.2` | **`35 / 40` (`8, 9, 9, 9`, `+40.0%`)** |
| **C0** | T3 `dag_scheduler` (Admin+OFF) | `2/18 ->` **`18/18`** | `28/28` (`rc=0`) | `394.0` | `9` · `26 (4)` | `455 257.5` / `590 020.8` | `28 / 40` (`6, 8, 7, 7`) |
| **C1** | T3 `dag_scheduler` (Admin+ON) | `2/18 ->` **`18/18`** | **`38/38`** (`rc=0`) | `519.0` | `14` · `34 (10)` | `597 910.2` / `835 013.5` | **`32 / 40` (`9, 7, 8, 8`, `+14.3%`)** |

- **Суммарный двойной слепой аудит ядра (`B + C`, шкала 80 баллов):** **`67/80` (`83.8%`)** против `53/80` (`66.3%`) = **`+14/80` (`+26.4%`)** по `(Многопоточность, Граничные случаи, Изоляция/Откат, Архитектура)`. Критерий 5 честно `UNSCORED` (экспорт только метаданных тестов). `0` клифов `>200k` и `0` утечек `.pyc` по всем 6 рукавам.
- **Замер многопоточности (`B0` против `B1`):** при 4 читателях + 1 параллельном снапшоте (`0.5 с`) `B1` дал **`23 097.8 чт/с` (`+20.3%`)** и **`15 679.1 снап/с` (`+26.5%`)** против `B0` (`19 205.2` / `12 391.2`, `0` ошибок у обоих); на чистом `get()` без снапшотов (`1.0 с`) простой лок `B0` быстрее (`99 432.4` против `47 641.8 чт/с`).
- **Проверка SHA-256 отката Admin (`C0` и `C1`):** оба чекпоинта `chk_b629fbbf78` (`C0`) и `chk_02c48e6d2a` (`C1`) восстановили `9/9` файлов с точным совпадением SHA-256 (`18 367 Б`, `0` расхождений, holdout вернулся с `18/18` к `2/18`, деревья побайтово идентичны).

### 4. Исторические базы `v0.1.3` Admin Mode и 4-сторонний Task B (`Default -> v0.1.0 -> v0.1.1 -> v0.1.2`)

- **`v0.1.3` Admin Mode против `Turbo` (`ledger_engine`, 18 тестов):** `18/18` PASS оба, **`-2.92%` W1** (`303.0k` против `312.1k`), **`-0.65%` W2** (`366.2k` против `368.6k`), **`-7.56%` вывод**, **`-5.71%` время** (`245с -> 231с`), `1` SHA-256 чекпоинт + `2` решения WAL + живой откат туда-обратно (`607 мс` -> `15` падений -> `506 мс` -> `18/18` PASS); Слой 2 `6/6` барьеров и `10/10` блокировок `SEC-11` против `0/6` и `1/10` в `Turbo`.
- **Однодневный контролируемый Task B (`v0.1.0` -> `v0.1.1` -> `v0.1.2`):** `W1` `1 130 032 -> 1 148 171 -> 842 059` (`-25.5%` / `-26.7%`, `-60.3%` к Дефолту `2 121 038`); `W2` `1 605 692 -> 1 728 364 -> 1 181 129` (`-26.4%` / `-31.7%`, `-68.1%` к Дефолту `3 700 571`); клифы `15 -> 4 -> 5 -> 1`; время `607с -> 595с -> 517с`; сырые срезы `41 -> 2` (`-95.1%`); `55.00/60` (`0` галлюцинаций, `99.5%` явных ссылок).
- **Суммарно Task A + B (`v0.1.0` нативный против Дефолта):** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-кеша (`5.58x`), `15 -> 0` клифов, `-22.8%` времени (`-201с`), `84.30/90` (`0` галлюцинаций против `1` серьёзной в дефолте). Task D PCSC handoff: `12 -> 0` клифов, `-37.7% W1`, `-45.5% W2`, `13` багов в Фазе 3 против `1`.

Канонические формулы (`payload/scripts/agy_quota_audit.py`): `W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, где `mult = 2.0` выше `200 000` токенов и `1.0` иначе (Слой 3 `v0.1.4` использует каноническую формулу `W2 = in + 0.25*cr + 6.0*out` напрямую; `5.0*out` в `W2` применялось только в историческом замере Слоя 3 `v0.1.3` на `ledger_engine`). Полные таблицы, компромиссы и границы замеров: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Архитектура

<div align="center">
  <img src="docs/assets/architecture.svg" alt="Локальная архитектура AntiLimity v0.1.4 с ортогональным фиолетовым оверлеем UltraCode поверх всех 5 режимов Local Permissions" width="100%">
</div>

<br>

| Интерфейс | Уровень | Назначение |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Пакетные Контракты 2.5 на 15 языках (`[guards]`, `const_val`, `body_sha256`), AST-привязка срезов `lines` (`-95.1%` сырых срезов + хвост `[remaining]`), `symbol`, `outline`, `diff`, заголовки `<= 220 Б`. |
| `mcp_ace_grep` | Eager | Structural FTS5 2.5 (`def:`/`call:`/`code:`/`comment:`/`path:`/`ext:`), `OR`-пушдаун для regex `|` (`14.2x`), ранжирование BM25 + code-tier, `O(k)` дельта-синк от Win32 watcher, теги символов и `[comment]`. |
| `mcp_ace_graph` | Eager | Graph 2.5 (`dossier(depth=1..3)`, `impact`, кратчайший `path`, `READS_FIELD`/`field_access`, `bundle`), общий Manifest 2.5 (`S/O/I/R`, `tools/`), Verifier 2.5 (`6/6`, `0%` FP), Oracle 2.0 (`.jar`/`.whl`/`.pyi`/`.d.ts`). |
| `mcp_ace_exec` | Eager | Выполнение команд с нарезкой `stdout#N`, контекстный `diagnose` со встраиванием символа и атомарный `patch_verify` (`dry_run`, офлайн AST, 9 семейств команд, защита манифестов SEC-9, авто-чекпоинт Admin, откат по SHA-256). |
| `mcp_ace_vm` | Eager | Ограниченный пул из 4 тёплых песочниц Python VM (`BoundedSemaphore(4)`, ресайкл `192 МиБ`, Win32 Job Object + PEP 578, защита от ReDoS) с `G.path()`, `G.field_access()`, `G.mixin_map()`, `S.ast_slice()`, `S.diff()`. |
| `mcp_ace_memory` | Eager | Repo World Model 2.0 (релевантный `brief` под задачу, `0` ложных `[WORLD_DRIFT]`, SHA-256 инварианты символов) и капсулы **`PCSC v2.3`** SHA-256 (`<= 8 400 Б` вкл. `## Admin Mode State` + `## UltraCode Mission State`, `0` спиллов). |
| `ultracode` · `admin` · `admin_ui_action` | Lazy / App (`0 Б`) | Ортогональный движок UltraCode (`context_pack`, `mission`, `plan_workstreams`, `claim`/`replan`/`merge_wave`, `record_hypothesis`/`record_review`) + инструмент Admin Mode (`aux_pane` + `global`, `0` обязательных параметров) + скрытый мост `_UI_NONCE`, обслуживающий `ui://antilimity/admin-panel.html` (`55 920 Б < 56 КиБ`, SEP-1865 Purple Overlay). |
| `branch` · `media` | Lazy (`0 Б`) | Построчный 3-way CoW-мерж на чистом Python + AST-ворота Gate 1.5 + авто-чекпоинт Admin до мержа + `merge_wave` UltraCode + `conflict_mode="markers"` + `verify_cmd`/`auto_merge` и защищённые контакт-листы медиа. |
| `quota_guard_fast.exe` | Native C++20 | Статический `/MT` `/DEBUG:NONE` диспетчер (`846 848 Б`, `19` нативных инструментов + единый `Stop`-хук, строго 3 системные DLL), WAL `user_version=12` (`5` таблиц `admin_*` + `6` `ultracode_*`), `< 1 мс` классификатор `T0–T3`, `SEC-11A..11E` и `SEC-12A..12C`, SHA-256 пивот осцилляций `A->B->A` без спавнов, 6-форматные Tier-0 валидаторы + 14 языков AST и 2-пробная защита WAL от TOCTOU. |

---

## Быстрая установка

**Требования:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` рекомендуется для встроенных грамматик Tree-sitter).

### Готовый релизный архив (в 1 клик)

1. Скачайте **`AntiLimity-v0.1.4.1-win64.zip`** и **`SHA256SUMS.txt`** со страницы [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Распакуйте в любую папку (поддерживаются кириллица, пробелы и скобки) и запустите **`install.bat`**.
3. Выберите `[1] Clean Engine` (движок + единая панель и плагин Admin Mode / UltraCode) или `[2] Full Engineering Profile` (движок + инженерные правила), затем **перезапустите Antigravity IDE**.

### Справочник команд (`installer/` и корень релизного архива)

| Скрипт | Назначение |
| :--- | :--- |
| **`install.bat`** | Установка в 1 клик или транзакционное обновление (`v0.1.0 / v0.1.1 / v0.1.2 / v0.1.3 -> v0.1.4`) с сохранением конфигов и `ace_state.db`. |
| **`admin.bat`** | Управление Осью 1 (Admin Mode): `on <root>`, `status`, `audit`, `rollback <chk_id>`, `off`. |
| **`ultracode.bat`** | Управление Осью 2 (UltraCode): `on [--tier T2]`, `off`, `status`, `tier auto`, `mission`, `plan`, `pack`, `audit`. |
| **`doctor.bat`** | Глубокая диагностика по 17 проверкам (`--deep`, `--fix`, `--json`, `--gc-cache`, `--ultracode status\|on\|off`). |
| **`uninstall.bat`** | Полный откат к бэкапу до установки (`-RollbackLastUpgrade` откатывает только последний апгрейд; `-KeepMemory` сохраняет `ace_state.db`). |

### Транзакционное обновление (`v0.1.0 / v0.1.1 / v0.1.2 / v0.1.3 -> v0.1.4`)

Повторный запуск **`install.bat`** поверх любой прошлой установки обновляет систему безопасно и транзакционно:
- Сохраняет исходный pre-install бэкап через цепочку обновлений и автоматически откатывает изменения при сбое копирования или самопроверки в изолированном `ACE_CACHE_DIR` / MCP App ресурсе.
- Выполняет глубокое слияние пользовательских правок `quota_guard_config.json` с параметрами `v0.1.4` (добавляя `"ultracode"` с неизменяемым `never_elevate_permissions: true` и `"autonomy"` с `forbid_os_elevation: true`, не включая их принудительно без `-AutonomyMode admin` или `-UltraCode`), не трогая живую память `ace_state.db` и инварианты репозитория.
- Разворачивает единый `payload/ui/admin_panel.html`, скиллы `/admin` и `/ultracode`, официальный плагин `plugins/antilimity/` без дублирования MCP/хуков, регистрирует `mcp_ace_ultracode` и атомарно подменяет заблокированный `quota_guard_fast.exe` и проверенный по `MANIFEST.sha256` каталог `vendor_py312`.

### Из исходников (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Если установлен MSVC — `quota_guard_fast.exe` скомпилируется автоматически; без MSVC установщик переключится на чистый Python (`python -S -B`) и встроенные stdlib AST/лексические парсеры со `100%` полнотой.

<details>
<summary><strong>Тихая установка CLI, управление Admin и UltraCode, проверка SHA-256, глубокий doctor, очистка кеша, аудит квоты и удаление</strong></summary>

```powershell
# Проверка целостности архива
Get-FileHash .\AntiLimity-v0.1.4.1-win64.zip -Algorithm SHA256

# Неинтерактивная установка или обновление (опционально -UltraCode и/или -AutonomyMode admin -AdminRoot <путь>)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -UltraCode -AutonomyMode admin -AdminRoot C:\path\to\project -NonInteractive -NoRestart

# Управление Осью 1 (Admin Mode) и Осью 2 (UltraCode) через CLI
.\installer\admin.bat on C:\path\to\project
.\installer\admin.bat status
.\installer\admin.bat rollback <checkpoint_id>
.\installer\ultracode.bat on
.\installer\ultracode.bat status
.\installer\ultracode.bat audit --root C:\path\to\project
.\installer\ultracode.bat off

# Глубокая диагностика здоровья (17 проверок, WAL v12, Admin Mode и UltraCode; --deep, --fix, --json, --gc-cache, --ultracode)
.\installer\doctor.bat --deep
.\installer\doctor.bat --ultracode status
.\installer\doctor.bat --gc-cache

# Просмотр телеметрии экономии (поддерживает --compare и --tools)
.\installer\check_quota_audit.bat

# Полный откат (или -RollbackLastUpgrade / -KeepMemory)
.\installer\uninstall.bat
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -RollbackLastUpgrade
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\uninstall.ps1 -KeepMemory
```

</details>

---

## Безопасность

- **100% чистый код в Git:** без `.exe`, `.pyd` и `.dll` в истории; релизные архивы собираются воспроизводимо с `SHA256SUMS.txt` и детерминированным `vendor_py312/MANIFEST.sha256`.
- **Поверхность из 3 системных DLL (`/DEBUG:NONE`):** `quota_guard_fast.exe` (`846 848 Б`, `/MT`) импортирует строго `winsqlite3.dll`, `bcrypt.dll` и `KERNEL32.dll` — без сетевых библиотек и без встроенных `.pdb` путей.
- **Песочницы `SEC-1..12` и 100% паритет C++20 <-> Python:** `ace_vm` применяет белые списки AST, `BoundedSemaphore(4)`, Win32 Job Objects, PEP 578 и таймауты ReDoS; `SEC-1..10` защищают `patch_verify`, `merge_branch`, `ace_ext_oracle` и `quota_media_sheets`; **`SEC-11A..11E`** обеспечивают неизменяемый `forbid_os_elevation=true`, fail-closed изоляцию корня проекта, согласие на внешний `git push` и защиту от самоповышения; **`SEC-12A..12C`** обеспечивают неизменяемый `never_elevate_permissions=true` в C++20/Python/SQLite `CHECK`, защиту от самопереключения и кросс-осевых мутаций (`100/100` проверок ортогональности `5x2`, `280/280` стресс-блокировок C++20), а также рантайм-блокировки записи активных воркстримов (включая расширенные префиксы Win32 `\\?\`/`\\.\`/`//?/` и UTF-8 паритет `?`-глоба).
- **Только локальное хранение:** базы SQLite WAL `v12`, SHA-256 чекпоинты, якоря миссий, индексы FTS5 и капсулы `PCSC v2.3` не покидают `%USERPROFILE%\.gemini\` (и горячий кеш хуков `%TEMP%\agy_quota_guard\`).

<details>
<summary><strong>Структура репозитория и сборка/тесты из исходников</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # Сборка MSVC, упаковка Tree-sitter, 7 наборов проверок, релиз
├── docs/                         # Архитектура, бенчмарки, безопасность, траблшутинг, GDI-проверенные SVG
├── installer/                    # Установщик, деинсталлятор, doctor, admin, ultracode, аудитор квоты
├── payload/                      # MCP-сервер ACE, движки/UI/плагин/скиллы Admin и UltraCode, хуки C++20/Py
├── scripts/                      # Сборщик релизного архива и сканер гигиены репозитория/ZIP/плагина
└── tests/                        # Ядро (7), E2E (10), Tier A (G1-G9), endurance (E1-E10), Admin (A1-A7), UltraCode (U1-U7)
```

```powershell
# 1. Статическая проверка гигиены, версий, схемы плагина, кодировок, синтаксиса и утечек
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

# 4. Сборка Release ZIP + SHA256SUMS.txt и запуск всех наборов верификации
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.4.1-win64.zip
python -B tests/test_v011_stress_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip
python -B tests/test_v012_endurance_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip
python -B tests/test_v013_admin_mode.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip
python -B tests/test_v014_ultracode.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.4.1-win64.zip
```

</details>

---

## Документация

[Архитектура](docs/ARCHITECTURE.md) · [Бенчмарки](docs/BENCHMARKS.md) · [Безопасность](docs/SECURITY_AND_PRIVACY.md) · [Решение проблем](docs/TROUBLESHOOTING.md) · [Проверка бинарников](payload/scripts/README_BINARIES.md) · [История изменений](CHANGELOG.md) · [Участие в разработке](CONTRIBUTING.md) · [Сторонние лицензии](THIRD_PARTY_NOTICES.md) · [Лицензия MIT](LICENSE)
