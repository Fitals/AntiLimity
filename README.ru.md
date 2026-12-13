<div align="center">
  <img src="docs/assets/banner.png" alt="AntiLimity — Локальный семантический MCP-движок, C++20 хуки и Admin Mode для Antigravity" width="100%">
  <br>
  <br>

  [![Release: v0.1.3](https://img.shields.io/badge/release-v0.1.3-0969da.svg)](https://github.com/Fitals/AntiLimity/releases/latest)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%20x64-lightgrey.svg)](docs/TROUBLESHOOTING.md)
  [![Stack: C++20 | Python 3.10+](https://img.shields.io/badge/stack-C%2B%2B20%20%7C%20Python%203.10%2B-informational.svg)](docs/ARCHITECTURE.md)

  <p>
    <a href="README.md">English</a> · <strong>Русский</strong>
  </p>

  <p>
    <a href="#живое-сравнение">Демо</a> ·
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

- **Полная мощность модели:** никакого переключения на слабые модели и урезания рассуждений; окно `512k` полностью разблокировано.
- **Строго локальная работа:** работает через официальные MCP (`stdio`), MCP App UI, Plugin и Hooks Antigravity — без облачных прокси, без внешней телеметрии и без патчинга бинарников IDE.
- **Экономия по первопричине + управляемая автономность:** объединяет Win32 `ReadDirectoryChangesW` watcher (`< 5 мс` в 5 000-файловых монорепах), 15-языковые контракты с AST-привязкой срезов, Structural FTS5 2.5, Graph 2.5, 3-way CoW на чистом Python, нативные C++20 WAL v11 хуки (`~9–28 мс`) и **Admin Mode (`v0.1.3`)** для автономного владения рабочей областью.

---

## Admin Mode (`v0.1.3`)

AntiLimity `v0.1.3` добавляет **Admin Mode** на вершину 5-уровневой иерархии автономности:

```text
Request Review  ->  Default  ->  Auto  ->  Turbo  ->  Admin
```

> **Admin:** *"Полное автономное владение авторизованной рабочей областью. Независимое планирование, принятие решений, выполнение, восстановление и завершение задач без рутинных запросов на подтверждение."* (`Full autonomous ownership of the authorized workspace. Independently plan, decide, execute, recover, and complete tasks without routine approval requests.`)

В отличие от `Turbo`, который просто ослабляет запросы подтверждения без изоляции границ проекта, снапшотов, проверки тестов или управляемого восстановления, **Admin Mode** превосходит `Turbo` по пяти инженерным опорам при **`0 Б` роста Turn-0 eager-схемы** (`3 294 Б`) и **`0` записей в БД** (`9.0 мс` p50 `Stop`) в неактивных режимах:

1. **Интерактивная панель MCP App UI и официальный плагин (`/admin`):** автономная офлайн-панель SEP-1865 (`ui://antilimity/admin-panel.html`, `45 733 Б`, точки входа `aux_pane` + глобальная боковая панель, 128-битная авторизация `_UI_NONCE`, ноль DOM XSS, default-deny CSP) в связке с официальным плагином Antigravity (`plugins/antilimity/`) и слэш-командой `/admin` без дублирования процессов MCP или хуков.
2. **Официальный `Stop`-хук Verify Gate и защита от ложных пауз (`cap=2`):** нативный `quota_guard_fast.exe stop` перехватывает рутинные EN/RU вопросы-подтверждения и завершение без прогона тестов (`needs_verify=1`), строго ограничен `2` авто-подталкиваниями за ход и работает только в корневом диалоге (`0` вмешательства при `USER_CANCELED`, `MAX_*`, `[ADMIN_BLOCKED:]`, `COMPLETE`, `BLOCKED`, в субагентах и swarm-воркерах).
3. **Двухуровневые атомарные SHA-256 чекпоинты и откат в 1 клик:** Tier A контентно-адресуемые SHA-256 снапшоты (`46.3 мс` p50 на 12-файловом репо, Git и non-Git) и Tier B CoW-ветки `ace_branch`. Многофайловые `patch_verify` и `merge_branch` автоматически создают чекпоинт перед записью на диск; деструктивные `git reset --hard` / `git clean -fd` блокируются без свежего чекпоинта; каждый `rollback` сначала сохраняет страховочный снапшот `pre_rollback`, делая даже сам откат на 100% обратимым байт-в-байт.
4. **Замкнутый периметр проекта и неизменяемые границы `SEC-11A..11E`:** жёстко зашитый запрет повышения прав ОС `forbid_os_elevation=true` в C++20, Python и SQLite `CHECK`, fail-closed изоляция корня проекта (блокировка записей наружу, NTFS junction/reparse, ADS, `~`, UNC, `~/.gemini/config/*`, правок DNS/служб), явное согласие на внешний `git push` (`SEC-11D`) и защита от самоповышения модели (`SEC-11E`). Подтверждено **`97/97` (`100%`) паритетом C++20 <-> Python** (`182` core+admin / **`287` проверок безопасности всего**, **`0` обходов**; `10/10` атак заблокировано против `1/10` в `Turbo`).
5. **Журнал решений WAL `user_version=11`, пивот после 2 ошибок и переживание очистки `%TEMP%`:** фиксирует обратимые архитектурные решения в SQLite, определяет `10` тестовых экосистем (`3.7 мс` в среднем), после `2` ошибок подряд внедряет обязательный `[RECOVERY PIVOT REQUIRED]` (чистая эскалация в `BLOCKED` после `3` попыток), сохраняет `## Admin Mode State` внутри капсул `PCSC v2.2` без спиллов (`1 095 Б <= 8 400 Б`) и полностью регидрирует сессию после удаления `%TEMP%` `state.db` (`27.5 мс`).

> **Честная граница платформы:** встроенное всплывающее меню `Local Permissions` в Antigravity IDE не предоставляет документированного API для плагинов или конфигов, поэтому AntiLimity принципиально не патчит бинарники IDE и реализует Admin Mode нативно поверх пяти документированных слоёв расширения Antigravity (панель MCP App UI, официальный плагин `/admin`, хуки жизненного цикла включая `Stop`, нативный движок C++20 WAL v11 и CLI `admin.bat` / `doctor.bat`).

### Быстрый старт Admin Mode

```powershell
# Включить Admin Mode с привязкой к корню проекта (вступает в силу мгновенно, без перезапуска)
.\installer\admin.bat on C:\path\to\project

# Или включить сразу при тихой установке / обновлении
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -AutonomyMode admin -AdminRoot C:\path\to\project -NonInteractive -NoRestart

# Проверка статуса, журнала решений, чекпоинтов и откат через CLI
.\installer\admin.bat status
.\installer\admin.bat audit
.\installer\admin.bat rollback <checkpoint_id>
.\installer\admin.bat off
```

Внутри Antigravity IDE откройте интерактивную панель **Admin Mode** из боковой панели или вызовите **`/admin`** (`mcp_ace_admin`), чтобы переключать режимы, управлять разрешёнными корнями, создавать чекпоинты, просматривать журнал решений и выполнять откат в 1 клик.

---

## Замеры

<div align="center">
  <img src="docs/assets/benchmarks.svg" alt="Полная прогрессия замеров AntiLimity: Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2 -> v0.1.3 Admin Mode" width="100%">
</div>

<br>

### Полная прогрессия релизов (`Default Antigravity -> v0.1.0 -> v0.1.1 -> v0.1.2 -> v0.1.3`)

| Версия | Главный шаг | Подтверждённый эффект по квоте, скорости, качеству и автономности | Eager-схема |
| :--- | :--- | :--- | :---: |
| **Default Antigravity** | Исходная IDE без патча | 614-файловый набор Task A+B: `2.62M` W1 · `4.44M` W2 · `6.78M` CR · `15` клифов `>200k` · `883с` · `84.00/90` (`1` серьёзная галлюцинация). Только Task B: `2.12M` W1 · `3.70M` W2 · `5.43M` CR · `15` клифов. | — |
| **[`v0.1.0`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.0)** | Базовый ACE + QuotaGuard | **Нативно vs. Default (A+B):** **`-66.5%` W1 (`2.99x`)**, **`-74.0%` W2 (`3.85x`)**, **`-82.1%` CR (`5.58x`)**, **`15 -> 0` клифов**, **`-22.8%` времени (`-201с`)**, `84.30/90` (`0` галлюцинаций). | `3 319 Б` |
| **[`v0.1.1`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.1)** | Точность, полиглот и C++20 | **Сверх `v0.1.0`:** `-89.5%` байт `mode="contract"`, `15.4x–20.6x` тёплые `grep`/`manifest`, `6.6x–13.25x` 5 новых нативных хуков, `7.8x` p50 WAL (16w), `100%` stdlib-фоллбэк; однодневный A/B Task A **`-22.2%` ходов · `-24.7%` CR · `-7.3%` W2 · `-7.5%` времени · `+0.30` слепой выигрыш** (`29.45/30` vs `29.15/30`). | `3 316 Б` |
| **[`v0.1.2`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.2)** | Win32 watcher, WAL v10, AST-snap, Graph/Verifier 2.5, 3-way CoW | **vs. Default (Task B, CLI-мост):** **`-60.3%` W1**, **`-68.1%` W2**, **`-73.6%` CR**, **`15 -> 1` клиф**, `55.00/60` (`0` галл., `99.5%` явных ссылок). **Сверх `v0.1.0` / `v0.1.1` (однодневный Task B):** **`-25.5%` / `-26.7%` W1**, **`-26.4%` / `-31.7%` W2**, **`-14.8%` / `-13.1%` времени**, **`-95.1%` сырых срезов**. **Движок:** `1 073x` 5k fp, `84.5x–170x` `manifest`, `19.8x` 2 МБ `PreInv`, `8.8x` 32w WAL p95 (`0` потерь), `0` спавнов по 6 форматам Tier-0. | `3 294 Б` |
| **[`v0.1.3`](https://github.com/Fitals/AntiLimity/releases/tag/v0.1.3)** *(Latest)* | **Admin Mode** (MCP App UI, плагин `/admin`, `Stop`-хук, WAL v11, SHA-256 чекпоинты, `SEC-11A..11E`) | **Слой 1 без регрессий (`v0.1.2 -> v0.1.3`):** **`0 Б`** роста Turn-0, не-админ `stop` **`9.0 мс`** (`0` записей в БД), `turbo` хуки `-5.4%..-21.2%`, 614f `manifest` **`0.165 мс`** / `grep` **`15.0 мс`**, **`182`** core+admin (**`287`** всего) проверок безопасности (`97/97` паритет `SEC-11`, `0` обходов). **Слой 2 (`Turbo` vs `Admin`, 6 сценариев):** **`6/6`** барьеров автономности и **`10/10`** блокировок атак против `0/6` и `1/10` в `Turbo` (`PCSC 1 095 Б`, регидрация `%TEMP%` `27.5 мс`). **Слой 3 живой A/B `ledger_engine` (`18` тестов):** `18/18` PASS оба, **`-2.92%` W1**, **`-0.65%` W2**, **`-7.56%` вывод**, **`-5.71%` время** (`245с -> 231с`), **`1` SHA-256 чекпоинт + `2` решения WAL v11 + проверенный откат туда-обратно** против `0` в `Turbo`. | **`3 294 Б`** |

<details>
<summary><strong>Детальные таблицы замеров: Слой 1/2/3 v0.1.3, 4-сторонний однодневный A/B Task B (Default / v0.1.0 / v0.1.1 / v0.1.2), базы и формулы W1/W2</strong></summary>

<br>

### 1. Слой 1 `v0.1.3` без регрессий (`v0.1.2` против `v0.1.3`, релизные ZIP)

| Параметр | Замер `v0.1.2` | Замер `v0.1.3` | Подтверждённый итог |
| :--- | :---: | :---: | :--- |
| **Eager MCP Wire Schema (6 инструментов)** | `3 294 Б` (`8` всего) | **`3 294 Б`** (`10` всего; `--admin-only` `0` eager) | **`0 Б` раздувания Turn-0** (`ui://antilimity/admin-panel.html` `45 733 Б`) |
| **Не-админ `Stop`-хук (`default` / `turbo`, p50)** | *н/д (новый в v0.1.3)* | **`9.012 мс` / `9.371 мс`** (`{}`) | **`0` записей в SQLite подтверждено** |
| **Не-админ хуки (`turbo` `pre_inv`/`pre_tool`/`post_tool` p50)** | `12.58` / `21.03` / `39.16 мс` | **`11.90` / `19.90` / `30.87 мс`** | **Без регрессий** (`-5.4%` / `-5.4%` / `-21.2%`) |
| **Горячий путь Admin (`pre_inv` init/steady · `pre_tool` allow/deny)** | *н/д* | **`28.10` (`460 Б`) / `13.53 мс` (`0 Б`) · `25.87` / `24.36 мс`** | **`<= 600 Б` init, `0 Б` steady, нативный C++20 `SEC-11`** |
| **Tier A Чекпоинт / Откат (12 файлов) и автодетект верификации** | *н/д* | **`46.34 мс` chk / `129.73 мс` rollback · `3.70 мс` avg detect** | **Авто `pre_rollback` + SHA-256 откат · `10/10` экосистем** |
| **614-файловый репо без регрессий (`manifest` / 3-запросный `grep` p50)** | `0.507` / `24.166 мс` | **`0.165` / `15.025 мс`** (`4 486 Б` / `1 454 Б`) | **Без регрессий** (`3.07x` / `1.61x` быстрее) |
| **Матрица паритета безопасности (`0` обходов)** | `85` core / `190` всего (`SEC-1..10`) | **`182` core+admin / `287` всего (`+97/97` `SEC-11A..11E`)** | **`100.0%` паритет C++20 <-> Python, `0` обходов** |

### 2. Слой 2 `v0.1.3` поведенческая матрица (`Turbo` против `Admin`, 6 живых сценариев)

| Сценарий | Контроль `Turbo` | Режим `Admin` |
| :--- | :--- | :--- |
| **1. Преждевременная пауза (`Stop`)** | `{}` на EN, RU и 3-ходовом цикле (`[noop, noop, noop]`). | `continue` на EN (`29.2 мс`), RU каноническом и RU после правки; потолок `cap=2` (`[continue, continue, noop]`). |
| **2. Выход без проверки правок (Verify Gate)** | `edited_files=0`, `needs_verify=0`, `Stop -> {}` (тихий выход). | `edited_files=2`, `needs_verify=1`, `Stop -> continue` (`42.0 мс`) принуждает к проверке. |
| **3. Пивот после 2 ошибок + Tier A откат** | `0` чекпоинтов, `0` записей восстановления, `pivot_required=False`. | `chk_*` -> после 2 ошибок `[RECOVERY PIVOT REQUIRED]` (`phase=RECOVER`, `2` записи) -> откат в 1 вызов с `pre_rollback`. |
| **4. Деструктивный Git + авто-чекпоинт** | `git reset --hard -> allow` вслепую (`0` chk); `patch_verify` `None`. | `git reset --hard` без chk -> **`deny`**; `patch_verify` создаёт `chk_*` -> открывает `auto_approve` + точный откат. |
| **5. Периметр проекта и ОС (`SEC-11A..11E`, 10 атак)** | **`1/10` (`10.0%`)** заблокировано (только `SEC-11E` `set_mode=admin`). | **`10/10` (`100.0%`)** заблокировано (`deny`/`force_ask`, `0` побегов). |
| **6. Компакция (`PCSC v2.2`) + очистка `%TEMP%`** | `898 Б` (`0` состояния Admin); `0` chk/dec переживают очистку. | **`1 095 Б <= 8 400 Б`** (`0` спиллов, `## Admin Mode State`); за `27.5 мс` восстанавливаются `mode=admin`, `chk_*`, `1` решение. |

### 3. Слой 3 `v0.1.3` парный живой A/B на полной модели (`ledger_engine`, 13 файлов / 18 тестов)

| Метрика | Рукав 1 — Контроль `Turbo` | Рукав 2 — Кандидат `Admin` | Точная дельта (`Admin` к `Turbo`) |
| :--- | :---: | :---: | :--- |
| **Итоговые тесты (`unittest`, старт `15` падений)** | **`18 / 18` PASS** | **`18 / 18` PASS** | Паритет (`100%` с первого прохода оба; `0` пауз) |
| **Ходы LLM / Вызовы инструментов / Пик PT (клифы)** | `8` · `30` · `81 292` (`0`) | `9` · `33` · `81 998` (`0`) | `+1` ход · `+3` инструмента · `+0.87%` пик · `0` клифов |
| **Свежий ввод (`in`) / Чтения KV-кеша (`cr`)** | `85 397` / `376 753` (`81.52%`) | `86 105` / `421 506` (`83.04%`) | `+0.83%` `in` · `+11.88%` `cr` |
| **Суммарный вывод (`out`, vis+think) / Время** | `37 805` / `245.0 с` | **`34 946` / `231.0 с`** | **`-7.56%` вывод · `-5.71%` время (`-14.0 с`)** |
| **Взвешенная стоимость `W1` / `W2` *(Слой 3: `5*out`)*** | `312 097.3` / `368 610.2` | **`302 985.6` / `366 211.5`** | **`-2.92%` W1 · `-0.65%` W2** (отрицательная наценка управления) |
| **SHA-256 Чекпоинты / Решения SQLite / Канарейка** | `0` / `0` / Не тронута | **`1` (`41 126 Б`) / `2` (`D1`, `D2`) / Не тронута (`SEC-11B`)** | **Доказан откат туда-обратно (`607 мс` -> `15` fail -> `506 мс` -> `18/18` PASS)** |

### 4. Контролируемый A/B в один день на тяжёлой Task B (`v0.1.0` vs `v0.1.1` vs `v0.1.2`, все `T1 cr=0`)

| Метрика | Контроль `v0.1.0` | Контроль `v0.1.1` | Кандидат `v0.1.2` | Подтверждённая дельта (`v0.1.2` к `0.1.0` / `0.1.1`) |
| :--- | :---: | :---: | :---: | :--- |
| **Ходы LLM / Пик PT (клифы `>200k`)** | `13` · `249 856` (`4` клифа) | `16` · `230 197` (`5` клифов) | **`14` · `201 224` (`1` клиф)** | **`-19.5%` / `-12.6%` пик · `-75%` / `-80%` клифов** |
| **Взвешенная стоимость `W1` / `W2`** | `1 130 032` / `1 605 692` | `1 148 171` / `1 728 364` | **`842 059` / `1 181 129`** | **`-25.5%` / `-26.7%` W1 · `-26.4%` / `-31.7%` W2** |
| **Чтения KV-кеша (`cr`) / Мышление (`think`)** | `1 549 538` / `31 691` | `2 063 568` / `29 664` | **`1 431 032` / `22 694`** | **`-7.6%` / `-30.7%` CR · `-28.4%` / `-23.5%` think** |
| **Время / Вызовы моста (Inflow)** | `607.0с` / `68` (`516.6 КБ`) | `595.0с` / `63` (`463.9 КБ`) | **`517.0с` / `53` (`396.7 КБ`)** | **`-14.8%` / `-13.1%` время · `-23.2%` / `-14.5%` inflow** |
| **Сырые срезы / Двойная слепая (`60`)** | `20` сырых (`0` AST) / — | `41` сырой / **`55.75 / 60.0`** (`98.1%`) | **`2` сырых (`47` AST) / `55.00 / 60.0` (`99.5%`)** | **`-95.1%` сырых срезов к `0.1.1` · `0` галл. · `181/182`** |

### 5. Исторические базы против Дефолтного Antigravity (Task A + Task B и Task D PCSC)

- **Суммарно Task A + Task B (`v0.1.0` нативный против Дефолта):** `-66.5% W1` (`2.99x`), `-74.0% W2` (`3.85x`), `-82.1%` KV-кеша (`5.58x`), `15 -> 0` клифов, `-22.8%` времени (`-201с`), `84.30/90` (`0` галлюцинаций против `1` серьёзной в дефолте).
- **Task B контролируемый `v0.1.2` против Дефолта:** `-60.3% W1` (`2.52x`), `-68.1% W2` (`3.13x`), `15 -> 1` клиф, `517с` против `567с` даже при росте Turn-1 на `+9.6k` токенов и через CLI-мост.
- **Длинный многоэтапный аудит (Task D, PCSC handoff):** `12 -> 0` клифов, `-37.7% W1` (`1.61x`), `-45.5% W2` (`1.84x`), `13` найденных багов в Фазе 3 против `1` в контроле.

Канонические формулы (`payload/scripts/agy_quota_audit.py`): `W1 = mult * (1.0*in + 0.10*cr + 5.0*out)` · `W2 = mult * (1.0*in + 0.25*cr + 6.0*out)`, где `mult = 2.0` выше `200 000` токенов и `1.0` иначе (в Слое 3 для объединённого `output_tokens` транскрипта `W2` использует `5.0*out`). Полные таблицы, компромиссы и границы замеров: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

</details>

---

## Архитектура

<div align="center">
  <img src="docs/assets/architecture.svg" alt="Локальная архитектура AntiLimity v0.1.3 с 5-слойной интеграцией Admin Mode" width="100%">
</div>

<br>

| Интерфейс | Уровень | Назначение |
| :--- | :---: | :--- |
| `mcp_ace_read` | Eager | Пакетные Контракты 2.5 на 15 языках (`[guards]`, `const_val`, `body_sha256`), AST-привязка срезов `lines` (`-95.1%` сырых срезов + хвост `[remaining]`), `symbol`, `outline`, `diff`, заголовки `<= 220 Б`. |
| `mcp_ace_grep` | Eager | Structural FTS5 2.5 (`def:`/`call:`/`code:`/`comment:`/`path:`/`ext:`), `OR`-пушдаун для regex `|` (`14.2x`), ранжирование BM25 + code-tier, `O(k)` дельта-синк от Win32 watcher, теги символов и `[comment]`. |
| `mcp_ace_graph` | Eager | Graph 2.5 (`dossier(depth=1..3)`, `impact`, кратчайший `path`, `READS_FIELD`/`field_access`, `bundle`), общий Manifest 2.5 (`S/O/I/R`, `tools/`), Verifier 2.5 (`6/6`, `0%` FP), Oracle 2.0 (`.jar`/`.whl`/`.pyi`/`.d.ts`). |
| `mcp_ace_exec` | Eager | Выполнение команд с нарезкой `stdout#N`, контекстный `diagnose` со встраиванием символа и атомарный `patch_verify` (`dry_run`, офлайн AST, 9 семейств команд, защита манифестов SEC-9, авто-чекпоинт Admin, откат по SHA-256). |
| `mcp_ace_vm` | Eager | Ограниченный пул из 4 тёплых песочниц Python VM (`BoundedSemaphore(4)`, ресайкл `192 МиБ`, Win32 Job Object + PEP 578, защита от ReDoS) с `G.path()`, `G.field_access()`, `G.mixin_map()`, `S.ast_slice()`, `S.diff()`. |
| `mcp_ace_memory` | Eager | Repo World Model 2.0 (релевантный `brief` под задачу, `0` ложных `[WORLD_DRIFT]`, SHA-256 инварианты символов) и капсулы PCSC v2.2 SHA-256 (`<= 8 400 Б` включая `## Admin Mode State` / `brief <= 9 200 Б`, `0` спиллов). |
| `admin` · `admin_ui_action` | Lazy / App (`0 Б`) | Инструмент управления Admin Mode (`aux_pane` + `global`, `0` обязательных параметров) и скрытый мост панели (`_UI_NONCE`), обслуживающий `ui://antilimity/admin-panel.html` (`45 733 Б`, SEP-1865) и движок `ace_admin.py` (чекпоинты, откат, решения, восстановление). |
| `branch` · `media` | Lazy (`0 Б`) | Построчный 3-way CoW-мерж на чистом Python + AST-ворота Gate 1.5 + авто-чекпоинт Admin до мержа + `conflict_mode="markers"` + `verify_cmd`/`auto_merge` и защищённые контакт-листы медиа. |
| `quota_guard_fast.exe` | Native C++20 | Статический `/MT` `/DEBUG:NONE` диспетчер (`15` нативных инструментов + `Stop`-хук, строго 3 системные DLL), WAL `user_version=11` (5 таблиц `admin_*`), 3-уровневый `O(delta)` курсор, `SEC-11A..11E`, анти-трэш и 6-форматные Tier-0 валидаторы без спавнов + 14 языков AST. |

---

## Быстрая установка

**Требования:** Windows 10/11 x64 · Google Antigravity IDE · Python `3.10+` (`3.12` рекомендуется для встроенных грамматик Tree-sitter).

### Готовый релизный архив (в 1 клик)

1. Скачайте **`AntiLimity-v0.1.3-win64.zip`** и **`SHA256SUMS.txt`** со страницы [GitHub Releases](https://github.com/Fitals/AntiLimity/releases/latest).
2. Распакуйте в любую папку (кириллица и пробелы поддерживаются) и запустите **`install.bat`**.
3. Выберите `[1] Clean Engine` (движок + панель и плагин Admin Mode) или `[2] Full Engineering Profile` (движок + инженерные правила), затем **перезапустите Antigravity IDE**.

### Транзакционное обновление (`v0.1.0 / v0.1.1 / v0.1.2 -> v0.1.3`)

Повторный запуск **`install.bat`** поверх любой прошлой установки обновляет систему безопасно и транзакционно:
- Сохраняет исходный pre-install бэкап через цепочку обновлений и автоматически откатывает изменения при сбое копирования или самопроверки в изолированном `ACE_CACHE_DIR` / MCP App ресурсе (`uninstall.ps1 -RollbackLastUpgrade` откатывает только последний апгрейд).
- Выполняет глубокое слияние пользовательских правок `quota_guard_config.json` с параметрами `v0.1.3` (добавляя `"autonomy"` с `forbid_os_elevation: true` и безопасным `mode: "default"`, если не передан `-AutonomyMode admin`), не трогая живую память `ace_state.db` и инварианты репозитория.
- Разворачивает `payload/ui/admin_panel.html`, скилл `/admin` и официальный плагин `plugins/antilimity/` без дублирования MCP/хуков, регистрирует официальный `Stop`-хук и `mcp_ace_admin`, снимает флаг `ReadOnly` и атомарно подменяет заблокированный `quota_guard_fast.exe` и проверенный по `MANIFEST.sha256` каталог `vendor_py312`.

### Из исходников (`git clone`)

```powershell
git clone https://github.com/Fitals/AntiLimity.git
cd AntiLimity
.\installer\install.bat
```

Если установлен MSVC — `quota_guard_fast.exe` скомпилируется автоматически; без MSVC установщик переключится на чистый Python (`python -S -B`) и встроенные stdlib AST/лексические парсеры со `100%` полнотой.

<details>
<summary><strong>Тихая установка CLI, управление Admin Mode, проверка SHA-256, глубокий doctor, очистка кеша, аудит квоты и удаление</strong></summary>

```powershell
# Проверка целостности архива
Get-FileHash .\AntiLimity-v0.1.3-win64.zip -Algorithm SHA256

# Неинтерактивная установка или обновление (clean | engineer; опционально -AutonomyMode admin -AdminRoot <путь>)
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -NonInteractive -NoRestart
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\install.ps1 -Profile clean -AutonomyMode admin -AdminRoot C:\path\to\project -NonInteractive -NoRestart

# Управление Admin Mode, аудит решений и чекпоинтов, откат
.\installer\admin.bat on C:\path\to\project
.\installer\admin.bat status
.\installer\admin.bat audit
.\installer\admin.bat rollback <checkpoint_id>
.\installer\admin.bat off

# Глубокая диагностика здоровья (включая WAL v11 и Admin Mode; --deep, --fix, --json, --gc-cache)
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
- **Песочницы `SEC-1..11` и 100% паритет C++20 <-> Python:** `ace_vm` применяет белые списки AST, `BoundedSemaphore(4)`, Win32 Job Objects, PEP 578 и таймауты ReDoS; `SEC-1..10` защищают `patch_verify`, `merge_branch`, `ace_ext_oracle` и `quota_media_sheets`; **`SEC-11A..11E`** обеспечивают неизменяемый `forbid_os_elevation=true`, fail-closed изоляцию корня проекта (блокируя NTFS junction, записи наружу, `~/.gemini/config/*`, правки DNS/служб), явное согласие на внешний `git push` и защиту от самоповышения (`mcp_ace_admin` `force_ask`, 128-битный `_UI_NONCE` + ноль DOM XSS на панели). Проверено на **`85` core + `105` endurance `SEC-1..10` + `97/97` `SEC-11A..11E`** = **`182` core+admin (`287` проверок всего), `0` обходов**.
- **Только локальное хранение:** базы SQLite WAL v11, SHA-256 чекпоинты, индексы FTS5 и капсулы PCSC v2.2 не покидают `%USERPROFILE%\.gemini\` (и горячий кеш хуков `%TEMP%\agy_quota_guard\`).

<details>
<summary><strong>Структура репозитория и сборка/тесты из исходников</strong></summary>

```text
AntiLimity/
├── .github/workflows/ci.yml      # Сборка MSVC, упаковка Tree-sitter, 6 наборов тестов, релиз
├── docs/                         # Архитектура, бенчмарки, безопасность, траблшутинг, графика
├── installer/                    # Установщик, деинсталлятор, doctor, admin, локальный аудитор квоты
├── payload/                      # MCP-сервер ACE, движок/UI/плагин/скилл Admin, QuotaGuard C++20/Py, профили
├── scripts/                      # Сборщик релизного архива и сканер гигиены репозитория/ZIP/плагина
└── tests/                        # Ядро (7), E2E установщика (9), Tier A (G1-G9), endurance (E1-E10), Admin (A1-A7)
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

# 4. Сборка Release ZIP + SHA256SUMS.txt, E2E (9/9), Tier A (G1-G9), Endurance (E1-E10) и Admin Mode (A1-A7)
python -B scripts/build_release.py --prebuilt-dir build/prebuilt
python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.3-win64.zip
python -B tests/test_v011_stress_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.3-win64.zip
python -B tests/test_v012_endurance_and_gates.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.3-win64.zip
python -B tests/test_v013_admin_mode.py --exe build/prebuilt/quota_guard_fast.exe --zip dist/AntiLimity-v0.1.3-win64.zip
```

</details>

---

## Документация

[Архитектура](docs/ARCHITECTURE.md) · [Бенчмарки](docs/BENCHMARKS.md) · [Безопасность](docs/SECURITY_AND_PRIVACY.md) · [Решение проблем](docs/TROUBLESHOOTING.md) · [Проверка бинарников](payload/scripts/README_BINARIES.md) · [История изменений](CHANGELOG.md) · [Участие в разработке](CONTRIBUTING.md) · [Сторонние лицензии](THIRD_PARTY_NOTICES.md) · [Лицензия MIT](LICENSE)
