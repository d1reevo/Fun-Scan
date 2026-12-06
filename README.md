<div align="center">
  <img src="src-tauri/icons/128x128@2x.png" alt="Fun-Scan Logo" width="112" height="112" />

  <h1>Fun-Scan</h1>

  <p>
    <strong>Открытый десктопный агент глубокой диагностики Windows и Minecraft для проекта FT-GPT / FunTime</strong>
  </p>

  <p>
    <a href="https://github.com/d1reevo/Fun-Scan/actions/workflows/build.yml">
      <img src="https://img.shields.io/github/actions/workflow/status/d1reevo/Fun-Scan/build.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=Build" alt="Build Status" />
    </a>
    <img src="https://img.shields.io/badge/Rust-2021-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/Tauri-v2-24C8D8?style=for-the-badge&logo=tauri&logoColor=white" alt="Tauri v2" />
    <img src="https://img.shields.io/badge/React-18%20%2B%20TS-61DAFB?style=for-the-badge&logo=react&logoColor=black" alt="React TypeScript" />
    <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows 10/11" />
    <img src="https://img.shields.io/badge/Mode-Read--Only-2EA043?style=for-the-badge&logo=shield&logoColor=white" alt="Read-Only" />
    <img src="https://img.shields.io/badge/Signatures-143%2B-7C3AED?style=for-the-badge&logo=radar&logoColor=white" alt="143+ Signatures" />
  </p>

  <p>
    <a href="#-что-проверяет-fun-scan">Модули проверки</a> •
    <a href="#-приватность-и-безопасность">Приватность</a> •
    <a href="#-проверка-подлинности-exe">Проверка SHA-256</a> •
    <a href="#-сборка-из-исходников">Сборка из исходников</a> •
    <a href="#-структура-репозитория">Структура кода</a>
  </p>
</div>

---

> [!NOTE]
> **Официальный статус и цель репозитория**
>
> Этот репозиторий содержит **полный и неизменённый исходный код** десктопного агента **Fun-Scan** для независимого аудита и самостоятельной сборки из исходников.  
> Проект создан командой **FT-GPT** и является неофициальным инструментом — итоговое решение на игровой проверке всегда остаётся за модерацией FunTime.

---

## ✨ Ключевые возможности

| Модуль | Иконка | Что делает на компьютере игрока |
| :--- | :---: | :--- |
| **Память JVM и процессы** | ⚙️ | Находит активные `javaw.exe`, `java.exe` и кастомные JVM-лаунчеры, проверяет `-javaagent`, аргументы запуска, загруженные и выгруженные DLL (`WinTrust`), а также доступные регионы памяти. |
| **Байт-код `.jar` и модов** | 📦 | Вычисляет `SHA-256`, разбирает метаданные `Fabric` / `Forge` / `NeoForge` / `Quilt`, анализирует классы, миксины, вложенные архивы, обфускацию и ZIP-аномалии. |
| **База правил и белый список** | 🎯 | Содержит **143 встроенные сигнатуры** (`data/scanner-signatures.json`) и синхронизирует актуальные правила и разрешённые хеши модов с сервером FT-GPT перед сканированием. |
| **Криминалистика Windows** | 🕵️ | Читает `Prefetch` (включая сжатый формат `MAM` / XPRESS-Huffman), ветки запуска в реестре (`BAM` и кэш приложений), статус служб, исключения Defender, корзину и `NTFS USN Journal` (при запуске от администратора). |
| **Живой прогресс по SSE** | 📡 | Отправляет только ход этапов и итоговый отчёт диагностики по `HTTPS` с одноразовым токеном `fsk_…`, который гасится на сервере сразу после приёма отчёта. |
| **Одноразовое самоудаление** | 🧹 | Если файл скачан с сайта с EOF-трейлером и отчёт успешно загружен, агент незаметно удаляет **только сам `.exe`** после закрытия окна без всплывающих консолей. |

---

## 🔍 Что проверяет Fun-Scan

<details open>
<summary><strong>1. Процессы Minecraft / JVM, модули DLL и память</strong></summary>

- 🔍 Поиск стандартных и кастомных JVM-процессов (по списку имён, наличию `jvm.dll` / `java.dll` или характерным флагам Minecraft / загрузчиков).
- 🧪 Анализ командной строки и JVM-флагов, включая `-javaagent:`, сторонние библиотеки и нестандартные пути запуска.
- 🔏 Проверка загруженных и исторических выгруженных DLL-модулей и их цифровых подписей через WinAPI (`WinTrust`).
- 🧬 Сигнатурный поиск известных паттернов читов и инжекторов в читаемых областях памяти процесса игры.

</details>

<details>
<summary><strong>2. Анализ .jar-модов, миксинов и архивных аномалий</strong></summary>

- 📂 Автопоиск каталогов `mods` и сборок популярных лаунчеров Minecraft.
- 🔐 Подсчёт `SHA-256` и сверка со списком разрешённых/запрещённых/условных модификаций.
- 🧩 Глубокий инспектор JAR: поиск следов маскировки модов (spoofing), вложенных `.jar` / `.dll` / `.exe`, обфускации имён классов, stripped central directory и других аномалий ZIP.

</details>

<details>
<summary><strong>3. Системная криминалистика Windows и режим UAC</strong></summary>

- 🗂️ **Windows Prefetch** (`C:\Windows\Prefetch`) — распаковка и чтение истории запусков (включая `MAM`-сжатие Windows 10/11).
- 🧾 **Реестр и BAM** — недавние запуски исполняемых файлов из `Background Activity Moderator` и системных кэшей.
- 📜 **NTFS USN Journal** — фиксация недавнего создания, переименования или удаления подозрительных файлов (доступно только при запуске с правами администратора).
- 🛡️ **Запуск без UAC (`--no-elevate` или отказ в UAC):** программа **не блокирует работу** — защищённые модули пропускаются, а отчёт честно помечается как частичный (`partialScan: true`).

</details>

---

## 🛡️ Приватность и безопасность

Fun-Scan спроектирован как **прозрачный read-only диагностический инструмент**:

- 🔒 **Только чтение:** агент не изменяет и не «лечит» файлы игры, системные каталоги, ключи реестра или службы Windows.
- 🚫 **Никаких личных данных:** программа не обращается к паролям браузеров, cookies, токенам Discord, сессиям Telegram, криптокошелькам, личным документам и не делает скриншоты рабочего стола.
- 🧱 **Жёсткий CSP в WebView2:** в `src-tauri/tauri.conf.json` для окна интерфейса отключены внешние скрипты и сетевые запросы (`script-src 'self'`, `connect-src 'none'`). Вся сеть проходит только через проверенный Rust `reqwest`-клиент.
- 🔐 **HTTPS и запрет редиректов:** для удалённых серверов разрешён только `https://` (`http://` допускается лишь для локальной разработки `localhost` / `127.0.0.1`), HTTP-редиректы отключены (`Policy::none()`), чтобы одноразовый токен `fsk_…` не мог утечь по `302 Location`.
- 🔏 **Защита конфигурации EOF:** при запуске скачанного `.exe` параметры сессии, URL API и HMAC-подпись `X-FunScan-Trailer-Sig` берутся строго из трейлера и не могут быть подменены переменными окружения или аргументами командной строки.
- 🧹 **Безопасное самоудаление:** одноразовый бинарник удаляет сам себя фоновым процессом `cmd.exe /D /Q /C` (`CREATE_NO_WINDOW` + `SW_HIDE`, без `ping`) через встроенную команду `waitfor`, только если проверка запущена из скачанного файла с EOF-трейлером и отчёт успешно доставлен.

> [!WARNING]
> **Почему антивирус или Windows SmartScreen могут предупреждать о файле?**
> 1. Для считывания памяти `javaw.exe`, списка DLL, `Prefetch` и `USN Journal` требуются системные Win32 API — поведенческая эвристика многих антивирусов автоматически относит подобную телеметрию к подозрительной.
> 2. У одноразового открытого `.exe` нет платной коммерческой EV-подписи кода.
> 3. **Не доверяете готовому бинарнику?** Проверьте контрольную сумму PE-секции (инструкция ниже) или соберите `fun-scan.exe` самостоятельно прямо из этого кода.

---

## 🔏 Проверка подлинности скачанного `.exe`

Чтобы каждому пользователю не приходилось вводить ключ привязки вручную, сервер FT-GPT **не перекомпилирует исполняемый код** и не меняет ни единого байта программы. В конец готового шаблона дописывается лишь компактный JSON-трейлер с кодом сессии и одноразовым токеном:

```mermaid
flowchart LR
  A["Открытый исходный код<br/>(Rust + Tauri)"] --> B["Чистый шаблон<br/>funscan-template.exe"]
  B --> C["Добавление JSON-трейлера<br/>при скачивании с сайта"]
  C --> D["Персональный файл<br/>funscan_CODE.exe"]
  D --> E["Проверка в браузере<br/>SHA-256 совпал на 100%"]
```

<details>
<summary><strong>Формат EOF-трейлера FTSCAN_EOF_V1</strong></summary>

```text
[ Неизменённый PE-файл funscan-template.exe ]
+ [ UTF-8 JSON: v, sessionCode, oneTimeToken, apiBaseUrl, siteUrl, githubUrl, issuedAt, expiresAt, sig ]
+ [ 4 байта uint32 little-endian: длина JSON ]
+ [ 14 байт магической сигнатуры: "FTSCAN_EOF_V1\n" ]
```

</details>

<details>
<summary><strong>PowerShell-скрипт для независимой проверки SHA-256 (отрезает трейлер)</strong></summary>

```powershell
$file = '.\funscan_XXXXXXXX.exe'
$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $file))
$magic = [System.Text.Encoding]::ASCII.GetBytes("FTSCAN_EOF_V1`n")

$tailMagic = $bytes[($bytes.Length - $magic.Length)..($bytes.Length - 1)]
if (-not [System.Linq.Enumerable]::SequenceEqual($tailMagic, $magic)) {
  throw 'EOF-трейлер FTSCAN_EOF_V1 не найден — это чистый файл без трейлера.'
}

$jsonLen = [System.BitConverter]::ToUInt32($bytes, $bytes.Length - $magic.Length - 4)
$peEnd = $bytes.Length - $magic.Length - 4 - [int]$jsonLen

$sha = [System.Security.Cryptography.SHA256]::Create()
$peHash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes, 0, $peEnd)) -replace '-', '').ToLowerInvariant()

Write-Host "PE SHA-256 (без EOF-трейлера): $peHash"
```

</details>

---

## 🛠️ Сборка из исходников

### Требования
- **ОС:** Windows 10 / 11 (x64)
- **Node.js:** 22+
- **Rust:** `stable` ([rustup.rs](https://rustup.rs/)) + **Visual Studio Build Tools (C++ / Windows SDK)** или **MSYS2 MinGW64** (для линковки Tauri v2 и Win32 API)

### Команды сборки

```powershell
git clone https://github.com/d1reevo/Fun-Scan.git
cd Fun-Scan

npm ci
npm run build
cargo build --release --manifest-path src-tauri/Cargo.toml
```

Собранный исполняемый файл появится в:

```text
src-tauri/target/release/fun-scan.exe
```

Для запуска модульных тестов Rust-ядра:

```powershell
cargo test --manifest-path src-tauri/Cargo.toml
```

Для запуска в режиме разработки:

```powershell
npm run tauri dev
```

<details>
<summary><strong>⚡ Флаги командной строки для ручного запуска своей сборки</strong></summary>

Собранный вручную `fun-scan.exe` можно подключить к активной сессии на сайте (без скачивания готового `.exe` с сервера):

```powershell
.\fun-scan.exe --pair <код>:fsk_<токен> --api https://fungpt.eu.cc
```

| Флаг / переменная | Назначение |
| :--- | :--- |
| `--pair <код>:<fsk_…>` / env `FUNSCAN_PAIR` | Привязка к активной одноразовой сессии (работает только в ручном режиме без EOF-трейлера). Без флага ключ можно ввести прямо в окне программы. |
| `--api <url>` / env `FUNSCAN_API_URL` | Базовый HTTPS URL сервера FT-GPT API (для локальной отладки допускается `http://localhost:3001`). |
| `--site <url>` | Базовый URL сайта для кнопки «Открыть отчёт». |
| `--no-elevate` | Не запрашивать права администратора через UAC (сканирование пройдёт с правами текущего пользователя). |
| `--no-self-delete` | Отключить автоудаление `.exe` после отправки отчёта. |
| `--headless` | Выполнить сканирование в консольном режиме совместимости без окна WebView2. |

</details>

---

## 📁 Структура репозитория

```text
Fun-Scan/
├── .github/workflows/build.yml   # Автоматическая сборка и проверка в GitHub Actions
├── data/
│   └── scanner-signatures.json   # Встроенная база из 143 сигнатур (читается на этапе компиляции)
├── src/                          # Интерфейс окна Tauri (React 18 + TypeScript + Vite)
│   ├── assets/backgrounds/       # 6 фоновых изображений интерфейса
│   ├── components/               # Элементы окна, логотип и форма ручной привязки
│   ├── App.tsx                   # Логика экрана прогресса и плавного закрытия
│   └── styles.css                # Матовое стеклянное оформление окна
└── src-tauri/                    # Нативное ядро на Rust (Tauri v2 + Win32 API)
    ├── Cargo.toml                # Зависимости Rust
    ├── tauri.conf.json           # Конфигурация окна и строгий CSP
    ├── build.rs                  # Сборка под MSVC и автономный WebView2-shim под MinGW GNU
    └── src/
        ├── lib.rs                # Точка входа Tauri, команды IPC и безопасный probe-режим
        ├── trailer.rs            # Парсер и валидатор EOF-трейлера FTSCAN_EOF_V1
        ├── telemetry.rs          # HTTP-клиент без редиректов + подпись X-FunScan-Trailer-Sig
        ├── rules.rs              # Движок правил + синхронизация /api/scanner/rules с лимитами
        ├── elevation.rs          # Перезапуск с запросом UAC через ShellExecuteExW
        ├── cleanup.rs            # Безопасное фоновое самоудаление без консольных окон
        └── scanners/
            ├── processes.rs      # Поиск JVM, DLL (загруженные/выгруженные), WinTrust и память
            ├── jar_analyzer.rs   # Декодер ZIP/JAR, анализ байт-кода, миксинов и спуфинга
            ├── forensics.rs      # Prefetch (MAM/SCCA), BAM/Реестр, NTFS USN Journal
            └── filesystem.rs     # Поиск лаунчеров, сборок Minecraft и конфигов
```
