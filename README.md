<div align="center">
  <img src="assets/banner.svg" alt="rnmap — Nmap, переписанный на Rust" width="100%">
  <br><br>
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=20&duration=2800&pause=900&color=67E8F9&center=true&vCenter=true&width=760&lines=TCP+SYN+%7C+Connect+%7C+FIN+%7C+NULL+%7C+Xmas+%7C+ACK;UDP+%7C+Service+Detection+%7C+TLS+%7C+HTTP+Fingerprints;Fast+network+scanner+written+in+Rust" alt="Typing animation">
  <br>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-1.85%2B-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust"></a>
  <a href="https://www.kernel.org/"><img src="https://img.shields.io/badge/Platform-Linux-0EA5E9?style=for-the-badge&logo=linux&logoColor=white" alt="Linux"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="MIT"></a>
  <img src="https://komarev.com/ghpvc/?username=KrigsWork&label=PROFILE+VIEWS&style=for-the-badge&color=7C3AED" alt="Profile views">
  <br><br>
  <a href="https://t.me/ddos_tcp"><img src="https://img.shields.io/badge/Telegram-@ddos__tcp-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram @ddos_tcp"></a>
  <a href="https://t.me/leaknova"><img src="https://img.shields.io/badge/Channel-LeakNova-8B5CF6?style=for-the-badge&logo=telegram&logoColor=white" alt="LeakNova"></a>
  <a href="https://t.me/ROOT_KRIGS"><img src="https://img.shields.io/badge/Channel-ROOT__KRIGS-0EA5E9?style=for-the-badge&logo=telegram&logoColor=white" alt="ROOT_KRIGS"></a>
  <a href="https://github.com/KrigsWork"><img src="https://img.shields.io/badge/GitHub-KrigsWork-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub KrigsWork"></a>
  <br><br>
  <a href="#-возможности">Возможности</a> ·
  <a href="#-демо">Демо</a> ·
  <a href="#-установка">Установка</a> ·
  <a href="#-примеры">Примеры</a> ·
  <a href="#-совместимость-с-nmap">Совместимость</a> ·
  <a href="#-автор">Автор</a>
</div>

---

**rnmap** — независимая реализация сетевого сканера на Rust с интерфейсом и форматами вывода в стиле nmap. Я переписал основные техники сканирования с нуля: raw-пакеты, асинхронный connect-скан, UDP, обнаружение хостов, определение сервисов, TLS-рукопожатия и HTTP-фингерпринты.

Один бинарник для Linux. Знакомые флаги. Привычный normal/XML/grepable вывод, который можно парсить теми же инструментами, что и результаты nmap.

> [!WARNING]
> Сканируйте только те сети и хосты, на которые у вас есть явное разрешение.
> Несанкционированное сканирование может нарушать закон и правила провайдера.

## ⚡ Почему rnmap

| | |
|---|---|
| **Скорость** | Асинхронный I/O на `tokio`, конкурентные connect-пробы, собственный rate limiter и минимальные аллокации в горячем пути. |
| **Безопасность** | Никакого ручного `malloc` и C++-наследия; raw-сокеты изолированы в небольшом модуле. |
| **Один бинарник** | Без интерпретатора, внешних скриптов и зависимостей времени выполнения. |
| **Совместимость** | Флаги, названия сервисов, состояния портов и структура XML повторяют nmap там, где это имеет смысл. |

## 🛠 Возможности

### Сканирование портов

| Техника | Флаг | Описание |
|---------|------|----------|
| TCP SYN | `-sS` | Raw-пакеты (`AF_INET/SOCK_RAW` + `IP_HDRINCL`), приём ответов через `AF_PACKET`, ретрансмиссии, rate limiting. Нужен root или `CAP_NET_RAW`. |
| TCP connect | `-sT` | Асинхронный `tokio`-скан без привилегий. Режим по умолчанию для обычного пользователя. |
| TCP FIN | `-sF` | Скрытый скан с флагом FIN: `closed` при RST, иначе `open\|filtered`. |
| TCP NULL | `-sN` | Скан с пустым набором флагов. |
| TCP Xmas | `-sX` | Скан с флагами FIN+PSH+URG. |
| TCP ACK | `-sA` | Картирование правил файрвола: `unfiltered` / `filtered`. |
| UDP | `-sU` | Пустые и протокольные пробы (DNS, NTP, SNMP, SSDP и др.), состояния `open`, `closed`, `open\|filtered`. |
| Host discovery | `-sn` | TCP-connect пробы по популярным портам, ICMP echo (`-PE`) и fallback на ICMP при наличии привилегий. |

### Определение сервисов и `-sC`

- HTTP-пробы `GET /`, `OPTIONS /` и запрос несуществующего пути.
- Разбор статуса, заголовков `Server` / `X-Powered-By`, `Content-Type`, `Location` и тела ответа.
- `fingerprint-strings` для неопознанных сервисов — как в nmap.
- SSH, FTP, SMTP, MySQL, Redis, Memcached, PostgreSQL и generic-баннеры.
- Реальное TLS-рукопожатие: `ssl-cert` с Subject/CN, SAN и сроком действия, negotiated ALPN (`tls-alpn`), HTTPS-запрос внутри TLS.
- Определение HTTP и TLS на нестандартных портах.
- Встроенные безопасные проверки `-sC`: `http-title`, `ssl-cert`, HTTP/TLS-фингерпринты и ALPN. `-A` включает `-sV` и эти проверки.
- Имена сервисов и top-ports из `/usr/share/nmap/nmap-services` (если установлен nmap), со встроенным fallback.

### Цели, порты и вывод

- IPv4-адреса, CIDR, диапазоны (`192.168.1.1-10`, `192.168.1.1-192.168.1.50`), сокращения (`192.168.1.1,3,5`), hostnames.
- Для hostname сканируется первый IPv4-адрес, остальные выводятся как `Other addresses ... (not scanned)` — поведение nmap по умолчанию.
- Порты: списки, диапазоны, `-p-`, `-F`, `--top-ports N`, `T:`/`U:`-префиксы, `--exclude-ports`, `--exclude`.
- Вывод: normal, XML (`<nmaprun>`) и grepable (`-oN`, `-oX`, `-oG`, `-oA`), `--open`, `--reason`, `-v`, `-vv`, `--randomize-hosts`, `-n`.
- Тайминги: `-T0`..`-T5`, `--min-rate`, `--max-rate`, `--scan-delay`, `--connect-timeout`, `--host-timeout`, `--max-retries`, `--max-concurrency`.
- Сеть: `-e` / `--iface`, `-g` / `--source-port`, `--privileged`, `--unprivileged`.

## 🎬 Демо

<div align="center">
  <img src="assets/terminal.svg" alt="Анимация: rnmap -sV -sC -Pn -T4" width="92%">
</div>

## 📦 Установка

Нужны Linux, Rust 1.85+ и C-тулчейн для сборки TLS-стека.

```bash
git clone https://github.com/KrigsWork/rnmap.git
cd rnmap
./scripts/install.sh
rnmap --version
```

Скрипт соберёт release-бинарник и установит его в `~/.local/bin/rnmap`.

Подробная инструкция для Arch Linux, Ubuntu/Debian и Fedora, права для raw-сканов и решение проблем — в **[INSTALL.md](INSTALL.md)**.

<details>
<summary><b>Ручная сборка и права для raw-сканов</b></summary>

<br>

```bash
cargo build --release --locked
install -Dm755 target/release/rnmap "$HOME/.local/bin/rnmap"
```

Для `-sS`, `-sF`, `-sN`, `-sX`, `-sA` нужен root или `CAP_NET_RAW`:

```bash
sudo rnmap -sS -Pn -p- 10.0.0.5

# или один раз выдать capability:
sudo setcap cap_net_raw+ep "$HOME/.local/bin/rnmap"
```

В user+network namespace raw-сканы работают без root:

```bash
unshare -Urn bash -c '
  ip link set lo up
  ./target/release/rnmap -sS -Pn -p 22,80 127.0.0.1
'
```

</details>

## 🚀 Примеры

```bash
# Connect-скан top-100 портов подсети без root
rnmap -sT -F 192.168.1.0/24

# SYN-скан всех TCP-портов
sudo rnmap -sS -Pn -p- --min-rate 5000 10.0.0.5

# FIN / NULL / Xmas и ACK-сканы
sudo rnmap -sF -Pn -p 22,80,443 10.0.0.5
sudo rnmap -sN -Pn -p 22,80,443 10.0.0.5
sudo rnmap -sX -Pn -p 22,80,443 10.0.0.5
sudo rnmap -sA -Pn -p 22,80,443 10.0.0.5

# Обнаружение хостов
rnmap -sn 192.168.1.0/24
sudo rnmap -sn -PE 192.168.1.0/24

# Определение сервисов и версий + все форматы вывода
rnmap -sT -Pn -sV -p 22,80,443,8080 --reason example.com -oA scan-result

# Сервисы, TLS-сертификаты и встроенные проверки
rnmap -sV -sC -Pn -T4 -p 80,443,8080,8443 example.com

# UDP-скан
rnmap -sU -Pn --top-ports 20 10.0.0.5

# Диапазон адресов и портов с исключениями
rnmap -sT -Pn -p 1-1024 --exclude-ports 1-100 192.168.1.1-20 --exclude 192.168.1.10
```

Справка: `rnmap --help`.

## 📊 Совместимость с nmap

rnmap повторяет CLI и формат вывода nmap для реализованных функций: те же имена флагов, состояния портов, структура XML и стиль normal-вывода. Это не форк и не копия исходников nmap — код написан с нуля на Rust.

> [!NOTE]
> Это **не побайтовая копия nmap**. Nmap развивается с 1997 года и содержит движок NSE на Lua, тысячи сигнатур `nmap-service-probes`, базу определения ОС, IPv6 и десятки техник обхода защиты.

| Область | Статус |
|---------|--------|
| TCP SYN / connect / FIN / NULL / Xmas / ACK | ✅ |
| UDP, host discovery | ✅ |
| Определение сервисов, TLS, HTTP-фингерпринты | ✅ |
| `-sC` (встроенные безопасные проверки) | 🟡 без NSE/Lua |
| XML / grepable / normal | ✅ |
| NSE-скрипты, OS detection (`-O`), IPv6 (`-6`) | ❌ пока нет |
| Idle/Maimon/Window-сканы, decoys, fragmentation, spoofing | ❌ пока нет |

Полная матрица и дорожная карта — в **[FEATURES.md](FEATURES.md)**.

## 🧪 Тесты и бенчмарки

```bash
cargo test
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```

Юнит-тесты покрывают сборку и разбор пакетов, контрольные суммы, парсинг портов, целей и raw-техник.

<details>
<summary><b>Проверка на localhost и бенчмарк</b></summary>

<br>

```bash
# HTTP-сервис на localhost
python3 -m http.server 8080 --bind 127.0.0.1 &
rnmap -sT -Pn -sV -p 8080 127.0.0.1

# Сравнение с nmap (если установлен)
./scripts/benchmark.sh 127.0.0.1 -
```

Замеры на localhost (release-сборка, 65535 TCP-портов, 2026-12-16):

| Режим | Время |
|-------|-------|
| `rnmap -sT -Pn -p-` | ~1.9 с |
| `nmap -sT -Pn -p-` | ~1.9 с |
| `rnmap -sS -Pn -p-` (по умолчанию, 10k pps) | ~6.6 с |
| `rnmap -sS -Pn -p- --min-rate 100000` | ~1.3 с |
| `nmap -sS -Pn -p-` | ~2.0 с |

</details>

## 🏗 Архитектура

<details>
<summary><b>Структура проекта</b></summary>

<br>

```text
src/
  main.rs          точка входа, запуск сканирования и вывода
  cli.rs           clap-аргументы и нормализация nmap-флагов (-sS, -Pn, -oA ...)
  config.rs        валидация флагов, профили таймингов, выбор типа скана
  target.rs        разбор целей, CIDR/диапазоны, DNS, исключения
  ports.rs         разбор портов, top-ports, nmap-services, имена сервисов
  model.rs         структуры отчёта (HostResult, PortResult, ScanReport ...)
  discovery.rs     обнаружение хостов (TCP-connect, ICMP echo)
  scan/mod.rs      оркестрация: discovery -> скан портов -> -sV -> отчёт
  scan/connect.rs  асинхронный TCP connect-скан
  scan/syn.rs      raw TCP-скан: SYN/FIN/NULL/Xmas/ACK, rate limiter, ретрансмиссии
  scan/udp.rs      UDP-скан и протокольные пробы
  net.rs           сборка/разбор IPv4/TCP/ICMP, контрольные суммы, сокеты
  service.rs       определение сервисов, TLS и HTTP-фингерпринтов
  output.rs        normal / XML / grepable рендеринг и запись файлов
  util.rs          время, экранирование, длительности, перемешивание
scripts/
  benchmark.sh     сравнение с nmap
  install.sh       сборка и установка бинарника
assets/
  banner.svg       анимированная шапка
  terminal.svg     анимированное демо сканирования
```

</details>

### Дорожная карта

1. Парсер `nmap-service-probes` — оригинальные пробы и сигнатуры nmap.
2. Расширение встроенных проверок: `http-headers`, `http-methods`, `banner`, `ssl-enum-ciphers`.
3. IPv6: connect-скан, ping, базовая поддержка `-6`.
4. Дополнительные raw-техники: `-sM`, `-sW`, `-sI`.
5. Определение ОС по TCP/IP-отпечаткам.
6. Встраиваемый Lua-движок для NSE.

## 👤 Автор

<div align="center">
  <a href="https://github.com/KrigsWork">
    <img src="https://github.com/KrigsWork.png" width="120" alt="KRIGS">
  </a>
  <h3>KRIGS</h3>
  <p><b>Arch Linux · pentest · cybersecurity · coding</b></p>
  <p>
    <a href="https://t.me/ddos_tcp"><img src="https://img.shields.io/badge/Telegram-@ddos__tcp-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="@ddos_tcp"></a>
    <a href="https://github.com/KrigsWork"><img src="https://img.shields.io/badge/GitHub-KrigsWork-181717?style=for-the-badge&logo=github&logoColor=white" alt="KrigsWork"></a>
  </p>
</div>

### 📡 Telegram

| Ссылка | Что это |
|--------|---------|
| [@ddos_tcp](https://t.me/ddos_tcp) | Личный аккаунт — **KRIGS \|** |
| [@leaknova](https://t.me/leaknova) | Канал **LeakNova · Переходник** |
| [@ROOT_KRIGS](https://t.me/ROOT_KRIGS) | Канал **Берлога KRIGS 🏴‍☠️** |

📢 Реклама и связь: [@Krigs_workV2](https://t.me/Krigs_workV2)

### 📈 GitHub

<div align="center">
  <img src="https://github-readme-stats.vercel.app/api?username=KrigsWork&show_icons=true&theme=tokyonight&hide_border=true&bg_color=0D1117&title_color=22D3EE&icon_color=60A5FA&text_color=C9D1D9&count_private=true" height="165" alt="GitHub stats">
  <img src="https://github-readme-stats.vercel.app/api/top-langs/?username=KrigsWork&layout=compact&theme=tokyonight&hide_border=true&bg_color=0D1117&title_color=22D3EE&text_color=C9D1D9" height="165" alt="Top languages">
  <br>
  <img src="https://streak-stats.demolab.com?user=KrigsWork&theme=tokyonight&hide_border=true&background=0D1117&ring=22D3EE&fire=60A5FA&currStreakLabel=67E8F9" alt="GitHub streak">
</div>

## 📄 Лицензия

MIT — см. [LICENSE](LICENSE).

rnmap — независимый проект. Он не является Nmap, не связан с Nmap Project и не использует его товарные знаки в названии. Файл `/usr/share/nmap/nmap-services` при наличии читается только как справочник портов и имён сервисов.

---

<div align="center">
  <sub>Сделано на Rust. Вдохновлено nmap.</sub>
</div>
