<div align="center">

# rnmap

### Nmap, переписанный на Rust

Знакомый CLI. Знакомый вывод. Современная реализация.

![Rust](https://img.shields.io/badge/rust-1.85%2B-orange?logo=rust)
![Platform](https://img.shields.io/badge/platform-linux-blue?logo=linux)
![License](https://img.shields.io/badge/license-MIT-green)

[Установка](INSTALL.md) · [Совместимость с nmap](FEATURES.md) · [Примеры](#примеры)

</div>

---

**rnmap** — независимая реализация сетевого сканера на Rust с интерфейсом и форматами вывода в стиле nmap. Я переписал основные техники сканирования с нуля: raw-пакеты, асинхронный connect-скан, UDP, обнаружение хостов, определение сервисов, TLS-рукопожатия и HTTP-фингерпринты.

Один бинарник для Linux. Знакомые флаги. Привычный normal/XML/grepable вывод, который можно парсить теми же инструментами, что и результаты nmap.

> **Сканируйте только те сети и хосты, на которые у вас есть явное разрешение.**
> Несанкционированное сканирование может нарушать закон и правила провайдера.

## Почему Rust

- **Скорость** — асинхронный I/O на `tokio`, конкурентные connect-пробы, собственный rate limiter и минимальные аллокации в горячем пути.
- **Безопасность** — никакого ручного `malloc`, неопределённого поведения и C++-наследия; raw-сокеты изолированы в небольшом модуле.
- **Один бинарник** — без интерпретатора, внешних скриптов и зависимостей времени выполнения.
- **Совместимость** — флаги, названия сервисов, состояния портов и структура XML повторяют nmap там, где это имеет смысл.

## Возможности

### Сканирование портов

- **TCP SYN (`-sS`)** — raw-пакеты (`AF_INET/SOCK_RAW` + `IP_HDRINCL`), приём ответов через `AF_PACKET`, ретрансмиссии и rate limiting. Требует root или `CAP_NET_RAW`.
- **TCP connect (`-sT`)** — асинхронный `tokio`-скан без привилегий; режим по умолчанию для обычного пользователя.
- **TCP FIN / NULL / Xmas (`-sF`, `-sN`, `-sX`)** — скрытые техники с собственными наборами TCP-флагов; различают `closed` и `open|filtered`.
- **TCP ACK (`-sA`)** — картирование правил файрвола: `unfiltered` / `filtered`.
- **UDP (`-sU`)** — пустые и протокольные пробы (DNS, NTP, SNMP, SSDP и др.), состояния `open`, `closed`, `open|filtered`.
- **Обнаружение хостов (`-sn`)** — TCP-connect пробы по популярным портам, ICMP echo (`-PE`) и fallback на ICMP при наличии привилегий.

### Определение сервисов

- HTTP-пробы `GET /`, `OPTIONS /` и запрос несуществующего пути.
- Разбор статуса, заголовков `Server` / `X-Powered-By`, `Content-Type`, `Location` и тела ответа.
- `fingerprint-strings` для неопознанных сервисов — как в nmap.
- SSH, FTP, SMTP, MySQL, Redis, Memcached, PostgreSQL и generic-баннеры.
- Реальное TLS-рукопожатие: `ssl-cert` с Subject/CN, SAN и сроком действия, negotiated ALPN (`tls-alpn`), HTTPS-запрос внутри TLS.
- Определение HTTP и TLS на нестандартных портах.
- Имена сервисов и top-ports из `/usr/share/nmap/nmap-services` (если установлен nmap), со встроенным fallback.

### Встроенные проверки `-sC`

Без NSE/Lua, но с безопасным подмножеством default-скриптов:

- `http-title` — заголовок страницы или `Site doesn't have a title (...)`.
- `ssl-cert` — subject, SAN, срок действия сертификата.
- HTTP/TLS-фингерпринты и ALPN.

`-A` включает `-sV` и эти проверки. Полный движок NSE пока не реализован — см. [матрицу совместимости](FEATURES.md).

### Цели и порты

- IPv4-адреса, CIDR, диапазоны (`192.168.1.1-10`, `192.168.1.1-192.168.1.50`), сокращения (`192.168.1.1,3,5`), hostnames.
- Для hostname сканируется первый IPv4-адрес, остальные выводятся как `Other addresses ... (not scanned)` — поведение nmap по умолчанию.
- Списки портов, диапазоны, `-p-`, `-F`, `--top-ports N`, `T:`/`U:`-префиксы, `--exclude-ports`.
- Исключение целей через `--exclude`.

### Вывод

- Normal, XML (`<nmaprun>`) и grepable (`-oN`, `-oX`, `-oG`, `-oA`).
- `--open`, `--reason`, `-v`, `-vv`, `--randomize-hosts`, `-n`.
- Заголовки `Nmap scan report for host (ip)`, блоки `fingerprint-strings`, `ssl-cert`, `http-title`.
- XML с `scaninfo`, `host`, `status`, `address`, `hostnames`, `ports`, `service`, `script` и `runstats`.

### Тайминги

- `-T0`..`-T5`, `--min-rate`, `--max-rate`, `--scan-delay`, `--connect-timeout`, `--host-timeout`, `--max-retries`, `--max-concurrency`.
- `-e` / `--iface`, `-g` / `--source-port`, `--privileged`, `--unprivileged`.

## Установка

Нужны Linux, Rust 1.85+ и C-тулчейн для сборки TLS-стека.

```bash
git clone https://github.com/<ваш-логин>/rnmap.git
cd rnmap
./scripts/install.sh
rnmap --version
```

Скрипт соберёт release-бинарник и установит его в `~/.local/bin/rnmap`.

Подробная инструкция для Arch Linux, Ubuntu/Debian и Fedora, права для raw-сканов и решение проблем — в **[INSTALL.md](INSTALL.md)**.

### Вручную

```bash
cargo build --release --locked
install -Dm755 target/release/rnmap "$HOME/.local/bin/rnmap"
```

### Права для `-sS` / `-sF` / `-sN` / `-sX` / `-sA`

```bash
sudo rnmap -sS -Pn -p- 10.0.0.5

# или один раз выдать capability:
sudo setcap cap_net_raw+ep "$HOME/.local/bin/rnmap"
```

Без root по умолчанию используется `-sT`. В user+network namespace raw-сканы работают без root:

```bash
unshare -Urn bash -c '
  ip link set lo up
  ./target/release/rnmap -sS -Pn -p 22,80 127.0.0.1
'
```

## Примеры

```bash
# Connect-скан top-100 портов подсети без root
rnmap -sT -F 192.168.1.0/24

# SYN-скан всех TCP-портов
sudo rnmap -sS -Pn -p- --min-rate 5000 10.0.0.5

# FIN/NULL/Xmas и ACK-сканы
sudo rnmap -sF -Pn -p 22,80,443 10.0.0.5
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

## Пример вывода

```text
Starting rnmap 0.1.0 at 2026-12-16 19:28:42 +03:00

Nmap scan report for example.com (93.184.216.34)
Host is up (0.012s latency).
Other addresses for example.com (not scanned): 93.184.216.35

PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.6p1 (Ubuntu-3ubuntu13.5)
80/tcp   open  http    nginx 1.24.0
443/tcp  open  ssl/https
| ssl-cert: Subject: commonName=example.com
| Subject Alternative Name: DNS:example.com, DNS:www.example.com
| Not valid before: 2026-01-28T00:00:00
|_Not valid after:  2027-02-26T23:59:59
| tls-alpn:
|_  http/1.1
|_http-title: Example Domain

Service detection performed.

rnmap done: 1 IP address (1 host up) scanned in 1.24 seconds
```

## Насколько это близко к nmap

rnmap повторяет CLI и формат вывода nmap для реализованных функций: те же имена флагов, состояния портов, структура XML и стиль normal-вывода. Это не форк и не копия исходников nmap — код написан с нуля на Rust.

При этом это **не побайтовая копия nmap**. Nmap развивается с 1997 года и содержит движок NSE на Lua, тысячи сигнатур `nmap-service-probes`, базу определения ОС, IPv6 и десятки техник обхода защиты. Полная матрица — в **[FEATURES.md](FEATURES.md)**.

| Область | Статус |
|---------|--------|
| TCP SYN/connect/FIN/NULL/Xmas/ACK | ✅ |
| UDP, host discovery | ✅ |
| Определение сервисов, TLS, HTTP-фингерпринты | ✅ |
| `-sC` (встроенные безопасные проверки) | 🟡 без NSE/Lua |
| XML / grepable / normal | ✅ |
| NSE-скрипты, OS detection (`-O`), IPv6 (`-6`) | ❌ пока нет |
| Idle/Maimon/Window-сканы, decoys, fragmentation, spoofing | ❌ пока нет |

Если нужен полный функционал nmap прямо сейчас — используйте оригинальный nmap. rnmap развивается как самостоятельный инструмент с совместимым интерфейсом.

## Тесты

```bash
cargo test
cargo clippy --all-targets --locked -- -D warnings
```

Юнит-тесты покрывают сборку и разбор пакетов, контрольные суммы, парсинг портов, целей и raw-техник.

Проверка connect-скана и сервисов на localhost:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 &
rnmap -sT -Pn -sV -p 8080 127.0.0.1
```

Проверка SYN-скана без root:

```bash
unshare -Urn bash -c '
  ip link set lo up
  python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
  pid=$!
  sleep 0.4
  ./target/release/rnmap -sS -Pn -p 22,80,8080 127.0.0.1
  kill $pid
'
```

## Бенчмарк

```bash
cargo build --release
./scripts/benchmark.sh 127.0.0.1 -
```

Скрипт сравнивает `rnmap -sT -Pn -p-` с `nmap -sT -Pn -p-` (если nmap установлен), выводит время и сверяет множество открытых портов.

Замеры на localhost (release-сборка, 65535 TCP-портов, 2026-12-16):

| Режим | Время |
|-------|-------|
| `rnmap -sT -Pn -p-` | ~1.9 с |
| `nmap -sT -Pn -p-` | ~1.9 с |
| `rnmap -sS -Pn -p-` (по умолчанию, 10k pps) | ~6.6 с |
| `rnmap -sS -Pn -p- --min-rate 100000` | ~1.3 с |
| `nmap -sS -Pn -p-` | ~2.0 с |

Замеры SYN-скана выполнены в изолированном network namespace с локальным HTTP-сервером на порту 8080; все запуски нашли только `8080/tcp open`. Наборы открытых портов connect-скана на localhost у `rnmap` и `nmap` также совпали. Время SYN-скана на реальной сети зависит от RTT, потерь и настроек rate limiter.

## Архитектура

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
```

## Дорожная карта

1. Парсер `nmap-service-probes` — оригинальные пробы и сигнатуры nmap.
2. Расширение встроенных проверок: `http-headers`, `http-methods`, `banner`, `ssl-enum-ciphers`.
3. IPv6: connect-скан, ping, базовая поддержка `-6`.
4. Дополнительные raw-техники: `-sM`, `-sW`, `-sI`.
5. Определение ОС по TCP/IP-отпечаткам.
6. Встраиваемый Lua-движок для NSE.

## Лицензия

MIT — см. [LICENSE](LICENSE).

rnmap — независимый проект. Он не является Nmap, не связан с Nmap Project и не использует его товарные знаки в названии. Файл `/usr/share/nmap/nmap-services` при наличии читается только как справочник портов и имён сервисов.

---

<div align="center">

Сделано на Rust. Вдохновлено nmap.

</div>
