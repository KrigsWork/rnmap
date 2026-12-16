# rnmap

Быстрый сетевой сканер для Linux на Rust с CLI и форматами вывода, совместимыми с nmap (подмножество).

- [Руководство по установке на Linux](INSTALL.md)
- [Матрица совместимости с nmap и дорожная карта](FEATURES.md)

> **Важно:** используйте сканер только в сетях, на которые у вас есть явное разрешение.
> Несанкционированное сканирование может нарушать закон и правила провайдера.

## Возможности

- **TCP SYN-скан (`-sS`)** — сырые пакеты (`AF_INET/SOCK_RAW` + `IP_HDRINCL`), приём ответов через `AF_PACKET`, собственный rate limiter и ретрансмиссии. Требует root или `CAP_NET_RAW` (в user namespace работает и без root).
- **TCP connect-скан (`-sT`)** — асинхронный (`tokio`), не требует привилегий, включён по умолчанию для обычного пользователя.
- **TCP FIN/NULL/Xmas/ACK-сканы (`-sF`, `-sN`, `-sX`, `-sA`)** — raw-пакеты с собственными наборами TCP-флагов: FIN/NULL/Xmas различают `closed` и `open|filtered`, ACK определяет `unfiltered`/`filtered`. Требуют root или `CAP_NET_RAW`.
- **UDP-скан (`-sU`)** — пустые и протокольные пробы (DNS, NTP, SNMP, SSDP и др.), различает `open`, `closed` (ICMP port unreachable) и `open|filtered`.
- **Обнаружение хостов (`-sn`)** — TCP-connect пробы по популярным портам, ICMP echo (`-PE`) и как fallback при наличии привилегий.
- **Определение сервисов (`-sV`)** — HTTP-пробы `GET /`, `OPTIONS /` и 404-запрос с разбором заголовков, тела, `Server`/`X-Powered-By`, заголовка страницы и выводом `fingerprint-strings` для неопознанных ответов; SSH, FTP/SMTP-баннеры, MySQL, Redis, Memcached, PostgreSQL, generic-баннеры. Для TLS-портов выполняется реальное TLS-рукопожатие с разбором сертификата (`ssl-cert`: Subject/CN, SAN, срок действия), negotiated ALPN (`tls-alpn`) и HTTPS-запросом внутри TLS. HTTP и TLS определяются и на нестандартных портах.
- **Встроенные безопасные проверки (`-sC`)** — без NSE/Lua, но с базовыми проверками в стиле default-скриптов nmap: `http-title`, `ssl-cert`, HTTP/TLS-фингерпринты. Флаг `-sC` больше не является пустой заглушкой; `-A` включает `-sV` + эти проверки (с предупреждением про отсутствие ОС-детекта и полного NSE).
- **Цели:** IPv4-адреса, CIDR, диапазоны (`192.168.1.1-10`, `192.168.1.1-192.168.1.50`), сокращения (`192.168.1.1,3,5`), hostname, исключения (`--exclude`). Для hostname сканируется первый полученный IPv4-адрес, остальные выводятся строкой `Other addresses ... (not scanned)` — как в nmap по умолчанию.
- **Порты:** списки, диапазоны, `-p-`, `-F`, `--top-ports N`, `T:`/`U:`-префиксы, `--exclude-ports`. Топ-порты и имена сервисов берутся из `/usr/share/nmap/nmap-services` (если файл есть), есть встроенный fallback.
- **Вывод:** обычный (nmap-подобный), XML (`nmaprun`), grepable (`-oN`, `-oX`, `-oG`, `-oA`), `--open`, `-v`, `--reason`.
- **Тайминги:** `-T0..-T5`, `--min-rate`, `--max-rate`, `--scan-delay`, `--connect-timeout`, `--host-timeout`, `--max-retries`, `--max-concurrency`.

### Ограничения текущей версии

- Только IPv4.
- Нет полноценного NSE (Lua-скриптов), определения ОС (`-O`), IPv6 (`-6`) и продвинутых методов обхода файрволов (decoys, fragmentation, spoofing). `-O` и `-sC`/`-A` не являются полным аналогом nmap: `-sC` — это встроенный набор базовых проверок (`http-title`, `ssl-cert`, HTTP/TLS-фингерпринты), а `-A` дополнительно включает `-sV` и выводит предупреждение.
- `-sV` — базовый набор проб, а не полный аналог `nmap-service-probes` (нет тысяч сигнатур, TLS ALPN предлагается только `http/1.1`, нет `tls-nextprotoneg`/H2).
- Комбинированные сканы (`-sS -sU` одновременно) пока не поддерживаются.
- Часть флагов nmap принимается для совместимости и игнорируется с предупреждением.

## Сборка

Нужны Linux и Rust 1.85+ (edition 2024).

```bash
cargo build --release
# бинарник: target/release/rnmap
```

Для лучшего определения сервисов и top-ports желательно наличие установленного `nmap` (файлы `/usr/share/nmap/nmap-services`). Без него используются встроенные списки.

## Примеры

```bash
# Connect-скан top-100 портов подсети (без root)
rnmap -sT -F 192.168.1.0/24

# SYN-скан всех TCP-портов одного хоста (нужен root / CAP_NET_RAW)
sudo rnmap -sS -Pn -p- --min-rate 5000 10.0.0.5

# Скрытые FIN/NULL/Xmas-сканы и ACK-скан правил файрвола
sudo rnmap -sF -Pn -p 22,80,443 10.0.0.5
sudo rnmap -sA -Pn -p 22,80,443 10.0.0.5

# Обнаружение хостов
rnmap -sn 192.168.1.0/24
sudo rnmap -sn -PE 192.168.1.0/24

# Определение сервисов + все форматы вывода
rnmap -sT -Pn -sV -p 22,80,443,8080 --reason example.com -oA scan-result

# UDP-скан
rnmap -sU -Pn --top-ports 20 10.0.0.5

# Диапазон адресов и портов с исключениями
rnmap -sT -Pn -p 1-1024 --exclude-ports 1-100 192.168.1.1-20 --exclude 192.168.1.10
```

Справка: `rnmap --help`.

## Поддерживаемые флаги

| nmap | rnmap |
|------|-------|
| `-sS`, `-sT`, `-sF`, `-sN`, `-sX`, `-sA`, `-sU`, `-sn` | да |
| `-sV`, `--version-light`, `--version-all`, `--version-intensity` | да (базово: HTTP/HTTP-fingerprint, SSL-cert/TLS, баннеры) |
| `-sC`, `-A` | частично: встроенные `http-title`/`ssl-cert` проверки, без NSE/Lua |
| `-Pn`, `-P0`, `-PE` | да |
| `-p`, `-F`, `--top-ports`, `--exclude-ports` | да |
| `-oN`, `-oX`, `-oG`, `-oA` | да |
| `-v`, `-vv`, `--open`, `--reason`, `--randomize-hosts`, `-n` | да |
| `-T0`..`-T5`, `--min-rate`, `--max-rate`, `--scan-delay`, `--max-retries`, `--host-timeout` | да |
| `-e`, `-g`, `--source-port`, `--iface`, `--max-concurrency` | да |
| `--exclude` | да |
| `-O`, `-6` | не реализовано (заглушки/ошибка) |
| `-sC` (полный NSE) | только встроенное подмножество |

## Вывод

Пример обычного вывода:

```
Starting rnmap 0.1.0 at 2026-12-16 19:28:42 +03:00

Nmap scan report for 127.0.0.1
Host is up.
PORT     STATE SERVICE VERSION
2222/tcp open  ssh     OpenSSH 9.6p1 (Ubuntu-3ubuntu13.5)
8080/tcp open  http    SimpleHTTP 0.6

rnmap done: 1 IP address (1 host up) scanned in 0.09 seconds
```

XML-вывод содержит корневой элемент `<nmaprun scanner="rnmap" ...>` с `scaninfo`, `host`, `status`, `address`, `ports/port/state/service` и `runstats` — совместимую с nmap схему для базовых полей (удобно парсить существующими библиотеками).

## Тесты

```bash
cargo test
```

Юнит-тесты покрывают сборку/разбор пакетов, контрольные суммы, парсинг портов и целей.

Проверка connect-скана и сервисов на localhost:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 &
rnmap -sT -Pn -sV -p 8080 127.0.0.1
```

Проверка SYN-скана без root — в изолированном user+network namespace:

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

Замеры SYN-скана выполнены в изолированном network namespace с локальным HTTP-сервером на порту 8080; все три запуска нашли только `8080/tcp open`. Наборы открытых портов connect-скана на localhost у `rnmap` и `nmap` также совпали. Время SYN-скана на реальной сети зависит от RTT, потерь и настроек rate limiter; на localhost заметна доля накладных расходов nmap на старт и завершение.

## Структура проекта

```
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
  scan/syn.rs      raw SYN-скан (отправка, приём, rate limiter, ретрансмиссии)
  scan/udp.rs      UDP-скан и протокольные пробы
  net.rs           сборка/разбор IPv4/TCP/ICMP, контрольные суммы, сокеты
  service.rs       определение сервисов и версий
  output.rs        normal / XML / grepable рендеринг и запись файлов
  util.rs          время, экранирование, длительности, перемешивание
scripts/
  benchmark.sh     сравнение с nmap
  install.sh       сборка и установка бинарника
```

## Лицензия и название

`rnmap` — независимый проект; он не является Nmap и не использует его товарные знаки в названии. Файл `/usr/share/nmap/nmap-services` при наличии читается как справочник портов.
