# Совместимость с nmap и дорожная карта

`rnmap` — самостоятельная реализация сетевого сканера на Rust, а **не полная
копия nmap**. Nmap развивается с 1997 года и включает сотни тысяч строк кода,
тысячи сигнатур сервисов, движок NSE на Lua, определение ОС и множество техник
сканирования и обхода защиты. Ниже честная матрица текущих возможностей.

Обозначения: ✅ поддерживается, 🟡 частично, ❌ пока нет.

## Сканирование и обнаружение

| Область | nmap | rnmap |
|---------|------|-------|
| TCP SYN-скан (`-sS`) | ✅ | ✅ (raw sockets, IPv4; таймеры на бинарной куче, ретрансмиссии, rate limiter) |
| TCP connect-скан (`-sT`) | ✅ | ✅ (асинхронный `tokio`, общий pacer для `--scan-delay`) |
| UDP-скан (`-sU`) | ✅ | ✅ (базовые протокольные пробы и глобальный pacer) |
| Комбинированные TCP+UDP сканы (`-sS -sU`, `-sT -sU`, ...) | ✅ | ✅ (один TCP-скан + UDP; раздельный учёт портов, XML `<scaninfo>` и ignored-сводок) |
| FIN/NULL/Xmas-сканы (`-sF`, `-sN`, `-sX`) | ✅ | ✅ (raw TCP, IPv4) |
| ACK-скан (`-sA`) | ✅ | ✅ (raw TCP, IPv4) |
| Обнаружение хостов (`-sn`) | ✅ | 🟡 ARP для локальных Ethernet-подсетей (raw, автоматически или по `-PR`), TCP-connect пробы и ICMP echo (`-PE`, raw); `--disable-arp-ping` отключает ARP |
| Maimon/Idle/Window и др. (`-sM`, `-sI`, `-sW`, ...) | ✅ | ❌ |
| IP protocol scan (`-sO`) | ✅ | ❌ |

## Определение сервисов и скрипты

| Область | nmap | rnmap |
|---------|------|-------|
| Определение сервисов (`-sV`) | ✅ | 🟡 HTTP/HTTPS + fingerprint-strings, TLS-сертификат/ALPN, SSH, FTP/SMTP, MySQL, Redis, Memcached, PostgreSQL, баннеры и generic-пробы |
| База `nmap-service-probes` | ✅ | 🟡 ленивый кэшируемый парсер `match`/`softmatch` для проб `NULL` и `GetRequest`: product, version, info, hostname, CPE, подстановки `$1..$9`, `$SUBST()`, `$P()`, `$I()`; правила с неподдерживаемым PCRE пропускаются. Путь: `--servicedb FILE`, `RNMAP_SERVICEDB` или `/usr/share/nmap/nmap-service-probes` |
| TLS | ✅ | ✅ реальное рукопожатие, `ssl-cert` (Subject/CN, SAN, срок), negotiated ALPN (`tls-alpn`), HTTPS-проба |
| Встроенные проверки (`-sC`, `--script`) | ✅ | 🟡 `http-title`, `http-headers`, `http-methods`, `http-server-header`, `http-security-headers`, `ssl-cert`, `banner`; селекторы `default`, `safe`, `all` и маски (`http-*`, `*cert`); неизвестные имена предупреждают и пропускаются |
| NSE/Lua-скрипты | ✅ | ❌ |

## Цели, порты и вывод

| Область | nmap | rnmap |
|---------|------|-------|
| Цели: IP/CIDR/диапазоны/hostname | ✅ | ✅ (IPv4, первый адрес hostname; остальные показываются как not scanned) |
| Списки целей `-iL` и исключения `--excludefile` | ✅ | ✅ (`-iL -` читает stdin, комментарии `#`, конкурентный DNS) |
| Порты: списки, диапазоны, `-p-`, `-F`, `--top-ports`, `--exclude-ports` | ✅ | ✅ |
| Порты по имени сервиса (`-p http,https,domain`), префиксы `T:`/`U:` | ✅ | ✅ (база `nmap-services` с кэшированием и встроенным fallback) |
| Вывод normal / XML / grepable (`-oN/-oX/-oG/-oA`) | ✅ | ✅ (подмножество схемы XML; протоколы и `<scaninfo>` для комбинированных сканов) |
| `--open`, `--reason`, `-v`, `-vv`, `-n`, `--randomize-hosts` | ✅ | ✅ |

## Тайминги, сеть и ограничения

| Область | nmap | rnmap |
|---------|------|-------|
| `-T0..5`, `--min-rate`, `--max-rate` | ✅ | 🟡 профили таймингов и rate limiter для raw SYN/FIN/NULL/Xmas/ACK; для connect/UDP темп задают `--scan-delay` и `--max-concurrency` |
| `--scan-delay`, `--connect-timeout`, `--max-concurrency` | ✅ | ✅ (общий pacer для connect/UDP и rate limiter для raw-сканов) |
| `--host-timeout`, `--max-retries` | ✅ | 🟡 `--host-timeout` ограничивает discovery и общий raw-скан; ретрансмиссии работают в raw-скане |
| `-e`/`--iface`, `-g`/`--source-port`, `--privileged`, `--unprivileged` | ✅ | ✅ (Linux) |
| IPv6 (`-6`) | ✅ | ❌ |
| Определение ОС (`-O`) | ✅ | ❌ |
| Обход файрволов/IDS (decoys, fragmentation, spoofing, `--data*`, `--ttl`) | ✅ | ❌ |
| Прокси, stylesheet, интерактивный режим, `--resume` | ✅ | ❌ |
| Парсинг `/usr/share/nmap/nmap-services` | ✅ | ✅ (если файл установлен; иначе встроенный список) |

## Дорожная карта

1. **Полный движок `nmap-service-probes`** — остальные TCP/UDP-пробы, более
   широкое покрытие PCRE-конструкций и корректная атрибуция NPSL-данных.
2. **IPv6** — connect-скан, ping и базовая поддержка `-6`.
3. **Определение ОС** — анализ TCP/IP-отпечатков (TTL, window, options, ISN).
4. **NSE и проверки** — встраиваемый Lua-движок, больше встроенных безопасных
   скриптов (например, `ssl-enum-ciphers`).
5. **Дополнительные техники** — `-sM`, `-sW`, `-sI`, `-sO` и обход защиты.

Если нужен именно полный функционал nmap прямо сейчас — используйте оригинальный
nmap. `rnmap` развивается как самостоятельный инструмент с совместимым CLI и
постепенно расширяемым покрытием.
