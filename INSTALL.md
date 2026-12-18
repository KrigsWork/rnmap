# Установка rnmap на Linux

`rnmap` — сетевой сканер на Rust с CLI, совместимым с подмножеством флагов nmap.
Инструкция покрывает сборку из исходников, установку в `PATH`, выдачу прав для
SYN-скана и публикацию репозитория на GitHub.

> Сканируйте только те сети и хосты, на которые у вас есть явное разрешение.

## 1. Требования

- Linux (x86_64 или aarch64)
- Rust 1.85+ и Cargo (в проекте используется edition 2024)
- Компилятор C, `make`/`ninja` и `cmake` — нужны для сборки TLS-стека `aws-lc-rs`
- Опционально: `nmap` — из `/usr/share/nmap/nmap-services` берутся топ-порты и
  имена сервисов; без него используются встроенные списки

### Arch Linux

```bash
sudo pacman -S --needed rust cargo base-devel cmake
# опционально, для таблицы сервисов nmap:
sudo pacman -S --needed nmap
```

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config curl
# Rust удобнее ставить через rustup (версия из репозитория может быть старой):
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
# опционально:
sudo apt install -y nmap
```

### Fedora

```bash
sudo dnf install -y gcc gcc-c++ make cmake rust cargo
# опционально:
sudo dnf install -y nmap
```

Проверьте версии:

```bash
rustc --version   # нужен 1.85 или новее
cargo --version
cmake --version
```

## 2. Быстрая установка скриптом (рекомендуется)

```bash
git clone https://github.com/KrigsWork/rnmap.git
cd rnmap
./scripts/install.sh
```

Скрипт собирает release-бинарник (`cargo build --release --locked`) и кладёт его
в `~/.local/bin/rnmap`.

Установка в системный каталог `/usr/local/bin` (потребуется `sudo`):

```bash
./scripts/install.sh --system
```

Если `~/.local/bin` ещё не в `PATH`, добавьте его в `~/.bashrc` (или `~/.zshrc`):

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
hash -r
```

## 3. Ручная сборка и установка

```bash
git clone https://github.com/KrigsWork/rnmap.git
cd rnmap
cargo build --release --locked
install -Dm755 target/release/rnmap "$HOME/.local/bin/rnmap"
```

Альтернатива через `cargo install`:

```bash
cargo install --path . --locked --root "$HOME/.local"
# бинарник появится в ~/.local/bin/rnmap
```

Проверка:

```bash
command -v rnmap
rnmap --version
rnmap --help
```

## 4. Права для SYN-скана (`-sS`)

| Режим | Права |
|-------|-------|
| `-sT` (connect), `-sU` (UDP), `-sn` | обычный пользователь |
| `-sS` (SYN, raw sockets) | root / `CAP_NET_RAW` |

Способы запуска SYN-скана:

```bash
# через sudo
sudo rnmap -sS -Pn -p- 10.0.0.5

# или выдать бинарнику capability (после пересборки нужно выдать заново)
sudo setcap cap_net_raw+ep "$HOME/.local/bin/rnmap"
rnmap -sS -Pn -p 22,80,443 10.0.0.5
```

Без root по умолчанию используется `-sT`, явный `-sS` без прав завершится
понятной ошибкой. В изолированном user+network namespace (`unshare -Urn`)
`-sS` работает без root.

## 5. Проверка после установки

```bash
# connect-скан localhost
rnmap -sT -Pn -p 22,80,8080 127.0.0.1

# проверка определения сервисов на временном HTTP-сервере
python3 -m http.server 8080 --bind 127.0.0.1 &
pid=$!
rnmap -sT -Pn -sV -p 8080 127.0.0.1
kill "$pid"

# SYN-скан без root в user+network namespace
unshare -Urn bash -c '
  ip link set lo up
  ./target/release/rnmap -sS -Pn -p 22,80 127.0.0.1
'
```

## 6. Обновление и удаление

```bash
# обновление из git
cd rnmap
git pull --ff-only
./scripts/install.sh

# удаление пользовательской установки
rm -f "$HOME/.local/bin/rnmap"

# удаление системной установки
sudo rm -f /usr/local/bin/rnmap
```

## 7. Частые проблемы

- **`rnmap: command not found`** — каталог установки не в `PATH`. Проверьте
  `echo "$PATH"`, добавьте `~/.local/bin` и выполните `hash -r`.
- **`operation not permitted` / `Permission denied` при `-sS`** — нужен root или
  `CAP_NET_RAW`; используйте `sudo rnmap -sS ...` либо `-sT`.
- **Ошибка сборки `cmake`/`cc` not found** — установите зависимости из раздела 1.
- **`failed to resolve hostname ... Name or service not known`** — проблема DNS,
  а не сканера. Проверьте `getent ahostsv4 host`, `dig host`; причина может быть
  в DNS-фильтрации VPN (например, Mullvad DNS content blocking), отсутствии
  записи A или опечатке в имени. Можно указать IP напрямую или временно добавить
  запись в `/etc/hosts`.
- **`-sC: NSE scripts ...`** — в старых сборках; в актуальной версии `-sC`,
  `--default-scripts` и `--script default|safe|all|<имя или маска>` запускают
  встроенные безопасные проверки (`http-title`, `http-headers`, `http-methods`,
  `http-server-header`, `http-security-headers`, `ssl-cert`, `banner`).
  Полноценный NSE/Lua пока не реализован; `-sV` дополнительно использует
  `match`/`softmatch` из `nmap-service-probes` для проб `NULL` и `GetRequest`
  (`--servicedb FILE`).

## 8. Публикация на GitHub

В папке проекта уже создан git-репозиторий с веткой `main` и первым коммитом.
Осталось добавить remote и запушить (команды выполняются из папки проекта):

```bash
cd rnmap

# вариант 1: через GitHub CLI
gh repo create rnmap --public --source=. --remote=origin --push

# вариант 2: вручную (сначала создайте пустой репозиторий rnmap на github.com)
git remote add origin git@github.com:<ваш-логин>/rnmap.git
git branch -M main
git push -u origin main
```

После пуша GitHub Actions из `.github/workflows/ci.yml` автоматически проверит
форматирование, clippy, тесты и release-сборку.
