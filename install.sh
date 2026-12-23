#!/bin/sh
# NaivePanel installer for Entware routers (Keenetic and other OpenWrt-like
# firmware with Entware). Runs ON the router.
#
# Bootstrap (pin to a release tag, not `main`):
#   curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/v0.46.0/install.sh | sh -s -- --with-auth
#
# Safe to pipe into `sh`: the confirmation and password prompts read the
# terminal (/dev/tty), never the piped stdin. Add --yes to skip confirmation.
#
# Idempotent upgrade: just run it again. Config (admin.pass, conf.d/*) is kept;
# a pre-0.2.0 layout is migrated automatically.
#
# The naive client binary: when missing, the installer detects the openwrt
# target from the hardware (uname/cpuinfo) and downloads a matching prebuilt
# from klzgrad/naiveproxy releases (see README «Установка бинарника naive»).
# An existing binary is never touched — updates go through the panel's
# «Бинарник naive» section.
#
# Flags:
#   --with-auth          create /opt/etc/naive/panel/admin.pass (interactive)
#   --bind HOST:PORT     write NAIVEPANEL_BIND to /opt/etc/naive/panel/panel.conf
#   --hosts LIST         write NAIVEPANEL_HOSTS to /opt/etc/naive/panel/panel.conf
#   --ref TAG            git tag/ref to install (default: v0.46.0)
#   --ext LIST           also install/update extensions (comma-separated ids,
#                        e.g. clients). Each ships its own signed SHA256SUMS
#                        under ext/<id>/ and is kept across plain upgrades
#   --remove-ext LIST    remove these extensions (comma-separated ids)
#   --ext-only           with --ext/--remove-ext: touch the extensions only —
#                        the panel itself is neither downloaded nor rewritten
#                        (it must already be installed from the same --ref);
#                        signature check, deps gate and the panel restart stay
#   --naive-target TGT   openwrt target for the naive binary, overrides
#                        hardware detection (e.g. aarch64_cortex-a53)
#   --naive-ref TAG      klzgrad/naiveproxy tag to install (default: latest)
#   --naive-force        (re)install the naive binary even if one exists
#   --skip-naive         never touch the naive binary, warn only
#   --from-update        internal: spawned by the panel's self-update —
#                        verifies python/deps with ONE fresh-interpreter check
#                        (a running panel keeps old code in memory and cannot
#                        prove the on-disk runtime still starts), repairs them
#                        when broken and never restarts a running panel into a
#                        broken runtime; skips the naive step (the panel
#                        updates the binary separately)
#   --no-naive-init      do not install S99naiveproxy init script
#   --yes                non-interactive (no confirmation prompt)
#   --uninstall          stop services and remove installed files
#   --purge              with --uninstall: also remove configs and admin.pass

set -u

# NAIVEPANEL_REPO: переопределение репозитория (зеркала, e2e-тесты с локальным
# сервером). Панель при self-update передаёт его в окружение потомку.
REPO="${NAIVEPANEL_REPO:-keenetic-tools/naivepanel}"
REF="v0.46.0"
# Источник prebuilt-бинарников naive (зеркала, e2e с локальным сервером).
NAIVE_SRC_REPO="${NAIVEPROXY_SRC_REPO:-klzgrad/naiveproxy}"
NAIVE_SRC_API="${NAIVEPROXY_SRC_API:-https://api.github.com}"
NAIVE_TARGET=""   # --naive-target: override детекта таргета
NAIVE_REF=""      # --naive-ref: конкретный тег naiveproxy вместо latest
NAIVE_FORCE=0     # --naive-force: заменить даже существующий бинарник
SKIP_NAIVE=0      # --skip-naive: не трогать бинарник вовсе
BIND=""
HOSTS=""
EXT=""             # --ext: расширения к установке/обновлению, id через запятую
REMOVE_EXT=""      # --remove-ext: расширения на удаление
EXT_ONLY=0         # --ext-only: только расширения, ядро не скачивается и не ставится
WITH_AUTH=0
FROM_UPDATE=0
NO_NAIVE_INIT=0
YES=0
UNINSTALL=0
PURGE=0

NAIVE_ROOT=/opt/etc/naive
PANEL_DIR=/opt/etc/naive/panel
NAIVEPROXY_DIR=/opt/etc/naive/proxy
INIT_DIR=/opt/etc/init.d
PANEL_CONF=/opt/etc/naive/panel/panel.conf
# legacy (pre-0.4.1): настройки писались сюда, но не читались init-скриптом
RC_CONF=/opt/etc/init.d/rc.conf

info() { echo "==> $*"; }
warn() { echo "WARN: $*" >&2; }
die()  { echo "ERROR: $*" >&2; exit 1; }

fetch_opt() {  # $1=url -> stdout; код возврата — как у curl/wget, без die
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --retry 2 "$1"
    else
        wget -q -T 30 -t 2 -O- "$1"
    fi
}

fetch() {  # $1=url -> stdout
    # таймауты обязательны: self-update из панели крутит этот скрипт в фоне,
    # и зависший curl оставлял бы update.state «running» до протухания
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 \
        || die "need curl or wget (opkg install curl)"
    fetch_opt "$1" || die "download failed: $1"
}

# fetch_status $1=url $2=файл для тела $3=журнал ошибок -> stdout: HTTP-код,
# 000 — транспортный сбой. Отличает «нет в этом релизе» (404) от сбоя сети:
# fetch_opt для них возвращает одно и то же.
fetch_status() {
    if command -v curl >/dev/null 2>&1; then
        curl -sSL --connect-timeout 15 --retry 2 -o "$2" -w '%{http_code}' "$1" 2>"$3"
    else
        # wget код ответа не отдаёт: успех — 200, «404» в ответе сервера — 404
        wget -S -T 30 -t 2 -O "$2" "$1" >"$3" 2>&1 && { echo 200; return 0; }
        grep -q 'HTTP/[0-9.]* 404' "$3" && { echo 404; return 0; }
        echo 000
    fi
}

# Расширения задаются списком id через запятую или пробел; пустой список — пусто.
ext_ids() {  # $1=список -> stdout: по id в строке
    printf '%s\n' "$1" | tr ',' ' ' | tr -s ' \t' '\n' | grep -v '^$' || true
}

# ext_list $1=список -> stdout: id через запятую с пробелом — для сообщений.
ext_list() {
    ext_out=""
    for ext_one in $(ext_ids "$1"); do
        ext_out="${ext_out:+$ext_out, }$ext_one"
    done
    printf '%s' "$ext_out"
}

usage() {
    cat <<'EOF'
Usage: install.sh [flags]

  --with-auth          create /opt/etc/naive/panel/admin.pass (interactive)
  --bind HOST:PORT     write NAIVEPANEL_BIND to /opt/etc/naive/panel/panel.conf
  --hosts LIST         write NAIVEPANEL_HOSTS to /opt/etc/naive/panel/panel.conf
  --ref TAG            git tag/ref to install (default: v0.46.0)
  --ext LIST           also install/update extensions (comma-separated ids)
  --remove-ext LIST    remove these extensions (comma-separated ids)
  --ext-only           extensions only: no core download/rewrite (needs --ext or
                       --remove-ext; --ref must match the installed release)
  --naive-target TGT   openwrt target for naive binary (override detection)
  --naive-ref TAG      klzgrad/naiveproxy tag (default: latest release)
  --naive-force        (re)install naive binary even if one exists
  --skip-naive         never touch the naive binary
  --from-update        internal: spawned by self-update, checks python deps once
  --no-naive-init      do not install S99naiveproxy init script
  --yes                non-interactive (no confirmation prompt)
  --uninstall          stop services and remove installed files
  --purge              with --uninstall: also remove configs and admin.pass
EOF
    exit 0
}

gen_admin_pass() {  # -> stdout: `admin:<bcrypt-hash>`; пароль спрашивается дважды
    "$PYTHON" - <<'PY'
import bcrypt, getpass, sys
for _ in range(3):
    pw = getpass.getpass("password: ")
    if not pw:
        print("empty password is not allowed", file=sys.stderr)
        continue
    if pw != getpass.getpass("confirm: "):
        print("passwords do not match", file=sys.stderr)
        continue
    sys.stdout.write("admin:" + bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode() + "\n")
    sys.exit(0)
sys.exit(1)
PY
}

# panel.conf: единственное место настроек панели — его читает сам
# naivepanel.py, поэтому файл переживает любые обновления init-скрипта.
conf_upsert() {  # $1=KEY $2=value — обновить ключ, остальное не трогать
    [ -f "$PANEL_CONF" ] || : >"$PANEL_CONF"
    sed -i "/^[[:space:]]*$1=/d" "$PANEL_CONF"
    echo "$1=\"$2\"" >>"$PANEL_CONF"
}

# --- arg parsing -----------------------------------------------------------

while [ $# -gt 0 ]; do
    case "$1" in
        --with-auth)      WITH_AUTH=1 ;;
        --from-update)    FROM_UPDATE=1 ;;
        --no-naive-init)  NO_NAIVE_INIT=1 ;;
        --yes)            YES=1 ;;
        --uninstall)      UNINSTALL=1 ;;
        --purge)          PURGE=1 ;;
        --bind)           BIND="${2:-}"; shift ;;
        --hosts)          HOSTS="${2:-}"; shift ;;
        --ref)            REF="${2:-}"; shift ;;
        --ext)            EXT="${2:-}"; shift ;;
        --remove-ext)     REMOVE_EXT="${2:-}"; shift ;;
        --ext-only)       EXT_ONLY=1 ;;
        --naive-target)   NAIVE_TARGET="${2:-}"; shift ;;
        --naive-ref)      NAIVE_REF="${2:-}"; shift ;;
        --naive-force)    NAIVE_FORCE=1 ;;
        --skip-naive)     SKIP_NAIVE=1 ;;
        -h|--help)        usage ;;
        *) die "unknown flag: $1 (try --help)" ;;
    esac
    shift
done

# --- расширения: id — [a-z0-9]+ ----------------------------------------------
# По id загрузчик панели находит точку входа panel/ext_<id>.py, а установщик —
# подписанные суммы ext/<id>/SHA256SUMS. Подчёркивание нельзя: им отделяются
# вспомогательные модули расширения (ext_<id>_<имя>.py) от чужих точек входа.
for ext_id in $(ext_ids "$EXT") $(ext_ids "$REMOVE_EXT"); do
    printf '%s' "$ext_id" | grep -Eq '^[a-z0-9]+$' \
        || die "extension id must match [a-z0-9]+, got '$ext_id'"
done
# Один id в обоих списках — противоречивая команда: отказ, а не «кто последний».
for ext_id in $(ext_ids "$EXT"); do
    for rm_id in $(ext_ids "$REMOVE_EXT"); do
        [ "$ext_id" != "$rm_id" ] \
            || die "extension '$ext_id' is in both --ext and --remove-ext"
    done
done

# --- --ext-only: сверки до любых действий -------------------------------------
# Режим «только расширения» не ставит и не обновляет ядро — значит, ядро уже
# стоит и обязано быть того же релиза, из которого берутся расширения: иначе
# панель и её расширение оказались бы из разных релизов. Флаги, меняющие ядро,
# init-скрипты или panel.conf, в этом режиме не имеют смысла — отказ, а не
# молчаливое игнорирование.
if [ "$EXT_ONLY" = 1 ]; then
    if [ -z "$(ext_list "$EXT")" ] && [ -z "$(ext_list "$REMOVE_EXT")" ]; then
        die "--ext-only needs --ext LIST or --remove-ext LIST"
    fi
    if [ "$WITH_AUTH" = 1 ] || [ -n "$BIND" ] || [ -n "$HOSTS" ] \
       || [ -n "$NAIVE_TARGET" ] || [ -n "$NAIVE_REF" ] || [ "$NAIVE_FORCE" = 1 ] \
       || [ "$SKIP_NAIVE" = 1 ] || [ "$NO_NAIVE_INIT" = 1 ] \
       || [ "$UNINSTALL" = 1 ] || [ "$PURGE" = 1 ]; then
        die "--ext-only touches extensions only: --with-auth, --bind, --hosts, --naive-*, --skip-naive, --no-naive-init, --uninstall and --purge cannot be combined with it"
    fi
    [ -f "$PANEL_DIR/panel/config.py" ] \
        || die "--ext-only: no installed panel found at $PANEL_DIR — run the installer without --ext-only first"
    installed_version=$(sed -n 's/^APP_VERSION = "\([^"]*\)".*/\1/p' \
        "$PANEL_DIR/panel/config.py" 2>/dev/null | head -n 1)
    [ -n "$installed_version" ] \
        || die "--ext-only: cannot read APP_VERSION from $PANEL_DIR/panel/config.py"
    [ "v$installed_version" = "$REF" ] \
        || die "--ext-only: the installed panel is v$installed_version, but the extensions would come from $REF — they must be of the same release. Update the panel with a plain run (install.sh --ext clients) or pass --ref v$installed_version"
fi

# --- validate values (попадают в panel.conf и в Host-allowlist) -------------

if [ -n "$BIND" ]; then
    echo "$BIND" | grep -Eq '^\[?[A-Za-z0-9.:-]+\]?:[0-9]+$' \
        || die "--bind: expected HOST:PORT (e.g. 192.168.1.1:8089), got '$BIND'"
    # fail-closed preflight (SEC-01): явный LAN-bind без пароля открывает
    # пресеты с паролями всему LAN. Обход — задать пароль (--with-auth) или
    # отредактировать panel.conf вручную. Апгрейд без флага --bind не
    # проверяем: существующие установки не должны ломаться.
    # Проверка best-effort (полная — ipaddress в самом панеле): 127/8,
    # localhost и ::1 считаем loopback.
    if [ "$WITH_AUTH" != 1 ] && [ ! -f "$PANEL_DIR/admin.pass" ]; then
        bind_host=$(printf '%s' "$BIND" | sed 's/:[0-9]*$//; s/^\[//; s/\]$//')
        case "$bind_host" in
            localhost|127.*|::1) ;;
            *) die "--bind $BIND exposes the panel to LAN without a password:
       rerun with --with-auth (recommended) or set a password first" ;;
        esac
    fi
fi
if [ -n "$HOSTS" ]; then
    echo "$HOSTS" | grep -Eq '^(\[?[A-Za-z0-9.:-]+\]?(:[0-9]+)?)(,\[?[A-Za-z0-9.:-]+\]?(:[0-9]+)?)*$' \
        || die "--hosts: expected comma-separated HOST[:PORT] list, got '$HOSTS'"
fi

# --- uninstall -------------------------------------------------------------

if [ "$UNINSTALL" = 1 ]; then
    for init in S99naivepanel S99naiveproxy; do
        [ -x "$INIT_DIR/$init" ] && "$INIT_DIR/$init" stop >/dev/null 2>&1 || true
        rm -f "/opt/etc/rc.d/$init"
        [ "$PURGE" = 1 ] && rm -f "$INIT_DIR/$init"
    done
    if [ "$PURGE" = 1 ]; then
        rm -f "$PANEL_DIR/admin.pass" "$PANEL_DIR/session.key" "$PANEL_CONF"
        rm -rf "$NAIVEPROXY_DIR" /opt/etc/naiveproxy /opt/etc/naivepanel /opt/naivepanel
        sed -i '/^[[:space:]]*NAIVEPANEL_BIND=/d;/^[[:space:]]*NAIVEPANEL_HOSTS=/d' "$RC_CONF" 2>/dev/null || true
        info "purged configs (admin.pass, session.key, panel.conf, proxy configs, legacy rc.conf vars)"
    fi
    rm -f "$PANEL_DIR/naivepanel.py" /opt/naivepanel/naivepanel.py
    rm -rf "$PANEL_DIR/templates" /opt/naivepanel/templates
    # backend-пакет целиком (ARCH-01/03): модули + статика — иначе uninstall
    # оставлял panel/ с кодом и кэшируемыми JS/CSS
    rm -rf "$PANEL_DIR/panel"
    rmdir "$PANEL_DIR" /opt/naivepanel /opt/etc/naivepanel "$NAIVE_ROOT" 2>/dev/null || true
    info "uninstall complete"
    exit 0
fi

# --- preflight -------------------------------------------------------------

command -v opkg >/dev/null 2>&1 || die "opkg not found — is Entware installed on /opt?"
[ -d /opt ] || die "/opt not found — is Entware installed?"

if [ "$YES" != 1 ]; then
    # `curl … | sh` feeds the script itself on stdin: a plain `read` would
    # swallow script text instead of the answer, so always ask on the terminal.
    if [ "$EXT_ONLY" = 1 ]; then
        printf "Extensions only from %s @ %s: install [%s], remove [%s]? [y/N] " \
            "$REPO" "$REF" "$(ext_list "$EXT")" "$(ext_list "$REMOVE_EXT")" >&2
    else
        printf "Install NaivePanel from %s @ %s? [y/N] " "$REPO" "$REF" >&2
    fi
    if [ -t 0 ]; then
        read -r ans || true
    elif [ -c /dev/tty ] && : 2>/dev/null </dev/tty; then
        read -r ans </dev/tty || true
    else
        die "no terminal to confirm the install — re-run with --yes"
    fi
    case "$ans" in y|Y|yes|YES) ;; *) echo "aborted" >&2; exit 1 ;; esac
fi

# --- migrate pre-0.2.0 layout -----------------------------------------------

OLD_PANEL_DIR=/opt/naivepanel
OLD_PANEL_ETC=/opt/etc/naivepanel
OLD_PROXY_DIR=/opt/etc/naiveproxy

if [ "$EXT_ONLY" != 1 ] && { [ -d "$OLD_PANEL_DIR" ] || [ -d "$OLD_PANEL_ETC" ] \
   || [ -d "$OLD_PROXY_DIR" ]; }; then
    info "migrating pre-0.2.0 layout → $NAIVE_ROOT"
    # services hold absolute paths — stop before moving anything
    "$INIT_DIR/S99naivepanel" stop >/dev/null 2>&1 || true
    "$INIT_DIR/S99naiveproxy" stop >/dev/null 2>&1 || true
    mkdir -p "$NAIVE_ROOT"
    if [ -d "$OLD_PROXY_DIR" ]; then
        if [ -d "$NAIVEPROXY_DIR" ]; then
            warn "both $OLD_PROXY_DIR and $NAIVEPROXY_DIR exist — keeping the new one"
        else
            mv "$OLD_PROXY_DIR" "$NAIVEPROXY_DIR" || die "mv $OLD_PROXY_DIR"
        fi
    fi
    mkdir -p "$PANEL_DIR"
    if [ -f "$OLD_PANEL_ETC/admin.pass" ]; then
        if [ -f "$PANEL_DIR/admin.pass" ]; then
            warn "admin.pass exists in both places — keeping $PANEL_DIR/admin.pass"
        else
            mv "$OLD_PANEL_ETC/admin.pass" "$PANEL_DIR/admin.pass" || die "mv admin.pass"
        fi
        rmdir "$OLD_PANEL_ETC" 2>/dev/null || true
    fi
    # the old app dir holds only distributive files — the fresh copy now lives
    # in $PANEL_DIR; drop the stale one so there is no second copy to edit
    rm -f "$OLD_PANEL_DIR/naivepanel.py"
    rm -rf "$OLD_PANEL_DIR/templates"
    rmdir "$OLD_PANEL_DIR" 2>/dev/null \
        || warn "kept $OLD_PANEL_DIR (contains unexpected files)"
fi

# --- python + deps ---------------------------------------------------------
#@np-deps-begin
# (маркеры #@np-deps-* — функциональный тест вырезает блок и гоняет его на стабах)

# The panel must run on Entware's python (opkg flask/bcrypt land in /opt as
# well), so on an opkg system never settle for a system python3.
PYTHON=/opt/bin/python3
[ -x "$PYTHON" ] || PYTHON=/opt/bin/python
if [ "$FROM_UPDATE" = 1 ]; then
    [ -x "$PYTHON" ] || PYTHON=$(command -v python3 2>/dev/null || echo python3)
fi

# Адрес, который панель будет слушать после рестарта (флаг --bind >
# panel.conf > 127.0.0.1:8089). Для гейта важен только вопрос «loopback?»:
# без waitress панель на loopback стартует через Werkzeug, а на LAN-адресе
# отказывается стартовать (SEC-06).
bind_host() {  # → stdout: хост bind-адреса
    b="$BIND"
    if [ -z "$b" ] && [ -f "$PANEL_CONF" ]; then
        b=$(sed -n 's/^[[:space:]]*NAIVEPANEL_BIND=//p' "$PANEL_CONF" 2>/dev/null \
            | head -n 1 | tr -d "\"'")
    fi
    b="${b:-127.0.0.1:8089}"
    case "$b" in
        \[*\]) b=${b#\[}; b=${b%%\]*} ;;
        *:*)   b=${b%:*} ;;
    esac
    printf '%s\n' "$b"
}

# deps_check — «поднимется ли панель после рестарта» спрашивают не у работающей
# панели, а у СВЕЖЕГО процесса интерпретатора (тем же путём, что стартует
# init-скрипт). Работающая держит код в памяти и не замечает, что `opkg
# upgrade` сменил minor Python (3.13 → 3.14, Entware, ноя 2026): pip-пакеты
# остаются в каталоге старой версии, и первым о новом интерпретаторе узнаёт
# рестарт — уже фатальный. Раньше --from-update проверки пропускал, и
# «Обновить» из UI укладало такую панель насмерть.
# Один форк вместо трёх. Код возврата:
#   0 — всё импортируется;
#   1 — доказано сломано, DEPS_MISSING — что именно (через пробел);
#   2 — проверка сама не удалась (процесс убит или не стартовал): выводов
#       нет, ведём себя как до гейта — без блокировок
deps_check() {
    DEPS_MISSING=""
    if [ ! -x "$PYTHON" ]; then
        DEPS_MISSING="python3"
        return 1
    fi
    deps_want="flask"
    case "$(bind_host)" in
        localhost|127.*|::1) ;;
        *) deps_want="$deps_want waitress" ;;
    esac
    if [ "$WITH_AUTH" = 1 ] || [ -f "$PANEL_DIR/admin.pass" ]; then
        # без bcrypt панель стартует, но не пускает ни одного пользователя
        deps_want="$deps_want bcrypt"
    fi
    # Список модулей — через окружение (NP_DEPS): сам код проверки остаётся
    # константой, как и у спавнов панели.
    DEPS_MISSING=$(NP_DEPS="$deps_want" "$PYTHON" -c '
import importlib, os, sys
if sys.version_info < (3, 10):
    print("python3")
    sys.exit(3)
missing = []
for name in os.environ.get("NP_DEPS", "").split():
    try:
        importlib.import_module(name)
    except ImportError:
        missing.append(name)
print(" ".join(missing))
sys.exit(3 if missing else 0)
' 2>/dev/null)
    case $? in
        0) return 0 ;;
        3) # пробелы/переносы в один разделитель: $DEPS_MISSING печатается в лог
           # shellcheck disable=SC2086  # разбивка по словам здесь и нужна
           set -- $DEPS_MISSING; DEPS_MISSING="$*"; return 1 ;;
        *) DEPS_MISSING=""; return 2 ;;
    esac
}

# deps_ensure — поставить недостающее, как при ручной установке: python
# нужной версии, затем модули — opkg, а где пакета нет (aarch64-k3.10 без
# python3-flask/waitress) — pip. Само ничего не доказывает и не выходит из
# скрипта: вердикт и единственная точка выхода с рецептом — deps_check и
# deps_gate_fail. Скрытая die здесь оставляла в логе «pip install flask
# failed» без причины и без рецепта.
deps_ensure() {
    if [ ! -x "$PYTHON" ]; then
        if command -v opkg >/dev/null 2>&1; then
            info "Entware python3 missing — installing via opkg"
            opkg update >/dev/null
            opkg install python3 || warn "opkg install python3 failed"
            PYTHON=/opt/bin/python3
            [ -x "$PYTHON" ] || PYTHON=/opt/bin/python
        fi
        if [ ! -x "$PYTHON" ]; then
            PYTHON=$(command -v python3 2>/dev/null || echo python3)
            [ -x "$PYTHON" ] || { warn "no usable python3 yet"; return; }
        fi
    fi

    if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' 2>/dev/null; then
        info "python3 >= 3.10 missing — installing via opkg"
        opkg update >/dev/null
        opkg install python3 || warn "opkg install python3 failed"
        PYTHON=/opt/bin/python3
        [ -x "$PYTHON" ] || PYTHON=/opt/bin/python
    fi

    info "python: $("$PYTHON" -V 2>&1)"

    if ! "$PYTHON" -c 'import flask' 2>/dev/null; then
        info "flask missing — installing via opkg"
        opkg update >/dev/null
        # some Entware targets (e.g. aarch64-k3.10) ship no python3-flask package
        if ! opkg install python3-flask 2>/dev/null; then
            warn "python3-flask unavailable via opkg — falling back to pip"
            opkg install python3-pip || warn "opkg install python3-pip failed"
            /opt/bin/pip3 install --no-cache-dir flask || warn "pip install flask failed"
        fi
    fi

    if ! "$PYTHON" -c 'import waitress' 2>/dev/null; then
        info "waitress missing — installing via opkg"
        opkg update >/dev/null
        if ! opkg install python3-waitress 2>/dev/null; then
            warn "python3-waitress unavailable via opkg — falling back to pip"
            opkg install python3-pip || warn "opkg install python3-pip failed"
            /opt/bin/pip3 install --no-cache-dir waitress || warn "pip install waitress failed"
        fi
    fi

    # bcrypt нужен не только по флагу: admin.pass мог остаться от прошлой
    # установки (при self-update --with-auth не передаётся)
    if [ "$WITH_AUTH" = 1 ] || [ -f "$PANEL_DIR/admin.pass" ]; then
        if ! "$PYTHON" -c 'import bcrypt' 2>/dev/null; then
            info "python3-bcrypt missing — installing via opkg"
            opkg update >/dev/null
            # всегда с --force-reinstall: пересборка пакета под новый Python
            # может не сменить версию — opkg install такое считает «already
            # up to date» и оставляет модуль в каталоге старой версии
            opkg install --force-reinstall python3-bcrypt \
                || warn "python3-bcrypt unavailable via opkg (fallback: pip install bcrypt)"
        fi
    fi
}

deps_gate_fail() {
    # Файлы панели ещё не тронуты. Работающую панель нельзя перезапускать в
    # заведомо нерабочее состояние: она продолжает отвечать старым кодом из
    # памяти, а в логе обновления остаются причина и рецепт.
    hint="    $PYTHON -m pip install --no-cache-dir flask waitress
    opkg install --force-reinstall python3-bcrypt   # if bcrypt is listed above"
    case " $DEPS_MISSING " in
        *" python3 "*) hint="    opkg install python3" ;;
    esac
    if [ "$FROM_UPDATE" = 1 ] || "$INIT_DIR/S99naivepanel" status >/dev/null 2>&1; then
        die "python deps NOT importable by $PYTHON: $DEPS_MISSING
  A restart would kill the running panel: its files were NOT replaced and it
  was NOT restarted. Usually Entware's 'opkg upgrade' changed the Python
  version and pip-installed packages stayed with the old one. Fix over SSH:
$hint
  then retry."
    fi
    die "python deps NOT importable by $PYTHON: $DEPS_MISSING
  The panel would not start after this run, so its files were NOT touched.
  Usually Entware's 'opkg upgrade' changed the Python version and
  pip-installed packages stayed with the old one. Fix over SSH:
$hint
  then retry."
}

# --from-update: один форк ради вердикта «можно ли перезапускать». Проверка
# сама не удалась (убита по памяти, не стартовала) — это не диагноз
# зависимостям: не делаем выводов и ничего не чиним. Иначе чиним и
# перепроверяем; не починилось — гейт выше не даст тронуть работающую панель.
deps_check
DEPS_RC=$?
DEPS_SKIP=0
DEPS_HAD=""
if [ "$DEPS_RC" = 2 ] && [ "$FROM_UPDATE" = 1 ]; then
    warn "python/deps check inconclusive — continuing without it"
    DEPS_SKIP=1
elif [ "$DEPS_RC" != 0 ]; then
    DEPS_HAD=${DEPS_MISSING:-unknown}
    deps_ensure
fi
if [ "$DEPS_SKIP" != 1 ]; then
    if [ "$DEPS_RC" = 0 ]; then
        [ "$FROM_UPDATE" = 1 ] && info "python/deps OK (fresh interpreter)"
    else
        deps_check
        case $? in
            0) info "python/deps OK — installed: $DEPS_HAD" ;;
            1) deps_gate_fail ;;
            2) warn "python/deps check inconclusive after repair" ;;
        esac
    fi
fi
#@np-deps-end

# --- naive binary: детект таргета и установка -------------------------------

naive_hint() {  # ручная установка — когда авто-детект не справился
    echo "  Download a prebuilt client from klzgrad/naiveproxy releases:"
    echo "    https://github.com/klzgrad/naiveproxy/releases"
    echo "  Pick the openwrt-* asset matching your router CPU (prefer -static), then:"
    echo "    tar -xJf naiveproxy-v*-openwrt-*.tar.xz"
    echo "    cp naiveproxy-v*/naive /opt/bin/naive && chmod +x /opt/bin/naive"
    echo "  Or re-run the installer with --naive-target <openwrt-target>."
    echo "  See README «Установка бинарника naive» for CPU/asset matching."
}

naive_fetch() {  # $1=url $2=dst — без die: бинарник вторичен, панель важнее
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --retry 2 -o "$2" "$1" && return 0
    fi
    command -v wget >/dev/null 2>&1 && wget -q -T 30 -t 2 -O "$2" "$1" && return 0
    return 1
}

# openwrt-таргет по железу (имена ассетов klzgrad/naiveproxy = таргеты OpenWrt):
# uname -m даёт базу, /proc/cpuinfo — модель ядра (CPU part / Features /
# cpu model). Для MIPS энддиан берём из ELF-заголовка (EI_DATA, байт 5):
# 1 = little, 2 = big. NAIVEPROXY_UNAME_M / NAIVEPROXY_CPUINFO / NAIVEPROXY_ELF
# переопределяют источники (тесты); в проде всегда системные значения.
detect_naive_target() {  # -> stdout: таргет; return 1 — сборки под железо нет
    um="${NAIVEPROXY_UNAME_M:-$(uname -m)}"
    ci="${NAIVEPROXY_CPUINFO:-/proc/cpuinfo}"
    part=$(sed -n 's/^CPU part[^:]*:[[:space:]]*//p' "$ci" 2>/dev/null | head -n 1 | tr 'A-F' 'a-f')
    case "$um" in
        x86_64|amd64) echo "x86_64"; return 0 ;;
        i?86)         echo "x86";    return 0 ;;
        aarch64|arm64)
            case "$part" in
                0xd03) echo "aarch64_cortex-a53" ;;
                0xd08) echo "aarch64_cortex-a72" ;;
                0xd0e) echo "aarch64_cortex-a76" ;;
                *)     echo "aarch64_generic" ;;
            esac
            return 0 ;;
        armv7*)
            feats=$(sed -n 's/^Features[^:]*:[[:space:]]*//p' "$ci" 2>/dev/null | head -n 1)
            has_neon=0; has_vfp4=0
            echo "$feats" | grep -qw neon  && has_neon=1
            echo "$feats" | grep -qw vfpv4 && has_vfp4=1
            case "$part" in
                0xc05) echo "arm_cortex-a5_vfpv4" ;;
                0xc08) echo "arm_cortex-a8_vfpv3" ;;
                0xc09) if [ "$has_neon" = 1 ]; then echo "arm_cortex-a9_neon"; else echo "arm_cortex-a9"; fi ;;
                0xc0f) echo "arm_cortex-a15_neon-vfpv4" ;;
                0xc07|*)
                    if [ "$has_neon" = 1 ] && [ "$has_vfp4" = 1 ]; then
                        echo "arm_cortex-a7_neon-vfpv4"
                    elif [ "$has_vfp4" = 1 ]; then
                        echo "arm_cortex-a7_vfpv4"
                    else
                        echo "arm_cortex-a7"
                    fi ;;
            esac
            return 0 ;;
        armv6*) echo "arm_arm1176jzf-s_vfp"; return 0 ;;
        armv5*) echo "arm_arm926ej-s";       return 0 ;;
        mips)
            elf="${NAIVEPROXY_ELF:-/bin/sh}"
            ei=$(od -An -tu1 -j5 -N1 "$elf" 2>/dev/null | tr -d '[:space:]')
            [ -n "$ei" ] || ei=$(hexdump -s 5 -n 1 -e '1/1 "%u"' "$elf" 2>/dev/null | tr -d '[:space:]')
            if [ -z "$ei" ]; then
                warn "cannot detect MIPS endianness — assuming little-endian"
                ei=1
            fi
            [ "$ei" = "2" ] && return 1  # big-endian: prebuilt-сборок нет
            model=$(sed -n 's/^cpu model[^:]*:[[:space:]]*//p' "$ci" 2>/dev/null | head -n 1)
            case "$model" in
                *24Kc*|*24KEc*|*34Kc*|*1004Kc*|*mips32r2*) echo "mipsel_24kc" ;;
                *) echo "mipsel_mips32" ;;
            esac
            return 0 ;;
    esac
    return 1
}

install_naive() {  # ставит /opt/bin/naive из релиза klzgrad/naiveproxy
    target="$NAIVE_TARGET"
    if [ -z "$target" ]; then
        target=$(detect_naive_target) || target=""
        if [ -z "$target" ]; then
            warn "cannot map this hardware to an openwrt-* target — naive NOT installed"
            naive_hint
            return 1
        fi
    fi
    if [ -n "$NAIVE_REF" ]; then
        rel="releases/tags/$NAIVE_REF"
    else
        rel="releases/latest"
    fi
    info "naive: resolving ${NAIVE_SRC_REPO} ${NAIVE_REF:-latest} for target '$target'"
    if ! naive_fetch "${NAIVE_SRC_API}/repos/${NAIVE_SRC_REPO}/${rel}" "$STAGE/naive-rel.json"; then
        warn "cannot reach ${NAIVE_SRC_API} — naive NOT installed"
        naive_hint
        return 1
    fi
    tag=$(sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' "$STAGE/naive-rel.json" | head -n 1)
    [ -n "$tag" ] || { warn "no tag_name in release JSON — naive NOT installed"; return 1; }
    # кандидаты: точный таргет, затем arch-фолбэк; в каждом сначала -static
    # (musl, без зависимостей от библиотек в /opt/lib — см. README)
    fb=""
    case "$target" in
        aarch64_*) fb="aarch64_generic" ;;
        arm_*)     fb="arm_cortex-a7" ;;
        mipsel_*)  fb="mipsel_mips32" ;;
    esac
    url=""
    build=""
    for cand in "$target" "$fb"; do
        [ -n "$cand" ] || continue
        for flavor in "$cand-static" "$cand"; do
            url=$(grep -o '"browser_download_url":[[:space:]]*"[^"]*"' "$STAGE/naive-rel.json" \
                  | sed 's/.*"\(https:[^"]*\)"$/\1/' \
                  | grep -E -- "-openwrt-${flavor}\.tar\.xz$" | head -n 1)
            if [ -n "$url" ]; then build="$flavor"; break 2; fi
        done
    done
    [ -n "$url" ] || {
        warn "release $tag has no openwrt asset for target '$target' — naive NOT installed"
        naive_hint
        return 1
    }
    info "naive: downloading $tag ($build)"
    if ! naive_fetch "$url" "$STAGE/naive.tar.xz"; then
        warn "download failed: $url — naive NOT installed"
        naive_hint
        return 1
    fi
    if ! tar -xJf "$STAGE/naive.tar.xz" -C "$STAGE" 2>/dev/null; then
        # busybox-тар новых фидов (1.38) не умеет -J, и пакет xz этого не
        # чинит (опция lives в таре): распаковываем по частям — xz наружу,
        # plain tar из stdin
        opkg install xz >/dev/null 2>&1 || true
        xz -dc "$STAGE/naive.tar.xz" | tar -xf - -C "$STAGE" || {
            warn "cannot extract naive.tar.xz (tar without -J; tried: opkg install xz, xz -dc | tar -xf)"
            return 1
        }
    fi
    nb=""
    for f in "$STAGE"/naiveproxy-*/naive; do [ -f "$f" ] && nb="$f" && break; done
    [ -n "$nb" ] || { warn "tarball contains no naiveproxy-*/naive"; return 1; }
    chmod +x "$nb"
    if ! nout=$("$nb" --version 2>&1); then
        # несовместимый таргет умирает с illegal instruction — ловим ДО
        # того, как сломали рабочий бинарник
        warn "downloaded naive fails to run (wrong target '$build'?) — NOT installed"
        warn "  output: $(echo "$nout" | head -n 2)"
        naive_hint
        return 1
    fi
    # заменяем через rename в той же ФС: открытый для записи работающий
    # бинарник дал бы ETXTBSY, rename оставляет старый образ процессу
    if ! cp -f "$nb" /opt/bin/naive.new || ! chmod 0755 /opt/bin/naive.new \
       || ! mv -f /opt/bin/naive.new /opt/bin/naive; then
        rm -f /opt/bin/naive.new
        warn "cannot install /opt/bin/naive"
        return 1
    fi
    mkdir -p "$NAIVEPROXY_DIR"
    echo "$tag"   > "$NAIVEPROXY_DIR/naive-version"
    echo "$build" > "$NAIVEPROXY_DIR/naive-build"
    info "naive: installed $(echo "$nout" | head -n 1) -> /opt/bin/naive ($build)"
    [ -n "$NAIVE_PATH" ] && echo "  previous binary replaced; restart the proxy service to apply"
    return 0
}

# --- download + verify -----------------------------------------------------

# SEC-07: подпись релиза. Публичный ключ — trust anchor (зашит сюда, а не
# качается с origin: иначе компрометация репозитория подменила бы и ключ, и
# суммы молча). Приватный ключ живёт офлайн у maintainer'а: tools/release_sign.py
# keygen/sign. Ротация: сгенерировать новую пару, обновить обе константы и
# README, подписать релиз новым ключом; старый ключ держать до последнего
# релиза, подписанного им.
NP_SIGN_KEYID="c1f50218985a4272"
NP_SIGN_PUBKEY="557782e9b665ed86f6348b5cb47182a1e894c692b3636a1689507ce4e310376d"

BASE="https://raw.githubusercontent.com/${REPO}/${REF}"
STAGE=$(mktemp -d /tmp/naivepanel.XXXXXX) || die "mktemp failed"
trap 'rm -rf "$STAGE"' EXIT

# --- общие функции: ядро и режим «только расширения» -----------------------
# Всё, что нужно обоим потокам, определено до развилки: проверка подписи и сумм
# (тот же ключ и верификатор для ядра и для наборов расширений), загрузка
# набора расширения, его установка и перезапуск панели со smoke-проверкой.
putfile() {  # $1=src $2=dst $3=mode
    cp -f "$1" "$2" || die "cp $2"
    chmod "$3" "$2"
}

# --- verify release signature (SEC-07) ---------------------------------------
# minisign-совместимая Ed25519-подпись SHA256SUMS. Сначала openssl (быстро),
# при отсутствии — встроенный верификатор на python3 (stdlib-only, RFC 8032).
# Падение верификации = немедленный отказ; fallback на python допустим только
# когда openssl нет. Каноническая копия верификатора — tools/release_sign.py;
# маркеры ниже используются docker-e2e.sh и тестами, чтобы встроенный блок
# не расползался относительно канонического.

verify_release_signature() {  # $1=sigfile $2=datafile
    # Формат: строка 2 .minisig = base64("Ed" + keyid(8) + sig(64)) = 74 байт.
    # Здесь только отсечение битого файла — строго busybox-совместимо
    # (sed/base64/wc, без od: busybox od не умеет -A/-t — ловится e2e).
    # keyid, кривую и саму подпись проверяет эталонный верификатор ниже.
    sig_b64=$(sed -n '2p' "$1")
    sig_bin="$STAGE/.np-sig.bin"
    if ! printf '%s' "$sig_b64" | base64 -d > "$sig_bin" 2>/dev/null \
       || [ "$(wc -c < "$sig_bin")" -ne 74 ]; then
        die "malformed $1"
    fi
    # Единственный путь верификации — эталонный верификатор на python3
    # (stdlib-only, RFC 8032): его копия встроена ниже, канонический вид —
    # tools/release_sign.py. Отдельный openssl-путь не делаем: на целевой
    # платформе python3 обязателен самой панелью, а второй независимый
    # код верификации — лишняя поверхность для багов и busybox-квирков.
    if [ ! -x "$PYTHON" ] && ! command -v "$PYTHON" >/dev/null 2>&1; then
        die "python3 is required to verify the release signature"
    fi
    if NP_VERIFY_KEYID="$NP_SIGN_KEYID" NP_VERIFY_PUB="$NP_SIGN_PUBKEY" \
       NP_VERIFY_SIG="$1" NP_VERIFY_DATA="$2" "$PYTHON" - <<'PYEOF'
#@np-verify-begin
import base64
import hashlib
import os
import sys

_q = 2**255 - 19
_d = -121665 * pow(121666, _q - 2, _q) % _q
_i = pow(2, (_q - 1) // 4, _q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _i) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_by = 4 * pow(5, _q - 2, _q) % _q
_b = (_xrecover(_by), _by)


def _edwards(p, q_):
    x1, y1 = p
    x2, y2 = q_
    x3 = (x1 * y2 + x2 * y1) * pow(1 + _d * x1 * x2 * y1 * y2, _q - 2, _q) % _q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - _d * x1 * x2 * y1 * y2, _q - 2, _q) % _q
    return (x3, y3)


def _scalarmult(p, e):
    q_ = (0, 1)
    while e > 0:
        if e & 1:
            q_ = _edwards(q_, p)
        p = _edwards(p, p)
        e >>= 1
    return q_


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7) & 1:
        x = _q - x
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _q != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def _fail(msg):
    print("release signature: " + msg, file=sys.stderr)
    sys.exit(1)


sig_path = os.environ["NP_VERIFY_SIG"]
data_path = os.environ["NP_VERIFY_DATA"]
key_id = os.environ["NP_VERIFY_KEYID"].lower()
pub = bytes.fromhex(os.environ["NP_VERIFY_PUB"])

lines = open(sig_path, encoding="utf-8").read().splitlines()
if len(lines) < 2 or not lines[0].startswith("untrusted comment:"):
    _fail("malformed signature file")
try:
    blob = base64.b64decode(lines[1], validate=True)
except Exception:
    _fail("bad base64 in signature")
if blob[:2] != b"Ed" or len(blob) != 74:
    _fail("unsupported signature format")
if blob[2:10].hex() != key_id:
    _fail("signature keyid mismatch")
sig, msg = blob[10:], open(data_path, "rb").read()
if len(sig) != 64 or len(pub) != 32:
    _fail("bad key/signature length")
try:
    r = _decodepoint(sig[:32])
    a = _decodepoint(pub)
except ValueError as exc:
    _fail(str(exc))
s = _decodeint(sig[32:])
h = _hint(sig[:32] + pub + msg)
if _scalarmult(_b, s) != _edwards(r, _scalarmult(a, h)):
    _fail("release signature verification failed")
#@np-verify-end
PYEOF
    then
        return 0
    fi
    die "release signature verification failed"
}


# --- verify checksums: fail-closed (SEC-03) ---------------------------------
# Контрольные суммы сверяются ПОСЛЕ подписи (SEC-07): SHA256SUMS аутентичен,
# значит подмена любого файла релиза будет поймана здесь. Нет sha256sum —
# верифицируем python3 (панель без него в любом случае не работает); нет и
# его — умираем. Одна функция для ядра и для каждого расширения.
verify_checksums() {  # $1=каталог с SHA256SUMS и файлами; $2=чей набор (текст ошибки)
    if command -v sha256sum >/dev/null 2>&1; then
        ( cd "$1" && sha256sum -c SHA256SUMS ) || die "$2: checksum verification failed"
    elif [ -x "$PYTHON" ]; then
        ( cd "$1" && "$PYTHON" -c '
import hashlib, sys
ok = True
for line in open("SHA256SUMS", encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    expected, _, name = line.partition(" ")
    name = name.lstrip("*").strip()
    try:
        actual = hashlib.sha256(open(name, "rb").read()).hexdigest()
    except OSError:
        print(name + ": FAILED open or read")
        ok = False
        continue
    if actual != expected.lower():
        print(name + ": FAILED")
        ok = False
    else:
        print(name + ": OK")
sys.exit(0 if ok else 1)
' ) || die "$2: checksum verification failed"
    else
        die "neither sha256sum nor python3: cannot verify SHA256SUMS"
    fi
}


# --- расширения (--ext): свои подписанные суммы, тот же ключ и верификатор ----
# Ядро не знает содержимого расширений: у каждого — ext/<id>/SHA256SUMS с
# подписью, а файлы живут только в пространстве имён расширения
# (panel/ext_<id>*.py, panel/static/ext_<id>.*). Всё скачивается и проверяется
# ДО подмены каких-либо файлов: битая подпись расширения не оставляет
# полупоставленную панель.
EXT_STAGE="$STAGE/.ext-ids"        # какие расширения реально ставить (id в строке)
: >"$EXT_STAGE"
# ext_check_rel $1=id $2=путь из ext/<id>/SHA256SUMS — файлы только этого
# расширения и только плоские: panel/ext_<id>.py, panel/ext_<id>_<имя>.py,
# panel/static/ext_<id>.<расширение>. Шаблон «*» в case матчит и «/», поэтому
# хвост проверяется отдельно; «..» и абсолютные пути запрещены. Нарушение — die.
ext_check_rel() {
    case "$2" in *../*|/*) die "ext $1: unsafe path in SHA256SUMS: $2" ;; esac
    case "$2" in
        panel/ext_"$1".py|panel/ext_"$1"_*.py|panel/static/ext_"$1".*) ;;
        *) die "ext $1: path outside the extension namespace in SHA256SUMS: $2" ;;
    esac
    case "$2" in
        panel/ext_"$1"_*.py) ext_tail=${2#"panel/ext_$1"_} ;;
        panel/static/ext_"$1".*) ext_tail=${2#"panel/static/ext_$1."} ;;
        *) return 0 ;;
    esac
    case "$ext_tail" in
        */*) die "ext $1: nested path in SHA256SUMS (extension files are flat): $2" ;;
    esac
    return 0
}
stage_ext() {  # $1=id — скачать в $STAGE/ext/<id>, проверить подпись и суммы
    ext_id="$1"
    ext_dir="$STAGE/ext/$ext_id"
    mkdir -p "$ext_dir"
    ext_http=$(fetch_status "$BASE/ext/$ext_id/SHA256SUMS" "$ext_dir/SHA256SUMS" \
        "$ext_dir/fetch.log") || ext_http=000
    case "$ext_http" in
        2[0-9][0-9]) ;;
        404)
            # self-update ведёт панель на тег, где этого расширения может не быть
            # (более старый релиз): ядро ставим, файлы расширения оставляем как были
            if [ "$EXT_ONLY" = 1 ]; then
                # расширение просили явным --ext, ядра в этом запуске нет:
                # «оставить как было» нечего — отказ с точной причиной
                :
            elif [ "$FROM_UPDATE" = 1 ]; then
                warn "ext $ext_id: not found in $REF — keeping the installed files"
                return 0
            fi
            die "extension '$ext_id' not found in $REF (no ext/$ext_id/SHA256SUMS)"
            ;;
        # не 404 — не «нет в релизе», а сбой сети или ответ сервера: как и для
        # файлов ядра, отказ до подмены чего-либо, с настоящей причиной в логе
        *)
            ext_reason=$(tail -n 1 "$ext_dir/fetch.log" | tr -d '\r')
            die "ext $ext_id: cannot download ext/$ext_id/SHA256SUMS from $REF (HTTP $ext_http): $ext_reason"
            ;;
    esac
    fetch "$BASE/ext/$ext_id/SHA256SUMS.minisig" >"$ext_dir/SHA256SUMS.minisig" \
        || die "ext $ext_id: SHA256SUMS.minisig"
    verify_release_signature "$ext_dir/SHA256SUMS.minisig" "$ext_dir/SHA256SUMS"
    info "ext $ext_id: signature verified"
    while read -r ext_sum ext_rel; do
        [ -n "$ext_rel" ] || continue
        ext_rel=${ext_rel#\*}
        ext_check_rel "$ext_id" "$ext_rel"
        mkdir -p "$ext_dir/$(dirname "$ext_rel")"
        fetch "$BASE/$ext_rel" >"$ext_dir/$ext_rel" || die "ext $ext_id: $ext_rel"
    done <"$ext_dir/SHA256SUMS"
    verify_checksums "$ext_dir" "ext $ext_id"
    echo "$ext_id" >>"$EXT_STAGE"
}

# --- расширения: убрать снятые, поставить запрошенные ------------------------
# Файлы расширения: точка входа panel/ext_<id>.py, вспомогательные
# panel/ext_<id>_<имя>.py, статика panel/static/ext_<id>.*.
remove_ext_files() {  # $1=id — всё, что принадлежит расширению, в том числе устаревшее
    for f in "$PANEL_DIR/panel/ext_$1.py" "$PANEL_DIR/panel/ext_$1"_*.py \
             "$PANEL_DIR/panel/static/ext_$1".*; do
        [ -e "$f" ] && rm -rf "$f"
    done
    return 0
}

apply_ext() {
    for ext_id in $(ext_ids "$REMOVE_EXT"); do
        remove_ext_files "$ext_id"
        info "ext $ext_id: removed"
    done
    while read -r ext_id; do
        remove_ext_files "$ext_id"   # файл, исчезнувший из сумм расширения, не остаётся
        while read -r ext_sum ext_rel; do
            [ -n "$ext_rel" ] || continue
            ext_rel=${ext_rel#\*}
            # суммы сверены в stage_ext; здесь — та же проверка пути и формат строки
            ext_check_rel "$ext_id" "$ext_rel"
            printf '%s' "$ext_sum" | grep -Eq '^[0-9a-f]{64}$' \
                || die "ext $ext_id: malformed SHA256SUMS line: $ext_rel"
            mkdir -p "$PANEL_DIR/$(dirname "$ext_rel")"
            putfile "$STAGE/ext/$ext_id/$ext_rel" "$PANEL_DIR/$ext_rel" 0644
        done <"$STAGE/ext/$ext_id/SHA256SUMS"
        info "ext $ext_id: installed"
    done <"$EXT_STAGE"
}

# --- start + smoke ---------------------------------------------------------
restart_panel() {
    # restart (не start): при идемпотентном апгрейде процесс уже живёт со старым
    # кодом — start вернул бы "already running" и обновление не применилось бы
    "$INIT_DIR/S99naivepanel" restart || true
}

smoke_check() {
    BIND_ADDR="${BIND:-127.0.0.1:8089}"
    # panel.conf — источник правды о bind (флаг --bind уже учтён выше)
    if [ -f "$PANEL_CONF" ]; then
        v=$(sed -n 's/^[[:space:]]*NAIVEPANEL_BIND=//p' "$PANEL_CONF" 2>/dev/null | head -n 1 | tr -d '"')
        [ -n "$v" ] && BIND_ADDR="$v"
    fi

    sleep 1
    if command -v curl >/dev/null 2>&1; then
        # flask cold start on a slow router can exceed 1s — retry before warning
        code=""
        for _ in 1 2 3 4 5; do
            # таймауты обязательны: bind может указывать на чужой/недоступный
            # адрес, и дефолтный TCP-таймаут подвесил бы установку на минуты
            code=$(curl -s --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code}' "http://$BIND_ADDR/api/status" 2>/dev/null || true)
            case "$code" in 200|401) break ;; esac
            sleep 1
        done
        case "$code" in
            200|401) info "smoke OK — panel answers on http://$BIND_ADDR (HTTP $code)" ;;
            *) warn "smoke check inconclusive (HTTP ${code:-none}); see /opt/var/log/naivepanel.log" ;;
        esac
    else
        warn "curl not found — skipping smoke check"
    fi
}

# --- --ext-only: только расширения поверх установленной панели ----------------
# Ядро не скачивается и не переписывается: расширения берутся из того же тега,
# что и стоящая панель (сверено при разборе флагов), поэтому достаточно их
# собственных подписанных наборов. Гейт зависимостей и рестарт — те же: файлы
# расширения загружает та же панель, и она же обязана подняться после.
if [ "$EXT_ONLY" = 1 ]; then
    info "extensions only @ $REF: install [$(ext_list "$EXT")], remove [$(ext_list "$REMOVE_EXT")] — the panel itself is not touched"
    for ext_id in $(ext_ids "$EXT"); do
        stage_ext "$ext_id"
    done
    apply_ext
    restart_panel
    smoke_check
    info "done. Extensions only — panel core, init scripts, panel.conf and the naive binary are untouched. Panel: http://$BIND_ADDR"
    exit 0
fi

# --- ядро: скачать и проверить ------------------------------------------------
info "downloading @ $REF"
fetch "$BASE/SHA256SUMS"              >"$STAGE/SHA256SUMS"          || die "SHA256SUMS"
# Подпись SHA256SUMS (minisign-формат) — обязательна: без неё установка
# отклоняется (fail-closed), иначе подмена SHA256SUMS осталась бы незамеченной
fetch "$BASE/SHA256SUMS.minisig"      >"$STAGE/SHA256SUMS.minisig"  || die "SHA256SUMS.minisig"
fetch "$BASE/naivepanel.py"           >"$STAGE/naivepanel.py"       || die "naivepanel.py"
mkdir -p "$STAGE/templates"
fetch "$BASE/templates/index.html"    >"$STAGE/templates/index.html" || die "templates/index.html"
fetch "$BASE/S99naivepanel"           >"$STAGE/S99naivepanel"       || die "S99naivepanel"
fetch "$BASE/S99naiveproxy"           >"$STAGE/S99naiveproxy"       || die "S99naiveproxy"
# backend-пакет panel/ (ARCH-01): каждый модуль — отдельный файл релиза
PANEL_PKG="__init__.py config.py listeners.py security.py presets.py service.py connections.py monitor.py updates.py extensions.py app.py"
mkdir -p "$STAGE/panel"
for f in $PANEL_PKG; do
    fetch "$BASE/panel/$f" >"$STAGE/panel/$f" || die "panel/$f"
done
# статика UI (ARCH-03): JS/CSS живут отдельно от HTML и кэшируются на год
mkdir -p "$STAGE/panel/static"
for f in app.js styles.css; do
    fetch "$BASE/panel/static/$f" >"$STAGE/panel/static/$f" || die "panel/static/$f"
done
# каталог расширений этого релиза: по нему панель предлагает, что поставить из UI
mkdir -p "$STAGE/ext"
fetch "$BASE/ext/catalog.json" >"$STAGE/ext/catalog.json" || die "ext/catalog.json"

verify_release_signature "$STAGE/SHA256SUMS.minisig" "$STAGE/SHA256SUMS"
info "release signature verified (keyid ${NP_SIGN_KEYID})"

verify_checksums "$STAGE" "release"

for ext_id in $(ext_ids "$EXT"); do
    stage_ext "$ext_id"
done

# --- install files ---------------------------------------------------------

mkdir -p "$PANEL_DIR/templates" "$NAIVEPROXY_DIR/conf.d"

putfile "$STAGE/naivepanel.py" "$PANEL_DIR/naivepanel.py" 0644
putfile "$STAGE/templates/index.html" "$PANEL_DIR/templates/index.html" 0644
# Пакет ЯДРА заменяем целиком: файл, удалённый из релиза, не должен оставаться
# на месте после апгрейда (смешение версий пакета). Расширения — не ядро: их
# файлы (panel/ext_*.py, panel/static/ext_*) ставит --ext со своими подписанными
# суммами, и обычная установка/обновление панели их не трогает.
if [ -d "$PANEL_DIR/panel" ]; then
    for f in "$PANEL_DIR"/panel/*.py "$PANEL_DIR"/panel/static/*; do
        [ -e "$f" ] || continue
        case "${f##*/}" in ext_*) ;; *) rm -rf "$f" ;; esac
    done
    rm -rf "$PANEL_DIR/panel/__pycache__" "$PANEL_DIR/panel/static/__pycache__"
fi
mkdir -p "$PANEL_DIR/panel/static"
for f in $PANEL_PKG; do
    putfile "$STAGE/panel/$f" "$PANEL_DIR/panel/$f" 0644
done
for f in app.js styles.css; do
    putfile "$STAGE/panel/static/$f" "$PANEL_DIR/panel/static/$f" 0644
done
# каталог расширений — рядом с panel.conf: панель читает его для блока «Расширения»
putfile "$STAGE/ext/catalog.json" "$PANEL_DIR/ext-catalog.json" 0644

# расширения — после ядра: их файлы ядро не трогает
apply_ext

putfile "$STAGE/S99naivepanel" "$INIT_DIR/S99naivepanel" 0755

if [ "$NO_NAIVE_INIT" = 1 ]; then
    warn "skipping S99naiveproxy (--no-naive-init)"
elif [ -f "$INIT_DIR/S99naiveproxy" ] \
     && ! grep -q '/opt/etc/naiveproxy' "$INIT_DIR/S99naiveproxy"; then
    info "S99naiveproxy already present — keeping it"
else
    # скрипт, ссылающийся на pre-0.2.0 пути, не может запустить proxy после
    # переезда конфигов — заменяем независимо от того, мигрировали мы только
    # что или это случилось при прошлом апгрейде
    [ -f "$INIT_DIR/S99naiveproxy" ] \
        && info "S99naiveproxy updated (existing copy points at pre-0.2.0 paths)"
    putfile "$STAGE/S99naiveproxy" "$INIT_DIR/S99naiveproxy" 0755
fi

# autostart symlinks (idempotent; rc.d is absent on a fresh alternative Entware)
mkdir -p /opt/etc/rc.d
ln -sf "$INIT_DIR/S99naivepanel" /opt/etc/rc.d/S99naivepanel
[ -f "$INIT_DIR/S99naiveproxy" ] && ln -sf "$INIT_DIR/S99naiveproxy" /opt/etc/rc.d/S99naiveproxy

# --- naive binary: поставить, если нет ---------------------------------------
# Существующий бинарник не трогаем (обновление — кнопкой в панели): self-update
# панели крутит этот скрипт с --from-update и не должен качать 3.5МБ и трогать
# прокси — README обещает его непрерывную работу при обновлении панели.

NAIVE_PATH=""
for cand in /opt/bin/naive /opt/bin/naiveproxy /opt/naiveproxy/bin/naiveproxy; do
    [ -x "$cand" ] && NAIVE_PATH="$cand" && break
done
[ -z "$NAIVE_PATH" ] && command -v naive >/dev/null 2>&1 && NAIVE_PATH="$(command -v naive)"

if [ "$FROM_UPDATE" = 1 ]; then
    :  # см. комментарий выше — бинарник обновляется панелью отдельно
elif [ "$SKIP_NAIVE" = 1 ]; then
    info "naive: install skipped (--skip-naive)"
elif [ -n "$NAIVE_PATH" ] && [ "$NAIVE_FORCE" != 1 ]; then
    nver=$("$NAIVE_PATH" --version 2>/dev/null | head -n 1)
    info "naive: found $NAIVE_PATH${nver:+ ($nver)}"
    if [ "$NAIVE_PATH" != "/opt/bin/naive" ]; then
        warn "S99naiveproxy expects /opt/bin/naive"
        echo "  Fix with: ln -sf '$NAIVE_PATH' /opt/bin/naive"
    fi
else
    [ "$NAIVE_FORCE" = 1 ] && [ -n "$NAIVE_PATH" ] \
        && info "naive: --naive-force — replacing $NAIVE_PATH"
    install_naive || true
fi

# --- config ----------------------------------------------------------------

# panel.conf создаём один раз, существующий НИКОГДА не перезаписываем
# целиком: пользовательские правки должны переживать обновления.
if [ ! -f "$PANEL_CONF" ]; then
    cat >"$PANEL_CONF" <<'EOF'
# NaivePanel settings - this file is read by naivepanel.py at startup.
# Format: KEY="VALUE" (quotes optional). Comments only on their own line.
# Explicit environment variables override values from this file.
# After editing run: /opt/etc/init.d/S99naivepanel restart

# Where the panel listens (LAN address, NOT 0.0.0.0 - it would also expose
# WAN/VPN/guest segments on a router):
#NAIVEPANEL_BIND="127.0.0.1:8089"

# Host-header allowlist (anti DNS-rebinding). Required when binding to a LAN
# address or behind a reverse proxy with its own hostname. Default (unset):
# bind address + loopback aliases.
#NAIVEPANEL_HOSTS="192.168.1.1:8089,router.local:8089"

# Point at the bcrypt htpasswd file (its presence enables HTTP Basic auth):
#NAIVEPANEL_PASS="/opt/etc/naive/panel/admin.pass"

# Advanced: relocate the proxy assets the panel manages
#NAIVEPROXY_DIR="/opt/etc/naive/proxy"
#NAIVEPROXY_INIT="/opt/etc/init.d/S99naiveproxy"
#NAIVEPROXY_LOG="/opt/var/log/naiveproxy.log"
#NAIVEPROXY_PID="/opt/var/run/naiveproxy.pid"

# Advanced: the naive binary itself (install.sh puts it at /opt/bin/naive;
# the panel checks/updates it — mirrors and tests override the source)
#NAIVEPROXY_BIN="/opt/bin/naive"
#NAIVEPROXY_SRC_REPO="klzgrad/naiveproxy"
#NAIVEPROXY_SRC_API="https://api.github.com"

# Log trimming: a background thread in the panel checks known logs hourly
# and trims files over NAIVEPANEL_LOG_MAX bytes down to the last
# NAIVEPANEL_LOG_KEEP bytes (same 5M threshold as init scripts).
# NAIVEPANEL_LOG_MAX=0 disables trimming entirely.
#NAIVEPANEL_LOG="/opt/var/log/naivepanel.log"
#NAIVEPANEL_LOG_MAX="5242880"
#NAIVEPANEL_LOG_KEEP="524288"

# Watchdog: a background thread restarts naive if it crashes (a deliberate
# "stop" via the init script is respected via a marker file). 0 disables.
#NAIVEPANEL_WATCHDOG="1"
#NAIVEPANEL_WATCHDOG_INTERVAL="15"

# Echo host for the "check proxy" E2E button (exit-IP through the tunnel);
# http:// is also accepted - handy for tests and offline setups.
#NAIVEPANEL_E2E_URL="https://api.ipify.org/"

# Failover tuning (the preset chain itself is configured in the UI and lives
# in /opt/etc/naive/proxy/failover.json). Two-speed monitor: healthy - check
# every INTERVAL; after a failure - every FAST until the THRESHOLD of
# consecutive failures switches to the next preset (~20-40s total) or the
# proxy recovers. 0 in NAIVEPANEL_FAILOVER disables the monitor entirely -
# both switching and the E2E history.
#NAIVEPANEL_FAILOVER="1"
#NAIVEPANEL_FAILOVER_INTERVAL="30"
#NAIVEPANEL_FAILOVER_FAST="5"
#NAIVEPANEL_FAILOVER_THRESHOLD="3"
# Auto-return to primary (opt-in checkbox in the UI): N alive TCP probes ->
# live-naive probe with full E2E -> activate; failed probe -> cooldown.
#NAIVEPANEL_FAILOVER_RETURN_ALIVE="3"
#NAIVEPANEL_FAILOVER_RETURN_COOLDOWN="900"

# E2E check history for the status-card sparkline (ring buffer, survives
# panel restarts; default keeps a day of 30s-interval checks).
#NAIVEPANEL_E2E_HISTORY="/opt/etc/naive/proxy/e2e-history.jsonl"
#NAIVEPANEL_E2E_KEEP="2880"

# Uptime journal (up/down transitions of the naive process) for the
# "аптайм 24ч/7д" status row; 30 days retained.
#NAIVEPANEL_UPTIME_HISTORY="/opt/etc/naive/proxy/uptime-history.jsonl"

# Notifications (Telegram or webhook): switches, returns, watchdog restarts,
# chain exhausted. Delivery: through the active naive proxy first (Telegram
# is blocked without it), then direct; undelivered events are queued and
# sent when any path revives. TG_CHAT: your numeric id from @userinfobot
# (DMs; /start the bot first) or a -100... group id. Secrets ONLY here.
#NAIVEPANEL_TG_TOKEN=""
#NAIVEPANEL_TG_CHAT=""
#NAIVEPANEL_NOTIFY_URL=""

# XKeen: token for the router API (RCI). Read by the "clients" extension
# (install.sh --ext clients) — the "Устройства…" dialog on the overview. Only
# needed when the firmware demands a token and /opt/etc/xkeen/xkeen.json has
# none: the extension picks the token up from there. Create one in the Keenetic
# web UI (Management → Users and access → Access tokens). Secret — keep it
# here only.
#NAIVEPANEL_KEENETIC_TOKEN=""

# SSH: init script of the router's SSH server (dropbear from Entware). Read by
# the "ssh" extension (install.sh --ext ssh) — the "Роутер / SSH" card in
# "Система". Leave commented to autodetect: S51dropbear, S50dropbear, S51sshd,
# /etc/init.d/dropbear, /etc/init.d/ssh.
#NAIVEPANEL_SSH_INIT=""
EOF
    chmod 0600 "$PANEL_CONF"
    info "created $PANEL_CONF (settings template — uncomment what you need)"
else
    # апгрейд с версий до v0.18.0: conf создавался 0644, а внутри могут
    # быть токены уведомлений — закрываем group/other. chmod идемпотентен и
    # безусловен: stat-guard молча пропускал бы ужесточение на новых фидах
    # (busybox 1.38: stat-апплет не умеет -c)
    chmod 0600 "$PANEL_CONF" 2>/dev/null \
        && info "panel.conf: chmod 0600 (notification tokens are private)"
fi

# legacy: перенести NAIVEPANEL_BIND/HOSTS из rc.conf (v0.4.0 и раньше писали
# их туда, но init-скрипт этот файл никогда не читал — настройки не работали)
if [ -f "$RC_CONF" ] && grep -qE '^[[:space:]]*NAIVEPANEL_(BIND|HOSTS)=' "$RC_CONF"; then
    mig=0
    for k in NAIVEPANEL_BIND NAIVEPANEL_HOSTS; do
        v=$(sed -n "s/^[[:space:]]*$k=//p" "$RC_CONF" 2>/dev/null | head -n 1 | tr -d '"')
        if [ -n "$v" ] && ! grep -qE "^[[:space:]]*$k=" "$PANEL_CONF"; then
            conf_upsert "$k" "$v"
            mig=1
        fi
    done
    if [ "$mig" = 1 ]; then
        sed -i '/^[[:space:]]*NAIVEPANEL_BIND=/d;/^[[:space:]]*NAIVEPANEL_HOSTS=/d' "$RC_CONF"
        info "migrated NAIVEPANEL_BIND/HOSTS: rc.conf → $PANEL_CONF"
    fi
fi

# явные флаги — последний word: обновляют ключи даже в существующем файле
[ -n "$BIND" ]  && conf_upsert NAIVEPANEL_BIND "$BIND"
[ -n "$HOSTS" ] && conf_upsert NAIVEPANEL_HOSTS "$HOSTS"

if [ "$WITH_AUTH" = 1 ]; then
    # python getpass falls back to stdin when no tty is available — under a
    # pipe that would silently read script text as the password.
    if [ ! -t 0 ] && ! { [ -c /dev/tty ] && : 2>/dev/null </dev/tty; }; then
        die "--with-auth needs an interactive terminal for the password prompt"
    fi
    info "setting up panel password (stored in $PANEL_DIR/admin.pass)"
    if ! gen_admin_pass >"$PANEL_DIR/admin.pass"; then
        rm -f "$PANEL_DIR/admin.pass"
        die "password setup failed"
    fi
    chmod 0600 "$PANEL_DIR/admin.pass"
fi

restart_panel
# при апгрейде/миграции поднимаем и proxy, если активная конфигурация уже есть
[ -f "$NAIVEPROXY_DIR/config.json" ] && "$INIT_DIR/S99naiveproxy" start >/dev/null 2>&1 || true

smoke_check

info "done. Panel: http://$BIND_ADDR"
echo ""
echo "Reminders:"
echo "  - settings: /opt/etc/naive/panel/panel.conf (bind, hosts, paths) — survives upgrades"
echo "  - auth: add a password with --with-auth if the panel is reachable from LAN"
echo "  - LAN bind: set NAIVEPANEL_BIND=192.168.1.1:8089 and NAIVEPANEL_HOSTS in panel.conf"
echo "  - reverse proxy: add its hostname via --hosts (other Host headers get 403)"
echo "  - firewall: only expose the port to trusted devices"
