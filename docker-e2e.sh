#!/bin/sh
# docker-e2e.sh — прогон install.sh в Docker с НАСТОЯЩИМ Entware (opkg, python3,
# flask/bcrypt из тех же фидов, что на Keenetic). Запускать с хоста с Docker.
#
#   ./docker-e2e.sh                  # установка без пароля (--yes)
#   ./docker-e2e.sh --with-auth      # интерактивно: ответить y и ввести пароль
#
# Скачивание install.sh с raw.githubusercontent.com имитируется локальным
# HTTPS-сервером (test-CA + /etc/hosts внутри контейнера), поэтому тег можно
# не пушить — проверяется содержимое рабочей копии репозитория.
#
# Если Docker Hub недоступен (pull зависает), укажите локальный образ-базу
# с Debian внутри, например:
#   BASE_IMAGE=postgres:16 ./docker-e2e.sh

set -eu

REPO_DIR=$(cd "$(dirname "$0")" && pwd)
REF=v0.49.1
NEXT_REF=v0.49.2
BASE_IMAGE="${BASE_IMAGE:-debian:bookworm-slim}"
AUTH_FLAG=""
MODE_FLAGS="--yes"

# Контейнер наследует архитектуру хоста. Entware-фид выбираем под неё,
# иначе E2E не запустится на x86_64 CI-runner (Apple/ARM — aarch64).
case "$(uname -m)" in
    x86_64|amd64)  ENTWARE_ARCH=x64-k3.2 ;;
    arm64|aarch64) ENTWARE_ARCH=aarch64-k3.10 ;;
    *) echo "unsupported host arch: $(uname -m)" >&2; exit 2 ;;
esac

for a in "$@"; do
    case "$a" in
        --with-auth) AUTH_FLAG="--with-auth"; MODE_FLAGS="" ;;
        *) echo "unknown flag: $a" >&2; exit 2 ;;
    esac
done

if [ -n "$AUTH_FLAG" ] && { [ ! -t 0 ] || [ ! -t 1 ]; }; then
    echo "ERROR: --with-auth needs an interactive terminal (confirmation and password prompts)" >&2
    exit 1
fi
# -it only when the caller itself is on a terminal; automated runs are headless
RUN_FLAGS="--rm"
[ -t 0 ] && [ -t 1 ] && RUN_FLAGS="$RUN_FLAGS -it"

WORK=$(mktemp -d /tmp/naivepanel-e2e.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

# --- docroot: содержимое «raw.githubusercontent.com» из рабочей копии ------

WWW="$WORK/www/keenetic-tools/naivepanel/$REF"
mkdir -p "$WWW/templates" "$WWW/panel" "$WWW/ext"
cp "$REPO_DIR/install.sh" "$REPO_DIR/SHA256SUMS" "$REPO_DIR/SHA256SUMS.minisig" \
   "$REPO_DIR/naivepanel.py" \
   "$REPO_DIR/S99naivepanel" "$REPO_DIR/S99naiveproxy" "$WWW/"
cp "$REPO_DIR/templates/index.html" "$WWW/templates/"
cp "$REPO_DIR"/panel/*.py "$WWW/panel/"
mkdir -p "$WWW/panel/static"
cp "$REPO_DIR"/panel/static/app.js "$REPO_DIR"/panel/static/styles.css "$WWW/panel/static/"
cp "$REPO_DIR"/panel/static/ext_*.* "$WWW/panel/static/"
# Расширения — отдельные подписанные наборы: ext/<id>/SHA256SUMS (+ подпись
# ниже, тем же одноразовым ключом). Файлы расширений лежат в пакете, но ядро их
# не качает: только install.sh --ext.
cp "$REPO_DIR/ext/catalog.json" "$WWW/ext/catalog.json"
for ext_dir in "$REPO_DIR"/ext/*/; do
    [ -d "$ext_dir" ] || continue
    ext_id=$(basename "$ext_dir")
    mkdir -p "$WWW/ext/$ext_id"
    cp "$ext_dir"SHA256SUMS "$WWW/ext/$ext_id/"
done

# Оба served-релиза подписываются одноразовым ключом: рабочая копия уже может
# отличаться от последней опубликованной подписи. Файлы репозитория не меняем.
NEXT_WWW="$WORK/www/keenetic-tools/naivepanel/$NEXT_REF"
cp -R "$WWW" "$NEXT_WWW"
KEYGEN_OUT=$(python3 "$REPO_DIR/tools/release_sign.py" keygen --secret "$WORK/release.sec")
TEST_KEYID=$(printf '%s\n' "$KEYGEN_OUT" | sed -n 's/^keyid: //p')
TEST_PUB=$(printf '%s\n' "$KEYGEN_OUT" | sed -n 's/^pub:   //p')
python3 - "$WWW" "$NEXT_WWW" "$TEST_KEYID" "$TEST_PUB" <<'PY'
import hashlib
import re
import sys
from pathlib import Path

current, next_release = map(Path, sys.argv[1:3])
keyid, pub = sys.argv[3:]
for root in (current, next_release):
    installer = root / "install.sh"
    text = installer.read_text(encoding="utf-8")
    text = re.sub(r'^NP_SIGN_KEYID=.*$', f'NP_SIGN_KEYID="{keyid}"', text,
                  flags=re.M)
    text = re.sub(r'^NP_SIGN_PUBKEY=.*$', f'NP_SIGN_PUBKEY="{pub}"', text,
                  flags=re.M)
    if root == next_release:
        config = root / "panel/config.py"
        config.write_text(re.sub(r'^APP_VERSION = .*$', 'APP_VERSION = "0.49.2"',
                                 config.read_text(encoding="utf-8"), flags=re.M),
                          encoding="utf-8")
        text = text.replace("set -u\n", """set -u

if [ ! -f /tmp/naivepanel-e2e-update.failed ]; then
    : > /tmp/naivepanel-e2e-update.failed
    echo "E2E: intentional self-update failure (rc=3)" >&2
    exit 3
fi
""", 1)
    installer.write_text(text, encoding="utf-8")
    sums = root / "SHA256SUMS"
    lines = []
    for line in sums.read_text(encoding="utf-8").splitlines():
        name = line.split(maxsplit=1)[1]
        digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    # суммы расширений пересчитываются тем же способом; в следующем релизе
    # скрипт расширения чуть иной — по этой метке E2E проверит, что self-update
    # обновил расширение вместе с панелью. Метка дописывается один раз до цикла:
    # иначе на втором ext/*/SHA256SUMS она попала бы в файл повторно уже после
    # пересчёта сумм clients
    if root == next_release:
        js = root / "panel/static/ext_clients.js"
        js.write_text(js.read_text(encoding="utf-8") + "\n// e2e: next release\n",
                      encoding="utf-8")
    for ext_sums in sorted(root.glob("ext/*/SHA256SUMS")):
        lines = []
        for line in ext_sums.read_text(encoding="utf-8").splitlines():
            name = line.split(maxsplit=1)[1]
            digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}")
        ext_sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
for release in "$WWW" "$NEXT_WWW"; do
    python3 "$REPO_DIR/tools/release_sign.py" sign --secret "$WORK/release.sec" \
        --data "$release/SHA256SUMS" >/dev/null
    for ext_sums in "$release"/ext/*/SHA256SUMS; do
        [ -f "$ext_sums" ] || continue
        python3 "$REPO_DIR/tools/release_sign.py" sign --secret "$WORK/release.sec" \
            --data "$ext_sums" >/dev/null
    done
done

API="$WORK/www/api/repos/keenetic-tools/naivepanel"
mkdir -p "$API/releases"
cat > "$API/releases/latest" <<EOF
{"tag_name":"$NEXT_REF","body":"E2E signed update","html_url":"https://example.invalid/$NEXT_REF"}
EOF
cat > "$API/tags" <<EOF
[{"name":"$NEXT_REF"}]
EOF

# --- сертификаты -----------------------------------------------------------

CERTS="$WORK/certs"
mkdir -p "$CERTS"
openssl req -x509 -newkey rsa:2048 -keyout "$CERTS/ca-key.pem" -out "$CERTS/ca.crt" \
    -days 3 -nodes -subj "/CN=np-e2e-test-ca" \
    -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$CERTS/srv-key.pem" -out "$CERTS/srv.csr" \
    -nodes -subj "/CN=raw.githubusercontent.com" 2>/dev/null
printf "subjectAltName=DNS:raw.githubusercontent.com\n" > "$CERTS/srv-ext.cnf"
openssl x509 -req -in "$CERTS/srv.csr" -CA "$CERTS/ca.crt" -CAkey "$CERTS/ca-key.pem" \
    -CAcreateserial -out "$CERTS/srv.crt" -days 3 -extfile "$CERTS/srv-ext.cnf" 2>/dev/null

cat > "$WORK/server.py" <<'PY'
import http.server, os, socket, ssl
os.chdir("/www")

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        # имитация обрыва соединения: установщик должен отличить его от 404
        if "/ext/neterr/" in self.path:
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        super().do_GET()

    # журнал запросов: по нему проверяем, что режим «только расширения» не
    # запросил ни одного файла ядра
    def log_request(self, code='-', size='-'):
        with open("/tmp/raw-requests.log", "a", encoding="utf-8") as fh:
            fh.write(f"{code} {self.path}\n")

    def log_message(self, *args):
        pass

httpd = http.server.HTTPServer(("127.0.0.1", 443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/srv.crt", "/certs/srv-key.pem")
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY

cat > "$WORK/Dockerfile" <<'DOCKER'
ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl wget xz-utils python3 openssl musl \
# musl: openwrt-x86_64 сборка naive динамическая (ld-musl-x86_64.so.1);
#       aarch64-ассеты -static, а x86_64 static не выпускается
 && rm -rf /var/lib/apt/lists/*
COPY certs/ca.crt /usr/local/share/ca-certificates/np-e2e-ca.crt
RUN update-ca-certificates
DOCKER

echo "==> building image (base: $BASE_IMAGE)"
docker build --build-arg BASE_IMAGE="$BASE_IMAGE" -t naivepanel-e2e "$WORK" >/dev/null

if [ -n "$AUTH_FLAG" ]; then PW_EXPECT=401; else PW_EXPECT=409; fi

cat > "$WORK/entrypoint.sh" <<EOF
set -e
python3 /srv/server.py &
sleep 1
echo "==> fake raw.githubusercontent.com: OK"
mkdir -p /opt
curl -fsSL https://bin.entware.net/$ENTWARE_ARCH/installer/alternative.sh | sh
/opt/bin/opkg update
# libgcc: openwrt-x86_64 сборка naive динамическая (musl + libgcc_s.so.1);
# на реальном роутере её даёт Entware-рантайм, в чистом Debian её нет.
# musl ищет библиотеки по /etc/ld-musl-<arch>.path (дефолт /lib:/usr/lib),
# а opkg кладёт всё в /opt/lib — учим интерпретатор этому пути.
/opt/bin/opkg install libgcc
echo /opt/lib >> /etc/ld-musl-$(uname -m).path
export PATH=/opt/bin:/opt/sbin:\$PATH
export NAIVEPANEL_UPDATE_API=https://raw.githubusercontent.com/api
export NAIVEPANEL_UPDATE_RAW=https://raw.githubusercontent.com
echo "==> install: curl -fsSL .../install.sh | sh -s -- $AUTH_FLAG \$EXTRA"
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh | sh -s -- $AUTH_FLAG \$EXTRA
echo "==> post-install state"
/opt/etc/init.d/S99naivepanel status || true
echo "smoke http_code=\$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8089/api/status)"
ls -l /opt/etc/rc.d/
test -f /opt/etc/naive/panel/panel.conf && echo "panel.conf: present"
grep -c '^#' /opt/etc/naive/panel/panel.conf >/dev/null && echo "panel.conf: template comments intact"
# Автообновление по умолчанию включено, а в E2E фейковый GitHub API отдаёт
# v0.49.2: без отключения фоновый цикл мог бы сам запустить self-update.
# Пишем ключ в panel.conf (не env — иначе он попадёт в env-источники
# /api/system-settings) и перезапускаем панель до 60-секундной задержки цикла.
printf '\nNAIVEPANEL_AUTOUPDATE="0"\n' >> /opt/etc/naive/panel/panel.conf
/opt/etc/init.d/S99naivepanel restart >/dev/null 2>&1
for i in \$(seq 1 30); do
  curl -s -o /dev/null http://127.0.0.1:8089/api/status && break
  sleep 1
done

echo "==> API checks (CSRF + write-only password)"
H='-H X-Requested-With:naivepanel'
code=\$(curl -s -o /tmp/create.json -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -d '{"name":"home","listen":"127.0.0.1:1080","upstream":"proxy.example.com","username":"user","password":"p@ss:word"}' \
  http://127.0.0.1:8089/api/configs)
echo "create=\$code (expect 201)"
if curl -s http://127.0.0.1:8089/api/configs/home | grep -q '"password"'; then
  echo "FAIL: password key leaked via GET"; exit 1
fi
# сам секрет не встречается нигде в теле: ни raw, ни percent-encoded
if curl -s http://127.0.0.1:8089/api/configs/home | grep -q 'p@ss:word\|p%40ss%3Aword'; then
  echo "FAIL: upstream password value leaked via GET"; exit 1
fi
# SEC-02: quic full-URI тоже write-only + одиночный GET no-store
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -d '{"name":"qc","listen":"127.0.0.1:1081","upstream":"quic://u:quics3cret@proxy.example.com:443","username":"","password":""}' \
  http://127.0.0.1:8089/api/configs)
echo "create quic=\$code (expect 201)"
[ "\$code" = "201" ] || { echo "FAIL: quic preset not created"; exit 1; }
if curl -s http://127.0.0.1:8089/api/configs/qc | grep -q 'quics3cret'; then
  echo "FAIL: quic password leaked via GET"; exit 1
fi
curl -s -D - -o /dev/null http://127.0.0.1:8089/api/configs/home | tr -d '\r' \
  | grep -qi '^Cache-Control: no-store' \
  || { echo "FAIL: single GET missing no-store"; exit 1; }
echo "get raw: \$(curl -s http://127.0.0.1:8089/api/configs/home)"
echo "csrf_no_header=\$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8089/api/service/stop) (expect 403)"
echo "csrf_with_header=\$(curl -s \$H -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8089/api/service/stop) (expect 200)"
echo "password_no_auth=\$(curl -s -o /dev/null -w '%{http_code}' \$H \\
  -H 'Content-Type: application/json' -X POST \\
  -d '{"current":"x","new":"12345678"}' \\
  http://127.0.0.1:8089/api/password) (expect $PW_EXPECT)"

echo "==> API hardening checks (list no-store + masking, scheme allowlist, server)"
# список не должен светить пароль upstream и обязан быть no-store
list_hdr=\$(curl -s -D - -o /tmp/list.json http://127.0.0.1:8089/api/configs)
echo "\$list_hdr" | grep -qi '^Cache-Control: no-store' \
  && echo "list no-store: OK" \
  || { echo "FAIL: list missing no-store"; echo "\$list_hdr"; exit 1; }
if grep -q 'p%40ss%3Aword\|p@ss:word' /tmp/list.json; then
  echo "FAIL: list leaks upstream password"; cat /tmp/list.json; exit 1
fi
echo "list: \$(cat /tmp/list.json)"
# схема proxy вне allowlist (https/http/quic) отклоняется на create
bad=\$(curl -s -o /tmp/bad.json -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -d '{"name":"bad","listen":"127.0.0.1:1080","upstream":"file://x@y"}' \
  http://127.0.0.1:8089/api/configs)
echo "scheme reject=\$bad (expect 400)"
[ "\$bad" = "400" ] || { echo "FAIL: file:// scheme accepted"; cat /tmp/bad.json; exit 1; }
# имя копии в теле duplicate («переименование» через копию): пароль перенесён,
# занятое имя не затирается
code=\$(curl -s -o /tmp/dup.json -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -d '{"name":"home-renamed"}' http://127.0.0.1:8089/api/configs/home/duplicate)
[ "\$code" = "201" ] && grep -q 'home-renamed' /tmp/dup.json \
  || { echo "FAIL: duplicate with custom name answered \$code"; cat /tmp/dup.json; exit 1; }
grep -q 'p%40ss%3Aword' /opt/etc/naive/proxy/conf.d/home-renamed.json \
  || { echo "FAIL: copy lost the password"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -d '{"name":"home-renamed"}' http://127.0.0.1:8089/api/configs/home/duplicate)
[ "\$code" = "409" ] || { echo "FAIL: duplicate onto existing name answered \$code (expect 409)"; exit 1; }
# пустой listen → socks://127.0.0.1:1080
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -d '{"name":"dflt","upstream":"proxy.example.com","username":"user","password":"p@ss:word"}' \
  http://127.0.0.1:8089/api/configs)
[ "\$code" = "201" ] && grep -q '"listen": "socks://127.0.0.1:1080"' /opt/etc/naive/proxy/conf.d/dflt.json \
  || { echo "FAIL: empty listen not defaulted (code=\$code)"; exit 1; }
echo "duplicate with custom name + default listen: OK"

echo "==> global listeners API"
curl -fsS http://127.0.0.1:8089/api/listeners > /tmp/np-listeners.json \
  || { echo "FAIL: GET /api/listeners"; exit 1; }
grep -q '"listen"' /tmp/np-listeners.json \
  || { echo "FAIL: /api/listeners shape"; cat /tmp/np-listeners.json; exit 1; }
code=\$(curl -s -o /tmp/np-listeners.json -w '%{http_code}' \$H \
  -H 'Content-Type: application/json' -X PUT http://127.0.0.1:8089/api/listeners \
  -d '{"rows":[{"scheme":"socks","address":"127.0.0.1","port":1081}]}')
[ "\$code" = "200" ] || { echo "FAIL: PUT listeners code=\$code"; cat /tmp/np-listeners.json; exit 1; }
grep -q 'socks://127.0.0.1:1081' /tmp/np-listeners.json \
  || { echo "FAIL: listener not applied"; cat /tmp/np-listeners.json; exit 1; }
grep -q '"listen": "socks://127.0.0.1:1081"' /opt/etc/naive/proxy/conf.d/home.json \
  || { echo "FAIL: preset listen not synced"; exit 1; }
# вернуть 1080, чтобы последующие сценарии не зависели от 1081
curl -fsS \$H -H 'Content-Type: application/json' -X PUT http://127.0.0.1:8089/api/listeners \
  -d '{"rows":[{"scheme":"socks","address":"127.0.0.1","port":1080}]}' >/dev/null
echo "global listeners: OK"
# сервер: waitress, если установился, иначе Werkzeug — оба допустимы
echo "server: \$(curl -sI http://127.0.0.1:8089/api/status | tr -d '\r' | sed -n 's/^[Ss]erver: //p')"

echo "==> extensions: the core ships without them; the release catalog lists them"
# Ядро ставится без расширений: файлов нет, в реестре пусто. Блок «Расширения»
# в шаблоне скрыт — список рисует app.js по /api/extensions (в браузере).
[ ! -e /opt/etc/naive/panel/panel/ext_clients.py ] \
  || { echo "FAIL: extension files were installed with the core"; exit 1; }
[ ! -e /opt/etc/naive/panel/panel/ext_ssh.py ] \
  || { echo "FAIL: the ssh extension was installed with the core"; exit 1; }
[ -f /opt/etc/naive/panel/ext-catalog.json ] \
  || { echo "FAIL: ext-catalog.json is not installed with the core"; exit 1; }
# отдельный раздел «Расширения» в шаблоне (шестой пункт + секция), старых
# слотов overview/system из api 1 больше нет
curl -s http://127.0.0.1:8089/ > /tmp/page-ext.html
grep -q 'data-view="extensions"' /tmp/page-ext.html \
  || { echo "FAIL: extensions nav item is missing"; exit 1; }
grep -q 'id="sec-extensions"' /tmp/page-ext.html \
  || { echo "FAIL: extensions section is missing"; exit 1; }
grep -q 'id="navFlagExtensions"' /tmp/page-ext.html \
  || { echo "FAIL: extensions nav flag is missing"; exit 1; }
if grep -q 'data-ext-slot="overview"' /tmp/page-ext.html \
   || grep -q 'data-ext-slot="system"' /tmp/page-ext.html; then
  echo "FAIL: old overview/system extension slots are still in the template"; exit 1
fi
ext_wait() {  # \$1=ожидалось «id:state,…» из installed (пусто — расширений нет), \$2=текст отказа
  ext_w=0
  for i in \$(seq 1 30); do
    if curl -fsS --connect-timeout 2 --max-time 3 http://127.0.0.1:8089/api/extensions \
        >/tmp/ext-list.json 2>/dev/null \
       && [ "\$(python3 -c 'import json; d = json.load(open("/tmp/ext-list.json", encoding="utf-8")); print(",".join(e["id"] + ":" + e["state"] for e in d["installed"]))')" = "\$1" ]; then
      ext_w=1
      break
    fi
    sleep 1
  done
  [ "\$ext_w" = "1" ] || { echo "FAIL: \$2"; cat /tmp/ext-list.json 2>/dev/null; echo; tail -n 40 /opt/var/log/naivepanel.log; exit 1; }
}
wait_log() {  # \$1=regex, \$2=текст отказа — дождаться строки в журнале установщика
  log_w=0
  for i in \$(seq 1 30); do
    if grep -q "\$1" /opt/var/log/naivepanel-update.log 2>/dev/null; then
      log_w=1
      break
    fi
    sleep 1
  done
  [ "\$log_w" = "1" ] || { echo "FAIL: \$2"; tail -n 40 /opt/var/log/naivepanel-update.log; exit 1; }
}
ext_wait "" "extensions are listed before any install"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
assert d["installed"] == [] and d["operation"] is None, d
assert d["catalog_error"] is None, d
# каталог этого релиза: оба расширения — с версией, названием и описанием
assert [e["id"] for e in d["available"]] == ["clients", "ssh"], d
assert [e["version"] for e in d["available"]] == ["1.2.0", "1.1.0"], d
assert all(e["title"] and e["summary"] for e in d["available"]), d
assert d["updates"] == [], d
PY
echo "extensions before install: \$(cat /tmp/ext-list.json)"
curl -s http://127.0.0.1:8089/ | grep -q '<div id="extBlock" hidden>' \
  || { echo "FAIL: «Расширения» block is not hidden by the template"; exit 1; }
# несуществующее расширение — отказ до подмены каких-либо файлов
if curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
     | sh -s -- --yes --skip-naive --ext nosuch >/tmp/ext-missing.log 2>&1; then
  echo "FAIL: unknown extension accepted"; cat /tmp/ext-missing.log; exit 1
fi
grep -q "extension 'nosuch' not found" /tmp/ext-missing.log \
  && echo "unknown extension refused: OK" \
  || { echo "FAIL: unexpected failure for unknown extension"; cat /tmp/ext-missing.log; exit 1; }
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
  | sh -s -- --yes --skip-naive --ext clients >/tmp/ext-install.log 2>&1 \
  || { echo "FAIL: install.sh --ext clients"; cat /tmp/ext-install.log; exit 1; }
grep -q '^==> ext clients: signature verified' /tmp/ext-install.log \
  && grep -q '^==> ext clients: installed' /tmp/ext-install.log \
  || { echo "FAIL: no extension lines in the installer log"; cat /tmp/ext-install.log; exit 1; }
for f in panel/ext_clients.py panel/static/ext_clients.js panel/static/ext_clients.css; do
  [ -f "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f not installed"; exit 1; }
done
ext_wait "clients:ok" "panel did not come back after --ext"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
inst = d["installed"][0]
assert {k: inst[k] for k in ("id", "title", "version", "state", "error")} == {
    "id": "clients", "title": "Устройства и XKeen", "version": "1.2.0",
    "state": "ok", "error": None}, d
assert inst["summary"] == ("Кто из устройств роутера ходит через XKeen: "
                           "переключатель политики доступа Keenetic."), d
assert inst["requires"] == "Keenetic с установленным XKeen", d
assert [e["id"] for e in d["available"]] == ["ssh"], d    # поставленное больше не предлагается
assert d["updates"] == [], d                              # версия совпала с каталогом
PY
echo "extensions after --ext clients: \$(cat /tmp/ext-list.json)"
page=\$(curl -s http://127.0.0.1:8089/)
echo "\$page" | grep -q 'src="/static/ext_clients.js?v=' \
  || { echo "FAIL: page does not load the extension script"; exit 1; }
echo "\$page" | grep -q 'href="/static/ext_clients.css?v=' \
  || { echo "FAIL: page does not load the extension styles"; exit 1; }
# XKeen в контейнере нет — расширение честно говорит, что переключать нечего
curl -s http://127.0.0.1:8089/api/ext/clients > /tmp/ext-clients.json
python3 -c 'import json; d = json.load(open("/tmp/ext-clients.json")); assert d == {"available": False, "state": "off", "error": None, "policy": None, "core": {"running": False}, "counts": {"total": 0, "online": 0, "in_xkeen": 0}, "devices": []}, d'
# роуты расширения — под теми же CSRF, что и ядро
code=\$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: application/json' \
  -d '{"enabled": true}' http://127.0.0.1:8089/api/ext/clients/aa:bb:cc:dd:ee:ff)
[ "\$code" = "403" ] || { echo "FAIL: extension route answered \$code without CSRF (expect 403)"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -X PUT -H 'Content-Type: application/json' \
  -d '{"enabled": true}' http://127.0.0.1:8089/api/ext/clients/aa:bb:cc:dd:ee:ff)
[ "\$code" = "409" ] || { echo "FAIL: extension route answered \$code (expect 409: xkeen not installed)"; exit 1; }
echo "extensions installed from a signed set, wired into the page: OK"

echo "==> extensions: --remove-ext clients"
# один id в --ext и --remove-ext — противоречивая команда: отказ до подмены файлов
if curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
     | sh -s -- --yes --skip-naive --ext clients --remove-ext clients >/tmp/ext-both.log 2>&1; then
  echo "FAIL: the same id accepted in --ext and --remove-ext"; cat /tmp/ext-both.log; exit 1
fi
grep -q "is in both --ext and --remove-ext" /tmp/ext-both.log \
  && echo "contradictory --ext/--remove-ext refused: OK" \
  || { echo "FAIL: unexpected failure for contradictory flags"; cat /tmp/ext-both.log; exit 1; }
[ -f /opt/etc/naive/panel/panel/ext_clients.py ] \
  || { echo "FAIL: the refused command removed the installed extension"; exit 1; }
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
  | sh -s -- --yes --skip-naive --remove-ext clients >/tmp/ext-remove.log 2>&1 \
  || { echo "FAIL: install.sh --remove-ext clients"; cat /tmp/ext-remove.log; exit 1; }
grep -q '^==> ext clients: removed' /tmp/ext-remove.log \
  || { echo "FAIL: no removal line in the installer log"; cat /tmp/ext-remove.log; exit 1; }
for f in panel/ext_clients.py panel/static/ext_clients.js panel/static/ext_clients.css; do
  [ ! -e "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f survived --remove-ext"; exit 1; }
done
[ -f /opt/etc/naive/panel/panel/extensions.py ] \
  || { echo "FAIL: a core file is lost after --remove-ext"; exit 1; }
ext_wait "" "panel did not come back without the extension"
curl -s http://127.0.0.1:8089/ | grep -q '<div id="extBlock" hidden>' \
  || { echo "FAIL: «Расширения» block is shown with no extensions left"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H http://127.0.0.1:8089/api/ext/clients)
[ "\$code" = "404" ] || { echo "FAIL: removed extension still answers (HTTP \$code, expect 404)"; exit 1; }
echo "extension removed, core intact, its routes gone: OK"
# и обратно: дальнейшие сценарии (апгрейд, self-update) ждут расширение установленным
t0=\$(date +%s)
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
  | sh -s -- --yes --skip-naive --ext clients >/tmp/ext-reinstall.log 2>&1 \
  || { echo "FAIL: install.sh --ext clients (reinstall)"; cat /tmp/ext-reinstall.log; exit 1; }
ext_wait "clients:ok" "extension did not come back after the reinstall"
# время полного установщика ради одного расширения — для сравнения с --ext-only
echo "extension reinstalled: OK (full installer for one extension, console: \$(( \$(date +%s) - t0 )) s)"

echo "==> extensions: a network error is not a missing extension"
# Сервер обрывает соединение на пути расширения neterr: это не 404. Установщик
# обязан отказаться до подмены файлов и назвать настоящую причину — иначе
# self-update обновил бы ядро, оставил бы расширение старым, а в логе было бы
# «расширения нет в релизе».
if curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
     | sh -s -- --yes --skip-naive --from-update --ext neterr >/tmp/ext-neterr.log 2>&1; then
  echo "FAIL: a network error while fetching an extension set was accepted"; cat /tmp/ext-neterr.log; exit 1
fi
if grep -q "cannot download ext/neterr/SHA256SUMS" /tmp/ext-neterr.log \
   && ! grep -q "not found in" /tmp/ext-neterr.log; then
  echo "network error is not mistaken for a missing extension: OK"
else
  echo "FAIL: unexpected outcome for a network error"; cat /tmp/ext-neterr.log; exit 1
fi
grep "cannot download ext/neterr/SHA256SUMS" /tmp/ext-neterr.log | head -n 1
[ -f /opt/etc/naive/panel/panel/ext_clients.py ] \
  || { echo "FAIL: the refused command touched the installed extension"; exit 1; }
ext_wait "clients:ok" "panel did not answer after the refused installer run"
echo "installed files untouched after the network error: OK"

echo "==> extensions: install and remove from the panel UI"
# То же, что кнопка «Установить» в разделе «Расширения»: панель скачивает
# установщик своего тега и запускает его с --ext (значения — через окружение:
# busybox Keenetic не передаёт позиционные аргументы после sh -c). Установщик
# перезапускает панель; операцию закрывает уже перезапущенный процесс — по
# файлам на диске.
code=\$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8089/api/extensions/ssh/install)
[ "\$code" = "403" ] || { echo "FAIL: UI install answered \$code without CSRF (expect 403)"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/extensions/nosuch/install)
[ "\$code" = "404" ] || { echo "FAIL: an extension outside the catalog answered \$code (expect 404)"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/extensions/clients/install)
[ "\$code" = "409" ] || { echo "FAIL: an installed extension answered \$code (expect 409)"; exit 1; }
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/extensions/ssh/install)
[ "\$code" = "202" ] || { echo "FAIL: UI install answered \$code (expect 202): \$(cat /tmp/ext-ui.json)"; exit 1; }
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-ui.json", encoding="utf-8"))
assert d["started"] is True and (d["op"], d["id"], d["ids"]) == ("install", "ssh", ["ssh"]), d
assert d["target"] == "$REF" and d["pid"] > 0, d
PY
ext_wait "clients:ok,ssh:ok" "panel did not come back after the UI install"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
by_id = {e["id"]: e for e in d["installed"]}
assert {k: by_id["ssh"][k] for k in ("id", "title", "version", "state", "error")} == {
    "id": "ssh", "title": "SSH роутера", "version": "1.1.0", "state": "ok", "error": None}, d
assert by_id["ssh"]["summary"] == "Состояние SSH-сервера роутера и его перезапуск.", d
assert by_id["ssh"]["requires"] == "", d
# операцию закрыл уже перезапущенный процесс панели — по файлам на диске
assert d["operation"]["phase"] == "done", d
assert (d["operation"]["op"], d["operation"]["id"]) == ("install", "ssh"), d
assert d["available"] == [], d
assert d["updates"] == [], d
events = [json.loads(l) for l in open("/opt/etc/naive/panel/audit.jsonl", encoding="utf-8") if l.strip()]
assert [e for e in events if e["event"] == "extension.install" and e["id"] == "ssh"], events[-5:]
PY
for f in panel/ext_ssh.py panel/static/ext_ssh.js panel/static/ext_ssh.css; do
  [ -f "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f not installed from the UI"; exit 1; }
done
grep -q "== ext install ssh @ $REF, spawn" /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: no UI-install line in the installer log"; exit 1; }
# панель поднимается раньше, чем установщик допишет exit-код (smoke/reminders):
# строки журнала ждём циклом, а не одним grep сразу после ext_wait
wait_log '^==> ext ssh: signature verified' "UI-install: no signature line in installer log"
wait_log '^==> ext ssh: installed' "UI-install: no installed line in installer log"
wait_log 'installer exit code: 0' "UI-install: installer exit code not logged"
echo "extension installed from the UI: \$(cat /tmp/ext-list.json)"
# SSH-сервера в контейнере нет: расширение честно говорит, что init-скрипта нет
curl -s http://127.0.0.1:8089/api/ext/ssh > /tmp/ext-ssh.json
python3 -c 'import json; d = json.load(open("/tmp/ext-ssh.json")); assert d == {"available": False, "init_script": None}, d'
code=\$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8089/api/ext/ssh/restart)
[ "\$code" = "403" ] || { echo "FAIL: ssh restart answered \$code without CSRF (expect 403)"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/ext/ssh/restart)
[ "\$code" = "503" ] || { echo "FAIL: ssh restart answered \$code (expect 503: no init script)"; exit 1; }
page=\$(curl -s http://127.0.0.1:8089/)
echo "\$page" | grep -q 'src="/static/ext_ssh.js?v=' \
  || { echo "FAIL: page does not load the ssh extension script"; exit 1; }
echo "\$page" | grep -q 'href="/static/ext_ssh.css?v=' \
  || { echo "FAIL: page does not load the ssh extension styles"; exit 1; }
# явный путь из panel.conf (ключ читает расширение): стаб вместо init-скрипта
printf '#!/bin/sh\necho "\$1" >> /tmp/ssh-init-calls\n' > /tmp/ssh-init-stub
chmod 755 /tmp/ssh-init-stub
printf '\nNAIVEPANEL_SSH_INIT="/tmp/ssh-init-stub"\n' >> /opt/etc/naive/panel/panel.conf
/opt/etc/init.d/S99naivepanel restart >/tmp/ext-ssh-restart.log 2>&1
ext_wait "clients:ok,ssh:ok" "panel did not come back after its restart"
curl -s http://127.0.0.1:8089/api/ext/ssh > /tmp/ext-ssh.json
python3 -c 'import json; d = json.load(open("/tmp/ext-ssh.json")); assert d == {"available": True, "init_script": "/tmp/ssh-init-stub"}, d'
code=\$(curl -s -o /tmp/ext-ssh.json -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/ext/ssh/restart)
[ "\$code" = "200" ] || { echo "FAIL: ssh restart answered \$code (expect 200)"; cat /tmp/ext-ssh.json; exit 1; }
python3 -c 'import json; d = json.load(open("/tmp/ext-ssh.json")); assert d == {"rc": 0, "stdout": "", "stderr": "", "init_script": "/tmp/ssh-init-stub"}, d'
[ "\$(cat /tmp/ssh-init-calls)" = "restart" ] \
  || { echo "FAIL: init script got: \$(cat /tmp/ssh-init-calls)"; exit 1; }
echo "ssh extension answers and restarts the configured init script: OK"
# удаление — тоже из UI: та же цепочка с --remove-ext
code=\$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8089/api/extensions/ssh/remove)
[ "\$code" = "403" ] || { echo "FAIL: UI removal answered \$code without CSRF (expect 403)"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/extensions/nosuch/remove)
[ "\$code" = "404" ] || { echo "FAIL: a missing extension answered \$code (expect 404)"; exit 1; }
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/extensions/ssh/remove)
[ "\$code" = "202" ] || { echo "FAIL: UI removal answered \$code (expect 202): \$(cat /tmp/ext-ui.json)"; exit 1; }
ext_wait "clients:ok" "panel did not come back after the UI removal"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
assert [e["id"] for e in d["installed"]] == ["clients"], d
assert [e["id"] for e in d["available"]] == ["ssh"], d
assert d["updates"] == [], d
assert d["operation"]["phase"] == "done", d
assert (d["operation"]["op"], d["operation"]["id"]) == ("remove", "ssh"), d
events = [json.loads(l) for l in open("/opt/etc/naive/panel/audit.jsonl", encoding="utf-8") if l.strip()]
assert [e for e in events if e["event"] == "extension.remove" and e["id"] == "ssh"], events[-5:]
PY
for f in panel/ext_ssh.py panel/static/ext_ssh.js panel/static/ext_ssh.css; do
  [ ! -e "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f survived the UI removal"; exit 1; }
done
grep -q '^==> ext ssh: removed' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: no removal line in the installer log"; tail -n 30 /opt/var/log/naivepanel-update.log; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H http://127.0.0.1:8089/api/ext/ssh)
[ "\$code" = "404" ] || { echo "FAIL: removed extension still answers (HTTP \$code, expect 404)"; exit 1; }
if curl -s http://127.0.0.1:8089/ | grep -q 'ext_ssh'; then
  echo "FAIL: page still loads the extension removed from the UI"; exit 1
fi
# ключ расширения больше никем не читается — убираем за собой
sed -i '/^NAIVEPANEL_SSH_INIT=/d' /opt/etc/naive/panel/panel.conf
echo "extensions: install and remove from the UI: OK"

echo "==> extensions: mixed apply (enable ssh, disable clients)"
# Один POST /api/extensions/apply с двумя списками: один установщик и один
# рестарт панели. Гейты проверяются до запуска: id в обоих списках — 400.
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"install":["ssh","clients"],"remove":["clients"]}' \$H -X POST http://127.0.0.1:8089/api/extensions/apply)
[ "\$code" = "400" ] && grep -q "is in both install and remove" /tmp/ext-ui.json \
  || { echo "FAIL: conflicting apply answered \$code: \$(cat /tmp/ext-ui.json)"; exit 1; }
code=\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  -d '{"install":["ssh"],"remove":["clients"]}' http://127.0.0.1:8089/api/extensions/apply)
[ "\$code" = "403" ] || { echo "FAIL: apply answered \$code without CSRF (expect 403)"; exit 1; }
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"install":["ssh"],"remove":["clients"]}' \$H -X POST http://127.0.0.1:8089/api/extensions/apply)
[ "\$code" = "202" ] || { echo "FAIL: mixed apply answered \$code (expect 202): \$(cat /tmp/ext-ui.json)"; exit 1; }
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-ui.json", encoding="utf-8"))
assert d["started"] is True and d["op"] == "apply", d
assert (d["install"], d["remove"], d["id"], d["ids"]) == (
    ["ssh"], ["clients"], "ssh,clients", ["ssh", "clients"]), d
PY
ext_wait "ssh:ok" "panel did not come back after the mixed apply"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
assert [e["id"] for e in d["installed"]] == ["ssh"], d
assert [e["id"] for e in d["available"]] == ["clients"], d
op = d["operation"]
assert op["phase"] == "done", d
assert (op["op"], op["install"], op["remove"], op["ids"]) == (
    "apply", ["ssh"], ["clients"], ["ssh", "clients"]), op
events = [json.loads(l) for l in open("/opt/etc/naive/panel/audit.jsonl", encoding="utf-8") if l.strip()]
assert [e for e in events if e["event"] == "extension.apply"
        and e["install"] == ["ssh"] and e["remove"] == ["clients"]], events[-5:]
PY
for f in panel/ext_ssh.py panel/static/ext_ssh.js panel/static/ext_ssh.css; do
  [ -f "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f not installed by mixed apply"; exit 1; }
done
for f in panel/ext_clients.py panel/static/ext_clients.js panel/static/ext_clients.css; do
  [ ! -e "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f survived mixed apply"; exit 1; }
done
grep -q '^==> ext ssh: installed' /opt/var/log/naivepanel-update.log \
  && grep -q '^==> ext clients: removed' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: mixed apply did not install ssh and remove clients"; tail -n 30 /opt/var/log/naivepanel-update.log; exit 1; }
[ "\$(grep -cF '== ext apply enable [ssh] remove [clients] @ ' /opt/var/log/naivepanel-update.log)" = "1" ] \
  || { echo "FAIL: mixed apply is not a single installer run"; exit 1; }
wait_log 'installer exit code: 0' "mixed apply: installer exit code not logged"
echo "mixed apply (enable ssh, disable clients): one installer run, both changed: OK"

echo "==> extensions: batch operations and --ext-only"
# Установка из UI больше не переписывает ядро: панель запускает установщик своего
# тега с --ext-only — скачиваются только подписанные наборы расширений, а гейт
# зависимостей и рестарт панели остаются. Режим проверяем из консоли (отказы и
# честный прогон по журналу запросов фейкового raw-сервера) и пакетными
# операциями из UI: один POST со списком id — один установщик, одно закрытие.
U=https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh
refuse() {  # \$1=ожидаемая строка \$2=журнал — команда обязана была отказать
  grep -q "\$1" "\$2" && echo "refused as expected: \$1" \
    || { echo "FAIL: unexpected outcome (expected: \$1)"; cat "\$2"; exit 1; }
}
core_before=\$(/usr/bin/stat -c %Y /opt/etc/naive/panel/panel/app.py)
init_before=\$(/usr/bin/stat -c %Y /opt/etc/init.d/S99naivepanel)
if curl -fsSL "\$U" | sh -s -- --yes --ext-only >/tmp/ext-only-empty.log 2>&1; then
  echo "FAIL: --ext-only without --ext/--remove-ext accepted"; cat /tmp/ext-only-empty.log; exit 1
fi
refuse "ext-only needs --ext LIST or --remove-ext LIST" /tmp/ext-only-empty.log
if curl -fsSL "\$U" | sh -s -- --yes --ext-only --ext ssh --bind 127.0.0.1:8089 >/tmp/ext-only-bind.log 2>&1; then
  echo "FAIL: --ext-only with --bind accepted"; cat /tmp/ext-only-bind.log; exit 1
fi
refuse "ext-only touches extensions only" /tmp/ext-only-bind.log
if curl -fsSL "\$U" | sh -s -- --yes --ext-only --ext ssh --ref "$NEXT_REF" >/tmp/ext-only-ref.log 2>&1; then
  echo "FAIL: --ext-only with a ref of another release accepted"; cat /tmp/ext-only-ref.log; exit 1
fi
refuse "the installed panel is v0.49.1, but the extensions would come from $NEXT_REF" /tmp/ext-only-ref.log
[ -f /opt/etc/naive/panel/panel/ext_ssh.py ] && [ ! -e /opt/etc/naive/panel/panel/ext_clients.py ] \
  || { echo "FAIL: a refused --ext-only run touched extension files"; exit 1; }
echo "ext-only refusals (no list, clashing flag, foreign ref): OK"

# честный прогон из консоли: одно расширение (clients; ssh уже стоит после
# mixed apply), ядро не запрашивается и не переписывается
req0=\$(wc -l </tmp/raw-requests.log 2>/dev/null || echo 0)
t0=\$(date +%s)
curl -fsSL "\$U" | sh -s -- --yes --ext-only --ext clients >/tmp/ext-only.log 2>&1 \
  || { echo "FAIL: install.sh --ext-only --ext clients"; cat /tmp/ext-only.log; exit 1; }
echo "ext-only for one extension (console): \$(( \$(date +%s) - t0 )) s"
grep -q '^==> ext clients: signature verified' /tmp/ext-only.log \
  && grep -q '^==> ext clients: installed' /tmp/ext-only.log \
  && grep -q '^==> done. Extensions only' /tmp/ext-only.log \
  || { echo "FAIL: no ext-only lines in the installer log"; cat /tmp/ext-only.log; exit 1; }
if grep -q 'downloading @' /tmp/ext-only.log; then
  echo "FAIL: --ext-only downloaded the core"; cat /tmp/ext-only.log; exit 1
fi
ext_wait "clients:ok,ssh:ok" "panel did not come back after --ext-only --ext clients"
tail -n +\$((req0 + 1)) /tmp/raw-requests.log | grep ' /keenetic-tools/naivepanel/' | sort >/tmp/ext-only-got
{
  for f in install.sh ext/clients/SHA256SUMS ext/clients/SHA256SUMS.minisig \
           panel/ext_clients.py panel/static/ext_clients.js panel/static/ext_clients.css; do
    echo "200 /keenetic-tools/naivepanel/$REF/\$f"
  done
} | sort >/tmp/ext-only-want
cmp -s /tmp/ext-only-got /tmp/ext-only-want \
  || { echo "FAIL: --ext-only requested something beyond the installer and the extension set:"; \
       cat /tmp/ext-only-got; exit 1; }
echo "ext-only requested (fake raw server log):"
cat /tmp/ext-only-got
[ "\$(/usr/bin/stat -c %Y /opt/etc/naive/panel/panel/app.py)" = "\$core_before" ] \
  && [ "\$(/usr/bin/stat -c %Y /opt/etc/init.d/S99naivepanel)" = "\$init_before" ] \
  && echo "core file and init script were not rewritten by --ext-only: OK" \
  || { echo "FAIL: --ext-only rewrote the core or the init script"; exit 1; }

# пакет из UI — удаление: один POST со списком id на оба расширения
code=\$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  -d '{"ids":["clients","ssh"]}' http://127.0.0.1:8089/api/extensions/remove)
[ "\$code" = "403" ] || { echo "FAIL: batch removal answered \$code without CSRF (expect 403)"; exit 1; }
# весь список проверяется до запуска: один виновный — отказ с его именем
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"ids":["ssh","nosuch"]}' \$H -X POST http://127.0.0.1:8089/api/extensions/remove)
[ "\$code" = "404" ] && grep -q "extension 'nosuch' is not installed" /tmp/ext-ui.json \
  || { echo "FAIL: batch with a missing extension answered \$code: \$(cat /tmp/ext-ui.json)"; exit 1; }
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"ids":["clients","ssh"]}' \$H -X POST http://127.0.0.1:8089/api/extensions/remove)
[ "\$code" = "202" ] || { echo "FAIL: batch removal answered \$code (expect 202): \$(cat /tmp/ext-ui.json)"; exit 1; }
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-ui.json", encoding="utf-8"))
assert d["started"] is True and (d["op"], d["id"], d["ids"]) == ("remove", "clients,ssh", ["clients", "ssh"]), d
PY
ext_wait "" "panel did not come back after the batch removal"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
assert d["installed"] == [] and [e["id"] for e in d["available"]] == ["clients", "ssh"], d
assert d["operation"]["phase"] == "done", d
assert (d["operation"]["op"], d["operation"]["id"]) == ("remove", "clients,ssh"), d
assert d["operation"]["ids"] == ["clients", "ssh"], d
events = [json.loads(l) for l in open("/opt/etc/naive/panel/audit.jsonl", encoding="utf-8") if l.strip()]
assert [e for e in events if e["event"] == "extension.remove" and e["ids"] == ["clients", "ssh"]], events[-5:]
PY
for f in panel/ext_clients.py panel/static/ext_clients.js panel/static/ext_clients.css \
         panel/ext_ssh.py panel/static/ext_ssh.js panel/static/ext_ssh.css; do
  [ ! -e "/opt/etc/naive/panel/\$f" ] || { echo "FAIL: \$f survived the batch removal"; exit 1; }
done
grep -q '^==> ext clients: removed' /opt/var/log/naivepanel-update.log \
  && grep -q '^==> ext ssh: removed' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: no removal lines for the batch in the installer log"; exit 1; }
[ "\$(grep -c '== ext remove clients,ssh @ ' /opt/var/log/naivepanel-update.log)" = "1" ] \
  || { echo "FAIL: batch removal is not a single installer run"; exit 1; }
wait_log 'installer exit code: 0' "batch removal: installer exit code not logged"
echo "batch removal from the UI — one installer run, both extensions gone: OK"

# пакет из UI — установка обоих: один установщик, 11 запросов к релизу, ни одного файла ядра
req2=\$(wc -l </tmp/raw-requests.log)
t0=\$(date +%s)
code=\$(curl -s -o /tmp/ext-ui.json -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"ids":["clients","ssh"]}' \$H -X POST http://127.0.0.1:8089/api/extensions/install)
[ "\$code" = "202" ] || { echo "FAIL: batch install answered \$code (expect 202): \$(cat /tmp/ext-ui.json)"; exit 1; }
ext_wait "clients:ok,ssh:ok" "panel did not come back after the batch install"
echo "batch install of two extensions from the UI: \$(( \$(date +%s) - t0 )) s (until both are loaded)"
python3 - <<'PY'
import json
d = json.load(open("/tmp/ext-list.json", encoding="utf-8"))
assert [e["id"] for e in d["installed"]] == ["clients", "ssh"] and d["available"] == [], d
assert all(e["state"] == "ok" for e in d["installed"]), d
assert d["operation"]["phase"] == "done", d
assert (d["operation"]["op"], d["operation"]["id"]) == ("install", "clients,ssh"), d
assert d["operation"]["ids"] == ["clients", "ssh"], d
events = [json.loads(l) for l in open("/opt/etc/naive/panel/audit.jsonl", encoding="utf-8") if l.strip()]
assert [e for e in events if e["event"] == "extension.install" and e["ids"] == ["clients", "ssh"]], events[-5:]
PY
tail -n +\$((req2 + 1)) /tmp/raw-requests.log | grep ' /keenetic-tools/naivepanel/' | sort >/tmp/ext-batch-got
{
  echo "200 /keenetic-tools/naivepanel/$REF/install.sh"
  for ext_id in clients ssh; do
    for f in ext/\$ext_id/SHA256SUMS ext/\$ext_id/SHA256SUMS.minisig panel/ext_\$ext_id.py \
             panel/static/ext_\$ext_id.js panel/static/ext_\$ext_id.css; do
      echo "200 /keenetic-tools/naivepanel/$REF/\$f"
    done
  done
} | sort >/tmp/ext-batch-want
cmp -s /tmp/ext-batch-got /tmp/ext-batch-want \
  || { echo "FAIL: batch install requested something beyond the installer and the two extension sets:"; \
       cat /tmp/ext-batch-got; exit 1; }
[ "\$(/usr/bin/stat -c %Y /opt/etc/naive/panel/panel/app.py)" = "\$core_before" ] \
  || { echo "FAIL: the UI install rewrote the core"; exit 1; }
grep -q '== ext install clients,ssh @ ' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: no batch-install line in the installer log"; exit 1; }
wait_log '^==> ext ssh: installed' "batch install: no installed line for ssh in installer log"
wait_log 'installer exit code: 0' "batch install: installer exit code not logged"
echo "batch install from the UI: one installer run, 11 requests, no core file: OK"
echo "extensions: batch operations and --ext-only: OK"

# обратно к состоянию, которого ждут сценарии апгрейда и self-update: только clients
t0=\$(date +%s)
curl -fsSL "\$U" | sh -s -- --yes --ext-only --remove-ext ssh >/tmp/ext-only-rm.log 2>&1 \
  || { echo "FAIL: install.sh --ext-only --remove-ext ssh"; cat /tmp/ext-only-rm.log; exit 1; }
grep -q '^==> ext ssh: removed' /tmp/ext-only-rm.log \
  || { echo "FAIL: no removal line in the ext-only log"; cat /tmp/ext-only-rm.log; exit 1; }
ext_wait "clients:ok" "panel did not come back after --ext-only --remove-ext ssh"
echo "ext-only removal of one extension (console): \$(( \$(date +%s) - t0 )) s"

echo "==> SEC-04/05: panel.conf mode + stale-pid safety"
# /usr/bin/stat — именно GNU-стат Debian: /opt/bin/stat ссылается на busybox
# (фид 1.38), чей stat-апплет не умеет -c
pc_mode=\$(/usr/bin/stat -c %a /opt/etc/naive/panel/panel.conf 2>/dev/null || echo '?')
echo "panel.conf mode: \$pc_mode (expect 600)"
[ "\$pc_mode" = "600" ] || { echo "FAIL: panel.conf is \$pc_mode, not 0600"; exit 1; }
# протухший pidfile: чужой процесс под pid naive — stop не должен его убить
sleep 300 &
foreign=\$!
echo "\$foreign" > /opt/var/run/naiveproxy.pid
/opt/etc/init.d/S99naiveproxy stop >/tmp/stale-stop.log 2>&1
if kill -0 "\$foreign" 2>/dev/null; then
  echo "foreign process survived stale-pid stop: OK"
else
  echo "FAIL: S99naiveproxy stop killed a foreign pid"; exit 1
fi
kill "\$foreign" 2>/dev/null || true
grep -qi "stale" /tmp/stale-stop.log \
  && echo "stale-pid message: OK" \
  || { echo "FAIL: no stale-pid message in stop output"; cat /tmp/stale-stop.log; exit 1; }

echo "==> boot self-heal: break flask and restart"
# Имитируем opkg upgrade python3: пакеты остались в site-packages старого
# интерпретатора. Рестарт init-скрипта должен заметить это и починить в фоне,
# не задерживая запуск S99naiveproxy.
BOOT_SITE=\$(/opt/bin/python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
echo "boot self-heal site-packages: \$BOOT_SITE"
rm -rf /tmp/boot-selfheal-bak
mkdir -p /tmp/boot-selfheal-bak
mv "\$BOOT_SITE/flask" /tmp/boot-selfheal-bak/
for d in "\$BOOT_SITE"/flask-*.dist-info; do mv "\$d" /tmp/boot-selfheal-bak/; done
/opt/etc/init.d/S99naivepanel restart >/tmp/boot-selfheal-restart.log 2>&1 || true
grep -q "deps repair" /opt/var/log/naivepanel.log || {
  echo "FAIL: init did not schedule deps repair"
  cat /tmp/boot-selfheal-restart.log
  tail -n 30 /opt/var/log/naivepanel.log
  exit 1
}
boot_ok=0
for i in \$(seq 1 90); do
  if curl -fsS --connect-timeout 2 --max-time 3 http://127.0.0.1:8089/api/status \
      >/tmp/boot-selfheal-status.json 2>/dev/null; then
    boot_ok=1
    break
  fi
  sleep 2
done
[ "\$boot_ok" = "1" ] || {
  echo "FAIL: panel did not come back after boot self-heal"
  tail -n 40 /opt/var/log/naivepanel.log
  exit 1
}
/opt/bin/python3 -c 'import flask' \
  || { echo "FAIL: flask not importable after boot self-heal"; exit 1; }
/opt/bin/python3 - <<'PY'
import json
status = json.load(open("/tmp/boot-selfheal-status.json", encoding="utf-8"))
assert status["runtime"]["state"] == "ok", status["runtime"]
PY
rm -rf /tmp/boot-selfheal-bak
echo "boot self-heal: OK (init repaired flask and started the panel)"

echo "==> naive binary: auto-install via install.sh (real GitHub API + asset)"
# контейнер той же архитектуры, что хост; musl-static сборка запускается в
# Debian реальным --version. НО: klzgrad не выпускает x86_64-static, а
# динамический openwrt-x86_64 требует новый libgcc (старая в Entware-фиде
# x64-k3.2 без __cpu_indicator_init) — на x86_64 установщик штатно
# отклоняет бинарник («fails to run»), сценарии naive пропускаем.
if [ ! -x /opt/bin/naive ]; then
  case "$(uname -m)" in
    x86_64) echo "SKIP naive scenarios: no x86_64-static asset upstream" ;;
    *) echo "FAIL: /opt/bin/naive not installed"; exit 1 ;;
  esac
else
echo "naive: \$(/opt/bin/naive --version 2>&1 | head -n 1)"
echo "marker version: \$(cat /opt/etc/naive/proxy/naive-version)"
echo "marker build:   \$(cat /opt/etc/naive/proxy/naive-build)"

echo "==> naive: check + update via panel API"
# имитируем устаревший маркер — панель должна увидеть доступное обновление
echo "v113.0.5672.3-1" > /opt/etc/naive/proxy/naive-version
chk=\$(curl -s 'http://127.0.0.1:8089/api/naive/check?force=1')
echo "check: \$chk"
echo "\$chk" | grep -q '"available": *true' || { echo "FAIL: stale naive not detected"; exit 1; }
code=\$(curl -s -o /tmp/nupd.json -w '%{http_code}' \$H -X POST http://127.0.0.1:8089/api/naive/update)
echo "update=\$code (expect 202)"
[ "\$code" = "202" ] || { cat /tmp/nupd.json; exit 1; }
phase=""
for i in \$(seq 1 120); do
  phase=\$(curl -s http://127.0.0.1:8089/api/naive/status \
    | grep -o '"phase": *"[a-z]*"' | head -n1 | sed 's/.*"\([a-z]*\)"\$/\1/')
  { [ "\$phase" = "done" ] || [ "\$phase" = "failed" ]; } && break
  sleep 2
done
[ "\$phase" = "done" ] || {
  echo "FAIL: naive update did not finish (phase=\$phase)"; curl -s http://127.0.0.1:8089/api/naive/status; exit 1
}
echo "naive after update: \$(/opt/bin/naive --version 2>&1 | head -n 1)"
echo "marker version: \$(cat /opt/etc/naive/proxy/naive-version)"
# после обновления тот же чек обязан говорить «актуально»
curl -s 'http://127.0.0.1:8089/api/naive/check?force=1' \
  | grep -q '"available": *false' || { echo "FAIL: still available after update"; exit 1; }
fi  # /opt/bin/naive есть

echo "==> upgrade: rc.conf migration + --bind upsert + stale S99naiveproxy"
mkdir -p /opt/etc/init.d
# имитируем протухший S99naiveproxy (как после апгрейда v0.4.0 с pre-0.2.0):
printf '#!/bin/sh\nDAEMON_OPTS=/opt/etc/naiveproxy/config.json\n[ -f /opt/etc/naiveproxy/config.json ] || DAEMON_OPTS=\n' > /opt/etc/init.d/S99naiveproxy
printf 'OTHER_VAR="keep"\nNAIVEPANEL_BIND="10.9.9.9:1234"\n' > /opt/etc/init.d/rc.conf
# SEC-01 preflight: явный LAN-bind без пароля установщик отвергает; для
# позитивного апгрейд-сценария (flag wins) создаём admin.pass — префлайт
# проверяет его существование.
# Позитивный bind — 127.0.0.2: любой 127/8 в Linux доступен без настройки
# интерфейса, поэтому панель реально стартует и smoke что-то проверяет.
# 192.168.1.1 в контейнере не принадлежит интерфейсу: install.sh выживал
# (restart/smoke — warning), но smoke ждал TCP-таймаут ~2 мин × 5.
printf 'admin:dummy-for-preflight\n' > /opt/etc/naive/panel/admin.pass
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh | sh -s -- --yes --bind 127.0.0.2:8089
if grep -q '^NAIVEPANEL_BIND="127.0.0.2:8089"' /opt/etc/naive/panel/panel.conf \
   && ! grep -q 'NAIVEPANEL' /opt/etc/init.d/rc.conf \
   && grep -q '^OTHER_VAR=' /opt/etc/init.d/rc.conf; then
  echo "panel.conf migration: OK (flag wins, rc.conf cleaned, other keys kept)"
else
  echo "FAIL: panel.conf migration"; cat /opt/etc/naive/panel/panel.conf /opt/etc/init.d/rc.conf; exit 1
fi
# миграция bind должна не только записать panel.conf, но и поднять панель
code=\$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 3 http://127.0.0.2:8089/api/status || true)
case "\$code" in
  200|401) echo "panel on migrated bind: OK (HTTP \$code)" ;;
  *) echo "FAIL: panel did not start on migrated bind (HTTP \${code:-none})"
     cat /opt/var/log/naivepanel.log; exit 1 ;;
esac
# установка панели без --ext расширения не трогает: файлы пережили апгрейд
[ -f /opt/etc/naive/panel/panel/ext_clients.py ] \
  && [ -f /opt/etc/naive/panel/panel/static/ext_clients.js ] \
  && echo "extension survived a plain upgrade: OK" \
  || { echo "FAIL: plain upgrade wiped the extension"; exit 1; }
# а без пароля тот же флаг обязан валить установку (fail-closed)
rm -f /opt/etc/naive/panel/admin.pass
if curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh \
     | sh -s -- --yes --bind 192.168.1.1:8089 >/tmp/bind-preflight.log 2>&1; then
  echo "FAIL: LAN bind without password accepted"; exit 1
fi
grep -q "exposes the panel" /tmp/bind-preflight.log \
  && echo "SEC-01 preflight: OK (dies on LAN bind without password)" \
  || { echo "FAIL: unexpected install failure"; cat /tmp/bind-preflight.log; exit 1; }
# SEC-07: встроенный верификатор из install.sh — позитив на релизных файлах
# и негатив на подменённом SHA256SUMS (тот код, что гоняется при каждой
# установке и self-update; здесь он же, извлечённый маркерами)
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$REF/install.sh > /tmp/np-install.sh
sed -n '/^#@np-verify-begin/,/^#@np-verify-end/p' /tmp/np-install.sh > /tmp/npverify.py
np_keyid=\$(grep '^NP_SIGN_KEYID=' /tmp/np-install.sh | cut -d'"' -f2)
np_pub=\$(grep '^NP_SIGN_PUBKEY=' /tmp/np-install.sh | cut -d'"' -f2)
rel=/www/keenetic-tools/naivepanel/$REF
np_py=/opt/bin/python3
[ -x "\$np_py" ] || np_py=python3
if NP_VERIFY_KEYID="\$np_keyid" NP_VERIFY_PUB="\$np_pub" \
   NP_VERIFY_SIG="\$rel/SHA256SUMS.minisig" NP_VERIFY_DATA="\$rel/SHA256SUMS" \
   "\$np_py" /tmp/npverify.py 2>/tmp/npverify-err.log; then
  echo "SEC-07 verify: OK (embedded verifier accepts the release)"
else
  echo "FAIL: embedded verifier rejects the release"; cat /tmp/npverify-err.log; exit 1
fi
cp "\$rel/SHA256SUMS" /tmp/tampered-sums && echo "deadbeef  naivepanel.py" >> /tmp/tampered-sums
if NP_VERIFY_KEYID="\$np_keyid" NP_VERIFY_PUB="\$np_pub" \
   NP_VERIFY_SIG="\$rel/SHA256SUMS.minisig" NP_VERIFY_DATA=/tmp/tampered-sums \
   "\$np_py" /tmp/npverify.py 2>/dev/null; then
  echo "FAIL: embedded verifier accepted tampered SHA256SUMS"; exit 1
else
  echo "SEC-07 tamper: OK (embedded verifier rejects tampered data)"
fi
if grep -q '/opt/etc/naive/proxy/config.json' /opt/etc/init.d/S99naiveproxy \
   && ! grep -q '/opt/etc/naiveproxy' /opt/etc/init.d/S99naiveproxy; then
  echo "stale S99naiveproxy replaced: OK"
else
  echo "FAIL: stale S99naiveproxy not replaced"; head -5 /opt/etc/init.d/S99naiveproxy; exit 1
fi
# повторный прогон установщика не трогает уже установленный бинарник
if [ -x /opt/bin/naive ]; then
  echo "naive survived upgrade rerun: \$(/opt/bin/naive --version 2>&1 | head -n 1)"
fi
echo "==> self-update: first attempt fails with rc=3 (expect \"exit_code\": 3)"
PANEL_URL=http://127.0.0.2:8089
before=\$(sha256sum /opt/etc/naive/panel/naivepanel.py | cut -d' ' -f1)
code=\$(curl -s -o /tmp/self-update-first.json -w '%{http_code}' \$H -X POST \
  \$PANEL_URL/api/update/apply)
echo "first apply=\$code (expect 202)"
[ "\$code" = "202" ] || { cat /tmp/self-update-first.json; exit 1; }
python3 - <<'PY'
import json
attempt = json.load(open("/tmp/self-update-first.json", encoding="utf-8"))
assert attempt["started"] is True
assert attempt["attempt_started"] > 0
assert attempt["pid"] > 0
assert attempt["target"] == "v0.49.2"
PY
phase=""
for i in \$(seq 1 60); do
  curl -s "\$PANEL_URL/api/update/log?lines=30" > /tmp/self-update-first-state.json
  phase=\$(python3 -c 'import json; print(json.load(open("/tmp/self-update-first-state.json"))["state"].get("phase", ""))')
  [ "\$phase" = "failed" ] && break
  sleep 1
done
[ "\$phase" = "failed" ] || {
  echo "FAIL: first self-update did not fail (phase=\$phase)"
  cat /tmp/self-update-first-state.json; exit 1
}
python3 - <<'PY'
import json
state = json.load(open("/tmp/self-update-first-state.json", encoding="utf-8"))["state"]
assert state["exit_code"] == 3, state
assert state["target"] == "v0.49.2", state
assert "code 3" in state["error"], state
PY
after=\$(sha256sum /opt/etc/naive/panel/naivepanel.py | cut -d' ' -f1)
[ "\$before" = "\$after" ] || { echo "FAIL: failed attempt changed panel files"; exit 1; }
curl -fsS "\$PANEL_URL/api/status" > /tmp/self-update-before-retry.json
python3 -c 'import json; assert json.load(open("/tmp/self-update-before-retry.json"))["version"] == "0.49.1"'

echo "==> self-update: manual retry installs the signed release"
code=\$(curl -s -o /tmp/self-update-retry.json -w '%{http_code}' \$H -X POST \
  \$PANEL_URL/api/update/apply)
echo "retry apply=\$code (expect 202)"
[ "\$code" = "202" ] || { cat /tmp/self-update-retry.json; exit 1; }
python3 - <<'PY'
import json
first = json.load(open("/tmp/self-update-first.json", encoding="utf-8"))
retry = json.load(open("/tmp/self-update-retry.json", encoding="utf-8"))
assert retry["attempt_started"] >= first["attempt_started"]
assert retry["pid"] != first["pid"]
assert retry["target"] == "v0.49.2"
PY
updated=0
for i in \$(seq 1 120); do
  if curl -fsS --connect-timeout 2 --max-time 3 "\$PANEL_URL/api/status" \
      > /tmp/self-update-status.json 2>/dev/null; then
    version=\$(python3 -c 'import json; print(json.load(open("/tmp/self-update-status.json"))["version"])')
    if [ "\$version" = "0.49.2" ]; then
      updated=1
      break
    fi
  fi
  sleep 1
done
[ "\$updated" = "1" ] || {
  echo "FAIL: signed retry did not bring up v0.49.2"
  cat /opt/var/log/naivepanel-update.log /opt/var/log/naivepanel.log; exit 1
}
curl -fsS "\$PANEL_URL/api/update/log?lines=60" > /tmp/self-update-final.json
python3 - <<'PY'
import json
state = json.load(open("/tmp/self-update-final.json", encoding="utf-8"))["state"]
assert state["phase"] == "done", state
assert state["target"] == "v0.49.2", state
PY
grep -q 'release signature verified' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: retry did not verify the release signature"; exit 1; }
echo "self-update: signed retry succeeded (v0.49.2, state done)"
# self-update передал установщику список расширений (install.sh --ext clients):
# расширение обновилось тем же тегом — в его скрипте метка следующего релиза
grep -q '==> ext clients: installed' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: self-update did not hand the extension to the installer"; exit 1; }
grep -q 'e2e: next release' /opt/etc/naive/panel/panel/static/ext_clients.js \
  || { echo "FAIL: extension files were not updated by self-update"; exit 1; }
curl -fsS "\$PANEL_URL/api/extensions" > /tmp/ext-after-update.json
python3 -c 'import json; e = json.load(open("/tmp/ext-after-update.json")); assert [x["id"] for x in e["installed"]] == ["clients"] and e["installed"][0]["state"] == "ok" and [x["id"] for x in e["available"]] == ["ssh"], e'
echo "self-update carried the extension: OK"

echo "==> runtime gate: python deps broken under a running panel"
# Имитируем то, что делает opkg upgrade со сменившимся minor Python: pip-пакеты
# панели исчезли из site-packages текущего интерпретатора. Работающая панель
# этого не видит (код в памяти) — раньше любой рестарт был для неё последним.
jfield() {  # \$1=url \$2=выражение над json -> stdout; пусто, если не ответило
  curl -s --max-time 5 "\$1" | python3 -c "import json, sys
try:
    print((\$2)(json.load(sys.stdin)))
except Exception:
    pass"
}
site=\$("\$np_py" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
echo "site-packages: \$site"
mkdir -p /tmp/rt-deps-bak
mv "\$site/flask" /tmp/rt-deps-bak/flask
for d in "\$site"/flask-*.dist-info; do mv "\$d" /tmp/rt-deps-bak/; done
started_before=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
runtime=""
for i in \$(seq 1 60); do
  runtime=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["runtime"]["state"]')
  [ "\$runtime" = "broken" ] && break
  sleep 1
done
[ "\$runtime" = "broken" ] || {
  echo "FAIL: broken runtime not surfaced (state=\$runtime) after \$i polls"
  echo "--- diagnostics: /api/status → runtime"; jfield "\$PANEL_URL/api/status" 'lambda d: d.get("runtime")'
  echo "--- diagnostics: fresh interpreter importing flask"
  "\$np_py" -c 'import flask; print("IMPORTABLE:", flask.__file__)' 2>&1 | tail -n 3
  echo "--- diagnostics: flask remnants in site-packages"; ls -d "\$site"/flask* 2>&1 | head -n 5
  echo "--- diagnostics: panel dir + processes"
  ls -la /opt/etc/naive/panel/ | head -n 12
  ps w | grep '[n]aivepanel.py' | cut -c1-120
  echo "--- diagnostics: forced sync probe (POST /api/runtime/check)"
  curl -s --max-time 60 \$H -X POST "\$PANEL_URL/api/runtime/check"; echo
  tail -n 40 /opt/var/log/naivepanel.log; exit 1
}
echo "broken runtime surfaced in /api/status: OK (after \$i polls)"
# рестарт в заведомо нерабочее состояние отклонён — синхронная перепроверка
code=\$(curl -s -o /tmp/rt-restart.json -w '%{http_code}' --max-time 60 \$H -X POST "\$PANEL_URL/api/panel/restart")
echo "restart while broken=\$code (expect 409)"
[ "\$code" = "409" ] || { cat /tmp/rt-restart.json; exit 1; }
# «Исправить и перезапустить» = переустановка текущей версии установщиком: его
# deps_check видит пропажу СВЕЖИМ интерпретатором, ставит flask через pip (в
# фидах Entware python3-flask нет) и только потом перезапускает панель
code=\$(curl -s -o /tmp/rt-repair.json -w '%{http_code}' \$H -X POST "\$PANEL_URL/api/update/repair")
echo "repair apply=\$code (expect 202)"
[ "\$code" = "202" ] || { cat /tmp/rt-repair.json; exit 1; }
started_after=""
for i in \$(seq 1 150); do
  started_after=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
  [ -n "\$started_after" ] && [ "\$started_after" != "\$started_before" ] && break
  sleep 1
done
{ [ -n "\$started_after" ] && [ "\$started_after" != "\$started_before" ]; } || {
  echo "FAIL: repair did not restart the panel"
  cat /opt/var/log/naivepanel-update.log; tail -n 20 /opt/var/log/naivepanel.log; exit 1
}
grep -q 'python/deps OK .*installed: flask' /opt/var/log/naivepanel-update.log \
  || { echo "FAIL: installer log has no repair line"; cat /opt/var/log/naivepanel-update.log; exit 1; }
"\$np_py" -c 'import flask' || { echo "FAIL: flask not importable after repair"; exit 1; }
runtime=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["runtime"]["state"]')
phase=\$(jfield "\$PANEL_URL/api/update/log" 'lambda d: d["state"]["phase"]')
{ [ "\$runtime" = "ok" ] && [ "\$phase" = "done" ]; } || {
  echo "FAIL: after repair runtime=\$runtime phase=\$phase (expect ok/done)"; exit 1
}
echo "runtime repair: OK (flask reinstalled by installer, panel restarted, state done)"

echo "==> runtime gate: unrepairable deps never restart a running panel"
# ломаем снова и отбираем у pip индекс: чинить нечем. Установщик обязан уйти
# ДО подмены файлов — панель остаётся тем же процессом с теми же файлами
mkdir -p /tmp/rt-deps-bak2
mv "\$site/flask" /tmp/rt-deps-bak2/
for d in "\$site"/flask-*.dist-info; do mv "\$d" /tmp/rt-deps-bak2/; done
sum_before=\$(sha256sum /opt/etc/naive/panel/naivepanel.py | cut -d' ' -f1)
started_before=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
curl -fsSL https://raw.githubusercontent.com/keenetic-tools/naivepanel/$NEXT_REF/install.sh > /tmp/rt-install.sh
if PIP_INDEX_URL=http://127.0.0.1:9/simple PIP_RETRIES=0 \
   sh /tmp/rt-install.sh --yes --from-update --ref $NEXT_REF > /tmp/rt-unrepairable.log 2>&1; then
  echo "FAIL: installer finished OK with unrepairable deps"; cat /tmp/rt-unrepairable.log; exit 1
fi
grep -q 'files were NOT replaced' /tmp/rt-unrepairable.log \
  && echo "installer gate: OK (died before touching panel files)" \
  || { echo "FAIL: no gate message in installer log"; cat /tmp/rt-unrepairable.log; exit 1; }
[ "\$(sha256sum /opt/etc/naive/panel/naivepanel.py | cut -d' ' -f1)" = "\$sum_before" ] \
  || { echo "FAIL: panel files changed by a refused installer"; exit 1; }
started_after=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
[ "\$started_after" = "\$started_before" ] \
  || { echo "FAIL: running panel was restarted with broken deps"; exit 1; }
echo "running panel untouched: OK"
# починили по SSH → «Перепроверить» сразу снимает баннер (без ожидания фона)
mv /tmp/rt-deps-bak2/flask "\$site/"
for d in /tmp/rt-deps-bak2/flask-*.dist-info; do mv "\$d" "\$site/"; done
code=\$(curl -s -o /tmp/rt-recheck.json -w '%{http_code}' --max-time 60 \$H -X POST "\$PANEL_URL/api/runtime/check")
[ "\$code" = "200" ] || { echo "FAIL: runtime check HTTP \$code"; cat /tmp/rt-recheck.json; exit 1; }
grep -q '"state": *"ok"' /tmp/rt-recheck.json \
  && echo "runtime recheck after manual fix: OK" \
  || { echo "FAIL: runtime still not ok after manual fix"; cat /tmp/rt-recheck.json; exit 1; }

echo "==> settings: panel.conf survives panel-initiated restarts"
# Панель применяет panel.conf через os.environ, а перезапускает себя через
# init-скрипт — тот наследует окружение. Без фильтра ключи файла возвращались
# к преемнику как «окружение»: поле блокировалось («задано окружением»), а
# сохранённое значение не применялось (побеждало застрявшее в env старое).
code=\$(curl -s -o /tmp/settings-save.json -w '%{http_code}' \$H \
  -H 'Content-Type: application/json' -X PUT \
  -d '{"values":{"NAIVEPANEL_LOG_MAX":2097152}}' "\$PANEL_URL/api/system-settings")
echo "save=\$code (expect 200)"
[ "\$code" = "200" ] || { cat /tmp/settings-save.json; exit 1; }
grep -q '^NAIVEPANEL_LOG_MAX="2097152"' /opt/etc/naive/panel/panel.conf \
  || { echo "FAIL: setting not written to panel.conf"; exit 1; }
settings_view() {  # источник, значение, editable NAIVEPANEL_LOG_MAX; pending; env-ключи
  curl -s --max-time 5 "\$PANEL_URL/api/system-settings" | python3 -c 'import json, sys
d = json.load(sys.stdin)
envs = sorted(i["key"] for i in d["items"] if i["source"] == "env")
it = next(i for i in d["items"] if i["key"] == "NAIVEPANEL_LOG_MAX")
print(it["source"], it["value"], it["editable"], d["restart_pending"], ",".join(envs) or "-")'
}
wait_panel_restart() {  # \$1=panel.started до рестарта; 0 — поднялся новый процесс
  for i in \$(seq 1 60); do
    after=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
    [ -n "\$after" ] && [ "\$after" != "\$1" ] && return 0
    sleep 1
  done
  return 1
}
ui_panel_restart() {  # POST /api/panel/restart и дождаться нового процесса панели
  before=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
  code=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 \$H -X POST \
    "\$PANEL_URL/api/panel/restart")
  [ "\$code" = "202" ] || { echo "FAIL: POST /api/panel/restart answered \$code"; return 1; }
  wait_panel_restart "\$before" || { echo "FAIL: panel did not restart from the UI route"; return 1; }
}
panel_env_has() {  # \$1=KEY — есть ли KEY в окружении текущего процесса панели
  tr '\0' '\n' <"/proc/\$(cat /opt/var/run/naivepanel.pid)/environ" | grep -q "^\$1="
}
# (1) наследие прежних версий: панель поднята из окружения, где ключ файла уже
#     лежит тем же значением (так выглядил каждый преемник старой панели).
#     Это не перекрытие: источник — panel.conf, поле редактируемо.
before=\$(jfield "\$PANEL_URL/api/status" 'lambda d: d["panel"]["started"]')
NAIVEPANEL_LOG_MAX=2097152 /opt/etc/init.d/S99naivepanel restart >/tmp/settings-restart.log 2>&1
wait_panel_restart "\$before" || { echo "FAIL: panel did not restart"; cat /tmp/settings-restart.log; exit 1; }
panel_env_has NAIVEPANEL_LOG_MAX \
  || { echo "FAIL: test setup: inherited key is not in the panel environment"; exit 1; }
view=\$(settings_view)
echo "inherited env key: \$view (expect panel.conf 2097152 True False -)"
[ "\$view" = "panel.conf 2097152 True False -" ] \
  || { echo "FAIL: file key reported as environment: \$view"; exit 1; }
# (2) рестарт из UI: преемник не получает ключ файла через окружение
ui_panel_restart || exit 1
if panel_env_has NAIVEPANEL_LOG_MAX; then
  echo "FAIL: panel handed a panel.conf key to its successor"; exit 1
fi
echo "panel-initiated restart: file key not forwarded: OK"
# (3) второе поколение рестартов из UI (здесь поле и блокировалось): сохранённое
#     значение применяется, pending снимается, источников «env» нет
code=\$(curl -s -o /dev/null -w '%{http_code}' \$H -H 'Content-Type: application/json' \
  -X PUT -d '{"values":{"NAIVEPANEL_LOG_MAX":5242880}}' "\$PANEL_URL/api/system-settings")
[ "\$code" = "200" ] || { echo "FAIL: second save answered \$code"; exit 1; }
view=\$(settings_view)
[ "\$view" = "panel.conf 5242880 True True -" ] || { echo "FAIL: pending after save: \$view"; exit 1; }
ui_panel_restart || exit 1
view=\$(settings_view)
echo "after second UI restart: \$view (expect panel.conf 5242880 True False -)"
[ "\$view" = "panel.conf 5242880 True False -" ] || { echo "FAIL: settings after second restart: \$view"; exit 1; }
echo "settings across panel-initiated restarts: OK"

echo "==> non-child zombie detection via procfs"
cat > /tmp/zombie-parent.py <<'PY'
import os
import time
from pathlib import Path

pid = os.fork()
if pid == 0:
    os._exit(0)
print(pid, flush=True)
release = Path("/tmp/naivepanel-e2e-zombie.release")
deadline = time.time() + 30
while not release.exists() and time.time() < deadline:
    time.sleep(0.1)
if release.exists():
    os.waitpid(pid, 0)
PY
"\$np_py" /tmp/zombie-parent.py > /tmp/zombie-child.pid &
zparent=\$!
zombie_ok=0
for i in \$(seq 1 50); do
  if [ -s /tmp/zombie-child.pid ]; then
    child=\$(cat /tmp/zombie-child.pid)
    if "\$np_py" -c 'import sys; sys.path.insert(0, "/opt/etc/naive/panel"); from panel.updates import _pid_alive; sys.exit(1 if _pid_alive(int(sys.argv[1])) else 0)' "\$child"; then
      zombie_ok=1
      break
    fi
  fi
  sleep 1
done
touch /tmp/naivepanel-e2e-zombie.release
wait "\$zparent"
[ "\$zombie_ok" = "1" ] || { echo "FAIL: non-child zombie still looks alive"; exit 1; }
echo "non-child zombie: OK"

echo "==> E2E DONE"
EOF

# shellcheck disable=SC2086  # RUN_FLAGS намеренно разбивается на аргументы
docker run $RUN_FLAGS \
    --add-host raw.githubusercontent.com:127.0.0.1 \
    -e EXTRA="$MODE_FLAGS" \
    -v "$WORK/www:/www:ro" -v "$CERTS:/certs:ro" \
    -v "$WORK/server.py:/srv/server.py:ro" \
    -v "$WORK/entrypoint.sh:/test/entrypoint.sh:ro" \
    --entrypoint /bin/sh \
    naivepanel-e2e /test/entrypoint.sh
