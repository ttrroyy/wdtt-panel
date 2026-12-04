#!/usr/bin/env bash
# WDTT Panel: select protocols; panel and subscriptions share one loopback-only port.
set -euo pipefail
umask 077
[[ $(id -u) == 0 ]] || { echo 'Запустите установщик от root.' >&2; exit 1; }
. /etc/os-release
case "$ID:$VERSION_ID" in debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) echo 'Поддерживаются Debian 12/13 и Ubuntu 22.04/24.04/26.04 LTS.' >&2; exit 1;; esac
SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)
# Phase headers; Rawline shows them as the install steps.
step() { printf '==> %s\n' "$1"; }
USAGE='Использование: install.sh [panel|node|combined] | check [panel|node|combined] | status | uninstall [all|panel|node]'
if [[ "${1:-}" == uninstall && -f /usr/local/lib/wdtt/uninstall.py ]]; then
    exec python3 /usr/local/lib/wdtt/uninstall.py "${@:2}"
fi
if [[ ! -f "$SOURCE_DIR/scripts/protocols.py" ]]; then
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v git >/dev/null; then apt-get update -qq; apt-get install -y -qq git ca-certificates; fi
    # One working copy, refreshed on every run; the full uninstall removes /opt/wdtt-panel.
    SOURCE_DIR=/opt/wdtt-panel/source
    install -d -m 700 /opt/wdtt-panel
    if [[ -d "$SOURCE_DIR/.git" ]] && git -C "$SOURCE_DIR" fetch -q --depth 1 origin main; then
        git -C "$SOURCE_DIR" reset -q --hard FETCH_HEAD
    else
        rm -rf -- "$SOURCE_DIR"
        git clone -q --depth 1 https://github.com/ttrroyy/wdtt-panel.git "$SOURCE_DIR"
    fi
    exec bash "$SOURCE_DIR/install.sh" "$@"
fi

[[ "${1:-}" != install ]] || shift
case "${1:-}" in
    uninstall) exec python3 "$SOURCE_DIR/scripts/uninstall.py" "${@:2}";;
    status) exec python3 "$SOURCE_DIR/scripts/frontend.py" status;;
esac
CHECK_ONLY=0
if [[ "${1:-}" == check ]]; then CHECK_ONLY=1; shift; fi
REQUESTED_ROLE=${1:-combined}
case "$REQUESTED_ROLE" in panel|node|combined) ;; *) echo "$USAGE" >&2; exit 1;; esac
[[ $# -le 1 ]] || { echo "$USAGE" >&2; exit 1; }
if ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ss >/dev/null; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 curl ca-certificates iproute2
fi
# Installing never removes a component: a panel added to a node (or the reverse) makes the VPS combined.
# An install from before the role file is told by its files (frontend.py role).
PREVIOUS_ROLE=$(cat /etc/wdtt/role 2>/dev/null || python3 "$SOURCE_DIR/scripts/frontend.py" role 2>/dev/null || true)
INSTALL_ROLE=$REQUESTED_ROLE
if [[ -n "$PREVIOUS_ROLE" && "$PREVIOUS_ROLE" != "$REQUESTED_ROLE" ]]; then INSTALL_ROLE=combined; fi
if [[ "$INSTALL_ROLE" == panel ]]; then
    export WDTT_PROTOCOLS=''
elif [[ "$REQUESTED_ROLE" == panel && -z "${WDTT_PROTOCOLS+set}" ]]; then
    # The node's inbounds stay as they are when only the panel is added.
    WDTT_PROTOCOLS=$(python3 -c 'import json; print(",".join(json.load(open("/etc/wdtt/installation.json")).get("protocols",[])))' 2>/dev/null || true)
    export WDTT_PROTOCOLS
fi
if (( CHECK_ONLY )); then
    WDTT_SELECTION_DIR=$(mktemp -d /tmp/wdtt-check.XXXXXX)
    export WDTT_SELECTION_DIR
    trap 'rm -rf -- "$WDTT_SELECTION_DIR"' EXIT
fi
SELECTION_DIR=${WDTT_SELECTION_DIR:-/etc/wdtt}
export WDTT_PUBLIC_IP=${WDTT_PUBLIC_IP:-$(curl -4fsS --max-time 15 https://api.ipify.org)}
step "Проверка совместимости"
python3 "$SOURCE_DIR/scripts/local-install.py" choose
python3 "$SOURCE_DIR/scripts/frontend.py" choose
python3 "$SOURCE_DIR/scripts/preflight.py" "$INSTALL_ROLE"
if (( CHECK_ONLY )); then exit 0; fi
# One line per protocol and none for an empty choice (a node deployed by the panel): an empty name broke the restart loop.
mapfile -t SELECTED < <(python3 -c 'import json,sys; [print(p) for p in json.load(open(sys.argv[1]))["protocols"]]' "$SELECTION_DIR/install-selection.json")
export DEBIAN_FRONTEND=noninteractive
step "Установка пакетов"
apt-get update -qq
apt-get install -y -qq ca-certificates curl git python3 openssl openssh-client sshpass iproute2 iptables nftables wireguard-tools unzip build-essential cmake pkg-config libssl-dev
# Go's checksums pinned here: go.dev no longer serves them as plain files.
case $(uname -m) in x86_64) GO_ARCH=amd64; XRAY_ARCH=64; GO_CHECKSUM=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5;; aarch64) GO_ARCH=arm64; XRAY_ARCH=arm64-v8a; GO_CHECKSUM=3f4227ce7b206a513e794f1393adb473a07b46e94d18bd15d1c684bbb7319797;; *) echo 'Неподдерживаемая архитектура'; exit 1;; esac
WDTT_GO_DIR=/usr/local/go
if [[ ! -x "$WDTT_GO_DIR/bin/go" ]] || [[ $("$WDTT_GO_DIR/bin/go" version) != *go1.26.10* ]]; then
    WDTT_GO_DIR=/usr/local/lib/wdtt/toolchains/go
fi
if [[ ! -x "$WDTT_GO_DIR/bin/go" ]] || [[ $("$WDTT_GO_DIR/bin/go" version) != *go1.26.10* ]]; then
    GO_ARCHIVE=$(mktemp /tmp/wdtt-go.XXXXXX.tar.gz)
    GO_DOWNLOADED=0
    for GO_MIRROR in https://go.dev/dl https://dl.google.com/go https://mirrors.aliyun.com/golang; do
        if curl -fsSL --connect-timeout 15 --max-time 300 --retry 2 "$GO_MIRROR/go1.26.10.linux-${GO_ARCH}.tar.gz" -o "$GO_ARCHIVE" &&
            printf '%s  %s\n' "$GO_CHECKSUM" "$GO_ARCHIVE" | sha256sum -c -; then
            GO_DOWNLOADED=1
            break
        fi
    done
    if (( ! GO_DOWNLOADED )); then
        rm -f -- "$GO_ARCHIVE"
        echo 'Не удалось загрузить и проверить архив Go ни с одного зеркала.' >&2
        exit 1
    fi
    install -d /usr/local/lib/wdtt/toolchains
    tar -xzf "$GO_ARCHIVE" -C /usr/local/lib/wdtt/toolchains
    rm -f -- "$GO_ARCHIVE"
fi
export PATH="$WDTT_GO_DIR/bin:/root/.cargo/bin:$PATH"
if [[ "$INSTALL_ROLE" != node ]]; then
# The account lab signs in on the real VK and MAX pages, as the MRTT app does in its WebView.
step "Браузер для входа в VK и MAX"
if ! apt-get install -y -qq chromium-headless-shell; then
    CHROME_DIR=/usr/local/lib/wdtt/chrome-headless-shell
    if [[ "$GO_ARCH" == amd64 && ! -x "$CHROME_DIR/chrome-headless-shell" ]]; then
        for lib in libnss3 libnspr4 libatk1.0-0 libatk1.0-0t64 libatk-bridge2.0-0 libatk-bridge2.0-0t64 libcups2 libcups2t64 libdrm2             libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2 libasound2t64 libpango-1.0-0 libcairo2 fonts-liberation; do
            apt-get install -y -qq --no-install-recommends "$lib" >/dev/null 2>&1 || true
        done
        CHROME_URL=$(curl -fsSL --max-time 30 https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json |
            python3 -c 'import json,sys; print(next(d["url"] for d in json.load(sys.stdin)["channels"]["Stable"]["downloads"]["chrome-headless-shell"] if d["platform"]=="linux64"))' || true)
        CHROME_TEMP=$(mktemp -d /tmp/wdtt-chrome.XXXXXX)
        if [[ -n "$CHROME_URL" ]] && curl -fsSL --max-time 600 "$CHROME_URL" -o "$CHROME_TEMP/chrome.zip" && unzip -q "$CHROME_TEMP/chrome.zip" -d "$CHROME_TEMP"; then
            rm -rf "$CHROME_DIR" && mv "$CHROME_TEMP/chrome-headless-shell-linux64" "$CHROME_DIR"
        fi
        rm -rf "$CHROME_TEMP"
    fi
    [[ -x "$CHROME_DIR/chrome-headless-shell" ]] || echo 'Браузер для входа не установлен: аккаунты VK и MAX можно добавить вставкой записи MRTT.' >&2
fi
fi
export GOPATH=${GOPATH:-/var/cache/wdtt-build/go} GOCACHE=${GOCACHE:-/var/cache/wdtt-build/go-build}
export CARGO_HOME=${CARGO_HOME:-/root/.cargo} RUSTUP_HOME=${RUSTUP_HOME:-/root/.rustup}
install -d -m 700 /etc/wdtt /etc/wdtt/protocols
install -d /usr/local/lib/wdtt /usr/local/lib/wdtt/protocols
printf '%s\n' "$INSTALL_ROLE" >/etc/wdtt/role
if [[ "$INSTALL_ROLE" != panel ]]; then
# Ready-built cores from this installer's own sources (the Cores workflow), checked by SHA-256; built here only without them.
step "Загрузка ядер протоколов"
if ! python3 "$SOURCE_DIR/scripts/cores.py" fetch; then
if [[ ! -x /root/.cargo/bin/rustup ]]; then
    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.97.1
    install -d -m 700 /etc/wdtt && touch /etc/wdtt/rustup-installed
fi
/root/.cargo/bin/rustup toolchain install 1.97.1 --profile minimal
step "Сборка ядер протоколов"
for protocol in qwdtt wdtt-plus csqtt-2.1.9 csqtt-2.5.0 freeturn csqtt-2.5.3-community mrtt mdtt dnstt vaydns slipstream masterdns cottendns soar openflux olcrtc; do
    case "$protocol" in
        wdtt) ;;
        qwdtt|wdtt-plus|csqtt-2.1.9|csqtt-2.5.0|csqtt-2.5.3-community|freeturn|mrtt|mdtt) python3 "$SOURCE_DIR/scripts/build-protocols.py" "$protocol";;
        *) python3 "$SOURCE_DIR/scripts/build-edges.py" "$protocol";;
    esac
done
fi
fi
step "Сборка панели"
TEMP_BINARY=$(mktemp /tmp/wdtt-app.XXXXXX)
(cd "$SOURCE_DIR"; CGO_ENABLED=0 go build -trimpath -o "$TEMP_BINARY" ./cmd/wdtt)
install -m 755 "$TEMP_BINARY" /usr/local/bin/wdtt-app.new
mv /usr/local/bin/wdtt-app.new /usr/local/bin/wdtt-app
(cd "$SOURCE_DIR"; CGO_ENABLED=0 go build -trimpath -o "$TEMP_BINARY" ./cmd/wdtt-dns)
install -m 755 "$TEMP_BINARY" /usr/local/bin/wdtt-dns.new
mv /usr/local/bin/wdtt-dns.new /usr/local/bin/wdtt-dns
rm -f -- "$TEMP_BINARY"
install -m 755 "$SOURCE_DIR/scripts/protocols.py" "$SOURCE_DIR/scripts/edge_protocols.py" "$SOURCE_DIR/scripts/mrtt_runtime.py" "$SOURCE_DIR/scripts/fleet.py" "$SOURCE_DIR/scripts/frontend.py" "$SOURCE_DIR/scripts/preflight.py" /usr/local/lib/wdtt/
tar --exclude=.git --exclude=.task --exclude=graphify-out --exclude=__pycache__ -czf /usr/local/lib/wdtt/node-source.tar.gz -C "$SOURCE_DIR" .
install -m 755 "$SOURCE_DIR/scripts/wdtt-mtu-rules.sh" /usr/local/bin/wdtt-mtu-rules.sh
if [[ ! -x /usr/local/wdtt-xray/bin/xray-linux-amd64 ]]; then
    XRAY_TEMP=$(mktemp -d /tmp/wdtt-xray.XXXXXX)
    curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/v26.6.1/Xray-linux-${XRAY_ARCH}.zip" -o "$XRAY_TEMP/xray.zip"
    unzip -q "$XRAY_TEMP/xray.zip" -d "$XRAY_TEMP/files"
    install -d /usr/local/wdtt-xray/bin
    install -m 755 "$XRAY_TEMP/files/xray" /usr/local/wdtt-xray/bin/xray-linux-amd64
    for file in geoip.dat geosite.dat; do [[ ! -f "$XRAY_TEMP/files/$file" ]] || install -m 644 "$XRAY_TEMP/files/$file" /usr/local/wdtt-xray/bin/; done
fi
python3 "$SOURCE_DIR/scripts/local-install.py" migrate
systemctl stop wdtt wdtt-protocol-watch wdtt-fleet 2>/dev/null || true
SAVED_PORT=$(python3 -c 'import sqlite3,pathlib; p=pathlib.Path("/etc/wdtt/panel.db"); print(sqlite3.connect(p).execute("SELECT port FROM panel_config WHERE id=1").fetchone()[0] if p.exists() else 2860)')
export WDTT_BACKEND_PORT=$(python3 "$SOURCE_DIR/scripts/local-install.py" port "$SAVED_PORT")
export WDTT_PUBLIC_URL="http://127.0.0.1:$WDTT_BACKEND_PORT"
export WDTT_INITIAL_INBOUNDS=$(printf '%s\n' "${SELECTED[@]}" | python3 -c 'import sys; names=[n.strip() for n in sys.stdin]; print(",".join(n for n in names if n in ["wdtt","qwdtt","wdtt-plus","csqtt-2.1.9","csqtt-2.5.0","freeturn","csqtt-2.5.3-community","mrtt"]))')
export WDTT_INITIAL_PASSWORD=''
if [[ ! -f /etc/wdtt/panel.db ]]; then
    WDTT_INITIAL_PASSWORD=$(openssl rand -hex 16)
    printf 'admin\n%s\n' "$WDTT_INITIAL_PASSWORD" >/etc/wdtt/install-credentials
fi
/usr/local/bin/wdtt-app -init-panel
unset WDTT_INITIAL_PASSWORD
python3 - <<'PYCONFIG'
import json,os,sqlite3
from pathlib import Path
with sqlite3.connect('/etc/wdtt/panel.db') as db:
    db.execute("UPDATE wdtt_inbound SET server_host=CASE WHEN server_host='' THEN ? ELSE server_host END",(os.environ['WDTT_PUBLIC_IP'],))
p=Path('/etc/wdtt-xray/config.json');p.parent.mkdir(exist_ok=True)
if not p.exists():p.write_text(json.dumps({'log':{'loglevel':'warning'},'inbounds':[],'outbounds':[{'tag':'direct','protocol':'freedom','settings':{}},{'tag':'blocked','protocol':'blackhole','settings':{}}],'routing':{'rules':[]}}))
p=Path('/etc/wdtt/dns-router.json')
if not p.exists():p.write_text('{"zones":[],"routes":[]}')
PYCONFIG
step "Настройка служб"
cat >/etc/systemd/system/wdtt.service <<'UNIT'
[Unit]
Description=WDTT Panel and VPN
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/local/bin/wdtt-app -config-dir /etc/wdtt
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
case "$INSTALL_ROLE" in
    panel) sed -i 's|wdtt-app -config-dir|wdtt-app -panel-only -config-dir|' /etc/systemd/system/wdtt.service;;
    node) sed -i 's|wdtt-app -config-dir|wdtt-app -node-only -config-dir|' /etc/systemd/system/wdtt.service;;
esac
cat >/etc/systemd/system/wdtt-protocol@.service <<'UNIT'
[Unit]
Description=WDTT Panel protocol %i
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/wdtt/protocols.py run %i
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
KillMode=mixed
LimitNOFILE=1048576
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/wdtt-protocol-watch.service <<'UNIT'
[Unit]
Description=WDTT Panel protocol routing and limits
After=wdtt.service wdtt-xray.service
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/wdtt/protocols.py watch
Restart=on-failure
RestartSec=3
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/wdtt-xray.service <<'UNIT'
[Unit]
Description=WDTT Panel Xray routing
After=network-online.target
[Service]
ExecStart=/usr/local/wdtt-xray/bin/xray-linux-amd64 run -c /etc/wdtt-xray/config.json
Environment=XRAY_LOCATION_ASSET=/usr/local/wdtt-xray/bin
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/wdtt-edge@.service <<'UNIT'
[Unit]
Description=WDTT Panel original tunnel for %i
After=network-online.target wdtt-xray.service
Wants=network-online.target
[Service]
User=root
ExecStart=/usr/bin/python3 /usr/local/lib/wdtt/protocols.py edge-run %i
Restart=on-failure
RestartSec=3
TimeoutStopSec=10
KillMode=control-group
LimitNOFILE=65536
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/wdtt-dns.service <<'UNIT'
[Unit]
Description=WDTT authoritative DNS tunnel dispatcher
After=network-online.target
[Service]
ExecStart=/usr/local/bin/wdtt-dns -config /etc/wdtt/dns-router.json
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
UNIT
printf 'net.ipv4.ip_forward=1\nnet.ipv4.conf.all.rp_filter=0\n' >/etc/sysctl.d/90-wdtt-panel.conf
sysctl -p /etc/sysctl.d/90-wdtt-panel.conf
systemctl daemon-reload
python3 "$SOURCE_DIR/scripts/local-install.py" configure
if [[ "$INSTALL_ROLE" == panel ]]; then
    systemctl disable --now wdtt-xray wdtt-protocol-watch wdtt-dns 2>/dev/null || true
    systemctl enable --now wdtt
    systemctl restart wdtt
else
    systemctl enable --now wdtt wdtt-xray wdtt-protocol-watch
    systemctl restart wdtt wdtt-xray wdtt-protocol-watch
fi
for protocol in "${SELECTED[@]}"; do
    case "$protocol" in wdtt|dnstt|vaydns|slipstream|masterdns|cottendns|soar|openflux|olcrtc) continue;; esac
    if systemctl is-enabled --quiet "wdtt-protocol@$protocol"; then systemctl restart "wdtt-protocol@$protocol"; fi
done
if python3 -c 'import json,sys; s=json.load(open("/etc/wdtt/install-selection.json")); sys.exit(not bool(s["dns_zone"]))'; then
    systemctl enable --now wdtt-dns
    systemctl restart wdtt-dns
fi
printf '{"op":"seed-default"}\n' | python3 /usr/local/lib/wdtt/protocols.py
install -m 755 "$SOURCE_DIR/scripts/uninstall.py" /usr/local/lib/wdtt/uninstall.py
printf '#!/bin/sh\nexec python3 /usr/local/lib/wdtt/uninstall.py panel "$@"\n' >/usr/local/bin/wdtt-panel-uninstall
printf '#!/bin/sh\nexec python3 /usr/local/lib/wdtt/uninstall.py node "$@"\n' >/usr/local/bin/wdtt-node-uninstall
printf '#!/bin/sh\nexec python3 /usr/local/lib/wdtt/uninstall.py all "$@"\n' >/usr/local/bin/wdtt-uninstall
chmod 755 /usr/local/bin/wdtt-panel-uninstall /usr/local/bin/wdtt-node-uninstall /usr/local/bin/wdtt-uninstall
printf '#!/bin/sh\nexec /usr/local/bin/wdtt-app -create-node-key "$@"\n' >/usr/local/bin/wdtt-node-key
chmod 755 /usr/local/bin/wdtt-node-key
# Login and password on stdin, one per line; the running panel rereads them on SIGHUP, the VPN keeps running.
cat >/usr/local/bin/wdtt-panel-credentials <<'CREDENTIALS'
#!/bin/sh
set -e
/usr/local/bin/wdtt-app -set-credentials
if [ "$(cat /etc/wdtt/role)" != node ]; then systemctl kill --kill-whom=main -s HUP wdtt; fi
echo 'Логин и пароль панели изменены'
CREDENTIALS
chmod 755 /usr/local/bin/wdtt-panel-credentials
# Working copies of earlier installers.
rm -rf -- /opt/wdtt-panel-install.*
install -m 755 "$SOURCE_DIR/scripts/panel-firewall.py" /usr/local/lib/wdtt/panel-firewall.py
cat >/etc/systemd/system/wdtt-panel-firewall.service <<'UNIT'
[Unit]
Description=WDTT Panel protocol firewall
After=network-online.target ufw.service nftables.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/lib/wdtt/panel-firewall.py
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now wdtt-panel-firewall
systemctl restart wdtt-panel-firewall
cat >/etc/systemd/system/wdtt-fleet.service <<'UNIT'
[Unit]
Description=WDTT managed nodes and users
After=wdtt.service network-online.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/wdtt/fleet.py watch
Restart=on-failure
RestartSec=3
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
if [[ "$INSTALL_ROLE" == node ]]; then
    systemctl disable --now wdtt-fleet 2>/dev/null || true
else
    systemctl enable --now wdtt-fleet
    systemctl restart wdtt-fleet
fi
step "Публикация панели"
python3 /usr/local/lib/wdtt/frontend.py configure
python3 /usr/local/lib/wdtt/frontend.py info
echo 'Смена логина и пароля: wdtt-panel-credentials. Недостающий компонент добавляется повторной установкой с ролью panel или node.'
echo 'Удаление панели: wdtt-panel-uninstall. Ноды: wdtt-node-uninstall. Всей установки: wdtt-uninstall'
