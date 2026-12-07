#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="$(uname -m)"
BIN="$DIR/dist/wgmesh-freebsd-${ARCH}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERRO: execute como root." >&2
    exit 1
fi
if [ ! -f "$BIN" ]; then
    echo "ERRO: binario $BIN nao encontrado." >&2
    exit 1
fi

echo "==> Instalando binario /usr/local/bin/wgmesh..."
install -m 755 "$BIN" /usr/local/bin/wgmesh

echo "==> Instalando arquivos MVC e configd..."
cp -R "$DIR/plugin-wgmesh/usr/local/." /usr/local/

echo "==> Limpando caches de menu/ACL/templates do OPNsense..."
rm -rf /usr/local/opnsense/mvc/app/cache/* 2>/dev/null || true
rm -f /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /tmp/volt_*.php 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json 2>/dev/null || true

echo "==> Recarregando configd e WebGUI..."
service configd restart || true
/usr/local/sbin/pluginctl -c webgui || true

echo "==> WireGuard Mesh Manager instalado! Recarregue a WebGUI (F5) e acesse VPN > WireGuard Mesh Manager."
/usr/local/bin/wgmesh version
