#!/bin/sh
set -e
if [ "$(id -u)" -ne 0 ]; then
    echo "ERRO: execute como root." >&2
    exit 1
fi
echo "==> Removendo apenas os arquivos do plugin WireGuard Mesh Manager (config.xml preservado)..."
rm -f /usr/local/bin/wgmesh
rm -f /usr/local/opnsense/service/conf/actions.d/actions_wgmesh.conf
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/WGMesh
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/WGMesh
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/WGMesh
rm -rf /usr/local/opnsense/mvc/app/cache/* 2>/dev/null || true
rm -f /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json /tmp/volt_*.php 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json 2>/dev/null || true
service configd restart || true
/usr/local/sbin/pluginctl -c webgui || true
echo "==> WireGuard Mesh Manager removido."
