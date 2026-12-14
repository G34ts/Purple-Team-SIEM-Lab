#!/usr/bin/env bash
set -e

mkdir -p /var/log/nginx
touch /var/log/nginx/access.json /var/log/nginx/error.log
chmod 644 /var/log/nginx/access.json /var/log/nginx/error.log

echo "[siem-gateway] Waiting for wazuh-manager:1515..."
for i in $(seq 1 60); do
  if (echo >/dev/tcp/wazuh-manager/1515) 2>/dev/null; then
    echo "[siem-gateway] wazuh-manager:1515 is reachable."
    break
  fi
  sleep 2
done

if [ ! -s /var/ossec/etc/client.keys ]; then
  echo "[siem-gateway] Enrolling Wazuh Agent (juice-shop-gateway)..."
  /var/ossec/bin/agent-auth -m wazuh-manager -p 1515 -A juice-shop-gateway || true
fi

echo "[siem-gateway] Starting Wazuh Agent..."
/var/ossec/bin/wazuh-control start || true

echo "[siem-gateway] Starting Nginx proxy on :8085 -> juice-shop:3000..."
exec nginx -g "daemon off;"
