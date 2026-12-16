#!/usr/bin/env bash
set -e

export AGENT_NAME="${AGENT_NAME:-juice-shop-gateway}"
export TARGET_APP="${TARGET_APP:-owasp-juice-shop}"
export LISTEN_PORT="${LISTEN_PORT:-8085}"
export UPSTREAM_URL="${UPSTREAM_URL:-http://juice-shop:3000}"
export ACCESS_LOG_PATH="${ACCESS_LOG_PATH:-/var/log/nginx/${AGENT_NAME}-access.json}"
export APP_LOG_PATH="${APP_LOG_PATH:-}"

mkdir -p /var/log/nginx
touch "${ACCESS_LOG_PATH}" "/var/log/nginx/${AGENT_NAME}-error.log"
chmod 644 "${ACCESS_LOG_PATH}" "/var/log/nginx/${AGENT_NAME}-error.log"

if [ -n "${APP_LOG_PATH}" ]; then
  mkdir -p "$(dirname "${APP_LOG_PATH}")"
  touch "${APP_LOG_PATH}"
  chmod 644 "${APP_LOG_PATH}"
  export EXTRA_LOCALFILE_BLOCK="  <localfile>
    <log_format>json</log_format>
    <location>${APP_LOG_PATH}</location>
  </localfile>"
else
  export EXTRA_LOCALFILE_BLOCK=""
fi

envsubst '${AGENT_NAME} ${TARGET_APP} ${LISTEN_PORT} ${UPSTREAM_URL} ${ACCESS_LOG_PATH}' \
  < /etc/nginx/nginx.conf.template > /etc/nginx/nginx.conf

envsubst '${AGENT_NAME} ${ACCESS_LOG_PATH} ${EXTRA_LOCALFILE_BLOCK}' \
  < /var/ossec/etc/ossec.conf.template > /var/ossec/etc/ossec.conf

echo "[${AGENT_NAME}] Waiting for wazuh-manager:1515..."
for i in $(seq 1 60); do
  if (echo >/dev/tcp/wazuh-manager/1515) 2>/dev/null; then
    echo "[${AGENT_NAME}] wazuh-manager:1515 is reachable."
    break
  fi
  sleep 2
done

if [ ! -s /var/ossec/etc/client.keys ]; then
  echo "[${AGENT_NAME}] Enrolling Wazuh Agent (${AGENT_NAME})..."
  /var/ossec/bin/agent-auth -m wazuh-manager -p 1515 -A "${AGENT_NAME}" || true
fi

echo "[${AGENT_NAME}] Starting Wazuh Agent (${AGENT_NAME})..."
/var/ossec/bin/wazuh-control start || true

echo "[${AGENT_NAME}] Starting Nginx proxy on :${LISTEN_PORT} -> ${UPSTREAM_URL} (target=${TARGET_APP})..."
exec nginx -g "daemon off;"
