FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && \
    apt-get install -y -qq ca-certificates curl gnupg nginx procps gettext-base && \
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg && \
    chmod 644 /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list && \
    apt-get update -qq && \
    WAZUH_MANAGER="wazuh-manager" apt-get install -y -qq wazuh-agent=4.9.2-1 && \
    rm -rf /var/lib/apt/lists/*

COPY nginx.conf.template /etc/nginx/nginx.conf.template
COPY ossec.conf.template /var/ossec/etc/ossec.conf.template
COPY entrypoint.sh /entrypoint.sh
RUN tr -d '\r' < /entrypoint.sh > /entrypoint.sh.lf && mv /entrypoint.sh.lf /entrypoint.sh && chmod +x /entrypoint.sh

EXPOSE 8085 8086
ENTRYPOINT ["/entrypoint.sh"]
