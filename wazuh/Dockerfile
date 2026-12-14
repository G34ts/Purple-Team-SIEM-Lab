FROM wazuh/wazuh-manager:4.9.2

# Bake custom MITRE ATT&CK rules directly into Wazuh's permanent template so 0-wazuh-init
# initializes /var/ossec/etc/ossec.conf cleanly without bind-mount shadowing.
COPY local_rules.xml /var/ossec/data_tmp/permanent/var/ossec/etc/rules/local_rules.xml
RUN tr -d '\r' < /var/ossec/data_tmp/permanent/var/ossec/etc/rules/local_rules.xml > /tmp/lr.xml && \
    mv /tmp/lr.xml /var/ossec/data_tmp/permanent/var/ossec/etc/rules/local_rules.xml && \
    chown wazuh:wazuh /var/ossec/data_tmp/permanent/var/ossec/etc/rules/local_rules.xml && \
    chmod 644 /var/ossec/data_tmp/permanent/var/ossec/etc/rules/local_rules.xml
