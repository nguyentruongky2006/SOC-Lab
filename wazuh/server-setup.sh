#!/usr/bin/env bash
# Runs inside the Wazuh VM as root. Installs the custom rules and lowers the indexer heap for a small host.
set -euo pipefail
RULES=/var/ossec/etc/rules/local_rules.xml
JVM=/etc/wazuh-indexer/jvm.options
HEAP=${HEAP:-1536m}
STAMP=$(date +%Y%m%d-%H%M%S)

cp -p "$RULES" "$RULES.bak-$STAMP"
install -o wazuh -g wazuh -m 660 /tmp/local_rules.xml "$RULES"
if ! /var/ossec/bin/wazuh-analysisd -t; then
  cp -p "$RULES.bak-$STAMP" "$RULES"
  echo "Rule validation failed. The previous rules were put back." >&2
  exit 1
fi
install -o root -g root -m 755 /tmp/export-alerts.sh /usr/local/sbin/soc-lab-export
# Lets the evidence script run this one read-only export without a password.
echo 'wazuh-user ALL=(root) NOPASSWD: /usr/local/sbin/soc-lab-export' > /etc/sudoers.d/90-soc-lab
chmod 440 /etc/sudoers.d/90-soc-lab
visudo -cf /etc/sudoers.d/90-soc-lab >/dev/null || { rm -f /etc/sudoers.d/90-soc-lab; echo "sudoers check failed" >&2; exit 1; }
systemctl restart wazuh-manager
echo "Custom rules loaded."

if ! grep -q "^-Xmx$HEAP" "$JVM"; then
  cp -p "$JVM" "$JVM.bak-$STAMP"
  sed -i -E "s/^-Xms.*/-Xms$HEAP/; s/^-Xmx.*/-Xmx$HEAP/" "$JVM"
  systemctl restart wazuh-indexer
  echo "Indexer heap set to $HEAP."
fi
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard
free -m
