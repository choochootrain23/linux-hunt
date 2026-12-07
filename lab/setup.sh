#!/usr/bin/env bash
# Prepare a throwaway Ubuntu VM as the linux-hunt lab.
# Usage (inside the VM):  sudo bash lab/setup.sh
source "$(dirname "$0")/common.sh"
require_root

apt-get update
apt-get install -y auditd curl netcat-openbsd

rules=/etc/audit/rules.d/linux-hunt.rules
cp "$LAB_DIR/audit.rules" "$rules"
mkdir -p /root/.ssh && chmod 700 /root/.ssh
for home in /home/*/; do
  user=$(basename "$home")
  id "$user" &>/dev/null || continue
  install -d -m 700 -o "$user" -g "$user" "${home}.ssh"
  echo "-w ${home}.ssh/ -p wa -k ssh_keys" >> "$rules"
done
chmod 640 "$rules"

augenrules --load
touch "$MARKER"

echo
auditctl -l
echo
echo "Lab ready. Next: sudo bash lab/baseline.sh, then sudo bash lab/attacks.sh"
