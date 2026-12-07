#!/usr/bin/env bash
# Normal admin activity. linux-hunt should raise NO alerts on this capture.
# Usage (inside the lab VM):  sudo bash lab/baseline.sh
source "$(dirname "$0")/common.sh"
require_root
require_lab
capture_start

step "everyday commands"
ls -la / > /dev/null
git --version || true
python3 -c 'print("hello")'
uname -a

step "package install (dpkg writes cron files and setuid binaries)"
apt-get install -y --reinstall sysstat

step "normal user management"
useradd -m -u 1050 lhbob
passwd -l lhbob          # writes /etc/shadow via passwd: expected
userdel -r lhbob

step "ordinary chmod and deletes"
tmp=$(mktemp -d)
echo 'echo hi' > "$tmp/deploy.sh"
chmod 755 "$tmp/deploy.sh"
rm -rf "$tmp"

step "downloads that are NOT piped into a shell"
curl -s -o /dev/null https://example.com || true

step "an SSH key pair (not authorized_keys)"
ssh-keygen -q -t ed25519 -N '' -f /tmp/lh-key && rm -f /tmp/lh-key /tmp/lh-key.pub

step "cron jobs running (run-parts) - running isn't writing"
run-parts --report /etc/cron.daily || true

capture_end baseline
