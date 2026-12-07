# Lab (milestone M1)

Scripts to run inside a **throwaway Ubuntu 24.04 VM** (Hyper-V or VirtualBox).
Audit logging needs the real kernel's audit subsystem, which Docker
containers and WSL2 generally can't use.

| File | What it does |
|---|---|
| `audit.rules` | What auditd records, and why (comments inside) |
| `setup.sh` | Installs auditd, loads the rules, adds `~/.ssh` watches, marks the VM as a lab |
| `baseline.sh` | Normal admin activity; capture should raise **no** alerts |
| `attacks.sh` | One safe simulation per rule (all traffic to 127.0.0.1, undone afterwards) |
| `common.sh` | Shared helpers: root check, lab check, capture only the new log lines |
| `synth_fixtures.py` | Writes the **synthetic** fixtures in `tests/fixtures/` used until you have real ones |

```bash
sudo bash lab/setup.sh
sudo bash lab/baseline.sh      # -> lab/captures/baseline-<time>.log
sudo bash lab/attacks.sh       # -> lab/captures/attacks-<time>.log
python -m linux_hunt detect lab/captures/attacks-*.log
python -m linux_hunt detect lab/captures/baseline-*.log
```

**Status:** these scripts haven't been run on a VM yet. Expect to fix small
things the first time (package names, paths). Each fix is something you can
talk about.

After a real capture works: review it (it contains your VM's hostnames and
usernames), copy it into `tests/fixtures/real_*.log`, and add its expected
alerts to `tests/fixtures/expected.json` by hand.
