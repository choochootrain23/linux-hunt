# 6 · Interview questions on linux-hunt

Cover the answer, say yours out loud, then compare. Your answer doesn't have to
match. It has to be **yours, specific, and honest about trade-offs**.

---

**Q: Walk me through the project in 30 seconds.**
> It reads Linux auditd logs, groups the raw records into events, and runs
> YAML detection rules for eight ATT&CK techniques, things like cron
> persistence, reverse shells and shadow file reads. For any alert it can trace
> the process tree up and down and build a timeline. Every rule has recorded
> attack logs it must catch and a normal-day log it must stay quiet on, and CI
> runs that on every push.

**Q: Why auditd and not, say, shell history or an EDR?**
> History is written by the shell, so an attacker controls it. auditd records
> syscalls in the kernel, so you can't run a program without execve showing
> up. An EDR would be better in production. auditd is built in and open, and
> I wanted to understand the raw data an EDR is built on.

**Q: What was the hardest part?**
> Pick one you really worked through. Good candidates: pid reuse in the
> tracer, the LH-002 triple-alert bug, or auditd's hex encoding (strings
> versus numeric arguments).

**Q: Tell me about a bug.**
> The UID-0 rule raised three alerts for one useradd. The rule matched
> exe=useradd and a cmdline with `-u 0`, but useradd's later openat calls on
> /etc/passwd and /etc/shadow carry the same exe and, through PROCTITLE, the
> same cmdline. My fixture tests compare *exact* alert lists, so the extra two
> failed the build. The fix was to limit cmdline matching to exec events, and
> I applied the same fix to three other rules.

**Q: Why write your own rule engine?**
> To learn what one does, and because it's small: a matcher plus a
> recursive-descent parser for the condition. I deliberately didn't use eval,
> since rule files are input. The cost: no correlation or aggregation. If I
> scaled it, I'd keep Sigma-style YAML and use pySigma to compile to SQL.

**Q: How do you know your rules work?**
> Each has attack fixtures that must trigger exactly the expected events and a
> baseline that must stay silent. I check the tests can fail by removing a
> filter and watching the baseline test break. The weakness is that the
> fixtures are synthetic so far, generated in auditd's format. The next step is
> real captures from the lab VM, which I'll treat as the ground truth.

**Q: How would an attacker get past you?**
> Plenty of ways, and I can name them per rule. `history -c` is a shell
> built-in, so it's never an execve. An interactive `curl | sh` is two
> separate execs. systemd timers aren't cron. Reading `/var/backups/shadow.bak`
> avoids the watch on /etc/shadow. And if they get root they can stop auditd
> or edit rules, which is why production uses `-e 2` and ships logs off the
> host immediately.

**Q: What would break first with 100× more data?**
> Memory. The parser and tracer hold every event in RAM, and detection is
> O(events × rules). I'd stream events through the rules, store parsed events
> in columnar storage like Parquet or DuckDB keyed by host and pid, and only
> build the process index on demand for a time window around the alert. For a
> fleet, logs need shipping (auditd's audisp plugins, or Vector) to a central
> store.

**Q: Explain a false-positive trade-off you made.**
> LH-007 allowlists login tools that read /etc/shadow. A longer list means
> fewer false positives, but every entry is a tool an attacker could hide
> behind. I filter on the full exe path, not `comm`, because comm can be set by
> the process itself.

**Q: What does auid tell you that uid doesn't?**
> auid is set at login and survives sudo and su, so a root shell still shows
> which human started it. In my intrusion scenario the root shell has *no*
> auid, meaning no one logged in. That points to a service (the web app) as
> the entry point.

**Q: Threat model your own tool.** (Links to project 03.)
> Inputs are logs and rule files. Logs could be attacker-influenced: command
> lines are attacker-chosen strings, so I never eval anything and regex
> patterns come only from rules. A huge or crafted log could exhaust memory,
> which is a denial of service on the analyst's machine. Rules use
> yaml.safe_load. The real trust problem is upstream: if the attacker has root
> on the host, the logs themselves can't be trusted after that point.

**Q: If you had another month?**
> Real VM captures first. Then correlation rules (sequences like "curl then sh
> from the same parent within one second"), Zeek network logs joined to
> processes, and logging exit_group so the tracer can handle orphaned
> processes properly.

---

## Questions to ask *them*
- What does a typical investigation look like for the team, from alert to close?
- How much detection logic lives in code you write versus vendor tools?
- How do you measure whether a detection is good?
