# 3 · Rules and the rule engine

## Part A: the engine (`linux_hunt/rules.py`)

### The format: a small subset of Sigma
```yaml
detection:
  selection:              # a named group of matchers
    paths: /etc/shadow    #   different keys: AND
  filter_auth_tools:
    exe: [/a, /b]         #   a list of values: OR
  condition: selection and not filter_auth_tools
```
This is how Sigma works too. The real Sigma ecosystem uses converters
(pySigma) to turn rules into Splunk, Elastic or SQL queries. Ours just
evaluates the rule in Python, one event at a time.

### Why write an engine instead of using pySigma?
Say this in interviews:
- **I wanted to understand what a detection engine does**, and it's about
  250 lines.
- pySigma *converts* rules into a query language for a backend I don't have.
  A local evaluator needs no SIEM.
- The trade-off: no correlation, no aggregation ("5 failures in 1 minute"),
  and no `1 of selection_*` shortcuts. The upgrade path (later/README.md) is
  to keep the Sigma-style YAML and switch to pySigma with a DuckDB backend.

### Matching (`Matcher`)
- `field|modifier`: equals (default), contains, startswith, endswith, re.
- **List fields** (paths, argv): true if *any* item matches. One openat with
  `/etc/shadow` anywhere in its paths is enough.
- A **missing field never matches**. A connect event has no `paths`, so a
  `paths` matcher is false, never an error. That makes rules safe to run on
  every event type.
- Values are compared as **strings** (`uid: 0` in YAML is the int 0 but
  compares as "0"). That's simple and predictable.
- **Case-sensitive**, unlike Sigma's default. Linux paths are case-sensitive:
  `/etc/Shadow` is a different file.
- Regexes are compiled **once at load time**. A bad regex fails when you load
  the rules, not at 3 a.m. while processing logs.

### Condition parsing: why not `eval()`?
The lazy way is to turn `"a and not b"` into Python and `eval` it. But rule
files are *input*. A rule containing `__import__('os').system(...)` would run
code. That's an injection bug in a security tool, which is embarrassing.

So `_ConditionParser` is a **recursive-descent parser** with three levels, one
per precedence:
```
expr   := term ("or" term)*          lowest:  or
term   := factor ("and" factor)*              and
factor := "not" factor | "(" expr ")" | NAME   highest: not, brackets, names
```
Each function calls the next-higher level, so `and` binds tighter than `or`
without any special code. The output is a small tree of tuples, evaluated by
`_evaluate` with **short-circuiting** (if the left side of an `and` is false,
skip the right).

Draw this on paper: `a or b and not c` becomes `("or", a, ("and", b, ("not", c)))`.

### Validation at load time
`load_rule` rejects: missing keys, an unknown level, an unknown modifier, a
bad regex, an empty selection, a condition naming a selection that doesn't
exist, and duplicate rule ids. **Principle: fail loudly at load, never
silently at match time.** A rule that silently never matches is the worst
kind of bug in detection engineering, because you think you're covered.

`yaml.safe_load` rather than `yaml.load`: plain `load` can build arbitrary
Python objects from tags in the file. Same reason as not using eval.

## Part B: the rules

For each rule, know four things: **what attack**, **what signal**, **what
false positives**, and **how an attacker evades it**.

| Rule | Signal | False positives | Evasion |
|---|---|---|---|
| **LH-001** cron (T1053.003) | Write to `/etc/cron*` or `/var/spool/cron/` (watch `-p wa`) | `crontab -e`, config management | systemd timers, `~/.config/systemd/user`, `at` jobs |
| **LH-002** UID 0 user (T1136.001) | `useradd/usermod -u 0`, or `/etc/passwd` written by a non-account tool | Almost none | Change an *existing* account's uid with a tool we don't list; edit with `vipw` (filtered!) |
| **LH-003** history (T1070.003) | rm/shred/ln/truncate of `*_history`, or unlink/rename/truncate syscalls on it | Users clearing their own history | **`history -c` and `unset HISTFILE` are shell built-ins: no execve, invisible.** Prevent it rather than detect it: `HISTFILE` readonly, or log commands through auditd's TTY logging (pam_tty_audit) |
| **LH-004** reverse shell (T1059.004) | (1) known one-liner patterns in an exec; (2) **a shell binary calling connect() to an IP** | Health-check scripts using `/dev/tcp` | Use python, perl or socat (pattern list only); then (2) misses it, because the connecting process isn't a shell |
| **LH-005** curl\|sh (T1105) | `curl/wget ... \| sh` inside one command line | rustup, Homebrew installers | **Interactive pipes**: the shell sets up the pipe, so curl and sh are two exec events with no `\|` in either. Needs a rule spanning two events: "siblings with the same parent, within 1 s" |
| **LH-006** authorized_keys (T1098.004) | Write to `*/.ssh/authorized_keys` | Users adding their own key, cloud-init | `AuthorizedKeysFile` pointing elsewhere in `sshd_config` |
| **LH-007** shadow (T1003.008) | `/etc/shadow` opened by anything not on the auth-tool allowlist | Backup software | Read a copy that isn't watched: Ubuntu keeps `/var/backups/shadow.bak`! Or read the raw disk (`debugfs`, `dd` on the block device). Renaming a tool doesn't help, though: a copy at `/tmp/unix_chkpwd` has a different full exe path, so the filter doesn't let it through |
| **LH-008** setuid / sudoers (T1548.001, .003) | chmod with mode 4xxx–7xxx; write under `/etc/sudoers*` not by visudo or dpkg | Packages, config management | `setcap` capabilities instead of setuid; editing with visudo (filtered) |

### A bug the tests caught (a good interview story)
The first version of LH-002 matched `exe` ending in `/useradd` **and** a
cmdline containing `-u 0`. In the intrusion fixture one `useradd` raised
**three** alerts. Why? useradd then opened `/etc/passwd` and `/etc/shadow`, and
those openat events have the *same exe* and the *same cmdline* (from
PROCTITLE). Fix: command-line selections require
`syscall: [execve, execveat]`, applied to LH-002 through LH-005. Lesson:
**know which event types a field appears on.** The exact-match fixture test
(no extra alerts allowed) is what caught it. A looser "did it fire at least
once" test would have hidden it.

### Allowlists versus denylists
LH-007 is an **allowlist** ("anything except these tools"). LH-004's command
patterns are a **denylist** ("these known-bad strings"). Allowlists catch
unknown attacks but need maintenance and cause false positives. Denylists are
quiet but miss anything new. Good detection layers both, which is why LH-004
also has the behaviour check.

### Filters on `exe` and why they're trustworthy-ish
Filters use the **full exe path** from the kernel, not `comm`. `comm` is
set by the process itself (`prctl(PR_SET_NAME)`) and can be faked freely.
`exe` is the real binary. It can still be abused if an attacker can *write*
to `/usr/bin` (then they're root anyway), or if an allowlisted tool can be
made to do the bad thing (for example, `dpkg -i` of a malicious package writes
cron files under dpkg's name). Say this out loud: filters are holes you
chose on purpose.

## Check yourself
1. Draw the tree for `(selection_setuid or selection_sudoers) and not filter_tools`.
2. Why is `eval()` dangerous here, if you write the rules yourself?
3. Why does LH-004 have two selections, and which one is more robust?
4. Why can't LH-005 catch `curl x | sh` typed into an interactive shell?
5. What happens if someone writes `exe|lowercase: x` in a rule?

## Do it yourself
Write **LH-009**: a program executed from `/tmp`, `/var/tmp` or `/dev/shm`
(ATT&CK T1059 / staging). Add an attack in `rule_fixtures()` in
`lab/synth_fixtures.py`, add a normal case to `baseline()` if you can think
of one, regenerate, and get the tests green. `test_every_rule_has_its_own_attack_fixture`
will remind you if you forget.
