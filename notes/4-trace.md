# 4 · The tracer (`linux_hunt/trace.py`)

## Job

An alert says "pid 2120 read /etc/shadow". An investigator's next questions are:
1. **Where did it come from?** (ancestors)
2. **What else happened under it?** (descendants)
3. **In what order?** (timeline)

```
python -m linux_hunt trace tests\fixtures\intrusion.log --pid 2104
```
shows the web app at the top, then `sh -c curl ... | sh`, then the reverse
shell, then sudo/find becoming a root shell, then every root action, with
alerts flagged `<-- LH-00X` in the timeline. Run it now and read the output
before the code.

## Core problem: a pid is not a process

Linux reuses pid numbers after processes exit. In a day-long log, pid 2120
can be `cat /etc/shadow` at 15:03 and `logrotate` at 15:33. If we treated pid
as identity, the trace would merge an attacker's command with a cron job.
That's a wrong conclusion in an incident report.

So `ProcessIndex` splits each pid into **instances**:

| Event seen for pid P | Meaning | What we do |
|---|---|---|
| Same ppid as the current instance | Same process | Add to current instance |
| `execve` | Same process, new program (exec replaces the program, keeps the pid) | Add to current instance; the label becomes the new cmdline |
| **Different ppid** | A different process got this pid | Start a new instance |
| After an `exit_group` from P | The old process died | Start a new instance |

`ProcessIndex.at(pid, ts)` returns the instance that was alive at `ts`: the
newest one that started at or before it. The parent of a process is looked up
**at the child's start time**, so even the parent pid being reused is handled
(`test_parent_picked_by_time_when_parent_pid_reused`).

### Known weaknesses (say these before the interviewer does)
- **Orphans:** if a parent dies, Linux re-parents the child to pid 1 (or a
  "subreaper"). Our rule "different ppid means a new process" would wrongly
  split it. A fix is to also log `exit_group` and only allow a ppid change to
  1 after the old parent's exit.
- **No fork events:** we don't log `clone`/`fork`, so a process that forks but
  never execs (like `sshd`'s per-connection children) only appears if it does
  something we log. That's why alice's shell says "parent not in log". Logging
  clone would fix it but is very noisy.
- **First-seen ≠ start time:** a process that started before logging began
  gets the time of its first logged event.
- **In-memory:** the index holds every event. Fine for hours of lab logs; for
  weeks you would index by (host, pid) in a database.

## Walk-through
- `ProcessIndex.__init__`: sort events by `(ts, serial)`, then `_add` each one,
  then `_link_parents`.
- `_add`: the instance rules from the table above.
- `_link_parents`: for every instance, `parent = at(ppid, my_start)`.
- `ancestors_of`: walk `.parent` upward. The `seen` set guards against a
  cycle, which bad data could create, so it can never loop forever.
- `descendants_of`: depth-first search over `.children` with an explicit
  stack, not recursion. A fork bomb's tree could hit Python's recursion limit.
  (`render_tree` *does* recurse, but only for display.)
- `trace`: target + descendants, then merge all their events into one sorted
  timeline.
- `render`: text output. The CLI also runs the rules and passes
  `{serial: [rule ids]}` so alerting events are flagged inline.

## Investigator reading of the intrusion trace
Practise telling this story from the output, because it's the "walk me
through an investigation" answer:
1. **auid unset all the way down.** No human logged in, so it came through a
   service.
2. Top ancestor is `python3 /srv/app/app.py` running as uid 33 (www-data),
   so the entry point is the web app. Likely command injection.
3. The `sh -c curl ... | sh` child is the dropper (LH-005), and the connect to
   :4444 is the callback (LH-004).
4. `sudo -l` then `sudo find ... -exec /bin/sh -p`: www-data was allowed to
   run find as root, a GTFOBins privilege escalation. **The root cause is the
   sudo rule**, not just the web bug.
5. Root actions: shadow read (LH-007), backdoor account (LH-002),
   authorized_keys (LH-006), cron (LH-001), setuid bash copy (LH-008), history
   wiped (LH-003).
6. **Scope:** all five persistence mechanisms must be removed. Credentials in
   /etc/shadow must be treated as stolen, so reset passwords. Look for other
   hosts contacted from 198.51.100.23.

## Check yourself
1. Why does `exec` *not* start a new process instance?
2. How does `trace --pid 2120` know there were two different processes?
3. What would go wrong with orphaned processes, and how would you fix it?
4. Why use an explicit stack in `descendants_of`?
5. What does `auid=4294967295` on a root shell tell you?

## Do it yourself
Add `--depth N` to `trace` to limit how many levels of descendants are shown.
Write a test using the intrusion fixture (depth 1 from 2104 should show 2110
to 2113, but not 2115).
