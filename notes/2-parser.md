# 2 · The parser (`linux_hunt/parser.py`)

## Job

Turn this:

```
type=SYSCALL msg=audit(1796655798.165:1015): arch=c000003e syscall=257 ... pid=2120 exe="/usr/bin/cat" key="shadow"
type=CWD msg=audit(1796655798.165:1015): cwd="/srv/app"
type=PATH msg=audit(1796655798.165:1015): item=0 name="/etc/shadow" ... nametype=NORMAL
type=PROCTITLE msg=audit(1796655798.165:1015): proctitle=636174002F6574632F736861646F77
type=EOE msg=audit(1796655798.165:1015):
```

into one `Event` whose `fields` look like:

```python
{"type": "SYSCALL", "syscall": "openat", "pid": 2120, "exe": "/usr/bin/cat",
 "key": "shadow", "paths": ["/etc/shadow"], "cmdline": "cat /etc/shadow", ...}
```

Rules and the tracer only ever read `fields`. They never see raw records.
That separation is the most important design choice in the parser: **all
format weirdness is handled in one place.**

## Walk-through

### Step 1: `parse_line`, one line into a `Record`
- `_HEADER` regex pulls out type, timestamp and serial.
- The ENRICHED part (after the `\x1d` byte) is split off. Ubuntu's default
  `log_format = ENRICHED` appends readable names like `UID="alice"`. Those keys
  are UPPERCASE, so they never overwrite the raw lowercase ones.
- `_PAIR` regex finds `key=value`, where the value is `"quoted"`, `'quoted'`
  or a bare token.
- `_clean_value` decides what each value means:
  - quoted, so strip the quotes
  - `(null)`, so `None`
  - unquoted **and** a string field (name, cwd, exe, proctitle, EXECVE aN…),
    so hex-decode it
  - anything else is left alone. **This matters:** SYSCALL's `a0=2f` is a
    number. If we hex-decoded every unquoted value, `2f` would become `/`.
    That's why `_STRING_FIELDS` exists (`test_numeric_hex_arguments_are_not_decoded`).
- USER_* records nest their details inside `msg='op=... acct="alice" ...'`.
  We parse the inside again (a recursive call) and merge it in.

### Step 2: `parse_lines`, grouping records into events
- Group by `(timestamp, serial)` in a dict.
- **Why not "a new event starts when the serial changes"?** Because under load,
  records from different CPUs can interleave. Grouping by key is correct in
  both cases (`test_interleaved_records_still_group_correctly`).
- **Why include the timestamp in the key?** The serial is a kernel counter
  that starts again from scratch after a reboot. A log that spans a reboot (or
  several log files joined together) can contain the same serial twice
  (`test_same_serial_different_timestamp_are_different_events`).
- Python dicts keep insertion order, so events come out in first-seen order.
- Known trade-off: everything is held in memory. That's fine for a lab log,
  not for 50 GB. See "What would break at 100×" in 6-interview-qa.md.

### Step 3: `_flatten`, building `fields`
- `main` is the SYSCALL record if there is one, otherwise the first record.
- `syscall` number becomes a name, **only if arch is x86_64**.
- `mode` for chmod-family calls: the mode is a *hex argument*, but which
  argument differs (`chmod(path, mode)` uses a1, `fchmodat(dirfd, path, mode)`
  uses a2). Decoded to octal text such as `"4755"`, so a rule can spot setuid
  with a regex.
- `argv` and `cmdline` come from EXECVE when present (complete and exact),
  otherwise from PROCTITLE, which is **cut off at 128 bytes**. That cutoff is
  why rules that match on cmdline are restricted to exec events (3-rules.md).
- `paths`: PATH names, with relative names joined to CWD, and **PARENT items
  skipped**. When you create `/etc/cron.d/x`, the kernel logs both
  `/etc/cron.d/` (PARENT) and `/etc/cron.d/x` (CREATE). The parent directory
  adds noise without adding information.
- `decode_sockaddr`: the address is a raw C `struct sockaddr` in hex:
  - bytes 0–1: family, in **little-endian** (host byte order on x86)
  - AF_INET (2): bytes 2–3 port in **big-endian** (network byte order), bytes 4–7 IPv4
  - AF_INET6 (10): port at 2–3, address at 8–23
  - AF_UNIX (1): a file path

  Mixing the two byte orders is a classic bug, and the tests pin both down.

## Things the parser deliberately does *not* do
- It doesn't validate that an event is "complete". Partial events still
  produce fields; missing fields simply never match a rule.
- It doesn't map uid to a username. That's what the ENRICHED fields are for.
- It doesn't handle non-x86_64 syscall tables.

## Check yourself
1. Why is `exe="/usr/bin/cat"` quoted but `a2=6C73202D6C61` not?
2. Why is grouping by `(ts, serial)` safer than "read until EOE"?
3. Where does `cmdline` come from for an openat event, and what's its weakness?
4. Decode by hand: `saddr=02001F90C0A8380A0000000000000000`. (Answer:
   AF_INET, port 0x1F90 = 8080, IP C0.A8.38.0A = 192.168.56.10.)
5. Why are PARENT path items dropped?

## Do it yourself
Add the `uid` to a username mapping: if the event has the enriched `AUID`
field, copy it into `fields["auser"]`. Write the test first.
