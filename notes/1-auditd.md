# 1 · auditd: where the data comes from

## What it is

The Linux kernel has an **audit subsystem**. You give it rules ("tell me every
time anyone calls execve", "tell me when /etc/shadow is read"). When a rule
matches, the kernel writes records, and the **auditd** daemon saves them to
`/var/log/audit/audit.log`.

Why use it rather than shell history or syslog? Because it records what the
kernel *actually did*. An attacker can skip `.bash_history` by unsetting
HISTFILE, but they can't run a program without calling execve.

## Two kinds of rules (see `lab/audit.rules`)

**Syscall rules**: "log this system call":

```
-a always,exit -F arch=b64 -S execve,execveat -k exec
│  │      │    │            │                 └ key: a label you choose, copied into the record
│  │      │    │            └ which syscalls
│  │      │    └ filter: only 64-bit calls
│  │      └ check when the syscall *exits* (so we know if it succeeded)
│  └ always log (vs never = exclude)
└ append rule
```

**Watch rules**: "log access to this file or directory":

```
-w /etc/shadow -p rwa -k shadow      # r = read, w = write, a = attribute change, x = execute
```

A watch is really a syscall rule in disguise: the kernel logs any syscall that
touches that path with those permissions.

## Why `arch=b64` *and* `arch=b32`

Syscall **numbers** differ between architectures. On x86_64, execve is 59. In
the 32-bit table it is 11. A 64-bit kernel can still run 32-bit programs, and a
rule written for one table doesn't match calls from the other. An attacker
who knows you only watch b64 can run a 32-bit binary to get past you. That's
why the exec rule exists for both.

The parser only translates x86_64 numbers into names. Anything else stays a
raw number rather than a guess (`test_unknown_arch_keeps_raw_syscall_number`).

## Records and events

One syscall produces **several lines (records)**. They all share
`msg=audit(TIMESTAMP:SERIAL)`:

| Record | What it holds |
|---|---|
| `SYSCALL` | The call itself: number, success, pid, ppid, uids, exe, comm, key |
| `EXECVE` | The argument list (`argc`, `a0`, `a1`, …) |
| `CWD` | Working directory, which you need to resolve relative paths |
| `PATH` | One per path the call touched (`item=0`, `item=1` …), with `nametype` |
| `SOCKADDR` | The address passed to connect/bind, as raw hex bytes |
| `PROCTITLE` | The process's command line, at most 128 bytes |
| `EOE` | "End of event", only a marker |

Some events are a single record, like `USER_AUTH` and `USER_LOGIN`, which
come from PAM during logins.

## The ID fields: uid, euid, auid

| Field | Meaning | Example |
|---|---|---|
| `uid` | Real user | alice = 1001 |
| `euid` | Effective user, which decides permissions | 0 after sudo |
| `auid` | **Audit/login user**. Set once at login, and survives sudo and su. | Still 1001 after `sudo -i` |

`auid` is the investigator's best friend: whatever an attacker does with
sudo, the root shell still says "this came from alice's login."
`auid=4294967295` means *unset*: the process never came from a login. Daemons
look like this, and **so does a web shell**. A root shell with an unset auid,
whose parent is a web app, is a big red flag. You can see it in the
intrusion fixture.

## Encoding quirk

If a string contains a space, a double quote, a control character or
non-ASCII bytes, auditd writes it **hex-encoded with no quotes**. Otherwise
it writes it **in double quotes**:

```
a1="/etc/shadow"                      # plain
a2=6C73202D6C61                       # hex for "ls -la" (it has a space)
proctitle=636174002F6574632F736861646F77   # "cat\0/etc/shadow"; NUL separates arguments
```

The parser has to handle both. See 2-parser.md.

## Production cost (what the lab ignores)

The lab logs every execve and every connect. On a busy server that is a lot of
data, and the kernel can drop events when its backlog fills up (`-b` sets the
buffer, `-f` sets what happens on failure). Real deployments:
- exclude noisy, trusted programs (`-a never,exit ... -F exe=/usr/bin/xyz`)
- filter by `auid>=1000` for user activity, but that **hides web shells**
  (auid unset), so it's a trade-off, not a free win
- make rules immutable with `-e 2` at the end, so an attacker with root can't
  just delete the rules (changing them then needs a reboot)
- ship logs off the host quickly, because root can edit local logs

## Check yourself

1. Why does one `cat /etc/shadow` produce two separate events in the lab
   (hint: execve and openat)?
2. What's the difference between `-p wa` and `-p rwa` on a watch, and why does
   only `/etc/shadow` get `r`?
3. After `sudo -i`, what are uid, euid and auid for alice's root shell?
4. Why might filtering the connect rule to `auid>=1000` be a mistake?
5. What does `-e 2` protect against, and what does it cost you?

## Do it yourself

Add a watch for `/etc/ld.so.preload` (a known rootkit persistence file) with
key `preload` to `lab/audit.rules`, and write down which attack it catches
(ATT&CK T1574.006).
