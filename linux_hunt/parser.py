"""Turn raw auditd log lines into one Event per audit event.

auditd writes one *event* as several *records* (lines). Every record of the
same event shares the header ``msg=audit(<timestamp>:<serial>)``. Example:

    type=SYSCALL msg=audit(1733560000.123:812): arch=c000003e syscall=59 ...
    type=EXECVE  msg=audit(1733560000.123:812): argc=2 a0="cat" a1="/etc/shadow"
    type=CWD     msg=audit(1733560000.123:812): cwd="/home/alice"
    type=PATH    msg=audit(1733560000.123:812): item=0 name="/usr/bin/cat" ...
    type=PROCTITLE msg=audit(1733560000.123:812): proctitle=636174002F6574632F736861646F77

This module:
  1. parses each line into (record_type, timestamp, serial, fields)
  2. groups records with the same (timestamp, serial) into one Event
  3. flattens the interesting fields into ``Event.fields`` so rules can match on
     plain names such as ``exe``, ``cmdline``, ``paths``, ``dest_port``.

See notes/2-parser.md for a walk-through.
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

# --------------------------------------------------------------------------- #
# Step 1: one line -> one record
# --------------------------------------------------------------------------- #

# Header of every record: type=XXX msg=audit(1733560000.123:812):
_HEADER = re.compile(r"^type=(?P<type>\S+) msg=audit\((?P<ts>\d+\.\d+):(?P<serial>\d+)\):\s*")

# key=value pairs. A value is either "double quoted", 'single quoted'
# (only used by the nested msg='...' of USER_* records) or a bare token.
_PAIR = re.compile(r"""(?P<key>[\w-]+)=(?P<val>"[^"]*"|'[^']*'|\S*)""")

# auditd hex-encodes a string field when it contains a space, a quote, a
# control character or non-ASCII bytes. Quoted value = plain text,
# unquoted value = hex. Only these fields can hold encoded strings; others such
# as the SYSCALL a0..a3 arguments are hex *numbers* and must not be decoded.
_STRING_FIELDS = {"name", "cwd", "comm", "exe", "proctitle", "data", "acct", "path"}
_EXECVE_ARG = re.compile(r"^a\d+$")

# The ASCII "group separator". With log_format=ENRICHED auditd appends
# translated values (UID="alice") after this character.
_ENRICHED_SEP = "\x1d"


@dataclass
class Record:
    type: str
    ts: str          # kept as a string so it is an exact grouping key
    serial: int
    fields: dict[str, Any]


def _decode_hex(value: str) -> str | None:
    """Decode an auditd hex string. Returns None if it isn't valid hex."""
    if len(value) % 2 or not re.fullmatch(r"[0-9A-Fa-f]*", value):
        return None
    # proctitle separates argv entries with NUL bytes; show them as spaces.
    return bytes.fromhex(value).replace(b"\x00", b" ").decode("utf-8", "replace").strip()


def _clean_value(record_type: str, key: str, raw: str) -> Any:
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1]
    if raw == "(null)":
        return None
    is_string = key in _STRING_FIELDS or (record_type == "EXECVE" and _EXECVE_ARG.match(key))
    if is_string:
        decoded = _decode_hex(raw)
        return decoded if decoded is not None else raw
    return raw


def _parse_pairs(record_type: str, text: str) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for m in _PAIR.finditer(text):
        key, raw = m.group("key"), m.group("val")
        if key == "msg" and raw.startswith("'"):
            # USER_AUTH, USER_LOGIN, ADD_USER... put the interesting part in a
            # nested msg='op=... acct="alice" exe="/usr/sbin/sshd" res=success'
            fields.update(_parse_pairs(record_type, raw[1:-1]))
        else:
            fields[key] = _clean_value(record_type, key, raw)
    return fields


def parse_line(line: str) -> Record | None:
    """Parse one audit.log line. Returns None for lines that aren't records."""
    line = line.rstrip("\r\n")
    m = _HEADER.match(line)
    if not m:
        return None
    body = line[m.end():]
    body, _, enriched = body.partition(_ENRICHED_SEP)
    fields = _parse_pairs(m.group("type"), body)
    # Enriched keys are UPPERCASE (UID="alice"), so they don't clash with raw ones.
    fields.update(_parse_pairs(m.group("type"), enriched))
    return Record(m.group("type"), m.group("ts"), int(m.group("serial")), fields)


# --------------------------------------------------------------------------- #
# Step 2: records -> events
# --------------------------------------------------------------------------- #

# x86_64 syscall numbers we care about. Numbers differ per architecture, which
# is why audit rules always say -F arch=b64. Unknown numbers stay as strings.
SYSCALLS_X86_64 = {
    0: "read", 1: "write", 2: "open", 41: "socket", 42: "connect", 43: "accept",
    49: "bind", 56: "clone", 57: "fork", 58: "vfork", 59: "execve", 62: "kill",
    76: "truncate", 77: "ftruncate", 82: "rename", 87: "unlink", 90: "chmod",
    91: "fchmod", 92: "chown", 101: "ptrace", 105: "setuid", 113: "setreuid",
    117: "setresuid", 165: "mount", 175: "init_module", 231: "exit_group",
    257: "openat", 260: "fchownat", 263: "unlinkat", 264: "renameat",
    268: "fchmodat", 288: "accept4", 313: "finit_module", 316: "renameat2",
    322: "execveat", 435: "clone3",
}
ARCH_X86_64 = "c000003e"

# Which SYSCALL argument holds the file mode for each chmod-style syscall.
_MODE_ARG = {"chmod": "a1", "fchmod": "a1", "fchmodat": "a2"}

# Fields copied as-is from the SYSCALL record (or a USER_* record).
_COPY = ("pid", "ppid", "uid", "euid", "auid", "ses", "tty", "comm", "exe",
         "success", "exit", "key", "acct", "op", "res", "addr", "hostname", "id")
_INT_FIELDS = {"pid", "ppid", "uid", "euid", "auid", "ses", "id"}
# 4294967295 (= (u32)-1) means "unset", e.g. a daemon's auid: nobody logged in.
UNSET_ID = 4294967295


@dataclass
class Event:
    ts: float
    serial: int
    records: list[Record] = field(default_factory=list)
    fields: dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        return self.fields.get(key, default)

    def __repr__(self) -> str:  # short and readable in test failures
        return f"Event({self.serial} {self.get('type')} {self.get('syscall')} {self.get('exe')})"


def decode_sockaddr(saddr: str) -> dict[str, Any]:
    """Decode the hex `saddr` of a SOCKADDR record (struct sockaddr bytes)."""
    try:
        raw = bytes.fromhex(saddr)
    except ValueError:
        return {}
    if len(raw) < 2:
        return {}
    family = int.from_bytes(raw[0:2], "little")  # sa_family is host byte order
    if family == socket.AF_INET and len(raw) >= 8:
        return {"family": "inet", "dest_port": int.from_bytes(raw[2:4], "big"),
                "dest_ip": socket.inet_ntop(socket.AF_INET, raw[4:8])}
    if family == 10 and len(raw) >= 24:  # AF_INET6 is 10 on Linux (not on Windows)
        return {"family": "inet6", "dest_port": int.from_bytes(raw[2:4], "big"),
                "dest_ip": socket.inet_ntop(socket.AF_INET6, raw[8:24])}
    if family == 1:  # AF_UNIX
        return {"family": "unix", "unix_path": raw[2:].split(b"\x00")[0].decode("utf-8", "replace")}
    return {"family": str(family)}


def _flatten(ev: Event) -> None:
    """Build ev.fields: one flat dict that rules and the tracer read from."""
    f = ev.fields
    by_type: dict[str, list[Record]] = {}
    for r in ev.records:
        by_type.setdefault(r.type, []).append(r)

    main = (by_type.get("SYSCALL") or ev.records)[0]
    f["type"] = main.type
    f["record_types"] = [r.type for r in ev.records]
    for key in _COPY:
        if key in main.fields:
            val = main.fields[key]
            f[key] = int(val) if key in _INT_FIELDS and str(val).isdigit() else val

    if main.type == "SYSCALL":
        num = int(main.fields.get("syscall", -1))
        arch = main.fields.get("arch")
        f["syscall"] = SYSCALLS_X86_64.get(num, str(num)) if arch == ARCH_X86_64 else str(num)
        mode_arg = _MODE_ARG.get(f["syscall"])
        if mode_arg and mode_arg in main.fields:
            # e.g. a1=9ed -> 0o4755 -> "4755"; lets rules spot the setuid bit.
            f["mode"] = format(int(main.fields[mode_arg], 16) & 0o7777, "04o")

    if "EXECVE" in by_type:
        ex = by_type["EXECVE"][0].fields
        argc = int(ex.get("argc", 0))
        f["argv"] = [str(ex.get(f"a{i}", "")) for i in range(argc)]
        f["cmdline"] = " ".join(f["argv"])
    elif "PROCTITLE" in by_type:
        f["cmdline"] = by_type["PROCTITLE"][0].fields.get("proctitle") or ""

    if "CWD" in by_type:
        f["cwd"] = by_type["CWD"][0].fields.get("cwd")

    paths = []
    for r in by_type.get("PATH", []):
        name = r.fields.get("name")
        # PARENT items are the directory that contains the file being
        # created/deleted ("/etc/" for /etc/passwd). They add noise, not signal.
        if not name or r.fields.get("nametype") == "PARENT":
            continue
        if not name.startswith("/") and f.get("cwd"):  # relative path: resolve with CWD
            name = f"{f['cwd'].rstrip('/')}/{name}"
        paths.append(name)
    f["paths"] = paths

    if "SOCKADDR" in by_type:
        f.update(decode_sockaddr(by_type["SOCKADDR"][0].fields.get("saddr", "")))


def parse_lines(lines: Iterable[str]) -> Iterator[Event]:
    """Group records into events and yield them in the order they first appear.

    Records of one event are *usually* adjacent, but under load records from
    different CPUs can interleave, so we group by key instead of trusting order.
    The EOE ("end of event") record is only a marker and is dropped.
    """
    events: dict[tuple[str, int], Event] = {}
    for line in lines:
        rec = parse_line(line)
        if rec is None or rec.type == "EOE":
            continue
        key = (rec.ts, rec.serial)
        if key not in events:
            events[key] = Event(ts=float(rec.ts), serial=rec.serial)
        events[key].records.append(rec)
    for ev in events.values():
        _flatten(ev)
        yield ev


def parse_file(path: str) -> list[Event]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return list(parse_lines(fh))
