"""Follow a chain of activity: who started a process, and what it did next.

Given a pid (usually from an alert), build:
  * ancestors   - parent, grandparent ... up to the first process in the log
  * descendants - every child process started under it, as a tree
  * timeline    - everything the process and its descendants did, in time order

The hard part is that a pid is NOT a unique process identity. Linux reuses pid
numbers once a process exits, so pid 4242 at 10:00 and pid 4242 at 15:00 can be
unrelated. We therefore split each pid into "instances":

  A new instance of pid P starts when
    - we see P with a different ppid than before (a different parent means a
      different process: a process's parent only changes if the parent dies),
    - or P runs again after an exit_group syscall from P was logged.

execve does NOT start a new instance: exec replaces the program inside the
same process, keeping the pid and parent. So "bash -> exec -> python" is one
process with two programs, which is how the tree shows it.

See notes/4-trace.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .parser import Event, UNSET_ID


@dataclass
class Process:
    pid: int
    ppid: int | None
    start: float                      # first time we saw this instance
    end: float | None = None          # set if we saw exit_group
    events: list[Event] = field(default_factory=list)
    parent: "Process | None" = None
    children: list["Process"] = field(default_factory=list)

    @property
    def execs(self) -> list[Event]:
        return [e for e in self.events if e.get("syscall") in ("execve", "execveat")]

    @property
    def label(self) -> str:
        """Best name for the process: last exec'd command line, else comm/exe."""
        if self.execs:
            return self.execs[-1].get("cmdline") or self.execs[-1].get("exe") or "?"
        for e in self.events:
            if e.get("comm") or e.get("exe"):
                return str(e.get("comm") or e.get("exe"))
        return "?"

    @property
    def auid(self) -> int | None:
        for e in self.events:
            if isinstance(e.get("auid"), int):
                return e.get("auid")
        return None

    def __repr__(self) -> str:
        return f"Process(pid={self.pid} ppid={self.ppid} start={self.start} {self.label!r})"


class ProcessIndex:
    """All process instances found in a list of events."""

    def __init__(self, events: list[Event]):
        self.instances: dict[int, list[Process]] = {}
        for ev in sorted(events, key=lambda e: (e.ts, e.serial)):
            self._add(ev)
        self._link_parents()

    def _add(self, ev: Event) -> None:
        pid = ev.get("pid")
        if not isinstance(pid, int):
            return
        ppid = ev.get("ppid") if isinstance(ev.get("ppid"), int) else None
        history = self.instances.setdefault(pid, [])
        current = history[-1] if history else None
        is_new = (
            current is None
            or current.end is not None
            or (ppid is not None and current.ppid is not None and ppid != current.ppid)
        )
        if is_new:
            current = Process(pid=pid, ppid=ppid, start=ev.ts)
            history.append(current)
        elif current.ppid is None:
            current.ppid = ppid  # USER_* records have no ppid; fill it in later
        current.events.append(ev)
        if ev.get("syscall") == "exit_group":
            current.end = ev.ts

    def _link_parents(self) -> None:
        for proc in self.all():
            if proc.ppid is None:
                continue
            proc.parent = self.at(proc.ppid, proc.start)
            if proc.parent is not None:
                proc.parent.children.append(proc)

    def all(self) -> list[Process]:
        return [p for history in self.instances.values() for p in history]

    def at(self, pid: int, ts: float | None = None) -> Process | None:
        """The instance of `pid` alive at time `ts` (latest instance if ts is None).

        "Alive" = the newest instance that started at or before ts.
        """
        history = self.instances.get(pid, [])
        if not history:
            return None
        if ts is None:
            return history[-1]
        candidates = [p for p in history if p.start <= ts]
        # Children are often logged before their parent's first event (the
        # parent may have started before logging did). Fall back to the first.
        return candidates[-1] if candidates else history[0]


@dataclass
class TraceResult:
    target: Process
    ancestors: list[Process]          # oldest first, target's parent last
    timeline: list[tuple[Event, Process]]
    other_instances: int              # other processes that reused this pid


def ancestors_of(proc: Process) -> list[Process]:
    chain, seen = [], set()
    node = proc.parent
    while node is not None and id(node) not in seen:  # guard against cycles
        seen.add(id(node))
        chain.append(node)
        node = node.parent
    return list(reversed(chain))


def descendants_of(proc: Process) -> list[Process]:
    out, stack = [], list(proc.children)
    while stack:
        node = stack.pop()
        out.append(node)
        stack.extend(node.children)
    return out


def trace(events: list[Event], pid: int, at: float | None = None) -> TraceResult | None:
    index = ProcessIndex(events)
    target = index.at(pid, at)
    if target is None:
        return None
    family = [target] + descendants_of(target)
    timeline = sorted(
        ((ev, p) for p in family for ev in p.events),
        key=lambda pair: (pair[0].ts, pair[0].serial),
    )
    return TraceResult(
        target=target,
        ancestors=ancestors_of(target),
        timeline=timeline,
        other_instances=len(index.instances.get(pid, [])) - 1,
    )


# --------------------------------------------------------------------------- #
# Text output
# --------------------------------------------------------------------------- #

def describe(ev: Event) -> str:
    """One readable line for an event in the timeline."""
    sc = ev.get("syscall")
    if sc in ("execve", "execveat"):
        return f"exec    {ev.get('cmdline') or ev.get('exe')}"
    if sc == "connect" and ev.get("dest_ip"):
        return f"connect {ev.get('dest_ip')}:{ev.get('dest_port')}"
    if sc == "connect" and ev.get("unix_path"):
        return f"connect unix:{ev.get('unix_path')}"
    if sc in ("chmod", "fchmod", "fchmodat"):
        return f"chmod   {ev.get('mode')} {' '.join(ev.get('paths') or [])}"
    if ev.get("paths") and sc:
        key = f" [{ev.get('key')}]" if ev.get("key") else ""
        return f"{sc:<7} {' '.join(ev.get('paths'))}{key}"
    if ev.get("type") != "SYSCALL":
        bits = [ev.get("op"), ev.get("acct"), ev.get("res")]
        return f"{ev.get('type')} " + " ".join(str(b) for b in bits if b)
    return f"{sc}"


def fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"


def _who(proc: Process) -> str:
    auid = proc.auid
    if auid is None:
        return ""
    if auid == UNSET_ID:
        return "  (no login session: auid unset)"
    return f"  (login uid {auid})"


def render_tree(proc: Process, prefix: str = "", is_last: bool = True,
                mark: Process | None = None) -> list[str]:
    branch = "└─ " if is_last else "├─ "
    star = "  ◀ target" if proc is mark else ""
    lines = [f"{prefix}{branch}[{proc.pid}] {proc.label}{star}"]
    child_prefix = prefix + ("   " if is_last else "│  ")
    kids = sorted(proc.children, key=lambda p: p.start)
    for i, child in enumerate(kids):
        lines += render_tree(child, child_prefix, i == len(kids) - 1, mark)
    return lines


def render(result: TraceResult, alerts: dict[int, list[str]] | None = None) -> str:
    """Text report. `alerts` maps event serial -> rule ids, to flag events in the timeline."""
    alerts = alerts or {}
    t = result.target
    out = [f"Target: pid {t.pid}, first seen {fmt_ts(t.start)}{_who(t)}"]
    if result.other_instances:
        out.append(f"Note: pid {t.pid} was reused by {result.other_instances} other "
                   f"process(es) in this log. Use --at to pick a different one.")
    out += ["", "Ancestry (oldest first):"]
    if not result.ancestors:
        out.append("  (parent not in log)")
    for depth, a in enumerate(result.ancestors):
        out.append(f"  {'   ' * depth}[{a.pid}] {a.label}{_who(a)}")
    out += ["", "Process tree from target:"]
    out += ["  " + line for line in render_tree(t, mark=t)]
    out += ["", "Timeline (target and descendants):"]
    for ev, proc in result.timeline:
        flag = f"   <-- {', '.join(alerts[ev.serial])}" if ev.serial in alerts else ""
        out.append(f"  {fmt_ts(ev.ts)}  [{proc.pid:>5}]  {describe(ev)}{flag}")
    return "\n".join(out)


def to_dict(result: TraceResult) -> dict[str, Any]:
    def p(proc: Process) -> dict[str, Any]:
        return {"pid": proc.pid, "ppid": proc.ppid, "start": proc.start,
                "label": proc.label, "auid": proc.auid}
    return {
        "target": p(result.target),
        "ancestors": [p(a) for a in result.ancestors],
        "descendants": [p(d) for d in descendants_of(result.target)],
        "timeline": [{"ts": ev.ts, "serial": ev.serial, "pid": proc.pid,
                      "what": describe(ev)} for ev, proc in result.timeline],
    }
