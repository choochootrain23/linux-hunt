"""Tracer tests: ancestry, descendants, timeline and pid reuse."""

from linux_hunt.parser import Event
from linux_hunt.trace import ProcessIndex, descendants_of, render, trace

from .conftest import load


def ev(serial, ts, pid, ppid, syscall="execve", cmd=None):
    return Event(ts=ts, serial=serial, fields={"pid": pid, "ppid": ppid, "syscall": syscall,
                                               "cmdline": cmd or f"proc{pid}", "auid": 1001})


def test_ancestry_of_reverse_shell():
    r = trace(load("intrusion"), 2104)
    assert [p.pid for p in r.ancestors] == [900, 2101, 2103]
    assert r.target.label == "bash -i"  # latest program after exec


def test_descendants_include_root_shell_children():
    r = trace(load("intrusion"), 2104)
    pids = {p.pid for p in descendants_of(r.target)}
    assert {2113, 2114, 2115, 2120, 2121, 2124, 2125} <= pids
    assert 2101 not in pids  # the parent is not a descendant


def test_timeline_is_sorted_and_includes_descendant_activity():
    r = trace(load("intrusion"), 2115)
    times = [e.ts for e, _ in r.timeline]
    assert times == sorted(times)
    assert any(e.get("paths") == ["/etc/shadow"] for e, _ in r.timeline)


def test_exec_does_not_create_new_process():
    events = [ev(1, 1.0, 50, 10, cmd="bash -c x"), ev(2, 2.0, 50, 10, cmd="python3 x.py")]
    idx = ProcessIndex(events)
    assert len(idx.instances[50]) == 1
    assert idx.instances[50][0].label == "python3 x.py"


def test_pid_reuse_with_different_parent():
    events = load("intrusion")
    r_old = trace(events, 2120, at=0)               # before the reuse
    r_new = trace(events, 2120)                     # default: latest
    assert r_old.target.label == "cat /etc/shadow"
    assert r_new.target.label.startswith("/usr/sbin/logrotate")
    assert r_new.other_instances == 1


def test_pid_reuse_after_exit_with_same_parent():
    events = [ev(1, 1.0, 50, 10, cmd="first"), ev(2, 2.0, 50, 10, syscall="exit_group"),
              ev(3, 3.0, 50, 10, cmd="second")]
    idx = ProcessIndex(events)
    assert [p.label for p in idx.instances[50]] == ["first", "second"]


def test_parent_picked_by_time_when_parent_pid_reused():
    events = [ev(1, 1.0, 10, 1, cmd="old parent"), ev(2, 2.0, 10, 1, syscall="exit_group"),
              ev(3, 5.0, 10, 1, cmd="new parent"), ev(4, 6.0, 20, 10, cmd="child")]
    child = ProcessIndex(events).at(20)
    assert child.parent.label == "new parent"


def test_unknown_pid_returns_none():
    assert trace(load("intrusion"), 99999) is None


def test_render_flags_alerts():
    r = trace(load("intrusion"), 2120, at=0)
    serial = next(e.serial for e, _ in r.timeline if e.get("syscall") == "openat")
    text = render(r, {serial: ["LH-007"]})
    assert "<-- LH-007" in text and "Note: pid 2120 was reused" in text
