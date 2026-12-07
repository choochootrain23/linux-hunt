"""Command line: linux-hunt detect | trace | rules"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import parser, rules, trace

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"


def cmd_detect(args: argparse.Namespace) -> int:
    events = parser.parse_file(args.log)
    loaded = rules.load_rules(args.rules)
    alerts = rules.detect(events, loaded)
    if args.json:
        print(json.dumps([{
            "rule": a.rule.id, "title": a.rule.title, "level": a.rule.level,
            "attack": a.rule.attack, "ts": a.event.ts, "serial": a.event.serial,
            "pid": a.event.get("pid"), "auid": a.event.get("auid"),
            "exe": a.event.get("exe"), "cmdline": a.event.get("cmdline"),
            "paths": a.event.get("paths"),
        } for a in alerts], indent=2))
    else:
        print(f"{len(events)} events, {len(loaded)} rules, {len(alerts)} alerts\n")
        for a in alerts:
            ev = a.event
            what = ev.get("cmdline") or " ".join(ev.get("paths") or []) or ev.get("exe")
            print(f"[{a.rule.level.upper():<8}] {a.rule.id} {a.rule.title}")
            print(f"           {trace.fmt_ts(ev.ts)} pid={ev.get('pid')} auid={ev.get('auid')} exe={ev.get('exe')}")
            print(f"           {what}")
            print(f"           next: linux-hunt trace {args.log} --pid {ev.get('pid')} --at {ev.ts:.3f}\n")
    # Exit code 1 when something fired, so scripts and CI can react to it.
    return 1 if alerts else 0


def cmd_trace(args: argparse.Namespace) -> int:
    events = parser.parse_file(args.log)
    result = trace.trace(events, args.pid, args.at)
    if result is None:
        print(f"pid {args.pid} not found in {args.log}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(trace.to_dict(result), indent=2))
        return 0
    # Run the rules too, so events that raised alerts are flagged in the timeline.
    alerts: dict[int, list[str]] = {}
    for a in rules.detect(events, rules.load_rules(args.rules)):
        alerts.setdefault(a.event.serial, []).append(a.rule.id)
    print(trace.render(result, alerts))
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    loaded = rules.load_rules(args.rules)  # raises RuleError if any rule is invalid
    for r in loaded:
        print(f"{r.id}  {r.level:<8}  {','.join(r.attack):<22}  {r.title}")
    print(f"\n{len(loaded)} rules OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="linux-hunt", description="Detect and trace attacker activity in auditd logs.")
    sub = ap.add_subparsers(dest="command", required=True)

    d = sub.add_parser("detect", help="run detection rules over an audit log")
    d.add_argument("log")
    d.add_argument("--rules", default=DEFAULT_RULES)
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_detect)

    t = sub.add_parser("trace", help="show a process's ancestry, children and timeline")
    t.add_argument("log")
    t.add_argument("--pid", type=int, required=True)
    t.add_argument("--at", type=float, help="timestamp, to pick the right process if the pid was reused")
    t.add_argument("--rules", default=DEFAULT_RULES)
    t.add_argument("--json", action="store_true")
    t.set_defaults(func=cmd_trace)

    r = sub.add_parser("rules", help="validate and list rules")
    r.add_argument("--rules", default=DEFAULT_RULES)
    r.set_defaults(func=cmd_rules)

    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # Windows consoles default to cp1252
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        return args.func(args)
    except rules.RuleError as e:
        print(f"rule error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
