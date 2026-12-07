# Study notes for linux-hunt

These notes are for you, not for the repo's visitors. Their job is to get you
to the point where you can explain every line of this project without looking.

## Reading order

| # | Note | Code it explains | Time |
|---|---|---|---|
| 1 | [1-auditd.md](1-auditd.md) | `lab/audit.rules` | 1.5 h |
| 2 | [2-parser.md](2-parser.md) | `linux_hunt/parser.py`, `tests/test_parser.py` | 2 h |
| 3 | [3-rules.md](3-rules.md) | `linux_hunt/rules.py`, `rules/*.yml`, `tests/test_rules.py` | 3 h |
| 4 | [4-trace.md](4-trace.md) | `linux_hunt/trace.py`, `tests/test_trace.py` | 2 h |
| 5 | [5-testing.md](5-testing.md) | `tests/`, `lab/synth_fixtures.py`, `.github/workflows/ci.yml` | 1 h |
| 6 | [6-interview-qa.md](6-interview-qa.md) | everything | ongoing |

## How to study each piece

1. Read the note.
2. Read the code with the note open. Every function should make sense.
3. **Close both** and answer the "Check yourself" questions at the end of the
   note out loud, or write the answers down. If you get stuck, go back.
4. **Change something yourself** (each note suggests a task). Run the tests.
   Commit it in your own words.
5. Only then move on.

Step 4 matters most. A project you have changed and broken and fixed is one
you can defend. Interviewers ask "what would you change?" and "why not X?",
and those come easily once you have done some of the changing.

## Commands you'll use

```powershell
cd D:\cybersecurity-projects\01-linux-hunt
.venv\Scripts\activate
pytest -q                                              # all tests
python -m linux_hunt rules                             # validate rules
python -m linux_hunt detect tests\fixtures\intrusion.log
python -m linux_hunt trace tests\fixtures\intrusion.log --pid 2104
python lab\synth_fixtures.py                           # rebuild fixtures after editing the generator
```

## The project in one breath

> "linux-hunt reads Linux audit logs, groups the raw records into events,
> runs YAML detection rules over them, and for any alert can trace the
> process's parents, children and everything they did. Each rule is tested
> against recorded attack logs it must catch and a normal-activity log it
> must stay quiet on, and CI runs all of that on every push."

Practise saying that in under 20 seconds.
