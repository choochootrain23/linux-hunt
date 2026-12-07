# 5 · Testing, fixtures and CI

## The test layers

| File | What it proves |
|---|---|
| `test_parser.py` | Each auditd format quirk is handled: hex, quotes, `(null)`, nested msg, enriched, interleaving, sockaddr byte order |
| `test_rules.py` | Modifiers, AND/OR semantics, precedence, and that **bad rules are rejected** (including an injection attempt) |
| `test_detections.py` | Every rule against every fixture: **exactly** the expected (rule, event) pairs, nothing more, nothing less |
| `test_trace.py` | Ancestry, descendants, timeline order, pid reuse in both forms |
| `test_cli.py` | Commands, exit codes, JSON output |

## Why "exactly", not "at least"

`test_fixture_alerts_exactly_as_expected` compares the sorted list of
`(rule_id, event_serial)` with `expected.json`. That means:
- a **missed** detection fails (false negative)
- an **extra** alert fails (false positive, or a duplicate alert)

That second property caught the LH-002 triple-alert bug (see 3-rules.md). The
baseline fixture is the false-positive test: a normal admin day that must
produce zero alerts.

## Where the fixtures come from (be honest about this)

`tests/fixtures/*.log` are currently **synthetic**. They're written by
`lab/synth_fixtures.py`, which produces records in auditd's real format
(record types, field names, hex rules, event grouping) for scripted scenarios.

**Strengths:** repeatable, cover edge cases on purpose (pid reuse,
base64-obfuscated reverse shell, non-blocking connect with `success=no`,
cron's run-parts executing scripts), and every expected alert is declared next
to the action that causes it.

**Weakness:** the parser is partly tested against the generator's idea of the
format. If the generator and parser share a misunderstanding, the tests pass
anyway. The fixes:
1. `test_parser.py` uses hand-written lines, not the generator.
2. **Milestone M1: capture real logs** with `lab/attacks.sh` and
   `lab/baseline.sh` in a VM, add them as `real_*.log`, and write their
   expected alerts by hand. Then this weakness becomes a story: "real data
   showed X that my synthetic data missed."

Say this proactively in an interview. "My fixtures were synthetic, here's the
risk, here's how I closed it" sounds far stronger than being caught out.

## Did the tests actually test anything?

A test suite that can't fail is useless. To check, break something on
purpose: delete `and not filter_auth_tools` from LH-007 and run pytest. Four
tests fail (baseline now alerts on `unix_chkpwd`, `passwd` and `useradd`).
Put it back. This is a manual version of **mutation testing** (tools like
`mutmut` do it automatically).

## CI (`.github/workflows/ci.yml`)
On every push and pull request, on Python 3.10, 3.12 and 3.13:
1. install the package
2. `linux-hunt rules`, so a broken rule file fails the build
3. `pytest`
4. regenerate the fixtures and `git diff --exit-code`, which fails if someone
   hand-edited a fixture or changed the generator without regenerating

`.gitattributes` forces LF line endings. The fixture generator writes `\n`
even on Windows, so CI's diff check doesn't fail on `\r\n`, and shell scripts
copied into the VM don't break (bash chokes on `\r`).

## Check yourself
1. What kind of bug does "exact match" catch that "at least one alert" misses?
2. What's the risk of synthetic fixtures, and what are your two mitigations?
3. Why does CI regenerate the fixtures and diff them?
4. How did you check the tests can fail?

## Do it yourself
Run the mutation check above for LH-004: remove `selection_shell_connect` from
its condition. Predict which tests fail *before* running pytest.
