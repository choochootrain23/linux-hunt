"""The rules against the fixtures: every rule catches its attacks, and nothing
fires on normal activity. Exact (rule, event) pairs are compared, so both
misses and extra alerts fail the test."""

import pytest

from linux_hunt.rules import detect

from .conftest import FIXTURES, load

FIXTURE_NAMES = sorted(p.stem for p in FIXTURES.glob("*.log"))


def alerts(name, all_rules):
    return sorted((a.rule.id, a.event.serial) for a in detect(load(name), all_rules))


@pytest.mark.parametrize("name", FIXTURE_NAMES)
def test_fixture_alerts_exactly_as_expected(name, all_rules, expected):
    want = sorted((e["rule"], e["serial"]) for e in expected[name])
    assert alerts(name, all_rules) == want


def test_baseline_is_quiet(all_rules):
    assert alerts("baseline", all_rules) == []


def test_every_rule_has_its_own_attack_fixture(all_rules):
    missing = [r.id for r in all_rules if not (FIXTURES / f"attack_{r.id}.log").exists()]
    assert not missing, f"rules without an attack fixture: {missing}"


def test_every_rule_fires_in_its_fixture(all_rules):
    for r in all_rules:
        fired = {rid for rid, _ in alerts(f"attack_{r.id}", all_rules)}
        assert r.id in fired, f"{r.id} did not fire on its own attack fixture"


def test_intrusion_scenario_covers_all_rules(all_rules):
    fired = {rid for rid, _ in alerts("intrusion", all_rules)}
    assert fired == {r.id for r in all_rules}


def test_rules_have_attack_ids_and_false_positive_notes(all_rules):
    for r in all_rules:
        assert r.attack and all(t.startswith("T") for t in r.attack), r.id
        assert r.falsepositives, f"{r.id}: write down what could trigger it by accident"
