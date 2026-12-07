"""Rule engine tests: matching, conditions, and rejecting bad rules."""

import pytest

from linux_hunt.parser import Event
from linux_hunt.rules import RuleError, load_rule, parse_condition


def ev(**fields):
    return Event(ts=0.0, serial=1, fields=fields)


def rule(detection, **extra):
    return load_rule({"id": "T-1", "title": "t", "level": "low", "detection": detection, **extra})


@pytest.mark.parametrize("matcher, value, expected", [
    ({"exe": "/usr/bin/cat"}, "/usr/bin/cat", True),
    ({"exe": "/usr/bin/cat"}, "/usr/bin/catx", False),
    ({"exe|contains": "bin/c"}, "/usr/bin/cat", True),
    ({"exe|startswith": "/usr"}, "/usr/bin/cat", True),
    ({"exe|endswith": "/cat"}, "/usr/bin/cat", True),
    ({"exe|endswith": "/cat"}, "/usr/bin/concat", False),
    ({"exe|re": r"^/usr/s?bin/"}, "/usr/sbin/sshd", True),
    ({"exe": "/usr/bin/CAT"}, "/usr/bin/cat", False),  # case-sensitive on purpose
])
def test_modifiers(matcher, value, expected):
    r = rule({"sel": matcher, "condition": "sel"})
    assert r.matches(ev(exe=value)) is expected


def test_list_of_values_is_or_and_keys_are_and():
    r = rule({"sel": {"exe": ["/a", "/b"], "uid": 0}, "condition": "sel"})
    assert r.matches(ev(exe="/b", uid=0))
    assert not r.matches(ev(exe="/b", uid=1000))
    assert not r.matches(ev(exe="/c", uid=0))


def test_list_field_matches_if_any_item_matches():
    r = rule({"sel": {"paths|startswith": "/etc/cron"}, "condition": "sel"})
    assert r.matches(ev(paths=["/usr/bin/x", "/etc/cron.d/job"]))
    assert not r.matches(ev(paths=[]))


def test_missing_field_never_matches():
    r = rule({"sel": {"exe": "/a"}, "condition": "sel"})
    assert not r.matches(ev(uid=0))


def test_numbers_compare_as_strings():
    r = rule({"sel": {"uid": 0}, "condition": "sel"})
    assert r.matches(ev(uid=0)) and r.matches(ev(uid="0"))


@pytest.mark.parametrize("cond, a, b, c, expected", [
    ("a and b or c", False, False, True, True),        # and binds tighter than or
    ("a and (b or c)", False, False, True, False),
    ("not a and b", False, True, False, True),         # not binds tightest
    ("not (a and b)", True, True, False, False),
    ("a or b and not c", False, True, True, False),
])
def test_condition_precedence(cond, a, b, c, expected):
    sel = {"a": {"x": "1"}, "b": {"y": "1"}, "c": {"z": "1"}}
    r = rule({**sel, "condition": cond})
    fields = {k: ("1" if v else "0") for k, v in zip("xyz", (a, b, c))}
    assert r.matches(ev(**fields)) is expected


def test_condition_tree_shape():
    assert parse_condition("a and not b", {"a", "b"}) == ("and", ("name", "a"), ("not", ("name", "b")))


@pytest.mark.parametrize("cond", [
    "a and", "and a", "(a or b", "a b", "a or ) b", "", "undefined_sel",
    "__import__('os')",   # never executed: the tokenizer rejects it
])
def test_bad_conditions_rejected(cond):
    with pytest.raises(RuleError):
        rule({"a": {"x": 1}, "b": {"y": 1}, "condition": cond})


@pytest.mark.parametrize("detection, extra", [
    ({"sel": {"exe|lowercase": "x"}, "condition": "sel"}, {}),   # unknown modifier
    ({"sel": {"exe|re": "(unclosed"}, "condition": "sel"}, {}),  # bad regex
    ({"sel": {}, "condition": "sel"}, {}),                       # empty selection
    ({"sel": {"exe": []}, "condition": "sel"}, {}),              # no values
    ({"sel": {"exe": "x"}}, {}),                                 # no condition
    ({"sel": {"exe": "x"}, "condition": "sel"}, {"level": "urgent"}),
])
def test_invalid_rules_rejected_at_load(detection, extra):
    with pytest.raises(RuleError):
        rule(detection, **extra)


def test_missing_required_key():
    with pytest.raises(RuleError):
        load_rule({"id": "X", "title": "t", "detection": {"s": {"a": 1}, "condition": "s"}})
