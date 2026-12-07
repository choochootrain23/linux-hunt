"""A small detection rule engine for YAML rules that look like Sigma.

Rule format (see rules/*.yml):

    id: LH-007
    title: /etc/shadow read by an unusual program
    attack: [T1003.008]
    level: high
    detection:
      selection:                      # a "selection" = a map of field matchers
        paths: /etc/shadow            #   keys are ANDed
      filter_auth:                    #   a list of values is ORed
        exe: [/usr/sbin/unix_chkpwd, /usr/bin/sudo]
      condition: selection and not filter_auth

Field matchers are ``field`` or ``field|modifier``. Modifiers:
    (none)      exact equality
    contains    substring
    startswith  prefix
    endswith    suffix
    re          Python regular expression (re.search)

If the event's field is a list (paths, argv) the matcher is true when ANY item
matches. String matching is case-sensitive, because Linux paths are.

The condition is parsed by a tiny recursive-descent parser instead of eval():
rule files are input, and input should never become executable code.

See notes/3-rules.md for the walk-through.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from .parser import Event

MODIFIERS: dict[str, Callable[[str, str], bool]] = {
    "equals": lambda actual, expected: actual == expected,
    "contains": lambda actual, expected: expected in actual,
    "startswith": lambda actual, expected: actual.startswith(expected),
    "endswith": lambda actual, expected: actual.endswith(expected),
    # "re" is handled separately so the pattern is compiled once at load time.
}


class RuleError(ValueError):
    """A rule file is invalid. Raised at load time, never during detection."""


# --------------------------------------------------------------------------- #
# Matchers: one "field|modifier: values" line
# --------------------------------------------------------------------------- #

@dataclass
class Matcher:
    field: str
    modifier: str
    values: list[Any]
    patterns: list[re.Pattern] = field(default_factory=list)

    def matches(self, event: Event) -> bool:
        actual = event.get(self.field)
        if actual is None:
            return False
        items = actual if isinstance(actual, list) else [actual]
        return any(self._one(str(item)) for item in items)

    def _one(self, item: str) -> bool:
        if self.modifier == "re":
            return any(p.search(item) for p in self.patterns)
        check = MODIFIERS[self.modifier]
        return any(check(item, str(v)) for v in self.values)


def _build_selection(rule_id: str, name: str, body: Any) -> list[Matcher]:
    if not isinstance(body, dict) or not body:
        raise RuleError(f"{rule_id}: selection '{name}' must be a non-empty map")
    matchers = []
    for key, values in body.items():
        field_name, _, modifier = key.partition("|")
        modifier = modifier or "equals"
        if modifier not in MODIFIERS and modifier != "re":
            raise RuleError(f"{rule_id}: unknown modifier '{modifier}' in '{key}'")
        values = values if isinstance(values, list) else [values]
        if not values:
            raise RuleError(f"{rule_id}: '{key}' has no values")
        m = Matcher(field_name, modifier, values)
        if modifier == "re":
            try:
                m.patterns = [re.compile(str(v)) for v in values]
            except re.error as e:
                raise RuleError(f"{rule_id}: bad regex in '{key}': {e}") from e
        matchers.append(m)
    return matchers


# --------------------------------------------------------------------------- #
# Condition: "selection and not (filter_a or filter_b)"
#
# Grammar, lowest to highest precedence (same as Sigma and Python):
#   expr   := term ("or" term)*
#   term   := factor ("and" factor)*
#   factor := "not" factor | "(" expr ")" | NAME
# The parser turns the string into nested tuples, e.g.
#   ("and", ("name", "selection"), ("not", ("name", "filter")))
# --------------------------------------------------------------------------- #

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z_][\w]*)")


def _tokenize(text: str) -> list[str]:
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"unexpected character in condition at: {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _ConditionParser:
    def __init__(self, text: str, names: set[str]):
        self.tokens = _tokenize(text)
        self.pos = 0
        self.names = names

    def parse(self) -> tuple:
        if not self.tokens:
            raise RuleError("empty condition")
        node = self._expr()
        if self.pos != len(self.tokens):
            raise RuleError(f"unexpected '{self.tokens[self.pos]}' in condition")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise RuleError("condition ended too early")
        self.pos += 1
        return tok

    def _expr(self) -> tuple:
        node = self._term()
        while self._peek() == "or":
            self._take()
            node = ("or", node, self._term())
        return node

    def _term(self) -> tuple:
        node = self._factor()
        while self._peek() == "and":
            self._take()
            node = ("and", node, self._factor())
        return node

    def _factor(self) -> tuple:
        tok = self._take()
        if tok == "not":
            return ("not", self._factor())
        if tok == "(":
            node = self._expr()
            if self._take() != ")":
                raise RuleError("missing ')' in condition")
            return node
        if tok in ("and", "or", ")"):
            raise RuleError(f"unexpected '{tok}' in condition")
        if tok not in self.names:
            raise RuleError(f"condition uses undefined selection '{tok}'")
        return ("name", tok)


def parse_condition(text: str, names: set[str]) -> tuple:
    return _ConditionParser(text, names).parse()


def _evaluate(node: tuple, results: Callable[[str], bool]) -> bool:
    op = node[0]
    if op == "name":
        return results(node[1])
    if op == "not":
        return not _evaluate(node[1], results)
    if op == "and":  # short-circuit: skip the right side if the left is False
        return _evaluate(node[1], results) and _evaluate(node[2], results)
    if op == "or":
        return _evaluate(node[1], results) or _evaluate(node[2], results)
    raise AssertionError(f"bad node {node}")


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #

@dataclass
class Rule:
    id: str
    title: str
    level: str
    attack: list[str]
    description: str
    falsepositives: list[str]
    selections: dict[str, list[Matcher]]
    condition: tuple
    source: str = ""

    def matches(self, event: Event) -> bool:
        def selection_true(name: str) -> bool:
            return all(m.matches(event) for m in self.selections[name])
        return _evaluate(self.condition, selection_true)


REQUIRED = ("id", "title", "level", "detection")
LEVELS = ("low", "medium", "high", "critical")


def load_rule(data: dict, source: str = "") -> Rule:
    if not isinstance(data, dict):
        raise RuleError(f"{source}: rule must be a YAML map")
    for key in REQUIRED:
        if key not in data:
            raise RuleError(f"{source}: missing '{key}'")
    rule_id = str(data["id"])
    if data["level"] not in LEVELS:
        raise RuleError(f"{rule_id}: level must be one of {LEVELS}")
    detection = dict(data["detection"])
    condition_text = detection.pop("condition", None)
    if not condition_text:
        raise RuleError(f"{rule_id}: detection needs a 'condition'")
    selections = {name: _build_selection(rule_id, name, body) for name, body in detection.items()}
    try:
        condition = parse_condition(str(condition_text), set(selections))
    except RuleError as e:
        raise RuleError(f"{rule_id}: {e}") from e
    attack = data.get("attack", [])
    return Rule(
        id=rule_id,
        title=str(data["title"]),
        level=data["level"],
        attack=attack if isinstance(attack, list) else [attack],
        description=str(data.get("description", "")).strip(),
        falsepositives=list(data.get("falsepositives", [])),
        selections=selections,
        condition=condition,
        source=source,
    )


def load_rules(directory: str | Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(directory).glob("*.yml")):
        with open(path, encoding="utf-8") as fh:
            rules.append(load_rule(yaml.safe_load(fh), source=path.name))
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise RuleError(f"duplicate rule ids: {sorted(dupes)}")
    return rules


@dataclass
class Alert:
    rule: Rule
    event: Event


def detect(events: list[Event], rules: list[Rule]) -> list[Alert]:
    return [Alert(rule, ev) for ev in events for rule in rules if rule.matches(ev)]
