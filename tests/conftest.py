import json
from pathlib import Path

import pytest

from linux_hunt import parser, rules

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
RULES_DIR = ROOT / "rules"


@pytest.fixture(scope="session")
def all_rules():
    return rules.load_rules(RULES_DIR)


@pytest.fixture(scope="session")
def expected():
    return json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))


def load(name: str):
    return parser.parse_file(str(FIXTURES / f"{name}.log"))
