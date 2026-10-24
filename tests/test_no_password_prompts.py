"""No check may ever ask the person for a password.

A bare ``sudo`` reads the password from the terminal, so a scan run from a
shell would stop and prompt. Every ``sudo`` a module runs must carry ``-n``
(fail instead of asking).
"""

import ast
from pathlib import Path

MODULES = Path(__file__).resolve().parent.parent / "modules"


def _sudo_argv_lists():
    for path in sorted(MODULES.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.List) and node.elts:
                first = node.elts[0]
                if isinstance(first, ast.Constant) and first.value == "sudo":
                    rest = [e.value for e in node.elts[1:] if isinstance(e, ast.Constant)]
                    yield path.relative_to(MODULES.parent), node.lineno, rest


def test_every_sudo_is_non_interactive():
    offenders = [
        f"{path}:{line}" for path, line, rest in _sudo_argv_lists() if "-n" not in rest[:1]
    ]
    assert offenders == []


def test_guard_sees_the_known_sudo_calls():
    # thermal_throttle_check's sudo powermetrics call was removed on purpose
    assert len(list(_sudo_argv_lists())) >= 3
