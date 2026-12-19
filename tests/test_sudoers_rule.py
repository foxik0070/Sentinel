"""The sudo rule the package installs for the user `sentinel` allows exactly `systemctl restart sentinel` and nothing else."""
import os
import re
import shutil
import subprocess

import pytest

BUILD = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "packaging", "build.sh")

pytestmark = pytest.mark.skipif(not os.path.isfile(BUILD), reason="packaging scripts are only in the monorepo")


def _rule():
    with open(BUILD, encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"printf '(sentinel ALL=\(root\) NOPASSWD:[^']*?)\n?'", text)
    assert m, "the sudoers rule is not in packaging/build.sh any more"
    return m.group(1).strip()


def test_only_the_restart_of_the_sentinel_service_is_allowed():
    rule = _rule()
    head, cmds = rule.split("NOPASSWD:", 1)
    assert head.strip() == "sentinel ALL=(root)"
    allowed = [c.strip() for c in cmds.split(",")]
    assert allowed, rule
    for c in allowed:
        assert re.fullmatch(r"/(usr/)?bin/systemctl restart sentinel", c), c


def test_no_wildcards_no_other_tags_no_all():
    rule = _rule()
    assert "*" not in rule
    assert not re.search(r"\b(SETENV|EXEC|ALL)\b(?!=\(root\))", rule.replace("sentinel ALL=(root)", ""))
    assert rule.count("NOPASSWD:") == 1


@pytest.mark.skipif(not shutil.which("visudo"), reason="visudo not installed")
def test_visudo_accepts_the_rule(tmp_path):
    f = tmp_path / "sentinel-restart"
    f.write_text(_rule() + "\n")
    r = subprocess.run(["visudo", "-cf", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
