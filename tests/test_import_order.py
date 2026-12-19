"""Regression: the `state` facade must be complete regardless of import order.

`config.load_config()` runs when config is imported and used to pull in the
`state` facade. When `state_agents` was imported first, it triggered the
facade import in the middle of its initialisation — `from .state_agents import *`
then copied only part of the names and `state` lost ~60 functions.

It failed only at run time (AttributeError) and only with some import orders,
so it stayed hidden for a long time. The test checks it in a separate process,
because modules once imported stay in memory.
"""
import os
import subprocess
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A function from each facade sub-module — if `import *` were cut short, it disappears.
_PROBE = (
    "auto_resolve_old_problems",   # state_agents
    "save_problem",                # state_issues
    "init_db",                     # state_base
)


def _facade_names(preamble: str) -> set:
    """Imports state after `preamble` in a clean process and returns its names."""
    code = (
        f"import sys; sys.path.insert(0, {_ROOT!r})\n"
        f"{preamble}\n"
        "from sentinel import state\n"
        "print(' '.join(n for n in dir(state) if not n.startswith('_')))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, timeout=120)
    if out.returncode != 0:
        raise AssertionError(f"import failed: {out.stderr[-600:]}")
    return set(out.stdout.split())


class TestFacadeCompleteness(unittest.TestCase):
    ORDERS = {
        "state first": "from sentinel import state",
        "state_agents first": "import sentinel.state_agents",
        "config first": "import sentinel.config",
        "utils first": "import sentinel.utils",
        "state_issues first": "import sentinel.state_issues",
        "state_base first": "import sentinel.state_base",
    }

    def test_probe_symbols_present_in_every_order(self):
        for label, preamble in self.ORDERS.items():
            with self.subTest(order=label):
                names = _facade_names(preamble)
                for sym in _PROBE:
                    self.assertIn(sym, names, f"{label}: missing {sym}")

    def test_name_count_identical_across_orders(self):
        """Not just selected functions — the whole facade must be the same."""
        baseline = _facade_names(self.ORDERS["state first"])
        for label, preamble in self.ORDERS.items():
            with self.subTest(order=label):
                missing = baseline - _facade_names(preamble)
                self.assertEqual(missing, set(), f"{label}: missing {sorted(missing)[:10]}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
