"""488: Gradual remediation — the smallest intervention first.

Safety core: the ladder must not be skippable. If it were, the AI would propose a reboot
on the first problem — which is exactly what this mechanism is meant
to prevent.
"""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import remediation as rem

PARAMS = {"service": "nginx", "host": "rpi"}


def att(cmd, status='failed'):
    return {"command": cmd, "status": status}


class TestCatalogSanity(unittest.TestCase):
    def test_first_step_is_always_readonly(self):
        """Before anything is touched, it must be measured first."""
        for name, ladder in rem.LADDERS.items():
            self.assertTrue(ladder['steps'][0].get('readonly'),
                            f"{name} starts with an intervention, not an observation")

    def test_levels_are_ascending(self):
        for name, ladder in rem.LADDERS.items():
            levels = [s['level'] for s in ladder['steps']]
            self.assertEqual(levels, sorted(levels), name)

    def test_destructive_steps_require_human(self):
        """reboot and network restart must not run without a human."""
        for name, ladder in rem.LADDERS.items():
            for s in ladder['steps']:
                if 'reboot' in s['cmd'] or 'restart networking' in s['cmd']:
                    self.assertTrue(s.get('requires_human'),
                                    f"{name}: {s['cmd']} does not require a human")

    def test_readonly_steps_never_require_human(self):
        for name, ladder in rem.LADDERS.items():
            for s in ladder['steps']:
                if s.get('readonly'):
                    self.assertFalse(s.get('requires_human'), f"{name}: {s['cmd']}")

    def test_every_step_has_description(self):
        for name, ladder in rem.LADDERS.items():
            for s in ladder['steps']:
                self.assertTrue(s.get('desc'), f"{name}: {s['cmd']}")

    def test_reload_comes_before_restart(self):
        """First a zero-downtime config reload, only then a restart."""
        steps = [s['cmd'] for s in rem.LADDERS['service_failed']['steps']]
        self.assertLess(steps.index('systemctl reload {service}'),
                        steps.index('systemctl restart {service}'))

    def test_restart_comes_before_reboot(self):
        steps = [s['cmd'] for s in rem.LADDERS['service_failed']['steps']]
        self.assertLess(steps.index('systemctl restart {service}'), steps.index('reboot'))


class TestNextStep(unittest.TestCase):
    def test_starts_at_lowest_level(self):
        s = rem.next_step('service_failed', [], PARAMS)
        self.assertEqual(s['level'], 1)
        self.assertTrue(s['readonly'])

    def test_advances_after_failure(self):
        first = rem.next_step('service_failed', [], PARAMS)
        second = rem.next_step('service_failed', [att(first['command'])], PARAMS)
        self.assertGreater(second['level'], first['level'])

    def test_stops_when_something_worked(self):
        """When the intervention worked, there is no reason to go higher."""
        s = rem.next_step('service_failed',
                          [att('systemctl reload nginx', 'worked')], PARAMS)
        self.assertIsNone(s)

    def test_waits_while_verification_pending(self):
        """Escalating before verification would restart something that may be recovering."""
        s = rem.next_step('service_failed',
                          [att('systemctl reload nginx', 'pending')], PARAMS)
        self.assertIsNone(s)

    def test_cannot_skip_to_reboot(self):
        """Core of 488: a reboot is not offered without exhausting the lower steps."""
        s = rem.next_step('service_failed', [], PARAMS)
        self.assertNotIn('reboot', s['command'])

    def test_reboot_only_after_all_lower_failed(self):
        tried = []
        seen = []
        for _ in range(10):
            s = rem.next_step('service_failed', tried, PARAMS)
            if s is None:
                break
            seen.append(s['command'])
            tried.append(att(s['command']))
        self.assertEqual(seen[-1], 'reboot')
        self.assertTrue(all('reboot' not in c for c in seen[:-1]))

    def test_reboot_flagged_for_human(self):
        tried = [att(s['command']) for s in rem.plan('service_failed', PARAMS)[:-1]]
        s = rem.next_step('service_failed', tried, PARAMS)
        self.assertEqual(s['command'], 'reboot')
        self.assertTrue(s['requires_human'])

    def test_ladder_exhausted_returns_none(self):
        tried = [att(s['command']) for s in rem.plan('service_failed', PARAMS)]
        self.assertIsNone(rem.next_step('service_failed', tried, PARAMS))

    def test_unknown_situation(self):
        for bad in ('made_up', '', None, 'reboot'):
            self.assertIsNone(rem.next_step(bad, [], PARAMS))

    def test_steps_needing_param_skipped_without_it(self):
        """Without a service name, steps with a parameter are skipped, not run empty."""
        s = rem.next_step('service_failed', [], {})
        self.assertIsNone(s)

    def test_param_is_substituted(self):
        s = rem.next_step('service_failed', [], {"service": "sshd"})
        self.assertIn('sshd', s['command'])
        self.assertNotIn('{service}', s['command'])

    def test_param_injection_rejected(self):
        for bad in ('nginx; rm -rf /', 'a && id', '$(whoami)', '`id`', 'a b'):
            self.assertIsNone(rem.next_step('service_failed', [], {"service": bad}),
                              f"let through: {bad}")

    def test_malformed_attempts_do_not_raise(self):
        for bad in (None, [], [None], [{}], [{'command': None}], ['text']):
            try:
                rem.next_step('service_failed', bad, PARAMS)
            except Exception as e:
                self.fail(f"{bad!r} → {type(e).__name__}: {e}")

    def test_disk_full_ladder_has_no_param(self):
        s = rem.next_step('disk_full', [], {})
        self.assertIsNotNone(s)
        self.assertEqual(s['level'], 1)


class TestPlan(unittest.TestCase):
    def test_full_ladder_returned(self):
        p = rem.plan('service_failed', PARAMS)
        self.assertGreaterEqual(len(p), 4)
        self.assertEqual([x['level'] for x in p], sorted(x['level'] for x in p))

    def test_unknown_situation_empty(self):
        self.assertEqual(rem.plan('nesmysl', PARAMS), [])

    def test_no_placeholders_left(self):
        for name in rem.LADDERS:
            for step in rem.plan(name, PARAMS):
                self.assertNotIn('{', step['command'], f"{name}: {step['command']}")


class TestPrompt(unittest.TestCase):
    def test_lists_situations_not_commands(self):
        """The model must not see the commands — it is not supposed to choose them."""
        p = rem.plan_prompt('rpi', 'storage', 'disk full')
        for sid in rem.LADDERS:
            self.assertIn(sid, p)
        for forbidden in ('reboot', 'systemctl restart', 'vacuum-time'):
            self.assertNotIn(forbidden, p, f"prompt reveals a command: {forbidden}")

    def test_includes_problem(self):
        p = rem.plan_prompt('rpi', 'storage', 'disk full')
        self.assertIn('rpi', p)
        self.assertIn('disk full', p)



class TestNormalizeSituation(unittest.TestCase):
    """Small models copy the format from the prompt (`id="x"`) instead of the bare ID."""

    def test_plain_id(self):
        self.assertEqual(rem.normalize_situation('disk_full'), 'disk_full')

    def test_id_prefix_stripped(self):
        for v in ('id="host_unreachable"', "id='host_unreachable'",
                  'ID="HOST_UNREACHABLE"', '  id="host_unreachable"  '):
            self.assertEqual(rem.normalize_situation(v), 'host_unreachable', v)

    def test_quotes_stripped(self):
        for v in ('"disk_full"', "'disk_full'", '`disk_full`'):
            self.assertEqual(rem.normalize_situation(v), 'disk_full', v)

    def test_garbage_stays_unknown(self):
        for v in (None, '', 'nesmysl', 'id=""'):
            self.assertIsNone(rem.next_step(v, [], PARAMS), repr(v))

    def test_next_step_accepts_model_format(self):
        """Regression: exactly what llama3.2 returned on a live issue."""
        s = rem.next_step('id="host_unreachable"', [], {"host": "rpizero2"})
        self.assertIsNotNone(s)
        self.assertEqual(s['level'], 1)
        self.assertIn('rpizero2', s['command'])

if __name__ == '__main__':
    unittest.main(verbosity=2)
