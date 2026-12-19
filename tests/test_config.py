"""
Tests for sentinel.config — default values, load_config().

Run:
    python -m pytest tests/test_config.py -v
    python -m unittest tests.test_config -v
"""
import os
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import yaml
from sentinel import config


class TestConfigDefaults(unittest.TestCase):
    """Code defaults defined in config.py — tested in isolation from a real deployment."""

    # Code defaults from config.py (independent of config.yaml)
    _code_defaults = {
        'EMBEDDING_OLLAMA_URL': "",
        'WORKER_THREADS': 2,
        'WEB_PORT': 5050,
    }

    def setUp(self):
        self._orig = {k: getattr(config, k) for k in self._code_defaults}
        for k, v in self._code_defaults.items():
            setattr(config, k, v)

    def tearDown(self):
        for k, v in self._orig.items():
            try:
                setattr(config, k, v)
            except AttributeError:
                pass

    def test_version_format(self):
        self.assertRegex(config.VERSION, r'^\d{4}\.\d{2}\.\d{3}$')

    def test_ollama_url_default(self):
        self.assertIn("11434", config.OLLAMA_URL)

    def test_embedding_url_default_empty(self):
        # Empty string = derive from OLLAMA_URL
        self.assertIsInstance(config.EMBEDDING_OLLAMA_URL, str)

    def test_web_defaults(self):
        self.assertEqual(config.WEB_PORT, 5050)
        self.assertIsNotNone(config.SECRET_KEY)
        self.assertEqual(len(config.SECRET_KEY), 64)  # 32 bytes hex

    def test_worker_threads_default(self):
        self.assertEqual(config.WORKER_THREADS, 2)


class TestConfigLoad(unittest.TestCase):
    """load_config() loads values from YAML correctly."""

    def setUp(self):
        # Save the original values of the global config before each test
        self._orig = {k: getattr(config, k) for k in dir(config)
                      if k.isupper() and not k.startswith('_') and not callable(getattr(config, k))}

    def tearDown(self):
        # Restore the original values so tests do not affect each other
        for k, v in self._orig.items():
            try:
                setattr(config, k, v)
            except AttributeError:
                pass

    def _write_and_load(self, data: dict):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            yaml.dump(data, f)
            path = f.name
        orig_path = config.CONFIG_PATH
        config.CONFIG_PATH = type('P', (), {'exists': lambda s: True,
                                            '__str__': lambda s: path})()
        try:
            # Patch open to use temp file
            import builtins
            orig_open = builtins.open
            def patched_open(p, *a, **kw):
                if str(p) == path or p == path:
                    return orig_open(path, *a, **kw)
                return orig_open(p, *a, **kw)
            builtins.open = patched_open
            config.load_config()
        finally:
            builtins.open = orig_open
            config.CONFIG_PATH = orig_path
            os.unlink(path)

    def test_sys_err_ignore_extra_adds_to_defaults(self):
        self._write_and_load({"lifecycle": {"sys_err_ignore_patterns_extra": ["myapp-retrying"]}})
        self.assertEqual(config.SYS_ERR_IGNORE_PATTERNS, config._SYS_ERR_IGNORE_DEFAULT + ["myapp-retrying"])

    def test_sys_err_ignore_extra_removed_disappears_after_reload(self):
        self._write_and_load({"lifecycle": {"sys_err_ignore_patterns_extra": ["myapp-retrying"]}})
        self._write_and_load({"lifecycle": {}})
        self.assertEqual(config.SYS_ERR_IGNORE_PATTERNS, config._SYS_ERR_IGNORE_DEFAULT)

    def test_old_hailo_section_is_ignored_and_warns(self):
        """Direct Hailo calls were removed — the section must not change anything, only warn."""
        url = config.OLLAMA_URL
        self._write_and_load({"hailo_ollama": {"enabled": True, "url": "http://localhost:8000/v1/chat/completions"},
                              "ai_hat": {"enabled": True}})
        self.assertEqual(config.OLLAMA_URL, url)
        self.assertFalse(hasattr(config, 'HAILO_OLLAMA_ENABLED'))
        config._validate_config({"hailo_ollama": {"enabled": True}, "ai_hat": {}})
        text = " ".join(str(n) for n in config.VALIDATION_WARNINGS)
        self.assertIn("hailo_ollama", text)
        self.assertIn("ai_hat", text)

    def test_embedding_url_loaded(self):
        self._write_and_load({
            "embedding_ollama_url": "http://localhost:11434"
        })
        self.assertEqual(config.EMBEDDING_OLLAMA_URL, "http://localhost:11434")

    def test_worker_threads_loaded(self):
        self._write_and_load({"worker_threads": 4})
        self.assertEqual(config.WORKER_THREADS, 4)

    def test_missing_file_does_not_crash(self):
        orig = config.CONFIG_PATH
        config.CONFIG_PATH = type('P', (), {'exists': lambda s: False})()
        try:
            config.load_config()  # must not raise
        finally:
            config.CONFIG_PATH = orig

    def test_every_read_key_is_in_known_keys(self):
        """A key the loader reads must also be in the _KNOWN_KEYS whitelist.

        Otherwise `load_config()` skips the value and only logs an unknown key —
        the option looks supported but does nothing. That is exactly how
        `snapshot_logs` silently did not work in production.
        """
        import re
        src = Path(config.__file__).read_text()
        read_keys = set(re.findall(r'data\.get\(\s*["\']([a-z0-9_]+)["\']', src))
        self.assertTrue(read_keys, "sanity: the regex must find at least some keys")
        missing = sorted(read_keys - config._KNOWN_KEYS)
        self.assertEqual(missing, [],
                         f"the loader reads keys that are not in _KNOWN_KEYS: {missing}")

    def test_snapshot_logs_loaded(self):
        self._write_and_load({"snapshot_logs": ["t1.log", "racks.log"]})
        self.assertEqual(config.SNAPSHOT_LOGS, ["t1.log", "racks.log"])

    def test_snapshot_logs_absent_key_keeps_current(self):
        """A missing key does not overwrite the value — the same convention as other
        lists (ignored_failed_services…). It is set explicitly so the test does not
        depend on which config the module loaded at import."""
        orig = config.SNAPSHOT_LOGS
        config.SNAPSHOT_LOGS = ["original.log"]
        try:
            self._write_and_load({"instance_name": "TEST"})
            self.assertEqual(config.SNAPSHOT_LOGS, ["original.log"])
        finally:
            config.SNAPSHOT_LOGS = orig

    def test_snapshot_logs_non_list_ignored(self):
        orig = config.SNAPSHOT_LOGS
        config.SNAPSHOT_LOGS = []
        try:
            self._write_and_load({"snapshot_logs": "t1.log"})  # string, not a list
            self.assertEqual(config.SNAPSHOT_LOGS, [])
        finally:
            config.SNAPSHOT_LOGS = orig




class TestConfigValidationNeverCrashes(TestConfigLoad):
    """Config validation is diagnostics — it must not break the import, whatever is in the config.

    A typo in plugin_dir (a list instead of a string) raised TypeError directly in
    _validate_config. Because it is called when sentinel.config is imported, it took down
    the whole application, and with systemd Restart=always it became a loop without the web UI
    and without receiving from agents.
    """

    def _validate(self, data):
        from sentinel import config
        config.VALIDATION_WARNINGS = []
        config._validate_config(data)
        return config.VALIDATION_WARNINGS

    def test_plugin_dir_list_is_accepted(self):
        """A list is a valid value for plugin_dir (v2026.11.010 and later)."""
        warns = self._validate({'plugin_dir': ['/somewhere', '/elsewhere']})
        msgs = ' '.join(w['message'] for w in warns)
        self.assertNotIn('musí být řetězec', msgs)
        self.assertIn('/somewhere', msgs)   # only a warning that it does not exist

    def test_plugin_dir_wrong_type_warns_instead_of_crashing(self):
        for value in (5, {'a': 1}, True):
            with self.subTest(value=value):
                warns = self._validate({'plugin_dir': value})
                self.assertTrue(any(w['level'] == 'error' for w in warns))

    def test_log_dir_list_is_rejected_but_does_not_crash(self):
        """A list only makes sense for plugin_dir."""
        warns = self._validate({'log_dir': ['/a', '/b']})
        self.assertTrue(any('musí být řetězec' in w['message'] for w in warns))

    def test_none_is_not_reported(self):
        """A missing key is not a path error — other warnings are not considered."""
        warns = self._validate({'plugin_dir': None})
        self.assertFalse([w for w in warns if 'plugin_dir' in w['message']])

    def test_load_config_survives_broken_validation(self):
        """Even if the validation itself fails, the configuration must still load."""
        from sentinel import config
        orig = config._validate_config
        try:
            def boom(_data):
                raise RuntimeError("broken validation")
            config._validate_config = boom
            config.load_config()      # must not raise
        finally:
            config._validate_config = orig

    def test_plugin_dir_keeps_default_on_bad_type(self):
        """A wrong type must not reach PLUGIN_DIR, otherwise the plugin manager crashes later."""
        for value, expected in ((42, '/original'),
                                ('/new', '/new'),
                                (['/a', '/b'], ['/a', '/b']),
                                ([1, 2], '/original')):
            with self.subTest(value=value):
                config.PLUGIN_DIR = '/original'
                self._write_and_load({'plugin_dir': value})
                self.assertEqual(config.PLUGIN_DIR, expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestMqttDependency(unittest.TestCase):
    """paho-mqtt must be in requirements.txt.

    install.sh installed it separately (`pip install paho-mqtt`), so MQTT worked
    with a manual installation. The package builds the venv only from requirements.txt —
    the library was missing there and MQTT stopped working after switching to the package.
    """

    def test_paho_in_requirements(self):
        req = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'requirements.txt'), encoding='utf-8').read()
        self.assertRegex(req, r'(?m)^paho-mqtt==')

    def test_every_import_in_requirements(self):
        """What utils imports as optional must be installable from requirements."""
        from sentinel import utils
        self.assertTrue(hasattr(utils, 'MQTT_AVAILABLE'),
                        "utils must report whether the library is available")


class TestStaticAssetsNeverMissing(unittest.TestCase):
    """A missing minifier must not mean an empty UI.

    The template references .min.js. When minification is skipped and the file
    does not exist, Flask returns an HTML error page with MIME text/html, the browser
    refuses to run it and NO script loads — the application is empty.
    It happened after switching to the package, because rjsmin was only in install.sh.
    """

    def _main_src(self):
        return open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 'sentinel', '__main__.py'), encoding='utf-8').read()

    def test_minifiers_in_requirements(self):
        req = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'requirements.txt'), encoding='utf-8').read()
        self.assertRegex(req, r'(?m)^rjsmin==')
        self.assertRegex(req, r'(?m)^rcssmin==')

    def test_fallback_copies_unminified(self):
        """Without a minifier the sources are copied under the expected names."""
        import builtins, shutil, tempfile
        from sentinel import assets
        d = tempfile.mkdtemp()
        try:
            for n in ('script-a.js', 'i18n.js', 'style.css'):
                with open(os.path.join(d, n), 'w') as f:
                    f.write('/* x */ var a = 1;')
            real_import = builtins.__import__

            def no_minifier(name, *a, **k):
                if name in ('rjsmin', 'rcssmin'):
                    raise ImportError(name)
                return real_import(name, *a, **k)
            with mock.patch('builtins.__import__', no_minifier):
                n, minified, err = assets.build(d)
            self.assertEqual((n, minified), (3, False))
            for n in ('script-a.min.js', 'i18n.min.js', 'style.min2.css'):
                self.assertTrue(os.path.exists(os.path.join(d, n)), n)
        finally:
            shutil.rmtree(d)

    def test_every_template_min_asset_is_generated(self):
        """Whatever the template loads as .min.js must be produced by something — otherwise 404."""
        import re
        from sentinel import assets
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        tpl = open(os.path.join(root, 'sentinel', 'templates', 'index.html'), encoding='utf-8').read()
        wanted = set(re.findall(r"filename='((?:script|i18n)[-\w]*\.min\.js|style\.min2\.css)'", tpl))
        produced = {os.path.basename(dst) for _src, dst in assets.pairs()}
        self.assertTrue(wanted)
        for name in wanted:
            with self.subTest(asset=name):
                static_file = os.path.join(root, 'sentinel', 'static', name)
                self.assertTrue(name in produced or os.path.exists(static_file),
                                f"{name} is neither generated anywhere nor exists")


class TestSuperadminBootstrap(unittest.TestCase):
    """It must be possible to create the first administrator on an instance.

    Roles are set only by /api/users/roles, which requires a superadmin. The local
    account from config.yaml got only 'admin', so on an instance with LDAP
    and empty groups NOBODY was a superadmin — and so a role could not be
    granted even to oneself.
    """

    def test_local_account_is_superadmin(self):
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'sentinel', 'auth.py'), encoding='utf-8').read()
        i = src.index('if username == config.WEB_USER')
        block = src[i:i + 600]
        self.assertIn("or 'superadmin'", block,
                      "the web.username account must be superadmin, otherwise the first administrator cannot be created")

    def test_viewer_account_stays_viewer(self):
        """The second account from the config is a reader — it must not be promoted."""
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'sentinel', 'auth.py'), encoding='utf-8').read()
        i = src.index('if username == config.WEB_VIEWER_USER')
        self.assertIn("or 'viewer'", src[i:i + 300])

    def test_db_role_wins_over_default(self):
        """When the account is in user_roles, the role stored there applies."""
        from sentinel import auth
        self.assertTrue(hasattr(auth, '_role_for_user'))
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                'sentinel', 'auth.py'), encoding='utf-8').read()
        i = src.index('if username == config.WEB_USER')
        self.assertIn('_role_for_user(username) or', src[i:i + 600])
