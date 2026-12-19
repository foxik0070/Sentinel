"""The history window shows HISTORY.md (English) or HISTORY.cs.md (Czech) by the UI language."""
import unittest
from unittest import mock

from flask import Flask


class HistoryLanguage(unittest.TestCase):
    def setUp(self):
        from sentinel.routes import export
        with mock.patch.object(export, "requires_auth", lambda f: f):
            bp = export.create_blueprint(mock.MagicMock())
        app = Flask(__name__)
        app.register_blueprint(bp)
        self.client = app.test_client()

    def _get(self, url, **kw):
        return self.client.get(url, **kw).get_json()["content"]

    def test_by_language(self):
        self.assertTrue(self._get('/api/history?lang=en').startswith("# Change history"))
        self.assertTrue(self._get('/api/history?lang=cs').startswith("# Historie změn"))
        self.client.set_cookie('sentinel_lang', 'en')
        self.assertTrue(self._get('/api/history').startswith("# Change history"))

    def test_same_releases_in_both(self):
        import re
        from sentinel import config
        ver = lambda p: re.findall(r"^## \[?v?([\d.]+)", (config.PROJECT_ROOT / p).read_text(encoding="utf-8"), re.M)
        self.assertEqual(ver("HISTORY.md"), ver("HISTORY.cs.md"))


if __name__ == '__main__':
    unittest.main()
