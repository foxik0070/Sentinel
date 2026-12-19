# Contributing to Sentinel Commander

A detailed guide (architecture, database, API, frontend, tests) is in the built-in
documentation, section **For developers** (package `sentinel-docs`).

## Quick start

```bash
git clone https://github.com/foxik0070/Sentinel
cd Sentinel
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
SENTINEL_DB_DIR=$(mktemp -d) python -m pytest tests/    # full test suite
```

Sentinel always reads its configuration from `/etc/sentinel/config.yaml`, so run it locally
only in a disposable VM or container. Checking the config without starting:
`python -m sentinel --check-config`.

## Architecture in a nutshell

| Module | Responsibility |
|---|---|
| `__main__.py` | startup, threads, systemd watchdog (`WATCHDOG=1`) |
| `config.py` | loading `config.yaml`, defaults, `{SECRET:ENV}`, validation, hot reload |
| `chat_service.py` | Flask application, Socket.IO, background loops, chat |
| `watcher.py` | log watching (inotify) and config changes |
| `plugin_manager.py` | loading detectors from `plugin_dir` (string or list), custom patterns |
| `state.py` + `state_*.py` | SQLite (WAL), findings, agents, telemetry, audit |
| `issue_lifecycle.py` | automatic resolution, expiry, cleanup |
| `notifier.py`, `user_notify.py` | instance channels and personal notifications |
| `channels.py`, `finding_text.py` | finding classification and readable texts |
| `actions.py`, `safety.py`, `policy.py` | Autofix: proposals, risk classification, allowlist, SSH |
| `routes/` | HTTP API (blueprints) |

Maintenance loops (cleanup, reports) run in `chat_service.py` and `issue_lifecycle.py`.

## Development workflow

- **Tests:** `make test` (= `python -m pytest tests/`, the same suite CI runs).
- **Lint:** `make lint` (= `ruff check sentinel/`; the CI step is blocking, the rules are in `pyproject.toml`).
- **Static files:** `make build` produces the minified files — `sentinel/assets.py`, the same code
  Sentinel runs at startup and the package runs after installation.
- **JS and CSS:** minified files (`script-*.min.js`, `i18n.min.js`, `style.min*.css`) are not in git —
  Sentinel produces them at startup from `static/*.js` and `style.css`. Third-party libraries
  (`chart.min.js`, `qrcode.min.js`, `sortable.min.js`, `static/vendor/`) are versioned and are not deleted.
- **UI texts:** every new key in `static/i18n.js` in Czech and English (enforced by a test).
- **Version:** calendar `YYYY.MM.NNN` in `sentinel/config.py` (`VERSION`), an entry in `HISTORY.md` (English)
  and `HISTORY.cs.md` (Czech) for every release — the UI shows the one matching its language.
- **Code and comments** in English; user-facing texts (UI, findings, AI answers) follow the UI language.

### New detector

A detector can live in any directory from `plugin_dir`:

```python
from sentinel import api

class Detector(api.BaseDetector):
    def process(self, lines, file_path):
        for line in lines:
            if "ERROR" in line:
                api.report_problem("MY_DETECTOR|error", {"status": "active", "last_line": line,
                                                         "channel_type": "infra", "severity": "WARNING"})
```

Register it in `config.yaml` under `detectors:` (`plugin`, `match_pattern`, `enabled`).

### New notification channel

1. A sending function in `sentinel/notifier.py` following the existing channels.
2. Defaults and loading in `sentinel/config.py` (and the key in the list of known keys).
3. A test.

### Security rules

- No secrets in code or in git (in the config `{SECRET:ENV_VAR}`).
- SSH exclusively via `ssh_utils.build_ssh_cmd()`.
- HTML assembled in Python: `html.escape()` on every input. In JS, values inside `onclick="…"` go
  through `_jsArg()` (JSON + escaping), text through `_escape()`.
- New endpoints with `@requires_auth` and a role check inside. Raw log files are for admins
  (`auth.can_read_logs()`), ROOT findings for admins and `read:root`, allowlist changes for the superadmin.
- Commit messages describe the change, not the environment (no machine names or operational numbers).
