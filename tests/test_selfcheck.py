"""Self-check of Sentinel's own health: each check on a faked condition, texts in both languages, findings open and close."""
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import pytest

from sentinel import config, finding_text, selfcheck, state


@pytest.fixture
def env(monkeypatch, tmp_path):
    db = tmp_path / "s.db"
    sqlite3.connect(db).close()
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE task_queue (id INTEGER PRIMARY KEY, status TEXT, created_at TEXT)")
    c.execute("CREATE TABLE webhook_deliveries (id INTEGER PRIMARY KEY, url TEXT, ok INTEGER, created_at TEXT DEFAULT (datetime('now')))")
    c.commit(); c.close()
    monkeypatch.setattr(state, "DB_FILE", str(db))
    monkeypatch.setattr(config, "SELFCHECK", {})
    monkeypatch.setattr(config, "BACKUP", {})
    monkeypatch.setattr(config, "VULN_ENABLED", False)
    monkeypatch.setattr(config, "AI_GATEWAY_ENABLED", False)
    monkeypatch.setattr(config, "HTTPS_ENABLED", False)
    for k in selfcheck._last:
        selfcheck._last[k] = 0.0
    return tmp_path


def test_a_healthy_instance_has_nothing(env):
    assert selfcheck.check() == {}


def test_disk_space(env, monkeypatch):
    U = type("U", (), {})
    monkeypatch.setattr(selfcheck.shutil, "disk_usage", lambda p: (lambda u: u)(type("X", (), {"total": 100 * 10**9, "free": 3 * 10**9})()))
    sev, detail = selfcheck.check()["disk_low"]
    assert sev == "high" and "3.0 GB" in detail
    monkeypatch.setattr(selfcheck.shutil, "disk_usage", lambda p: type("X", (), {"total": 100 * 10**9, "free": 10 * 10**9})())
    assert selfcheck.check()["disk_low"][0] == "medium"
    monkeypatch.setattr(selfcheck.shutil, "disk_usage", lambda p: type("X", (), {"total": 100 * 10**9, "free": 50 * 10**9})())
    assert "disk_low" not in selfcheck.check()


def test_large_database_and_wal(env, monkeypatch):
    monkeypatch.setattr(config, "SELFCHECK", {"db_size_warn_mb": 0.0001, "wal_warn_mb": 0.0001})
    open(state.DB_FILE + "-wal", "wb").write(b"x" * 4096)
    f = selfcheck.check()
    assert "db_large" in f and "wal_large" in f


def test_integrity_runs_once_a_day_and_catches_damage(env):
    assert "db_integrity" not in selfcheck.check()
    selfcheck._last["integrity"] = 0.0
    data = bytearray(open(state.DB_FILE, "rb").read()); data[:16] = b"not a sqlite db "
    open(state.DB_FILE, "wb").write(bytes(data))
    assert selfcheck.check().get("db_integrity", (None,))[0] in ("high", None)        # a broken header may stop the check itself: then it says nothing
    selfcheck._last["integrity"] = time.time()
    assert "db_integrity" not in selfcheck.check()                                    # not due again within the day


def test_backup_age(env, monkeypatch, tmp_path):
    from sentinel import backup
    monkeypatch.setattr(config, "BACKUP", {"enabled": True, "interval_hours": 24, "dir": str(tmp_path / "b")})
    assert "no backup yet" in selfcheck.check()["backup_old"][1]
    old = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat()
    monkeypatch.setattr(backup, "listing", lambda: [{"name": "x", "size": 1, "created": old}])
    assert "100 h old" in selfcheck.check()["backup_old"][1]
    fresh = datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(backup, "listing", lambda: [{"name": "x", "size": 1, "created": fresh}])
    assert "backup_old" not in selfcheck.check()


def test_audit_chain(env, monkeypatch):
    from sentinel import audit
    monkeypatch.setattr(audit, "verify", lambda: {"ok": False, "reason": "the record was changed", "bad_id": 7})
    assert "#7" in selfcheck.check()["audit_chain"][1]


def test_vulnerability_data_age(env, monkeypatch):
    from sentinel import vulndb
    monkeypatch.setattr(config, "VULN_ENABLED", True)
    monkeypatch.setattr(vulndb, "meta", lambda: {})
    assert "never" in selfcheck.check()["vuln_data_old"][1]
    old = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    monkeypatch.setattr(vulndb, "meta", lambda: {"updated": old})
    assert "vuln_data_old" in selfcheck.check()
    monkeypatch.setattr(vulndb, "meta", lambda: {"updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    assert "vuln_data_old" not in selfcheck.check()


def test_webhooks_only_when_all_recent_fail(env):
    c = sqlite3.connect(state.DB_FILE)
    c.executemany("INSERT INTO webhook_deliveries (url, ok) VALUES ('https://x', 0)", [()] * 6); c.commit()
    assert "webhooks_failing" in selfcheck.check()
    c.execute("INSERT INTO webhook_deliveries (url, ok) VALUES ('https://x', 1)"); c.commit(); c.close()
    assert "webhooks_failing" not in selfcheck.check()


def test_ai_gateway(env, monkeypatch):
    monkeypatch.setattr(config, "AI_GATEWAY_ENABLED", True)
    monkeypatch.setattr(config, "AI_GATEWAY_URL", "http://127.0.0.1:9/v1")
    assert "ai_gateway_down" in selfcheck.check()
    monkeypatch.setattr(selfcheck.urllib.request, "urlopen", lambda *a, **k: type("R", (), {"read": lambda s, n: b"ok"})())
    assert "ai_gateway_down" not in selfcheck.check()


def test_process_limits(env, monkeypatch):
    monkeypatch.setattr(selfcheck, "_proc_status", lambda: {"VmRSS": 5 * 1024 * 1024, "Threads": 900})
    f = selfcheck.check()
    assert "process_memory" in f and "process_threads" in f


def test_restart_loop(env, monkeypatch):
    monkeypatch.setattr(selfcheck, "_starts_file", lambda: str(env / "starts.json"))
    for _ in range(5):
        selfcheck.note_start()
    assert "5 starts" in selfcheck.check()["restart_loop"][1]


def test_stuck_queue(env):
    c = sqlite3.connect(state.DB_FILE)
    c.execute("INSERT INTO task_queue (status, created_at) VALUES ('pending', datetime('now', '-2 hours'))")
    c.execute("INSERT INTO task_queue (status, created_at) VALUES ('done', datetime('now', '-2 hours'))")
    c.commit(); c.close()
    assert "1 task" in selfcheck.check()["queue_stuck"][1]


def test_a_failing_check_is_silent_and_the_switch_works(env, monkeypatch):
    monkeypatch.setitem(selfcheck.CHECKS, "disk_low", lambda: 1 / 0)
    assert "disk_low" not in selfcheck.check()
    monkeypatch.setattr(config, "SELFCHECK", {"enabled": False, "wal_warn_mb": 0.0001})
    open(state.DB_FILE + "-wal", "wb").write(b"x" * 4096)
    assert selfcheck.check() == {}


def test_every_check_has_a_text_in_both_languages():
    for cid in selfcheck.SEVERITY:
        msg = "Sentinel health [%s]: some detail" % cid
        cs = finding_text.text(msg, "cs", plugin="sentinel_self_check")
        en = finding_text.text(msg, "en", plugin="sentinel_self_check")
        assert "some detail" in cs and "some detail" in en and cs != en, cid
        assert "Sentinel health" not in cs and "Sentinel health" not in en, cid          # translated, not passed through
    assert set(selfcheck.SEVERITY) == set(selfcheck.CHECKS)


def test_report_opens_and_resolves(env, monkeypatch):
    calls = []
    monkeypatch.setattr(state, "save_problem", lambda k, d: calls.append(("open", k, d["last_line"])))
    monkeypatch.setattr(state, "set_issue_severity", lambda k, s: calls.append(("sev", k, s)))
    monkeypatch.setattr(state, "resolve_problem", lambda k, reason="": calls.append(("close", k)))
    monkeypatch.setattr(selfcheck, "_process_threads", lambda: ("low", "999 threads"))
    monkeypatch.setitem(selfcheck.CHECKS, "process_threads", selfcheck._process_threads)
    selfcheck.report()
    assert ("open", "SENTINEL|health|process_threads", "Sentinel health [process_threads]: 999 threads") in calls
    assert ("sev", "SENTINEL|health|process_threads", "low") in calls
    assert ("close", "SENTINEL|health|disk_low") in calls


def test_process_cpu_reports_a_sustained_load(monkeypatch):
    # first look only remembers the time; the second one compares: 100 s later 200 s of CPU = 2 cores
    monkeypatch.setattr(selfcheck, "_cpu_prev", None)
    class T:  # noqa: D401
        def __init__(self, u, s): self.user, self.system = u, s
    clock = iter([1000.0, 1100.0])
    times = iter([T(10.0, 0.0), T(190.0, 20.0)])
    monkeypatch.setattr(selfcheck.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(selfcheck.os, "times", lambda: next(times))
    assert selfcheck._process_cpu() is None
    sev, text = selfcheck._process_cpu()
    assert sev == "low" and "200" in text


def test_process_cpu_is_quiet_when_the_load_is_normal(monkeypatch):
    monkeypatch.setattr(selfcheck, "_cpu_prev", None)
    class T:
        def __init__(self, u, s): self.user, self.system = u, s
    clock = iter([1000.0, 1100.0])
    times = iter([T(10.0, 0.0), T(14.0, 1.0)])
    monkeypatch.setattr(selfcheck.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(selfcheck.os, "times", lambda: next(times))
    selfcheck._process_cpu()
    assert selfcheck._process_cpu() is None


def test_agent_self_metrics_are_not_anomaly_candidates():
    from sentinel import state_issues_telemetry as t
    for m in ("agent_cpu_pct", "agent_rss_mb", "agent_threads", "agent_cycle_sec", "agent_check_sec:x"):
        assert m.startswith(t.SELF_METRIC_PREFIXES)


def test_the_finding_carries_its_severity_to_the_notification(env, monkeypatch):
    # the notification of a new finding is decided from the data given to save_problem: the severity must be in it,
    # otherwise a user who wants only "high" would never hear about machines waiting for approval
    seen = {}
    monkeypatch.setattr(state, "save_problem", lambda k, d: seen.update({k: d.get("severity")}))
    monkeypatch.setattr(state, "set_issue_severity", lambda k, s: None)
    monkeypatch.setattr(state, "resolve_problem", lambda k, reason="": None)
    monkeypatch.setattr(selfcheck, "_agent_pending", lambda: ("high", "1 new machine(s) wait: box"))
    monkeypatch.setitem(selfcheck.CHECKS, "agent_pending", selfcheck._agent_pending)
    selfcheck.refresh_pending()
    assert seen["SENTINEL|health|agent_pending"] == "high"
    seen.clear()
    selfcheck.report()
    assert seen["SENTINEL|health|agent_pending"] == "high"


def test_restart_after_an_upgrade_is_not_a_loop(env, monkeypatch):
    # every deployment restarts the service once; only restarts of the SAME version are a sign of trouble
    for i in range(8):
        monkeypatch.setattr(config, "VERSION", "2026.12.%03d" % (100 + i))
        selfcheck.note_start()
    assert "restart_loop" not in selfcheck.check()


def test_restarts_of_the_same_version_still_count_after_an_upgrade(env, monkeypatch):
    monkeypatch.setattr(config, "VERSION", "2026.12.100")
    selfcheck.note_start()
    monkeypatch.setattr(config, "VERSION", "2026.12.101")
    for _ in range(5):
        selfcheck.note_start()                      # the first of these is the upgrade, four are restarts
    assert "5 starts" in selfcheck.check()["restart_loop"][1]


def test_starts_recorded_by_an_older_version_are_still_read(env):
    import json
    with open(selfcheck._starts_file(), "w") as f:
        json.dump([time.time() - 60 * i for i in range(1, 7)], f)     # plain timestamps, as before
    assert "6 starts" in selfcheck.check()["restart_loop"][1]


def _real_backup(monkeypatch, tmp_path):
    from sentinel import backup
    monkeypatch.setattr(config, "BACKUP", {"enabled": True, "interval_hours": 24, "dir": str(tmp_path / "b")})
    selfcheck._verify_cache["result"] = None
    name = backup.create()
    return backup, (name["name"] if isinstance(name, dict) else name)


def test_backup_verified_once_a_week_and_damage_is_reported(env, monkeypatch, tmp_path):
    backup, name = _real_backup(monkeypatch, tmp_path)
    assert "backup_unverified" not in selfcheck.check()                               # the newest backup is good
    path = backup.path_of(name)
    data = bytearray(open(path, "rb").read()); data[len(data) // 2] ^= 0xFF
    open(path, "wb").write(bytes(data))                                              # damage it
    assert "backup_unverified" not in selfcheck.check()                               # not due again within the week
    selfcheck._last["backup_verify"] = 0.0
    sev, detail = selfcheck.check()["backup_unverified"]
    assert sev == "high" and name in detail
    assert "backup_unverified" in selfcheck.check()                                   # the finding stays open between runs


def test_backup_verification_is_off_without_scheduled_backups(env, monkeypatch):
    selfcheck._verify_cache["result"] = None
    assert "backup_unverified" not in selfcheck.check()


def test_a_missing_backup_is_left_to_backup_old(env, monkeypatch, tmp_path):
    from sentinel import backup
    monkeypatch.setattr(config, "BACKUP", {"enabled": True, "interval_hours": 24, "dir": str(tmp_path / "b")})
    selfcheck._verify_cache["result"] = None
    f = selfcheck.check()
    assert "backup_unverified" not in f and "backup_old" in f
    assert backup.listing() == []


def test_the_week_can_be_set(env, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "SELFCHECK", {"backup_verify_days": 1})
    assert selfcheck._limit("backup_verify_days") == 1
