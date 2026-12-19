"""The weekly database maintenance: checkpoint the write-ahead log, vacuum, then refresh the planner statistics
(VACUUM leaves the query planner with outdated numbers)."""
from sentinel import state_issues_telemetry as t


class _Conn:
    def __init__(self):
        self.sql, self.closed = [], False

    def execute(self, q, *a):
        self.sql.append(q)

    def close(self):
        self.closed = True


def test_vacuum_checkpoints_vacuums_and_optimizes_in_order(monkeypatch):
    c = _Conn()
    monkeypatch.setattr(t, "_get_conn", lambda: c)
    t.run_db_vacuum()
    assert c.sql == ["PRAGMA wal_checkpoint(TRUNCATE)", "VACUUM", "PRAGMA optimize"]
    assert c.closed


def test_a_failure_is_logged_and_does_not_raise(monkeypatch):
    def boom():
        raise RuntimeError("locked")
    monkeypatch.setattr(t, "_get_conn", boom)
    t.run_db_vacuum()
