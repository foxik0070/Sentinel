"""Work started per event (notification, auto-remediation, issue sync, aegis analysis) runs in small bounded pools,
so a burst of events cannot start hundreds of threads on the machine."""
import threading
import time

from sentinel import background


def _wait(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


def test_tasks_run_with_arguments():
    out = []
    background.submit("t-args", lambda a, b=0: out.append(a + b), 1, b=2)
    assert _wait(lambda: out == [3])


def test_concurrency_never_exceeds_the_limit(monkeypatch):
    # its own kind: the real pools may be busy with notifications of other tests
    monkeypatch.setitem(background.LIMITS, "t-conc", 3)
    limit = 3
    lock, state, gate = threading.Lock(), {"now": 0, "max": 0, "done": 0}, threading.Event()

    def work():
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        gate.wait(2)
        with lock:
            state["now"] -= 1
            state["done"] += 1

    for _ in range(limit * 4):
        assert background.submit("t-conc", work)
    time.sleep(0.2)
    gate.set()
    assert _wait(lambda: state["done"] == limit * 4)
    assert state["max"] <= limit


def test_a_failing_task_does_not_stop_the_worker():
    out = []
    background.submit("t-fail", lambda: 1 / 0)
    background.submit("t-fail", lambda: out.append("after"))
    assert _wait(lambda: out == ["after"])


def test_full_queue_drops_instead_of_growing(monkeypatch):
    monkeypatch.setattr(background, "QUEUE_MAX", 2)
    gate = threading.Event()
    results = [background.submit("t-full", gate.wait, 2) for _ in range(background.LIMITS.get("t-full", background.DEFAULT_LIMIT) + 6)]
    gate.set()
    assert False in results          # the surplus was refused
    assert results[0] is True


def test_workers_are_daemon_threads():
    # a stuck network call must not delay the shutdown of the service
    background.submit("t-daemon", lambda: None)
    assert _wait(lambda: any(t.name.startswith("bg-t-daemon") for t in threading.enumerate()))
    assert all(t.daemon for t in threading.enumerate() if t.name.startswith("bg-"))
