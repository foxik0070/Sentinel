"""Small bounded pools for work that is started once per event (a notification, an auto-remediation, an issue sync).

A thread per event is fine until a burst arrives (a mass outage, a hundred tickets at once): then hundreds of threads
wait on the network at the same time. Here each kind of work has a fixed number of daemon workers and a bounded queue;
a task that does not fit is refused (and logged) instead of growing without limit. Daemon threads on purpose: a stuck
network call must not hold up the shutdown of the service.
"""
import logging
import queue
import threading

logger = logging.getLogger(__name__)

LIMITS = {"notify": 4, "remediate": 2, "sync": 2, "aegis": 3}   # workers per kind
DEFAULT_LIMIT = 2
QUEUE_MAX = 200

_lock = threading.Lock()
_queues = {}


def _worker(kind, q):
    while True:
        fn, args, kwargs = q.get()
        try:
            fn(*args, **kwargs)
        except Exception:
            logger.exception("background task '%s' failed", kind)


def submit(kind, fn, *args, **kwargs):
    """Run fn(*args, **kwargs) in the pool of this kind. True = accepted, False = the queue is full (dropped)."""
    with _lock:
        q = _queues.get(kind)
        if q is None:
            q = _queues[kind] = queue.Queue(maxsize=QUEUE_MAX)
            for i in range(LIMITS.get(kind, DEFAULT_LIMIT)):
                threading.Thread(target=_worker, args=(kind, q), daemon=True, name="bg-%s-%d" % (kind, i)).start()
    try:
        q.put_nowait((fn, args, kwargs))
        return True
    except queue.Full:
        logger.warning("background queue '%s' is full, a task was dropped", kind)
        return False
