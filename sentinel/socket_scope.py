"""Live events (Socket.IO) honour the permissions and the machine scope of whoever is connected.

A connection that is not restricted joins the rooms `auth` (and `root` for administrators) as before: one emit reaches all of them.
A restricted connection (a machine scope, or fewer permissions) joins NO shared room. For each event the server looks at who is
connected and sends it, to that connection only, if the machine of the event is in their scope and the permission fits.
Events that belong to no machine (the API watch, general alerts) reach unrestricted connections only.
"""
import threading

_lock = threading.Lock()
_sockets = {}                        # sid -> permissions.Access of the connected person
RESERVED_ROOMS = ("auth", "root")    # nobody may join them by name (join_private)

# event -> permission a restricted connection needs to receive it
PERM_FOR = {"new_issue": "incidents.read", "new_alert": "incidents.read", "issue_resolved": "incidents.read", "ai_alert": "incidents.read"}


def register(sid, access):
    with _lock:
        _sockets[sid] = access


def unregister(sid):
    with _lock:
        _sockets.pop(sid, None)


def restricted_sockets():
    with _lock:
        return [(sid, a) for sid, a in _sockets.items() if not a.unrestricted]


def is_restricted(sid):
    with _lock:
        return sid in _sockets


def is_reserved(room):
    room = str(room or "")
    with _lock:
        return room in RESERVED_ROOMS or room in _sockets


def emit(socketio, event, payload, host=None, cluster=None, root=False):
    """Sends `event` to everybody who may see it. `host` is the machine of the event (None = no machine)."""
    socketio.emit(event, payload, to="root" if root else "auth")
    if not host:
        return
    need = PERM_FOR.get(event)
    for sid, a in restricted_sockets():
        if need and not a.has(need):
            continue
        if root and not (a.has("root") and a.role in ("admin", "superadmin")):
            continue
        if not a.allows_host(host, cluster):
            continue
        try:
            socketio.emit(event, payload, to=sid)
        except Exception:                                    # noqa: BLE001
            pass
