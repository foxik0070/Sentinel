"""Listen addresses: an address, a host name or the NAME OF A NETWORK INTERFACE.

`web.host: eth1` makes the service listen on the first IPv4 address of eth1 only, so the web interface can
sit on the management network while another interface faces the internet. Resolution happens when the
service starts; an address that cannot be resolved falls back to the loopback address (a service that
listens nowhere is safer than one that listens everywhere by mistake) and says so in the log.
"""
import fcntl
import ipaddress
import socket
import struct

LOOPBACK = "127.0.0.1"
_SIOCGIFADDR = 0x8915


def _interface_ipv4(name: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = fcntl.ioctl(s.fileno(), _SIOCGIFADDR, struct.pack("256s", name[:15].encode()))
        return socket.inet_ntoa(packed[20:24])
    finally:
        s.close()


def resolve(spec) -> str:
    """One listen address from an address, an interface name or a host name. Raises ValueError."""
    spec = str(spec if spec is not None else "").strip()
    if not spec:
        raise ValueError("empty address")
    try:
        ipaddress.ip_address(spec)
        return spec
    except ValueError:
        pass
    if spec in {n for _i, n in socket.if_nameindex()}:
        try:
            return _interface_ipv4(spec)
        except OSError:
            raise ValueError(f"interface {spec} has no IPv4 address")
    try:
        return socket.gethostbyname(spec)
    except OSError:
        raise ValueError(f"{spec!r} is neither an address, an interface nor a resolvable host name")


def resolve_all(spec) -> list:
    """Several listen addresses (a list, or a comma-separated string). Entries that fail are returned in the
    second value so the caller can log them: (addresses, [(entry, reason), …])."""
    items = spec if isinstance(spec, (list, tuple)) else str(spec or "").split(",")
    good, bad = [], []
    for x in items:
        x = str(x).strip()
        if not x:
            continue
        try:
            good.append(resolve(x))
        except ValueError as e:
            bad.append((x, str(e)))
    return good, bad


def listen_address(spec, log=print) -> str:
    """The single address a service should bind to. Falls back to the loopback address."""
    if isinstance(spec, (list, tuple)):
        if len(spec) > 1:
            log(f"[!] Only one listen address is supported here, using the first of {list(spec)!r}; "
                f"use 0.0.0.0 and the firewall for several.")
        spec = spec[0] if spec else ""
    try:
        return resolve(spec)
    except ValueError as e:
        log(f"[!] Cannot use listen address: {e}. Listening on {LOOPBACK} only.")
        return LOOPBACK
