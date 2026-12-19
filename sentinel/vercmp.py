"""Package version comparison in pure Python: rpm (rpmvercmp) and dpkg.

Both return -1, 0 or 1. Used to decide whether an installed package is older than the version that fixes a
vulnerability, so the rules are those of the package managers, not a generic "version" sort.
"""
import re


# ── rpm ─────────────────────────────────────────────────────────────────────────
def _rpm_segments(s):
    """Version string -> list of ('~'|'^'|'n'|'a', value) tokens, as rpmvercmp walks them."""
    out = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == '~' or c == '^':
            out.append((c, c)); i += 1
        elif c.isdigit():
            j = i
            while j < n and s[j].isdigit():
                j += 1
            out.append(('n', s[i:j])); i = j
        elif c.isalpha():
            j = i
            while j < n and s[j].isalpha():
                j += 1
            out.append(('a', s[i:j])); i = j
        else:
            i += 1                                  # separators are skipped
    return out


def rpmvercmp(a, b):
    """rpm's rpmvercmp() for two version (or release) strings."""
    if a == b:
        return 0
    x, y = _rpm_segments(a), _rpm_segments(b)
    i = 0
    while i < len(x) or i < len(y):
        ta = x[i] if i < len(x) else None
        tb = y[i] if i < len(y) else None
        # tilde sorts before everything, even before the end of the string
        if (ta and ta[0] == '~') or (tb and tb[0] == '~'):
            if not (ta and ta[0] == '~'):
                return 1
            if not (tb and tb[0] == '~'):
                return -1
            i += 1
            continue
        # caret sorts after the end of the string but before anything else
        if (ta and ta[0] == '^') or (tb and tb[0] == '^'):
            if ta is None:
                return -1
            if tb is None:
                return 1
            if ta[0] != '^':
                return 1
            if tb[0] != '^':
                return -1
            i += 1
            continue
        if ta is None:
            return -1
        if tb is None:
            return 1
        if ta[0] != tb[0]:
            return 1 if ta[0] == 'n' else -1        # a number is newer than letters
        if ta[0] == 'n':
            va, vb = ta[1].lstrip('0'), tb[1].lstrip('0')
            if len(va) != len(vb):
                return 1 if len(va) > len(vb) else -1
            if va != vb:
                return 1 if va > vb else -1
        elif ta[1] != tb[1]:
            return 1 if ta[1] > tb[1] else -1
        i += 1
    return 0


def split_evr(s, default_epoch="0"):
    """'1:2.4-3.el9' -> ('1', '2.4', '3.el9'). A missing epoch (or rpm's '(none)') is '0'; a missing release is ''."""
    s = str(s or "").strip()
    epoch = default_epoch
    m = re.match(r'^(\d+|\(none\)):(.*)$', s)
    if m:
        epoch = "0" if m.group(1) == "(none)" else m.group(1)
        s = m.group(2)
    ver, rel = (s.rsplit('-', 1) + [""])[:2] if '-' in s else (s, "")
    return epoch, ver, rel


def rpm_compare(a, b):
    """Compare two full rpm versions 'epoch:version-release' (epoch and release optional)."""
    ea, va, ra = split_evr(a)
    eb, vb, rb = split_evr(b)
    c = rpmvercmp(ea, eb)
    if c:
        return c
    c = rpmvercmp(va, vb)
    if c:
        return c
    if not ra or not rb:                            # a missing release matches any release
        return 0
    return rpmvercmp(ra, rb)


# ── dpkg ────────────────────────────────────────────────────────────────────────
def _dpkg_order(c):
    if c == '~':
        return -1
    if c == '':
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a, b):
    """Compare upstream-version or revision strings the way dpkg does."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            cb = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ca != cb:
                return 1 if ca > cb else -1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        ni = nj = 0
        while i < len(a) and a[i].isdigit():
            ni = ni * 10 + int(a[i]); i += 1
        while j < len(b) and b[j].isdigit():
            nj = nj * 10 + int(b[j]); j += 1
        if ni != nj:
            return 1 if ni > nj else -1
    return 0


def _dpkg_split(s):
    s = str(s or "").strip()
    epoch = 0
    m = re.match(r'^(\d+):(.*)$', s)
    if m:
        epoch, s = int(m.group(1)), m.group(2)
    if '-' in s:
        ver, rev = s.rsplit('-', 1)
    else:
        ver, rev = s, ""
    return epoch, ver, rev


def dpkg_compare(a, b):
    ea, va, ra = _dpkg_split(a)
    eb, vb, rb = _dpkg_split(b)
    if ea != eb:
        return 1 if ea > eb else -1
    c = _dpkg_part(va, vb)
    if c:
        return c
    return _dpkg_part(ra, rb)


def compare(kind, a, b):
    """kind: 'rpm' or 'deb'."""
    return rpm_compare(a, b) if kind == 'rpm' else dpkg_compare(a, b)
