"""Minified static files.

The template loads ``*.min.js`` and ``style.min2.css``; they are not in git and are
produced from the sources here — at startup, by the package's postinst and by
``make build``. One place, so all three produce the same set of files.
When a minifier is missing the sources are copied under the expected names:
slower is better than an empty UI (a missing file makes the browser load no script).

Run: ``python -m sentinel.assets [static_dir]``
"""
import glob
import os
import sys

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def pairs(static_dir=STATIC_DIR):
    """(source, target) for every asset the template references."""
    out = [(f, f[:-3] + ".min.js")
           for f in sorted(glob.glob(os.path.join(static_dir, "script-*.js")))
           if not f.endswith(".min.js")]
    out.append((os.path.join(static_dir, "i18n.js"), os.path.join(static_dir, "i18n.min.js")))
    out.append((os.path.join(static_dir, "style.css"), os.path.join(static_dir, "style.min2.css")))
    return out


def build(static_dir=STATIC_DIR, force=False):
    """Writes all targets (those already newer than their source are left alone unless `force`).
    Returns (written, minified: bool, error or '')."""
    try:
        import rjsmin
        import rcssmin
        error = ""
    except ImportError as e:
        rjsmin = rcssmin = None
        error = str(e)
    written = 0
    for src, dst in pairs(static_dir):
        try:
            # Already produced from this source (by the install script, as root): leave it alone. The service runs as
            # an unprivileged user and could not write here anyway.
            if not force and os.path.exists(dst) and os.path.getmtime(dst) >= os.path.getmtime(src):
                written += 1
                continue
            with open(src, encoding="utf-8") as f:
                text = f.read()
            if rjsmin:
                text = rcssmin.cssmin(text) if src.endswith(".css") else rjsmin.jsmin(text)
            with open(dst, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(dst, 0o644)   # postinst writes as root, the service may run unprivileged
            written += 1
        except Exception as e:  # one broken file must not leave the others missing
            error = error or "%s: %s" % (os.path.basename(src), e)
    return written, rjsmin is not None, error


if __name__ == "__main__":
    # --force: the install script rebuilds everything (a downgrade brings older sources than the files on disk)
    args = [a for a in sys.argv[1:] if a != "--force"]
    target = args[0] if args else STATIC_DIR
    n, minified, err = build(target, force="--force" in sys.argv)
    print("%d static files %s%s" % (n, "minified" if minified else "copied unminified",
                                     " (%s)" % err if err else ""))
    sys.exit(0 if n == len(pairs(target)) else 1)
