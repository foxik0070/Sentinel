"""Built-in documentation — Markdown from sentinel-docs rendered directly in the UI.

The source stays in the sentinel-docs repository (the sentinel-docs package installs
it to /opt/sentinel-docs). The menu is taken from `nav` in its mkdocs.yml including
the Czech titles from nav_translations, so the built-in and hosted docs have the same
structure. Czech content is in *.cs.md files; if missing, the English one is shown.

The directory is looked up in config.DOCS_DIR (a string or a list; the first existing
one with index.md wins).
"""
import html
import os
import re

import yaml

from . import config

_SLUG_RE = re.compile(r"^[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-]+)*$")
_ASSET_RE = re.compile(r"^[A-Za-z0-9_\-./]+\.(?:png|jpe?g|gif|svg|webp)$", re.I)
_MD_EXT = ["tables", "fenced_code", "toc", "admonition", "attr_list", "def_list",
           "footnotes", "sane_lists"]


def docs_root() -> str:
    """Directory with the Markdown files, or '' when documentation is not available."""
    candidates = getattr(config, "DOCS_DIR", None) or []
    if isinstance(candidates, str):
        candidates = [candidates]
    for d in candidates:
        if isinstance(d, str) and os.path.isfile(os.path.join(d, "index.md")):
            return os.path.realpath(d)
    return ""


class _Loader(yaml.SafeLoader):
    """mkdocs.yml carries !!python/name tags (emoji, superfences) — we do not care about them."""


_Loader.add_multi_constructor("tag:yaml.org,2002:python/", lambda l, s, n: None)
_Loader.add_multi_constructor("!", lambda l, s, n: None)


def _mkdocs(root: str) -> dict:
    p = os.path.join(os.path.dirname(root), "mkdocs.yml")
    try:
        with open(p, encoding="utf-8") as f:
            return yaml.load(f, Loader=_Loader) or {}
    except Exception:
        return {}


def _translations(cfg: dict) -> dict:
    for pl in cfg.get("plugins") or []:
        if isinstance(pl, dict) and "i18n" in pl:
            for language in (pl["i18n"] or {}).get("languages") or []:
                if isinstance(language, dict) and language.get("locale") == "cs":
                    return language.get("nav_translations") or {}
    return {}


def _title(root: str, slug: str, lang: str) -> str:
    p = _page_file(root, slug, lang)
    try:
        with open(p, encoding="utf-8") as f:
            for line in f:
                if line.startswith("# "):
                    return line[2:].strip()
    except Exception:
        pass
    return slug.rsplit("/", 1)[-1].replace("_", " ").replace("-", " ").title()


def nav(lang: str = "cs") -> list:
    """Menu tree: [{"title", "slug"} | {"title", "children": [...]}]."""
    root = docs_root()
    if not root:
        return []
    cfg = _mkdocs(root)
    tr = _translations(cfg) if lang == "cs" else {}

    def node(item):
        if isinstance(item, str):
            slug = item[:-3] if item.endswith(".md") else item
            return {"title": _title(root, slug, lang), "slug": slug}
        if isinstance(item, dict) and len(item) == 1:
            name, value = next(iter(item.items()))
            name = tr.get(name, name)
            if isinstance(value, list):
                children = [u for u in (node(x) for x in value) if u]
                return {"title": name, "children": children} if children else None
            if isinstance(value, str) and value.endswith(".md"):
                slug = value[:-3]
                if os.path.isfile(os.path.join(root, value)):
                    return {"title": name, "slug": slug}
        return None

    tree = [u for u in (node(x) for x in cfg.get("nav") or []) if u]
    if tree:
        return tree
    # Without mkdocs.yml: all English files alphabetically.
    out = []
    for slug in _all_slugs(root):
        out.append({"title": _title(root, slug, lang), "slug": slug})
    return out


def _all_slugs(root: str) -> list:
    out = []
    for d, _, files in os.walk(root):
        for fn in files:
            if fn.endswith(".md") and not fn.endswith(".cs.md"):
                rel = os.path.relpath(os.path.join(d, fn), root)[:-3].replace(os.sep, "/")
                if _SLUG_RE.match(rel):
                    out.append(rel)
    return sorted(out, key=lambda s: (s != "index", s))


def _page_file(root: str, slug: str, lang: str) -> str:
    """Path to the file, or '' — the slug is validated and the result must lie inside root."""
    if not root or not _SLUG_RE.match(slug or ""):
        return ""
    candidates = ([f"{slug}.cs.md"] if lang == "cs" else []) + [f"{slug}.md"]
    for k in candidates:
        p = os.path.realpath(os.path.join(root, k))
        if p.startswith(root + os.sep) and os.path.isfile(p):
            return p
    return ""


def _rewrite_links(html_text: str, slug: str) -> str:
    """Relative links to .md -> data-doc (opens in a modal), images -> asset API."""
    base = slug.rsplit("/", 1)[0] + "/" if "/" in slug else ""

    def norm(path: str) -> str:
        parts = []
        for c in (base + path).split("/"):
            if c == "..":
                if parts:
                    parts.pop()
            elif c and c != ".":
                parts.append(c)
        return "/".join(parts)

    def link(m):
        target, anchor = m.group(1), m.group(2) or ""
        target = norm(target[:-3])
        if target.endswith(".cs"):
            target = target[:-3]
        return f'href="#" data-doc="{html.escape(target)}" data-anchor="{html.escape(anchor[1:])}"'

    html_text = re.sub(r'href="(?!https?:|mailto:|#|/)([^"#]+\.md)(#[^"]*)?"', link, html_text)

    def image(m):
        return f'src="/api/docs/asset?p={html.escape(norm(m.group(1)))}"'

    return re.sub(r'src="(?!https?:|data:|/)([^"]+)"', image, html_text)


def page(slug: str, lang: str = "cs") -> dict:
    import markdown
    root = docs_root()
    p = _page_file(root, slug or "index", lang)
    if not p:
        return {}
    with open(p, encoding="utf-8") as f:
        text = f.read()
    md = markdown.Markdown(extensions=_MD_EXT, extension_configs={"toc": {"toc_depth": "2-3"}})
    content = _rewrite_links(md.convert(text), slug or "index")
    chapters = []

    def walk(nodes):
        for u in nodes:
            if u.get("level") in (2, 3):
                chapters.append({"id": u["id"], "text": html.unescape(u["name"]), "level": u["level"]})
            walk(u.get("children", []))
    walk(getattr(md, "toc_tokens", []))
    # Czech file missing -> English is shown; the UI should say so, not stay silent.
    language = "cs" if p.endswith(".cs.md") else "en"
    return {"slug": slug or "index", "title": _title(root, slug or "index", lang),
            "html": content, "chapters": chapters, "lang": language, "fallback": language != lang}


def asset(path: str) -> str:
    """Path to an image in the documentation, or ''."""
    root = docs_root()
    if not root or not _ASSET_RE.match(path or "") or ".." in path.split("/"):
        return ""
    p = os.path.realpath(os.path.join(root, path))
    return p if p.startswith(root + os.sep) and os.path.isfile(p) else ""


def search(q: str, lang: str = "cs", limit: int = 30) -> list:
    """Full-text search over all pages of the language; returns title, heading and snippet."""
    root = docs_root()
    q = (q or "").strip()
    if not root or len(q) < 2:
        return []
    ql = q.lower()
    out = []
    for slug in _all_slugs(root):
        p = _page_file(root, slug, lang)
        try:
            with open(p, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except Exception:
            continue
        heading = ""
        for line in lines:
            if line.startswith("#"):
                heading = line.lstrip("#").strip()
            i = line.lower().find(ql)
            if i < 0:
                continue
            a = max(0, i - 60)
            snippet = ("…" if a else "") + line[a:i + len(q) + 80].strip()
            out.append({"slug": slug, "title": _title(root, slug, lang),
                        "heading": heading, "snippet": snippet})
            if len(out) >= limit:
                return out
            break  # one match per page, so a single file does not flood the results
    return out
