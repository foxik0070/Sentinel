"""Vestavena dokumentace — Markdown ze sentinel-docs vykresleny primo v UI.

Zdroj zustava v repozitari sentinel-docs (balicek sentinel-docs ho instaluje
do /opt/sentinel-docs). Menu se bere z `nav` v jeho mkdocs.yml vcetne ceskych
nazvu z nav_translations, takze vestavene a hostovane docs maji stejnou
strukturu. Cesky obsah je v souborech *.cs.md, chybi-li, ukaze se anglicky.

Adresar se hleda v config.DOCS_DIR (retezec nebo seznam, prvni existujici
s index.md vyhrava).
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


def koren() -> str:
    """Adresar s Markdown soubory, nebo '' kdyz dokumentace neni k dispozici."""
    kand = getattr(config, "DOCS_DIR", None) or []
    if isinstance(kand, str):
        kand = [kand]
    for d in kand:
        if isinstance(d, str) and os.path.isfile(os.path.join(d, "index.md")):
            return os.path.realpath(d)
    return ""


class _Loader(yaml.SafeLoader):
    """mkdocs.yml nese !!python/name tagy (emoji, superfences) — ty nas nezajimaji."""


_Loader.add_multi_constructor("tag:yaml.org,2002:python/", lambda l, s, n: None)
_Loader.add_multi_constructor("!", lambda l, s, n: None)


def _mkdocs(root: str) -> dict:
    p = os.path.join(os.path.dirname(root), "mkdocs.yml")
    try:
        with open(p, encoding="utf-8") as f:
            return yaml.load(f, Loader=_Loader) or {}
    except Exception:
        return {}


def _preklady(cfg: dict) -> dict:
    for pl in cfg.get("plugins") or []:
        if isinstance(pl, dict) and "i18n" in pl:
            for jazyk in (pl["i18n"] or {}).get("languages") or []:
                if isinstance(jazyk, dict) and jazyk.get("locale") == "cs":
                    return jazyk.get("nav_translations") or {}
    return {}


def _titulek(root: str, slug: str, lang: str) -> str:
    p = _soubor(root, slug, lang)
    try:
        with open(p, encoding="utf-8") as f:
            for line in f:
                if line.startswith("# "):
                    return line[2:].strip()
    except Exception:
        pass
    return slug.rsplit("/", 1)[-1].replace("_", " ").replace("-", " ").title()


def nav(lang: str = "cs") -> list:
    """Strom menu: [{"title", "slug"} | {"title", "children": [...]}]."""
    root = koren()
    if not root:
        return []
    cfg = _mkdocs(root)
    tr = _preklady(cfg) if lang == "cs" else {}

    def uzel(polozka):
        if isinstance(polozka, str):
            slug = polozka[:-3] if polozka.endswith(".md") else polozka
            return {"title": _titulek(root, slug, lang), "slug": slug}
        if isinstance(polozka, dict) and len(polozka) == 1:
            nazev, hodnota = next(iter(polozka.items()))
            nazev = tr.get(nazev, nazev)
            if isinstance(hodnota, list):
                deti = [u for u in (uzel(x) for x in hodnota) if u]
                return {"title": nazev, "children": deti} if deti else None
            if isinstance(hodnota, str) and hodnota.endswith(".md"):
                slug = hodnota[:-3]
                if os.path.isfile(os.path.join(root, hodnota)):
                    return {"title": nazev, "slug": slug}
        return None

    strom = [u for u in (uzel(x) for x in cfg.get("nav") or []) if u]
    if strom:
        return strom
    # Bez mkdocs.yml: vsechny anglicke soubory abecedne.
    out = []
    for slug in _vsechny_slugy(root):
        out.append({"title": _titulek(root, slug, lang), "slug": slug})
    return out


def _vsechny_slugy(root: str) -> list:
    out = []
    for d, _, files in os.walk(root):
        for fn in files:
            if fn.endswith(".md") and not fn.endswith(".cs.md"):
                rel = os.path.relpath(os.path.join(d, fn), root)[:-3].replace(os.sep, "/")
                if _SLUG_RE.match(rel):
                    out.append(rel)
    return sorted(out, key=lambda s: (s != "index", s))


def _soubor(root: str, slug: str, lang: str) -> str:
    """Cesta k souboru, nebo '' — slug se overuje a vysledek musi lezet v rootu."""
    if not root or not _SLUG_RE.match(slug or ""):
        return ""
    kandidati = ([f"{slug}.cs.md"] if lang == "cs" else []) + [f"{slug}.md"]
    for k in kandidati:
        p = os.path.realpath(os.path.join(root, k))
        if p.startswith(root + os.sep) and os.path.isfile(p):
            return p
    return ""


def _prepis_odkazy(html_text: str, slug: str) -> str:
    """Relativni odkazy na .md -> data-doc (otevre se v modalu), obrazky -> asset API."""
    zaklad = slug.rsplit("/", 1)[0] + "/" if "/" in slug else ""

    def norm(cesta: str) -> str:
        casti = []
        for c in (zaklad + cesta).split("/"):
            if c == "..":
                if casti:
                    casti.pop()
            elif c and c != ".":
                casti.append(c)
        return "/".join(casti)

    def odkaz(m):
        cil, kotva = m.group(1), m.group(2) or ""
        cil = norm(cil[:-3])
        if cil.endswith(".cs"):
            cil = cil[:-3]
        return f'href="#" data-doc="{html.escape(cil)}" data-anchor="{html.escape(kotva[1:])}"'

    html_text = re.sub(r'href="(?!https?:|mailto:|#|/)([^"#]+\.md)(#[^"]*)?"', odkaz, html_text)

    def obrazek(m):
        return f'src="/api/docs/asset?p={html.escape(norm(m.group(1)))}"'

    return re.sub(r'src="(?!https?:|data:|/)([^"]+)"', obrazek, html_text)


def stranka(slug: str, lang: str = "cs") -> dict:
    import markdown
    root = koren()
    p = _soubor(root, slug or "index", lang)
    if not p:
        return {}
    with open(p, encoding="utf-8") as f:
        text = f.read()
    md = markdown.Markdown(extensions=_MD_EXT, extension_configs={"toc": {"toc_depth": "2-3"}})
    obsah = _prepis_odkazy(md.convert(text), slug or "index")
    kapitoly = []

    def projdi(uzly):
        for u in uzly:
            if u.get("level") in (2, 3):
                kapitoly.append({"id": u["id"], "text": html.unescape(u["name"]), "level": u["level"]})
            projdi(u.get("children", []))
    projdi(getattr(md, "toc_tokens", []))
    # Cesky soubor chybi -> ukazuje se anglicky; UI to ma rict, ne mlcet.
    jazyk = "cs" if p.endswith(".cs.md") else "en"
    return {"slug": slug or "index", "title": _titulek(root, slug or "index", lang),
            "html": obsah, "chapters": kapitoly, "lang": jazyk, "fallback": jazyk != lang}


def asset(cesta: str) -> str:
    """Cesta k obrazku v dokumentaci, nebo ''."""
    root = koren()
    if not root or not _ASSET_RE.match(cesta or "") or ".." in cesta.split("/"):
        return ""
    p = os.path.realpath(os.path.join(root, cesta))
    return p if p.startswith(root + os.sep) and os.path.isfile(p) else ""


def hledej(q: str, lang: str = "cs", limit: int = 30) -> list:
    """Fulltext pres vsechny stranky jazyka; vraci titulek, nadpis a ukazku."""
    root = koren()
    q = (q or "").strip()
    if not root or len(q) < 2:
        return []
    ql = q.lower()
    out = []
    for slug in _vsechny_slugy(root):
        p = _soubor(root, slug, lang)
        try:
            with open(p, encoding="utf-8") as f:
                radky = f.read().splitlines()
        except Exception:
            continue
        nadpis = ""
        for line in radky:
            if line.startswith("#"):
                nadpis = line.lstrip("#").strip()
            i = line.lower().find(ql)
            if i < 0:
                continue
            a = max(0, i - 60)
            ukazka = ("…" if a else "") + line[a:i + len(q) + 80].strip()
            out.append({"slug": slug, "title": _titulek(root, slug, lang),
                        "heading": nadpis, "snippet": ukazka})
            if len(out) >= limit:
                return out
            break  # jedna shoda na stranku, at vysledky nezaplavi jeden soubor
    return out
