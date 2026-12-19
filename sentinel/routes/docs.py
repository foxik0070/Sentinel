"""Vestavena dokumentace — API pro modal v UI (viz docs_view.py)."""
from flask import Blueprint, jsonify, request, send_file

from ..auth import requires_auth
from .. import docs_view


def _lang():
    return "en" if request.args.get("lang") == "en" else "cs"


def create_blueprint(_service):
    bp = Blueprint("docs", __name__)

    @bp.route("/api/docs/nav")
    @requires_auth
    def docs_nav():
        return jsonify({"available": bool(docs_view.docs_root()), "nav": docs_view.nav(_lang())})

    @bp.route("/api/docs/page")
    @requires_auth
    def docs_page():
        d = docs_view.page(request.args.get("slug") or "index", _lang())
        if not d:
            return jsonify({"error": "not found"}), 404
        return jsonify(d)

    @bp.route("/api/docs/search")
    @requires_auth
    def docs_search():
        return jsonify({"results": docs_view.search(request.args.get("q", "")[:100], _lang())})

    @bp.route("/api/docs/asset")
    @requires_auth
    def docs_asset():
        p = docs_view.asset(request.args.get("p", ""))
        if not p:
            return jsonify({"error": "not found"}), 404
        r = send_file(p, max_age=3600)
        r.headers["X-Content-Type-Options"] = "nosniff"
        # SVG can carry a script — only as an image, never as a document.
        r.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        return r

    return bp
