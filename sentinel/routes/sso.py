"""Single sign-on to Sentinel Alert (see sso.py): a logged-in person is sent to Alert with a signed one-time ticket."""
from urllib.parse import quote

from flask import Blueprint, g, jsonify, redirect

from .. import config, sso
from ..auth import requires_auth


def _ready():
    return bool(config.SSO_ENABLED and config.ALERT_URL and len(config.SSO_SECRET or "") >= sso.MIN_SECRET)


def create_blueprint(service):
    bp = Blueprint("sso", __name__)

    @bp.route("/api/sso/status")
    @requires_auth
    def sso_status():
        """The UI shows the "Open Alert" entry only when this says so."""
        return jsonify({"available": _ready()})

    @bp.route("/api/sso/alert")
    @requires_auth
    def sso_alert():
        if not _ready():
            return jsonify({"error": "not configured"}), 404
        ticket = sso.issue(g.username, sso.alert_role(getattr(g, "user_role", None)), config.SSO_SECRET, ttl=config.SSO_TTL)
        url = config.ALERT_URL + "/sso?ticket=" + quote(ticket, safe="")
        try:
            service.log_event("sso_alert", f"Sign-in to Alert issued for '{g.username}' as {sso.alert_role(getattr(g, 'user_role', None))}", user=g.username)
        except Exception:
            pass
        from flask import request
        if request.args.get("format") == "json":
            r = jsonify({"url": url})
        else:
            r = redirect(url, 302)
        r.headers["Cache-Control"] = "no-store"
        return r

    return bp
