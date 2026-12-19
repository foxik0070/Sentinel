"""Issue routes entry point: ``create_blueprint(service)`` registers the route groups of the issues_* modules.

The module-level helpers live in issues_helpers and are re-exported here, so
``from sentinel.routes.issues import banned_sources`` keeps working."""
import base64  # noqa: F401
import html  # noqa: F401
import os  # noqa: F401
import logging
import json  # noqa: F401
from datetime import datetime, timezone, timedelta  # noqa: F401
from flask import Blueprint, request, jsonify, g, Response  # noqa: F401
from ..auth import requires_auth, int_param, can_read_logs  # noqa: F401
from .. import timeline_match  # noqa: F401
from .. import user_notify  # noqa: F401
from .. import (state, config, utils, analytics, actions, diagnostics, fix_verify,  # noqa: F401
                remediation, issue_lifecycle, ai_guard)
from .issues_helpers import (banned_sources, _CARD_SEVERITIES, _CARD_CATEGORIES, _card_chips,  # noqa: F401
                             _duration_badge, _detector_name, _text_issue, _CHANNEL_I18N,
                             _channel_label_html)
from . import (issues_core, issues_diagnose, issues_analytics, issues_lists, issues_deps)

logger = logging.getLogger("sentinel.chat")


def create_blueprint(service):
    bp = Blueprint('issues', __name__)
    # Registration order = the original order of the routes.
    issues_core.register(bp, service)
    issues_diagnose.register(bp, service)
    issues_analytics.register(bp, service)
    issues_lists.register(bp, service)
    issues_deps.register(bp, service)
    return bp
