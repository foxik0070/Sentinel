"""Module-level helpers of the issue routes (card chips, labels, text), split out of issues.py."""
import html


def banned_sources(failures_text, ban_text):
    """Addresses named in a failed-logins finding that the agent has banned (they appear in its ban finding)."""
    import re
    rx = r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
    banned = set(re.findall(rx, str(ban_text or "")))
    out = []
    for ip in re.findall(rx, str(failures_text or "")):
        if ip in banned and ip not in out:
            out.append(ip)
    return out


_CARD_SEVERITIES = {"critical": ("fa-skull-crossbones", "Kritická", "Critical"),
              "high": ("fa-triangle-exclamation", "Vysoká", "High"),
              "medium": ("fa-circle-exclamation", "Střední", "Medium"),
              "low": ("fa-circle-info", "Nízká", "Low")}
_CARD_CATEGORIES = {"security": ("Bezpečnost", "Security"), "root": ("Root", "Root"), "agent": ("Agenti", "Agents"),
              "infra": ("Infrastruktura", "Infrastructure"), "autonomy": ("Autonomie", "Autonomy"),
              "maintenance": ("Údržba", "Maintenance"), "prediction": ("Predikce", "Predictions"), "seccenter": ("Security Center", "Security Center")}


def _card_chips(issue, sev):
    """Stitek zavaznosti (ikona + text, barva zavaznosti) a neutralni stitek kategorie."""
    from flask import request, has_request_context
    from .. import user_notify
    en = has_request_context() and (request.args.get('lang') or 'cs') == 'en'
    ik, cs, enl = _CARD_SEVERITIES.get(sev, _CARD_SEVERITIES["medium"])
    cat = user_notify.channel_category(str(issue.get('channel_type') or ''))
    k = _CARD_CATEGORIES.get(cat, (cat, cat))
    return (f"<span class='sev-chip sev-{sev}'><i class='fa-solid {ik}'></i> {enl if en else cs}</span>",
            f"<span class='kat-chip'>{html.escape(k[1] if en else k[0])}</span>")


def _duration_badge(first_seen):
    """Badge 'lasting 3 h / 16 days' (since the first occurrence), empty under an hour."""
    from flask import request, has_request_context
    try:
        fs = datetime.fromisoformat(str(first_seen or ''))
    except ValueError:
        return ""
    if fs.tzinfo is None:
        fs = fs.replace(tzinfo=timezone.utc)
    h = (datetime.now(timezone.utc) - fs).total_seconds() / 3600
    if h < 1:
        return ""
    en = has_request_context() and (request.args.get('lang') or 'cs') == 'en'
    if h < 48:
        txt = ("for %d h" if en else "trvá %d h") % h
    else:
        txt = ("for %d days" if en else "trvá %d dní") % (h // 24)
    return (f"<span title='{html.escape(str(first_seen)[:16].replace('T', ' '))}' style='background:#555; color:#fff; "
            f"border-radius:10px; font-size:0.7em; padding:1px 6px; margin-left:4px;'>{txt}</span>")


def _detector_name(plugin):
    """Lidsky nazev detektoru v jazyce rozhrani (?lang)."""
    from flask import request, has_request_context
    from .. import finding_text
    lang = (request.args.get('lang') or 'cs') if has_request_context() else 'cs'
    return finding_text.detector_name(plugin, lang)


def _text_issue(i):
    """Finding text in the UI language (?lang=cs|en) — finding_text catalog."""
    from flask import request, has_request_context
    from .. import finding_text
    lang = (request.args.get('lang') or 'cs') if has_request_context() else 'cs'
    det = i.get('details')
    if isinstance(det, str):
        try:
            det = json.loads(det or '{}')
        except ValueError:
            det = {}
    det = det if isinstance(det, dict) else {}
    # get_active_issues returns the whole stored record, the agent event is one level lower
    if not det.get('code') and isinstance(det.get('details'), dict):
        det = det['details']
    return finding_text.text(i.get('last_line') or '', lang, det.get('code'), det.get('params'),
                            plugin=i.get('plugin_name'), key=i.get('key'))
import logging
import json
from datetime import datetime, timezone

logger = logging.getLogger("sentinel.chat")

_CHANNEL_I18N = {'infra': 'sv_ch_infra', 'agent': 'agents_tab'}


def _channel_label_html(channel, label):
    """Nazev kanalu v hlavicce odpovedi — prelozi ho az prohlizec."""
    if channel in ('security', 'root'):
        return label
    key = _CHANNEL_I18N.get(channel, 'sv_all_categories')
    return f"<span data-i18n='{key}'>{label}</span>"
