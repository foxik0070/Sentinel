"""System blueprint: the routes live in the system_*.py modules next to this file,
each exposing register(bp, service); this module only assembles them and keeps the
names it always exported."""
import logging  # noqa: F401
import threading  # noqa: F401
import os  # noqa: F401
import re  # noqa: F401
import json  # noqa: F401
import sqlite3  # noqa: F401
import subprocess  # noqa: F401
import yaml  # noqa: F401
from datetime import datetime  # noqa: F401
from flask import Blueprint, request, jsonify, g, Response, session  # noqa: F401
from ..auth import requires_auth, int_param, _REVOKED_SESSIONS, global_active_clients, global_active_clients_lock  # noqa: F401
from .. import state, config, rag, analytics, utils, ai_guard  # noqa: F401

from . import (system_ai, system_config, system_data, system_monitoring,
               system_plugins, system_reports, system_tools, system_users)

logger = logging.getLogger("sentinel.chat")


def create_blueprint(service):
    bp = Blueprint('system', __name__)

    for _module in (system_monitoring, system_reports, system_config, system_users,
                    system_data, system_ai, system_plugins, system_tools):
        _module.register(bp, service)

    return bp
