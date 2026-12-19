"""501: navrh trvale upravy configu agenta u opakovaneho nalezu."""
import yaml

from sentinel import agent_hints as h


def _yaml(n):
    return yaml.safe_load(n["yaml"])


def test_jednou_neni_opakovany():
    assert h.suggest_config_change("agent_network_port_security", "ports: ['tcp:5902']", 2) is None
    assert h.suggest_config_change("neznamy_plugin", "cokoli", 10) is None


def test_porty_ze_vsech_vyskytu():
    text = ("Security Alert! Unregistered listening ports identified after initialization: ['tcp:5902']\n"
            "Security Alert! Unregistered listening ports identified after initialization: ['tcp:18498', 'tcp:5901']")
    n = h.suggest_config_change("agent_network_port_security", text, 3)
    assert n["reason"] == "ports" and _yaml(n)["checks"]["security"]["allowed_ports"] == [5901, 5902, 18498]


def test_root_ip():
    n = h.suggest_config_change("agent_security_root_monitor",
                "🟢 [ACTIVE] pts/0 from 10.0.0.4 (mgmt1.example) (since x) | 🟢 [ACTIVE] pts/1 from 10.0.0.5 (since y)", 4)
    assert _yaml(n)["checks"]["security"]["root_login_ignore_ips"] == ["10.0.0.4", "10.0.0.5"]


def test_systemd_drzi_vychozi_seznam():
    n = h.suggest_config_change("agent_systemd_global_monitor",
                "Systemd subsystem alert! Failed units detected: a.service, b.service\n"
                "Systemd subsystem alert! Failed units detected: a.service", 3)
    seznam = _yaml(n)["checks"]["system"]["systemd_ignore_units"]
    assert seznam[:3] == ["session-*.scope", "user@*.service", "user-*.slice"]
    assert seznam[3:] == ["a.service", "b.service"]


def test_ssh_klice_bez_poctu_navic():
    n = h.suggest_config_change("agent_security_user_ssh_keys",
                "User SSH keys present where they are not allowed: 2 user(s) with ~/.ssh/authorized_keys: svc-a, svc-b (+3)", 3)
    assert _yaml(n)["checks"]["security"]["forbid_user_ssh_keys_allow"] == ["svc-a", "svc-b"]


def test_teplota_a_prechodna_sluzba_a_dns():
    t = _yaml(h.suggest_config_change("agent_temperature_monitor", "CPU thermal crisis! ... Current temperature: 83.2C.", 5))
    assert t["checks"]["temperature"] == {"warning": 85.0, "critical": 90.0}
    s = h.suggest_config_change("agent_services_monitor", "Systemd service 'docs-git.service' shifted to unexpected state: activating.", 3)
    assert s["reason"] == "service_transient" and "docs-git.service" in s["yaml"]
    assert h.suggest_config_change("agent_services_monitor", "Systemd service 'x' shifted to unexpected state: failed.", 9) is None
    assert h.suggest_config_change("agent_network_dns_monitor", "Unable to resolve test target domain 'one.one.one.one'.", 3)["reason"] == "dns"


def test_navrh_v_detailu_incidentu():
    import os, sqlite3, tempfile, threading
    from datetime import datetime, timedelta, timezone
    from unittest import mock
    from sentinel import issue_timeline, state
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); tmp.close()
    orig = state.DB_FILE; state.DB_FILE = tmp.name
    try:
        state._local = threading.local(); state.init_db()
        key = "node1|agent_network_port_security"
        with mock.patch("sentinel.notifier.notify"):
            state.save_problem(key, {"status": "active", "channel_type": "agent", "host": "node1",
                                     "plugin_name": "agent_network_port_security", "severity": "medium",
                                     "last_line": "Unregistered listening ports identified after initialization: ['tcp:5902']"})
        c = sqlite3.connect(tmp.name)
        ted = datetime.now(timezone.utc)
        for i, port in ((1, 5901), (40, 6000)):   # druhy vyskyt je mimo 30denni okno
            t = (ted - timedelta(days=i)).isoformat()
            c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) "
                      "VALUES (?,?,?,?,?,?,?,?)", (key, "agent", "node1", "agent_network_port_security",
                                                   "... ['tcp:%d']" % port, t, t, t))
        c.commit(); c.close()
        assert "config_hint" not in issue_timeline.data(key)   # 2 vyskyty v okne — malo
        c = sqlite3.connect(tmp.name)
        t = (ted - timedelta(days=2)).isoformat()
        c.execute("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at) "
                  "VALUES (?,?,?,?,?,?,?,?)", (key, "agent", "node1", "agent_network_port_security", "... ['tcp:5903']", t, t, t))
        c.commit(); c.close()
        hint = issue_timeline.data(key)["config_hint"]
        assert hint["repeats"] == 3 and "[5901, 5902, 5903]" in hint["yaml"] and "6000" not in hint["yaml"]
    finally:
        state.DB_FILE = orig; os.unlink(tmp.name)
