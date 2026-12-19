"""Secure defaults of a fresh installation: no admin/admin, no viewer/viewer, loopback without a config,
listen address given as an interface name."""
import os
import socket
import tempfile
from pathlib import Path
from unittest import mock

import pytest

from sentinel import auth, config, netbind


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(config, "_INITIAL_PW", None)
    monkeypatch.setattr(config, "INITIAL_PASSWORD_ACTIVE", False)
    return tmp_path


def test_placeholder_password_is_replaced_by_a_random_one(fresh, monkeypatch):
    monkeypatch.setattr(config, "WEB_PASS", "admin")
    monkeypatch.setattr(config, "WEB_VIEWER_PASS", "viewer")
    monkeypatch.setattr(config, "WEB_VIEWER_USER", "viewer")
    config._secure_defaults()
    assert config.WEB_PASS not in config.PLACEHOLDER_PASSWORDS and len(config.WEB_PASS) >= 20
    assert config.INITIAL_PASSWORD_ACTIVE
    assert auth.check_auth(config.WEB_USER, "admin") is None
    assert auth.check_auth(config.WEB_USER, config.WEB_PASS) == "superadmin"


def test_viewer_with_placeholder_password_does_not_exist(fresh, monkeypatch):
    monkeypatch.setattr(config, "WEB_VIEWER_PASS", "viewer")
    monkeypatch.setattr(config, "WEB_VIEWER_USER", "viewer")
    monkeypatch.setattr(config, "WEB_PASS", "x" * 20)
    config._secure_defaults()
    assert config.WEB_VIEWER_USER == "" and config.WEB_VIEWER_PASS == ""
    assert auth.check_auth("viewer", "viewer") is None
    # an empty user name with the old placeholder must not log in either
    assert auth.check_auth("", "viewer") is None and auth.check_auth("", "") is None


def test_real_passwords_are_left_alone(fresh, monkeypatch):
    monkeypatch.setattr(config, "WEB_PASS", "a-real-password-123456")
    monkeypatch.setattr(config, "WEB_VIEWER_PASS", "another-real-one-123")
    monkeypatch.setattr(config, "WEB_VIEWER_USER", "ro")
    config._secure_defaults()
    assert config.WEB_PASS == "a-real-password-123456" and not config.INITIAL_PASSWORD_ACTIVE
    assert config.WEB_VIEWER_USER == "ro"


def test_no_config_file_means_loopback(fresh, monkeypatch):
    monkeypatch.setattr(config, "CONFIG_PATH", Path(tempfile.mkdtemp()) / "missing.yaml")
    monkeypatch.setattr(config, "WEB_HOST", "0.0.0.0")
    monkeypatch.setattr(config, "WEB_PASS", "x" * 20)
    config._secure_defaults()
    assert config.WEB_HOST == "127.0.0.1"


def test_existing_config_keeps_its_listen_address(fresh, monkeypatch, tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("web: {host: 0.0.0.0}\n")
    monkeypatch.setattr(config, "CONFIG_PATH", cfg)
    monkeypatch.setattr(config, "WEB_HOST", "0.0.0.0")
    monkeypatch.setattr(config, "WEB_PASS", "x" * 20)
    config._secure_defaults()
    assert config.WEB_HOST == "0.0.0.0"


def test_initial_password_is_written_once_readable_by_root_only(fresh, monkeypatch):
    monkeypatch.setattr(config, "WEB_PASS", "admin")
    config._secure_defaults()
    pw = config.WEB_PASS
    logged = []
    config.persist_initial_password(log=logged.append)
    f = fresh / config.INITIAL_PASSWORD_FILE
    assert f.read_text().strip() == pw and (f.stat().st_mode & 0o777) == 0o600
    assert pw not in " ".join(logged) and str(f) in " ".join(logged)    # the log names the file, not the secret
    # a restart (a fresh process) reads the same password back
    monkeypatch.setattr(config, "WEB_PASS", "admin"); monkeypatch.setattr(config, "_INITIAL_PW", None)
    config._secure_defaults(); config.persist_initial_password(log=lambda m: None)
    assert config.WEB_PASS == pw


def test_stale_initial_password_file_is_removed_when_a_real_password_is_set(fresh, monkeypatch):
    (fresh / config.INITIAL_PASSWORD_FILE).write_text("old\n")
    monkeypatch.setattr(config, "WEB_PASS", "a-real-password-123456")
    config._secure_defaults(); config.persist_initial_password(log=lambda m: None)
    assert not (fresh / config.INITIAL_PASSWORD_FILE).exists()


def test_unwritable_data_dir_still_gives_a_usable_password(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path / "no" / "such" / "dir"))
    monkeypatch.setattr(config, "_INITIAL_PW", None)
    monkeypatch.setattr(config, "WEB_PASS", "admin")
    config._secure_defaults()
    logged = []
    config.persist_initial_password(log=logged.append)
    assert config.WEB_PASS in " ".join(logged)             # without the file, the log is the only way to learn it


# ---- listen address as an interface name -------------------------------------------------
def test_address_and_loopback_interface_resolve():
    assert netbind.resolve("127.0.0.1") == "127.0.0.1"
    assert netbind.resolve("lo") == "127.0.0.1"


def test_real_interface_name_resolves_to_its_address():
    names = [n for _i, n in socket.if_nameindex() if n != "lo"]
    for n in names:
        try:
            expected = netbind._interface_ipv4(n)
        except OSError:
            continue
        assert netbind.resolve(n) == expected
        return
    pytest.skip("no interface with an IPv4 address")


def test_unknown_name_falls_back_to_loopback_and_says_so():
    logged = []
    assert netbind.listen_address("nosuchiface0", log=logged.append) == "127.0.0.1"
    assert logged and "127.0.0.1" in logged[0]
    assert netbind.listen_address("", log=logged.append) == "127.0.0.1"


def test_list_uses_the_first_entry_and_says_so():
    logged = []
    assert netbind.listen_address(["lo", "0.0.0.0"], log=logged.append) == "127.0.0.1"
    assert logged and "first" in logged[0]


def test_resolve_all_reports_the_entries_that_fail():
    good, bad = netbind.resolve_all("lo, 0.0.0.0, nosuchiface0")
    assert good == ["127.0.0.1", "0.0.0.0"] and bad and bad[0][0] == "nosuchiface0"


def test_loading_the_config_again_keeps_the_generated_password(fresh, monkeypatch):
    # the service loads the config more than once (import, reload); the second pass must not forget
    # that the password in use is the generated one (otherwise it would not be written to the file)
    monkeypatch.setattr(config, "WEB_PASS", "admin")
    config._secure_defaults()
    first = config.WEB_PASS
    config._secure_defaults()
    assert config.WEB_PASS == first and config.INITIAL_PASSWORD_ACTIVE


def test_check_config_accepts_a_password_hash_instead_of_a_password():
    from sentinel import config
    def crit(web):
        config._validate_config({"web": web})
        return [w for w in config.VALIDATION_WARNINGS if "CHANGE_ME" in w["message"]]
    assert not crit({"password_hash": "$2b$12$" + "x" * 53})        # a bcrypt hash alone is a password
    assert crit({}) and crit({"password": "CHANGE_ME"}) and crit({"password_hash": ""})


def test_ldap_host_scheme_follows_use_ssl():
    from sentinel import config
    f = config.ldap_server_host
    assert f("10.0.0.5", True) == "ldaps://10.0.0.5"          # an ldap:// prefix with TLS would speak plain LDAP to the TLS port
    assert f("10.0.0.5", False) == "ldap://10.0.0.5"
    assert f("ldaps://h", False) == "ldaps://h" and f("ldap://h", True) == "ldap://h"      # an explicit scheme is the admin's choice
    assert f(" h ", True) == "ldaps://h"
