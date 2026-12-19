"""The card of an Aegis finding shows a router block of its source even when another signature caused the block."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import aegis_block  # noqa: E402

BY_IP = {"203.0.113.7": {"ip": "203.0.113.7", "until": "2099-01-01", "source": "blacklist"}}


def test_block_of_another_signature_is_shown_by_the_source_address():
    r = aegis_block.blocks_for_finding({}, BY_IP, "AEGIS|aegis|sid:1", "IDS: x — 203.0.113.7 → 192.168.2.253:80 (1×)")
    assert [b["ip"] for b in r] == ["203.0.113.7"]


def test_no_address_twice_and_unblocked_ones_are_ignored():
    by_sid = {1: [{"ip": "203.0.113.7", "until": "", "source": "severe"}]}
    r = aegis_block.blocks_for_finding(by_sid, BY_IP, "AEGIS|aegis|sid:1", "203.0.113.7 -> 192.168.2.253")
    assert len(r) == 1 and r[0]["source"] == "severe"
    assert aegis_block.blocks_for_finding({}, BY_IP, "AEGIS|aegis|sid:2", "198.51.100.1 -> 192.168.2.253") == []
    assert aegis_block.blocks_for_finding({}, BY_IP, "AEGIS|aegis|nosid", None) == []


def test_failed_logins_card_names_the_banned_sources():
    from sentinel.routes.issues import banned_sources
    fail = "Repeated failed logins in the last 60m (50-100 attempts), most from 203.0.113.5 (host.example). Most tried key: x."
    ban = "Blocked after repeated failed logins (2 in the last 24 h): 203.0.113.5, 198.51.100.7. A person must review and close this."
    assert banned_sources(fail, ban) == ["203.0.113.5"]
    assert banned_sources(fail, None) == [] and banned_sources(None, ban) == []
    assert banned_sources(fail, "Blocked: 198.51.100.7.") == []              # the main source is not the banned one
