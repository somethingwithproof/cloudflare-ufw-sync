# SPDX-FileCopyrightText: 2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""Drive the real ufw command.

This changes the firewall of the machine it runs on, so it only runs when
UFW_INTEGRATION=1. Use a disposable container: see CONTRIBUTING.md.
"""

import os
import subprocess

import pytest

from cloudflare_ufw_sync.ufw import UFWManager

pytestmark = pytest.mark.skipif(
    os.environ.get("UFW_INTEGRATION") != "1",
    reason="set UFW_INTEGRATION=1 in a disposable container",
)


def ufw(*args):
    return subprocess.run(
        ["ufw", *args], check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture(scope="module")
def manager():
    # Once per run: ufw refuses two resets in the same second.
    ufw("--force", "reset")
    ufw("--force", "enable")
    ufw("allow", "22/tcp")
    ufw("allow", "proto", "tcp", "from", "192.0.2.0/24", "to", "any", "port", "443")
    yield UFWManager()
    ufw("--force", "disable")


def test_sync_replaces_outdated_ranges(manager):
    first = {"v4": {"198.51.100.0/24"}, "v6": {"2001:db8::/32"}}
    assert manager.sync_rules(first) == (2, 0)
    assert manager.get_existing_rules() == first
    assert manager.sync_rules(first) == (0, 0)

    second = {"v4": {"203.0.113.0/24"}, "v6": {"2001:db8:1::/48"}}
    assert manager.sync_rules(second) == (2, 2)
    assert manager.get_existing_rules() == second

    status = ufw("status", "numbered")
    assert "198.51.100.0/24" not in status
    assert "2001:db8::/32" not in status
    # Rules somebody else added stay.
    assert "22/tcp" in status
    assert "192.0.2.0/24" in status


def test_failed_add_keeps_the_working_rules(manager):
    before = {"v4": {"203.0.113.0/24"}, "v6": {"2001:db8:1::/48"}}
    manager.sync_rules(before)
    assert manager.sync_rules({"v4": {"garbage"}, "v6": {"garbage"}}) == (0, 0)
    assert manager.get_existing_rules() == before


def test_rules_for_any_protocol(manager):
    any_proto = UFWManager(port=8443, proto="any", comment="any protocol")
    assert any_proto.sync_rules({"v4": {"198.51.100.0/24"}, "v6": set()}) == (1, 0)
    assert any_proto.sync_rules({"v4": set(), "v6": set()}) == (0, 1)


def test_deleting_a_missing_rule_is_reported(manager):
    assert manager.delete_rule("198.18.0.0/24") is False
