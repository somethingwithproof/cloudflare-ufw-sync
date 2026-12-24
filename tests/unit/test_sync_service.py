# SPDX-FileCopyrightText: 2025-2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""
High-level tests for SyncService orchestration.

These tests intentionally mock out Cloudflare and UFW so we can focus on
the glue logic — i.e., how the service stitches the pieces together. Think of
this like checking the wiring of a control panel without powering the whole
building.
"""

import fcntl
import os
import threading
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudflare_ufw_sync.config import Config
from cloudflare_ufw_sync.sync import SyncService


@pytest.fixture(autouse=True)
def lock_file(tmp_path, monkeypatch):
    """Keep the tests away from the lock of a real installation."""
    path = tmp_path / "lock"
    monkeypatch.setattr("cloudflare_ufw_sync.sync.LOCK_FILE", str(path))
    return path


@patch("cloudflare_ufw_sync.sync.UFWManager")
@patch("cloudflare_ufw_sync.sync.CloudflareClient")
def test_sync_happy_path(mock_cf_client_cls, mock_ufw_cls):
    """End-to-end-ish test of sync() with everything mocked.

    We don't hit the network or shell here. Instead, we simulate a nice,
    steady day where Cloudflare returns two ranges and UFW applies them.
    """
    # Pretend Cloudflare hands back one v4 and one v6 range
    mock_cf_client = MagicMock()
    mock_cf_client.get_ip_ranges.return_value = {
        "v4": {"203.0.113.0/24"},
        "v6": {"2001:db8::/32"},
    }
    mock_cf_client_cls.return_value = mock_cf_client

    # Pretend UFW enables itself and applies 1 add, 0 remove
    mock_ufw = MagicMock(errors=[])
    mock_ufw.set_policy.return_value = True
    mock_ufw.ensure_enabled.return_value = True
    mock_ufw.sync_rules.return_value = (1, 0)
    mock_ufw_cls.return_value = mock_ufw

    # Run the service using defaults (which we keep deliberately simple)
    svc = SyncService(Config())
    result: dict[str, Any] = svc.sync()

    # Make sure we asked for IPs and then told UFW what to do with them
    mock_cf_client.get_ip_ranges.assert_called()
    mock_ufw.set_policy.assert_called()
    mock_ufw.ensure_enabled.assert_called_once()
    mock_ufw.sync_rules.assert_called_once()

    # And the public-facing result stays human-readable
    assert result["status"] == "success"
    assert result["ips"] == {"v4": 1, "v6": 1}
    assert result["rules"] == {"added": 1, "removed": 0}


@patch("cloudflare_ufw_sync.sync.time.sleep", side_effect=KeyboardInterrupt)
@patch("cloudflare_ufw_sync.sync.SyncService.sync")
@patch("cloudflare_ufw_sync.sync.UFWManager")
def test_run_daemon_handles_keyboardinterrupt(mock_ufw_mgr, mock_sync, mock_sleep):
    """run_daemon should handle KeyboardInterrupt and exit cleanly after one iteration.

    We simulate the timer raising KeyboardInterrupt so the loop breaks without error.
    """
    svc = SyncService(Config())
    svc.run_daemon()
    mock_sync.assert_called()


@patch("cloudflare_ufw_sync.sync.UFWManager")
def test_port_written_as_a_decimal_number(mock_ufw_cls):
    config = Config()
    config.config["ufw"] = {"port": 8443.0}
    SyncService(config)
    assert mock_ufw_cls.call_args.kwargs["port"] == 8443

    config.config["ufw"] = {"port": 8443.9}
    with pytest.raises(ValueError):
        SyncService(config)


@patch("cloudflare_ufw_sync.sync.CloudflareClient")
@patch("cloudflare_ufw_sync.sync.UFWManager")
def test_sync_fails_when_ufw_refused_a_change(mock_ufw_cls, _client):
    ufw = mock_ufw_cls.return_value
    ufw.errors = ["left from an earlier run"]
    ufw.sync_rules.side_effect = lambda _: ufw.errors.append("refused") or (0, 0)
    service = SyncService(Config())
    with pytest.raises(RuntimeError, match=r"1 ufw command.*refused"):
        service.sync()

    ufw.sync_rules.side_effect = lambda _: (0, 0)
    assert service.sync()["status"] == "success"


@patch("cloudflare_ufw_sync.sync.UFWManager")
@patch("cloudflare_ufw_sync.sync.CloudflareClient")
def test_sync_waits_for_another_one(
    mock_cf_client_cls, mock_ufw_cls, lock_file, monkeypatch
):
    """A second sync must read neither the ranges nor the rules too early."""
    mock_cf_client_cls.return_value.get_ip_ranges.return_value = {"v4": set()}
    mock_ufw_cls.return_value = MagicMock(errors=[])
    mock_ufw_cls.return_value.sync_rules.return_value = (0, 0)
    service = SyncService(Config())

    service.sync()
    assert lock_file.stat().st_mode & 0o777 == 0o600
    service.cloudflare.get_ip_ranges.reset_mock()
    service.ufw.sync_rules.reset_mock()

    other = os.open(lock_file, os.O_RDWR)
    fcntl.flock(other, fcntl.LOCK_EX)
    thread = threading.Thread(target=service.sync, daemon=True)
    thread.start()
    thread.join(0.3)
    assert thread.is_alive()
    service.cloudflare.get_ip_ranges.assert_not_called()

    os.close(other)
    thread.join(5)
    assert not thread.is_alive()
    service.ufw.sync_rules.assert_called_once()

    # The lock is free again, also after a failed sync
    service.ufw.errors = MagicMock(__bool__=lambda _: True, __len__=lambda _: 1)
    with pytest.raises(RuntimeError):
        service.sync()
    other = os.open(lock_file, os.O_RDWR)
    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    # A stalled sync must not block the others forever
    monkeypatch.setattr("cloudflare_ufw_sync.sync.LOCK_TIMEOUT", 0.2)
    with pytest.raises(RuntimeError, match="still running"):
        service.sync()
    os.close(other)
