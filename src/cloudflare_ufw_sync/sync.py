# SPDX-FileCopyrightText: 2025-2026 Thomas Vincent <thomasvincent@gmail.com>
# SPDX-License-Identifier: MIT

"""Cloudflare to UFW synchronization service."""

import fcntl
import logging
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from cloudflare_ufw_sync.cloudflare import CloudflareClient
from cloudflare_ufw_sync.config import Config
from cloudflare_ufw_sync.ufw import UFWManager

logger = logging.getLogger(__name__)

# Only root can open this file, so other users cannot hold the lock.
LOCK_FILE = "/etc/ufw/.cloudflare-ufw-sync.lock"
LOCK_TIMEOUT = 120.0


@contextmanager
def _only_one_sync() -> Iterator[None]:
    """Wait until no other process is syncing.

    Two syncs that overlap can each delete a rule the other one relies on.
    Raises RuntimeError when the other one does not finish in time.
    """
    try:
        lock = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        logger.warning(f"Cannot check for another running sync: {e}")
        yield
        return
    try:
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Another sync is still running") from None
                time.sleep(0.1)
        yield
    finally:
        os.close(lock)


def _whole_number(value: Any) -> int:
    """Read 443, "443" and 443.0, but refuse 443.5."""
    return int(str(value).removesuffix(".0"))


class SyncService:
    """Syncs Cloudflare IP ranges with UFW rules."""

    def __init__(self, config: Config | None = None):
        self.config = config or Config()

        api_key = self.config.get("cloudflare", "api_key")
        api_key = str(api_key) if api_key else None
        self.cloudflare = CloudflareClient(api_key=api_key)

        self.ufw = UFWManager(
            port=_whole_number(self.config.get("ufw", "port") or 443),
            proto=str(self.config.get("ufw", "proto") or "tcp"),
            comment=str(self.config.get("ufw", "comment") or "Cloudflare IP"),
        )

    def sync(self) -> dict[str, Any]:
        """Sync Cloudflare IPs with UFW. Returns status dict.

        Raises RuntimeError when ufw refused a change, after trying all of them.
        """
        with _only_one_sync():
            return self._sync()

    def _sync(self) -> dict[str, Any]:
        logger.info("Starting sync")

        ip_types = self.config.get("cloudflare", "ip_types") or ["v4", "v6"]
        if not isinstance(ip_types, list):
            ip_types = ["v4", "v6"]

        cloudflare_ips = self.cloudflare.get_ip_ranges(ip_types)

        self.ufw.errors.clear()
        policy = self.config.get("ufw", "default_policy")
        if policy:
            self.ufw.set_policy(str(policy))

        self.ufw.ensure_enabled()
        added, removed = self.ufw.sync_rules(cloudflare_ips)

        if self.ufw.errors:
            raise RuntimeError(
                f"{len(self.ufw.errors)} ufw command(s) failed. "
                f"First: {self.ufw.errors[0]}"
            )

        logger.info(f"Sync done: {added} added, {removed} removed")
        return {
            "status": "success",
            "ips": {
                "v4": len(cloudflare_ips.get("v4", set())),
                "v6": len(cloudflare_ips.get("v6", set())),
            },
            "rules": {"added": added, "removed": removed},
        }

    def run_daemon(self) -> None:
        """Run sync on interval until interrupted."""
        interval = _whole_number(self.config.get("sync", "interval") or 86400)
        logger.info(f"Starting daemon, interval={interval}s")

        while True:
            try:
                self.sync()
                time.sleep(interval)
            except KeyboardInterrupt:
                logger.info("Stopped")
                break
            except Exception as e:
                logger.error(f"Sync error: {e}")
                time.sleep(60)
